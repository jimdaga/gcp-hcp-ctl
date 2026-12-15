package iam

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/go-logr/logr"

	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	iamv1 "google.golang.org/api/iam/v1"
)

// teardownClient is the cloud seam of teardown: the discovery reads plus
// the removal writes. *gcpiam.Client is the only production implementation.
type teardownClient interface {
	discoverClient
	RemoveProjectRoleGrants(ctx context.Context, grants []gcpiam.ProjectRoleGrant) (map[string][]string, error)
	SetServiceAccountIAMPolicy(ctx context.Context, resource string, policy *iamv1.Policy) error
	DeleteServiceAccount(ctx context.Context, resource string) error
	DeleteWorkloadIdentityProvider(ctx context.Context, resource string) error
	DeleteWorkloadIdentityPool(ctx context.Context, resource string) error
	DeleteProjectRole(ctx context.Context, roleID string) error
}

// RemovedResource records one removed item.
type RemovedResource struct {
	// Kind is the resource kind (customRole, serviceAccount, provider,
	// workloadIdentityPool, projectBinding, workerGrant, sharedAccountGrant).
	Kind string `json:"kind"`
	// ID is the resource identifier.
	ID string `json:"id"`
}

// KeptResource records one installation resource teardown deliberately did
// not remove, and why.
type KeptResource struct {
	// Kind is the resource kind (serviceAccount).
	Kind string `json:"kind"`
	// ID is the resource identifier.
	ID string `json:"id"`
	// Reason explains why it was kept and what clears it.
	Reason string `json:"reason"`
}

// TeardownResult is the teardown outcome: the manifest that was confirmed,
// everything that was removed, and anything deliberately kept.
type TeardownResult struct {
	// Manifest is the confirmed found set.
	Manifest *TeardownManifest `json:"manifest"`
	// Removed lists every removed resource, in removal order.
	Removed []RemovedResource `json:"removed"`
	// Kept lists installation resources that were deliberately not removed.
	Kept []KeptResource `json:"kept,omitempty"`
}

// RunTeardown removes a confirmed manifest in dependency order:
// project bindings first, then the installation's members on the shared
// worker account, then the component accounts, the providers, the pools,
// and the custom roles last — the bindings referencing them are already
// gone. Every step tolerates not-found (the run is convergent: re-running
// after a partial failure completes the remainder) and a failure does not
// stop the remaining steps; all errors are reported together at the end.
// Component accounts are kept, not deleted, under the rules in
// TeardownManifest.KeptAccounts (which the confirmation also shows) and when
// their actAs grant could not be stripped, so a rerun can still find and
// remove those grants.
//
// The shared worker service account is never deleted: only this
// installation's members are stripped from its policy, so sibling
// installations in the same project keep working.
func RunTeardown(ctx context.Context, cloud teardownClient, manifest *TeardownManifest, logger logr.Logger) (*TeardownResult, error) {
	result := &TeardownResult{Manifest: manifest}
	var failures []error

	// 1. Project bindings on the installation roles, in one policy update.
	var grants []gcpiam.ProjectRoleGrant
	for _, binding := range manifest.ProjectBindings {
		for _, member := range binding.Members {
			grants = append(grants, gcpiam.ProjectRoleGrant{Member: member, Roles: []string{binding.Role}})
		}
	}
	if len(grants) > 0 {
		if _, err := cloud.RemoveProjectRoleGrants(ctx, grants); err != nil {
			failures = append(failures, fmt.Errorf("removing project role bindings: %w", err))
		} else {
			for _, binding := range manifest.ProjectBindings {
				result.Removed = append(result.Removed, RemovedResource{Kind: "projectBinding", ID: binding.Role})
			}
		}
	}

	// 2. This installation's members on the shared worker account and on
	// other shared accounts (the project's current or former Compute Engine
	// default). When a strip fails, the component accounts holding that
	// grant are kept (step 3): discovery recognizes this installation's
	// grants only through its existing, stamped accounts, so deleting one
	// first would leave the binding where a rerun can no longer find it.
	retained := map[string]string{} // component account email -> shared account still granting it
	strip := func(account string, members []string, kind, label string) {
		removed, err := stripActAsMembers(ctx, cloud, manifest.ProjectID, account, members, kind)
		if err != nil {
			failures = append(failures, fmt.Errorf("stripping this installation's members from %s (kept the component accounts holding the grant so a rerun can retry): %w", label, err))
			for _, member := range members {
				retained[strings.TrimPrefix(member, "serviceAccount:")] = account
			}
			return
		}
		result.Removed = append(result.Removed, removed...)
	}
	if len(manifest.WorkerGrantMembers) > 0 {
		strip(manifest.WorkerServiceAccount, manifest.WorkerGrantMembers, "workerGrant", "the worker service account")
	}
	for _, grant := range manifest.SharedAccountGrants {
		strip(grant.ServiceAccount, grant.Members, "sharedAccountGrant", "service account "+grant.ServiceAccount)
	}

	// 3. The component service accounts. Their IAM policies (the WIF
	// bindings) vanish with them. Accounts the manifest already marks as
	// kept (KeptAccounts — the same rules the confirmation shows) are not
	// deleted, and neither is an account whose actAs grant could not be
	// stripped in step 2: a rerun recognizes this installation's grants only
	// through its existing accounts, so deleting one first would orphan them.
	planned := map[string]string{}
	var reasons []string
	byReason := map[string][]string{}
	for _, kept := range manifest.KeptAccounts() {
		planned[kept.ID] = kept.Reason
		if _, seen := byReason[kept.Reason]; !seen {
			reasons = append(reasons, kept.Reason)
		}
		byReason[kept.Reason] = append(byReason[kept.Reason], kept.ID)
	}
	for _, reason := range reasons {
		failures = append(failures, fmt.Errorf("kept service account(s) %s: %s", strings.Join(byReason[reason], ", "), reason))
	}
	keep := func(email, reason string) {
		result.Kept = append(result.Kept, KeptResource{Kind: "serviceAccount", ID: email, Reason: reason})
		logger.Info("Keeping service account", "email", email, "reason", reason)
	}
	for _, email := range manifest.ServiceAccounts {
		if reason, kept := planned[email]; kept {
			keep(email, reason)
			continue
		}
		if account, kept := retained[email]; kept {
			keep(email, fmt.Sprintf("its actAs grant on %s could not be removed; re-run iam destroy", account))
			continue
		}
		resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", manifest.ProjectID, email)
		if err := cloud.DeleteServiceAccount(ctx, resource); err != nil {
			if !isNotFoundError(err) {
				failures = append(failures, fmt.Errorf("deleting service account %s: %w", email, err))
				continue
			}
			logger.Info("Service account already gone", "email", email)
		}
		result.Removed = append(result.Removed, RemovedResource{Kind: "serviceAccount", ID: email})
	}

	// 4. The providers, then the pools that hold them.
	for _, pool := range manifest.Pools {
		poolResource := fmt.Sprintf("projects/%s/locations/global/workloadIdentityPools/%s", manifest.ProjectID, pool.ID)
		for _, provider := range pool.Providers {
			if err := cloud.DeleteWorkloadIdentityProvider(ctx, poolResource+"/providers/"+provider); err != nil {
				if !isNotFoundError(err) {
					failures = append(failures, fmt.Errorf("deleting provider %s: %w", provider, err))
					continue
				}
				logger.Info("Provider already gone", "provider", provider)
			}
			result.Removed = append(result.Removed, RemovedResource{Kind: "provider", ID: provider})
		}
		if err := cloud.DeleteWorkloadIdentityPool(ctx, poolResource); err != nil {
			if !isNotFoundError(err) {
				failures = append(failures, fmt.Errorf("deleting workload identity pool %s: %w", pool.ID, err))
				continue
			}
			logger.Info("Pool already gone", "pool", pool.ID)
		}
		result.Removed = append(result.Removed, RemovedResource{Kind: "workloadIdentityPool", ID: pool.ID})
	}

	// 5. The custom roles, last: the bindings referencing them are gone.
	for _, id := range manifest.Roles {
		if err := cloud.DeleteProjectRole(ctx, id); err != nil {
			if !isNotFoundError(err) {
				failures = append(failures, fmt.Errorf("deleting custom role %s: %w", id, err))
				continue
			}
			logger.Info("Custom role already gone", "role", id)
		}
		result.Removed = append(result.Removed, RemovedResource{Kind: "customRole", ID: id})
	}

	if len(failures) > 0 {
		return result, errors.Join(failures...)
	}
	return result, nil
}

// stripActAsMembers removes exactly this installation's members from a
// shared account's actAs binding (the worker account or the project's
// Compute Engine default). The policy is re-read at removal time so grants
// that changed since discovery are preserved; only the confirmed members are
// stripped, and sibling installations' members are untouched. The account
// itself is never deleted.
func stripActAsMembers(ctx context.Context, cloud teardownClient, projectID, account string, members []string, kind string) ([]RemovedResource, error) {
	resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", projectID, account)
	policy, err := cloud.GetServiceAccountIAMPolicy(ctx, resource)
	if err != nil {
		if isNotFoundError(err) {
			// The account is gone; its grants vanished with it.
			return nil, nil
		}
		return nil, fmt.Errorf("reading service-account IAM policy: %w", err)
	}
	if policy == nil {
		return nil, nil
	}
	targets := make(map[string]bool, len(members))
	for _, member := range members {
		targets[member] = true
	}
	var removed []RemovedResource
	changed := false
	bindings := policy.Bindings[:0]
	for _, binding := range policy.Bindings {
		// Only unconditional bindings are touched: iam create never writes
		// conditional grants, so a conditional binding naming a component
		// account was granted by someone else.
		if binding.Role != workerActAsRole || iamBindingConditional(binding) {
			bindings = append(bindings, binding)
			continue
		}
		kept := binding.Members[:0]
		for _, member := range binding.Members {
			if targets[member] {
				changed = true
				removed = append(removed, RemovedResource{Kind: kind, ID: member})
				continue
			}
			kept = append(kept, member)
		}
		binding.Members = kept
		// A binding left without members is dropped rather than written
		// back empty; bindings that keep members — including other
		// principals' conditional bindings — are written back unchanged.
		if len(kept) > 0 {
			bindings = append(bindings, binding)
		}
	}
	policy.Bindings = bindings
	if !changed {
		return nil, nil
	}
	if err := cloud.SetServiceAccountIAMPolicy(ctx, resource, policy); err != nil {
		return nil, err
	}
	return removed, nil
}

// Retention reasons shared by the confirmation and the teardown.
const (
	keptAsProjectDefault  = "it is the project's default Compute Engine service account; deleting it would leave VMs that rely on the default without their identity. Change the project default, then re-run iam destroy"
	keptForUnknownDefault = "the project's default Compute Engine service account could not be read and may be one of this installation's accounts; grant compute.projects.get (or enable the Compute Engine API) and re-run iam destroy"
)

// KeptAccounts returns the component accounts teardown keeps regardless of
// how removal goes, with the reason, in manifest order. The confirmation and
// the teardown both use these rules, so what the operator confirms is what
// runs:
//   - the project's current Compute Engine default is never deleted;
//   - when the default could not be read, any component account may be it,
//     so all are kept;
//   - when a known grant target's policy could not be read, this
//     installation's grants there are unknown, so all are kept.
func (m *TeardownManifest) KeptAccounts() []KeptResource {
	keepAll := ""
	switch {
	case m.DefaultComputeUnknown:
		keepAll = keptForUnknownDefault
	case len(m.UnreadableGrantTargets) > 0:
		keepAll = fmt.Sprintf("the IAM policy of %s could not be read, so actAs grants this installation may hold there cannot be found once its accounts are deleted; restore read access and re-run iam destroy", strings.Join(m.UnreadableGrantTargets, ", "))
	}
	var kept []KeptResource
	for _, email := range m.ServiceAccounts {
		switch {
		case email == m.DefaultComputeServiceAccount:
			kept = append(kept, KeptResource{Kind: "serviceAccount", ID: email, Reason: keptAsProjectDefault})
		case keepAll != "":
			kept = append(kept, KeptResource{Kind: "serviceAccount", ID: email, Reason: keepAll})
		}
	}
	return kept
}

// DeletableServiceAccounts returns the component accounts teardown will try
// to delete: every discovered account not in KeptAccounts.
func (m *TeardownManifest) DeletableServiceAccounts() []string {
	kept := map[string]bool{}
	for _, account := range m.KeptAccounts() {
		kept[account.ID] = true
	}
	var deletable []string
	for _, email := range m.ServiceAccounts {
		if !kept[email] {
			deletable = append(deletable, email)
		}
	}
	return deletable
}
