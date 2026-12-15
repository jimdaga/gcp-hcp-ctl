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
// The one dependency kept across a failure: a component account whose actAs
// grants could not be stripped, or could not be seen because a shared
// account's policy was unreadable, is not deleted, so the rerun can still
// find and remove those grants. A component account that is the project's
// current Compute Engine default is never deleted.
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
	// bindings) vanish with them. These cases keep an account instead:
	//   - it is the project's current Compute Engine default: other VMs may
	//     boot with it, so it is treated as shared and never deleted;
	//   - the project default could not be read: any component account may
	//     be it, so all are kept;
	//   - its actAs grant on a shared account could not be stripped (step 2);
	//   - a shared account's policy could not be read, so grants this
	//     installation holds there are unknown.
	// The last two keep the account so a rerun can still identify the
	// grants through it; deleting it first would orphan them.
	// keepAll is why every component account must be kept this run, if any.
	var keepAll string
	if unreadable := strings.Join(manifest.UnreadableSharedAccounts, ", "); unreadable != "" {
		keepAll = fmt.Sprintf("the IAM policy of %s could not be read, so actAs grants the installation may hold there cannot be found once its accounts are deleted; restore read access and re-run iam destroy", unreadable)
		failures = append(failures, fmt.Errorf("kept this installation's service accounts: %s", keepAll))
	}
	if manifest.DefaultComputeUnknown {
		reason := "the project's default Compute Engine service account could not be read and may be one of them; grant compute.projects.get and re-run iam destroy"
		if keepAll == "" {
			keepAll = reason
		}
		failures = append(failures, fmt.Errorf("kept this installation's service accounts: %s", reason))
	}
	keep := func(email, reason string) {
		result.Kept = append(result.Kept, KeptResource{Kind: "serviceAccount", ID: email, Reason: reason})
		logger.Info("Keeping service account", "email", email, "reason", reason)
	}
	for _, email := range manifest.ServiceAccounts {
		if email == manifest.DefaultComputeServiceAccount {
			reason := "it is the project's default Compute Engine service account; deleting it would leave VMs that rely on the default without their identity. Change the project default, then re-run iam destroy"
			keep(email, reason)
			failures = append(failures, fmt.Errorf("kept service account %s: %s", email, reason))
			continue
		}
		if account, kept := retained[email]; kept {
			keep(email, fmt.Sprintf("its actAs grant on %s could not be removed; re-run iam destroy", account))
			continue
		}
		if keepAll != "" {
			keep(email, keepAll)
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
		if binding.Role != workerActAsRole {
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
