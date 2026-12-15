package iam

import (
	"context"
	"fmt"
	"slices"

	"github.com/go-logr/logr"

	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	iamv1 "google.golang.org/api/iam/v1"
)

// applyClient is the cloud seam of the confirmed create: the read seam
// preflight used plus the writes convergence needs. *gcpiam.Client is the
// only production implementation.
type applyClient interface {
	previewClient
	CreateProjectRole(ctx context.Context, role *iamv1.Role) (*iamv1.Role, error)
	UpdateProjectRole(ctx context.Context, role *iamv1.Role) (*iamv1.Role, error)
	CreateServiceAccount(ctx context.Context, accountID string, sa *iamv1.ServiceAccount) (*iamv1.ServiceAccount, error)
	CreateWorkloadIdentityPool(ctx context.Context, parent, poolID string, pool *iamv1.WorkloadIdentityPool) error
	CreateWorkloadIdentityProvider(ctx context.Context, parent, providerID string, provider *iamv1.WorkloadIdentityPoolProvider) error
	AddProjectRoleGrants(ctx context.Context, grants []gcpiam.ProjectRoleGrant) (map[string][]string, error)
	AddServiceAccountIAMRoles(ctx context.Context, resource, member string, roles []string) ([]string, error)
}

// apply converges the previewed plan onto the project: planned resources that
// preflight classified as CREATE are created, EXISTS-MATCHES (and, for
// accounts and federation resources, EXISTS-UNOWNED — informational in
// preflight) are converged onto and recorded as preexisting. Collisions and
// tombstones never reach this point: preflight blocked them.
//
// The receipt is updated as items complete, so the caller can emit it on
// every exit path. On error the run stops with the receipt reflecting exactly
// what finished; re-running the same create converges the remainder.
func apply(ctx context.Context, preview *Preview, cloud applyClient, receipt *Receipt, logger logr.Logger) error {
	if err := applyRoles(ctx, preview, cloud, receipt, logger); err != nil {
		return err
	}
	if err := applyAccounts(ctx, preview, cloud, receipt, logger); err != nil {
		return err
	}
	if err := applyFederation(ctx, preview, cloud, receipt, logger); err != nil {
		return err
	}
	if err := applyGrants(ctx, preview, cloud, receipt, logger); err != nil {
		return err
	}
	return nil
}

// applyRoles creates the planned custom roles that preflight classified as
// CREATE. Existing matching roles are recorded as preexisting; roles
// classified EXISTS-SUBSET (update path: an earlier application's union) are
// grown to the planned permission set.
func applyRoles(ctx context.Context, preview *Preview, cloud applyClient, receipt *Receipt, logger logr.Logger) error {
	statuses := roleStatuses(preview)
	for _, role := range preview.Plan.CustomRoles {
		if statuses[role.ID] == ResourceExistsSubset {
			current, err := cloud.GetProjectRole(ctx, role.ID)
			if err != nil {
				return fmt.Errorf("reading existing custom role %s: %w", role.ID, err)
			}
			if err := convergeRole(ctx, cloud, preview.ProjectID, role, current, receipt, logger); err != nil {
				return err
			}
			continue
		}
		if statuses[role.ID] != ResourceCreate {
			receipt.record(ReceiptCustomRole, role.ID, ReceiptPreexisting, "")
			continue
		}
		logger.Info("Creating custom role", "role", role.ID, "permissions", len(role.Permissions))
		created, err := cloud.CreateProjectRole(ctx, &iamv1.Role{
			Name:                fmt.Sprintf("projects/%s/roles/%s", preview.ProjectID, role.ID),
			Title:               role.Title,
			Description:         role.Description,
			IncludedPermissions: role.Permissions,
		})
		if err != nil {
			if isAlreadyExistsError(err) {
				// Created between preflight and apply: converged, not ours to
				// recreate. Content equality was checked in preflight.
				logger.Info("Custom role appeared during create, converging", "role", role.ID)
				receipt.record(ReceiptCustomRole, role.ID, ReceiptPreexisting, "")
				continue
			}
			return fmt.Errorf("creating custom role %s: %w", role.ID, err)
		}
		receipt.record(ReceiptCustomRole, role.ID, ReceiptCreated, created.Etag)
	}
	return nil
}

// applyAccounts creates the planned component service accounts that preflight
// classified as CREATE and captures unique IDs. Existing accounts are
// converged onto (grants below are idempotent) and recorded as preexisting.
func applyAccounts(ctx context.Context, preview *Preview, cloud applyClient, receipt *Receipt, logger logr.Logger) error {
	statuses := accountStatuses(preview)
	for _, account := range preview.Plan.ServiceAccounts {
		if statuses[account.Email] != ResourceCreate {
			existing, err := cloud.GetServiceAccountByEmail(ctx, account.Email)
			if err != nil {
				return fmt.Errorf("reading existing service account %s: %w", account.Email, err)
			}
			receipt.record(ReceiptAccount, account.Email, ReceiptPreexisting, existing.UniqueId)
			continue
		}
		logger.Info("Creating service account", "account", account.Email)
		created, err := cloud.CreateServiceAccount(ctx, account.ID, &iamv1.ServiceAccount{
			DisplayName: account.DisplayName,
			Description: account.Description,
		})
		if err != nil {
			if isAlreadyExistsError(err) {
				logger.Info("Service account appeared during create, converging", "account", account.Email)
				existing, getErr := cloud.GetServiceAccountByEmail(ctx, account.Email)
				if getErr != nil {
					return fmt.Errorf("reading service account %s after create race: %w", account.Email, getErr)
				}
				receipt.record(ReceiptAccount, account.Email, ReceiptPreexisting, existing.UniqueId)
				continue
			}
			return fmt.Errorf("creating service account %s: %w", account.Email, err)
		}
		receipt.record(ReceiptAccount, account.Email, ReceiptCreated, created.UniqueId)
	}
	return nil
}

// applyFederation creates the WIF pool and OIDC provider that preflight
// classified as CREATE. Existing ones are converged onto: the provider issuer
// was verified in preflight (a mismatch is a collision preflight blocks).
func applyFederation(ctx context.Context, preview *Preview, cloud applyClient, receipt *Receipt, logger logr.Logger) error {
	poolParent := fmt.Sprintf("projects/%s/locations/global", preview.ProjectID)
	if preview.Pool.Status == ResourceCreate {
		logger.Info("Creating workload identity pool", "pool", preview.Plan.WorkloadIdentityPool)
		state := ReceiptCreated
		err := cloud.CreateWorkloadIdentityPool(ctx, poolParent, preview.Plan.WorkloadIdentityPool, &iamv1.WorkloadIdentityPool{
			DisplayName: preview.Plan.WorkloadIdentityPool,
			Description: fmt.Sprintf("Workload Identity Pool for HyperShift cluster %s", preview.InfraID),
			Disabled:    false,
		})
		switch {
		case err == nil:
		case isAlreadyExistsError(err):
			logger.Info("Workload identity pool appeared during create, converging", "pool", preview.Plan.WorkloadIdentityPool)
			state = ReceiptPreexisting
		default:
			return fmt.Errorf("creating workload identity pool %s: %w", preview.Plan.WorkloadIdentityPool, err)
		}
		receipt.record(ReceiptPool, preview.Plan.WorkloadIdentityPool, state, "")
	} else {
		receipt.record(ReceiptPool, preview.Plan.WorkloadIdentityPool, ReceiptPreexisting, "")
	}

	providerParent := fmt.Sprintf("%s/workloadIdentityPools/%s", poolParent, preview.Plan.WorkloadIdentityPool)
	provider := preview.Plan.WorkloadIdentityProvider
	if preview.Provider.Status == ResourceCreate {
		logger.Info("Creating workload identity provider", "provider", provider.ID, "issuer", provider.IssuerURL)
		err := cloud.CreateWorkloadIdentityProvider(ctx, providerParent, provider.ID, &iamv1.WorkloadIdentityPoolProvider{
			DisplayName: provider.ID,
			Description: fmt.Sprintf("OIDC Provider for HyperShift cluster %s", preview.InfraID),
			Disabled:    false,
			Oidc: &iamv1.Oidc{
				AllowedAudiences: []string{provider.Audience},
				IssuerUri:        provider.IssuerURL,
			},
			AttributeMapping: subjectMapping(provider.SubjectMapping),
		})
		state := ReceiptCreated
		switch {
		case err == nil:
		case isAlreadyExistsError(err):
			logger.Info("Workload identity provider appeared during create, converging", "provider", provider.ID)
			state = ReceiptPreexisting
		default:
			return fmt.Errorf("creating workload identity provider %s: %w", provider.ID, err)
		}
		receipt.record(ReceiptProvider, provider.ID, state, "")
	} else {
		receipt.record(ReceiptProvider, provider.ID, ReceiptPreexisting, "")
	}
	return nil
}

// applyGrants converges the planned grants. All grant operations are
// set-semantics (re-adding a binding is a no-op), so they are applied
// unconditionally; the grant calls report which bindings were newly added,
// and the receipt records those as created and the rest as preexisting.
// Project bindings go through one policy write; WIF bindings and worker
// actAs grants are per-account policy writes.
func applyGrants(ctx context.Context, preview *Preview, cloud applyClient, receipt *Receipt, logger logr.Logger) error {
	if err := applyProjectBindings(ctx, preview, cloud, receipt, logger); err != nil {
		return err
	}
	if err := applyWorkloadIdentityBindings(ctx, preview, cloud, receipt, logger); err != nil {
		return err
	}
	return applyWorkerGrants(ctx, preview, cloud, receipt, logger)
}

// applyProjectBindings grants the planned project-scoped custom roles in a
// single read-modify-write of the project IAM policy.
func applyProjectBindings(ctx context.Context, preview *Preview, cloud applyClient, receipt *Receipt, logger logr.Logger) error {
	byMember := map[string][]string{}
	for _, binding := range preview.Plan.ProjectRoleBindings {
		byMember[binding.Member] = append(byMember[binding.Member], binding.Role)
	}
	if len(byMember) == 0 {
		return nil
	}
	grants := make([]gcpiam.ProjectRoleGrant, 0, len(byMember))
	for member, roles := range byMember {
		grants = append(grants, gcpiam.ProjectRoleGrant{Member: member, Roles: roles})
	}
	logger.Info("Granting project roles", "members", len(grants))
	var added map[string][]string
	if err := retryWithBackoff(ctx, logger, "grantProjectRoles", func() error {
		var err error
		added, err = cloud.AddProjectRoleGrants(ctx, grants)
		return err
	}); err != nil {
		return fmt.Errorf("granting project roles: %w", err)
	}
	for _, grant := range grants {
		for _, role := range grant.Roles {
			state := ReceiptPreexisting
			if slices.Contains(added[grant.Member], role) {
				state = ReceiptCreated
			}
			receipt.record(ReceiptGrant, fmt.Sprintf("%s as %s", grant.Member, role), state, "")
		}
	}
	return nil
}

// applyWorkloadIdentityBindings grants guest federation principals
// workloadIdentityUser on the component accounts.
func applyWorkloadIdentityBindings(ctx context.Context, preview *Preview, cloud applyClient, receipt *Receipt, logger logr.Logger) error {
	for _, binding := range preview.Plan.WorkloadIdentityBindings {
		resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", preview.ProjectID, binding.ServiceAccountEmail)
		var added []string
		if err := retryWithBackoff(ctx, logger, "grantWIFBinding", func() error {
			var err error
			added, err = cloud.AddServiceAccountIAMRoles(ctx, resource, binding.Member, []string{binding.Role})
			return err
		}); err != nil {
			return fmt.Errorf("granting workload identity binding for %s: %w", binding.Member, err)
		}
		state := ReceiptPreexisting
		if slices.Contains(added, binding.Role) {
			state = ReceiptCreated
		}
		receipt.record(ReceiptGrant, fmt.Sprintf("%s as %s on %s", binding.Member, binding.Role, binding.ServiceAccountEmail), state, "")
	}
	return nil
}

// applyWorkerGrants grants the component accounts actAs on the exact default
// Compute worker account and, when it differs, on the project's Compute
// Engine default account. Never project-wide.
func applyWorkerGrants(ctx context.Context, preview *Preview, cloud applyClient, receipt *Receipt, logger logr.Logger) error {
	for _, grant := range preview.Plan.WorkerServiceAccountGrants {
		resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", preview.ProjectID, grant.OnServiceAccount)
		var added []string
		if err := retryWithBackoff(ctx, logger, "grantWorkerActAs", func() error {
			var err error
			added, err = cloud.AddServiceAccountIAMRoles(ctx, resource, grant.Member, []string{grant.Role})
			return err
		}); err != nil {
			return fmt.Errorf("granting %s on the worker service account %s: %w", grant.Member, grant.OnServiceAccount, err)
		}
		state := ReceiptPreexisting
		if slices.Contains(added, grant.Role) {
			state = ReceiptCreated
		}
		receipt.record(ReceiptGrant, fmt.Sprintf("%s as %s on %s", grant.Member, grant.Role, grant.OnServiceAccount), state, "")
	}
	return nil
}

// roleStatuses indexes the preflight role findings by rendered role ID.
func roleStatuses(preview *Preview) map[string]ResourceStatus {
	statuses := make(map[string]ResourceStatus, len(preview.CustomRoles))
	for _, finding := range preview.CustomRoles {
		statuses[finding.ID] = finding.Status
	}
	return statuses
}

// accountStatuses indexes the preflight account findings by email.
func accountStatuses(preview *Preview) map[string]ResourceStatus {
	statuses := make(map[string]ResourceStatus, len(preview.Accounts))
	for _, finding := range preview.Accounts {
		statuses[finding.Email] = finding.Status
	}
	return statuses
}

// subjectMapping splits the plan's fixed subject mapping convention into the
// provider attribute mapping.
func subjectMapping(mapping string) map[string]string {
	for i := 0; i < len(mapping); i++ {
		if mapping[i] == '=' {
			return map[string]string{mapping[:i]: mapping[i+1:]}
		}
	}
	return map[string]string{"google.subject": "assertion.sub"}
}

// convergeRole converges one existing custom role onto the rendered target
// permission set. It is the update-path counterpart of the create path's
// adopt-or-create: retention unions permissions across contract
// applications, so a role held by an earlier application legitimately holds
// a subset of the new target and is grown to it.
//
// The convergence is growth-only and fail-closed:
//   - permissions already equal to the target: converged onto, no write;
//   - a strict subset of the target: patched to the target set (etag-guarded
//     against concurrent modification), recorded as updated;
//   - anything else — permissions beyond the target, or a soft-deleted
//     tombstone: refused. Shrinking or resurrecting a role is never
//     automated; the drift gate reports it for manual remediation.
//
// Only the permission set is converged. Title and description drift is
// cosmetic and left alone.
func convergeRole(ctx context.Context, cloud applyClient, projectID string, role plan.CustomRole, current *iamv1.Role, receipt *Receipt, logger logr.Logger) error {
	if current.Deleted {
		return fmt.Errorf("custom role %s is a soft-deleted tombstone; deleted names stay reserved and are never undeleted automatically", role.ID)
	}
	switch {
	case permissionSetsEqual(current.IncludedPermissions, role.Permissions):
		receipt.record(ReceiptCustomRole, role.ID, ReceiptPreexisting, current.Etag)
	case rolePermissionsSubset(current.IncludedPermissions, role.Permissions):
		logger.Info("Growing custom role permissions to the rendered set", "role", role.ID, "permissions", len(role.Permissions))
		updated, err := cloud.UpdateProjectRole(ctx, &iamv1.Role{
			Name:                fmt.Sprintf("projects/%s/roles/%s", projectID, role.ID),
			IncludedPermissions: role.Permissions,
			Etag:                current.Etag,
		})
		if err != nil {
			return fmt.Errorf("growing custom role %s permissions: %w", role.ID, err)
		}
		receipt.record(ReceiptCustomRole, role.ID, ReceiptUpdated, updated.Etag)
	default:
		return fmt.Errorf("custom role %s holds permissions beyond the rendered set; refusing to shrink — remove the diverged permissions manually and re-run", role.ID)
	}
	return nil
}

// rolePermissionsSubset reports whether every current permission is included
// in the target set.
func rolePermissionsSubset(current, target []string) bool {
	targetSet := make(map[string]bool, len(target))
	for _, permission := range target {
		targetSet[permission] = true
	}
	for _, permission := range current {
		if !targetSet[permission] {
			return false
		}
	}
	return true
}
