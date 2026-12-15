// Package iam provides a client for managing GCP IAM resources
// including Workload Identity Pools, OIDC Providers, and Service Accounts.
package iam

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/apierror"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

const (
	operationTimeout      = 5 * time.Minute
	operationPollInterval = 2 * time.Second
)

func wrapAuthError(action string, err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "could not find default credentials"):
		return fmt.Errorf("%s: no GCP credentials found\n\n"+
			"    gcloud auth application-default login\n"+
			"  Or set GOOGLE_APPLICATION_CREDENTIALS to a service account key file", action)
	case strings.Contains(msg, "token expired") || strings.Contains(msg, "oauth2: token expired"):
		return fmt.Errorf("%s: GCP credentials have expired\n\n"+
			"    gcloud auth application-default login", action)
	default:
		return apierror.Wrap(action, err)
	}
}

// Client wraps the GCP IAM and Cloud Resource Manager APIs.
type Client struct {
	ProjectID   string
	iamService  *iam.Service
	crmService  *cloudresourcemanager.Service
	compute     *compute.Service
	credentials *google.Credentials
}

// NewClient creates a new IAM client using Application Default Credentials.
// Options are applied to both backing services; tests inject endpoints and
// HTTP clients this way.
func NewClient(ctx context.Context, projectID string, opts ...option.ClientOption) (*Client, error) {
	var credentials *google.Credentials
	if len(opts) == 0 {
		var err error
		credentials, err = google.FindDefaultCredentials(ctx, iam.CloudPlatformScope)
		if err != nil {
			return nil, wrapAuthError("loading GCP credentials", err)
		}
		opts = append(opts, option.WithCredentials(credentials))
	}
	iamOpts := append([]option.ClientOption{option.WithScopes(iam.CloudPlatformScope)}, opts...)
	iamService, err := iam.NewService(ctx, iamOpts...)
	if err != nil {
		return nil, wrapAuthError("creating IAM client", err)
	}
	crmOpts := append([]option.ClientOption{option.WithScopes(cloudresourcemanager.CloudPlatformScope)}, opts...)
	crmService, err := cloudresourcemanager.NewService(ctx, crmOpts...)
	if err != nil {
		return nil, wrapAuthError("creating Cloud Resource Manager client", err)
	}
	computeOpts := append([]option.ClientOption{option.WithScopes(compute.ComputeReadonlyScope)}, opts...)
	computeService, err := compute.NewService(ctx, computeOpts...)
	if err != nil {
		return nil, wrapAuthError("creating Compute Engine client", err)
	}
	return &Client{
		ProjectID:   projectID,
		iamService:  iamService,
		crmService:  crmService,
		compute:     computeService,
		credentials: credentials,
	}, nil
}

// ============================================================================
// Project
// ============================================================================

// GetProjectNumber retrieves the numeric project number for the configured project.
func (c *Client) GetProjectNumber(ctx context.Context) (int64, error) {
	project, err := c.crmService.Projects.Get(c.ProjectID).Context(ctx).Do()
	if err != nil {
		return 0, wrapAuthError("getting project number", err)
	}
	return project.ProjectNumber, nil
}

// GetDefaultComputeServiceAccount returns the service account Compute Engine
// attaches to instances that request the "default" account. It is usually
// PROJECT_NUMBER-compute@developer.gserviceaccount.com, but older projects
// and projects whose default was changed report a different account.
func (c *Client) GetDefaultComputeServiceAccount(ctx context.Context) (string, error) {
	project, err := c.compute.Projects.Get(c.ProjectID).Fields("defaultServiceAccount").Context(ctx).Do()
	if err != nil {
		return "", wrapAuthError("getting the default Compute Engine service account", err)
	}
	// An omitted field must not read as the standard default: callers would
	// then plan or verify without knowing which account Compute Engine
	// attaches to NodePool VMs. It is reported as ErrNoDefaultServiceAccount
	// so callers can tell it apart from a failed read.
	if project.DefaultServiceAccount == "" {
		return "", fmt.Errorf("project %s: %w", c.ProjectID, ErrNoDefaultServiceAccount)
	}
	return project.DefaultServiceAccount, nil
}

// ErrNoDefaultServiceAccount reports that Compute Engine answered but named no
// default service account for the project — for example, the default account
// was never created or was deleted. It is not a permission or API failure:
// no account is attached to VMs that do not name one.
var ErrNoDefaultServiceAccount = errors.New("Compute Engine reports no default service account for the project")

// GetProjectIAMPolicy retrieves the IAM policy for the configured project.
func (c *Client) GetProjectIAMPolicy(ctx context.Context) (*cloudresourcemanager.Policy, error) {
	policy, err := c.crmService.Projects.GetIamPolicy(c.ProjectID, &cloudresourcemanager.GetIamPolicyRequest{}).Context(ctx).Do()
	if err != nil {
		return nil, wrapAuthError("getting project IAM policy", err)
	}
	return policy, nil
}

// SetProjectIAMPolicy sets the IAM policy for the configured project.
func (c *Client) SetProjectIAMPolicy(ctx context.Context, policy *cloudresourcemanager.Policy) error {
	_, err := c.crmService.Projects.SetIamPolicy(c.ProjectID, &cloudresourcemanager.SetIamPolicyRequest{
		Policy: policy,
	}).Context(ctx).Do()
	if err != nil {
		return wrapAuthError("setting project IAM policy", err)
	}
	return nil
}

// TestCallerPermissions checks which of the requested permissions the caller
// holds on the configured project. It returns only the permissions the caller
// has; missing permissions are those in the input but not in the output.
func (c *Client) TestCallerPermissions(ctx context.Context, permissions []string) ([]string, error) {
	resp, err := c.crmService.Projects.TestIamPermissions(c.ProjectID, &cloudresourcemanager.TestIamPermissionsRequest{
		Permissions: permissions,
	}).Context(ctx).Do()
	if err != nil {
		return nil, wrapAuthError("testing caller IAM permissions", err)
	}
	return resp.Permissions, nil
}

// ============================================================================
// Workload Identity Pools
// ============================================================================

// CreateWorkloadIdentityPool creates a pool and waits for the operation to complete.
func (c *Client) CreateWorkloadIdentityPool(ctx context.Context, parent, poolID string, pool *iam.WorkloadIdentityPool) error {
	op, err := c.iamService.Projects.Locations.WorkloadIdentityPools.
		Create(parent, pool).
		WorkloadIdentityPoolId(poolID).
		Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.waitOperation(ctx, op.Name)
}

// GetWorkloadIdentityPool retrieves a Workload Identity Pool.
func (c *Client) GetWorkloadIdentityPool(ctx context.Context, resource string) (*iam.WorkloadIdentityPool, error) {
	return c.iamService.Projects.Locations.WorkloadIdentityPools.Get(resource).Context(ctx).Do()
}

// ListWorkloadIdentityPools lists every workload identity pool in the
// configured project, including soft-deleted tombstones. Destroy's namespace
// discovery uses it to find the installation's pool by its infra-ID-derived
// name.
func (c *Client) ListWorkloadIdentityPools(ctx context.Context) ([]*iam.WorkloadIdentityPool, error) {
	parent := fmt.Sprintf("projects/%s/locations/global", c.ProjectID)
	var pools []*iam.WorkloadIdentityPool
	pageToken := ""
	for {
		call := c.iamService.Projects.Locations.WorkloadIdentityPools.List(parent).ShowDeleted(true)
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		page, err := call.Context(ctx).Do()
		if err != nil {
			return nil, wrapAuthError("listing workload identity pools", err)
		}
		pools = append(pools, page.WorkloadIdentityPools...)
		if page.NextPageToken == "" {
			return pools, nil
		}
		pageToken = page.NextPageToken
	}
}

// DeleteWorkloadIdentityPool deletes a pool and waits for the operation to complete.
func (c *Client) DeleteWorkloadIdentityPool(ctx context.Context, resource string) error {
	op, err := c.iamService.Projects.Locations.WorkloadIdentityPools.Delete(resource).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.waitOperation(ctx, op.Name)
}

// UndeleteWorkloadIdentityPool restores a soft-deleted pool.
func (c *Client) UndeleteWorkloadIdentityPool(ctx context.Context, resource string) error {
	op, err := c.iamService.Projects.Locations.WorkloadIdentityPools.Undelete(
		resource, &iam.UndeleteWorkloadIdentityPoolRequest{},
	).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.waitOperation(ctx, op.Name)
}

// PatchWorkloadIdentityPool updates specific fields on a pool.
func (c *Client) PatchWorkloadIdentityPool(ctx context.Context, resource string, pool *iam.WorkloadIdentityPool, updateMask string) error {
	op, err := c.iamService.Projects.Locations.WorkloadIdentityPools.
		Patch(resource, pool).
		UpdateMask(updateMask).
		Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.waitOperation(ctx, op.Name)
}

// ============================================================================
// OIDC Providers
// ============================================================================

// CreateWorkloadIdentityProvider creates an OIDC provider and waits for the operation.
func (c *Client) CreateWorkloadIdentityProvider(ctx context.Context, parent, providerID string, provider *iam.WorkloadIdentityPoolProvider) error {
	op, err := c.iamService.Projects.Locations.WorkloadIdentityPools.Providers.
		Create(parent, provider).
		WorkloadIdentityPoolProviderId(providerID).
		Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.waitOperation(ctx, op.Name)
}

// GetWorkloadIdentityProvider retrieves an OIDC provider.
func (c *Client) GetWorkloadIdentityProvider(ctx context.Context, resource string) (*iam.WorkloadIdentityPoolProvider, error) {
	return c.iamService.Projects.Locations.WorkloadIdentityPools.Providers.Get(resource).Context(ctx).Do()
}

// ListWorkloadIdentityProviders lists every provider under a pool, including
// soft-deleted tombstones.
func (c *Client) ListWorkloadIdentityProviders(ctx context.Context, poolResource string) ([]*iam.WorkloadIdentityPoolProvider, error) {
	var providers []*iam.WorkloadIdentityPoolProvider
	pageToken := ""
	for {
		call := c.iamService.Projects.Locations.WorkloadIdentityPools.Providers.List(poolResource).ShowDeleted(true)
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		page, err := call.Context(ctx).Do()
		if err != nil {
			return nil, wrapAuthError(fmt.Sprintf("listing providers under %s", poolResource), err)
		}
		providers = append(providers, page.WorkloadIdentityPoolProviders...)
		if page.NextPageToken == "" {
			return providers, nil
		}
		pageToken = page.NextPageToken
	}
}

// DeleteWorkloadIdentityProvider deletes an OIDC provider and waits for the operation.
func (c *Client) DeleteWorkloadIdentityProvider(ctx context.Context, resource string) error {
	op, err := c.iamService.Projects.Locations.WorkloadIdentityPools.Providers.Delete(resource).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.waitOperation(ctx, op.Name)
}

// UpdateWorkloadIdentityProvider updates specific fields on a provider.
func (c *Client) UpdateWorkloadIdentityProvider(ctx context.Context, resource string, provider *iam.WorkloadIdentityPoolProvider, updateMask string) error {
	op, err := c.iamService.Projects.Locations.WorkloadIdentityPools.Providers.
		Patch(resource, provider).
		UpdateMask(updateMask).
		Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.waitOperation(ctx, op.Name)
}

// UndeleteWorkloadIdentityProvider restores a soft-deleted provider.
func (c *Client) UndeleteWorkloadIdentityProvider(ctx context.Context, resource string) error {
	op, err := c.iamService.Projects.Locations.WorkloadIdentityPools.Providers.Undelete(
		resource, &iam.UndeleteWorkloadIdentityPoolProviderRequest{},
	).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.waitOperation(ctx, op.Name)
}

// ============================================================================
// Service Accounts
// ============================================================================

// CreateServiceAccount creates a Google Service Account.
func (c *Client) CreateServiceAccount(ctx context.Context, accountID string, sa *iam.ServiceAccount) (*iam.ServiceAccount, error) {
	return c.iamService.Projects.ServiceAccounts.Create(
		fmt.Sprintf("projects/%s", c.ProjectID),
		&iam.CreateServiceAccountRequest{AccountId: accountID, ServiceAccount: sa},
	).Context(ctx).Do()
}

// DeleteServiceAccount deletes a Google Service Account by resource name.
func (c *Client) DeleteServiceAccount(ctx context.Context, resource string) error {
	_, err := c.iamService.Projects.ServiceAccounts.Delete(resource).Context(ctx).Do()
	return err
}

// conditionalPolicyVersion is the IAM policy version that carries role
// binding conditions. Reads must request it so conditional bindings come back
// intact; writes must declare it so they are preserved.
const conditionalPolicyVersion = 3

// GetServiceAccountIAMPolicy retrieves the IAM policy for a service account
// at version 3, so conditional role bindings are returned unmodified and can
// round-trip through a read-modify-write. The returned etag guards the write.
func (c *Client) GetServiceAccountIAMPolicy(ctx context.Context, resource string) (*iam.Policy, error) {
	return c.iamService.Projects.ServiceAccounts.GetIamPolicy(resource).
		OptionsRequestedPolicyVersion(conditionalPolicyVersion).Context(ctx).Do()
}

// SetServiceAccountIAMPolicy sets the IAM policy for a service account. The
// policy is written at version 3 so conditional bindings read through
// GetServiceAccountIAMPolicy are preserved; the policy's etag, carried from
// the read, makes a concurrent modification fail instead of being lost.
func (c *Client) SetServiceAccountIAMPolicy(ctx context.Context, resource string, policy *iam.Policy) error {
	policy.Version = conditionalPolicyVersion
	_, err := c.iamService.Projects.ServiceAccounts.SetIamPolicy(
		resource, &iam.SetIamPolicyRequest{Policy: policy},
	).Context(ctx).Do()
	return err
}

// ============================================================================
// Compound IAM Operations
// ============================================================================

// ProjectRoleGrant is one member and the project roles it should hold. Applying
// a batch of grants uses a single read-modify-write of the project IAM policy,
// so one `iam create` or `iam destroy` costs one policy update instead of one
// per service account; fewer updates means fewer ETag conflicts when several
// clusters are provisioned into the same project concurrently.
type ProjectRoleGrant struct {
	Member string
	Roles  []string
}

// AddProjectRoleGrants adds every grant in one project IAM policy update.
// Returns the roles that were actually added, keyed by member.
func (c *Client) AddProjectRoleGrants(ctx context.Context, grants []ProjectRoleGrant) (map[string][]string, error) {
	added := make(map[string][]string, len(grants))
	if len(grants) == 0 {
		return added, nil
	}

	policy, err := c.GetProjectIAMPolicy(ctx)
	if err != nil {
		return nil, fmt.Errorf("getting project IAM policy: %w", err)
	}

	changed := false
	for _, grant := range grants {
		for _, role := range grant.Roles {
			if AddProjectPolicyMember(policy, role, grant.Member) {
				added[grant.Member] = append(added[grant.Member], role)
				changed = true
			}
		}
	}

	if !changed {
		return added, nil
	}
	if err := c.SetProjectIAMPolicy(ctx, policy); err != nil {
		return nil, fmt.Errorf("setting project IAM policy: %w", err)
	}
	return added, nil
}

// RemoveProjectRoleGrants removes every grant in one project IAM policy update.
// Returns the roles that were actually removed, keyed by member.
func (c *Client) RemoveProjectRoleGrants(ctx context.Context, grants []ProjectRoleGrant) (map[string][]string, error) {
	removed := make(map[string][]string, len(grants))
	if len(grants) == 0 {
		return removed, nil
	}

	policy, err := c.GetProjectIAMPolicy(ctx)
	if err != nil {
		return nil, fmt.Errorf("getting project IAM policy: %w", err)
	}

	changed := false
	for _, grant := range grants {
		for _, role := range grant.Roles {
			if RemoveProjectPolicyMember(policy, role, grant.Member) {
				removed[grant.Member] = append(removed[grant.Member], role)
				changed = true
			}
		}
	}

	if !changed {
		return removed, nil
	}
	if err := c.SetProjectIAMPolicy(ctx, policy); err != nil {
		return nil, fmt.Errorf("setting project IAM policy: %w", err)
	}
	return removed, nil
}

// AddProjectIAMRoles adds a member to one or more role bindings in the project IAM policy.
// It performs get-modify-set atomically. Returns the list of roles that were actually added
// (excludes roles the member already had).
func (c *Client) AddProjectIAMRoles(ctx context.Context, member string, roles []string) ([]string, error) {
	added, err := c.AddProjectRoleGrants(ctx, []ProjectRoleGrant{{Member: member, Roles: roles}})
	if err != nil {
		return nil, err
	}
	return added[member], nil
}

// RemoveProjectIAMRoles removes a member from one or more role bindings in the project IAM policy.
// It performs get-modify-set atomically. Returns the list of roles that were actually removed
// (excludes roles the member didn't have).
func (c *Client) RemoveProjectIAMRoles(ctx context.Context, member string, roles []string) ([]string, error) {
	removed, err := c.RemoveProjectRoleGrants(ctx, []ProjectRoleGrant{{Member: member, Roles: roles}})
	if err != nil {
		return nil, err
	}
	return removed[member], nil
}

// AddServiceAccountIAMRoles adds a member to one or more role bindings on a service account.
// It performs get-modify-set atomically. Returns the list of roles that were actually added.
func (c *Client) AddServiceAccountIAMRoles(ctx context.Context, resource, member string, roles []string) ([]string, error) {
	policy, err := c.GetServiceAccountIAMPolicy(ctx, resource)
	if err != nil {
		return nil, fmt.Errorf("getting service account IAM policy: %w", err)
	}

	var added []string
	for _, role := range roles {
		if AddServiceAccountPolicyMember(policy, role, member) {
			added = append(added, role)
		}
	}

	if len(added) > 0 {
		if err := c.SetServiceAccountIAMPolicy(ctx, resource, policy); err != nil {
			return nil, fmt.Errorf("setting service account IAM policy: %w", err)
		}
	}
	return added, nil
}

// ============================================================================
// Policy Helpers
// ============================================================================

// AddProjectPolicyMember adds a member to a role binding in a CRM project policy.
// Returns true if the member was added, false if it already existed.
func AddProjectPolicyMember(policy *cloudresourcemanager.Policy, role, member string) bool {
	for _, binding := range policy.Bindings {
		if binding.Role == role {
			for _, existing := range binding.Members {
				if existing == member {
					return false
				}
			}
			binding.Members = append(binding.Members, member)
			return true
		}
	}
	policy.Bindings = append(policy.Bindings, &cloudresourcemanager.Binding{
		Role:    role,
		Members: []string{member},
	})
	return true
}

// RemoveProjectPolicyMember removes a member from a role binding in a CRM project policy.
// Returns true if the member was removed, false if it was not found.
func RemoveProjectPolicyMember(policy *cloudresourcemanager.Policy, role, member string) bool {
	for i, binding := range policy.Bindings {
		if binding.Role != role {
			continue
		}
		for j, existing := range binding.Members {
			if existing != member {
				continue
			}
			binding.Members = append(binding.Members[:j], binding.Members[j+1:]...)
			// A binding with no members is rejected by the Resource Manager API.
			// Drop it in the same mutation so the follow-up SetIamPolicy succeeds.
			if len(binding.Members) == 0 {
				policy.Bindings = append(policy.Bindings[:i], policy.Bindings[i+1:]...)
			}
			return true
		}
	}
	return false
}

// AddServiceAccountPolicyMember adds a member to a role binding in an IAM service account policy.
// Returns true if the member was added, false if it already existed.
func AddServiceAccountPolicyMember(policy *iam.Policy, role, member string) bool {
	for _, binding := range policy.Bindings {
		// Only an unconditional binding grants the role outright. Joining a
		// conditional binding would make the grant depend on someone else's
		// condition and alter what that binding means.
		if binding.Role == role && !serviceAccountBindingConditional(binding) {
			for _, existing := range binding.Members {
				if existing == member {
					return false
				}
			}
			binding.Members = append(binding.Members, member)
			return true
		}
	}
	policy.Bindings = append(policy.Bindings, &iam.Binding{
		Role:    role,
		Members: []string{member},
	})
	return true
}

// serviceAccountBindingConditional reports whether a binding grants its role
// only under a condition.
func serviceAccountBindingConditional(binding *iam.Binding) bool {
	return binding.Condition != nil && binding.Condition.Expression != ""
}

// ============================================================================
// Operations
// ============================================================================

func (c *Client) waitOperation(ctx context.Context, opName string) error {
	deadline := time.Now().Add(operationTimeout)
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("operation canceled: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("operation timed out: %s", opName)
		}
		op, err := c.iamService.Projects.Locations.WorkloadIdentityPools.Operations.Get(opName).Context(ctx).Do()
		if err != nil {
			return err
		}
		if op.Done {
			if op.Error != nil {
				return fmt.Errorf("operation error: %v", op.Error)
			}
			return nil
		}
		select {
		case <-time.After(operationPollInterval):
		case <-ctx.Done():
			return fmt.Errorf("operation canceled during polling: %w", ctx.Err())
		}
	}
}
