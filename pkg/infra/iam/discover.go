package iam

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	cloudresourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/googleapi"
	iamv1 "google.golang.org/api/iam/v1"
)

// workerActAsRole is the fixed role the planner grants component accounts
// on the exact worker service account.
const workerActAsRole = "roles/iam.serviceAccountUser"

// discoverClient is the read seam of teardown discovery: everything the
// namespace closure needs, nothing else. *gcpiam.Client is the only
// production implementation.
type discoverClient interface {
	GetProjectNumber(ctx context.Context) (int64, error)
	GetDefaultComputeServiceAccount(ctx context.Context) (string, error)
	ListProjectRoles(ctx context.Context) ([]*iamv1.Role, error)
	ListServiceAccounts(ctx context.Context) ([]*iamv1.ServiceAccount, error)
	ListWorkloadIdentityPools(ctx context.Context) ([]*iamv1.WorkloadIdentityPool, error)
	ListWorkloadIdentityProviders(ctx context.Context, poolResource string) ([]*iamv1.WorkloadIdentityPoolProvider, error)
	GetProjectIAMPolicy(ctx context.Context) (*cloudresourcemanager.Policy, error)
	GetServiceAccountIAMPolicy(ctx context.Context, resource string) (*iamv1.Policy, error)
}

// PoolTeardown is one discovered workload identity pool and its providers.
type PoolTeardown struct {
	// ID is the pool identifier.
	ID string `json:"id"`
	// Providers are the provider identifiers under the pool.
	Providers []string `json:"providers"`
}

// BindingTeardown is one project-scoped binding on an installation role,
// removed wholesale with the role.
type BindingTeardown struct {
	// Role is the full role resource name.
	Role string `json:"role"`
	// Members are the bound principals.
	Members []string `json:"members"`
}

// UnconfirmedResource is a resource whose identifier resembles the
// installation's namespace but whose recorded identity does not confirm
// ownership. It is reported for manual inspection and never removed.
type UnconfirmedResource struct {
	// Kind is the resource kind (service account, workload identity pool).
	Kind string `json:"kind"`
	// ID is the resource identifier.
	ID string `json:"id"`
	// Detail explains why ownership could not be confirmed.
	Detail string `json:"detail"`
}

// SharedAccountGrant is this installation's members on one shared account's
// actAs binding.
type SharedAccountGrant struct {
	// ServiceAccount is the shared account email.
	ServiceAccount string `json:"serviceAccount"`
	// Members are this installation's members holding actAs on it.
	Members []string `json:"members"`
}

// TeardownManifest is the complete found set of one installation's IAM in
// the project: everything the namespace closure identifies, before any
// removal. It is the confirmation document — the customer sees exactly
// this list and confirms before anything is deleted.
type TeardownManifest struct {
	// ProjectID is the customer project.
	ProjectID string `json:"projectId"`
	// ProjectNumber is the customer project number.
	ProjectNumber string `json:"projectNumber"`
	// InfraID is the installation identifier.
	InfraID string `json:"infraId"`
	// WorkerServiceAccount is the exact default Compute worker account; it
	// is never deleted, only stripped of this installation's members.
	WorkerServiceAccount string `json:"workerServiceAccount"`
	// Roles are the installation's live custom-role IDs.
	Roles []string `json:"customRoles"`
	// TombstonedRoles are the installation's soft-deleted custom-role IDs;
	// already deleted, listed for visibility only.
	TombstonedRoles []string `json:"tombstonedCustomRoles,omitempty"`
	// ServiceAccounts are the installation's component account emails.
	ServiceAccounts []string `json:"serviceAccounts"`
	// Pools are the installation's workload identity pools and providers.
	Pools []PoolTeardown `json:"workloadIdentityPools"`
	// TombstonedPools are the installation's soft-deleted workload
	// identity pool IDs; already deleted, listed for visibility only —
	// the reserved name blocks reusing the infra ID until Google purges it.
	TombstonedPools []string `json:"tombstonedWorkloadIdentityPools,omitempty"`
	// ProjectBindings are the project-policy bindings held by the
	// installation's roles; they are removed with the roles.
	ProjectBindings []BindingTeardown `json:"projectBindings"`
	// WorkerGrantMembers are this installation's members on the shared
	// worker service account's actAs binding; siblings' members stay.
	WorkerGrantMembers []string `json:"workerGrantMembers"`
	// DefaultComputeServiceAccount is the project's current Compute Engine
	// default account when it is not WorkerServiceAccount, including a
	// cross-project default. A component account equal to it is never
	// deleted (see KeptAccounts).
	DefaultComputeServiceAccount string `json:"defaultComputeServiceAccount,omitempty"`
	// SharedAccountGrants are this installation's unconditional actAs
	// members on shared accounts other than WorkerServiceAccount: the
	// project's current Compute Engine default and, from a best-effort scan,
	// any former default the grant was applied to before the project default
	// changed. The accounts are never deleted; siblings' members stay.
	SharedAccountGrants []SharedAccountGrant `json:"sharedAccountGrants,omitempty"`
	// UnreadableGrantTargets are known grant targets — the project's current
	// Compute Engine default — whose IAM policy could not be read. This
	// installation's grants there are unknown, so teardown keeps the
	// component accounts: deleting them would leave those grants where a
	// rerun cannot find them. Unreadable unrelated accounts from the
	// best-effort former-default scan are only reported as unconfirmed.
	UnreadableGrantTargets []string `json:"unreadableGrantTargets,omitempty"`
	// DefaultComputeUnknown records that the project's Compute Engine
	// default could not be read. Any component account may be the default,
	// which teardown must never delete, so every component account is kept
	// while the cleanup that does not depend on the default proceeds.
	DefaultComputeUnknown bool `json:"defaultComputeUnknown,omitempty"`
	// Unconfirmed are resources whose names resemble this installation's
	// namespace but whose recorded identity does not prove ownership; they
	// are reported for manual inspection and never removed.
	Unconfirmed []UnconfirmedResource `json:"unconfirmed,omitempty"`
}

// Empty reports whether the manifest found nothing to remove.
func (m *TeardownManifest) Empty() bool {
	return len(m.Roles) == 0 && len(m.TombstonedRoles) == 0 &&
		len(m.ServiceAccounts) == 0 && len(m.Pools) == 0 &&
		len(m.TombstonedPools) == 0 &&
		len(m.ProjectBindings) == 0 && len(m.WorkerGrantMembers) == 0 &&
		len(m.SharedAccountGrants) == 0
}

// DiscoverTeardown finds every IAM resource attributable to one
// installation in the project, from the infra ID alone. Destroy is
// CR-less by design: the control plane needs this IAM to tear down its own
// resources, so the cluster (and its CR) is always gone by the time
// teardown runs. The installation's namespace is the closure:
//
//   - custom roles whose ID embeds the hex-encoded infra ID,
//   - service accounts and pools carrying the installation's ownership
//     stamp in their description,
//   - project-policy bindings on those roles,
//   - this installation's members on the shared worker account and on any
//     other project account's actAs binding (the project's Compute Engine
//     default, current or former).
//
// Ownership of accounts, pools and providers is proven by the description
// stamp the CLI writes at create time, not by the resource name: names
// alone cannot prove it, because infra IDs share the alphabet of their
// derived names and one infra ID can be a hyphen-prefix of another ("abc"
// vs "abc-def") — "abc-def-cloud-controller" is a valid name for either
// installation. A resource whose name resembles the namespace but carries
// no matching stamp is reported as unconfirmed for manual inspection and
// never removed. Custom roles are the exception: their IDs embed the
// hex-encoded infra ID, and hex encodings are self-delimiting (the
// encoding of a prefix ID is always followed by a hex digit inside a
// longer one), so the name match is unambiguous there.
func DiscoverTeardown(ctx context.Context, cloud discoverClient, projectID, infraID string) (*TeardownManifest, error) {
	projectNumber, err := cloud.GetProjectNumber(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading project number: %w", err)
	}
	manifest := &TeardownManifest{
		ProjectID:            projectID,
		ProjectNumber:        fmt.Sprintf("%d", projectNumber),
		InfraID:              infraID,
		WorkerServiceAccount: fmt.Sprintf("%d-compute@developer.gserviceaccount.com", projectNumber),
	}

	roles, err := cloud.ListProjectRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing project custom roles: %w", err)
	}
	for _, role := range roles {
		id := roleID(role.Name)
		if !containsBounded(id, hexEncodeInfraID(infraID), isHexDigit) {
			continue
		}
		if role.Deleted {
			manifest.TombstonedRoles = append(manifest.TombstonedRoles, id)
		} else {
			manifest.Roles = append(manifest.Roles, id)
		}
	}

	accounts, err := cloud.ListServiceAccounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing project service accounts: %w", err)
	}
	roleSet := make(map[string]bool, len(manifest.Roles))
	for _, id := range manifest.Roles {
		roleSet[id] = true
	}
	accountSet := map[string]bool{}
	for _, account := range accounts {
		local := account.Email
		if at := strings.IndexByte(account.Email, '@'); at > 0 {
			local = account.Email[:at]
		}
		stamped := stampedInstallation(account.Description, accountOwnershipStamp)
		switch {
		case stamped == infraID:
			// The create-time stamp is the ownership proof.
			manifest.ServiceAccounts = append(manifest.ServiceAccounts, account.Email)
			accountSet[account.Email] = true
		case containsBounded(local, infraID, isAlnum):
			manifest.Unconfirmed = append(manifest.Unconfirmed, unconfirmedFinding("service account", account.Email, stamped))
		}
	}

	pools, err := cloud.ListWorkloadIdentityPools(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing workload identity pools: %w", err)
	}
	for _, pool := range pools {
		poolID := resourceID(pool.Name)
		stamped := stampedInstallation(pool.Description, clusterOwnershipStamp)
		if pool.State == "DELETED" {
			// A soft-deleted pool is already gone and takes its providers
			// with it; its name stays reserved. List it for visibility so
			// the operator knows the infra ID cannot be reused yet.
			if stamped == infraID {
				manifest.TombstonedPools = append(manifest.TombstonedPools, poolID)
			}
			continue
		}
		if stamped != infraID {
			if containsBounded(poolID, infraID, isAlnum) {
				manifest.Unconfirmed = append(manifest.Unconfirmed, unconfirmedFinding("workload identity pool", poolID, stamped))
			}
			continue
		}
		teardown := PoolTeardown{ID: poolID}
		providers, err := cloud.ListWorkloadIdentityProviders(ctx, pool.Name)
		if err != nil {
			return nil, fmt.Errorf("listing providers under pool %s: %w", teardown.ID, err)
		}
		for _, provider := range providers {
			if provider.State != "DELETED" {
				teardown.Providers = append(teardown.Providers, resourceID(provider.Name))
			}
		}
		sort.Strings(teardown.Providers)
		manifest.Pools = append(manifest.Pools, teardown)
	}

	policy, err := cloud.GetProjectIAMPolicy(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading project IAM policy: %w", err)
	}
	for _, binding := range policy.Bindings {
		if !roleSet[roleID(binding.Role)] {
			continue
		}
		manifest.ProjectBindings = append(manifest.ProjectBindings, BindingTeardown{
			Role:    binding.Role,
			Members: append([]string{}, binding.Members...),
		})
	}

	// This installation's grants are recognized only through its component
	// accounts. When none are left — a retry after a previous run deleted
	// them — no binding can match, so the worker, project-default and
	// shared-account reads are skipped: a failure there could not affect
	// the cleanup that remains.
	if len(accountSet) > 0 {
		if err := discoverGrants(ctx, cloud, manifest, accounts, accountSet); err != nil {
			return nil, err
		}
	}

	sort.Strings(manifest.Roles)
	sort.Strings(manifest.TombstonedRoles)
	sort.Strings(manifest.TombstonedPools)
	sort.Strings(manifest.ServiceAccounts)
	sort.Strings(manifest.WorkerGrantMembers)
	sort.Slice(manifest.Unconfirmed, func(i, j int) bool {
		if manifest.Unconfirmed[i].Kind != manifest.Unconfirmed[j].Kind {
			return manifest.Unconfirmed[i].Kind < manifest.Unconfirmed[j].Kind
		}
		return manifest.Unconfirmed[i].ID < manifest.Unconfirmed[j].ID
	})
	return manifest, nil
}

// Ownership stamps the CLI writes into resource descriptions at create
// time. They are the proof of installation ownership discovery relies on:
// names alone cannot prove it, because infra IDs share the alphabet of
// their derived names and one infra ID can be a hyphen-prefix of another.
var (
	// accountOwnershipStamp matches component service-account descriptions.
	accountOwnershipStamp = regexp.MustCompile(`^OpenShift Hosted Control Plane installation ([a-z0-9-]+) component `)
	// clusterOwnershipStamp matches pool and provider descriptions.
	clusterOwnershipStamp = regexp.MustCompile(`^(?:Workload Identity Pool|OIDC Provider) for HyperShift cluster ([a-z0-9-]+)$`)
)

// stampedInstallation returns the installation identifier recorded in a
// resource description, or "" when the description carries no stamp.
func stampedInstallation(description string, stamp *regexp.Regexp) string {
	match := stamp.FindStringSubmatch(description)
	if len(match) != 2 {
		return ""
	}
	return match[1]
}

// unconfirmedFinding describes a resource whose identifier resembles this
// installation's namespace but whose recorded identity does not prove
// ownership: either it carries no stamp at all, or it is stamped for a
// different installation. Either way it is never removed by teardown.
func unconfirmedFinding(kind, id, stamped string) UnconfirmedResource {
	detail := "carries no installation ownership stamp"
	if stamped != "" {
		detail = fmt.Sprintf("is stamped for installation %s", stamped)
	}
	return UnconfirmedResource{Kind: kind, ID: id, Detail: detail}
}

// containsBounded reports whether identifier contains the marker as a
// whole segment: at least one occurrence must be preceded and followed by
// a character outside the delimiter class (or the identifier's boundary).
// It proves resemblance, never ownership — a hyphen inside infra IDs means
// one installation's ID can be a segment of another's resource names
// ("abc" vs "abc-def-..."), which is why selection relies on ownership
// stamps and this matcher only gates the unconfirmed report (and the
// self-delimiting hex-encoded custom-role IDs).
func containsBounded(identifier, marker string, isDelimiter func(byte) bool) bool {
	if marker == "" {
		return false
	}
	for at := 0; at+len(marker) <= len(identifier); at++ {
		if identifier[at:at+len(marker)] != marker {
			continue
		}
		before := at == 0 || !isDelimiter(identifier[at-1])
		after := at+len(marker) == len(identifier) || !isDelimiter(identifier[at+len(marker)])
		if before && after {
			return true
		}
	}
	return false
}

// isAlnum reports whether the byte is a lowercase identifier character.
func isAlnum(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') }

// isHexDigit reports whether the byte is a hexadecimal digit.
func isHexDigit(b byte) bool { return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') }

// resourceID extracts the final path segment of a full resource name.
func resourceID(name string) string {
	if at := strings.LastIndexByte(name, '/'); at >= 0 {
		return name[at+1:]
	}
	return name
}

// hexEncodeInfraID renders the infra ID as hexadecimal bytes, matching the
// planner's role-identifier encoding.
func hexEncodeInfraID(infraID string) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 0, len(infraID)*2)
	for i := 0; i < len(infraID); i++ {
		out = append(out, hexDigits[infraID[i]>>4], hexDigits[infraID[i]&0x0f])
	}
	return string(out)
}

// discoverGrants finds this installation's actAs members on the shared
// accounts it may have granted. Two known grant targets gate the teardown:
// the standard worker account (an unreadable policy stops discovery before
// anything is removed) and the project's current Compute Engine default
// (an unreadable default, or default policy, keeps every component account
// while the rest of the teardown proceeds). A best-effort scan of the other
// listed project accounts then picks up grants left on a former default
// after the project default changed; a read failure there is only reported.
func discoverGrants(ctx context.Context, cloud discoverClient, manifest *TeardownManifest, accounts []*iamv1.ServiceAccount, accountSet map[string]bool) error {
	projectID := manifest.ProjectID
	// The shared worker account: strip only this installation's members.
	// Sibling installations' members are untouched. The account may already
	// be gone (Compute API never enabled, or the project default replaced);
	// its grants vanished with it.
	members, err := readActAsMembers(ctx, cloud, projectID, manifest.WorkerServiceAccount, accountSet)
	if err != nil {
		return fmt.Errorf("reading worker service-account IAM policy: %w", err)
	}
	manifest.WorkerGrantMembers = members

	// The project's current Compute Engine default, which NodePool VMs boot
	// with and the worker grants are also applied to when it differs.
	// A project that reports no default at all has nothing to keep or strip
	// there: no component account can be the default.
	var defaultCompute string
	err = withReadRetry(ctx, func() error {
		var err error
		defaultCompute, err = cloud.GetDefaultComputeServiceAccount(ctx)
		return err
	})
	if errors.Is(err, gcpiam.ErrNoDefaultServiceAccount) {
		defaultCompute, err = "", nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		// A cancelled run is not an unreadable default.
		return ctxErr
	}
	if err != nil {
		manifest.DefaultComputeUnknown = true
		manifest.Unconfirmed = append(manifest.Unconfirmed, UnconfirmedResource{
			Kind:   "defaultComputeServiceAccount",
			ID:     "unknown",
			Detail: fmt.Sprintf("could not read the project's default Compute Engine service account (%v); the installation's service accounts are kept because any of them may be the default — grant compute.projects.get (for example roles/compute.viewer), enable the Compute Engine API if it is disabled, and re-run", err),
		})
		defaultCompute = ""
	}
	switch {
	case defaultCompute == "" || defaultCompute == manifest.WorkerServiceAccount:
	case !plan.ServiceAccountInProject(defaultCompute, projectID, manifest.ProjectNumber):
		// iam create refuses cross-project defaults, so no installation
		// grant was ever written there; it is reported, not inspected.
		manifest.DefaultComputeServiceAccount = defaultCompute
		manifest.Unconfirmed = append(manifest.Unconfirmed, UnconfirmedResource{
			Kind:   "defaultComputeServiceAccount",
			ID:     defaultCompute,
			Detail: "the project's default Compute Engine service account belongs to another project; iam create never grants on cross-project defaults, so it is not inspected",
		})
	default:
		manifest.DefaultComputeServiceAccount = defaultCompute
		members, err := readActAsMembers(ctx, cloud, projectID, defaultCompute, accountSet)
		if err != nil {
			manifest.UnreadableGrantTargets = append(manifest.UnreadableGrantTargets, defaultCompute)
			manifest.Unconfirmed = append(manifest.Unconfirmed, UnconfirmedResource{
				Kind:   "defaultComputeServiceAccount",
				ID:     defaultCompute,
				Detail: fmt.Sprintf("could not read the project default's IAM policy (%v); the installation's service accounts are kept until it can be read and re-run, or remove this installation's actAs members from it manually", err),
			})
		} else if len(members) > 0 {
			manifest.SharedAccountGrants = append(manifest.SharedAccountGrants, SharedAccountGrant{ServiceAccount: defaultCompute, Members: members})
		}
	}

	// Best-effort scan for grants left on a former project default. Any
	// in-project account can have been the default — including another
	// installation's component account — so every listed account is read
	// except this installation's own (deleted below, taking their policies
	// with them), the worker account and the current default (both handled
	// above). Only this installation's members are ever stripped.
	var emails []string
	for _, account := range accounts {
		if accountSet[account.Email] || account.Email == manifest.WorkerServiceAccount || account.Email == manifest.DefaultComputeServiceAccount {
			continue
		}
		emails = append(emails, account.Email)
	}
	sort.Strings(emails)
	for _, email := range emails {
		members, err := readActAsMembers(ctx, cloud, projectID, email, accountSet)
		if err != nil {
			manifest.Unconfirmed = append(manifest.Unconfirmed, UnconfirmedResource{
				Kind:   "serviceAccountPolicy",
				ID:     email,
				Detail: fmt.Sprintf("could not read the account's IAM policy (%v); if it was a former project default, this installation may hold an actAs grant there — remove it manually (once this teardown deletes the component account the grant names, it grants nothing unless that account is undeleted)", err),
			})
			continue
		}
		if len(members) > 0 {
			manifest.SharedAccountGrants = append(manifest.SharedAccountGrants, SharedAccountGrant{ServiceAccount: email, Members: members})
		}
	}
	return nil
}

// Short retry for best-effort policy reads: a transient error on one of many
// accounts should not turn into an unconfirmed finding, but the long IAM
// propagation retry would make a large scan crawl.
const (
	policyReadAttempts = 3
	policyReadBackoff  = 500 * time.Millisecond
)

// readActAsMembers is installationActAsMembers with a short retry on
// transient errors (rate limiting and server errors).
func readActAsMembers(ctx context.Context, cloud discoverClient, projectID, account string, accountSet map[string]bool) ([]string, error) {
	var members []string
	err := withReadRetry(ctx, func() error {
		var err error
		members, err = installationActAsMembers(ctx, cloud, projectID, account, accountSet)
		return err
	})
	return members, err
}

// withReadRetry runs a read, retrying it briefly on transient errors. It
// gives up after policyReadAttempts, on a non-transient error, or when the
// context ends.
func withReadRetry(ctx context.Context, read func() error) error {
	backoff := policyReadBackoff
	for attempt := 1; ; attempt++ {
		err := read()
		if err == nil || attempt == policyReadAttempts || !isTransientReadError(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
	}
}

// isTransientReadError reports rate limiting and server errors.
func isTransientReadError(err error) bool {
	var apiErr *googleapi.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.Code == 429 || apiErr.Code >= 500
}

// installationActAsMembers returns this installation's members — the
// discovered component accounts — on an account's unconditional actAs
// bindings, sorted. iam create only writes unconditional grants, so a
// conditional binding naming a component account was granted by someone
// else and is left alone. Sibling installations' members are out of scope.
// The account may already be gone (Compute API never enabled, or the
// project default replaced); its grants vanished with it.
func installationActAsMembers(ctx context.Context, cloud discoverClient, projectID, account string, accountSet map[string]bool) ([]string, error) {
	policy, err := cloud.GetServiceAccountIAMPolicy(ctx, fmt.Sprintf("projects/%s/serviceAccounts/%s", projectID, account))
	if err != nil {
		if isNotFoundError(err) {
			return nil, nil
		}
		return nil, err
	}
	if policy == nil {
		return nil, nil
	}
	var members []string
	for _, binding := range policy.Bindings {
		if binding.Role != workerActAsRole || iamBindingConditional(binding) {
			continue
		}
		for _, member := range binding.Members {
			if accountSet[strings.TrimPrefix(member, "serviceAccount:")] {
				members = append(members, member)
			}
		}
	}
	sort.Strings(members)
	return members, nil
}
