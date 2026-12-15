package iam

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	cloudresourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/googleapi"
	iamv1 "google.golang.org/api/iam/v1"
)

// fakeDiscoverCloud is the discovery read seam fake.
type fakeDiscoverCloud struct {
	projectNumber   int64
	roles           []*iamv1.Role
	accounts        []*iamv1.ServiceAccount
	pools           []*iamv1.WorkloadIdentityPool
	providers       map[string][]*iamv1.WorkloadIdentityPoolProvider
	projectPolicy   *cloudresourcemanager.Policy
	accountPolicies map[string]*iamv1.Policy
	// defaultCompute overrides the project's Compute Engine default account;
	// empty serves the standard PROJECT_NUMBER-compute account.
	defaultCompute    string
	defaultComputeErr error
	// accountPolicyErrs fails reads of specific account IAM policies.
	accountPolicyErrs map[string]error
	// transientPolicyErrs fails the next N reads of a policy with
	// transientCode (503 when unset).
	transientPolicyErrs map[string]int
	transientCode       int
	// transientDefaultErrs fails the next N default lookups with a 503.
	transientDefaultErrs int
	// defaultComputeHook runs at the start of each default lookup.
	defaultComputeHook func()
	// policyReads counts policy reads per resource.
	policyReads map[string]int
}

func (f *fakeDiscoverCloud) GetProjectNumber(context.Context) (int64, error) {
	return f.projectNumber, nil
}

func (f *fakeDiscoverCloud) GetDefaultComputeServiceAccount(ctx context.Context) (string, error) {
	if f.defaultComputeHook != nil {
		f.defaultComputeHook()
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	if f.transientDefaultErrs > 0 {
		f.transientDefaultErrs--
		return "", &googleapi.Error{Code: 503, Message: "backend unavailable"}
	}
	if f.defaultComputeErr != nil {
		return "", f.defaultComputeErr
	}
	if f.defaultCompute != "" {
		return f.defaultCompute, nil
	}
	return fmt.Sprintf("%d-compute@developer.gserviceaccount.com", f.projectNumber), nil
}

func (f *fakeDiscoverCloud) ListProjectRoles(context.Context) ([]*iamv1.Role, error) {
	return f.roles, nil
}

func (f *fakeDiscoverCloud) ListServiceAccounts(context.Context) ([]*iamv1.ServiceAccount, error) {
	return f.accounts, nil
}

func (f *fakeDiscoverCloud) ListWorkloadIdentityPools(context.Context) ([]*iamv1.WorkloadIdentityPool, error) {
	return f.pools, nil
}

func (f *fakeDiscoverCloud) ListWorkloadIdentityProviders(_ context.Context, poolResource string) ([]*iamv1.WorkloadIdentityPoolProvider, error) {
	return f.providers[poolResource], nil
}

func (f *fakeDiscoverCloud) GetProjectIAMPolicy(context.Context) (*cloudresourcemanager.Policy, error) {
	return f.projectPolicy, nil
}

func (f *fakeDiscoverCloud) GetServiceAccountIAMPolicy(_ context.Context, resource string) (*iamv1.Policy, error) {
	if f.policyReads == nil {
		f.policyReads = map[string]int{}
	}
	f.policyReads[resource]++
	if f.transientPolicyErrs[resource] > 0 {
		f.transientPolicyErrs[resource]--
		code := f.transientCode
		if code == 0 {
			code = 503
		}
		return nil, &googleapi.Error{Code: code, Message: "transient"}
	}
	if err, found := f.accountPolicyErrs[resource]; found {
		return nil, err
	}
	return copyIAMPolicy(f.accountPolicies[resource]), nil
}

// copyIAMPolicy deep-copies a policy, as a real API read returns a fresh
// object: in-place edits by the caller must not reach the stored policy
// unless they are written back.
func copyIAMPolicy(policy *iamv1.Policy) *iamv1.Policy {
	if policy == nil {
		return nil
	}
	data, err := json.Marshal(policy)
	if err != nil {
		panic(err)
	}
	out := &iamv1.Policy{}
	if err := json.Unmarshal(data, out); err != nil {
		panic(err)
	}
	return out
}

// discoverCloudFromRender builds the discovery cloud holding exactly one
// installation's rendered resources, a sibling installation's worker grant,
// and a prefix-collision installation's resources.
func discoverCloudFromRender(t *testing.T, rendered *plan.Plan, projectID string) *fakeDiscoverCloud {
	t.Helper()
	cloud := &fakeDiscoverCloud{
		projectNumber:   123456789,
		providers:       map[string][]*iamv1.WorkloadIdentityPoolProvider{},
		projectPolicy:   &cloudresourcemanager.Policy{},
		accountPolicies: map[string]*iamv1.Policy{},
	}
	for _, role := range rendered.CustomRoles {
		cloud.roles = append(cloud.roles, &iamv1.Role{
			Name:                fmt.Sprintf("projects/%s/roles/%s", projectID, role.ID),
			IncludedPermissions: role.Permissions,
			Etag:                "e",
		})
		cloud.projectPolicy.Bindings = append(cloud.projectPolicy.Bindings, &cloudresourcemanager.Binding{
			Role:    fmt.Sprintf("projects/%s/roles/%s", projectID, role.ID),
			Members: []string{"serviceAccount:" + rendered.ServiceAccounts[0].Email},
		})
	}
	cloud.roles = append(cloud.roles,
		// A soft-deleted role of this installation: listed, not torn down.
		&iamv1.Role{Name: fmt.Sprintf("projects/%s/roles/hcp_%s_gone", projectID, hexEncodeInfraID(rendered.InfraID)), Deleted: true},
		// A foreign role.
		&iamv1.Role{Name: fmt.Sprintf("projects/%s/roles/foreign_role", projectID)},
	)
	for _, account := range rendered.ServiceAccounts {
		cloud.accounts = append(cloud.accounts, &iamv1.ServiceAccount{
			Email:       account.Email,
			UniqueId:    "u-" + account.Email,
			Description: fmt.Sprintf("OpenShift Hosted Control Plane installation %s component %s", rendered.InfraID, account.Component),
		})
	}
	cloud.accounts = append(cloud.accounts,
		// The shared worker account: in the list, never a teardown target.
		&iamv1.ServiceAccount{Email: "123456789-compute@developer.gserviceaccount.com", UniqueId: "worker"},
		// A prefix-collision installation's account (infra "abcd").
		&iamv1.ServiceAccount{Email: "abcd-cloud-controller@" + projectID + ".iam.gserviceaccount.com", UniqueId: "sibling"},
	)
	poolName := fmt.Sprintf("projects/%s/locations/global/workloadIdentityPools/%s", projectID, rendered.WorkloadIdentityPool)
	cloud.pools = []*iamv1.WorkloadIdentityPool{
		{Name: poolName, State: "ACTIVE", Description: fmt.Sprintf("Workload Identity Pool for HyperShift cluster %s", rendered.InfraID)},
		// A prefix-collision installation's pool (infra "abcd").
		{Name: fmt.Sprintf("projects/%s/locations/global/workloadIdentityPools/abcd-wi-pool", projectID), State: "ACTIVE"},
	}
	cloud.providers[poolName] = []*iamv1.WorkloadIdentityPoolProvider{
		{Name: poolName + "/providers/" + rendered.WorkloadIdentityProvider.ID, State: "ACTIVE"},
		{Name: poolName + "/providers/retired", State: "DELETED"},
	}
	// The worker policy: this installation's accounts plus a sibling
	// installation's account hold actAs.
	workerResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", projectID, "123456789-compute@developer.gserviceaccount.com")
	workerMembers := []string{"serviceAccount:" + rendered.ServiceAccounts[0].Email, "serviceAccount:other-cloud-controller@" + projectID + ".iam.gserviceaccount.com"}
	cloud.accountPolicies[workerResource] = &iamv1.Policy{Bindings: []*iamv1.Binding{{
		Role:    workerActAsRole,
		Members: workerMembers,
	}}}
	return cloud
}

// TestDiscoverTeardown checks the namespace closure finds exactly one
// installation's resources: its roles (tombstones listed separately),
// accounts, pool and live providers, the project bindings on its roles, and
// only its own members on the shared worker account.
func TestDiscoverTeardown(t *testing.T) {
	_, _, rendered := verifyFixture(t)
	cloud := discoverCloudFromRender(t, rendered, "test-project")

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Empty() {
		t.Fatal("manifest is empty")
	}
	if manifest.ProjectNumber != "123456789" || manifest.WorkerServiceAccount != "123456789-compute@developer.gserviceaccount.com" {
		t.Fatalf("manifest header: %+v", manifest)
	}
	if len(manifest.Roles) != len(rendered.CustomRoles) {
		t.Fatalf("roles = %v, want the %d rendered roles", manifest.Roles, len(rendered.CustomRoles))
	}
	for _, role := range rendered.CustomRoles {
		found := false
		for _, id := range manifest.Roles {
			if id == role.ID {
				found = true
			}
		}
		if !found {
			t.Fatalf("role %s not discovered", role.ID)
		}
	}
	if len(manifest.TombstonedRoles) != 1 || manifest.TombstonedRoles[0] != "hcp_"+hexEncodeInfraID(rendered.InfraID)+"_gone" {
		t.Fatalf("tombstoned roles = %v", manifest.TombstonedRoles)
	}
	if len(manifest.ServiceAccounts) != len(rendered.ServiceAccounts) {
		t.Fatalf("accounts = %v, want the %d rendered accounts", manifest.ServiceAccounts, len(rendered.ServiceAccounts))
	}
	if len(manifest.Pools) != 1 || manifest.Pools[0].ID != rendered.WorkloadIdentityPool {
		t.Fatalf("pools = %+v", manifest.Pools)
	}
	if len(manifest.Pools[0].Providers) != 1 || manifest.Pools[0].Providers[0] != rendered.WorkloadIdentityProvider.ID {
		t.Fatalf("providers = %v", manifest.Pools[0].Providers)
	}
	if len(manifest.ProjectBindings) != len(rendered.CustomRoles) {
		t.Fatalf("project bindings = %+v", manifest.ProjectBindings)
	}
	// Only this installation's member on the shared worker account; the
	// sibling installation's member stays.
	if len(manifest.WorkerGrantMembers) != 1 || manifest.WorkerGrantMembers[0] != "serviceAccount:"+rendered.ServiceAccounts[0].Email {
		t.Fatalf("worker members = %v", manifest.WorkerGrantMembers)
	}
	// Everything selected carries the ownership stamp: no unconfirmed report.
	if len(manifest.Unconfirmed) != 0 {
		t.Fatalf("unconfirmed = %+v, want none", manifest.Unconfirmed)
	}
}

// TestDiscoverTeardownPrefixSafety checks an installation whose infra ID is
// a prefix of another's ("abc" vs "abcd") never matches the other's
// resources, and that the project domain never matches by infra ID.
func TestDiscoverTeardownPrefixSafety(t *testing.T) {
	_, _, rendered := verifyFixture(t)
	cloud := discoverCloudFromRender(t, rendered, "test-project")

	// Discover the prefix installation "ab": "abc" resources must not match
	// because the identifier continues with a hex or alphanumeric character.
	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", "ab")
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Empty() {
		t.Fatalf("prefix installation matched foreign resources: %+v", manifest)
	}
	if len(manifest.Unconfirmed) != 0 {
		t.Fatalf("prefix installation reported unconfirmed resources: %+v", manifest.Unconfirmed)
	}
}

// TestDiscoverTeardownHyphenSiblingSafety checks an installation whose infra
// ID is a hyphen-prefix of another's ("abc" vs "abc-def") never selects the
// sibling's resources: derived names are ambiguous ("abc-def-cloud-
// controller" is a valid name for either installation), so selection relies
// on the ownership stamp, and the sibling's resources are reported as
// unconfirmed instead of being torn down.
func TestDiscoverTeardownHyphenSiblingSafety(t *testing.T) {
	projectID := "test-project"
	siblingAccount := &iamv1.ServiceAccount{
		Email:       "abc-def-cloud-controller@" + projectID + ".iam.gserviceaccount.com",
		Description: "OpenShift Hosted Control Plane installation abc-def component cloud-controller",
	}
	unstampedAccount := &iamv1.ServiceAccount{
		Email: "abc-manual@" + projectID + ".iam.gserviceaccount.com",
	}
	siblingPool := &iamv1.WorkloadIdentityPool{
		Name:        fmt.Sprintf("projects/%s/locations/global/workloadIdentityPools/abc-def-wi-pool", projectID),
		State:       "ACTIVE",
		Description: "Workload Identity Pool for HyperShift cluster abc-def",
	}
	siblingPoolName := resourceID(siblingPool.Name)
	cloud := &fakeDiscoverCloud{
		projectNumber: 123456789,
		accounts:      []*iamv1.ServiceAccount{siblingAccount, unstampedAccount},
		pools:         []*iamv1.WorkloadIdentityPool{siblingPool},
		providers: map[string][]*iamv1.WorkloadIdentityPoolProvider{
			siblingPool.Name: {{Name: siblingPool.Name + "/providers/abc-def-wi-oidc", State: "ACTIVE"}},
		},
		projectPolicy: &cloudresourcemanager.Policy{},
		accountPolicies: map[string]*iamv1.Policy{
			fmt.Sprintf("projects/%s/serviceAccounts/123456789-compute@developer.gserviceaccount.com", projectID): {
				Bindings: []*iamv1.Binding{{
					Role:    workerActAsRole,
					Members: []string{"serviceAccount:" + siblingAccount.Email},
				}},
			},
		},
	}

	// Destroying "abc" must not select anything the sibling "abc-def" owns.
	manifest, err := DiscoverTeardown(t.Context(), cloud, projectID, "abc")
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Empty() {
		t.Fatalf("hyphen-prefix installation selected the sibling's resources: %+v", manifest)
	}
	if len(manifest.WorkerGrantMembers) != 0 {
		t.Fatalf("hyphen-prefix installation stripped the sibling's worker members: %v", manifest.WorkerGrantMembers)
	}
	// Both name-matched resources are reported as unconfirmed, with the
	// stamp identifying the real owner where one exists.
	if len(manifest.Unconfirmed) != 3 {
		t.Fatalf("unconfirmed = %+v, want the sibling account, the unstamped account and the sibling pool", manifest.Unconfirmed)
	}
	byID := map[string]UnconfirmedResource{}
	for _, resource := range manifest.Unconfirmed {
		byID[resource.ID] = resource
	}
	if finding := byID[siblingAccount.Email]; finding.Kind != "service account" || finding.Detail != "is stamped for installation abc-def" {
		t.Fatalf("sibling account finding = %+v", finding)
	}
	if finding := byID[unstampedAccount.Email]; finding.Kind != "service account" || finding.Detail != "carries no installation ownership stamp" {
		t.Fatalf("unstamped account finding = %+v", finding)
	}
	if finding := byID[siblingPoolName]; finding.Kind != "workload identity pool" || finding.Detail != "is stamped for installation abc-def" {
		t.Fatalf("sibling pool finding = %+v", finding)
	}

	// The reverse direction: destroying "abc-def" finds nothing in an
	// "abc" installation's resources and reports no unconfirmed matches.
	_, _, rendered := verifyFixture(t)
	abcCloud := discoverCloudFromRender(t, rendered, projectID)
	reverse, err := DiscoverTeardown(t.Context(), abcCloud, projectID, "abc-def")
	if err != nil {
		t.Fatal(err)
	}
	if !reverse.Empty() || len(reverse.Unconfirmed) != 0 {
		t.Fatalf("reverse direction matched foreign resources: %+v / %+v", reverse, reverse.Unconfirmed)
	}
}

// TestDiscoverTeardownEmpty checks a clean project yields an empty manifest.
func TestDiscoverTeardownEmpty(t *testing.T) {
	workerResource := "projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com"
	cloud := &fakeDiscoverCloud{
		projectNumber: 123456789,
		roles:         []*iamv1.Role{{Name: "projects/test-project/roles/foreign"}},
		accounts:      []*iamv1.ServiceAccount{{Email: "unrelated@test-project.iam.gserviceaccount.com"}},
		projectPolicy: &cloudresourcemanager.Policy{},
		accountPolicies: map[string]*iamv1.Policy{
			workerResource: {},
		},
	}
	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", "abc")
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Empty() {
		t.Fatalf("manifest = %+v, want empty", manifest)
	}
}

// TestDiscoverTeardownWorkerGone checks a missing worker service account
// (its grants vanished with it) does not stop discovery.
func TestDiscoverTeardownWorkerGone(t *testing.T) {
	_, _, rendered := verifyFixture(t)
	cloud := discoverCloudFromRender(t, rendered, "test-project")
	workerResource := "projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com"
	delete(cloud.accountPolicies, workerResource)

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.WorkerGrantMembers) != 0 {
		t.Fatalf("worker members = %v, want none", manifest.WorkerGrantMembers)
	}
	if len(manifest.Roles) == 0 {
		t.Fatal("roles not discovered")
	}
}

// TestContainsBounded checks the boundary matcher directly.
func TestContainsBounded(t *testing.T) {
	tests := []struct {
		identifier string
		marker     string
		hex        bool
		want       bool
	}{
		{identifier: "hcp_616263_role", marker: "616263", hex: true, want: true},
		{identifier: "hcp_61626364_role", marker: "616263", hex: true, want: false},
		{identifier: "616263", marker: "616263", hex: true, want: true},
		{identifier: "x616263", marker: "616263", hex: true, want: true},
		{identifier: "abc-cloud-controller", marker: "abc", hex: false, want: true},
		{identifier: "abcd-cloud-controller", marker: "abc", hex: false, want: false},
		{identifier: "abc", marker: "abc", hex: false, want: true},
		{identifier: "abc-wi-pool", marker: "abc", hex: false, want: true},
		{identifier: "", marker: "abc", hex: false, want: false},
	}
	for _, tt := range tests {
		delimiter := isAlnum
		if tt.hex {
			delimiter = isHexDigit
		}
		if got := containsBounded(tt.identifier, tt.marker, delimiter); got != tt.want {
			t.Errorf("containsBounded(%q, %q) = %v, want %v", tt.identifier, tt.marker, got, tt.want)
		}
	}
}

// TestDiscoverTeardownTombstonedPools checks soft-deleted pools stamped for
// the installation are listed for visibility — their reserved names block
// reusing the infra ID — while unstamped and sibling-stamped tombstones stay
// invisible, and a tombstone-only project is not reported as already clean.
func TestDiscoverTeardownTombstonedPools(t *testing.T) {
	_, _, rendered := verifyFixture(t)
	cloud := discoverCloudFromRender(t, rendered, "test-project")
	tombstoneID := rendered.WorkloadIdentityPool + "-gone"
	cloud.pools = append(cloud.pools,
		// This installation's soft-deleted pool: listed for visibility.
		&iamv1.WorkloadIdentityPool{
			Name:        fmt.Sprintf("projects/test-project/locations/global/workloadIdentityPools/%s", tombstoneID),
			State:       "DELETED",
			Description: fmt.Sprintf("Workload Identity Pool for HyperShift cluster %s", rendered.InfraID),
		},
		// An unstamped deleted pool: invisible.
		&iamv1.WorkloadIdentityPool{Name: "projects/test-project/locations/global/workloadIdentityPools/unstamped-gone", State: "DELETED"},
		// A sibling installation's deleted pool: invisible.
		&iamv1.WorkloadIdentityPool{
			Name:        "projects/test-project/locations/global/workloadIdentityPools/sibling-gone",
			State:       "DELETED",
			Description: "Workload Identity Pool for HyperShift cluster other",
		},
	)

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.TombstonedPools) != 1 || manifest.TombstonedPools[0] != tombstoneID {
		t.Fatalf("tombstoned pools = %v, want [%s]", manifest.TombstonedPools, tombstoneID)
	}
	// The live pool is still selected for removal.
	if len(manifest.Pools) != 1 || manifest.Pools[0].ID != rendered.WorkloadIdentityPool {
		t.Fatalf("pools = %+v", manifest.Pools)
	}

	// A project holding only the tombstone is not "already clean": the
	// manifest stays non-empty so destroy surfaces the reserved name.
	tombstoneOnly := &fakeDiscoverCloud{
		projectNumber: 123456789,
		roles:         []*iamv1.Role{{Name: "projects/test-project/roles/foreign"}},
		pools: []*iamv1.WorkloadIdentityPool{{
			Name:        fmt.Sprintf("projects/test-project/locations/global/workloadIdentityPools/%s", tombstoneID),
			State:       "DELETED",
			Description: fmt.Sprintf("Workload Identity Pool for HyperShift cluster %s", rendered.InfraID),
		}},
		providers:       map[string][]*iamv1.WorkloadIdentityPoolProvider{},
		projectPolicy:   &cloudresourcemanager.Policy{},
		accountPolicies: map[string]*iamv1.Policy{},
	}
	only, err := DiscoverTeardown(t.Context(), tombstoneOnly, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if only.Empty() {
		t.Fatal("tombstone-only manifest reported empty; the reserved pool name would be silently ignored")
	}
	if len(only.TombstonedPools) != 1 || len(only.Pools) != 0 {
		t.Fatalf("tombstone-only manifest pools = %+v / %+v", only.Pools, only.TombstonedPools)
	}
}
