package iam

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/go-logr/logr"

	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	"google.golang.org/api/googleapi"
	iamv1 "google.golang.org/api/iam/v1"
)

// fakeApplyCloud extends the read-only preview fake with the write seam,
// recording every write so convergence can be asserted.
type fakeApplyCloud struct {
	fakePreviewCloud

	createdRoles      []string
	createdAccounts   []string
	createdPools      []string
	createdProviders  []string
	projectGrants     []gcpiam.ProjectRoleGrant
	projectGrantCalls int
	accountRoleGrants map[string][]string
	granted           map[string]bool
	failRoleCreate    string
}

func newFakeApplyCloud(t *testing.T) *fakeApplyCloud {
	t.Helper()
	return &fakeApplyCloud{
		fakePreviewCloud:  *baselineCloud(t),
		accountRoleGrants: map[string][]string{},
		granted:           map[string]bool{},
	}
}

func (f *fakeApplyCloud) CreateProjectRole(_ context.Context, role *iamv1.Role) (*iamv1.Role, error) {
	id := roleID(role.Name)
	if id == f.failRoleCreate {
		return nil, &googleapi.Error{Code: 500, Message: "role create failed"}
	}
	f.createdRoles = append(f.createdRoles, id)
	return &iamv1.Role{Name: role.Name, Etag: "etag-" + id}, nil
}

// UpdateProjectRole records the permission convergence and applies it to the
// fake role list so re-reads observe the new state.
func (f *fakeApplyCloud) UpdateProjectRole(_ context.Context, role *iamv1.Role) (*iamv1.Role, error) {
	id := roleID(role.Name)
	for _, existing := range f.roles {
		if roleID(existing.Name) != id {
			continue
		}
		if role.Etag != "" && role.Etag != existing.Etag {
			return nil, &googleapi.Error{Code: 409, Message: "etag mismatch"}
		}
		existing.IncludedPermissions = append([]string{}, role.IncludedPermissions...)
		existing.Etag = "etag-" + id + "-updated"
		return &iamv1.Role{Name: existing.Name, Etag: existing.Etag}, nil
	}
	return nil, &googleapi.Error{Code: 404, Message: "role not found"}
}

func (f *fakeApplyCloud) CreateServiceAccount(_ context.Context, accountID string, sa *iamv1.ServiceAccount) (*iamv1.ServiceAccount, error) {
	f.createdAccounts = append(f.createdAccounts, accountID)
	return &iamv1.ServiceAccount{Email: sa.DisplayName, UniqueId: "unique-" + accountID}, nil
}

func (f *fakeApplyCloud) CreateWorkloadIdentityPool(_ context.Context, _, poolID string, _ *iamv1.WorkloadIdentityPool) error {
	f.createdPools = append(f.createdPools, poolID)
	return nil
}

func (f *fakeApplyCloud) CreateWorkloadIdentityProvider(_ context.Context, _, providerID string, _ *iamv1.WorkloadIdentityPoolProvider) error {
	f.createdProviders = append(f.createdProviders, providerID)
	return nil
}

func (f *fakeApplyCloud) AddProjectRoleGrants(_ context.Context, grants []gcpiam.ProjectRoleGrant) (map[string][]string, error) {
	f.projectGrantCalls++
	added := map[string][]string{}
	for _, grant := range grants {
		for _, role := range grant.Roles {
			key := grant.Member + "|" + role
			if f.granted[key] {
				continue
			}
			f.granted[key] = true
			f.projectGrants = append(f.projectGrants, gcpiam.ProjectRoleGrant{Member: grant.Member, Roles: []string{role}})
			added[grant.Member] = append(added[grant.Member], role)
		}
	}
	return added, nil
}

func (f *fakeApplyCloud) AddServiceAccountIAMRoles(_ context.Context, resource, member string, roles []string) ([]string, error) {
	var added []string
	for _, role := range roles {
		key := resource + "|" + member + "|" + role
		if f.granted[key] {
			continue
		}
		f.granted[key] = true
		f.accountRoleGrants[resource+"|"+member] = append(f.accountRoleGrants[resource+"|"+member], role)
		added = append(added, role)
	}
	return added, nil
}

// applyFromCatalog runs the full create read phase against the fake cloud and
// returns the preview.
func applyFromCatalog(t *testing.T, cloud *fakeApplyCloud) *Preview {
	t.Helper()
	server, _ := previewCatalog(t, false)
	preview, err := runPreview(t, server, &cloud.fakePreviewCloud, fakeServiceChecker{})
	if err != nil {
		t.Fatal(err)
	}
	return preview
}

// TestNewReceiptCarriesWarnings checks preflight warnings land in the receipt
// so a complete receipt durably records them (e.g. TESTING custom-role
// support on granted permissions).
func TestNewReceiptCarriesWarnings(t *testing.T) {
	cloud := newFakeApplyCloud(t)
	preview := applyFromCatalog(t, cloud)
	preview.Warnings = []string{"permission compute.addresses.createInternal is in TESTING custom-role support"}

	receipt := newReceipt(preview)
	if len(receipt.Warnings) != 1 || receipt.Warnings[0] != preview.Warnings[0] {
		t.Errorf("receipt warnings = %v, want %v", receipt.Warnings, preview.Warnings)
	}
}

// TestApplyCreatesEverything checks the green-field apply creates every
// planned resource and grant and records them as created in the receipt.
func TestApplyCreatesEverything(t *testing.T) {
	cloud := newFakeApplyCloud(t)
	preview := applyFromCatalog(t, cloud)
	if !preview.Ready {
		t.Fatalf("preview blocked: %v", preview.Blocking)
	}
	receipt := newReceipt(preview)
	if err := apply(t.Context(), preview, cloud, receipt, logr.Discard()); err != nil {
		t.Fatal(err)
	}
	plan := preview.Plan
	if len(cloud.createdRoles) != len(plan.CustomRoles) {
		t.Errorf("roles created = %d, want %d", len(cloud.createdRoles), len(plan.CustomRoles))
	}
	if len(cloud.createdAccounts) != len(plan.ServiceAccounts) {
		t.Errorf("accounts created = %d, want %d", len(cloud.createdAccounts), len(plan.ServiceAccounts))
	}
	if len(cloud.createdPools) != 1 || cloud.createdPools[0] != plan.WorkloadIdentityPool {
		t.Errorf("pools created = %v", cloud.createdPools)
	}
	if len(cloud.createdProviders) != 1 || cloud.createdProviders[0] != plan.WorkloadIdentityProvider.ID {
		t.Errorf("providers created = %v", cloud.createdProviders)
	}
	// Project bindings are batched: one policy write covering every member,
	// one grant entry per member.
	if cloud.projectGrantCalls != 1 {
		t.Errorf("project policy writes = %d, want 1", cloud.projectGrantCalls)
	}
	grantedRoles := 0
	for _, grant := range cloud.projectGrants {
		grantedRoles += len(grant.Roles)
	}
	if grantedRoles != len(plan.ProjectRoleBindings) {
		t.Errorf("project roles granted = %d, want %d", grantedRoles, len(plan.ProjectRoleBindings))
	}
	wantAccountGrants := len(plan.WorkloadIdentityBindings) + len(plan.WorkerServiceAccountGrants)
	if len(cloud.accountRoleGrants) != wantAccountGrants {
		t.Errorf("account grants = %d, want %d", len(cloud.accountRoleGrants), wantAccountGrants)
	}
	wantResources := len(plan.CustomRoles) + len(plan.ServiceAccounts) + 2 +
		len(plan.ProjectRoleBindings) + len(plan.WorkloadIdentityBindings) + len(plan.WorkerServiceAccountGrants)
	if len(receipt.Resources) != wantResources {
		t.Errorf("receipt resources = %d, want %d", len(receipt.Resources), wantResources)
	}
	for _, resource := range receipt.Resources {
		if resource.State != ReceiptCreated {
			t.Errorf("resource %s: state %s, want created", resource.ID, resource.State)
		}
	}
	if receipt.pendingLocked() {
		t.Error("receipt still pending after successful apply")
	}
}

// TestApplyConvergesOnRerun checks the second run against the now-populated
// cloud creates nothing and records everything as preexisting — including
// grants, whose set-semantics writes report which bindings already existed.
func TestApplyConvergesOnRerun(t *testing.T) {
	first := newFakeApplyCloud(t)
	preview := applyFromCatalog(t, first)
	receipt := newReceipt(preview)
	if err := apply(t.Context(), preview, first, receipt, logr.Discard()); err != nil {
		t.Fatal(err)
	}

	// Simulate the post-create cloud: every role exists with exactly the
	// planned permissions, every account and the federation resources exist,
	// and every planned grant is already in place.
	second := newFakeApplyCloud(t)
	for _, role := range preview.Plan.CustomRoles {
		second.roles = append(second.roles, &iamv1.Role{
			Name:                fmt.Sprintf("projects/%s/roles/%s", preview.ProjectID, role.ID),
			IncludedPermissions: role.Permissions,
			Etag:                "etag",
		})
	}
	for _, account := range preview.Plan.ServiceAccounts {
		second.accounts[account.Email] = nil
	}
	second.pool = &iamv1.WorkloadIdentityPool{Name: preview.Plan.WorkloadIdentityPool}
	second.provider = &iamv1.WorkloadIdentityPoolProvider{
		Name: preview.Plan.WorkloadIdentityProvider.ID,
		Oidc: &iamv1.Oidc{IssuerUri: preview.Plan.OIDCIssuerURL},
	}
	byMember := map[string][]string{}
	for _, binding := range preview.Plan.ProjectRoleBindings {
		byMember[binding.Member] = append(byMember[binding.Member], binding.Role)
	}
	seed := make([]gcpiam.ProjectRoleGrant, 0, len(byMember))
	for member, roles := range byMember {
		seed = append(seed, gcpiam.ProjectRoleGrant{Member: member, Roles: roles})
	}
	if _, err := second.AddProjectRoleGrants(t.Context(), seed); err != nil {
		t.Fatal(err)
	}
	for _, binding := range preview.Plan.WorkloadIdentityBindings {
		resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", preview.ProjectID, binding.ServiceAccountEmail)
		if _, err := second.AddServiceAccountIAMRoles(t.Context(), resource, binding.Member, []string{binding.Role}); err != nil {
			t.Fatal(err)
		}
	}
	workerResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", preview.ProjectID, preview.Plan.WorkerServiceAccount)
	for _, grant := range preview.Plan.WorkerServiceAccountGrants {
		if _, err := second.AddServiceAccountIAMRoles(t.Context(), workerResource, grant.Member, []string{grant.Role}); err != nil {
			t.Fatal(err)
		}
	}

	replay := applyFromCatalog(t, second)
	if !replay.Ready {
		t.Fatalf("rerun blocked: %v", replay.Blocking)
	}
	rerunReceipt := newReceipt(replay)
	if err := apply(t.Context(), replay, second, rerunReceipt, logr.Discard()); err != nil {
		t.Fatal(err)
	}
	if len(second.createdRoles) != 0 || len(second.createdAccounts) != 0 ||
		len(second.createdPools) != 0 || len(second.createdProviders) != 0 {
		t.Errorf("rerun created resources: roles=%v accounts=%v pools=%v providers=%v",
			second.createdRoles, second.createdAccounts, second.createdPools, second.createdProviders)
	}
	grants := 0
	for _, resource := range rerunReceipt.Resources {
		if resource.Kind == ReceiptGrant {
			grants++
		}
		if resource.State != ReceiptPreexisting {
			t.Errorf("resource %s (%s): state %s, want preexisting", resource.ID, resource.Kind, resource.State)
		}
	}
	if grants == 0 {
		t.Fatal("fixture must plan at least one grant")
	}
}

// TestApplyPartialFailure checks a mid-run write failure stops the run with
// the receipt recording exactly what finished.
func TestApplyPartialFailure(t *testing.T) {
	cloud := newFakeApplyCloud(t)
	preview := applyFromCatalog(t, cloud)
	sorted := preview.Plan.CustomRoles // deterministically sorted by ID
	if len(sorted) < 2 {
		t.Fatal("fixture must plan at least two roles")
	}
	cloud.failRoleCreate = sorted[1].ID
	receipt := newReceipt(preview)
	err := apply(t.Context(), preview, cloud, receipt, logr.Discard())
	if err == nil || !strings.Contains(err.Error(), sorted[1].ID) {
		t.Fatalf("error = %v, want failure on %s", err, sorted[1].ID)
	}
	if len(receipt.Resources) != 1 {
		t.Errorf("receipt resources = %d, want 1 (only the role before the failure)", len(receipt.Resources))
	}
	if !receipt.pendingLocked() {
		t.Error("receipt should be pending after a partial failure")
	}
	if receipt.Resources[0].State != ReceiptCreated {
		t.Errorf("first resource state = %s, want created", receipt.Resources[0].State)
	}
}

// TestApplyToleratesCreateRaces checks a resource that appears between
// preflight and apply converges instead of failing.
func TestApplyToleratesCreateRaces(t *testing.T) {
	cloud := newFakeApplyCloud(t)
	preview := applyFromCatalog(t, cloud)
	// The role exists in the cloud now, but preflight saw it absent — only
	// reachable when creation raced, so CreateProjectRole returning
	// already-exists must converge.
	preview.CustomRoles[0].Status = ResourceExistsMatches
	receipt := newReceipt(preview)
	if err := apply(t.Context(), preview, cloud, receipt, logr.Discard()); err != nil {
		t.Fatal(err)
	}
	for _, resource := range receipt.Resources {
		if resource.ID == preview.CustomRoles[0].ID && resource.State != ReceiptPreexisting {
			t.Errorf("matched role recorded as %s, want preexisting", resource.State)
		}
	}
}

// TestApplyWorkerGrantsTargetExactWorker checks worker actAs grants go to the
// exact default Compute account, never project scope.
func TestApplyWorkerGrantsTargetExactWorker(t *testing.T) {
	cloud := newFakeApplyCloud(t)
	preview := applyFromCatalog(t, cloud)
	receipt := newReceipt(preview)
	if err := apply(t.Context(), preview, cloud, receipt, logr.Discard()); err != nil {
		t.Fatal(err)
	}
	workerResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", preview.ProjectID, preview.Plan.WorkerServiceAccount)
	for key, roles := range cloud.accountRoleGrants {
		resource, _, _ := strings.Cut(key, "|")
		for _, role := range roles {
			if role == "roles/iam.serviceAccountUser" && resource != workerResource {
				t.Errorf("actAs granted on %s, want the exact worker account %s", resource, workerResource)
			}
		}
	}
}

// TestApplyProviderMapping checks the provider is created exactly once with
// the planned identifier when preflight classified it CREATE.
func TestApplyProviderMapping(t *testing.T) {
	cloud := newFakeApplyCloud(t)
	preview := applyFromCatalog(t, cloud)
	receipt := newReceipt(preview)
	if err := apply(t.Context(), preview, cloud, receipt, logr.Discard()); err != nil {
		t.Fatal(err)
	}
	if len(cloud.createdProviders) != 1 || cloud.createdProviders[0] != preview.Plan.WorkloadIdentityProvider.ID {
		t.Fatalf("providers created = %v, want [%s]", cloud.createdProviders, preview.Plan.WorkloadIdentityProvider.ID)
	}
}

// TestReceiptLegacyJSONShape checks the receipt unmarshals into the legacy
// CreateOutput consumed by `cluster create --iam-config-file`, with every
// required field populated from the plan.
func TestReceiptLegacyJSONShape(t *testing.T) {
	cloud := newFakeApplyCloud(t)
	preview := applyFromCatalog(t, cloud)
	receipt := newReceipt(preview)
	if err := apply(t.Context(), preview, cloud, receipt, logr.Discard()); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &CreateOutput{}
	if err := json.Unmarshal(data, legacy); err != nil {
		t.Fatalf("receipt is not legacy-compatible: %v", err)
	}
	if legacy.ProjectID != preview.ProjectID || legacy.ProjectNumber != preview.ProjectNumber || legacy.InfraID != preview.InfraID {
		t.Errorf("legacy identity fields: %+v", legacy)
	}
	if legacy.WorkloadIdentityPool.PoolID != preview.Plan.WorkloadIdentityPool ||
		legacy.WorkloadIdentityPool.ProviderID != preview.Plan.WorkloadIdentityProvider.ID ||
		!strings.Contains(legacy.WorkloadIdentityPool.Audience, preview.Plan.WorkloadIdentityProvider.ID) {
		t.Errorf("legacy pool fields: %+v", legacy.WorkloadIdentityPool)
	}
	for _, required := range []string{"ctrlplane-op", "nodepool-mgmt", "cloud-controller", "gcp-pd-csi", "image-registry", "cloud-network", "ingress-op"} {
		if legacy.ServiceAccounts[required] == "" {
			t.Errorf("legacy serviceAccounts missing %s: %v", required, legacy.ServiceAccounts)
		}
	}
}

// TestReceiptFlushIsOnce checks the receipt is written exactly once per run
// regardless of how many exit paths fire.
func TestReceiptFlushIsOnce(t *testing.T) {
	cloud := newFakeApplyCloud(t)
	preview := applyFromCatalog(t, cloud)
	receipt := newReceipt(preview)
	writes := 0
	flush := func(status string) {
		receipt.flush(status, func(*Receipt) error {
			writes++
			return nil
		}, logr.Discard())
	}
	flush(ReceiptComplete)
	flush(ReceiptPartial) // late interrupt, ignored
	flush(ReceiptBlocked)
	if writes != 1 {
		t.Fatalf("writes = %d, want 1", writes)
	}
	if receipt.Status != ReceiptComplete {
		t.Errorf("status = %s, want complete", receipt.Status)
	}
}

// TestReceiptBlockedCarriesFindings checks a blocked receipt keeps the
// preflight findings for the operator.
func TestReceiptBlockedCarriesFindings(t *testing.T) {
	cloud := newFakeApplyCloud(t)
	cloud.workerAccount = nil
	cloud.workerErr = &googleapi.Error{Code: 404, Message: "not found"}
	preview := applyFromCatalog(t, cloud)
	if preview.Ready {
		t.Fatal("preview should be blocked without the worker account")
	}
	receipt := newReceipt(preview)
	receipt.flush(ReceiptBlocked, func(*Receipt) error { return nil }, logr.Discard())
	if receipt.Status != ReceiptBlocked || len(receipt.Blocking) == 0 {
		t.Errorf("receipt: status=%s blocking=%v", receipt.Status, receipt.Blocking)
	}
	// projectId/projectNumber are required on every status: both are read
	// from the live project before findings exist, and cluster create's
	// namespace resolution (among other consumers) depends on them — a
	// blocked receipt must still carry the project identity.
	if receipt.ProjectID == "" || receipt.ProjectNumber == "" {
		t.Errorf("blocked receipt lost project identity: projectId=%q projectNumber=%q", receipt.ProjectID, receipt.ProjectNumber)
	}
}

// TestConvergeRole checks the update-path role convergence is growth-only
// and fail-closed: equal permissions converge with no write, a strict
// subset grows to the target, and anything beyond the target or a
// tombstone is refused.
func TestConvergeRole(t *testing.T) {
	const roleIDValue = "hcp_616263_hcpCloudControllerProject"
	target := plan.CustomRole{ID: roleIDValue, Permissions: []string{"p.a", "p.b"}}
	currentRole := func(permissions ...string) *iamv1.Role {
		return &iamv1.Role{
			Name:                "projects/test-project/roles/" + roleIDValue,
			IncludedPermissions: permissions,
			Etag:                "etag-old",
		}
	}

	t.Run("When the permissions already match it should converge with no write", func(t *testing.T) {
		cloud := newFakeApplyCloud(t)
		cloud.roles = []*iamv1.Role{currentRole("p.a", "p.b")}
		receipt := &Receipt{}
		if err := convergeRole(t.Context(), cloud, "test-project", target, cloud.roles[0], receipt, logr.Discard()); err != nil {
			t.Fatal(err)
		}
		if len(receipt.Resources) != 1 || receipt.Resources[0].State != ReceiptPreexisting {
			t.Fatalf("receipt = %+v", receipt.Resources)
		}
		if len(cloud.roles[0].IncludedPermissions) != 2 {
			t.Fatalf("permissions changed: %v", cloud.roles[0].IncludedPermissions)
		}
	})

	t.Run("When the role holds a strict subset it should grow to the target", func(t *testing.T) {
		cloud := newFakeApplyCloud(t)
		cloud.roles = []*iamv1.Role{currentRole("p.a")}
		receipt := &Receipt{}
		if err := convergeRole(t.Context(), cloud, "test-project", target, cloud.roles[0], receipt, logr.Discard()); err != nil {
			t.Fatal(err)
		}
		if len(receipt.Resources) != 1 || receipt.Resources[0].State != ReceiptUpdated {
			t.Fatalf("receipt = %+v", receipt.Resources)
		}
		got := cloud.roles[0].IncludedPermissions
		if len(got) != 2 || got[0] != "p.a" || got[1] != "p.b" {
			t.Fatalf("permissions = %v, want the target set", got)
		}
	})

	t.Run("When the role holds permissions beyond the target it should refuse", func(t *testing.T) {
		cloud := newFakeApplyCloud(t)
		cloud.roles = []*iamv1.Role{currentRole("p.a", "p.foreign")}
		err := convergeRole(t.Context(), cloud, "test-project", target, cloud.roles[0], &Receipt{}, logr.Discard())
		if err == nil || !strings.Contains(err.Error(), "refusing to shrink") {
			t.Fatalf("error = %v, want shrink refusal", err)
		}
		if len(cloud.roles[0].IncludedPermissions) != 2 {
			t.Fatalf("permissions changed on refusal: %v", cloud.roles[0].IncludedPermissions)
		}
	})

	t.Run("When the role is a soft-deleted tombstone it should refuse", func(t *testing.T) {
		cloud := newFakeApplyCloud(t)
		cloud.roles = []*iamv1.Role{currentRole("p.a")}
		cloud.roles[0].Deleted = true
		err := convergeRole(t.Context(), cloud, "test-project", target, cloud.roles[0], &Receipt{}, logr.Discard())
		if err == nil || !strings.Contains(err.Error(), "tombstone") {
			t.Fatalf("error = %v, want tombstone refusal", err)
		}
	})
}

// TestApplyWorkerGrantsOnProjectDefault checks apply grants actAs on the
// project's Compute Engine default account, in addition to the contract
// worker account, when the two differ, and records both in the receipt.
func TestApplyWorkerGrantsOnProjectDefault(t *testing.T) {
	cloud := newFakeApplyCloud(t)
	cloud.defaultCompute = legacyDefaultCompute
	cloud.defaultAccount = &iamv1.ServiceAccount{Email: legacyDefaultCompute}
	preview := applyFromCatalog(t, cloud)
	if !preview.Ready {
		t.Fatalf("preview blocked: %v", preview.Blocking)
	}
	receipt := newReceipt(preview)
	if err := apply(t.Context(), preview, cloud, receipt, logr.Discard()); err != nil {
		t.Fatal(err)
	}
	workerResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", preview.ProjectID, preview.Plan.WorkerServiceAccount)
	defaultResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", preview.ProjectID, legacyDefaultCompute)
	for _, grant := range preview.Plan.WorkerServiceAccountGrants {
		for _, resource := range []string{workerResource, defaultResource} {
			if !cloud.granted[resource+"|"+grant.Member+"|"+grant.Role] {
				t.Errorf("%s not granted %s on %s", grant.Member, grant.Role, resource)
			}
		}
	}
	data, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "on "+legacyDefaultCompute) {
		t.Errorf("receipt does not record the project default grants: %s", data)
	}
}
