package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-logr/logr"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/wifconfigtemplate"
	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	"github.com/spf13/cobra"
	cloudresourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	iamv1 "google.golang.org/api/iam/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// fakeUpdateClusters serves one cluster and records the application appends.
type fakeUpdateClusters struct {
	cluster    *gcpv1.Cluster
	err        error
	appended   []gcpv1.WIFConfigTemplateReference
	expected   [][]gcpv1.WIFConfigTemplateReference
	appendErr  error
	appendCall int
}

func (f *fakeUpdateClusters) Get(_ context.Context, _, _ string) (*gcpv1.Cluster, error) {
	return f.cluster, f.err
}

// Namespace mirrors the platform client's choke point in tests: the
// namespace is the project ID today.
func (f *fakeUpdateClusters) Namespace(projectID string) (string, error) {
	return projectID, nil
}

func (f *fakeUpdateClusters) AppendTemplateApplication(_ context.Context, _, _ string, expected []gcpv1.WIFConfigTemplateReference, application gcpv1.WIFConfigTemplateReference) (*gcpv1.Cluster, error) {
	f.appendCall++
	f.expected = append(f.expected, expected)
	if f.appendErr != nil {
		return nil, f.appendErr
	}
	f.appended = append(f.appended, application)
	f.cluster.Spec.Platform.GCP.IAM.TemplateApplications = append(f.cluster.Spec.Platform.GCP.IAM.TemplateApplications, application)
	return f.cluster, nil
}

// fakeUpdateCloud is the update cloud seam fake: the apply writes plus the
// IAM policy reads the drift gate needs.
type fakeUpdateCloud struct {
	fakeApplyCloud
	projectPolicy   *cloudresourcemanager.Policy
	accountPolicies map[string]*iamv1.Policy
}

func (f *fakeUpdateCloud) GetProjectIAMPolicy(context.Context) (*cloudresourcemanager.Policy, error) {
	return f.projectPolicy, nil
}

func (f *fakeUpdateCloud) GetServiceAccountIAMPolicy(_ context.Context, resource string) (*iamv1.Policy, error) {
	return copyIAMPolicy(f.accountPolicies[resource]), nil
}

// AddServiceAccountIAMRoles records the grant like the apply fake and also
// writes it into the policies the drift gate and post-update verification
// read, so convergence is observable.
func (f *fakeUpdateCloud) AddServiceAccountIAMRoles(ctx context.Context, resource, member string, roles []string) ([]string, error) {
	added, err := f.fakeApplyCloud.AddServiceAccountIAMRoles(ctx, resource, member, roles)
	if err != nil {
		return nil, err
	}
	policy := f.accountPolicies[resource]
	if policy == nil {
		policy = &iamv1.Policy{}
		f.accountPolicies[resource] = policy
	}
	for _, role := range roles {
		gcpiam.AddServiceAccountPolicyMember(policy, role, member)
	}
	return added, nil
}

// updateCatalog serves the pinned contract, a second contract with one added
// permission on its first role, and version 5.0.2 resolving to the second
// contract. It returns the pinned and the second reference.
func updateCatalog(t *testing.T) (*httptest.Server, gcpv1.WIFConfigTemplateReference, gcpv1.WIFConfigTemplateReference) {
	t.Helper()
	pinned := previewFixture(t)
	verified := true
	pinned.Spec.Verified = &verified
	pinned.UID = "template-uid"
	pinnedDigest, err := wifconfigtemplate.Digest(pinned.Spec)
	if err != nil {
		t.Fatal(err)
	}
	pinnedRef := gcpv1.WIFConfigTemplateReference{Name: pinned.Name, UID: "template-uid", Digest: pinnedDigest}

	second := previewFixture(t)
	second.Spec.Verified = &verified
	second.UID = "second-uid"
	second.Name = "5.0.1"
	second.Spec.IAM.Roles[0].Permissions = append(second.Spec.IAM.Roles[0].Permissions, "compute.unions.extra")
	secondDigest, err := wifconfigtemplate.Digest(second.Spec)
	if err != nil {
		t.Fatal(err)
	}
	secondRef := gcpv1.WIFConfigTemplateReference{Name: "5.0.1", UID: "second-uid", Digest: secondDigest}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/gcp.managed.openshift.io/v1/versions/5.0.2":
			version := &gcpv1.Version{}
			version.TypeMeta = metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "Version"}
			version.Name = "5.0.2"
			version.Generation = 7
			version.Spec.ChannelGroups = []string{"stable"}
			version.Spec.WIFConfigTemplateReference = &secondRef
			version.Status.Conditions = []metav1.Condition{{Type: "Available", Status: "True", ObservedGeneration: 7}}
			json.NewEncoder(w).Encode(version)
		case "/apis/gcp.managed.openshift.io/v1/wifconfigtemplates/" + pinned.Name:
			json.NewEncoder(w).Encode(pinned)
		case "/apis/gcp.managed.openshift.io/v1/wifconfigtemplates/5.0.1":
			json.NewEncoder(w).Encode(second)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server, pinnedRef, secondRef
}

// updateInSyncCloud builds the cloud state matching one rendered plan
// exactly, with the extra permissions the update's second contract needs
// classified as testable and supported.
func updateInSyncCloud(t *testing.T, rendered *plan.Plan, extraPermissions ...string) *fakeUpdateCloud {
	t.Helper()
	cloud := &fakeUpdateCloud{
		fakeApplyCloud:  *newFakeApplyCloud(t),
		accountPolicies: map[string]*iamv1.Policy{},
		projectPolicy:   &cloudresourcemanager.Policy{},
	}
	base := &cloud.fakePreviewCloud
	base.accounts = map[string]error{}
	for _, account := range rendered.ServiceAccounts {
		base.accounts[account.Email] = nil
	}
	base.roles = nil
	for _, role := range rendered.CustomRoles {
		base.roles = append(base.roles, &iamv1.Role{
			Name:                fmt.Sprintf("projects/%s/roles/%s", rendered.ProjectID, role.ID),
			Title:               role.Title,
			Description:         role.Description,
			IncludedPermissions: role.Permissions,
			Etag:                "e",
		})
	}
	base.pool = &iamv1.WorkloadIdentityPool{Name: rendered.WorkloadIdentityPool, State: "ACTIVE"}
	base.provider = &iamv1.WorkloadIdentityPoolProvider{
		Name:  rendered.WorkloadIdentityProvider.ID,
		State: "ACTIVE",
		Oidc:  &iamv1.Oidc{IssuerUri: rendered.OIDCIssuerURL},
	}
	for _, permission := range extraPermissions {
		base.permissions[permission] = iamv1.Permission{Name: permission, CustomRolesSupportLevel: "SUPPORTED"}
	}
	for _, binding := range rendered.ProjectRoleBindings {
		cloud.projectPolicy.Bindings = append(cloud.projectPolicy.Bindings, &cloudresourcemanager.Binding{
			Role:    binding.Role,
			Members: []string{binding.Member},
		})
	}
	for _, binding := range rendered.WorkloadIdentityBindings {
		resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, binding.ServiceAccountEmail)
		policy := cloud.accountPolicies[resource]
		if policy == nil {
			policy = &iamv1.Policy{}
			cloud.accountPolicies[resource] = policy
		}
		policy.Bindings = append(policy.Bindings, &iamv1.Binding{Role: binding.Role, Members: []string{binding.Member}})
	}
	workerResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, rendered.WorkerServiceAccount)
	for _, grant := range rendered.WorkerServiceAccountGrants {
		policy := cloud.accountPolicies[workerResource]
		if policy == nil {
			policy = &iamv1.Policy{}
			cloud.accountPolicies[workerResource] = policy
		}
		policy.Bindings = append(policy.Bindings, &iamv1.Binding{Role: grant.Role, Members: []string{grant.Member}})
	}
	return cloud
}

// runUpdate wires the catalog readers and runs the update engine.
func runUpdate(t *testing.T, server *httptest.Server, clusters *fakeUpdateClusters, cloud *fakeUpdateCloud, version string) (*UpdateResult, error) {
	t.Helper()
	client, err := platformapi.NewClientForTest(server.URL, "test-project")
	if err != nil {
		t.Fatal(err)
	}
	return (&UpdateOptions{ProjectID: "test-project", ClusterName: "my-cluster", Version: version, ChannelGroup: "stable"}).Run(
		t.Context(), clusters, fakeServiceChecker{}, client.Versions(), client.WIFConfigTemplates(), cloud, logr.Discard())
}

// TestUpdateAppliesUnion checks the full update: the drift gate passes, the
// union converges (the earlier application's role grows to the union
// permissions), the pin is appended with the pins read at the start, and the
// installation verifies in sync afterwards.
func TestUpdateAppliesUnion(t *testing.T) {
	server, pinnedRef, secondRef := updateCatalog(t)
	_, _, rendered := verifyFixture(t)
	cluster := verifyCluster(rendered, pinnedRef)
	cloud := updateInSyncCloud(t, rendered, "compute.unions.extra")
	clusters := &fakeUpdateClusters{cluster: cluster}

	result, err := runUpdate(t, server, clusters, cloud, "5.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Applied || result.AlreadyPinned {
		t.Fatalf("result = %+v", result)
	}

	// The earlier application's first role grew to the union permissions.
	firstRole := rendered.CustomRoles[0]
	grown := false
	for _, role := range cloud.roles {
		if roleID(role.Name) != firstRole.ID {
			continue
		}
		for _, permission := range role.IncludedPermissions {
			if permission == "compute.unions.extra" {
				grown = true
			}
		}
	}
	if !grown {
		t.Fatalf("role %s was not grown to the union: %+v", firstRole.ID, cloud.roles)
	}
	updated := false
	for _, resource := range result.Resources {
		if resource.Kind == ReceiptCustomRole && resource.ID == firstRole.ID && resource.State == ReceiptUpdated {
			updated = true
		}
	}
	if !updated {
		t.Fatalf("no updated receipt record for %s: %+v", firstRole.ID, result.Resources)
	}

	// The pin was appended with the pins read at the start of the run.
	if len(clusters.appended) != 1 || clusters.appended[0] != secondRef {
		t.Fatalf("appended = %+v", clusters.appended)
	}
	if len(clusters.expected[0]) != 1 || clusters.expected[0][0] != pinnedRef {
		t.Fatalf("expected = %+v", clusters.expected)
	}

	// The installation verifies in sync against the grown union.
	verifyClient, err := platformapi.NewClientForTest(server.URL, "test-project")
	if err != nil {
		t.Fatal(err)
	}
	verification, err := (&VerifyOptions{ProjectID: "test-project", ClusterName: "my-cluster"}).Run(
		t.Context(), clusters, verifyClient.WIFConfigTemplates(), cloud)
	if err != nil {
		t.Fatal(err)
	}
	if !verification.InSync {
		t.Fatalf("post-update verification drifted: %+v", verification)
	}
}

// TestUpdateAppliesUnionWithProjectDefault checks the update converges the
// worker grants onto both targets when the project default is not the
// standard worker account: identical member/role pairs on the worker and on
// a legacy default stay distinct in the union, the default starts without
// them, and post-update verification reports both sets as matching.
func TestUpdateAppliesUnionWithProjectDefault(t *testing.T) {
	server, pinnedRef, _ := updateCatalog(t)
	_, _, rendered := verifyFixture(t)
	cluster := verifyCluster(rendered, pinnedRef)
	cloud := updateInSyncCloud(t, rendered, "compute.unions.extra")
	cloud.defaultCompute = legacyDefaultCompute
	cloud.defaultAccount = &iamv1.ServiceAccount{Email: legacyDefaultCompute, UniqueId: "legacy"}
	clusters := &fakeUpdateClusters{cluster: cluster}
	workerResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, rendered.WorkerServiceAccount)
	defaultResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, legacyDefaultCompute)
	if policyHasMember(cloud.accountPolicies[defaultResource], rendered.WorkerServiceAccountGrants[0].Member) {
		t.Fatal("fixture: the project default must start without the worker grants")
	}

	result, err := runUpdate(t, server, clusters, cloud, "5.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Applied {
		t.Fatalf("result = %+v", result)
	}
	for _, grant := range rendered.WorkerServiceAccountGrants {
		if !policyHasMember(cloud.accountPolicies[workerResource], grant.Member) {
			t.Errorf("worker grant for %s did not survive the update", grant.Member)
		}
		if !policyHasMember(cloud.accountPolicies[defaultResource], grant.Member) {
			t.Errorf("project default grant for %s was not converged", grant.Member)
		}
	}

	verifyClient, err := platformapi.NewClientForTest(server.URL, "test-project")
	if err != nil {
		t.Fatal(err)
	}
	verification, err := (&VerifyOptions{ProjectID: "test-project", ClusterName: "my-cluster"}).Run(
		t.Context(), clusters, verifyClient.WIFConfigTemplates(), cloud)
	if err != nil {
		t.Fatal(err)
	}
	if !verification.InSync {
		t.Fatalf("post-update verification drifted: %+v", verification.Grants)
	}
	matches := map[string]int{}
	for _, grant := range verification.Grants {
		if grant.Status == StatusMatches {
			matches[grant.On]++
		}
	}
	if want := len(rendered.WorkerServiceAccountGrants); matches[rendered.WorkerServiceAccount] != want || matches[legacyDefaultCompute] != want {
		t.Fatalf("matching grants = %v, want %d on each of the worker and the project default", matches, want)
	}
}

// TestUpdateDedup checks applying the contract the cluster already pins is
// a no-op: no writes, no append.
func TestUpdateDedup(t *testing.T) {
	previewServer, previewRef := previewCatalog(t, false)
	_, _, rendered := verifyFixture(t)
	cluster := verifyCluster(rendered, previewRef)
	cloud := updateInSyncCloud(t, rendered)
	clusters := &fakeUpdateClusters{cluster: cluster}

	result, err := runUpdate(t, previewServer, clusters, cloud, "5.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if !result.AlreadyPinned || result.Applied {
		t.Fatalf("result = %+v", result)
	}
	if len(clusters.appended) != 0 {
		t.Fatalf("dedup appended %+v", clusters.appended)
	}
	if len(cloud.createdRoles) != 0 || len(cloud.createdAccounts) != 0 {
		t.Fatalf("dedup wrote to the cloud: %+v %+v", cloud.createdRoles, cloud.createdAccounts)
	}
}

// TestUpdateDriftGate checks the update refuses to paper over diverged,
// tombstoned or mis-wired state, while missing resources are converged
// rather than refused.
func TestUpdateDriftGate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(t *testing.T, cluster *gcpv1.Cluster, cloud *fakeUpdateCloud, rendered *plan.Plan)
		refuse  bool
		wantErr string
	}{
		{
			name: "diverged custom role",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeUpdateCloud, rendered *plan.Plan) {
				for _, role := range cloud.roles {
					if roleID(role.Name) == rendered.CustomRoles[0].ID {
						role.IncludedPermissions = append(role.IncludedPermissions, "compute.foreign.extra")
					}
				}
			},
			refuse:  true,
			wantErr: "update refused",
		},
		{
			name: "tombstoned custom role",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeUpdateCloud, rendered *plan.Plan) {
				for _, role := range cloud.roles {
					if roleID(role.Name) == rendered.CustomRoles[0].ID {
						role.Deleted = true
					}
				}
			},
			refuse:  true,
			wantErr: "TOMBSTONE",
		},
		{
			name: "diverged cluster wiring",
			mutate: func(t *testing.T, cluster *gcpv1.Cluster, _ *fakeUpdateCloud, _ *plan.Plan) {
				cluster.Spec.Platform.GCP.WorkloadIdentity.PoolID = "other-pool"
			},
			refuse:  true,
			wantErr: "cluster wiring",
		},
		{
			name: "missing resources are converged",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeUpdateCloud, rendered *plan.Plan) {
				delete(cloud.accounts, rendered.ServiceAccounts[0].Email)
			},
			refuse: false,
		},
	}
	for _, tt := range tests {
		t.Run("When "+tt.name+" it should be handled", func(t *testing.T) {
			server, pinnedRef, _ := updateCatalog(t)
			_, _, rendered := verifyFixture(t)
			cluster := verifyCluster(rendered, pinnedRef)
			cloud := updateInSyncCloud(t, rendered, "compute.unions.extra")
			tt.mutate(t, cluster, cloud, rendered)
			clusters := &fakeUpdateClusters{cluster: cluster}

			result, err := runUpdate(t, server, clusters, cloud, "5.0.2")
			if tt.refuse {
				if err == nil {
					t.Fatalf("expected refusal, result = %+v", result)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				var drift *updateDriftError
				if !errors.As(err, &drift) {
					t.Fatalf("error = %v, want updateDriftError", err)
				}
				if len(clusters.appended) != 0 {
					t.Fatalf("refused update appended %+v", clusters.appended)
				}
				if len(cloud.createdRoles) != 0 {
					t.Fatalf("refused update created roles %+v", cloud.createdRoles)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !result.Applied {
				t.Fatalf("result = %+v", result)
			}
			// The missing account was re-created by convergence.
			found := false
			for _, account := range cloud.createdAccounts {
				if account == rendered.ServiceAccounts[0].ID {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing account not converged: %+v", cloud.createdAccounts)
			}
		})
	}
}

// TestUpdateSameNameDifferentRevision checks the cluster pinning a
// different catalog revision of the same contract name is refused instead
// of double-pinning. The scenario is a re-publication race: the version
// resolves against one revision of the contract while the cluster pins
// another revision of the same name that the catalog still serves — both
// verify individually, but they are not the same pin.
func TestUpdateSameNameDifferentRevision(t *testing.T) {
	// Revision A is what the cluster pins; revision B is what the version
	// resolves against. Same content and digest, different resource UID.
	revisionA := previewFixture(t)
	verified := true
	revisionA.Spec.Verified = &verified
	revisionA.UID = "revision-a"
	revisionA.Name = "5.0.1"
	revisionA.Spec.IAM.Roles[0].Permissions = append(revisionA.Spec.IAM.Roles[0].Permissions, "compute.unions.extra")
	digest, err := wifconfigtemplate.Digest(revisionA.Spec)
	if err != nil {
		t.Fatal(err)
	}
	revisionB := revisionA.DeepCopy()
	revisionB.UID = "revision-b"
	pin := gcpv1.WIFConfigTemplateReference{Name: "5.0.1", UID: "revision-a", Digest: digest}
	resolved := gcpv1.WIFConfigTemplateReference{Name: "5.0.1", UID: "revision-b", Digest: digest}

	reads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/gcp.managed.openshift.io/v1/versions/5.0.2":
			version := &gcpv1.Version{}
			version.TypeMeta = metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "Version"}
			version.Name = "5.0.2"
			version.Generation = 7
			version.Spec.ChannelGroups = []string{"stable"}
			version.Spec.WIFConfigTemplateReference = &resolved
			version.Status.Conditions = []metav1.Condition{{Type: "Available", Status: "True", ObservedGeneration: 7}}
			json.NewEncoder(w).Encode(version)
		case "/apis/gcp.managed.openshift.io/v1/wifconfigtemplates/5.0.1":
			reads++
			served := revisionA
			if reads == 1 {
				// The resolve-time read sees revision B; the drift gate's
				// re-read sees the revision the cluster pins.
				served = revisionB
			}
			json.NewEncoder(w).Encode(served)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	rendered, err := plan.Build(revisionA.Spec, plan.Input{
		ProjectID:            "test-project",
		ProjectNumber:        "123456789",
		InfraID:              "abc",
		WorkerServiceAccount: "123456789-compute@developer.gserviceaccount.com",
		OIDCIssuerURL:        "https://oidc.example.com/abc",
		SourceReference:      pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	cluster := verifyCluster(rendered, pin)
	cloud := updateInSyncCloud(t, rendered)
	clusters := &fakeUpdateClusters{cluster: cluster}

	result, err := runUpdate(t, server, clusters, cloud, "5.0.2")
	if err == nil || !strings.Contains(err.Error(), "two revisions") {
		t.Fatalf("error = %v, want two-revision refusal (result %+v)", err, result)
	}
	if len(clusters.appended) != 0 {
		t.Fatalf("refused update appended %+v", clusters.appended)
	}
}

// TestUpdateAppendRace checks a failed pin append (the race guard refused)
// surfaces the re-run hint while the cloud converged.
func TestUpdateAppendRace(t *testing.T) {
	server, pinnedRef, _ := updateCatalog(t)
	_, _, rendered := verifyFixture(t)
	cluster := verifyCluster(rendered, pinnedRef)
	cloud := updateInSyncCloud(t, rendered, "compute.unions.extra")
	clusters := &fakeUpdateClusters{cluster: cluster, appendErr: fmt.Errorf("cluster my-cluster template applications changed while updating (live: [5.0.0, 5.0.9]); re-read the cluster and retry")}

	_, err := runUpdate(t, server, clusters, cloud, "5.0.2")
	if err == nil || !strings.Contains(err.Error(), "pin was not appended") {
		t.Fatalf("error = %v, want append failure surfacing", err)
	}
	// The cloud converged before the append was attempted.
	firstRole := rendered.CustomRoles[0]
	grown := false
	for _, role := range cloud.roles {
		if roleID(role.Name) == firstRole.ID {
			for _, permission := range role.IncludedPermissions {
				if permission == "compute.unions.extra" {
					grown = true
				}
			}
		}
	}
	if !grown {
		t.Fatalf("cloud did not converge before the append: %+v", cloud.roles)
	}
}

// TestUpdatePreflightBlock checks a permission the project cannot grant
// blocks the update before any write.
func TestUpdatePreflightBlock(t *testing.T) {
	server, pinnedRef, _ := updateCatalog(t)
	_, _, rendered := verifyFixture(t)
	cluster := verifyCluster(rendered, pinnedRef)
	// The second contract's added permission is not testable on the project.
	cloud := updateInSyncCloud(t, rendered)
	clusters := &fakeUpdateClusters{cluster: cluster}

	_, err := runUpdate(t, server, clusters, cloud, "5.0.2")
	if err == nil || !strings.Contains(err.Error(), "update blocked") || !strings.Contains(err.Error(), "compute.unions.extra") {
		t.Fatalf("error = %v, want preflight block naming the permission", err)
	}
	if len(clusters.appended) != 0 || len(cloud.createdRoles) != 0 {
		t.Fatalf("blocked update wrote: appended=%+v roles=%+v", clusters.appended, cloud.createdRoles)
	}
}

// TestNewUpdateCommandFlagGates checks the required flags are enforced
// before any discovery or network work.
func TestNewUpdateCommandFlagGates(t *testing.T) {
	newCmd := func() *cobra.Command {
		return newUpdateCommand(&config.Config{}, &fakeOIDCResolver{err: fmt.Errorf("unreachable")})
	}

	t.Run("When --version is missing it should refuse before discovery", func(t *testing.T) {
		cmd := newCmd()
		cmd.SetArgs([]string{"my-cluster"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "--version is required") {
			t.Fatalf("error = %v, want version gate", err)
		}
	})

	t.Run("When --project is missing it should refuse before discovery", func(t *testing.T) {
		cmd := newCmd()
		cmd.SetArgs([]string{"my-cluster", "--version", "5.0.2"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "--project is required") {
			t.Fatalf("error = %v, want project gate", err)
		}
	})
}

// TestRenderUpdate checks the human-readable update report.
func TestRenderUpdate(t *testing.T) {
	result := &UpdateResult{
		Cluster:       "my-cluster",
		InfraID:       "abc",
		ProjectID:     "test-project",
		ProjectNumber: "123456789",
		Version:       "5.0.2",
		ChannelGroup:  "stable",
		Application:   gcpv1.WIFConfigTemplateReference{Name: "5.0.1", UID: "second-uid", Digest: "sha256:" + strings.Repeat("2", 64)},
		Applied:       true,
		Resources: []ReceiptResource{
			{Kind: ReceiptCustomRole, ID: "hcp_616263_hcpCloudControllerProject", State: ReceiptUpdated},
			{Kind: ReceiptAccount, ID: "hcp-abc-cloud-controller@test-project.iam.gserviceaccount.com", State: ReceiptPreexisting},
		},
		Warnings: []string{"permission compute.unions.extra is in TESTING custom-role support"},
	}
	var out strings.Builder
	if err := renderUpdate(&out, result); err != nil {
		t.Fatal(err)
	}
	report := out.String()
	for _, want := range []string{
		"Cluster: my-cluster (infra ID: abc)",
		"Release: 5.0.2 (stable)",
		"Contract: 5.0.1",
		"Update: applied (2 converged resources)",
		"customRole hcp_616263_hcpCloudControllerProject: updated",
		"serviceAccount hcp-abc-cloud-controller@test-project.iam.gserviceaccount.com: preexisting",
		"Warning: permission compute.unions.extra",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q in:\n%s", want, report)
		}
	}

	result.Applied = false
	result.AlreadyPinned = true
	result.Resources = nil
	out.Reset()
	if err := renderUpdate(&out, result); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "already applied") {
		t.Fatalf("missing already-applied line in:\n%s", out.String())
	}
}

// TestUpdateRecoversInterruptedConvergence checks the documented crash-recovery
// path: when a converged update failed to append the pin, re-running the
// update must pass the drift gate. The gate verifies against the pins plus
// the release being applied, so the permission growth the failed attempt
// wrote is the expected state, not foreign divergence demanding manual
// remediation.
func TestUpdateRecoversInterruptedConvergence(t *testing.T) {
	server, pinnedRef, secondRef := updateCatalog(t)
	_, _, rendered := verifyFixture(t)
	cluster := verifyCluster(rendered, pinnedRef)
	cloud := updateInSyncCloud(t, rendered, "compute.unions.extra")
	clusters := &fakeUpdateClusters{cluster: cluster, appendErr: fmt.Errorf("cluster my-cluster template applications changed while updating (live: [5.0.0, 5.0.3]); re-read the cluster and retry")}

	// First run: the cloud converges but the pin append is refused by the
	// race guard — the documented interrupted state.
	_, err := runUpdate(t, server, clusters, cloud, "5.0.2")
	if err == nil || !strings.Contains(err.Error(), "pin was not appended") {
		t.Fatalf("error = %v, want append failure", err)
	}

	// The interruption left the cloud at the union state while the cluster
	// still pins the old applications only.
	firstRole := rendered.CustomRoles[0]
	grown := false
	for _, role := range cloud.roles {
		if roleID(role.Name) == firstRole.ID {
			for _, permission := range role.IncludedPermissions {
				if permission == "compute.unions.extra" {
					grown = true
				}
			}
		}
	}
	if !grown {
		t.Fatal("the first run did not grow the role to the union")
	}
	if len(cluster.Spec.Platform.GCP.IAM.TemplateApplications) != 1 {
		t.Fatal("the pin was appended despite the append failure")
	}

	// Re-run as the failure message instructs, with nothing else changed:
	// the gate must accept the interrupted state and the update must
	// complete instead of refusing on the growth the CLI itself wrote.
	clusters.appendErr = nil
	result, err := runUpdate(t, server, clusters, cloud, "5.0.2")
	if err != nil {
		t.Fatalf("re-run failed: %v", err)
	}
	if !result.Applied || result.AlreadyPinned {
		t.Fatalf("result = %+v", result)
	}
	if len(clusters.appended) != 1 || clusters.appended[0] != secondRef {
		t.Fatalf("appended = %+v", clusters.appended)
	}
}
