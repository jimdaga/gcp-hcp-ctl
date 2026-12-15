package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"

	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/wifconfigtemplate"
	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	"google.golang.org/api/googleapi"
	iamv1 "google.golang.org/api/iam/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

const previewBaselineFixture = "../../wifconfigtemplate/testdata/wifconfigtemplate-baseline-golden.yaml"

// previewFixture decodes the published baseline contract for preview tests.
func previewFixture(t *testing.T) *gcpv1.WIFConfigTemplate {
	t.Helper()
	data, err := os.ReadFile(previewBaselineFixture)
	if err != nil {
		t.Fatal(err)
	}
	template := &gcpv1.WIFConfigTemplate{}
	if err := yaml.UnmarshalStrict(data, template); err != nil {
		t.Fatal(err)
	}
	return template
}

// previewCatalog serves a Version pinned to the golden template, plus the
// template itself. When mutate is set, the second template read serves
// mutated content to simulate a catalog race during preview.
func previewCatalog(t *testing.T, mutate bool) (*httptest.Server, gcpv1.WIFConfigTemplateReference) {
	t.Helper()
	template := previewFixture(t)
	verified := true
	template.Spec.Verified = &verified
	template.UID = "template-uid"
	digest, err := wifconfigtemplate.Digest(template.Spec)
	if err != nil {
		t.Fatal(err)
	}
	ref := gcpv1.WIFConfigTemplateReference{Name: template.Name, UID: "template-uid", Digest: digest}
	reads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/gcp.managed.openshift.io/v1/versions", "/apis/gcp.managed.openshift.io/v1/versions/5.0.2":
			version := &gcpv1.Version{}
			version.TypeMeta = metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "Version"}
			version.Name = "5.0.2"
			version.Generation = 7
			version.Spec.ChannelGroups = []string{"stable"}
			version.Spec.WIFConfigTemplateReference = &ref
			version.Status.Conditions = []metav1.Condition{{Type: "Available", Status: "True", ObservedGeneration: 7}}
			var response any = version
			if strings.HasSuffix(r.URL.Path, "/versions") {
				response = &gcpv1.VersionList{
					TypeMeta: metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "VersionList"},
					Items:    []gcpv1.Version{*version},
				}
			}
			if err := json.NewEncoder(w).Encode(response); err != nil {
				t.Errorf("encoding version: %v", err)
			}
		case "/apis/gcp.managed.openshift.io/v1/wifconfigtemplates/" + template.Name:
			reads++
			served := template
			if mutate && reads > 1 {
				served = template.DeepCopy()
				served.Spec.IAM.Roles[0].Permissions[0] += "x"
			}
			if err := json.NewEncoder(w).Encode(served); err != nil {
				t.Errorf("encoding template: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server, ref
}

// fakePreviewCloud is the read-only cloud seam fake.
type fakePreviewCloud struct {
	projectNumber  int64
	workerAccount  *iamv1.ServiceAccount
	workerErr      error
	roles          []*iamv1.Role
	roleListErr    error
	accounts       map[string]error
	pool           *iamv1.WorkloadIdentityPool
	poolErr        error
	provider       *iamv1.WorkloadIdentityPoolProvider
	providerErr    error
	permissions    map[string]iamv1.Permission
	permissionsErr error
	// defaultCompute overrides the project's Compute Engine default account;
	// empty serves the standard PROJECT_NUMBER-compute account.
	defaultCompute    string
	defaultComputeErr error
	// defaultAccount and defaultAccountErr answer reads of a non-standard
	// defaultCompute account.
	defaultAccount    *iamv1.ServiceAccount
	defaultAccountErr error
}

func (f *fakePreviewCloud) GetProjectNumber(_ context.Context) (int64, error) {
	return f.projectNumber, nil
}

func (f *fakePreviewCloud) GetDefaultComputeServiceAccount(_ context.Context) (string, error) {
	if f.defaultComputeErr != nil {
		return "", f.defaultComputeErr
	}
	if f.defaultCompute != "" {
		return f.defaultCompute, nil
	}
	return fmt.Sprintf("%d-compute@developer.gserviceaccount.com", f.projectNumber), nil
}

func (f *fakePreviewCloud) GetServiceAccountByEmail(_ context.Context, email string) (*iamv1.ServiceAccount, error) {
	if email == "123456789-compute@developer.gserviceaccount.com" {
		return f.workerAccount, f.workerErr
	}
	if f.defaultCompute != "" && email == f.defaultCompute {
		return f.defaultAccount, f.defaultAccountErr
	}
	err, found := f.accounts[email]
	if !found {
		return nil, &googleapi.Error{Code: 404, Message: "not found"}
	}
	if err != nil {
		return nil, err
	}
	return &iamv1.ServiceAccount{Email: email, UniqueId: "unique-" + email}, nil
}

// GetProjectRole serves one role from the fake list by role ID.
func (f *fakePreviewCloud) GetProjectRole(_ context.Context, id string) (*iamv1.Role, error) {
	for _, role := range f.roles {
		if roleID(role.Name) == id {
			return role, nil
		}
	}
	return nil, &googleapi.Error{Code: 404, Message: "not found"}
}

func (f *fakePreviewCloud) ListProjectRoles(_ context.Context) ([]*iamv1.Role, error) {
	if f.roleListErr != nil {
		return nil, f.roleListErr
	}
	return f.roles, nil
}

func (f *fakePreviewCloud) QueryTestablePermissions(_ context.Context) (map[string]iamv1.Permission, error) {
	if f.permissionsErr != nil {
		return nil, f.permissionsErr
	}
	return f.permissions, nil
}

func (f *fakePreviewCloud) GetWorkloadIdentityPool(_ context.Context, _ string) (*iamv1.WorkloadIdentityPool, error) {
	if f.pool != nil {
		return f.pool, nil
	}
	if f.poolErr != nil {
		return nil, f.poolErr
	}
	return nil, nil
}

func (f *fakePreviewCloud) GetWorkloadIdentityProvider(_ context.Context, _ string) (*iamv1.WorkloadIdentityPoolProvider, error) {
	if f.provider != nil {
		return f.provider, nil
	}
	if f.providerErr != nil {
		return nil, f.providerErr
	}
	return nil, nil
}

// fakeServiceChecker fakes the required-services check.
type fakeServiceChecker struct{ err error }

func (f fakeServiceChecker) CheckRequiredEnabled(_ context.Context) error { return f.err }

// allTestablePermissions marks every planned permission SUPPORTED.
func allTestablePermissions(t *testing.T, rendered *plan.Plan) map[string]iamv1.Permission {
	t.Helper()
	result := map[string]iamv1.Permission{}
	for _, role := range rendered.CustomRoles {
		for _, name := range role.Permissions {
			result[name] = iamv1.Permission{Name: name, CustomRolesSupportLevel: "SUPPORTED"}
		}
	}
	return result
}

// baselineCloud returns a green-field cloud: everything absent, worker SA
// present, all planned permissions supported.
func baselineCloud(t *testing.T) *fakePreviewCloud {
	t.Helper()
	notFound := &googleapi.Error{Code: 404, Message: "not found"}
	permissions := map[string]iamv1.Permission{}
	for _, role := range previewFixture(t).Spec.IAM.Roles {
		for _, name := range role.Permissions {
			permissions[name] = iamv1.Permission{Name: name, CustomRolesSupportLevel: "SUPPORTED"}
		}
	}
	return &fakePreviewCloud{
		projectNumber: 123456789,
		workerAccount: &iamv1.ServiceAccount{
			Email:    "123456789-compute@developer.gserviceaccount.com",
			UniqueId: "104329786789876543210",
		},
		accounts:    map[string]error{},
		permissions: permissions,
		poolErr:     notFound,
		providerErr: notFound,
	}
}

// previewInputs returns the preview options matching the golden fixture.
func previewInputs() *PreviewOptions {
	return &PreviewOptions{
		ProjectID:     "test-project",
		InfraID:       "abc",
		Version:       "5.0.2",
		ChannelGroup:  "stable",
		OIDCIssuerURL: "https://oidc.example.com/abc",
	}
}

// runPreview executes the preview against the given catalog server and cloud
// fake.
func runPreview(t *testing.T, server *httptest.Server, cloud *fakePreviewCloud, services serviceChecker) (*Preview, error) {
	t.Helper()
	client, err := platformapi.NewClientForTest(server.URL, "test-project")
	if err != nil {
		t.Fatal(err)
	}
	return previewInputs().Run(t.Context(), cloud, services, client.Versions(), client.WIFConfigTemplates())
}

// TestPreviewHappyPath checks the green-field preview is ready with the exact
// rendered resources and a fingerprint.
func TestPreviewHappyPath(t *testing.T) {
	server, _ := previewCatalog(t, false)
	cloud := baselineCloud(t)
	preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
	if err != nil {
		t.Fatal(err)
	}
	if !preview.Ready || len(preview.Blocking) != 0 {
		t.Fatalf("preview not ready: %v", preview.Blocking)
	}
	if preview.Worker.UniqueID != "104329786789876543210" || preview.Worker.Status != "EXISTS" {
		t.Fatalf("worker: %+v", preview.Worker)
	}
	if len(preview.CustomRoles) != 7 || len(preview.Accounts) != 7 {
		t.Fatalf("roles=%d accounts=%d", len(preview.CustomRoles), len(preview.Accounts))
	}
	for _, role := range preview.CustomRoles {
		if role.Status != ResourceCreate {
			t.Errorf("role %s: %s", role.ID, role.Status)
		}
	}
	if preview.Pool.Status != ResourceCreate || preview.Provider.Status != ResourceCreate {
		t.Fatalf("pool=%s provider=%s", preview.Pool.Status, preview.Provider.Status)
	}
	if preview.Services != "enabled" {
		t.Fatalf("services: %s", preview.Services)
	}
	if preview.Quota.Planned != 7 || preview.Quota.Headroom != customRoleQuotaLimit-7 || preview.Quota.Exceeded {
		t.Fatalf("quota: %+v", preview.Quota)
	}
	if !strings.HasPrefix(preview.Fingerprint, "sha256:") {
		t.Fatalf("fingerprint: %s", preview.Fingerprint)
	}
	if len(preview.Permissions) == 0 {
		t.Fatal("no permissions checked")
	}
}

// TestPreviewPermissionChecks verifies the permission-support gate covers
// every refusal class and that TESTING permissions warn instead of block.
func TestPreviewPermissionChecks(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mutate      func(map[string]iamv1.Permission)
		wantBlocked bool
		wantInList  string
	}{
		{name: "not supported", mutate: func(p map[string]iamv1.Permission) { markFirst(p, "NOT_SUPPORTED") }, wantBlocked: true, wantInList: "not supported in custom roles"},
		{name: "testing warns but does not block", mutate: func(p map[string]iamv1.Permission) { markFirst(p, "TESTING") }, wantBlocked: false, wantInList: "TESTING custom-role support"},
		{name: "unknown level", mutate: func(p map[string]iamv1.Permission) { markFirst(p, "WEIRD") }, wantBlocked: true, wantInList: "unknown custom-role support level"},
		{name: "untestable", mutate: func(p map[string]iamv1.Permission) { removeFirst(p) }, wantBlocked: true, wantInList: "not testable on this project"},
		{name: "api disabled", mutate: func(p map[string]iamv1.Permission) { disableFirst(p) }, wantBlocked: true, wantInList: "disabled Google Cloud API"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := previewCatalog(t, false)
			cloud := baselineCloud(t)
			rendered, err := plan.Build(previewFixture(t).Spec, plan.Input{
				ProjectID: "test-project", ProjectNumber: "123456789", InfraID: "abc",
				WorkerServiceAccount: "123456789-compute@developer.gserviceaccount.com",
				OIDCIssuerURL:        "https://oidc.example.com/abc",
				SourceReference:      gcpv1.WIFConfigTemplateReference{Name: "5.0.0", UID: "template-uid", Digest: "sha256:" + strings.Repeat("0", 64)},
			})
			if err != nil {
				t.Fatal(err)
			}
			cloud.permissions = allTestablePermissions(t, rendered)
			tc.mutate(cloud.permissions)
			preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
			if err != nil {
				t.Fatal(err)
			}
			if preview.Ready == tc.wantBlocked {
				t.Fatalf("ready = %v, want blocked = %v", preview.Ready, tc.wantBlocked)
			}
			found := false
			for _, reason := range preview.Warnings {
				if strings.Contains(reason, tc.wantInList) {
					found = true
				}
			}
			for _, reason := range preview.Blocking {
				if strings.Contains(reason, tc.wantInList) {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing %q in warnings %v or blocking %v", tc.wantInList, preview.Warnings, preview.Blocking)
			}
		})
	}
}

func TestPreviewPermissionTestingAlongsideBlocking(t *testing.T) {
	server, _ := previewCatalog(t, false)
	cloud := baselineCloud(t)
	rendered, err := plan.Build(previewFixture(t).Spec, plan.Input{
		ProjectID: "test-project", ProjectNumber: "123456789", InfraID: "abc",
		WorkerServiceAccount: "123456789-compute@developer.gserviceaccount.com",
		OIDCIssuerURL:        "https://oidc.example.com/abc",
		SourceReference:      gcpv1.WIFConfigTemplateReference{Name: "5.0.0", UID: "template-uid", Digest: "sha256:" + strings.Repeat("0", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	cloud.permissions = allTestablePermissions(t, rendered)
	names := make([]string, 0, len(cloud.permissions))
	for name := range cloud.permissions {
		names = append(names, name)
	}
	sort.Strings(names)
	cloud.permissions[names[0]] = iamv1.Permission{Name: names[0], CustomRolesSupportLevel: "TESTING"}
	cloud.permissions[names[1]] = iamv1.Permission{Name: names[1], CustomRolesSupportLevel: "NOT_SUPPORTED"}

	preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Ready {
		t.Fatal("expected NOT_SUPPORTED to block the run")
	}
	var testingWarned, notSupportedBlocked bool
	for _, reason := range preview.Warnings {
		if strings.Contains(reason, "TESTING custom-role support") {
			testingWarned = true
		}
	}
	for _, reason := range preview.Blocking {
		if strings.Contains(reason, "not supported in custom roles") {
			notSupportedBlocked = true
		}
	}
	if !testingWarned {
		t.Errorf("missing TESTING warning in %v", preview.Warnings)
	}
	if !notSupportedBlocked {
		t.Errorf("missing NOT_SUPPORTED blocking condition in %v", preview.Blocking)
	}
}

func markFirst(permissions map[string]iamv1.Permission, level string) {
	for name := range permissions {
		permissions[name] = iamv1.Permission{Name: name, CustomRolesSupportLevel: level}
		return
	}
}

func removeFirst(permissions map[string]iamv1.Permission) {
	for name := range permissions {
		delete(permissions, name)
		return
	}
}

func disableFirst(permissions map[string]iamv1.Permission) {
	for name := range permissions {
		permissions[name] = iamv1.Permission{Name: name, ApiDisabled: true}
		return
	}
}

// TestPreviewRoleFindings checks collision, exact match and tombstone
// classification plus quota accounting.
func TestPreviewRoleFindings(t *testing.T) {
	renderedRoleID := func() string {
		// infra ID "abc" hex-encodes to 616263.
		return "hcp_616263_hcpCloudControllerProject"
	}()
	for _, tc := range []struct {
		name     string
		roles    []*iamv1.Role
		status   ResourceStatus
		blocking bool
	}{
		{
			name:     "exists with different permissions",
			roles:    []*iamv1.Role{{Name: "projects/test-project/roles/" + renderedRoleID, IncludedPermissions: []string{"other.permission"}, Etag: "e"}},
			status:   ResourceCollision,
			blocking: true,
		},
		{
			name: "exists matching",
			roles: []*iamv1.Role{{Name: "projects/test-project/roles/" + renderedRoleID,
				IncludedPermissions: permissionsOfRole(t, "hcpCloudControllerProject"), Etag: "e"}},
			status: ResourceExistsMatches,
		},
		{
			name:     "soft-deleted tombstone",
			roles:    []*iamv1.Role{{Name: "projects/test-project/roles/" + renderedRoleID, Deleted: true, Etag: "e"}},
			status:   ResourceTombstone,
			blocking: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := previewCatalog(t, false)
			cloud := baselineCloud(t)
			cloud.roles = tc.roles
			preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
			if err != nil {
				t.Fatal(err)
			}
			if preview.Ready != !tc.blocking {
				t.Fatalf("ready=%t blocking=%v", preview.Ready, preview.Blocking)
			}
			for _, finding := range preview.CustomRoles {
				if finding.ID == renderedRoleID && finding.Status != tc.status {
					t.Fatalf("status = %s, want %s", finding.Status, tc.status)
				}
			}
		})
	}
}

// TestPreviewQuotaExceeded checks headroom accounting blocks an over-quota
// plan.
func TestPreviewQuotaExceeded(t *testing.T) {
	server, _ := previewCatalog(t, false)
	cloud := baselineCloud(t)
	for i := 0; i < customRoleQuotaLimit; i++ {
		cloud.roles = append(cloud.roles, &iamv1.Role{Name: fmt.Sprintf("projects/test-project/roles/filler-%d", i), Etag: "e"})
	}
	preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Ready || !preview.Quota.Exceeded {
		t.Fatalf("quota: %+v blocking=%v", preview.Quota, preview.Blocking)
	}
}

// TestPreviewQuotaCountsDeletedRoles checks soft-deleted roles count toward
// the per-project limit, because Google keeps them counted until purged.
func TestPreviewQuotaCountsDeletedRoles(t *testing.T) {
	server, _ := previewCatalog(t, false)
	cloud := baselineCloud(t)
	for i := 0; i < customRoleQuotaLimit; i++ {
		deleted := i == 0
		cloud.roles = append(cloud.roles, &iamv1.Role{
			Name:    fmt.Sprintf("projects/test-project/roles/filler-%d", i),
			Etag:    "e",
			Deleted: deleted,
		})
	}
	preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Quota.Existing != customRoleQuotaLimit {
		t.Fatalf("existing = %d, want %d (soft-deleted roles must count)", preview.Quota.Existing, customRoleQuotaLimit)
	}
	if preview.Ready || !preview.Quota.Exceeded {
		t.Fatalf("quota: %+v blocking=%v", preview.Quota, preview.Blocking)
	}
}

// permissionsOfRole returns the baseline permission set of a logical role.
func permissionsOfRole(t *testing.T, logicalName string) []string {
	t.Helper()
	for _, role := range previewFixture(t).Spec.IAM.Roles {
		if role.Name == logicalName {
			return role.Permissions
		}
	}
	t.Fatalf("role %s not found", logicalName)
	return nil
}

// TestPreviewWorkerMissing checks a missing default Compute account blocks
// and is never created.
func TestPreviewWorkerMissing(t *testing.T) {
	server, _ := previewCatalog(t, false)
	cloud := baselineCloud(t)
	cloud.workerAccount = nil
	cloud.workerErr = &googleapi.Error{Code: 404, Message: "not found"}
	preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Ready || preview.Worker.Status != "MISSING" {
		t.Fatalf("worker: %+v blocking=%v", preview.Worker, preview.Blocking)
	}
}

// TestPreviewServicesDisabled checks a disabled required service blocks with
// the enable hint.
func TestPreviewServicesDisabled(t *testing.T) {
	server, _ := previewCatalog(t, false)
	preview, err := runPreview(t, server, baselineCloud(t), fakeServiceChecker{err: errors.New("required Google Cloud services are not enabled in project test-project: dns.googleapis.com\n\n    gcloud services enable dns.googleapis.com --project test-project")})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Ready || preview.Services != "not enabled" {
		t.Fatalf("services: %s blocking=%v", preview.Services, preview.Blocking)
	}
	found := false
	for _, reason := range preview.Blocking {
		if strings.Contains(reason, "gcloud services enable") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing enable hint: %v", preview.Blocking)
	}
}

// TestPreviewFederationFindings checks pool tombstones and provider issuer
// collisions block, and existing resources report unowned.
func TestPreviewFederationFindings(t *testing.T) {
	for _, tc := range []struct {
		name     string
		pool     *iamv1.WorkloadIdentityPool
		provider *iamv1.WorkloadIdentityPoolProvider
		blocking string
	}{
		{name: "deleted pool", pool: &iamv1.WorkloadIdentityPool{Name: "p", State: "DELETED"}, blocking: "soft-deleted"},
		{name: "deleted provider", provider: &iamv1.WorkloadIdentityPoolProvider{Name: "p", State: "DELETED"}, blocking: "soft-deleted"},
		{name: "provider issuer collision", provider: &iamv1.WorkloadIdentityPoolProvider{Name: "p", Oidc: &iamv1.Oidc{IssuerUri: "https://other.example.com/abc"}}, blocking: "refusing to repoint trust"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := previewCatalog(t, false)
			cloud := baselineCloud(t)
			cloud.pool = tc.pool
			cloud.provider = tc.provider
			preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
			if err != nil {
				t.Fatal(err)
			}
			if preview.Ready {
				t.Fatalf("accepted: %v", preview.Blocking)
			}
			found := false
			for _, reason := range preview.Blocking {
				if strings.Contains(reason, tc.blocking) {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing %q: %v", tc.blocking, preview.Blocking)
			}
		})
	}
}

// TestPreviewExistingAccountsReportUnowned checks existing component accounts
// are informational in preview.
func TestPreviewExistingAccountsReportUnowned(t *testing.T) {
	server, _ := previewCatalog(t, false)
	cloud := baselineCloud(t)
	cloud.accounts["abc-cloud-controller@test-project.iam.gserviceaccount.com"] = nil
	preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
	if err != nil {
		t.Fatal(err)
	}
	if !preview.Ready {
		t.Fatalf("existing account blocked preview: %v", preview.Blocking)
	}
	for _, account := range preview.Accounts {
		want := ResourceCreate
		if account.Component == "cloud-controller" {
			want = ResourceExistsUnowned
		}
		if account.Status != want {
			t.Fatalf("account %s: %s, want %s", account.Component, account.Status, want)
		}
	}
}

// TestPreviewCatalogRace checks a contract change during preview fails the
// run rather than reporting a stale plan.
func TestPreviewCatalogRace(t *testing.T) {
	server, _ := previewCatalog(t, true)
	_, err := runPreview(t, server, baselineCloud(t), fakeServiceChecker{})
	if err == nil || !strings.Contains(err.Error(), "contract changed during preview") {
		t.Fatalf("error = %v", err)
	}
}

// TestValidateCatalogFlow checks the flag matrix of the catalog-driven flow.
func TestValidateCatalogFlow(t *testing.T) {
	for _, tc := range []struct {
		name          string
		opts          *CreateOptions
		expectedError string
	}{
		{name: "When version is set it should pass", opts: &CreateOptions{Version: "5.0.2", ChannelGroup: "stable", InfraID: "abc"}},
		{name: "When version is missing it should error", opts: &CreateOptions{}, expectedError: "--version is required"},
		{name: "When channel group is empty it should error", opts: &CreateOptions{Version: "5.0.2"}, expectedError: "--channel-group is required"},
		{name: "When no infra ID source is given it should error", opts: &CreateOptions{Version: "5.0.2", ChannelGroup: "stable"}, expectedError: "an infra ID is required"},
		{name: "When both infra ID sources are given it should error", opts: &CreateOptions{Version: "5.0.2", ChannelGroup: "stable", InfraID: "abc", ClusterName: "my-cluster"}, expectedError: "not both"},
		{name: "When only cluster name is given it should pass", opts: &CreateOptions{Version: "5.0.2", ChannelGroup: "stable", ClusterName: "my-cluster"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.opts.validateCatalogFlow()
			if tc.expectedError == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.expectedError) {
				t.Fatalf("error = %v, want %q", err, tc.expectedError)
			}
		})
	}
}

// TestRenderPreview checks the text rendering includes statuses, findings and
// the zero-write footer.
func TestRenderPreview(t *testing.T) {
	server, _ := previewCatalog(t, false)
	preview, err := runPreview(t, server, baselineCloud(t), fakeServiceChecker{})
	if err != nil {
		t.Fatal(err)
	}
	preview.Warnings = []string{"permission compute.addresses.createInternal is in TESTING custom-role support (Google may change it); the catalog contract pins it, so the run proceeds"}
	var out strings.Builder
	if err := renderPreview(&out, preview); err != nil {
		t.Fatal(err)
	}
	rendered := out.String()
	for _, want := range []string{
		"Version: 5.0.2 (channel group: stable)",
		"Contract: \"5.0.0\" (UID: \"template-uid\", digest: sha256:",
		"Worker service account: 123456789-compute@developer.gserviceaccount.com: EXISTS (unique ID: 104329786789876543210)",
		"Plan fingerprint: sha256:",
		"hcp_616263_hcpCloudControllerProject",
		"Workload identity pool abc-wi-pool: CREATE",
		"Required Google Cloud services: enabled",
		"Warnings (1):",
		"TESTING custom-role support",
		"Preflight: READY",
		"Nothing has been created yet.",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("missing %q in:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "BLOCKED") {
		t.Fatalf("unexpected blocking rendering:\n%s", rendered)
	}
}

func TestPreviewMinorVersionRefusesUnavailableLatest(t *testing.T) {
	release := gcpv1.Version{
		TypeMeta:   metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "Version"},
		ObjectMeta: metav1.ObjectMeta{Name: "5.0.2", Generation: 7},
		Spec:       gcpv1.VersionSpec{ChannelGroups: []string{"stable"}},
		Status:     gcpv1.VersionStatus{Conditions: []metav1.Condition{{Type: "Available", Status: "False", ObservedGeneration: 7}}},
	}
	older := *release.DeepCopy()
	older.Name = "5.0.1"
	older.Status.Conditions[0].Status = "True"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var response any
		switch r.URL.Path {
		case "/apis/gcp.managed.openshift.io/v1/versions":
			response = &gcpv1.VersionList{
				TypeMeta: metav1.TypeMeta{APIVersion: gcpv1.GroupVersion.String(), Kind: "VersionList"},
				Items:    []gcpv1.Version{older, release},
			}
		case "/apis/gcp.managed.openshift.io/v1/versions/5.0.2":
			response = &release
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	client, err := platformapi.NewClientForTest(server.URL, "test-project")
	if err != nil {
		t.Fatal(err)
	}
	opts := previewInputs()
	opts.Version = "5.0"
	preview, err := opts.Run(t.Context(), nil, nil, client.Versions(), client.WIFConfigTemplates())
	if err == nil || !strings.Contains(err.Error(), "not currently available") || preview != nil {
		t.Fatalf("preview = %v, error = %v, want newest release to fail closed", preview, err)
	}
}

// legacyDefaultCompute is a legacy Developers Console default Compute
// account: some older projects report it as the Compute Engine default
// instead of the standard PROJECT_NUMBER-compute account.
const legacyDefaultCompute = "123456789-0e9slvv63c1s4tqgsbsqlv8imruusjr9@developer.gserviceaccount.com"

// TestPreviewProjectDefaultCompute checks the preview discovers the project's
// Compute Engine default account and plans the worker grants on it when it is
// not the standard account. NodePool VMs boot with the project default, so
// planning only on the standard account leaves CAPG unable to create VMs.
func TestPreviewProjectDefaultCompute(t *testing.T) {
	t.Run("When the project default is the standard account it should plan no extra grants", func(t *testing.T) {
		server, _ := previewCatalog(t, false)
		preview, err := runPreview(t, server, baselineCloud(t), fakeServiceChecker{})
		if err != nil {
			t.Fatal(err)
		}
		if preview.Worker.ProjectDefault != nil || preview.Plan.DefaultComputeServiceAccount != "" {
			t.Fatalf("unexpected project default finding: %+v plan=%q", preview.Worker.ProjectDefault, preview.Plan.DefaultComputeServiceAccount)
		}
		for _, grant := range preview.Plan.WorkerServiceAccountGrants {
			if grant.OnServiceAccount != preview.Plan.WorkerServiceAccount {
				t.Fatalf("grant on %s, want only the worker account", grant.OnServiceAccount)
			}
		}
	})

	t.Run("When the project default is a legacy account it should plan grants on it and warn", func(t *testing.T) {
		server, _ := previewCatalog(t, false)
		cloud := baselineCloud(t)
		cloud.defaultCompute = legacyDefaultCompute
		cloud.defaultAccount = &iamv1.ServiceAccount{Email: legacyDefaultCompute, UniqueId: "legacy-uid"}
		preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
		if err != nil {
			t.Fatal(err)
		}
		if !preview.Ready {
			t.Fatalf("preview blocked: %v", preview.Blocking)
		}
		finding := preview.Worker.ProjectDefault
		if finding == nil || finding.Email != legacyDefaultCompute || finding.Status != "EXISTS" || finding.UniqueID != "legacy-uid" {
			t.Fatalf("project default finding = %+v", finding)
		}
		onDefault := 0
		for _, grant := range preview.Plan.WorkerServiceAccountGrants {
			if grant.OnServiceAccount == legacyDefaultCompute {
				onDefault++
			}
		}
		if onDefault == 0 || onDefault*2 != len(preview.Plan.WorkerServiceAccountGrants) {
			t.Fatalf("grants on project default = %d of %d, want half", onDefault, len(preview.Plan.WorkerServiceAccountGrants))
		}
		if !strings.Contains(strings.Join(preview.Warnings, "\n"), legacyDefaultCompute) {
			t.Fatalf("warnings %v do not name the project default", preview.Warnings)
		}
	})

	t.Run("When the project default account does not exist it should block", func(t *testing.T) {
		server, _ := previewCatalog(t, false)
		cloud := baselineCloud(t)
		cloud.defaultCompute = legacyDefaultCompute
		cloud.defaultAccountErr = &googleapi.Error{Code: 404, Message: "not found"}
		preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
		if err != nil {
			t.Fatal(err)
		}
		if preview.Ready || preview.Worker.ProjectDefault == nil || preview.Worker.ProjectDefault.Status != "MISSING" {
			t.Fatalf("ready=%v finding=%+v blocking=%v", preview.Ready, preview.Worker.ProjectDefault, preview.Blocking)
		}
	})

	t.Run("When the project default cannot be read it should fail", func(t *testing.T) {
		server, _ := previewCatalog(t, false)
		cloud := baselineCloud(t)
		cloud.defaultComputeErr = &googleapi.Error{Code: 403, Message: "compute.projects.get denied"}
		if _, err := runPreview(t, server, cloud, fakeServiceChecker{}); err == nil || !strings.Contains(err.Error(), "default Compute Engine service account") {
			t.Fatalf("err = %v, want default Compute Engine service account read error", err)
		}
	})
}

// TestPreviewRejectsCrossProjectDefault checks preflight refuses a project
// default owned by another project before any resource is planned or
// created.
func TestPreviewRejectsCrossProjectDefault(t *testing.T) {
	server, _ := previewCatalog(t, false)
	cloud := baselineCloud(t)
	cloud.defaultCompute = "custom-default@other-project.iam.gserviceaccount.com"
	preview, err := runPreview(t, server, cloud, fakeServiceChecker{})
	if err == nil || !strings.Contains(err.Error(), "belongs to another project") {
		t.Fatalf("err = %v, want cross-project rejection", err)
	}
	if preview != nil {
		t.Fatalf("preview = %+v, want none: nothing may be applied", preview)
	}
}

// TestPreviewRejectsMissingProjectDefault checks a project that reports no
// default service account is refused with a remedy that matches the cause.
func TestPreviewRejectsMissingProjectDefault(t *testing.T) {
	server, _ := previewCatalog(t, false)
	cloud := baselineCloud(t)
	cloud.defaultComputeErr = fmt.Errorf("project test-project: %w", gcpiam.ErrNoDefaultServiceAccount)
	_, err := runPreview(t, server, cloud, fakeServiceChecker{})
	if !errors.Is(err, gcpiam.ErrNoDefaultServiceAccount) || !strings.Contains(err.Error(), "set a project default service account") || strings.Contains(err.Error(), "compute.projects.get") {
		t.Fatalf("err = %v, want the no-default cause with its own remedy", err)
	}
}
