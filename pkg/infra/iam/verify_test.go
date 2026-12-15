package iam

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/openshift-online/gcp-hcp-ctl/internal/exit"
	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/wifconfigtemplate"
	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	"github.com/spf13/cobra"
	cloudresourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/googleapi"
	iamv1 "google.golang.org/api/iam/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// fakeVerifyCloud extends the preview fake with IAM policy reads.
type fakeVerifyCloud struct {
	*fakePreviewCloud
	projectPolicy     *cloudresourcemanager.Policy
	projectPolicyErr  error
	accountPolicies   map[string]*iamv1.Policy
	accountPolicyErrs map[string]error
}

func (f *fakeVerifyCloud) GetProjectIAMPolicy(context.Context) (*cloudresourcemanager.Policy, error) {
	if f.projectPolicyErr != nil {
		return nil, f.projectPolicyErr
	}
	return f.projectPolicy, nil
}

func (f *fakeVerifyCloud) GetServiceAccountIAMPolicy(_ context.Context, resource string) (*iamv1.Policy, error) {
	if err, found := f.accountPolicyErrs[resource]; found {
		return nil, err
	}
	return f.accountPolicies[resource], nil
}

// fakeClusters serves one Cluster.
type fakeClusters struct {
	cluster *gcpv1.Cluster
	err     error
}

func (f fakeClusters) Get(_ context.Context, _, _ string) (*gcpv1.Cluster, error) {
	return f.cluster, f.err
}

// Namespace mirrors the platform client's choke point in tests: the
// namespace is the project ID today.
func (f fakeClusters) Namespace(projectID string) (string, error) {
	return projectID, nil
}

// fakeTemplates serves templates by name.
type fakeTemplates struct {
	templates map[string]*gcpv1.WIFConfigTemplate
	err       error
}

func (f fakeTemplates) Get(_ context.Context, name string) (*gcpv1.WIFConfigTemplate, error) {
	if f.err != nil {
		return nil, f.err
	}
	template, found := f.templates[name]
	if !found {
		return nil, fmt.Errorf("template %s not found", name)
	}
	return template, nil
}

// verifyFixture renders the baseline contract for a cluster and returns the
// cluster, the template map and the rendered plan.
func verifyFixture(t *testing.T) (*gcpv1.Cluster, map[string]*gcpv1.WIFConfigTemplate, *plan.Plan) {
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
	rendered, err := plan.Build(template.Spec, plan.Input{
		ProjectID:            "test-project",
		ProjectNumber:        "123456789",
		InfraID:              "abc",
		WorkerServiceAccount: "123456789-compute@developer.gserviceaccount.com",
		OIDCIssuerURL:        "https://oidc.example.com/abc",
		SourceReference:      ref,
	})
	if err != nil {
		t.Fatal(err)
	}
	return verifyCluster(rendered, ref), map[string]*gcpv1.WIFConfigTemplate{template.Name: template}, rendered
}

// verifyCluster builds a Cluster wired to the rendered plan the way
// cluster create wires a complete receipt.
func verifyCluster(rendered *plan.Plan, applications ...gcpv1.WIFConfigTemplateReference) *gcpv1.Cluster {
	email := func(component string) string {
		for _, account := range rendered.ServiceAccounts {
			if account.Component == component {
				return account.Email
			}
		}
		return ""
	}
	return &gcpv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "my-cluster"},
		Spec: gcpv1.ClusterSpec{
			InfraID:   rendered.InfraID,
			IssuerURL: rendered.OIDCIssuerURL,
			Platform: gcpv1.ClusterPlatformSpec{
				Type: "GCP",
				GCP: &gcpv1.GCPClusterPlatform{
					ProjectID: rendered.ProjectID,
					WorkloadIdentity: gcpv1.WorkloadIdentitySpec{
						ProjectNumber: rendered.ProjectNumber,
						PoolID:        rendered.WorkloadIdentityPool,
						ProviderID:    rendered.WorkloadIdentityProvider.ID,
						ServiceAccountsRef: &gcpv1.ServiceAccountsRef{
							ControlPlaneEmail:    email("ctrlplane-op"),
							NodePoolEmail:        email("nodepool-mgmt"),
							CloudControllerEmail: email("cloud-controller"),
							StorageEmail:         email("gcp-pd-csi"),
							ImageRegistryEmail:   email("image-registry"),
							NetworkEmail:         email("cloud-network"),
						},
					},
					IAM: &gcpv1.ClusterIAMSpec{
						WorkerServiceAccount: rendered.WorkerServiceAccount,
						TemplateApplications: applications,
					},
				},
			},
		},
	}
}

// inSyncCloud builds the cloud state matching a rendered plan exactly.
func inSyncCloud(t *testing.T, rendered *plan.Plan) *fakeVerifyCloud {
	t.Helper()
	base := baselineCloud(t)
	accounts := map[string]error{}
	for _, account := range rendered.ServiceAccounts {
		accounts[account.Email] = nil
	}
	base.accounts = accounts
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

	projectPolicy := &cloudresourcemanager.Policy{}
	for _, binding := range rendered.ProjectRoleBindings {
		projectPolicy.Bindings = append(projectPolicy.Bindings, &cloudresourcemanager.Binding{
			Role:    binding.Role,
			Members: []string{binding.Member},
		})
	}
	accountPolicies := map[string]*iamv1.Policy{}
	for _, binding := range rendered.WorkloadIdentityBindings {
		resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, binding.ServiceAccountEmail)
		policy := accountPolicies[resource]
		if policy == nil {
			policy = &iamv1.Policy{}
			accountPolicies[resource] = policy
		}
		policy.Bindings = append(policy.Bindings, &iamv1.Binding{
			Role:    binding.Role,
			Members: []string{binding.Member},
		})
	}
	workerResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, rendered.WorkerServiceAccount)
	for _, grant := range rendered.WorkerServiceAccountGrants {
		policy := accountPolicies[workerResource]
		if policy == nil {
			policy = &iamv1.Policy{}
			accountPolicies[workerResource] = policy
		}
		policy.Bindings = append(policy.Bindings, &iamv1.Binding{
			Role:    grant.Role,
			Members: []string{grant.Member},
		})
	}
	return &fakeVerifyCloud{
		fakePreviewCloud:  base,
		projectPolicy:     projectPolicy,
		accountPolicies:   accountPolicies,
		accountPolicyErrs: map[string]error{},
	}
}

// runVerify runs the engine against the fakes.
func runVerify(t *testing.T, cluster *gcpv1.Cluster, templates map[string]*gcpv1.WIFConfigTemplate, cloud *fakeVerifyCloud) (*Verification, error) {
	t.Helper()
	return (&VerifyOptions{ProjectID: "test-project", ClusterName: "my-cluster"}).Run(
		t.Context(), fakeClusters{cluster: cluster}, fakeTemplates{templates: templates}, cloud)
}

// TestVerifyInSync checks a cloud matching the cluster's pinned contract
// renders every finding MATCHES.
func TestVerifyInSync(t *testing.T) {
	cluster, templates, rendered := verifyFixture(t)
	verification, err := runVerify(t, cluster, templates, inSyncCloud(t, rendered))
	if err != nil {
		t.Fatal(err)
	}
	if !verification.InSync {
		t.Fatalf("expected in sync, drift = %d: %+v", verification.DriftCount(), verification)
	}
	for _, status := range verification.findings() {
		if status != StatusMatches {
			t.Fatalf("unexpected finding %q", status)
		}
	}
	if len(verification.Roles) != len(rendered.CustomRoles) {
		t.Fatalf("roles = %d, want %d", len(verification.Roles), len(rendered.CustomRoles))
	}
	if len(verification.Applications) != 1 || !verification.Applications[0].Verified {
		t.Fatalf("applications = %+v", verification.Applications)
	}
}

func TestVerifyConfigurationBeforeClusterCreation(t *testing.T) {
	for _, missingRole := range []bool{false, true} {
		name := "matching customer-managed IAM"
		if missingRole {
			name = "missing role is a failure rather than a creation plan"
		}
		t.Run(name, func(t *testing.T) {
			cluster, templates, rendered := verifyFixture(t)
			cloud := inSyncCloud(t, rendered)
			if missingRole {
				cloud.roles = cloud.roles[1:]
			}
			verification, err := (&VerifyOptions{ProjectID: "test-project"}).VerifyConfiguration(
				t.Context(), cluster, fakeTemplates{templates: templates}, cloud)
			if err != nil {
				t.Fatal(err)
			}
			if verification.InSync == missingRole {
				t.Fatalf("inSync = %v, findings = %+v", verification.InSync, verification)
			}
		})
	}
}

// TestVerifyDrift checks each drift class is reported.
func TestVerifyDrift(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(t *testing.T, cluster *gcpv1.Cluster, cloud *fakeVerifyCloud, rendered *plan.Plan)
		find   func(v *Verification) (string, bool)
		// expectInSync marks cases whose mutation is not drift; the runner
		// skips the out-of-sync assertion for them.
		expectInSync bool
	}{
		{
			name: "missing custom role",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, rendered *plan.Plan) {
				cloud.roles = cloud.roles[1:]
			},
			find: func(v *Verification) (string, bool) {
				return v.Roles[0].ID, v.Roles[0].Status == StatusMissing
			},
		},
		{
			name: "diverged custom role permissions",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				cloud.roles[0].IncludedPermissions = append(cloud.roles[0].IncludedPermissions, "compute.foreign.extra")
			},
			find: func(v *Verification) (string, bool) {
				return v.Roles[0].ID, v.Roles[0].Status == StatusDiverged && strings.Contains(v.Roles[0].Detail, "extra: compute.foreign.extra")
			},
		},
		{
			name: "tombstoned custom role",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				cloud.roles[0].Deleted = true
			},
			find: func(v *Verification) (string, bool) {
				return v.Roles[0].ID, v.Roles[0].Status == StatusTombstone
			},
		},
		{
			name: "missing component service account",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, rendered *plan.Plan) {
				delete(cloud.accounts, rendered.ServiceAccounts[0].Email)
			},
			find: func(v *Verification) (string, bool) {
				return v.Accounts[0].ID, v.Accounts[0].Status == StatusMissing
			},
		},
		{
			name: "missing workload identity pool",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				cloud.pool = nil
				cloud.poolErr = googleapi404
			},
			find: func(v *Verification) (string, bool) {
				return v.Pool.ID, v.Pool.Status == StatusMissing
			},
		},
		{
			name: "tombstoned workload identity provider",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				cloud.provider.State = "DELETED"
			},
			find: func(v *Verification) (string, bool) {
				return v.Provider.ID, v.Provider.Status == StatusTombstone
			},
		},
		{
			name: "diverged provider issuer",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				cloud.provider.Oidc.IssuerUri = "https://other.example.com/abc"
			},
			find: func(v *Verification) (string, bool) {
				return v.Provider.ID, v.Provider.Status == StatusDiverged && v.Provider.ActualIssuer == "https://other.example.com/abc"
			},
		},
		{
			name: "missing project grant",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				b := cloud.projectPolicy.Bindings[0]
				b.Members = b.Members[1:]
			},
			find: func(v *Verification) (string, bool) {
				return v.Grants[0].Member, v.Grants[0].Status == StatusMissing
			},
		},
		{
			name: "extra project grant member",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				b := cloud.projectPolicy.Bindings[0]
				b.Members = append(b.Members, "serviceAccount:intruder@test-project.iam.gserviceaccount.com")
			},
			find: func(v *Verification) (string, bool) {
				for _, g := range v.Grants {
					if g.Status == StatusExtra && g.Member == "serviceAccount:intruder@test-project.iam.gserviceaccount.com" {
						return g.Member, true
					}
				}
				return "", false
			},
		},
		{
			name: "conditional project grant does not satisfy the plan",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				cloud.projectPolicy.Bindings[0].Condition = &cloudresourcemanager.Expr{Expression: "false"}
			},
			find: func(v *Verification) (string, bool) {
				for _, g := range v.Grants {
					if g.On == "project" && g.Status == StatusMissing && strings.Contains(g.Detail, "conditional binding") {
						return g.Member, true
					}
				}
				return "", false
			},
		},
		{
			name: "conditional WIF grant does not satisfy the plan",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, rendered *plan.Plan) {
				resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, rendered.WorkloadIdentityBindings[0].ServiceAccountEmail)
				cloud.accountPolicies[resource].Bindings[0].Condition = &iamv1.Expr{
					Expression: `request.time < timestamp("2020-01-01T00:00:00Z")`,
					Title:      "expired",
				}
			},
			find: func(v *Verification) (string, bool) {
				for _, g := range v.Grants {
					if g.On != "project" && g.On != v.Worker.ID && g.Status == StatusMissing && strings.Contains(g.Detail, "conditional binding") {
						return g.Member, true
					}
				}
				return "", false
			},
		},
		{
			name: "conditional worker actAs grant does not satisfy the plan",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, rendered *plan.Plan) {
				resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, rendered.WorkerServiceAccount)
				cloud.accountPolicies[resource].Bindings[0].Condition = &iamv1.Expr{Expression: "false"}
			},
			find: func(v *Verification) (string, bool) {
				for _, g := range v.Grants {
					if g.On == v.Worker.ID && g.Status == StatusMissing && strings.Contains(g.Detail, "conditional binding") {
						return g.Member, true
					}
				}
				return "", false
			},
		},
		{
			name: "conditional binding alongside the unconditional one still matches",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				b := cloud.projectPolicy.Bindings[0]
				conditional := *b
				conditional.Condition = &cloudresourcemanager.Expr{Expression: "false"}
				cloud.projectPolicy.Bindings = append(cloud.projectPolicy.Bindings, &conditional)
			},
			find: func(v *Verification) (string, bool) {
				for _, g := range v.Grants {
					if strings.Contains(g.Detail, "conditional binding") {
						return g.Member, false
					}
				}
				return "", v.InSync
			},
			expectInSync: true,
		},
		{
			name: "missing WIF binding member",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, rendered *plan.Plan) {
				resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, rendered.WorkloadIdentityBindings[0].ServiceAccountEmail)
				cloud.accountPolicies[resource].Bindings[0].Members = nil
			},
			find: func(v *Verification) (string, bool) {
				for _, g := range v.Grants {
					if g.On != "project" && g.Member != "" && g.Status == StatusMissing {
						return g.Member, true
					}
				}
				return "", false
			},
		},
		{
			name: "extra WIF binding member",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, rendered *plan.Plan) {
				resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, rendered.WorkloadIdentityBindings[0].ServiceAccountEmail)
				b := cloud.accountPolicies[resource].Bindings[0]
				b.Members = append(b.Members, "principal://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/other/subject/other")
			},
			find: func(v *Verification) (string, bool) {
				for _, g := range v.Grants {
					if g.Status == StatusExtra && strings.Contains(g.Member, "/other/subject/other") {
						return g.Member, true
					}
				}
				return "", false
			},
		},
		{
			name: "missing worker actAs grant",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, rendered *plan.Plan) {
				resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, rendered.WorkerServiceAccount)
				cloud.accountPolicies[resource].Bindings[0].Members = cloud.accountPolicies[resource].Bindings[0].Members[1:]
			},
			find: func(v *Verification) (string, bool) {
				for _, g := range v.Grants {
					if g.On == v.Worker.ID && g.Status == StatusMissing {
						return g.Member, true
					}
				}
				return "", false
			},
		},
		{
			name: "worker actAs grant held by another installation is not drift",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, rendered *plan.Plan) {
				resource := fmt.Sprintf("projects/%s/serviceAccounts/%s", rendered.ProjectID, rendered.WorkerServiceAccount)
				b := cloud.accountPolicies[resource].Bindings[0]
				b.Members = append(b.Members, "serviceAccount:other-cloud-controller@test-project.iam.gserviceaccount.com")
			},
			find: func(v *Verification) (string, bool) {
				for _, g := range v.Grants {
					if g.Member == "serviceAccount:other-cloud-controller@test-project.iam.gserviceaccount.com" {
						return g.Member, false
					}
				}
				return "", v.InSync
			},
			expectInSync: true,
		},
		{
			name: "wiring pool mismatch",
			mutate: func(t *testing.T, cluster *gcpv1.Cluster, _ *fakeVerifyCloud, _ *plan.Plan) {
				cluster.Spec.Platform.GCP.WorkloadIdentity.PoolID = "other-pool"
			},
			find: func(v *Verification) (string, bool) {
				for _, w := range v.Wiring {
					if w.ID == "workloadIdentity.poolId" {
						return w.ID, w.Status == StatusDiverged
					}
				}
				return "", false
			},
		},
		{
			name: "wiring component email missing",
			mutate: func(t *testing.T, cluster *gcpv1.Cluster, _ *fakeVerifyCloud, _ *plan.Plan) {
				cluster.Spec.Platform.GCP.WorkloadIdentity.ServiceAccountsRef.StorageEmail = ""
			},
			find: func(v *Verification) (string, bool) {
				for _, w := range v.Wiring {
					if w.ID == "workloadIdentity.storageEmail" {
						return w.ID, w.Status == StatusMissing
					}
				}
				return "", false
			},
		},
		{
			name: "wiring ingress email set and matching",
			mutate: func(t *testing.T, cluster *gcpv1.Cluster, _ *fakeVerifyCloud, rendered *plan.Plan) {
				for _, account := range rendered.ServiceAccounts {
					if account.Component == "ingress-op" {
						cluster.Spec.Platform.GCP.WorkloadIdentity.ServiceAccountsRef.IngressEmail = &account.Email
					}
				}
			},
			find: func(v *Verification) (string, bool) {
				for _, w := range v.Wiring {
					if w.ID == "workloadIdentity.ingressEmail" {
						return w.ID, w.Status == StatusMatches
					}
				}
				return "", false
			},
			expectInSync: true,
		},
		{
			name: "missing worker service account",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				cloud.workerAccount = nil
				cloud.workerErr = googleapi404
			},
			find: func(v *Verification) (string, bool) {
				return v.Worker.ID, v.Worker.Status == StatusMissing
			},
		},
		{
			name: "project number mismatch with the cluster pin",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, cloud *fakeVerifyCloud, _ *plan.Plan) {
				cloud.projectNumber = 987654321
			},
			find: func(v *Verification) (string, bool) {
				return v.Worker.ID, v.Worker.Status == StatusDiverged && strings.Contains(v.Worker.Detail, "987654321")
			},
		},
	}
	for _, tt := range tests {
		t.Run("When "+tt.name+" it should report drift", func(t *testing.T) {
			cluster, templates, rendered := verifyFixture(t)
			cloud := inSyncCloud(t, rendered)
			tt.mutate(t, cluster, cloud, rendered)
			verification, err := runVerify(t, cluster, templates, cloud)
			if err != nil {
				t.Fatal(err)
			}
			id, found := tt.find(verification)
			if !found {
				t.Fatalf("finding for %q not reported: %+v", id, verification)
			}
			if !tt.expectInSync && verification.InSync {
				t.Fatalf("expected drift, verification is in sync")
			}
		})
	}
}

// googleapi404 is a reusable not-found error the engine recognizes.
var googleapi404 = &googleapi.Error{Code: 404, Message: "not found"}

// TestVerifyClusterGate checks the cluster-context requirements fail closed.
func TestVerifyClusterGate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(t *testing.T, cluster *gcpv1.Cluster, templates map[string]*gcpv1.WIFConfigTemplate)
		wantErr string
	}{
		{
			name: "no catalog-driven IAM application",
			mutate: func(t *testing.T, cluster *gcpv1.Cluster, _ map[string]*gcpv1.WIFConfigTemplate) {
				cluster.Spec.Platform.GCP.IAM = nil
			},
			wantErr: "no catalog-driven IAM application",
		},
		{
			name: "project mismatch",
			mutate: func(t *testing.T, cluster *gcpv1.Cluster, _ map[string]*gcpv1.WIFConfigTemplate) {
				cluster.Spec.Platform.GCP.ProjectID = "other-project"
			},
			wantErr: "lives in project other-project",
		},
		{
			name: "missing infra ID",
			mutate: func(t *testing.T, cluster *gcpv1.Cluster, _ map[string]*gcpv1.WIFConfigTemplate) {
				cluster.Spec.InfraID = ""
			},
			wantErr: "no infra ID",
		},
		{
			name: "contract no longer served",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, templates map[string]*gcpv1.WIFConfigTemplate) {
				for name := range templates {
					delete(templates, name)
				}
			},
			wantErr: "reading contract",
		},
		{
			name: "contract pin mismatch",
			mutate: func(t *testing.T, _ *gcpv1.Cluster, templates map[string]*gcpv1.WIFConfigTemplate) {
				for _, template := range templates {
					template.UID = "replaced-uid"
				}
			},
			wantErr: "pins contract",
		},
		{
			name: "worker service account is not the default Compute account",
			mutate: func(t *testing.T, cluster *gcpv1.Cluster, _ map[string]*gcpv1.WIFConfigTemplate) {
				cluster.Spec.Platform.GCP.IAM.WorkerServiceAccount = "custom@developer.gserviceaccount.com"
			},
			wantErr: "not the exact default Compute account",
		},
	}
	for _, tt := range tests {
		t.Run("When "+tt.name+" it should fail closed", func(t *testing.T) {
			cluster, templates, rendered := verifyFixture(t)
			tt.mutate(t, cluster, templates)
			_, err := runVerify(t, cluster, templates, inSyncCloud(t, rendered))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// TestVerifyMultipleApplications checks the expectation is the union across
// pinned applications, matching additive retention.
func TestVerifyMultipleApplications(t *testing.T) {
	cluster, templates, rendered := verifyFixture(t)
	// A second application of the same contract with one added permission on
	// the first role: the expected permissions are the union.
	second := cluster.Spec.Platform.GCP.IAM.TemplateApplications[0]
	secondTemplate := previewFixture(t)
	verified := true
	secondTemplate.Spec.Verified = &verified
	secondTemplate.UID = "second-uid"
	secondTemplate.Name = "5.0.1"
	secondTemplate.Spec.IAM.Roles[0].Permissions = append(secondTemplate.Spec.IAM.Roles[0].Permissions, "compute.unions.extra")
	digest, err := wifconfigtemplate.Digest(secondTemplate.Spec)
	if err != nil {
		t.Fatal(err)
	}
	second.Name = secondTemplate.Name
	second.Digest = digest
	second.UID = "second-uid"
	templates[secondTemplate.Name] = secondTemplate
	cluster.Spec.Platform.GCP.IAM.TemplateApplications = append(cluster.Spec.Platform.GCP.IAM.TemplateApplications, second)

	cloud := inSyncCloud(t, rendered)
	for _, role := range cloud.roles {
		if roleID(role.Name) == rendered.CustomRoles[0].ID {
			role.IncludedPermissions = append(role.IncludedPermissions, "compute.unions.extra")
		}
	}
	verification, err := runVerify(t, cluster, templates, cloud)
	if err != nil {
		t.Fatal(err)
	}
	if !verification.InSync {
		t.Fatalf("union expectation should match, drift = %d: %+v", verification.DriftCount(), verification.Roles[0])
	}
	if len(verification.Applications) != 2 {
		t.Fatalf("applications = %d, want 2", len(verification.Applications))
	}

	// Without the union permission in the cloud role, the role is diverged.
	cloud2 := inSyncCloud(t, rendered)
	verification2, err := runVerify(t, cluster, templates, cloud2)
	if err != nil {
		t.Fatal(err)
	}
	if verification2.InSync || verification2.Roles[0].Status != StatusDiverged {
		t.Fatalf("expected diverged first role against the union, got %+v", verification2.Roles[0])
	}
}

// TestRenderVerification checks the human-readable report.
func TestRenderVerification(t *testing.T) {
	cluster, templates, rendered := verifyFixture(t)
	verification, err := runVerify(t, cluster, templates, inSyncCloud(t, rendered))
	if err != nil {
		t.Fatal(err)
	}
	verification.Roles[0].Status = StatusDiverged
	verification.Roles[0].Detail = "expected 43 permissions, found 42; missing: compute.example.get"
	verification.InSync = false
	var out strings.Builder
	if err := renderVerification(&out, verification); err != nil {
		t.Fatal(err)
	}
	report := out.String()
	for _, want := range []string{
		"Cluster: my-cluster (infra ID: abc)",
		"Project: test-project (number: 123456789)",
		"Contract applications (1):",
		"5.0.0 (UID: \"template-uid\", digest: sha256:",
		"Worker service account: 123456789-compute@developer.gserviceaccount.com: MATCHES",
		"hcp_616263_hcpCloudControllerProject",
		"DIVERGED",
		"Workload identity pool abc-wi-pool: MATCHES",
		"Grants (",
		"Cluster wiring:",
		"Verification: DRIFT",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q in:\n%s", want, report)
		}
	}
}

// TestVerificationResult checks the exit-code mapping: nil when in sync,
// exit code 1 on drift.
func TestVerificationResult(t *testing.T) {
	inSync := &Verification{InSync: true}
	if err := verificationResult(inSync); err != nil {
		t.Fatalf("in-sync verification returned %v", err)
	}
	drifted := &Verification{InfraID: "abc", Roles: []RoleVerification{{ResourceVerification: ResourceVerification{Status: StatusMissing}}}}
	err := verificationResult(drifted)
	var coded *exit.Error
	if !errors.As(err, &coded) {
		t.Fatalf("drift result = %v, want exit.Error", err)
	}
	if coded.Code != 1 {
		t.Fatalf("exit code = %d, want 1", coded.Code)
	}
	if !strings.Contains(err.Error(), "drift finding") {
		t.Fatalf("unexpected message %q", err.Error())
	}
}

// TestReportVerificationStructured checks the structured output path uses the
// access writer.
func TestReportVerificationStructured(t *testing.T) {
	cluster, templates, rendered := verifyFixture(t)
	verification, err := runVerify(t, cluster, templates, inSyncCloud(t, rendered))
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	out := &strings.Builder{}
	cmd.SetOut(out)
	cmd.Flags().StringP("output", "o", "json", "")
	if err := ReportVerification(cmd, verification); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"inSync": true`) {
		t.Fatalf("missing inSync in:\n%s", out.String())
	}
}

// TestVerifyProjectDefaultCompute checks verification expects the worker
// grants on the project's Compute Engine default account when it is not the
// standard worker account: a cluster created before the CLI granted it there
// has NodePools whose VMs cannot boot, and verify must surface that.
func TestVerifyProjectDefaultCompute(t *testing.T) {
	defaultResource := "projects/test-project/serviceAccounts/" + legacyDefaultCompute

	t.Run("When the project default lacks the grants it should report them missing", func(t *testing.T) {
		cluster, templates, rendered := verifyFixture(t)
		cloud := inSyncCloud(t, rendered)
		cloud.defaultCompute = legacyDefaultCompute
		verification, err := runVerify(t, cluster, templates, cloud)
		if err != nil {
			t.Fatal(err)
		}
		if verification.InSync {
			t.Fatal("verification is in sync, want missing grants on the project default")
		}
		missing := 0
		for _, grant := range verification.Grants {
			if grant.On == legacyDefaultCompute {
				if grant.Status != StatusMissing {
					t.Errorf("grant %+v status = %s, want missing", grant, grant.Status)
				}
				missing++
			}
		}
		if missing != len(rendered.WorkerServiceAccountGrants) {
			t.Fatalf("missing grants on project default = %d, want %d", missing, len(rendered.WorkerServiceAccountGrants))
		}
	})

	t.Run("When the project default holds the grants it should be in sync", func(t *testing.T) {
		cluster, templates, rendered := verifyFixture(t)
		cloud := inSyncCloud(t, rendered)
		cloud.defaultCompute = legacyDefaultCompute
		policy := &iamv1.Policy{}
		for _, grant := range rendered.WorkerServiceAccountGrants {
			policy.Bindings = append(policy.Bindings, &iamv1.Binding{Role: grant.Role, Members: []string{grant.Member}})
		}
		cloud.accountPolicies[defaultResource] = policy
		verification, err := runVerify(t, cluster, templates, cloud)
		if err != nil {
			t.Fatal(err)
		}
		if !verification.InSync {
			t.Fatalf("verification drift: %+v", verification.Grants)
		}
	})

	t.Run("When the project default cannot be read it should report drift and verify the rest", func(t *testing.T) {
		cluster, templates, rendered := verifyFixture(t)
		cloud := inSyncCloud(t, rendered)
		cloud.defaultComputeErr = errors.New("compute.projects.get denied")
		verification, err := runVerify(t, cluster, templates, cloud)
		if err != nil {
			t.Fatalf("verify aborted on an unreadable project default: %v", err)
		}
		if verification.InSync {
			t.Fatal("verification is in sync, want the unreadable default reported")
		}
		unreadable, workerMatches := false, 0
		for _, grant := range verification.Grants {
			if grant.Status == StatusDiverged && strings.Contains(grant.Detail, "compute.projects.get") {
				unreadable = true
			}
			if grant.On == rendered.WorkerServiceAccount && grant.Status == StatusMatches {
				workerMatches++
			}
		}
		if !unreadable {
			t.Fatalf("grants = %+v, want a diverged finding for the unreadable default", verification.Grants)
		}
		if workerMatches != len(rendered.WorkerServiceAccountGrants) {
			t.Fatalf("worker grants matched = %d, want %d: the rest of the report must still be produced", workerMatches, len(rendered.WorkerServiceAccountGrants))
		}
	})
}

// TestVerifyReportsCrossProjectDefault checks verification reports a
// cross-project project default as drift instead of failing or reading it
// through the wrong project's resource path.
func TestVerifyReportsCrossProjectDefault(t *testing.T) {
	const crossProject = "custom-default@other-project.iam.gserviceaccount.com"
	cluster, templates, rendered := verifyFixture(t)
	cloud := inSyncCloud(t, rendered)
	cloud.defaultCompute = crossProject
	verification, err := runVerify(t, cluster, templates, cloud)
	if err != nil {
		t.Fatal(err)
	}
	if verification.InSync {
		t.Fatal("verification is in sync, want the cross-project default reported")
	}
	found := false
	for _, grant := range verification.Grants {
		if grant.On == crossProject {
			if grant.Status != StatusDiverged || !strings.Contains(grant.Detail, "another project") {
				t.Fatalf("finding = %+v, want diverged with the cross-project detail", grant)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("grants = %+v, want a finding on %s", verification.Grants, crossProject)
	}
	if _, read := cloud.accountPolicies["projects/test-project/serviceAccounts/"+crossProject]; read {
		t.Fatal("unexpected policy for the cross-project default")
	}
}

// TestVerifyReportsMissingProjectDefault checks a project that reports no
// default service account is reported as drift with its own remedy, and the
// rest of the report is still produced.
func TestVerifyReportsMissingProjectDefault(t *testing.T) {
	cluster, templates, rendered := verifyFixture(t)
	cloud := inSyncCloud(t, rendered)
	cloud.defaultComputeErr = fmt.Errorf("project test-project: %w", gcpiam.ErrNoDefaultServiceAccount)
	verification, err := runVerify(t, cluster, templates, cloud)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, grant := range verification.Grants {
		if grant.Status == StatusDiverged && strings.Contains(grant.Detail, "no default service account") {
			found = true
			if strings.Contains(grant.Detail, "compute.projects.get") {
				t.Fatalf("detail %q points at permissions for a missing default", grant.Detail)
			}
		}
	}
	if !found || verification.InSync {
		t.Fatalf("grants = %+v, want a diverged no-default finding", verification.Grants)
	}
}
