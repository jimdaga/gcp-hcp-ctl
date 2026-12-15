package plan

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	"sigs.k8s.io/yaml"
)

// baselineFixture is the published Gecko 5.0.0 executable baseline contract.
const baselineFixture = "../../../wifconfigtemplate/testdata/wifconfigtemplate-baseline-golden.yaml"

const baselineDigest = "sha256:63975f7b264368634bc10a4bff7474142492e833257578a42c912d57336f2971"

// goldenInput is a valid installation input for the baseline contract.
// infra ID "abc" hex-encodes to "616263".
func goldenInput() Input {
	return Input{
		ProjectID:            "my-project",
		ProjectNumber:        "123456789",
		InfraID:              "abc",
		WorkerServiceAccount: "123456789-compute@developer.gserviceaccount.com",
		OIDCIssuerURL:        "https://oidc.example.com/abc",
		SourceReference:      gcpv1.WIFConfigTemplateReference{Name: "5.0.0", UID: "template-uid", Digest: baselineDigest},
	}
}

// loadBaseline decodes the published baseline contract.
func loadBaseline(t *testing.T) *gcpv1.WIFConfigTemplate {
	t.Helper()
	data, err := os.ReadFile(baselineFixture)
	if err != nil {
		t.Fatal(err)
	}
	template := &gcpv1.WIFConfigTemplate{}
	if err := yaml.UnmarshalStrict(data, template); err != nil {
		t.Fatal(err)
	}
	return template
}

// buildBaseline renders the baseline contract for the golden input.
func buildBaseline(t *testing.T) *Plan {
	t.Helper()
	plan, err := Build(loadBaseline(t).Spec, goldenInput())
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// TestBuildGoldenPlan checks the exact resources and grants rendered from the
// published baseline contract.
func TestBuildGoldenPlan(t *testing.T) {
	plan := buildBaseline(t)
	if len(plan.CustomRoles) != 7 {
		t.Fatalf("roles = %d, want 7", len(plan.CustomRoles))
	}
	roleIDs := make(map[string]bool, len(plan.CustomRoles))
	for _, role := range plan.CustomRoles {
		roleIDs[role.ID] = true
		if !strings.HasPrefix(role.ID, "hcp_616263_") {
			t.Errorf("role %s: ID %s does not use the hex infra ID", role.LogicalName, role.ID)
		}
	}
	for _, want := range []string{"hcp_616263_hcpControlPlaneProject", "hcp_616263_hcpIngressProject", "hcp_616263_hcpNodePoolProject"} {
		if !roleIDs[want] {
			t.Errorf("missing rendered role %s in %v", want, roleIDs)
		}
	}
	if len(plan.ServiceAccounts) != 7 {
		t.Fatalf("service accounts = %d, want 7", len(plan.ServiceAccounts))
	}
	emails := make(map[string]bool, len(plan.ServiceAccounts))
	for _, account := range plan.ServiceAccounts {
		emails[account.Email] = true
		if want := fmt.Sprintf("%s-%s@my-project.iam.gserviceaccount.com", "abc", account.Component); account.Email != want {
			t.Errorf("account %s: email %s, want %s", account.Component, account.Email, want)
		}
	}
	if !emails["abc-ingress-op@my-project.iam.gserviceaccount.com"] {
		t.Error("contract-required ingress account missing")
	}
	if plan.WorkloadIdentityPool != "abc-wi-pool" || plan.WorkloadIdentityProvider.ID != "abc-k8s-provider" {
		t.Fatalf("pool/provider = %s/%s", plan.WorkloadIdentityPool, plan.WorkloadIdentityProvider.ID)
	}
	if plan.WorkloadIdentityProvider.Audience != Audience || plan.WorkloadIdentityProvider.SubjectMapping != SubjectMapping || plan.WorkloadIdentityProvider.IssuerURL != goldenInput().OIDCIssuerURL {
		t.Fatalf("provider conventions: %+v", plan.WorkloadIdentityProvider)
	}
	if len(plan.ProjectRoleBindings) != 7 {
		t.Fatalf("project role bindings = %d, want 7", len(plan.ProjectRoleBindings))
	}
	for _, binding := range plan.ProjectRoleBindings {
		if !strings.HasPrefix(binding.Member, "serviceAccount:abc-") || !strings.HasPrefix(binding.Role, "projects/my-project/roles/hcp_616263_") {
			t.Errorf("unexpected binding: %+v", binding)
		}
	}
	if len(plan.WorkloadIdentityBindings) != 8 {
		t.Fatalf("workload identity bindings = %d, want 8", len(plan.WorkloadIdentityBindings))
	}
	for _, binding := range plan.WorkloadIdentityBindings {
		want := "principal://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/abc-wi-pool/subject/"
		if !strings.HasPrefix(binding.Member, want) || binding.Role != "roles/iam.workloadIdentityUser" || !strings.HasSuffix(binding.ServiceAccountEmail, "@my-project.iam.gserviceaccount.com") {
			t.Errorf("unexpected federation binding: %+v", binding)
		}
	}
	if len(plan.WorkerServiceAccountGrants) != 2 {
		t.Fatalf("worker grants = %d, want 2", len(plan.WorkerServiceAccountGrants))
	}
	for _, grant := range plan.WorkerServiceAccountGrants {
		if grant.Role != "roles/iam.serviceAccountUser" || grant.OnServiceAccount != goldenInput().WorkerServiceAccount {
			t.Errorf("unexpected worker grant: %+v", grant)
		}
		if grant.Member != "serviceAccount:abc-gcp-pd-csi@my-project.iam.gserviceaccount.com" && grant.Member != "serviceAccount:abc-nodepool-mgmt@my-project.iam.gserviceaccount.com" {
			t.Errorf("unexpected worker grant member: %+v", grant)
		}
	}
	if plan.WorkerServiceAccount != goldenInput().WorkerServiceAccount {
		t.Fatalf("worker service account = %s", plan.WorkerServiceAccount)
	}
}

// TestBuildSortsDeterministically checks that rendered slices are sorted so
// the fingerprint never depends on contract list order.
func TestBuildSortsDeterministically(t *testing.T) {
	plan := buildBaseline(t)
	another := buildBaseline(t)
	if !reflect.DeepEqual(plan, another) {
		t.Fatal(" Build is not deterministic")
	}
	for i := 1; i < len(plan.CustomRoles); i++ {
		if plan.CustomRoles[i-1].ID >= plan.CustomRoles[i].ID {
			t.Fatal("custom roles not sorted by ID")
		}
	}
	for i := 1; i < len(plan.WorkloadIdentityBindings); i++ {
		if plan.WorkloadIdentityBindings[i-1].Member >= plan.WorkloadIdentityBindings[i].Member {
			t.Fatal("federation bindings not sorted by member")
		}
	}
}

// TestBuildDoesNotMutateContract checks that rendering never sorts the
// caller's contract in place.
func TestBuildDoesNotMutateContract(t *testing.T) {
	template := loadBaseline(t)
	before := template.DeepCopy()
	if _, err := Build(template.Spec, goldenInput()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(template, before) {
		t.Fatal("Build mutated the contract")
	}
}

// TestFingerprintStability checks the fingerprint is identical across builds
// and unaffected by contract list reordering.
func TestFingerprintStability(t *testing.T) {
	plan := buildBaseline(t)
	fingerprint, err := plan.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fingerprint, "sha256:") || len(fingerprint) != len("sha256:")+64 {
		t.Fatalf("fingerprint format: %s", fingerprint)
	}
	again, err := buildBaseline(t).Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint != again {
		t.Fatal("fingerprint is not stable")
	}
	reordered := loadBaseline(t)
	reordered.Spec.IAM.RequiredComponents = reverseStrings(reordered.Spec.IAM.RequiredComponents)
	reordered.Spec.IAM.RoleBindings = reverseRoleBindings(reordered.Spec.IAM.RoleBindings)
	shuffled, err := Build(reordered.Spec, goldenInput())
	if err != nil {
		t.Fatal(err)
	}
	shuffledFingerprint, err := shuffled.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if shuffledFingerprint != fingerprint {
		t.Fatal("fingerprint changed under contract list reordering")
	}
}

// TestFingerprintSensitivity checks the fingerprint changes for every
// material mutation.
func TestFingerprintSensitivity(t *testing.T) {
	base, err := buildBaseline(t).Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Plan){
		"permission":     func(p *Plan) { p.CustomRoles[0].Permissions[0] += "x" },
		"member":         func(p *Plan) { p.WorkloadIdentityBindings[0].Member += "x" },
		"infra ID":       func(p *Plan) { p.InfraID += "z"; p.CustomRoles[0].ID += "z" },
		"project":        func(p *Plan) { p.ProjectID += "x" },
		"worker SA":      func(p *Plan) { p.WorkerServiceAccountGrants[0].OnServiceAccount = "other" },
		"source ref":     func(p *Plan) { p.SourceReference.UID = "other" },
		"source digest":  func(p *Plan) { p.SourceReference.Digest = "sha256:" + strings.Repeat("0", 64) },
		"schema version": func(p *Plan) { p.SchemaVersion = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			mutated := buildBaseline(t)
			mutate(mutated)
			fingerprint, err := mutated.Fingerprint()
			if err != nil {
				t.Fatal(err)
			}
			if fingerprint == base {
				t.Fatalf("%s change did not alter the fingerprint", name)
			}
		})
	}
}

// TestBuildValidation checks fail-closed input validation.
func TestBuildValidation(t *testing.T) {
	spec := loadBaseline(t).Spec
	for name, mutate := range map[string]func(*Input){
		"empty project ID":       func(i *Input) { i.ProjectID = "" },
		"path-traversal project": func(i *Input) { i.ProjectID = "../other" },
		"numeric project ID":     func(i *Input) { i.ProjectID = "123456789" },
		"non-numeric project":    func(i *Input) { i.ProjectNumber = "my-project" },
		"empty infra ID":         func(i *Input) { i.InfraID = "" },
		"upper-case infra ID":    func(i *Input) { i.InfraID = "ABC" },
		"underscore infra ID":    func(i *Input) { i.InfraID = "abc_def" },
		"trailing-hyphen infra ID": func(i *Input) {
			i.InfraID = "prod-"
		},
		"over-long infra ID":      func(i *Input) { i.InfraID = "abcdefghijklm" },
		"foreign worker SA":       func(i *Input) { i.WorkerServiceAccount = "other@developer.gserviceaccount.com" },
		"project-number mismatch": func(i *Input) { i.WorkerServiceAccount = "987654321-compute@developer.gserviceaccount.com" },
		"http issuer":             func(i *Input) { i.OIDCIssuerURL = "http://oidc.example.com/abc" },
		"scheme-only issuer":      func(i *Input) { i.OIDCIssuerURL = "https://" },
		"missing source name":     func(i *Input) { i.SourceReference.Name = "" },
		"missing source UID":      func(i *Input) { i.SourceReference.UID = "" },
		"malformed source digest": func(i *Input) { i.SourceReference.Digest = "md5:abc" },
	} {
		t.Run(name, func(t *testing.T) {
			input := goldenInput()
			mutate(&input)
			if plan, err := Build(spec, input); err == nil {
				t.Fatalf("accepted invalid input: %+v", plan)
			}
		})
	}
}

// TestBuildContractValidation checks fail-closed contract validation.
func TestBuildContractValidation(t *testing.T) {
	input := goldenInput()
	for name, mutate := range map[string]func(*gcpv1.WIFConfigTemplate){
		"impersonation permission": func(m *gcpv1.WIFConfigTemplate) {
			m.Spec.IAM.Roles[0].Permissions = append(m.Spec.IAM.Roles[0].Permissions, "iam.serviceAccounts.actAs")
		},
		"dangling account ref": func(m *gcpv1.WIFConfigTemplate) { m.Spec.IAM.RoleBindings[0].ServiceAccountReference = "missing" },
		"dangling role ref":    func(m *gcpv1.WIFConfigTemplate) { m.Spec.IAM.RoleBindings[0].RoleReference = "missing" },
		"dangling WIF ref": func(m *gcpv1.WIFConfigTemplate) {
			m.Spec.IAM.WorkloadIdentityBindings.ServiceAccountReferences[0] = "missing"
		},
		"dangling actAs ref": func(m *gcpv1.WIFConfigTemplate) {
			m.Spec.IAM.ServiceAccountRoleBindings[0].MemberServiceAccountReferences[0] = "missing"
		},
		"foreign WIF binding role": func(m *gcpv1.WIFConfigTemplate) {
			m.Spec.IAM.WorkloadIdentityBindings.Role = "roles/iam.serviceAccountTokenCreator"
		},
		"foreign worker grant role": func(m *gcpv1.WIFConfigTemplate) {
			m.Spec.IAM.ServiceAccountRoleBindings[0].Role = "roles/iam.serviceAccountTokenCreator"
		},
		"unsupported placeholder": func(m *gcpv1.WIFConfigTemplate) { m.Spec.IAM.Naming.CustomRoleIDTemplate = "hcp_{project}_{role}" },
		"tiny custom role bound":  func(m *gcpv1.WIFConfigTemplate) { m.Spec.IAM.Naming.MaximumCustomRoleIDLength = 4 },
		"tiny account bound":      func(m *gcpv1.WIFConfigTemplate) { m.Spec.IAM.Naming.MaximumServiceAccountIDLength = 4 },
		"tiny WIF bound":          func(m *gcpv1.WIFConfigTemplate) { m.Spec.IAM.Naming.MaximumWorkloadIdentityIDLength = 3 },
		"tiny infra bound":        func(m *gcpv1.WIFConfigTemplate) { m.Spec.IAM.Naming.MaximumInfraIDLength = 2 },
		"duplicate rendered role IDs": func(m *gcpv1.WIFConfigTemplate) {
			// A placeholder-free template renders every logical role to the
			// same resource ID.
			m.Spec.IAM.Naming.CustomRoleIDTemplate = "hcp_shared"
		},
		"duplicate rendered account IDs": func(m *gcpv1.WIFConfigTemplate) {
			m.Spec.IAM.ServiceAccounts[0].AccountIDTemplate = "{infraID}-shared"
			m.Spec.IAM.ServiceAccounts[1].AccountIDTemplate = "{infraID}-shared"
		},
	} {
		t.Run(name, func(t *testing.T) {
			mutated := loadBaseline(t)
			mutate(mutated)
			if _, err := Build(mutated.Spec, input); err == nil {
				t.Fatal("accepted invalid contract")
			}
		})
	}
}

// TestBuildSharedSubjectStability checks that when two component accounts
// share a workload subject, the binding order — and the fingerprint — does
// not depend on ServiceAccountReferences order.
func TestBuildSharedSubjectStability(t *testing.T) {
	mutate := func(m *gcpv1.WIFConfigTemplate, reverse bool) {
		m.Spec.IAM.ServiceAccounts[0].WorkloadIdentitySubjects =
			sortedCopy(m.Spec.IAM.ServiceAccounts[1].WorkloadIdentitySubjects)
		if reverse {
			refs := m.Spec.IAM.WorkloadIdentityBindings.ServiceAccountReferences
			refs[0], refs[1] = refs[1], refs[0]
		}
	}

	forwardTemplate := loadBaseline(t)
	mutate(forwardTemplate, false)
	forward, err := Build(forwardTemplate.Spec, goldenInput())
	if err != nil {
		t.Fatal(err)
	}

	reversedTemplate := loadBaseline(t)
	mutate(reversedTemplate, true)
	reversed, err := Build(reversedTemplate.Spec, goldenInput())
	if err != nil {
		t.Fatal(err)
	}

	// The two accounts sharing a subject produce two bindings with the same
	// Member and different emails.
	frequency := map[string]int{}
	for _, binding := range forward.WorkloadIdentityBindings {
		frequency[binding.Member]++
	}
	shared := 0
	for _, count := range frequency {
		if count > 1 {
			shared = count
		}
	}
	if shared < 2 {
		t.Fatalf("fixture must produce a shared subject across two accounts, got %d bindings for the shared member", shared)
	}

	if !reflect.DeepEqual(forward.WorkloadIdentityBindings, reversed.WorkloadIdentityBindings) {
		t.Fatal("binding order depends on ServiceAccountReferences order")
	}
	forwardFingerprint, err := forward.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	reversedFingerprint, err := reversed.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if forwardFingerprint != reversedFingerprint {
		t.Fatal("fingerprint depends on ServiceAccountReferences order")
	}
}

// TestRenderTemplate checks placeholder substitution and rejection.
func TestRenderTemplate(t *testing.T) {
	if got, err := renderTemplate("hcp_{infraIDHex}_{role}", map[string]string{"infraIDHex": "616263", "role": "r"}); err != nil || got != "hcp_616263_r" {
		t.Fatalf("render: %q %v", got, err)
	}
	if _, err := renderTemplate("hcp_{unknown}", map[string]string{"infraIDHex": "616263"}); err == nil {
		t.Fatal("accepted unknown placeholder")
	}
	if _, err := renderTemplate("hcp-static", map[string]string{"infraIDHex": "616263"}); err != nil {
		t.Fatalf("static template: %v", err)
	}
}

// TestHexEncode checks the lossless infra ID encoding.
func TestHexEncode(t *testing.T) {
	if got := hexEncode("abc"); got != "616263" {
		t.Fatalf("hexEncode = %q", got)
	}
	if got := hexEncode(""); got != "" {
		t.Fatalf("hexEncode empty = %q", got)
	}
}

func reverseStrings(in []string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[len(in)-1-i] = v
	}
	return out
}

func reverseRoleBindings(in []gcpv1.WIFConfigRoleBinding) []gcpv1.WIFConfigRoleBinding {
	out := make([]gcpv1.WIFConfigRoleBinding, len(in))
	for i, v := range in {
		out[len(in)-1-i] = v
	}
	return out
}

// legacyDefault is a legacy Developers Console default Compute account, as
// seen on older projects whose Compute Engine default is not the standard
// PROJECT_NUMBER-compute account.
const legacyDefault = "123456789-0e9slvv63c1s4tqgsbsqlv8imruusjr9@developer.gserviceaccount.com"

// TestBuildProjectDefaultComputeAccount checks that worker grants also land
// on the project's Compute Engine default account when it differs, because
// NodePool VMs boot with the project default.
func TestBuildProjectDefaultComputeAccount(t *testing.T) {
	standard := buildBaseline(t)

	t.Run("When the project default is a different account it should grant actAs on both", func(t *testing.T) {
		input := goldenInput()
		input.DefaultComputeServiceAccount = legacyDefault
		plan, err := Build(loadBaseline(t).Spec, input)
		if err != nil {
			t.Fatal(err)
		}
		if plan.DefaultComputeServiceAccount != legacyDefault {
			t.Fatalf("DefaultComputeServiceAccount = %q, want %q", plan.DefaultComputeServiceAccount, legacyDefault)
		}
		if plan.WorkerServiceAccount != input.WorkerServiceAccount {
			t.Fatalf("WorkerServiceAccount = %q; the contract worker account must not change", plan.WorkerServiceAccount)
		}
		if got, want := len(plan.WorkerServiceAccountGrants), 2*len(standard.WorkerServiceAccountGrants); got != want {
			t.Fatalf("worker grants = %d, want %d", got, want)
		}
		onWorker, onDefault := map[string]bool{}, map[string]bool{}
		for _, grant := range plan.WorkerServiceAccountGrants {
			switch grant.OnServiceAccount {
			case input.WorkerServiceAccount:
				onWorker[grant.Member+grant.Role] = true
			case legacyDefault:
				onDefault[grant.Member+grant.Role] = true
			default:
				t.Fatalf("grant on unexpected account %s", grant.OnServiceAccount)
			}
		}
		if !reflect.DeepEqual(onWorker, onDefault) {
			t.Fatalf("grants differ between accounts: worker %v, default %v", onWorker, onDefault)
		}
		for _, grant := range standard.WorkerServiceAccountGrants {
			if !onDefault[grant.Member+grant.Role] {
				t.Errorf("project default is missing %s %s", grant.Member, grant.Role)
			}
		}
	})

	t.Run("When the project default is the standard account it should render the standard plan", func(t *testing.T) {
		input := goldenInput()
		input.DefaultComputeServiceAccount = input.WorkerServiceAccount
		plan, err := Build(loadBaseline(t).Spec, input)
		if err != nil {
			t.Fatal(err)
		}
		if plan.DefaultComputeServiceAccount != "" {
			t.Fatalf("DefaultComputeServiceAccount = %q, want empty", plan.DefaultComputeServiceAccount)
		}
		got, err := plan.Fingerprint()
		if err != nil {
			t.Fatal(err)
		}
		want, err := standard.Fingerprint()
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("fingerprint changed for a standard project: %s != %s", got, want)
		}
	})

	t.Run("When the project default differs it should change the fingerprint", func(t *testing.T) {
		input := goldenInput()
		input.DefaultComputeServiceAccount = legacyDefault
		plan, err := Build(loadBaseline(t).Spec, input)
		if err != nil {
			t.Fatal(err)
		}
		got, err := plan.Fingerprint()
		if err != nil {
			t.Fatal(err)
		}
		want, err := standard.Fingerprint()
		if err != nil {
			t.Fatal(err)
		}
		if got == want {
			t.Fatal("fingerprint must bind the project default account grants")
		}
	})

	t.Run("When the project default is a user-managed account it should accept it", func(t *testing.T) {
		input := goldenInput()
		input.DefaultComputeServiceAccount = "custom-default@my-project.iam.gserviceaccount.com"
		if _, err := Build(loadBaseline(t).Spec, input); err != nil {
			t.Fatal(err)
		}
	})

	for _, bad := range []string{"not-an-email", "x@example.com", "Upper@developer.gserviceaccount.com"} {
		t.Run("When the project default is "+bad+" it should fail closed", func(t *testing.T) {
			input := goldenInput()
			input.DefaultComputeServiceAccount = bad
			if _, err := Build(loadBaseline(t).Spec, input); err == nil || !strings.Contains(err.Error(), "default Compute Engine service account") {
				t.Fatalf("err = %v, want default Compute Engine service account validation error", err)
			}
		})
	}
}

// TestServiceAccountInProject checks the ownership rule worker grants rely
// on: they address accounts as projects/PROJECT_ID/serviceAccounts/EMAIL.
func TestServiceAccountInProject(t *testing.T) {
	for _, tc := range []struct {
		email string
		want  bool
	}{
		{"123456789-compute@developer.gserviceaccount.com", true},
		{legacyDefault, true},
		{"custom@my-project.iam.gserviceaccount.com", true},
		{"my-project@appspot.gserviceaccount.com", true},
		{"other-project@appspot.gserviceaccount.com", false},
		{"987654321-compute@developer.gserviceaccount.com", false},
		{"custom@other-project.iam.gserviceaccount.com", false},
		{"custom@my-project-2.iam.gserviceaccount.com", false},
		{"1234567890-compute@developer.gserviceaccount.com", false},
		{"no-at-sign", false},
	} {
		if got := ServiceAccountInProject(tc.email, "my-project", "123456789"); got != tc.want {
			t.Errorf("ServiceAccountInProject(%q) = %v, want %v", tc.email, got, tc.want)
		}
	}
}

// TestBuildRejectsCrossProjectDefault checks a project default owned by
// another project fails planning: worker grants cannot address it.
func TestBuildRejectsCrossProjectDefault(t *testing.T) {
	for _, email := range []string{"custom@other-project.iam.gserviceaccount.com", "987654321-compute@developer.gserviceaccount.com"} {
		input := goldenInput()
		input.DefaultComputeServiceAccount = email
		if _, err := Build(loadBaseline(t).Spec, input); err == nil || !strings.Contains(err.Error(), "belongs to another project") {
			t.Errorf("%s: err = %v, want cross-project rejection", email, err)
		}
	}
}

// TestBuildSortsGrantsAcrossTargets checks worker grants on both targets are
// strictly ordered by member, role, then target account, so a plan with a
// non-standard project default renders deterministically.
func TestBuildSortsGrantsAcrossTargets(t *testing.T) {
	input := goldenInput()
	input.DefaultComputeServiceAccount = legacyDefault
	plan, err := Build(loadBaseline(t).Spec, input)
	if err != nil {
		t.Fatal(err)
	}
	grants := plan.WorkerServiceAccountGrants
	for i := 1; i < len(grants); i++ {
		a, b := grants[i-1], grants[i]
		key := func(g WorkerServiceAccountGrant) string {
			return g.Member + "\x00" + g.Role + "\x00" + g.OnServiceAccount
		}
		if key(a) >= key(b) {
			t.Fatalf("grants %d and %d out of order: %+v then %+v", i-1, i, a, b)
		}
	}
	// Each member's two grants are adjacent and cover both targets; the
	// target account breaks the tie between them.
	if grants[0].Member != grants[1].Member || grants[0].OnServiceAccount == grants[1].OnServiceAccount {
		t.Fatalf("first member's grants = %+v, %+v, want one per target", grants[0], grants[1])
	}
}
