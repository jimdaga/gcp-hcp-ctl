// Package plan renders a WIFConfigTemplate installation IAM contract into the
// exact GCP resources and grants a customer project needs. It is a pure
// function of the contract and installation inputs: no cloud calls, no
// embedded permission catalog, no boundary selection.
package plan

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
)

// Input carries the installation identities a plan is rendered for. The
// source reference pins the exact contract the plan was built from and
// participates in the plan fingerprint.
type Input struct {
	// ProjectID is the customer project identifier.
	ProjectID string
	// ProjectNumber is the customer project number.
	ProjectNumber string
	// InfraID is the installation identifier bounded by the contract naming.
	InfraID string
	// WorkerServiceAccount is the exact default Compute service-account email
	// for the customer project. It is never created, deleted or granted
	// project-wide roles.
	WorkerServiceAccount string
	// DefaultComputeServiceAccount is the account Compute Engine actually
	// attaches to instances that do not name one (the project's
	// defaultServiceAccount). NodePool VMs boot with it, so the worker
	// grants must land on it. Empty or equal to WorkerServiceAccount when the
	// project default is the standard account; otherwise every worker grant
	// is rendered on both accounts.
	DefaultComputeServiceAccount string
	// OIDCIssuerURL is the installation-specific OIDC issuer.
	OIDCIssuerURL string
	// SourceReference is the verified contract reference the plan renders.
	SourceReference gcpv1.WIFConfigTemplateReference
}

// Plan is the complete set of installation-owned IAM resources and grants
// rendered from a contract. All slices are deterministically sorted.
type Plan struct {
	// InfraID is the installation identifier.
	InfraID string `json:"infraID"`
	// ProjectID is the customer project identifier.
	ProjectID string `json:"projectID"`
	// ProjectNumber is the customer project number.
	ProjectNumber string `json:"projectNumber"`
	// SchemaVersion is the executable protocol version of the source contract.
	SchemaVersion int32 `json:"schemaVersion"`
	// SourceReference pins the exact contract this plan renders.
	SourceReference gcpv1.WIFConfigTemplateReference `json:"sourceReference"`
	// WorkerServiceAccount is the exact default Compute service-account email.
	WorkerServiceAccount string `json:"workerServiceAccount"`
	// DefaultComputeServiceAccount is the project's Compute Engine default
	// account when it differs from WorkerServiceAccount; empty otherwise, so
	// plans for standard projects keep their fingerprint.
	DefaultComputeServiceAccount string `json:"defaultComputeServiceAccount,omitempty"`
	// OIDCIssuerURL is the installation-specific OIDC issuer.
	OIDCIssuerURL string `json:"oidcIssuerURL"`
	// CustomRoles are the installation-owned custom roles to create.
	CustomRoles []CustomRole `json:"customRoles"`
	// ServiceAccounts are the installation-owned component service accounts.
	ServiceAccounts []ServiceAccount `json:"serviceAccounts"`
	// WorkloadIdentityPool is the installation-owned WIF pool.
	WorkloadIdentityPool string `json:"workloadIdentityPool"`
	// WorkloadIdentityProvider is the installation-owned OIDC WIF provider.
	WorkloadIdentityProvider WorkloadIdentityProvider `json:"workloadIdentityProvider"`
	// ProjectRoleBindings grant custom roles at project scope.
	ProjectRoleBindings []ProjectRoleBinding `json:"projectRoleBindings"`
	// WorkloadIdentityBindings grant guest federation access to component accounts.
	WorkloadIdentityBindings []WorkloadIdentityBinding `json:"workloadIdentityBindings"`
	// WorkerServiceAccountGrants grant actAs on the exact worker account and,
	// when it differs, on the project's Compute Engine default account.
	WorkerServiceAccountGrants []WorkerServiceAccountGrant `json:"workerServiceAccountGrants"`
}

// CustomRole is one installation-owned custom role.
type CustomRole struct {
	// ID is the rendered project-local role identifier.
	ID string `json:"id"`
	// LogicalName is the contract role identifier.
	LogicalName string `json:"logicalName"`
	// Title is the human-readable role title.
	Title string `json:"title"`
	// Description documents installation ownership of the role.
	Description string `json:"description"`
	// Permissions is the exact permission set, sorted.
	Permissions []string `json:"permissions"`
}

// ServiceAccount is one installation-owned component service account.
type ServiceAccount struct {
	// Component is the contract component identifier.
	Component string `json:"component"`
	// ID is the rendered service-account identifier.
	ID string `json:"id"`
	// Email is the rendered service-account email.
	Email string `json:"email"`
	// DisplayName is the human-readable account name.
	DisplayName string `json:"displayName"`
	// Description documents installation ownership of the account.
	Description string `json:"description"`
	// WorkloadIdentitySubjects are the exact guest subjects federated to this account.
	WorkloadIdentitySubjects []string `json:"workloadIdentitySubjects"`
}

// WorkloadIdentityProvider is the installation-owned OIDC federation provider.
// The audience and attribute mapping are fixed schema-v1 plan-execution
// conventions outside the contract digest.
type WorkloadIdentityProvider struct {
	// ID is the rendered provider identifier.
	ID string `json:"id"`
	// IssuerURL is the installation-specific OIDC issuer.
	IssuerURL string `json:"issuerURL"`
	// Audience is the fixed token audience.
	Audience string `json:"audience"`
	// SubjectMapping is the fixed attribute mapping.
	SubjectMapping string `json:"subjectMapping"`
}

// ProjectRoleBinding grants a rendered custom role to a component account at
// project scope.
type ProjectRoleBinding struct {
	// Member is the granted principal.
	Member string `json:"member"`
	// Role is the rendered project-local role.
	Role string `json:"role"`
}

// WorkloadIdentityBinding grants one guest subject workload-identity access to
// one component account.
type WorkloadIdentityBinding struct {
	// Member is the federation principal.
	Member string `json:"member"`
	// Role is always roles/iam.workloadIdentityUser.
	Role string `json:"role"`
	// ServiceAccountEmail is the account the principal is federated to.
	ServiceAccountEmail string `json:"serviceAccountEmail"`
}

// WorkerServiceAccountGrant grants actAs on the exact worker account to a
// component account. Never project-wide.
type WorkerServiceAccountGrant struct {
	// Member is the granted principal.
	Member string `json:"member"`
	// Role is always roles/iam.serviceAccountUser.
	Role string `json:"role"`
	// OnServiceAccount is the exact worker account, or the project's Compute
	// Engine default account when it differs.
	OnServiceAccount string `json:"onServiceAccount"`
}

// Fixed plan-execution conventions for schema v1.
const (
	// Audience is the fixed OIDC token audience.
	Audience = "openshift"
	// SubjectMapping maps the guest assertion subject to the federation principal.
	SubjectMapping = "google.subject=assertion.sub"
	// workloadIdentityUserRole grants guest federation access; Build
	// enforces it as the only role on WIF bindings.
	workloadIdentityUserRole = "roles/iam.workloadIdentityUser"
	// serviceAccountUserRole grants actAs on an exact account; Build
	// enforces it as the only role on worker service-account grants.
	serviceAccountUserRole = "roles/iam.serviceAccountUser"
)

// impersonationPermissions are the service-account impersonation and
// credential-minting permissions. Custom roles are project-bound, so any of
// these would break the exact-worker-account actAs boundary that only worker
// service-account grants may establish. The catalog rejects them at
// admission; the planner rechecks as defense in depth.
var impersonationPermissions = map[string]bool{
	"iam.serviceAccounts.actAs":          true,
	"iam.serviceAccounts.getAccessToken": true,
	"iam.serviceAccounts.getOpenIdToken": true,
	"iam.serviceAccounts.signJwt":        true,
	"iam.serviceAccounts.signBlob":       true,
	"iam.serviceAccounts.signBytes":      true,
	"iam.serviceAccountKeys.create":      true,
}

var (
	// infraIDPattern bounds the installation identifier to the platform
	// API's IAM validation: lowercase letter, up to ten letters, digits or
	// hyphens, ending with a letter or digit — no trailing hyphen, at most
	// twelve characters. The CLI refuses up front what the platform API
	// would reject at cluster create, after IAM had already been built.
	infraIDPattern = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,10}[a-z0-9])?$`)
	// projectNumberPattern bounds the project number.
	projectNumberPattern = regexp.MustCompile(`^[0-9]+$`)
	// customRoleIDPattern bounds rendered custom-role identifiers.
	customRoleIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
	// serviceAccountIDPattern bounds rendered service-account identifiers.
	serviceAccountIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{5,29}$`)
	// workloadIdentityIDPattern bounds rendered pool and provider identifiers.
	workloadIdentityIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,31}$`)
	// projectIDPattern bounds customer project identifiers before they are
	// interpolated into resource names and account emails (GCP project IDs:
	// 6-30 characters, lowercase letters, digits and hyphens, starting with a
	// letter).
	projectIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	// digestPattern bounds contract reference digests.
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// serviceAccountEmailPattern bounds the Compute Engine default account.
	// Google-managed defaults live in developer.gserviceaccount.com (including
	// legacy PROJECT_NUMBER-<hash> accounts) or are the App Engine default
	// (PROJECT_ID@appspot.gserviceaccount.com); a replaced default is a
	// user-managed iam.gserviceaccount.com account.
	serviceAccountEmailPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}@([a-z][a-z0-9-]{4,28}[a-z0-9]\.iam|developer|appspot)\.gserviceaccount\.com$`)
)

// Build renders the contract into the exact resources and grants for the
// installation inputs. It fails closed on any invalid input, unsupported
// naming placeholder, out-of-bounds rendered identifier, dangling reference or
// impersonation permission.
func Build(spec gcpv1.WIFConfigTemplateSpec, input Input) (*Plan, error) {
	if err := validateInput(input); err != nil {
		return nil, err
	}
	naming := spec.IAM.Naming
	if len(input.InfraID) > int(naming.MaximumInfraIDLength) {
		return nil, fmt.Errorf("infra ID %s exceeds the contract bound %d", input.InfraID, naming.MaximumInfraIDLength)
	}
	infraIDHex := hexEncode(input.InfraID)
	// roles is keyed by logical role name so RoleReference resolution keeps
	// working; rendered IDs are tracked separately because two logical names
	// can render to the same resource ID, which would collapse two roles
	// into one GCP resource.
	roles := make(map[string]CustomRole, len(spec.IAM.Roles))
	renderedRoleIDs := make(map[string]string, len(spec.IAM.Roles))
	for _, role := range spec.IAM.Roles {
		for _, permission := range role.Permissions {
			if impersonationPermissions[permission] {
				return nil, fmt.Errorf("role %s: permission %s grants service-account impersonation", role.Name, permission)
			}
		}
		id, err := renderTemplate(naming.CustomRoleIDTemplate, map[string]string{"infraIDHex": infraIDHex, "role": role.Name})
		if err != nil {
			return nil, fmt.Errorf("role %s: %w", role.Name, err)
		}
		if len(id) > int(naming.MaximumCustomRoleIDLength) {
			return nil, fmt.Errorf("role %s: rendered identifier %s exceeds the contract bound %d", role.Name, id, naming.MaximumCustomRoleIDLength)
		}
		if !customRoleIDPattern.MatchString(id) {
			return nil, fmt.Errorf("role %s: rendered identifier %s is not a valid custom-role ID", role.Name, id)
		}
		if other, exists := renderedRoleIDs[id]; exists {
			return nil, fmt.Errorf("roles %s and %s both render to %s", other, role.Name, id)
		}
		renderedRoleIDs[id] = role.Name
		permissions := sortedCopy(role.Permissions)
		roles[role.Name] = CustomRole{
			ID:          id,
			LogicalName: role.Name,
			Title:       fmt.Sprintf("HCP %s %s", input.InfraID, role.Name),
			Description: fmt.Sprintf("OpenShift Hosted Control Plane installation %s role %s", input.InfraID, role.Name),
			Permissions: permissions,
		}
	}
	// accounts is keyed by logical component name so ServiceAccountReference
	// resolution keeps working; rendered IDs are tracked separately because
	// two components rendering to one ID would collapse two component
	// identities into one GCP service account.
	accounts := make(map[string]ServiceAccount, len(spec.IAM.ServiceAccounts))
	renderedAccountIDs := make(map[string]string, len(spec.IAM.ServiceAccounts))
	for _, account := range spec.IAM.ServiceAccounts {
		id, err := renderTemplate(account.AccountIDTemplate, map[string]string{"infraID": input.InfraID})
		if err != nil {
			return nil, fmt.Errorf("service account %s: %w", account.Name, err)
		}
		if len(id) > int(naming.MaximumServiceAccountIDLength) {
			return nil, fmt.Errorf("service account %s: rendered identifier %s exceeds the contract bound %d", account.Name, id, naming.MaximumServiceAccountIDLength)
		}
		if !serviceAccountIDPattern.MatchString(id) {
			return nil, fmt.Errorf("service account %s: rendered identifier %s is not a valid service-account ID", account.Name, id)
		}
		if other, exists := renderedAccountIDs[id]; exists {
			return nil, fmt.Errorf("service accounts %s and %s both render to %s", other, account.Name, id)
		}
		renderedAccountIDs[id] = account.Name
		accounts[account.Name] = ServiceAccount{
			Component:                account.Name,
			ID:                       id,
			Email:                    fmt.Sprintf("%s@%s.iam.gserviceaccount.com", id, input.ProjectID),
			DisplayName:              fmt.Sprintf("HCP %s %s", input.InfraID, account.Name),
			Description:              fmt.Sprintf("OpenShift Hosted Control Plane installation %s component %s", input.InfraID, account.Name),
			WorkloadIdentitySubjects: sortedCopy(account.WorkloadIdentitySubjects),
		}
	}
	pool, err := renderTemplate(naming.WorkloadIdentityPoolIDTemplate, map[string]string{"infraID": input.InfraID})
	if err != nil {
		return nil, fmt.Errorf("workload identity pool: %w", err)
	}
	provider, err := renderTemplate(naming.WorkloadIdentityProviderIDTemplate, map[string]string{"infraID": input.InfraID})
	if err != nil {
		return nil, fmt.Errorf("workload identity provider: %w", err)
	}
	for name, id := range map[string]string{"pool": pool, "provider": provider} {
		if len(id) > int(naming.MaximumWorkloadIdentityIDLength) {
			return nil, fmt.Errorf("workload identity %s: rendered identifier %s exceeds the contract bound %d", name, id, naming.MaximumWorkloadIdentityIDLength)
		}
		if !workloadIdentityIDPattern.MatchString(id) {
			return nil, fmt.Errorf("workload identity %s: rendered identifier %s is not a valid workload identity ID", name, id)
		}
	}
	defaultCompute := input.DefaultComputeServiceAccount
	if defaultCompute == input.WorkerServiceAccount {
		defaultCompute = ""
	}
	plan := &Plan{
		InfraID:                      input.InfraID,
		ProjectID:                    input.ProjectID,
		ProjectNumber:                input.ProjectNumber,
		SchemaVersion:                spec.SchemaVersion,
		SourceReference:              input.SourceReference,
		WorkerServiceAccount:         input.WorkerServiceAccount,
		DefaultComputeServiceAccount: defaultCompute,
		OIDCIssuerURL:                input.OIDCIssuerURL,
		WorkloadIdentityPool:         pool,
		WorkloadIdentityProvider:     WorkloadIdentityProvider{ID: provider, IssuerURL: input.OIDCIssuerURL, Audience: Audience, SubjectMapping: SubjectMapping},
	}
	for _, role := range roles {
		plan.CustomRoles = append(plan.CustomRoles, role)
	}
	sort.Slice(plan.CustomRoles, func(i, j int) bool { return plan.CustomRoles[i].ID < plan.CustomRoles[j].ID })
	for _, account := range accounts {
		plan.ServiceAccounts = append(plan.ServiceAccounts, account)
	}
	sort.Slice(plan.ServiceAccounts, func(i, j int) bool { return plan.ServiceAccounts[i].ID < plan.ServiceAccounts[j].ID })
	for _, binding := range spec.IAM.RoleBindings {
		account, ok := accounts[binding.ServiceAccountReference]
		if !ok {
			return nil, fmt.Errorf("role binding references unknown service account %s", binding.ServiceAccountReference)
		}
		role, ok := roles[binding.RoleReference]
		if !ok {
			return nil, fmt.Errorf("role binding references unknown role %s", binding.RoleReference)
		}
		plan.ProjectRoleBindings = append(plan.ProjectRoleBindings, ProjectRoleBinding{
			Member: "serviceAccount:" + account.Email,
			Role:   fmt.Sprintf("projects/%s/roles/%s", input.ProjectID, role.ID),
		})
	}
	sort.Slice(plan.ProjectRoleBindings, func(i, j int) bool {
		return plan.ProjectRoleBindings[i].Member+plan.ProjectRoleBindings[i].Role < plan.ProjectRoleBindings[j].Member+plan.ProjectRoleBindings[j].Role
	})
	// Defense in depth: catalog admission pins the federation role, but the
	// planner rechecks — a contract binding anything else here would grant
	// an unplanned role on the installation's component accounts.
	if spec.IAM.WorkloadIdentityBindings.Role != workloadIdentityUserRole {
		return nil, fmt.Errorf("workload identity binding role %s: expected %s", spec.IAM.WorkloadIdentityBindings.Role, workloadIdentityUserRole)
	}
	for _, reference := range spec.IAM.WorkloadIdentityBindings.ServiceAccountReferences {
		account, ok := accounts[reference]
		if !ok {
			return nil, fmt.Errorf("workload identity binding references unknown service account %s", reference)
		}
		for _, subject := range account.WorkloadIdentitySubjects {
			plan.WorkloadIdentityBindings = append(plan.WorkloadIdentityBindings, WorkloadIdentityBinding{
				Member:              federationPrincipal(input.ProjectNumber, pool, subject),
				Role:                spec.IAM.WorkloadIdentityBindings.Role,
				ServiceAccountEmail: account.Email,
			})
		}
	}
	// Member is the primary key; ServiceAccountEmail breaks ties when two
	// component accounts share a workload subject, so the order — and the
	// fingerprint — never depends on ServiceAccountReferences order.
	sort.Slice(plan.WorkloadIdentityBindings, func(i, j int) bool {
		a, b := plan.WorkloadIdentityBindings[i], plan.WorkloadIdentityBindings[j]
		if a.Member != b.Member {
			return a.Member < b.Member
		}
		return a.ServiceAccountEmail < b.ServiceAccountEmail
	})
	for _, grant := range spec.IAM.ServiceAccountRoleBindings {
		// Defense in depth: catalog admission pins the worker grant role,
		// but the planner rechecks — anything else on the shared worker
		// account would break the exact-account actAs boundary the
		// impersonation permission refusal protects.
		if grant.Role != serviceAccountUserRole {
			return nil, fmt.Errorf("worker service-account grant role %s: expected %s", grant.Role, serviceAccountUserRole)
		}
		for _, reference := range grant.MemberServiceAccountReferences {
			account, ok := accounts[reference]
			if !ok {
				return nil, fmt.Errorf("worker service-account grant references unknown service account %s", reference)
			}
			plan.WorkerServiceAccountGrants = append(plan.WorkerServiceAccountGrants, WorkerServiceAccountGrant{
				Member:           "serviceAccount:" + account.Email,
				Role:             grant.Role,
				OnServiceAccount: input.WorkerServiceAccount,
			})
			// Compute Engine attaches the project default to NodePool VMs,
			// not the contract worker account, when the two differ. The
			// same actAs grant on the default is what lets the VMs boot.
			if defaultCompute != "" {
				plan.WorkerServiceAccountGrants = append(plan.WorkerServiceAccountGrants, WorkerServiceAccountGrant{
					Member:           "serviceAccount:" + account.Email,
					Role:             grant.Role,
					OnServiceAccount: defaultCompute,
				})
			}
		}
	}
	// Member is the primary key; Role then OnServiceAccount break ties, so
	// the order never depends on ServiceAccountRoleBindings order.
	sort.Slice(plan.WorkerServiceAccountGrants, func(i, j int) bool {
		a, b := plan.WorkerServiceAccountGrants[i], plan.WorkerServiceAccountGrants[j]
		if a.Member != b.Member {
			return a.Member < b.Member
		}
		if a.Role != b.Role {
			return a.Role < b.Role
		}
		return a.OnServiceAccount < b.OnServiceAccount
	})
	return plan, nil
}

// validateInput fails closed on invalid installation identities.
func validateInput(input Input) error {
	if !projectIDPattern.MatchString(input.ProjectID) {
		return fmt.Errorf("project ID %q must be a valid GCP project ID (6-30 lowercase letters, digits and hyphens, starting with a letter)", input.ProjectID)
	}
	if !projectNumberPattern.MatchString(input.ProjectNumber) {
		return fmt.Errorf("project number is required")
	}
	if !infraIDPattern.MatchString(input.InfraID) {
		return fmt.Errorf("infra ID %q must match %s", input.InfraID, infraIDPattern)
	}
	if input.InfraID == "" {
		return fmt.Errorf("infra ID is required")
	}
	if want := fmt.Sprintf("%s-compute@developer.gserviceaccount.com", input.ProjectNumber); input.WorkerServiceAccount != want {
		return fmt.Errorf("worker service account must be the exact default Compute account %s", want)
	}
	if input.DefaultComputeServiceAccount != "" {
		if !serviceAccountEmailPattern.MatchString(input.DefaultComputeServiceAccount) {
			return fmt.Errorf("default Compute Engine service account %q is not a valid service-account email", input.DefaultComputeServiceAccount)
		}
		if !ServiceAccountInProject(input.DefaultComputeServiceAccount, input.ProjectID, input.ProjectNumber) {
			return fmt.Errorf("the project's default Compute Engine service account %s belongs to another project; cross-project defaults are not supported (worker grants address accounts in project %s) — set the project default to an account in this project", input.DefaultComputeServiceAccount, input.ProjectID)
		}
	}
	issuer, err := url.Parse(input.OIDCIssuerURL)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" {
		return fmt.Errorf("OIDC issuer URL must be a valid https URL with a hostname, got %q", input.OIDCIssuerURL)
	}
	if input.SourceReference.Name == "" || input.SourceReference.UID == "" || !digestPattern.MatchString(input.SourceReference.Digest) {
		return fmt.Errorf("source reference requires name, UID and sha256 digest")
	}
	return nil
}

// federationPrincipal renders the exact WIF principal for a guest subject.
func federationPrincipal(projectNumber, pool, subject string) string {
	return fmt.Sprintf("principal://iam.googleapis.com/projects/%s/locations/global/workloadIdentityPools/%s/subject/%s", projectNumber, pool, subject)
}

// renderTemplate substitutes supported placeholders and rejects any unknown
// placeholder left in the rendered identifier.
func renderTemplate(template string, replacements map[string]string) (string, error) {
	rendered := template
	for placeholder, value := range replacements {
		rendered = strings.ReplaceAll(rendered, "{"+placeholder+"}", value)
	}
	if start := strings.IndexByte(rendered, '{'); start >= 0 {
		return "", fmt.Errorf("naming template %q contains unsupported placeholder", template)
	}
	return rendered, nil
}

// hexEncode renders the infra ID as hexadecimal bytes so role identifiers
// never truncate lossy names.
func hexEncode(infraID string) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 0, len(infraID)*2)
	for i := 0; i < len(infraID); i++ {
		out = append(out, hexDigits[infraID[i]>>4], hexDigits[infraID[i]&0x0f])
	}
	return string(out)
}

// sortedCopy returns a sorted copy so rendering never mutates the contract.
func sortedCopy(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	sort.Strings(out)
	return out
}

// ServiceAccountInProject reports whether email names a service account
// owned by the project: a Google-managed PROJECT_NUMBER-*@developer account,
// the project's App Engine default PROJECT_ID@appspot account, or a
// user-managed account in the project's iam.gserviceaccount.com domain.
// Worker grants address accounts as projects/PROJECT_ID/serviceAccounts/EMAIL,
// which is only valid for accounts the project owns.
func ServiceAccountInProject(email, projectID, projectNumber string) bool {
	local, domain, found := strings.Cut(email, "@")
	if !found {
		return false
	}
	switch domain {
	case projectID + ".iam.gserviceaccount.com":
		return true
	case "developer.gserviceaccount.com":
		return projectNumber != "" && strings.HasPrefix(local, projectNumber+"-")
	case "appspot.gserviceaccount.com":
		return local == projectID
	}
	return false
}
