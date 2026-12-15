package iam

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/openshift-online/gcp-hcp-ctl/internal/exit"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/auth"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/discovery"
	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/internal/access"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/output"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/platformapi"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/wifconfigtemplate"
	gcpv1 "github.com/openshift-online/gecko/platform-api/api/public/v1"
	"github.com/spf13/cobra"
	cloudresourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	iamv1 "google.golang.org/api/iam/v1"
)

// Verification statuses. Anything other than MATCHES is drift.
const (
	// StatusMatches means the cloud resource or grant matches the plan
	// rendered from the cluster's pinned contract applications.
	StatusMatches = "MATCHES"
	// StatusMissing means a planned resource or grant is absent.
	StatusMissing = "MISSING"
	// StatusDiverged means the resource exists with different content (role
	// permissions, provider issuer) or the cluster wiring disagrees with the
	// rendered plan.
	StatusDiverged = "DIVERGED"
	// StatusTombstone means the resource is soft-deleted; deleted names stay
	// reserved and are never undeleted automatically.
	StatusTombstone = "TOMBSTONE"
	// StatusExtra means a grant carries a member the plan does not. Extras on
	// installation-scoped surfaces (installation roles, component accounts)
	// are drift; the shared worker service account is only checked for this
	// installation's planned members.
	StatusExtra = "EXTRA"
)

// verifyClient is the cloud seam of verification: the preflight read surface
// plus IAM policy reads. *gcpiam.Client is the only production implementation.
type verifyClient interface {
	previewClient
	GetProjectIAMPolicy(ctx context.Context) (*cloudresourcemanager.Policy, error)
	GetServiceAccountIAMPolicy(ctx context.Context, resource string) (*iamv1.Policy, error)
}

// clusterGetter reads a Cluster from the platform API.
type clusterGetter interface {
	Get(ctx context.Context, namespace, name string) (*gcpv1.Cluster, error)
	// Namespace derives the platform API namespace for a project through
	// the client, keeping the mapping at a single choke point.
	Namespace(projectID string) (string, error)
}

// VerifyOptions carries the verification inputs.
type VerifyOptions struct {
	// ProjectID is the customer project; it must match the cluster's project.
	ProjectID string
	// ClusterName is the platform API cluster resource name.
	ClusterName string
}

// Verification is the verification result: the cluster's pinned contract
// applications, the cloud state diffed against the rendered expectation, and
// the cluster wiring diffed against the same render.
type Verification struct {
	Cluster       string                    `json:"cluster"`
	InfraID       string                    `json:"infraId"`
	ProjectID     string                    `json:"projectId"`
	ProjectNumber string                    `json:"projectNumber"`
	Applications  []ApplicationVerification `json:"applications"`
	Worker        ResourceVerification      `json:"workerServiceAccount"`
	Roles         []RoleVerification        `json:"customRoles"`
	Accounts      []ResourceVerification    `json:"serviceAccounts"`
	Pool          ResourceVerification      `json:"workloadIdentityPool"`
	Provider      ProviderVerification      `json:"workloadIdentityProvider"`
	Grants        []GrantVerification       `json:"grants"`
	Wiring        []ResourceVerification    `json:"clusterWiring"`
	InSync        bool                      `json:"inSync"`
}

// ApplicationVerification records one pinned contract application and that
// the catalog still serves the exact pinned template.
type ApplicationVerification struct {
	Name     string `json:"name"`
	UID      string `json:"uid"`
	Digest   string `json:"digest"`
	Verified bool   `json:"verified"`
}

// ResourceVerification is one resource-level finding.
type ResourceVerification struct {
	// ID is the resource identifier (role ID, account email, pool ID, wiring key).
	ID string `json:"id"`
	// Label is an additional human hint (component name, wiring description).
	Label string `json:"label,omitempty"`
	// Status is one of the verification statuses.
	Status string `json:"status"`
	// Detail explains non-MATCHES findings.
	Detail string `json:"detail,omitempty"`
}

// RoleVerification adds expected and actual permissions to a role finding.
type RoleVerification struct {
	ResourceVerification
	ExpectedPermissions []string `json:"expectedPermissions"`
	ActualPermissions   []string `json:"actualPermissions,omitempty"`
}

// ProviderVerification adds the issuer comparison to a provider finding.
type ProviderVerification struct {
	ResourceVerification
	ExpectedIssuer string `json:"expectedIssuer"`
	ActualIssuer   string `json:"actualIssuer,omitempty"`
}

// GrantVerification is one grant-level finding. On is "project" for
// project-scoped bindings, otherwise the service-account email whose policy
// carries the grant.
type GrantVerification struct {
	Member string `json:"member"`
	Role   string `json:"role"`
	On     string `json:"on"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// DriftCount returns the number of findings that are not MATCHES.
func (v *Verification) DriftCount() int {
	count := 0
	for _, f := range v.findings() {
		if f != StatusMatches {
			count++
		}
	}
	return count
}

// findings returns every finding status in a stable order.
func (v *Verification) findings() []string {
	var all []string
	all = append(all, v.Worker.Status)
	for _, f := range v.Roles {
		all = append(all, f.Status)
	}
	for _, f := range v.Accounts {
		all = append(all, f.Status)
	}
	all = append(all, v.Pool.Status, v.Provider.Status)
	for _, f := range v.Grants {
		all = append(all, f.Status)
	}
	for _, f := range v.Wiring {
		all = append(all, f.Status)
	}
	return all
}

// expectedState is the union of the plans rendered from every pinned contract
// application. Retention unions permissions across applications, so the
// expected role content after an update is the union of every applied
// contract's render, never only the latest.
type expectedState struct {
	roles        map[string]map[string]bool
	roleLogical  map[string]string
	accounts     map[string]string
	pool         string
	provider     plan.WorkloadIdentityProvider
	projectRoles map[string]map[string]bool   // rendered role -> members
	wifBindings  map[string]map[string]string // component account email -> member -> role
	workerGrants map[string]map[string]string // worker or project-default account -> actAs member -> role
}

func newExpectedState() *expectedState {
	return &expectedState{
		roles:        map[string]map[string]bool{},
		roleLogical:  map[string]string{},
		accounts:     map[string]string{},
		projectRoles: map[string]map[string]bool{},
		wifBindings:  map[string]map[string]string{},
		workerGrants: map[string]map[string]string{},
	}
}

func (e *expectedState) add(rendered *plan.Plan) {
	for _, role := range rendered.CustomRoles {
		set, ok := e.roles[role.ID]
		if !ok {
			set = map[string]bool{}
			e.roles[role.ID] = set
			e.roleLogical[role.ID] = role.LogicalName
		}
		for _, permission := range role.Permissions {
			set[permission] = true
		}
	}
	for _, account := range rendered.ServiceAccounts {
		e.accounts[account.Email] = account.Component
	}
	e.pool = rendered.WorkloadIdentityPool
	e.provider = rendered.WorkloadIdentityProvider
	for _, binding := range rendered.ProjectRoleBindings {
		if e.projectRoles[binding.Role] == nil {
			e.projectRoles[binding.Role] = map[string]bool{}
		}
		e.projectRoles[binding.Role][binding.Member] = true
	}
	for _, binding := range rendered.WorkloadIdentityBindings {
		if e.wifBindings[binding.ServiceAccountEmail] == nil {
			e.wifBindings[binding.ServiceAccountEmail] = map[string]string{}
		}
		e.wifBindings[binding.ServiceAccountEmail][binding.Member] = binding.Role
	}
	for _, grant := range rendered.WorkerServiceAccountGrants {
		if e.workerGrants[grant.OnServiceAccount] == nil {
			e.workerGrants[grant.OnServiceAccount] = map[string]string{}
		}
		e.workerGrants[grant.OnServiceAccount][grant.Member] = grant.Role
	}
}

// Run verifies a cluster's installation IAM: it reads the Cluster CR, renders
// the expectation from the pinned contract applications, reads actual cloud
// state and reports the drift. It never writes.
func (o *VerifyOptions) Run(ctx context.Context, clusters clusterGetter, templates wifconfigtemplate.TemplateReader, cloud verifyClient) (*Verification, error) {
	return o.run(ctx, clusters, templates, cloud, gateOptions{})
}

// gateOptions parameterizes the verification for the update drift gate. The
// standalone report (Run) uses the zero value: pins-only expectations and
// strict drift classification.
type gateOptions struct {
	// additional are contract applications verified alongside the pins —
	// the update gate passes the release being applied, so an interrupted
	// update (cloud converged to the union, pin never appended) verifies
	// against the state that convergence produced instead of refusing it as
	// foreign divergence. An additional application whose contract name is
	// already pinned is skipped: two revisions of one name is refused by the
	// caller, never silently unioned.
	additional []gcpv1.WIFConfigTemplateReference
	// growthTolerant classifies a custom role holding a strict subset of the
	// expected permissions as missing-convergable instead of diverged: the
	// update grows such roles to the target. Beyond-target permissions stay
	// diverged, so strictness against genuinely foreign content is
	// preserved.
	growthTolerant bool
}

// run verifies the installation against the pinned applications (plus any
// gate additional applications), with drift classification parameterized by
// the gate options.
func (o *VerifyOptions) run(ctx context.Context, clusters clusterGetter, templates wifconfigtemplate.TemplateReader, cloud verifyClient, gate gateOptions) (*Verification, error) {
	cluster, worker, projectNumber, err := readInstallation(ctx, clusters, o.ProjectID, o.ClusterName)
	if err != nil {
		return nil, err
	}
	return o.verifyConfiguration(ctx, cluster, worker, projectNumber, templates, cloud, gate)
}

// VerifyConfiguration reuses IAM verification before the cluster exists.
func (o *VerifyOptions) VerifyConfiguration(ctx context.Context, cluster *gcpv1.Cluster, templates wifconfigtemplate.TemplateReader, cloud verifyClient) (*Verification, error) {
	worker, projectNumber, err := validateInstallation(cluster, o.ProjectID, o.ClusterName)
	if err != nil {
		return nil, err
	}
	return o.verifyConfiguration(ctx, cluster, worker, projectNumber, templates, cloud, gateOptions{})
}

func (o *VerifyOptions) verifyConfiguration(ctx context.Context, cluster *gcpv1.Cluster, worker, projectNumber string, templates wifconfigtemplate.TemplateReader, cloud verifyClient, gate gateOptions) (*Verification, error) {
	// The verified application list: the pins, plus the gate's additional
	// applications that are not already pinned by name.
	applications := append([]gcpv1.WIFConfigTemplateReference{}, cluster.Spec.Platform.GCP.IAM.TemplateApplications...)
	for _, application := range gate.additional {
		pinned := false
		for _, existing := range applications {
			if existing.Name == application.Name {
				pinned = true
				break
			}
		}
		if !pinned {
			applications = append(applications, application)
		}
	}

	// NodePool VMs boot with the project's Compute Engine default account;
	// when it is not the contract worker account, the worker grants are
	// expected on it as well. A default that cannot be read or belongs to
	// another project is reported as drift and left out of the expectation,
	// so the rest of the report is still produced.
	var defaultFinding *GrantVerification
	defaultCompute, err := cloud.GetDefaultComputeServiceAccount(ctx)
	switch {
	case errors.Is(err, gcpiam.ErrNoDefaultServiceAccount):
		defaultFinding = &GrantVerification{
			Role: workerActAsRole, On: "project default Compute Engine service account", Status: StatusDiverged,
			Detail: "Compute Engine reports no default service account for the project; NodePool VMs that name no account cannot boot — set a project default service account in the project",
		}
		defaultCompute = ""
	case err != nil:
		defaultFinding = &GrantVerification{
			Role: workerActAsRole, On: "project default Compute Engine service account", Status: StatusDiverged,
			Detail: fmt.Sprintf("could not read the project's default Compute Engine service account (%v); worker grants on it are unverified — grant compute.projects.get to verify them", err),
		}
		defaultCompute = ""
	case defaultCompute != "" && defaultCompute != worker && !plan.ServiceAccountInProject(defaultCompute, o.ProjectID, projectNumber):
		defaultFinding = &GrantVerification{
			Role: workerActAsRole, On: defaultCompute, Status: StatusDiverged,
			Detail: fmt.Sprintf("the project's default Compute Engine service account belongs to another project; NodePool VMs boot with it but the worker grants cannot be applied there — set the project default to an account in project %s", o.ProjectID),
		}
		defaultCompute = ""
	}
	// Render the expectation from every verified application. Each template is
	// re-fetched and its exact name/UID/digest pin verified, so a catalog that
	// no longer serves what the cluster asserts fails instead of verifying
	// against different content.
	renders, err := renderPinned(ctx, templates, plan.Input{
		ProjectID:                    o.ProjectID,
		ProjectNumber:                projectNumber,
		InfraID:                      cluster.Spec.InfraID,
		WorkerServiceAccount:         worker,
		DefaultComputeServiceAccount: defaultCompute,
		OIDCIssuerURL:                cluster.Spec.IssuerURL,
	}, applications, o.ClusterName)
	if err != nil {
		return nil, err
	}
	expected := newExpectedState()
	verification := &Verification{
		Cluster:       o.ClusterName,
		InfraID:       cluster.Spec.InfraID,
		ProjectID:     o.ProjectID,
		ProjectNumber: projectNumber,
	}
	for _, application := range applications {
		expected.add(renders[application.Name])
		verification.Applications = append(verification.Applications, ApplicationVerification{
			Name:     application.Name,
			UID:      application.UID,
			Digest:   application.Digest,
			Verified: true,
		})
	}

	o.checkWorker(ctx, verification, cloud, worker, projectNumber)
	o.checkRoles(ctx, verification, cloud, expected, gate.growthTolerant)
	o.checkAccounts(ctx, verification, cloud, expected)
	o.checkFederation(ctx, verification, cloud, expected)
	o.checkGrants(ctx, verification, cloud, expected, worker)
	if defaultFinding != nil {
		verification.Grants = append(verification.Grants, *defaultFinding)
	}
	o.checkWiring(verification, cluster, expected, projectNumber)
	verification.InSync = verification.DriftCount() == 0
	return verification, nil
}

// readInstallation reads the Cluster and validates the installation context
// every catalog-driven IAM command needs: a GCP platform spec, a
// catalog-driven IAM application list, the caller's project, an infra ID, an
// OIDC issuer and the exact default Compute worker service account.
func readInstallation(ctx context.Context, clusters clusterGetter, projectID, clusterName string) (*gcpv1.Cluster, string, string, error) {
	namespace, err := clusters.Namespace(projectID)
	if err != nil {
		return nil, "", "", fmt.Errorf("resolving the platform namespace for project %s: %w", projectID, err)
	}
	cluster, err := clusters.Get(ctx, namespace, clusterName)
	if err != nil {
		return nil, "", "", fmt.Errorf("reading cluster %s: %w", clusterName, err)
	}
	worker, projectNumber, err := validateInstallation(cluster, projectID, clusterName)
	return cluster, worker, projectNumber, err
}

func validateInstallation(cluster *gcpv1.Cluster, projectID, clusterName string) (string, string, error) {
	if cluster == nil {
		return "", "", fmt.Errorf("cluster %s is missing", clusterName)
	}
	gcp := cluster.Spec.Platform.GCP
	if gcp == nil {
		return "", "", fmt.Errorf("cluster %s has no GCP platform spec", clusterName)
	}
	if gcp.IAM == nil || len(gcp.IAM.TemplateApplications) == 0 {
		return "", "", fmt.Errorf("cluster %s has no catalog-driven IAM application; there is nothing to verify — 'iam create' installs a contract and 'cluster create --iam-config-file' records it", clusterName)
	}
	if gcp.ProjectID != projectID {
		return "", "", fmt.Errorf("cluster %s lives in project %s, not %s; use the cluster's project", clusterName, gcp.ProjectID, projectID)
	}
	if cluster.Spec.InfraID == "" {
		return "", "", fmt.Errorf("cluster %s has no infra ID", clusterName)
	}
	if cluster.Spec.IssuerURL == "" {
		return "", "", fmt.Errorf("cluster %s has no OIDC issuer URL", clusterName)
	}
	worker := gcp.IAM.WorkerServiceAccount
	projectNumber, err := projectNumberOfWorker(worker)
	if err != nil {
		return "", "", fmt.Errorf("cluster %s: %w", clusterName, err)
	}
	return worker, projectNumber, nil
}

// renderPinned re-fetches and verifies each pinned contract and renders it
// with the installation inputs. Each template's exact name/UID/digest pin is
// verified, so a catalog that no longer serves what the cluster asserts
// fails instead of rendering different content. The renders are indexed by
// contract name.
func renderPinned(ctx context.Context, templates wifconfigtemplate.TemplateReader, base plan.Input, applications []gcpv1.WIFConfigTemplateReference, clusterName string) (map[string]*plan.Plan, error) {
	renders := make(map[string]*plan.Plan, len(applications))
	for _, application := range applications {
		template, err := templates.Get(ctx, application.Name)
		if err != nil {
			return nil, fmt.Errorf("reading contract %s: %w", application.Name, err)
		}
		if err := wifconfigtemplate.VerifyReference(template, application); err != nil {
			return nil, fmt.Errorf("cluster %s pins contract %s: %w", clusterName, application.Name, err)
		}
		input := base
		input.SourceReference = application
		rendered, err := plan.Build(template.Spec, input)
		if err != nil {
			return nil, fmt.Errorf("rendering contract %s: %w", application.Name, err)
		}
		renders[application.Name] = rendered
	}
	return renders, nil
}

// checkWorker verifies the exact default Compute worker account exists and
// belongs to this project.
func (o *VerifyOptions) checkWorker(ctx context.Context, verification *Verification, cloud verifyClient, worker string, projectNumber string) {
	finding := ResourceVerification{ID: worker}
	actual, err := cloud.GetProjectNumber(ctx)
	switch {
	case err != nil:
		verification.Worker = ResourceVerification{ID: worker, Status: StatusDiverged, Detail: fmt.Sprintf("reading project number: %v", err)}
		return
	case strconv.FormatInt(actual, 10) != projectNumber:
		finding.Status = StatusDiverged
		finding.Detail = fmt.Sprintf("cluster pins worker service account %s (project number %s) but the project reports number %d", worker, projectNumber, actual)
	default:
		if _, err := cloud.GetServiceAccountByEmail(ctx, worker); err != nil {
			finding.Status = StatusMissing
			finding.Detail = "the default Compute worker service account does not exist in the project"
		} else {
			finding.Status = StatusMatches
		}
	}
	verification.Worker = finding
}

// checkRoles diffs the expected union of custom-role permissions against the
// project's custom roles.
func (o *VerifyOptions) checkRoles(ctx context.Context, verification *Verification, cloud verifyClient, expected *expectedState, growthTolerant bool) {
	existing, err := cloud.ListProjectRoles(ctx)
	if err != nil {
		verification.Roles = []RoleVerification{{
			ResourceVerification: ResourceVerification{ID: "custom roles", Status: StatusDiverged, Detail: fmt.Sprintf("listing project custom roles: %v", err)},
		}}
		return
	}
	roles := make(map[string]*iamv1.Role, len(existing))
	for _, role := range existing {
		roles[roleID(role.Name)] = role
	}
	ids := make([]string, 0, len(expected.roles))
	for id := range expected.roles {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		want := sortedSet(expected.roles[id])
		finding := RoleVerification{
			ResourceVerification: ResourceVerification{ID: id, Label: expected.roleLogical[id]},
			ExpectedPermissions:  want,
		}
		current, found := roles[id]
		switch {
		case !found:
			finding.Status = StatusMissing
		case current.Deleted:
			finding.Status = StatusTombstone
			finding.Detail = "soft-deleted; deleted names stay reserved and are never undeleted automatically"
		default:
			actualSet := make(map[string]bool, len(current.IncludedPermissions))
			for _, permission := range current.IncludedPermissions {
				actualSet[permission] = true
			}
			finding.ActualPermissions = sortedSet(actualSet)
			switch {
			case permissionSetsEqual(current.IncludedPermissions, want):
				finding.Status = StatusMatches
			case growthTolerant && rolePermissionsSubset(current.IncludedPermissions, want):
				// A strict subset of the expected permissions: with growth
				// tolerance (the update drift gate), this is a role the
				// update will grow, not divergence. The standalone report
				// classifies it as diverged — against the pins the customer
				// asserts, a subset is drift.
				finding.Status = StatusMissing
				finding.Detail = "holds a subset of the expected permissions; the update grows the role to the target set"
			default:
				finding.Status = StatusDiverged
				finding.Detail = roleDriftDetail(want, finding.ActualPermissions)
			}
		}
		verification.Roles = append(verification.Roles, finding)
	}
}

// roleDriftDetail describes the permission diff of a diverged role.
func roleDriftDetail(want, actual []string) string {
	wantSet := make(map[string]bool, len(want))
	for _, permission := range want {
		wantSet[permission] = true
	}
	actualSet := make(map[string]bool, len(actual))
	for _, permission := range actual {
		actualSet[permission] = true
	}
	var missing, extra []string
	for _, permission := range want {
		if !actualSet[permission] {
			missing = append(missing, permission)
		}
	}
	for _, permission := range actual {
		if !wantSet[permission] {
			extra = append(extra, permission)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	detail := fmt.Sprintf("expected %d permissions, found %d", len(want), len(actual))
	if len(missing) > 0 {
		detail += fmt.Sprintf("; missing: %s", strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		detail += fmt.Sprintf("; extra: %s", strings.Join(extra, ", "))
	}
	return detail
}

// checkAccounts diffs the planned component service accounts.
func (o *VerifyOptions) checkAccounts(ctx context.Context, verification *Verification, cloud verifyClient, expected *expectedState) {
	emails := make([]string, 0, len(expected.accounts))
	for email := range expected.accounts {
		emails = append(emails, email)
	}
	sort.Strings(emails)
	for _, email := range emails {
		finding := ResourceVerification{ID: email, Label: expected.accounts[email]}
		_, err := cloud.GetServiceAccountByEmail(ctx, email)
		switch {
		case err == nil:
			finding.Status = StatusMatches
		case isNotFoundError(err):
			finding.Status = StatusMissing
		default:
			finding.Status = StatusDiverged
			finding.Detail = fmt.Sprintf("reading service account: %v", err)
		}
		verification.Accounts = append(verification.Accounts, finding)
	}
}

// checkFederation diffs the WIF pool and provider.
func (o *VerifyOptions) checkFederation(ctx context.Context, verification *Verification, cloud verifyClient, expected *expectedState) {
	poolResource := fmt.Sprintf("projects/%s/locations/global/workloadIdentityPools/%s", o.ProjectID, expected.pool)
	pool, err := cloud.GetWorkloadIdentityPool(ctx, poolResource)
	switch {
	case err != nil && !isNotFoundError(err):
		verification.Pool = ResourceVerification{ID: expected.pool, Status: StatusDiverged, Detail: fmt.Sprintf("reading pool: %v", err)}
	case err != nil:
		verification.Pool = ResourceVerification{ID: expected.pool, Status: StatusMissing}
	case pool != nil && pool.State == "DELETED":
		verification.Pool = ResourceVerification{ID: expected.pool, Status: StatusTombstone, Detail: "soft-deleted; deleted names stay reserved and are never undeleted automatically"}
	default:
		verification.Pool = ResourceVerification{ID: expected.pool, Status: StatusMatches}
	}

	providerResource := fmt.Sprintf("%s/providers/%s", poolResource, expected.provider.ID)
	provider, err := cloud.GetWorkloadIdentityProvider(ctx, providerResource)
	finding := ProviderVerification{
		ResourceVerification: ResourceVerification{ID: expected.provider.ID},
		ExpectedIssuer:       expected.provider.IssuerURL,
	}
	switch {
	case err != nil && !isNotFoundError(err):
		finding.Status = StatusDiverged
		finding.Detail = fmt.Sprintf("reading provider: %v", err)
	case err != nil:
		finding.Status = StatusMissing
	case provider != nil && provider.State == "DELETED":
		finding.Status = StatusTombstone
		finding.Detail = "soft-deleted; deleted names stay reserved and are never undeleted automatically"
	case provider != nil && provider.Oidc != nil && provider.Oidc.IssuerUri != expected.provider.IssuerURL:
		finding.Status = StatusDiverged
		finding.ActualIssuer = provider.Oidc.IssuerUri
		finding.Detail = fmt.Sprintf("trust repointed: expected issuer %s, found %s", expected.provider.IssuerURL, provider.Oidc.IssuerUri)
	default:
		finding.Status = StatusMatches
	}
	verification.Provider = finding
}

// checkGrants diffs the three grant surfaces: project-scoped custom-role
// bindings, WIF bindings on the component accounts and actAs grants on the
// exact worker account. The worker account is shared across installations in
// the project, so only this installation's planned members are checked on it;
// extras on installation-scoped surfaces (installation roles and component
// accounts) are reported as drift.
func (o *VerifyOptions) checkGrants(ctx context.Context, verification *Verification, cloud verifyClient, expected *expectedState, worker string) {
	policy, err := cloud.GetProjectIAMPolicy(ctx)
	if err != nil {
		verification.Grants = append(verification.Grants, GrantVerification{
			Member: "", Role: "", On: "project", Status: StatusDiverged,
			Detail: fmt.Sprintf("reading project IAM policy: %v", err),
		})
		return
	}
	o.checkProjectGrants(verification, policy, expected)
	o.checkWIFGrants(ctx, verification, cloud, expected)
	o.checkWorkerGrants(ctx, verification, cloud, expected, worker)
}

// checkProjectGrants diffs project-scoped bindings. The plan renders full
// role resource names, and installation role IDs are installation-specific,
// so any extra member on one of them is drift.
func (o *VerifyOptions) checkProjectGrants(verification *Verification, policy *cloudresourcemanager.Policy, expected *expectedState) {
	roles := make([]string, 0, len(expected.projectRoles))
	for role := range expected.projectRoles {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	for _, role := range roles {
		want := expected.projectRoles[role]
		actual := map[string]bool{}
		unconditional := map[string]bool{}
		for _, binding := range policy.Bindings {
			if binding.Role != role {
				continue
			}
			for _, member := range binding.Members {
				actual[member] = true
				if !crmBindingConditional(binding) {
					unconditional[member] = true
				}
			}
		}
		members := sortedSet(want)
		for _, member := range members {
			finding := GrantVerification{Member: member, Role: role, On: "project"}
			switch {
			case unconditional[member]:
				finding.Status = StatusMatches
			case actual[member]:
				finding.Status = StatusMissing
				finding.Detail = conditionalBindingDetail
			default:
				finding.Status = StatusMissing
			}
			verification.Grants = append(verification.Grants, finding)
		}
		for _, member := range sortedSet(actual) {
			if want[member] {
				continue
			}
			verification.Grants = append(verification.Grants, GrantVerification{
				Member: member, Role: role, On: "project", Status: StatusExtra,
				Detail: "member holds this installation role without a planned binding",
			})
		}
	}
}

// checkWIFGrants diffs the federated bindings on each component account. The
// accounts are installation-owned, so any extra principal holding the planned
// role is drift; other roles on the account are out of scope.
func (o *VerifyOptions) checkWIFGrants(ctx context.Context, verification *Verification, cloud verifyClient, expected *expectedState) {
	emails := make([]string, 0, len(expected.wifBindings))
	for email := range expected.wifBindings {
		emails = append(emails, email)
	}
	sort.Strings(emails)
	for _, email := range emails {
		bindings := expected.wifBindings[email]
		policy, err := cloud.GetServiceAccountIAMPolicy(ctx, fmt.Sprintf("projects/%s/serviceAccounts/%s", o.ProjectID, email))
		if err != nil {
			verification.Grants = append(verification.Grants, GrantVerification{
				On: email, Status: StatusDiverged,
				Detail: fmt.Sprintf("reading service-account IAM policy: %v", err),
			})
			continue
		}
		for _, role := range sortedRoles(bindings) {
			want := membersOfRole(bindings, role)
			actual, unconditional := iamPolicyMembers(policy, role)
			o.recordGrantDiff(verification, want, actual, unconditional, role, email, "principal is federated to this installation account without a planned binding")
		}
	}
}

// checkWorkerGrants diffs the actAs grants on the exact worker account. The
// worker account is the project default and shared across installations, so
// only the planned members are checked: grants held by other installations'
// accounts and other roles are out of scope, and extras are not reported.
func (o *VerifyOptions) checkWorkerGrants(ctx context.Context, verification *Verification, cloud verifyClient, expected *expectedState, worker string) {
	// The contract worker account is always checked; the project's Compute
	// Engine default is checked too when the plan grants on it.
	accounts := []string{worker}
	for _, account := range sortedKeysOf(expected.workerGrants) {
		if account != worker {
			accounts = append(accounts, account)
		}
	}
	for _, account := range accounts {
		policy, err := cloud.GetServiceAccountIAMPolicy(ctx, fmt.Sprintf("projects/%s/serviceAccounts/%s", o.ProjectID, account))
		if err != nil {
			verification.Grants = append(verification.Grants, GrantVerification{
				On: account, Status: StatusDiverged,
				Detail: fmt.Sprintf("reading service-account IAM policy: %v", err),
			})
			continue
		}
		if policy == nil {
			policy = &iamv1.Policy{}
		}
		grants := expected.workerGrants[account]
		for _, role := range sortedRoles(grants) {
			want := membersOfRole(grants, role)
			actual, unconditional := iamPolicyMembers(policy, role)
			for _, member := range sortedSet(want) {
				finding := GrantVerification{Member: member, Role: role, On: account}
				switch {
				case unconditional[member]:
					finding.Status = StatusMatches
				case actual[member]:
					finding.Status = StatusMissing
					finding.Detail = conditionalBindingDetail
				default:
					finding.Status = StatusMissing
				}
				verification.Grants = append(verification.Grants, finding)
			}
		}
	}
}

// recordGrantDiff appends one finding per expected and extra member of a
// grant surface. A member held only via a conditional binding does not
// satisfy its planned grant: conditions can evaluate to false or expire, so
// only unconditional bindings match.
func (o *VerifyOptions) recordGrantDiff(verification *Verification, want, actual, unconditional map[string]bool, role, on, extraDetail string) {
	for _, member := range sortedSet(want) {
		finding := GrantVerification{Member: member, Role: role, On: on}
		switch {
		case unconditional[member]:
			finding.Status = StatusMatches
		case actual[member]:
			finding.Status = StatusMissing
			finding.Detail = conditionalBindingDetail
		default:
			finding.Status = StatusMissing
		}
		verification.Grants = append(verification.Grants, finding)
	}
	for _, member := range sortedSet(actual) {
		if want[member] {
			continue
		}
		verification.Grants = append(verification.Grants, GrantVerification{
			Member: member, Role: role, On: on, Status: StatusExtra, Detail: extraDetail,
		})
	}
}

// membersOfRole returns the expected members holding one role.
func membersOfRole(bindings map[string]string, role string) map[string]bool {
	members := map[string]bool{}
	for member, memberRole := range bindings {
		if memberRole == role {
			members[member] = true
		}
	}
	return members
}

// sortedRoles renders the distinct roles of a member->role map, sorted.
func sortedRoles(bindings map[string]string) []string {
	distinct := map[string]bool{}
	for _, role := range bindings {
		distinct[role] = true
	}
	return sortedSet(distinct)
}

// iamPolicyMembers returns the members holding a role in a service-account
// IAM policy: every member, and the subset held by unconditional bindings.
// A conditional binding does not satisfy a planned unconditional grant, so
// match decisions must use the unconditional set.
func iamPolicyMembers(policy *iamv1.Policy, role string) (map[string]bool, map[string]bool) {
	members := map[string]bool{}
	unconditional := map[string]bool{}
	for _, binding := range policy.Bindings {
		if binding.Role != role {
			continue
		}
		for _, member := range binding.Members {
			members[member] = true
			if !iamBindingConditional(binding) {
				unconditional[member] = true
			}
		}
	}
	return members, unconditional
}

// conditionalBindingDetail explains a finding where the only binding
// holding the member is conditional: a conditional binding does not
// satisfy a planned unconditional grant, because its CEL expression can
// evaluate to false or its time window can expire.
const conditionalBindingDetail = "held only via a conditional binding, which does not satisfy the planned unconditional grant"

// iamBindingConditional reports whether an IAM binding grants its role
// only under a CEL condition.
func iamBindingConditional(binding *iamv1.Binding) bool {
	return binding.Condition != nil && binding.Condition.Expression != ""
}

// crmBindingConditional reports whether a Cloud Resource Manager binding
// grants its role only under a CEL condition.
func crmBindingConditional(binding *cloudresourcemanager.Binding) bool {
	return binding.Condition != nil && binding.Condition.Expression != ""
}

// checkWiring diffs the cluster's workload-identity wiring against the
// rendered plan: the pool, provider and component emails the platform was
// given must match what the pinned contract renders.
func (o *VerifyOptions) checkWiring(verification *Verification, cluster *gcpv1.Cluster, expected *expectedState, projectNumber string) {
	wiring := cluster.Spec.Platform.GCP.WorkloadIdentity
	check := func(id, want, actual string) {
		finding := ResourceVerification{ID: id}
		switch {
		case actual == "":
			finding.Status = StatusMissing
			finding.Detail = fmt.Sprintf("not set on the cluster (expected %s)", want)
		case actual == want:
			finding.Status = StatusMatches
		default:
			finding.Status = StatusDiverged
			finding.Detail = fmt.Sprintf("cluster has %s, contract renders %s", actual, want)
		}
		verification.Wiring = append(verification.Wiring, finding)
	}
	check("workloadIdentity.projectNumber", projectNumber, wiring.ProjectNumber)
	check("workloadIdentity.poolId", expected.pool, wiring.PoolID)
	check("workloadIdentity.providerId", expected.provider.ID, wiring.ProviderID)
	if ref := wiring.ServiceAccountsRef; ref != nil {
		refs := []struct{ key, component, email string }{
			{"workloadIdentity.controlPlaneEmail", "ctrlplane-op", ref.ControlPlaneEmail},
			{"workloadIdentity.nodePoolEmail", "nodepool-mgmt", ref.NodePoolEmail},
			{"workloadIdentity.cloudControllerEmail", "cloud-controller", ref.CloudControllerEmail},
			{"workloadIdentity.storageEmail", "gcp-pd-csi", ref.StorageEmail},
			{"workloadIdentity.imageRegistryEmail", "image-registry", ref.ImageRegistryEmail},
			{"workloadIdentity.networkEmail", "cloud-network", ref.NetworkEmail},
		}
		for _, ref := range refs {
			check(ref.key, expected.accountEmail(ref.component), ref.email)
		}
		// Ingress is the opt-in capability: an unset reference is valid; a
		// set one must match the contract render.
		if ref := wiring.ServiceAccountsRef.IngressEmail; ref != nil && *ref != "" {
			check("workloadIdentity.ingressEmail", expected.accountEmail("ingress-op"), *ref)
		}
	}
}

// accountEmail returns the rendered email of a component, or "" when the
// contract does not define it.
func (e *expectedState) accountEmail(component string) string {
	for email, name := range e.accounts {
		if name == component {
			return email
		}
	}
	return ""
}

// projectNumberOfWorker extracts the project number from the exact default
// Compute worker service-account email.
func projectNumberOfWorker(worker string) (string, error) {
	prefix, _, _ := strings.Cut(worker, "-")
	number, err := strconv.ParseInt(prefix, 10, 64)
	if err != nil || fmt.Sprintf("%d-compute@developer.gserviceaccount.com", number) != worker {
		return "", fmt.Errorf("worker service account %q is not the exact default Compute account <project-number>-compute@developer.gserviceaccount.com", worker)
	}
	return prefix, nil
}

// sortedSet renders a set as a sorted slice.
func sortedSet(set map[string]bool) []string {
	values := make([]string, 0, len(set))
	for value := range set {
		values = append(values, value)
	}
	sort.Strings(values)
	return values
}

// NewVerifyCommand returns the "iam verify" command.
func NewVerifyCommand(effective *config.Config) *cobra.Command {
	return newVerifyCommand(effective, discovery.NewResolver())
}

func newVerifyCommand(effective *config.Config, resolver oidcResolver) *cobra.Command {
	opts := &VerifyOptions{}

	cmd := &cobra.Command{
		Use:   "verify <cluster>",
		Short: "Verify a cluster's installation IAM against its pinned catalog contract",
		Long: `Verify the installation IAM of a cluster against its pinned catalog
contract, without writing anything.

The cluster is the authority: its spec.platform.gcp.iam pins the exact
contract applications, and every planner input (project, infra ID, worker
service account, OIDC issuer) comes from the Cluster. The pinned contracts
are re-fetched from the catalog and re-verified, the expectation is re-rendered
(the union across all pinned applications, matching additive retention), and
actual cloud state is diffed against it: custom roles and their permissions,
component service accounts, the WIF pool and provider, project bindings, WIF
bindings and worker actAs grants, and the cluster's own workload-identity
wiring.

Without a cluster there is nothing to verify: 'iam create' converges missing
resources.

Exit codes: 0 in sync, 1 drift found, 2 error.`,
		Args:         exactArgs(1),
		SilenceUsage: true,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			opts.ClusterName = args[0]
			opts.ProjectID, _ = cmd.Flags().GetString("project")
			if opts.ProjectID == "" {
				return usageError(fmt.Errorf("--project is required (or set OSD_PROJECT)"))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.runVerify(cmd, effective, resolver)
		},
	}
	return cmd
}

// runVerify executes the verification and maps the result to exit codes:
// 0 in sync, 1 drift, 2 error.
func (o *VerifyOptions) runVerify(cmd *cobra.Command, effective *config.Config, resolver oidcResolver) error {
	ctx := cmd.Context()
	endpoint, _ := cmd.Flags().GetString("api-endpoint")
	if strings.TrimSpace(endpoint) == "" {
		info, err := resolver.Region(ctx, effective)
		if err != nil {
			return &exit.Error{Code: 2, Err: err}
		}
		endpoint = info.PlatformAPIEndpoint
	}
	if strings.TrimSpace(endpoint) == "" {
		return &exit.Error{Code: 2, Err: discovery.EndpointRequiredError(discovery.KindAPI, effective.Environment)}
	}
	platform := access.Client(cmd)
	if platform == nil {
		client, err := platformapi.NewClient(endpoint, o.ProjectID, auth.NewTokenSource(auth.PlatformAPIAudience))
		if err != nil {
			return &exit.Error{Code: 2, Err: err}
		}
		platform = client
	}
	cloud, err := gcpiam.NewClient(ctx, o.ProjectID)
	if err != nil {
		return &exit.Error{Code: 2, Err: err}
	}
	verification, err := o.Run(ctx, platform.Clusters(), platform.WIFConfigTemplates(), cloud)
	if err != nil {
		return &exit.Error{Code: 2, Err: err}
	}
	if err := ReportVerification(cmd, verification); err != nil {
		return &exit.Error{Code: 2, Err: err}
	}
	return verificationResult(verification)
}

// verificationResult maps a completed verification to the command result:
// nil when in sync, exit code 1 on drift.
func verificationResult(verification *Verification) error {
	if verification.InSync {
		return nil
	}
	return &exit.Error{Code: 1, Err: fmt.Errorf("verification found %d drift finding(s); missing resources can be converged by re-running 'osd iam create %s --version <release>' — diverged resources need manual remediation", verification.DriftCount(), verification.InfraID)}
}

// ReportVerification renders the verification to stdout: the report in text
// mode, the structured document otherwise.
func ReportVerification(cmd *cobra.Command, verification *Verification) error {
	if access.Format(cmd) != output.FormatText {
		return access.Structured(cmd, verification)
	}
	return renderVerification(cmd.OutOrStdout(), verification)
}
