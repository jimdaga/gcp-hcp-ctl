package iam

import (
	"context"
	"fmt"
	"strings"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/apierror"
)

// CallerPermissionCategory groups the permissions needed for one kind of
// IAM resource the CLI creates in the customer project.
type CallerPermissionCategory struct {
	Name    string   `json:"name"`
	Role    string   `json:"role"`
	Passed  bool     `json:"passed"`
	Missing []string `json:"missing,omitempty"`
}

// CallerPermissionCheck reports whether the calling principal holds the
// permissions needed to create IAM and WIF resources in the project.
type CallerPermissionCheck struct {
	Categories []CallerPermissionCategory `json:"categories"`
	Blocking   []string                   `json:"blocking,omitempty"`
	Warnings   []string                   `json:"warnings,omitempty"`
	Error      *apierror.Diagnostic       `json:"error,omitempty"`
}

type callerPermissionTester interface {
	TestCallerPermissions(ctx context.Context, permissions []string) ([]string, error)
}

type callerCategory struct {
	name        string
	role        string
	permissions []string
}

var callerCategories = []callerCategory{
	{
		name: "Custom role management",
		role: "roles/iam.roleAdmin",
		permissions: []string{
			"iam.roles.create",
			"iam.roles.delete",
			"iam.roles.get",
			"iam.roles.list",
			"iam.roles.undelete",
			"iam.roles.update",
		},
	},
	{
		name: "Service account management",
		role: "roles/iam.serviceAccountAdmin",
		permissions: []string{
			"iam.serviceAccounts.create",
			"iam.serviceAccounts.delete",
			"iam.serviceAccounts.get",
			"iam.serviceAccounts.getIamPolicy",
			"iam.serviceAccounts.list",
			"iam.serviceAccounts.setIamPolicy",
		},
	},
	{
		name: "Workload Identity Pool management",
		role: "roles/iam.workloadIdentityPoolAdmin",
		permissions: []string{
			"iam.workloadIdentityPoolProviders.create",
			"iam.workloadIdentityPoolProviders.delete",
			"iam.workloadIdentityPoolProviders.get",
			"iam.workloadIdentityPoolProviders.list",
			"iam.workloadIdentityPools.create",
			"iam.workloadIdentityPools.delete",
			"iam.workloadIdentityPools.get",
			"iam.workloadIdentityPools.list",
		},
	},
	{
		name: "Project IAM policy management",
		role: "roles/resourcemanager.projectIamAdmin",
		permissions: []string{
			"resourcemanager.projects.get",
			"resourcemanager.projects.getIamPolicy",
			"resourcemanager.projects.setIamPolicy",
		},
	},
	{
		// The planner reads the project's Compute Engine default account:
		// NodePool VMs boot with it, so the worker actAs grants must target
		// it when it is not the standard PROJECT_NUMBER-compute account.
		name: "Compute Engine default service account lookup",
		role: "roles/compute.viewer",
		permissions: []string{
			"compute.projects.get",
		},
	},
}

// CheckCallerPermissions verifies that the calling principal has the IAM
// permissions needed to create IAM resources via "iam create". It uses
// projects.testIamPermissions to check the underlying permissions rather
// than looking for specific role names, so inherited access and custom
// roles are accounted for.
func CheckCallerPermissions(ctx context.Context, cloud callerPermissionTester) CallerPermissionCheck {
	var all []string
	for _, cat := range callerCategories {
		all = append(all, cat.permissions...)
	}

	granted, err := cloud.TestCallerPermissions(ctx, all)
	if err != nil {
		return CallerPermissionCheck{
			Blocking: []string{fmt.Sprintf("cannot verify caller permissions for 'iam create' - %v. This doesn't mean you're missing permissions. Please verify with your GCP administrator that you have the required roles (roles/iam.roleAdmin, roles/iam.serviceAccountAdmin, roles/iam.workloadIdentityPoolAdmin, roles/resourcemanager.projectIamAdmin, roles/compute.viewer) or that the Cloud Resource Manager API is enabled.", err)},
			Warnings: []string{fmt.Sprintf("We couldn't verify your IAM permissions for 'iam create' - %v. This doesn't mean you're missing permissions. Please verify with your GCP administrator that you have the required roles (roles/iam.roleAdmin, roles/iam.serviceAccountAdmin, roles/iam.workloadIdentityPoolAdmin, roles/resourcemanager.projectIamAdmin, roles/compute.viewer) or that the Cloud Resource Manager API is enabled.", err)},
			Error:    apierror.From(err),
		}
	}

	has := make(map[string]bool, len(granted))
	for _, p := range granted {
		has[p] = true
	}

	result := CallerPermissionCheck{}
	for _, cat := range callerCategories {
		finding := CallerPermissionCategory{
			Name:   cat.name,
			Role:   cat.role,
			Passed: true,
		}
		for _, p := range cat.permissions {
			if !has[p] {
				finding.Missing = append(finding.Missing, p)
				finding.Passed = false
			}
		}
		if !finding.Passed {
			result.Blocking = append(result.Blocking, fmt.Sprintf(
				"caller lacks permissions for %s (need %s or equivalent): missing %s",
				cat.name, cat.role, strings.Join(finding.Missing, ", ")))
		}
		result.Categories = append(result.Categories, finding)
	}
	return result
}

// Remediation returns actionable gcloud commands for granting the missing
// roles, plus a note about contacting a project administrator.
func (c *CallerPermissionCheck) Remediation(projectID string) string {
	var roles []string
	for _, cat := range c.Categories {
		if !cat.Passed {
			roles = append(roles, cat.Role)
		}
	}
	if len(roles) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n  Grant the missing roles to the account that runs osd:\n\n")
	for _, role := range roles {
		fmt.Fprintf(&b, "    gcloud projects add-iam-policy-binding %s \\\n      --member=MEMBER --role=%s\n\n", projectID, role)
	}
	b.WriteString("  Contact your project administrator to grant these predefined roles\n  or custom roles with equivalent permissions.\n")
	return b.String()
}