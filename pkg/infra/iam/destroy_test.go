package iam

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/openshift-online/gcp-hcp-ctl/internal/exit"
	"github.com/spf13/cobra"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/config"
	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
	"google.golang.org/api/googleapi"
	iamv1 "google.golang.org/api/iam/v1"
)

func TestDestroyOptionsValidateInputs(t *testing.T) {
	tests := []struct {
		name          string
		opts          *DestroyOptions
		expectedError string
	}{
		{
			name: "When all required fields are provided it should pass validation",
			opts: &DestroyOptions{
				InfraID:   "test-infra-id",
				ProjectID: "test-project-id",
			},
		},
		{
			name: "When infra-id is missing it should return error",
			opts: &DestroyOptions{
				InfraID:   "",
				ProjectID: "test-project-id",
			},
			expectedError: "infra-id is required",
		},
		{
			name: "When project is missing it should return error",
			opts: &DestroyOptions{
				InfraID:   "test-infra-id",
				ProjectID: "",
			},
			expectedError: "project is required",
		},
		{
			name: "When both infra-id and project are missing it should return infra-id error first",
			opts: &DestroyOptions{
				InfraID:   "",
				ProjectID: "",
			},
			expectedError: "infra-id is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.opts.ValidateInputs()

			if tt.expectedError != "" {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.expectedError)
					return
				}
				if !strings.Contains(err.Error(), tt.expectedError) {
					t.Errorf("expected error containing %q, got %q", tt.expectedError, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("expected no error, got %v", err)
				}
			}
		})
	}
}

func TestNewDestroyCommand(t *testing.T) {
	cmd := NewDestroyCommand()

	if cmd == nil {
		t.Fatal("expected command to be non-nil")
	}

	if cmd.Use != "destroy <infra-id>" {
		t.Errorf("expected Use to be %q, got %q", "destroy <infra-id>", cmd.Use)
	}

	yesFlag := cmd.Flag("yes")
	if yesFlag == nil {
		t.Error("expected yes flag to be defined")
	}
}

func TestNewCreateCommand(t *testing.T) {
	cmd := NewCreateCommand(&config.Config{})

	if cmd == nil {
		t.Fatal("expected command to be non-nil")
	}

	if cmd.Use != "create <infra-id>" {
		t.Errorf("expected Use to be %q, got %q", "create <infra-id>", cmd.Use)
	}

	issuerFlag := cmd.Flag("oidc-issuer-url")
	if issuerFlag == nil {
		t.Error("expected oidc-issuer-url flag to be defined")
	}

	outputFlag := cmd.Flag("output-file")
	if outputFlag == nil {
		t.Error("expected output-file flag to be defined")
	}

	versionFlag := cmd.Flag("version")
	if versionFlag == nil {
		t.Fatal("expected version flag to be defined")
	}
	if versionFlag.Usage == "" {
		t.Error("expected version flag to document its purpose")
	}

	channelGroupFlag := cmd.Flag("channel-group")
	if channelGroupFlag == nil {
		t.Error("expected channel-group flag to be defined")
	}
	if channelGroupFlag.DefValue != "stable" {
		t.Errorf("expected channel-group to default to stable, got %q", channelGroupFlag.DefValue)
	}

	dryRunFlag := cmd.Flag("dry-run")
	if dryRunFlag == nil {
		t.Fatal("expected dry-run flag to be defined")
	}
	if dryRunFlag.DefValue != "false" {
		t.Errorf("expected dry-run to default to false, got %q", dryRunFlag.DefValue)
	}

	// The legacy embedded-bindings flow is gone from the CLI.
	for _, removed := range []string{"oidc-jwks-file", "enable-ingress"} {
		if cmd.Flag(removed) != nil {
			t.Errorf("expected %s flag to be removed", removed)
		}
	}
}

func TestNewIAMCmd(t *testing.T) {
	cmd := NewIAMCmd(&config.Config{})

	if cmd == nil {
		t.Fatal("expected command to be non-nil")
	}

	if cmd.Use != "iam" {
		t.Errorf("expected Use to be %q, got %q", "iam", cmd.Use)
	}

	if len(cmd.Commands()) != 4 {
		t.Errorf("expected 4 subcommands, got %d", len(cmd.Commands()))
	}
}

// fakeTeardownCloud extends the discovery fake with write recorders: every
// removal is applied to the fake state and recorded, so teardown ordering
// and convergence can be asserted.
type fakeTeardownCloud struct {
	fakeDiscoverCloud

	removedGrants    []gcpiam.ProjectRoleGrant
	deletedAccounts  []string
	deletedProviders []string
	deletedPools     []string
	deletedRoles     []string
	setPolicies      map[string]*iamv1.Policy
	setPolicyErr     map[string]error
	// calls records successful policy writes and account deletions in order.
	calls             []string
	removeGrantsErr   error
	deleteAccountErr  func(email string) error
	deleteProviderErr func(id string) error
	deletePoolErr     func(id string) error
	deleteRoleErr     func(id string) error
}

func (f *fakeTeardownCloud) RemoveProjectRoleGrants(_ context.Context, grants []gcpiam.ProjectRoleGrant) (map[string][]string, error) {
	if f.removeGrantsErr != nil {
		return nil, f.removeGrantsErr
	}
	f.removedGrants = append(f.removedGrants, grants...)
	// Reflect the removal in the fake project policy.
	removed := map[string]bool{}
	for _, grant := range grants {
		for _, role := range grant.Roles {
			removed[role+"\x00"+grant.Member] = true
		}
	}
	for _, binding := range f.projectPolicy.Bindings {
		kept := binding.Members[:0]
		for _, member := range binding.Members {
			if !removed[binding.Role+"\x00"+member] {
				kept = append(kept, member)
			}
		}
		binding.Members = kept
	}
	return map[string][]string{}, nil
}

func (f *fakeTeardownCloud) SetServiceAccountIAMPolicy(_ context.Context, resource string, policy *iamv1.Policy) error {
	if err, found := f.setPolicyErr[resource]; found {
		return err
	}
	f.setPolicies[resource] = policy
	f.accountPolicies[resource] = copyIAMPolicy(policy)
	f.calls = append(f.calls, "setIamPolicy "+resource)
	return nil
}

func (f *fakeTeardownCloud) DeleteServiceAccount(_ context.Context, resource string) error {
	email := resourceID(resource)
	if f.deleteAccountErr != nil {
		if err := f.deleteAccountErr(email); err != nil {
			return err
		}
	}
	f.deletedAccounts = append(f.deletedAccounts, email)
	f.calls = append(f.calls, "delete "+email)
	// A deleted account drops out of the project listing, as in GCP, so a
	// rerun's discovery sees only what is left.
	kept := f.accounts[:0]
	for _, account := range f.accounts {
		if account.Email != email {
			kept = append(kept, account)
		}
	}
	f.accounts = kept
	return nil
}

func (f *fakeTeardownCloud) DeleteWorkloadIdentityProvider(_ context.Context, resource string) error {
	id := resourceID(resource)
	if f.deleteProviderErr != nil {
		if err := f.deleteProviderErr(id); err != nil {
			return err
		}
	}
	f.deletedProviders = append(f.deletedProviders, id)
	return nil
}

func (f *fakeTeardownCloud) DeleteWorkloadIdentityPool(_ context.Context, resource string) error {
	id := resourceID(resource)
	if f.deletePoolErr != nil {
		if err := f.deletePoolErr(id); err != nil {
			return err
		}
	}
	f.deletedPools = append(f.deletedPools, id)
	return nil
}

func (f *fakeTeardownCloud) DeleteProjectRole(_ context.Context, roleID string) error {
	if f.deleteRoleErr != nil {
		if err := f.deleteRoleErr(roleID); err != nil {
			return err
		}
	}
	f.deletedRoles = append(f.deletedRoles, roleID)
	return nil
}

// newFakeTeardownCloud builds a teardown cloud holding one rendered
// installation, ready to be torn down.
func newFakeTeardownCloud(t *testing.T) (*fakeTeardownCloud, *plan.Plan) {
	t.Helper()
	_, _, rendered := verifyFixture(t)
	cloud := &fakeTeardownCloud{
		fakeDiscoverCloud: *discoverCloudFromRender(t, rendered, "test-project"),
		setPolicies:       map[string]*iamv1.Policy{},
	}
	return cloud, rendered
}

// TestRunTeardown checks the removal runs in dependency order, removes
// exactly the manifest's resources, keeps sibling members on the shared
// worker account and never deletes the worker account itself.
func TestRunTeardown(t *testing.T) {
	t.Run("When the manifest is complete it should remove everything in order", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}

		result, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard())
		if err != nil {
			t.Fatal(err)
		}

		if len(cloud.deletedRoles) != len(rendered.CustomRoles) {
			t.Errorf("roles deleted = %v, want the %d rendered roles", cloud.deletedRoles, len(rendered.CustomRoles))
		}
		if len(cloud.deletedAccounts) != len(rendered.ServiceAccounts) {
			t.Errorf("accounts deleted = %v, want the %d rendered accounts", cloud.deletedAccounts, len(rendered.ServiceAccounts))
		}
		if len(cloud.deletedPools) != 1 || cloud.deletedPools[0] != rendered.WorkloadIdentityPool {
			t.Errorf("pools deleted = %v", cloud.deletedPools)
		}
		if len(cloud.deletedProviders) != 1 || cloud.deletedProviders[0] != rendered.WorkloadIdentityProvider.ID {
			t.Errorf("providers deleted = %v", cloud.deletedProviders)
		}
		// Roles go last: the last removal must be a role.
		if got := result.Removed[len(result.Removed)-1].Kind; got != "customRole" {
			t.Errorf("last removal = %s, want customRole (roles go last)", got)
		}

		// Sibling installations' members stay on the worker policy.
		workerResource := "projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com"
		policy := cloud.accountPolicies[workerResource]
		if policy == nil || len(policy.Bindings) != 1 {
			t.Fatalf("worker policy = %+v, want one binding", policy)
		}
		members := policy.Bindings[0].Members
		if len(members) != 1 || members[0] != "serviceAccount:other-cloud-controller@test-project.iam.gserviceaccount.com" {
			t.Fatalf("worker members = %v, want only the sibling member", members)
		}
		// The worker account itself is never deleted.
		for _, email := range cloud.deletedAccounts {
			if email == "123456789-compute@developer.gserviceaccount.com" {
				t.Error("the shared worker service account was deleted")
			}
		}
	})

	t.Run("When a step fails it should continue and join the failures", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		cloud.deleteAccountErr = func(string) error {
			return &googleapi.Error{Code: 500, Message: "backend error"}
		}
		cloud.deleteRoleErr = func(string) error {
			return &googleapi.Error{Code: 500, Message: "backend error"}
		}
		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}

		_, err = RunTeardown(t.Context(), cloud, manifest, logr.Discard())
		if err == nil {
			t.Fatal("expected joined failures")
		}
		for _, want := range []string{"deleting service account", "deleting custom role"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err, want)
			}
		}
		// The remaining steps still ran.
		if len(cloud.deletedPools) != 1 {
			t.Errorf("pools deleted = %v, want the pool despite the failures", cloud.deletedPools)
		}
		if len(cloud.deletedProviders) != 1 {
			t.Errorf("providers deleted = %v, want the provider despite the failures", cloud.deletedProviders)
		}
	})

	t.Run("When resources are already gone it should tolerate not-found", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		cloud.deleteAccountErr = func(string) error {
			return &googleapi.Error{Code: 404, Message: "not found"}
		}
		cloud.deletePoolErr = func(string) error {
			return &googleapi.Error{Code: 404, Message: "not found"}
		}
		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}

		result, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard())
		if err != nil {
			t.Fatal(err)
		}
		// Not-found counts as converged: the run completes.
		if len(result.Removed) == 0 {
			t.Fatal("expected removals to be recorded")
		}
		// The not-found role still deletes.
		if len(cloud.deletedRoles) != len(rendered.CustomRoles) {
			t.Errorf("roles deleted = %v", cloud.deletedRoles)
		}
	})
}

// TestHumanOut checks destroy's human-readable output stream: stdout in text
// mode, stderr in structured modes so `-o json` stdout stays a single
// parseable document.
func TestHumanOut(t *testing.T) {
	newCmd := func(t *testing.T, format string) (*cobra.Command, *bytes.Buffer) {
		t.Helper()
		cmd := NewDestroyCommand()
		var errOut bytes.Buffer
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&errOut)
		// access.Format reads the command's flag set; in production the
		// output flag arrives as a root persistent flag.
		cmd.Flags().StringP("output", "o", "text", "output format")
		if err := cmd.Flags().Set("output", format); err != nil {
			t.Fatal(err)
		}
		return cmd, &errOut
	}

	t.Run("When text it should write to stdout", func(t *testing.T) {
		cmd, _ := newCmd(t, "text")
		if humanOut(cmd) != cmd.OutOrStdout() {
			t.Fatal("text mode must write to stdout")
		}
	})

	for _, format := range []string{"json", "yaml"} {
		t.Run("When "+format+" it should write to stderr", func(t *testing.T) {
			cmd, errOut := newCmd(t, format)
			if humanOut(cmd) != io.Writer(errOut) {
				t.Fatalf("%s mode must write human-readable output to stderr", format)
			}
		})
	}
}

// TestTeardownProjectDefaultCompute checks discovery and teardown strip this
// installation's actAs members from the project's Compute Engine default
// account when it is not the standard worker account, keep sibling members,
// and never block teardown when the project default cannot be read.
func TestTeardownProjectDefaultCompute(t *testing.T) {
	t.Run("When the project default is a legacy account it should strip only this installation's members", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		cloud.defaultCompute = legacyDefaultCompute
		defaultResource := "projects/test-project/serviceAccounts/" + legacyDefaultCompute
		mine := "serviceAccount:" + rendered.ServiceAccounts[0].Email
		sibling := "serviceAccount:other-nodepool-mgmt@test-project.iam.gserviceaccount.com"
		cloud.accountPolicies[defaultResource] = &iamv1.Policy{Bindings: []*iamv1.Binding{{
			Role:    workerActAsRole,
			Members: []string{mine, sibling},
		}}}

		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}
		if manifest.DefaultComputeServiceAccount != legacyDefaultCompute {
			t.Fatalf("DefaultComputeServiceAccount = %q", manifest.DefaultComputeServiceAccount)
		}
		if got := sharedMembers(manifest, legacyDefaultCompute); len(got) != 1 || got[0] != mine {
			t.Fatalf("default members = %v, want only %s", got, mine)
		}

		result, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard())
		if err != nil {
			t.Fatal(err)
		}
		policy := cloud.setPolicies[defaultResource]
		if policy == nil {
			t.Fatal("project default policy was not rewritten")
		}
		var actAs *iamv1.Binding
		for _, binding := range policy.Bindings {
			for _, member := range binding.Members {
				if member == mine {
					t.Fatalf("installation member %s was not stripped", mine)
				}
			}
			if binding.Role == workerActAsRole {
				actAs = binding
			}
		}
		if actAs == nil {
			t.Fatalf("actAs binding removed from the project default; sibling %s must keep its grant", sibling)
		}
		if len(actAs.Members) != 1 || actAs.Members[0] != sibling {
			t.Fatalf("sibling members = %v, want only %s", actAs.Members, sibling)
		}
		found := false
		for _, removed := range result.Removed {
			if removed.Kind == "sharedAccountGrant" && removed.ID == mine {
				found = true
			}
		}
		if !found {
			t.Fatalf("removals %+v do not record the project default grant", result.Removed)
		}
		for _, deleted := range cloud.deletedAccounts {
			if strings.Contains(deleted, legacyDefaultCompute) {
				t.Fatal("the project default account must never be deleted")
			}
		}
	})

	t.Run("When the project default is the standard account it should not report it separately", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}
		if manifest.DefaultComputeServiceAccount != "" || len(manifest.SharedAccountGrants) != 0 {
			t.Fatalf("unexpected project default: %q %+v", manifest.DefaultComputeServiceAccount, manifest.SharedAccountGrants)
		}
	})

	t.Run("When the project default's IAM policy cannot be read it should keep the component accounts and complete on rerun", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		cloud.defaultCompute = legacyDefaultCompute
		defaultResource := "projects/test-project/serviceAccounts/" + legacyDefaultCompute
		mine := "serviceAccount:" + rendered.ServiceAccounts[0].Email
		cloud.accountPolicies[defaultResource] = &iamv1.Policy{Bindings: []*iamv1.Binding{{Role: workerActAsRole, Members: []string{mine}}}}
		cloud.accountPolicyErrs = map[string]error{defaultResource: &googleapi.Error{Code: 403, Message: "iam.serviceAccounts.getIamPolicy denied"}}

		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatalf("discovery failed on an unreadable project default policy: %v", err)
		}
		found := false
		for _, resource := range manifest.Unconfirmed {
			if resource.Kind == "defaultComputeServiceAccount" && resource.ID == legacyDefaultCompute {
				found = true
			}
		}
		if !found {
			t.Fatalf("unconfirmed = %+v, want the project default with an unreadable policy", manifest.Unconfirmed)
		}
		if got := sharedMembers(manifest, legacyDefaultCompute); len(got) != 0 {
			t.Fatalf("unreadable project default must not be a strip target: %v", got)
		}
		result, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard())
		if err == nil || !strings.Contains(err.Error(), legacyDefaultCompute) {
			t.Fatalf("err = %v, want teardown to report the unreadable project default", err)
		}
		if len(cloud.deletedAccounts) != 0 {
			t.Fatalf("deleted %v while grants on the unreadable project default were unknown", cloud.deletedAccounts)
		}
		if len(result.Kept) != len(rendered.ServiceAccounts) {
			t.Fatalf("kept = %+v, want every component account", result.Kept)
		}
		if len(cloud.deletedRoles) != len(rendered.CustomRoles) || len(cloud.deletedPools) != 1 {
			t.Fatalf("the rest of the teardown must proceed: roles=%v pools=%v", cloud.deletedRoles, cloud.deletedPools)
		}
		if _, touched := cloud.setPolicies[defaultResource]; touched {
			t.Fatal("teardown rewrote a policy it could not read")
		}

		// Rerun once the policy is readable: the grant is found through the
		// kept accounts, stripped, and the accounts are deleted.
		delete(cloud.accountPolicyErrs, defaultResource)
		manifest, err = DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard()); err != nil {
			t.Fatalf("rerun failed: %v", err)
		}
		if policyHasMember(cloud.accountPolicies[defaultResource], mine) {
			t.Fatalf("rerun left %s on the project default", mine)
		}
		if len(cloud.deletedAccounts) != len(rendered.ServiceAccounts) {
			t.Fatalf("rerun deleted %v, want every component account", cloud.deletedAccounts)
		}
	})

	t.Run("When the project default cannot be read it should keep every component account and complete on rerun", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		// The real default is a component account, but the lookup fails.
		actualDefault := rendered.ServiceAccounts[1].Email
		cloud.defaultComputeErr = &googleapi.Error{Code: 403, Message: "compute.projects.get denied"}

		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatalf("an unreadable default must not stop discovery: %v", err)
		}
		if !manifest.DefaultComputeUnknown || len(manifest.DeletableServiceAccounts()) != 0 {
			t.Fatalf("unknown=%v deletable=%v, want every account kept", manifest.DefaultComputeUnknown, manifest.DeletableServiceAccounts())
		}
		result, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard())
		if err == nil || !strings.Contains(err.Error(), "compute.projects.get") {
			t.Fatalf("err = %v, want teardown to report the unknown default", err)
		}
		if len(cloud.deletedAccounts) != 0 || len(result.Kept) != len(rendered.ServiceAccounts) {
			t.Fatalf("deleted=%v kept=%+v, want every component account kept", cloud.deletedAccounts, result.Kept)
		}
		if len(cloud.deletedRoles) != len(rendered.CustomRoles) || len(cloud.deletedPools) != 1 || policyHasMember(cloud.accountPolicies["projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com"], "serviceAccount:"+rendered.ServiceAccounts[0].Email) {
			t.Fatalf("the cleanup that does not depend on the default must proceed: roles=%v pools=%v", cloud.deletedRoles, cloud.deletedPools)
		}

		// Rerun once the default can be read: only the actual default is
		// kept; every other component account is deleted.
		cloud.defaultComputeErr = nil
		cloud.defaultCompute = actualDefault
		manifest, err = DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}
		result, err = RunTeardown(t.Context(), cloud, manifest, logr.Discard())
		if err == nil || !strings.Contains(err.Error(), actualDefault) {
			t.Fatalf("err = %v, want the kept project default reported", err)
		}
		if len(result.Kept) != 1 || result.Kept[0].ID != actualDefault {
			t.Fatalf("kept = %+v, want only the actual default %s", result.Kept, actualDefault)
		}
		if len(cloud.deletedAccounts) != len(rendered.ServiceAccounts)-1 {
			t.Fatalf("deleted = %v, want every component account except the default", cloud.deletedAccounts)
		}
	})
}

// TestTeardownPreservesConditionalBindings checks stripping this
// installation's actAs member leaves other principals' conditional bindings
// on the same role intact and drops only bindings left without members.
func TestTeardownPreservesConditionalBindings(t *testing.T) {
	cloud, rendered := newFakeTeardownCloud(t)
	workerResource := "projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com"
	mine := "serviceAccount:" + rendered.ServiceAccounts[0].Email
	const expression = `request.time.getHours("UTC") < 17`
	conditional := &iamv1.Binding{
		Role:      workerActAsRole,
		Members:   []string{"user:ops@example.com"},
		Condition: &iamv1.Expr{Title: "business-hours", Expression: expression},
	}
	cloud.accountPolicies[workerResource] = &iamv1.Policy{
		Etag: "BwXyz123",
		Bindings: []*iamv1.Binding{
			conditional,
			{Role: workerActAsRole, Members: []string{mine}},
			{Role: "roles/iam.serviceAccountTokenCreator", Members: []string{"user:other@example.com"}},
		},
	}

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard()); err != nil {
		t.Fatal(err)
	}
	written := cloud.setPolicies[workerResource]
	if written == nil {
		t.Fatal("worker policy was not rewritten")
	}
	if written.Etag != "BwXyz123" {
		t.Errorf("etag = %q, want the read etag carried to the write", written.Etag)
	}
	if len(written.Bindings) != 2 {
		t.Fatalf("bindings = %+v, want the conditional and the unrelated binding only", written.Bindings)
	}
	kept := written.Bindings[0]
	if kept.Condition == nil || kept.Condition.Title != "business-hours" || kept.Condition.Expression != expression || len(kept.Members) != 1 || kept.Members[0] != "user:ops@example.com" {
		t.Errorf("conditional binding changed: %+v", kept)
	}
	if other := written.Bindings[1]; other.Role != "roles/iam.serviceAccountTokenCreator" || len(other.Members) != 1 {
		t.Errorf("unrelated binding changed: %+v", other)
	}
}

// sharedMembers returns the manifest's members to strip from one shared
// account.
func sharedMembers(manifest *TeardownManifest, account string) []string {
	for _, grant := range manifest.SharedAccountGrants {
		if grant.ServiceAccount == account {
			return grant.Members
		}
	}
	return nil
}

// TestTeardownFormerProjectDefault checks destroy strips this installation's
// actAs members from a former project default: create granted on account A,
// the project default later changed to B, and teardown must still clean A.
func TestTeardownFormerProjectDefault(t *testing.T) {
	cloud, rendered := newFakeTeardownCloud(t)
	const formerDefault = "former-default@test-project.iam.gserviceaccount.com"
	const currentDefault = "current-default@test-project.iam.gserviceaccount.com"
	cloud.defaultCompute = currentDefault
	cloud.accounts = append(cloud.accounts,
		&iamv1.ServiceAccount{Email: formerDefault, UniqueId: "former"},
		&iamv1.ServiceAccount{Email: currentDefault, UniqueId: "current"},
	)
	mine := "serviceAccount:" + rendered.ServiceAccounts[0].Email
	sibling := "serviceAccount:other-nodepool-mgmt@test-project.iam.gserviceaccount.com"
	formerResource := "projects/test-project/serviceAccounts/" + formerDefault
	cloud.accountPolicies[formerResource] = &iamv1.Policy{Bindings: []*iamv1.Binding{{
		Role:    workerActAsRole,
		Members: []string{mine, sibling},
	}}}

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.DefaultComputeServiceAccount != currentDefault {
		t.Fatalf("DefaultComputeServiceAccount = %q, want %q", manifest.DefaultComputeServiceAccount, currentDefault)
	}
	if got := sharedMembers(manifest, formerDefault); len(got) != 1 || got[0] != mine {
		t.Fatalf("former default members = %v, want only %s", got, mine)
	}
	if got := sharedMembers(manifest, currentDefault); len(got) != 0 {
		t.Fatalf("current default members = %v, want none (never granted)", got)
	}

	if _, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard()); err != nil {
		t.Fatal(err)
	}
	written := cloud.setPolicies[formerResource]
	if written == nil || len(written.Bindings) != 1 || len(written.Bindings[0].Members) != 1 || written.Bindings[0].Members[0] != sibling {
		t.Fatalf("former default policy = %+v, want only the sibling's actAs grant left", written)
	}
}

// TestTeardownUnreadableSharedAccount checks an unrelated shared account
// whose policy cannot be read — one only the best-effort former-default scan
// touches — is reported unconfirmed without keeping the component accounts:
// deletion is gated on the known grant targets only, so an operator who
// cannot read an unrelated team's account can still complete the teardown.
func TestTeardownUnreadableSharedAccount(t *testing.T) {
	cloud, rendered := newFakeTeardownCloud(t)
	const locked = "locked@test-project.iam.gserviceaccount.com"
	cloud.accounts = append(cloud.accounts, &iamv1.ServiceAccount{Email: locked, UniqueId: "locked"})
	cloud.accountPolicyErrs = map[string]error{"projects/test-project/serviceAccounts/" + locked: &googleapi.Error{Code: 403, Message: "denied"}}

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatalf("discovery failed on one unreadable shared account: %v", err)
	}
	found := false
	for _, resource := range manifest.Unconfirmed {
		if resource.Kind == "serviceAccountPolicy" && resource.ID == locked {
			found = true
		}
	}
	if !found {
		t.Fatalf("unconfirmed = %+v, want the unreadable shared account", manifest.Unconfirmed)
	}
	if len(manifest.UnreadableGrantTargets) != 0 || len(manifest.KeptAccounts()) != 0 {
		t.Fatalf("an unrelated account must not gate deletion: targets=%v kept=%+v", manifest.UnreadableGrantTargets, manifest.KeptAccounts())
	}
	result, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard())
	if err != nil {
		t.Fatalf("teardown failed on an unrelated unreadable account: %v", err)
	}
	if len(result.Kept) != 0 || len(cloud.deletedAccounts) != len(rendered.ServiceAccounts) {
		t.Fatalf("kept=%+v deleted=%v, want every component account deleted", result.Kept, cloud.deletedAccounts)
	}
}

// TestTeardownRolesOnlyRetry checks a retry after the component accounts are
// already gone skips grant discovery: no binding can match without them, so
// an unreadable unrelated policy or project default must not fail the run or
// claim to keep accounts that no longer exist.
func TestTeardownRolesOnlyRetry(t *testing.T) {
	cloud, rendered := newFakeTeardownCloud(t)
	// The previous run deleted the component accounts and pool but failed on
	// the roles.
	var remaining []*iamv1.ServiceAccount
	for _, account := range cloud.accounts {
		if !strings.HasPrefix(account.Email, rendered.InfraID+"-") {
			remaining = append(remaining, account)
		}
	}
	const locked = "locked@test-project.iam.gserviceaccount.com"
	cloud.accounts = append(remaining, &iamv1.ServiceAccount{Email: locked, UniqueId: "locked"})
	cloud.pools = nil
	cloud.accountPolicyErrs = map[string]error{"projects/test-project/serviceAccounts/" + locked: &googleapi.Error{Code: 403, Message: "denied"}}
	cloud.defaultComputeErr = &googleapi.Error{Code: 403, Message: "compute.projects.get denied"}

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.ServiceAccounts) != 0 || len(manifest.Roles) != len(rendered.CustomRoles) {
		t.Fatalf("manifest accounts=%v roles=%v, want roles only", manifest.ServiceAccounts, manifest.Roles)
	}
	// A failing default lookup would otherwise be recorded as unknown.
	if manifest.DefaultComputeUnknown || len(manifest.Unconfirmed) != 0 || len(manifest.SharedAccountGrants) != 0 {
		t.Fatalf("grant discovery ran without component accounts: unknown=%v unconfirmed=%+v grants=%+v", manifest.DefaultComputeUnknown, manifest.Unconfirmed, manifest.SharedAccountGrants)
	}
	result, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard())
	if err != nil {
		t.Fatalf("roles-only retry failed: %v", err)
	}
	if len(result.Kept) != 0 || len(cloud.deletedRoles) != len(rendered.CustomRoles) {
		t.Fatalf("kept=%+v roles deleted=%v", result.Kept, cloud.deletedRoles)
	}
}

// TestTeardownLeavesConditionalInstallationGrants checks discovery and
// teardown only match this installation's unconditional actAs bindings: iam
// create never writes conditional grants, so a conditional binding naming a
// component account (an administrator's time-limited grant) is left alone.
func TestTeardownLeavesConditionalInstallationGrants(t *testing.T) {
	cloud, rendered := newFakeTeardownCloud(t)
	const unrelated = "unrelated@test-project.iam.gserviceaccount.com"
	cloud.accounts = append(cloud.accounts, &iamv1.ServiceAccount{Email: unrelated, UniqueId: "unrelated"})
	member := "serviceAccount:" + rendered.ServiceAccounts[0].Email
	resource := "projects/test-project/serviceAccounts/" + unrelated
	const expression = `request.time < timestamp("2027-01-01T00:00:00Z")`
	cloud.accountPolicies[resource] = &iamv1.Policy{Bindings: []*iamv1.Binding{{
		Role: workerActAsRole, Members: []string{member},
		Condition: &iamv1.Expr{Title: "temporary", Expression: expression},
	}}}

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if got := sharedMembers(manifest, unrelated); len(got) != 0 {
		t.Fatalf("conditional grant discovered for stripping: %v", got)
	}
	if _, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard()); err != nil {
		t.Fatal(err)
	}
	if _, touched := cloud.setPolicies[resource]; touched {
		t.Fatal("teardown rewrote a policy holding only a conditional grant")
	}

	// The strip itself also leaves conditional bindings alone, even when the
	// member is passed in explicitly.
	cloud.accountPolicies[resource].Bindings = append(cloud.accountPolicies[resource].Bindings, &iamv1.Binding{Role: workerActAsRole, Members: []string{member}})
	if _, err := stripActAsMembers(t.Context(), cloud, "test-project", unrelated, []string{member}, "sharedAccountGrant"); err != nil {
		t.Fatal(err)
	}
	written := cloud.accountPolicies[resource]
	if len(written.Bindings) != 1 || written.Bindings[0].Condition == nil || written.Bindings[0].Condition.Expression != expression || written.Bindings[0].Members[0] != member {
		t.Fatalf("bindings = %+v, want only the untouched conditional grant", written.Bindings)
	}
}

// TestTeardownConfirmationMatchesRetention checks the manifest and the
// confirmation prompt apply the same retention rules as the teardown: a
// known component default with nothing to strip is listed as kept with its
// reason and is not counted among the accounts to destroy.
func TestTeardownConfirmationMatchesRetention(t *testing.T) {
	cloud, rendered := newFakeTeardownCloud(t)
	defaultAccount := rendered.ServiceAccounts[1].Email
	cloud.defaultCompute = defaultAccount

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := renderManifest(&out, manifest); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	want := len(rendered.ServiceAccounts) - 1
	if !strings.Contains(text, fmt.Sprintf("Service accounts to delete (%d):", want)) {
		t.Fatalf("manifest does not count %d deletable accounts:\n%s", want, text)
	}
	if !strings.Contains(text, "Service accounts that will be kept (1;") || !strings.Contains(text, defaultAccount+" (it is the project's default Compute Engine service account") {
		t.Fatalf("manifest does not list the kept default with its reason:\n%s", text)
	}
	summary := teardownSummary(manifest)
	if !strings.Contains(summary, fmt.Sprintf("%d service account(s)", want)) || !strings.Contains(summary, "1 service account(s) will be kept") {
		t.Fatalf("summary = %q, want %d to destroy and 1 kept", summary, want)
	}

	result, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard())
	if err == nil {
		t.Fatal("teardown succeeded while keeping the project default")
	}
	if len(cloud.deletedAccounts) != want || len(result.Kept) != 1 || result.Kept[0].ID != defaultAccount {
		t.Fatalf("deleted=%v kept=%+v, want execution to match the confirmation", cloud.deletedAccounts, result.Kept)
	}
}

// TestReportTeardownStructuredOnFailure checks -o json/yaml emit the partial
// teardown result, including kept accounts and reasons, before returning the
// exit-2 failure.
func TestReportTeardownStructuredOnFailure(t *testing.T) {
	for _, format := range []string{"json", "yaml"} {
		t.Run("When "+format+" it should emit the result and exit 2", func(t *testing.T) {
			cmd := NewDestroyCommand()
			var stdout bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(&bytes.Buffer{})
			cmd.Flags().StringP("output", "o", "text", "output format")
			if err := cmd.Flags().Set("output", format); err != nil {
				t.Fatal(err)
			}
			result := &TeardownResult{
				Removed: []RemovedResource{{Kind: "customRole", ID: "hcp_616263_x"}},
				Kept:    []KeptResource{{Kind: "serviceAccount", ID: "abc-cloud-network@test-project.iam.gserviceaccount.com", Reason: keptAsProjectDefault}},
			}
			err := reportTeardown(cmd, "abc", &TeardownManifest{}, result, errors.New("kept service account(s)"))
			var exitErr *exit.Error
			if !errors.As(err, &exitErr) || exitErr.Code != 2 {
				t.Fatalf("err = %v, want exit code 2", err)
			}
			if !strings.Contains(stdout.String(), "abc-cloud-network@test-project.iam.gserviceaccount.com") || !strings.Contains(stdout.String(), "default Compute Engine") {
				t.Fatalf("%s output does not carry the kept account and reason:\n%s", format, stdout.String())
			}
		})
	}
}

// TestTeardownKeepsComponentAccountThatIsProjectDefault checks a component
// account selected as the project's Compute Engine default is stripped of
// this installation's grants but never deleted, while the other component
// accounts are.
func TestTeardownKeepsComponentAccountThatIsProjectDefault(t *testing.T) {
	cloud, rendered := newFakeTeardownCloud(t)
	defaultAccount := rendered.ServiceAccounts[1].Email
	cloud.defaultCompute = defaultAccount
	defaultResource := "projects/test-project/serviceAccounts/" + defaultAccount
	mine := "serviceAccount:" + rendered.ServiceAccounts[0].Email
	cloud.accountPolicies[defaultResource] = &iamv1.Policy{Bindings: []*iamv1.Binding{{Role: workerActAsRole, Members: []string{mine}}}}

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.DefaultComputeServiceAccount != defaultAccount {
		t.Fatalf("DefaultComputeServiceAccount = %q, want %q", manifest.DefaultComputeServiceAccount, defaultAccount)
	}
	result, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard())
	if err == nil || !strings.Contains(err.Error(), defaultAccount) {
		t.Fatalf("err = %v, want teardown to report the kept project default", err)
	}
	for _, deleted := range cloud.deletedAccounts {
		if deleted == defaultAccount {
			t.Fatalf("deleted the project's default Compute Engine service account %s", defaultAccount)
		}
	}
	if len(cloud.deletedAccounts) != len(rendered.ServiceAccounts)-1 {
		t.Fatalf("deleted = %v, want every other component account", cloud.deletedAccounts)
	}
	if len(result.Kept) != 1 || result.Kept[0].ID != defaultAccount || !strings.Contains(result.Kept[0].Reason, "default Compute Engine") {
		t.Fatalf("kept = %+v, want only the project default with its reason", result.Kept)
	}
	if policyHasMember(cloud.accountPolicies[defaultResource], mine) {
		t.Fatalf("installation grant %s was not stripped from the kept project default", mine)
	}
}

// TestTeardownRetriesFailedGrantCleanup checks a failed actAs policy write
// keeps the component account holding that grant, so a rerun can still
// identify and strip it. Discovery recognizes this installation's grants only
// through its existing, stamped accounts: deleting the account first would
// orphan the binding beyond what a rerun can find.
func TestTeardownRetriesFailedGrantCleanup(t *testing.T) {
	for _, tc := range []struct {
		name     string
		resource func(rendered *plan.Plan) string
		setup    func(cloud *fakeTeardownCloud, rendered *plan.Plan)
	}{
		{
			name: "worker account",
			resource: func(*plan.Plan) string {
				return "projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com"
			},
			setup: func(*fakeTeardownCloud, *plan.Plan) {},
		},
		{
			name:     "project default account",
			resource: func(*plan.Plan) string { return "projects/test-project/serviceAccounts/" + legacyDefaultCompute },
			setup: func(cloud *fakeTeardownCloud, rendered *plan.Plan) {
				cloud.defaultCompute = legacyDefaultCompute
				cloud.accountPolicies["projects/test-project/serviceAccounts/"+legacyDefaultCompute] = &iamv1.Policy{Bindings: []*iamv1.Binding{{
					Role:    workerActAsRole,
					Members: []string{"serviceAccount:" + rendered.ServiceAccounts[0].Email},
				}}}
			},
		},
	} {
		t.Run("When stripping the "+tc.name+" fails it should keep the account and complete on rerun", func(t *testing.T) {
			cloud, rendered := newFakeTeardownCloud(t)
			tc.setup(cloud, rendered)
			resource := tc.resource(rendered)
			holder := rendered.ServiceAccounts[0].Email
			member := "serviceAccount:" + holder
			cloud.setPolicyErr = map[string]error{resource: &googleapi.Error{Code: 409, Message: "etag conflict"}}

			// First run: the policy write fails.
			manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard()); err == nil {
				t.Fatal("teardown succeeded despite a failed policy write")
			}
			for _, deleted := range cloud.deletedAccounts {
				if deleted == holder {
					t.Fatalf("deleted %s while its actAs grant on %s was still in place", holder, resource)
				}
			}
			if len(cloud.deletedAccounts) != len(rendered.ServiceAccounts)-1 {
				t.Fatalf("accounts deleted = %v, want every component account except %s", cloud.deletedAccounts, holder)
			}
			if !policyHasMember(cloud.accountPolicies[resource], member) {
				t.Fatalf("the failed write must leave %s on %s", member, resource)
			}

			// Rerun: the write succeeds, and discovery still finds the grant
			// through the kept account.
			delete(cloud.setPolicyErr, resource)
			cloud.calls = nil
			manifest, err = DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
			if err != nil {
				t.Fatal(err)
			}
			if len(manifest.ServiceAccounts) != 1 || manifest.ServiceAccounts[0] != holder {
				t.Fatalf("rerun accounts = %v, want only the kept %s", manifest.ServiceAccounts, holder)
			}
			if _, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard()); err != nil {
				t.Fatalf("rerun failed: %v", err)
			}
			if policyHasMember(cloud.accountPolicies[resource], member) {
				t.Fatalf("rerun left %s on %s", member, resource)
			}
			if want := []string{"setIamPolicy " + resource, "delete " + holder}; !reflect.DeepEqual(cloud.calls, want) {
				t.Fatalf("rerun calls = %v, want the policy written before the kept account is deleted: %v", cloud.calls, want)
			}
		})
	}
}

// policyHasMember reports whether any binding in policy holds member.
func policyHasMember(policy *iamv1.Policy, member string) bool {
	if policy == nil {
		return false
	}
	for _, binding := range policy.Bindings {
		for _, m := range binding.Members {
			if m == member {
				return true
			}
		}
	}
	return false
}

// TestTeardownCrossProjectDefault checks a cross-project project default is
// reported but never inspected through the customer project's resource path,
// and does not keep the component accounts: iam create never grants there.
func TestTeardownCrossProjectDefault(t *testing.T) {
	const crossProject = "custom-default@other-project.iam.gserviceaccount.com"
	cloud, rendered := newFakeTeardownCloud(t)
	cloud.defaultCompute = crossProject
	// A 403 sentinel on the wrong-project path: any accidental read lands in
	// UnreadableSharedAccounts (asserted empty below). A 404 would not prove
	// the skip, because a not-found policy read is a no-op.
	wrongPath := "projects/test-project/serviceAccounts/" + crossProject
	cloud.accountPolicyErrs = map[string]error{wrongPath: &googleapi.Error{Code: 403, Message: "read of a cross-project default through the customer project"}}

	manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.UnreadableGrantTargets) != 0 || len(manifest.SharedAccountGrants) != 0 {
		t.Fatalf("cross-project default was inspected: unreadable=%v grants=%+v", manifest.UnreadableGrantTargets, manifest.SharedAccountGrants)
	}
	found := false
	for _, resource := range manifest.Unconfirmed {
		if resource.ID == crossProject && strings.Contains(resource.Detail, "another project") {
			found = true
		}
	}
	if !found {
		t.Fatalf("unconfirmed = %+v, want the cross-project default reported", manifest.Unconfirmed)
	}
	if _, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard()); err != nil {
		t.Fatalf("teardown failed: %v", err)
	}
	if len(cloud.deletedAccounts) != len(rendered.ServiceAccounts) {
		t.Fatalf("deleted = %v, want every component account", cloud.deletedAccounts)
	}
}

// TestTeardownScanBehavior checks the best-effort former-default scan: a
// listed current default is read once and appears once, another
// installation's component account that was a former default is scanned and
// only this installation's member is stripped, and a transient read error is
// retried instead of becoming an unconfirmed finding.
func TestTeardownScanBehavior(t *testing.T) {
	t.Run("When the current default is listed it should be read and reported once", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		const currentDefault = "current-default@test-project.iam.gserviceaccount.com"
		cloud.defaultCompute = currentDefault
		cloud.accounts = append(cloud.accounts, &iamv1.ServiceAccount{Email: currentDefault, UniqueId: "current"})
		resource := "projects/test-project/serviceAccounts/" + currentDefault
		cloud.accountPolicies[resource] = &iamv1.Policy{Bindings: []*iamv1.Binding{{Role: workerActAsRole, Members: []string{"serviceAccount:" + rendered.ServiceAccounts[0].Email}}}}

		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}
		entries := 0
		for _, grant := range manifest.SharedAccountGrants {
			if grant.ServiceAccount == currentDefault {
				entries++
			}
		}
		if entries != 1 || cloud.policyReads[resource] != 1 {
			t.Fatalf("entries = %d, reads = %d, want the listed default read and reported once", entries, cloud.policyReads[resource])
		}
	})

	t.Run("When another installation's component account was the former default it should strip only this installation's member", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		// The project default was once a sibling installation's component
		// account, so iam create granted on it; the default has since moved.
		const sibling = "xyz-nodepool-mgmt@test-project.iam.gserviceaccount.com"
		cloud.accounts = append(cloud.accounts, &iamv1.ServiceAccount{
			Email: sibling, UniqueId: "sibling-np",
			Description: "OpenShift Hosted Control Plane installation xyz component nodepool-mgmt",
		})
		resource := "projects/test-project/serviceAccounts/" + sibling
		mine := "serviceAccount:" + rendered.ServiceAccounts[0].Email
		unrelated := "user:ops@example.com"
		siblingMember := "serviceAccount:xyz-gcp-pd-csi@test-project.iam.gserviceaccount.com"
		cloud.accounts = append(cloud.accounts, &iamv1.ServiceAccount{
			Email: "xyz-gcp-pd-csi@test-project.iam.gserviceaccount.com", UniqueId: "sibling-csi",
			Description: "OpenShift Hosted Control Plane installation xyz component gcp-pd-csi",
		})
		cloud.accountPolicies[resource] = &iamv1.Policy{Bindings: []*iamv1.Binding{{Role: workerActAsRole, Members: []string{mine, unrelated, siblingMember}}}}

		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}
		if got := sharedMembers(manifest, sibling); len(got) != 1 || got[0] != mine {
			t.Fatalf("sibling former default members = %v, want only %s", got, mine)
		}
		if _, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard()); err != nil {
			t.Fatal(err)
		}
		written := cloud.accountPolicies[resource]
		if policyHasMember(written, mine) || !policyHasMember(written, unrelated) || !policyHasMember(written, siblingMember) {
			t.Fatalf("sibling policy = %+v, want only %s stripped and the sibling's own member kept", written, mine)
		}
		for _, deleted := range cloud.deletedAccounts {
			if deleted == sibling {
				t.Fatal("deleted the sibling installation's account")
			}
		}
	})

	t.Run("When a scan read fails transiently it should retry and find the grant", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		const formerDefault = "former-default@test-project.iam.gserviceaccount.com"
		cloud.accounts = append(cloud.accounts, &iamv1.ServiceAccount{Email: formerDefault, UniqueId: "former"})
		resource := "projects/test-project/serviceAccounts/" + formerDefault
		mine := "serviceAccount:" + rendered.ServiceAccounts[0].Email
		cloud.accountPolicies[resource] = &iamv1.Policy{Bindings: []*iamv1.Binding{{Role: workerActAsRole, Members: []string{mine}}}}
		cloud.transientPolicyErrs = map[string]int{resource: 1}

		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}
		if got := sharedMembers(manifest, formerDefault); len(got) != 1 || got[0] != mine {
			t.Fatalf("former default members = %v after a transient error, want %s", got, mine)
		}
		for _, resource := range manifest.Unconfirmed {
			if resource.ID == formerDefault {
				t.Fatalf("transient error reported unconfirmed: %+v", resource)
			}
		}
	})
}

// TestDiscoveryKnownTargetReads checks the reads of the two known grant
// targets: an unreadable worker policy stops discovery before anything is
// removed while a not-found one does not, a project that reports no default
// is torn down normally, and transient errors on the worker read and the
// default lookup are retried.
func TestDiscoveryKnownTargetReads(t *testing.T) {
	workerResource := "projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com"

	t.Run("When the worker policy is unreadable it should stop before removing anything", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		cloud.accountPolicyErrs = map[string]error{workerResource: &googleapi.Error{Code: 403, Message: "denied"}}
		if _, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID); err == nil || !strings.Contains(err.Error(), "worker service-account IAM policy") {
			t.Fatalf("err = %v, want discovery to stop on the unreadable worker policy", err)
		}
		if len(cloud.deletedAccounts) != 0 || len(cloud.deletedRoles) != 0 || len(cloud.setPolicies) != 0 {
			t.Fatalf("something was removed: accounts=%v roles=%v policies=%v", cloud.deletedAccounts, cloud.deletedRoles, cloud.setPolicies)
		}
	})

	t.Run("When the worker account is gone it should continue", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		cloud.accountPolicyErrs = map[string]error{workerResource: &googleapi.Error{Code: 404, Message: "not found"}}
		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatalf("a missing worker account must not stop discovery: %v", err)
		}
		if len(manifest.WorkerGrantMembers) != 0 || len(manifest.ServiceAccounts) != len(rendered.ServiceAccounts) {
			t.Fatalf("worker=%v accounts=%v", manifest.WorkerGrantMembers, manifest.ServiceAccounts)
		}
	})

	t.Run("When the project reports no default it should tear down normally", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		cloud.defaultComputeErr = fmt.Errorf("project test-project: %w", gcpiam.ErrNoDefaultServiceAccount)
		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatalf("no default must not stop discovery: %v", err)
		}
		if manifest.DefaultComputeServiceAccount != "" || len(manifest.KeptAccounts()) != 0 {
			t.Fatalf("default=%q kept=%+v, want nothing to keep", manifest.DefaultComputeServiceAccount, manifest.KeptAccounts())
		}
		if _, err := RunTeardown(t.Context(), cloud, manifest, logr.Discard()); err != nil {
			t.Fatal(err)
		}
		if len(cloud.deletedAccounts) != len(rendered.ServiceAccounts) {
			t.Fatalf("deleted = %v, want every component account", cloud.deletedAccounts)
		}
	})

	t.Run("When the worker read and default lookup fail transiently it should retry", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		cloud.transientPolicyErrs = map[string]int{workerResource: 1}
		cloud.transientCode = 429
		cloud.transientDefaultErrs = 1
		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatalf("transient errors must be retried: %v", err)
		}
		if len(manifest.WorkerGrantMembers) != 1 {
			t.Fatalf("worker members = %v, want the grant found after the retry", manifest.WorkerGrantMembers)
		}
	})
}

// TestWithReadRetryStopsOnCancel checks the read retry returns promptly when
// the context is cancelled instead of waiting out its backoff.
func TestWithReadRetryStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := 0
	start := time.Now()
	err := withReadRetry(ctx, func() error {
		calls++
		return &googleapi.Error{Code: 503, Message: "unavailable"}
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("err = %v, calls = %d, want context.Canceled after one attempt", err, calls)
	}
	if elapsed := time.Since(start); elapsed >= policyReadBackoff {
		t.Fatalf("returned after %v, want before the %v backoff", elapsed, policyReadBackoff)
	}
}

// TestStripToleratesGoneAccount checks the strip treats a not-found account
// as already clean: its grants vanished with it.
func TestStripToleratesGoneAccount(t *testing.T) {
	cloud, _ := newFakeTeardownCloud(t)
	resource := "projects/test-project/serviceAccounts/gone@test-project.iam.gserviceaccount.com"
	cloud.accountPolicyErrs = map[string]error{resource: &googleapi.Error{Code: 404, Message: "not found"}}
	removed, err := stripActAsMembers(t.Context(), cloud, "test-project", "gone@test-project.iam.gserviceaccount.com", []string{"serviceAccount:x@test-project.iam.gserviceaccount.com"}, "sharedAccountGrant")
	if err != nil || len(removed) != 0 {
		t.Fatalf("removed = %v, err = %v, want a no-op", removed, err)
	}
	if _, written := cloud.setPolicies[resource]; written {
		t.Fatal("wrote a policy for an account that is gone")
	}
}

// TestTeardownUnknownDefaultReporting checks an unreadable default is
// surfaced in the manifest and the confirmation, that the former-default scan
// still runs while it is unknown, and that a cancelled context aborts
// discovery instead of being recorded as an unknown default.
func TestTeardownUnknownDefaultReporting(t *testing.T) {
	t.Run("When the default is unknown it should be reported and the scan should still run", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		cloud.defaultComputeErr = &googleapi.Error{Code: 403, Message: "compute.projects.get denied"}
		const formerDefault = "former-default@test-project.iam.gserviceaccount.com"
		cloud.accounts = append(cloud.accounts, &iamv1.ServiceAccount{Email: formerDefault, UniqueId: "former"})
		mine := "serviceAccount:" + rendered.ServiceAccounts[0].Email
		cloud.accountPolicies["projects/test-project/serviceAccounts/"+formerDefault] = &iamv1.Policy{Bindings: []*iamv1.Binding{{Role: workerActAsRole, Members: []string{mine}}}}

		manifest, err := DiscoverTeardown(t.Context(), cloud, "test-project", rendered.InfraID)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, resource := range manifest.Unconfirmed {
			if resource.Kind == "defaultComputeServiceAccount" && resource.ID == "unknown" {
				found = true
			}
		}
		if !found {
			t.Fatalf("unconfirmed = %+v, want the unknown default reported", manifest.Unconfirmed)
		}
		if got := sharedMembers(manifest, formerDefault); len(got) != 1 || got[0] != mine {
			t.Fatalf("former default members = %v, want the scan to run while the default is unknown", got)
		}
		var out bytes.Buffer
		if err := renderManifest(&out, manifest); err != nil {
			t.Fatal(err)
		}
		if text := out.String(); !strings.Contains(text, "defaultComputeServiceAccount unknown") || !strings.Contains(text, "Service accounts to delete (0):") || !strings.Contains(text, keptForUnknownDefault) {
			t.Fatalf("confirmation does not surface the unknown default and its retention:\n%s", text)
		}
	})

	t.Run("When the context is cancelled during the lookup it should abort", func(t *testing.T) {
		cloud, rendered := newFakeTeardownCloud(t)
		ctx, cancel := context.WithCancel(t.Context())
		cloud.defaultComputeHook = cancel
		if _, err := DiscoverTeardown(ctx, cloud, "test-project", rendered.InfraID); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}
