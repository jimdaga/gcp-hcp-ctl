package iam

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/go-logr/logr"
	"github.com/openshift-online/gcp-hcp-ctl/internal/exit"
	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/internal/access"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/output"
	"github.com/spf13/cobra"
)

type DestroyOptions struct {
	ProjectID   string
	InfraID     string
	SkipConfirm bool
}

// NewDestroyCommand returns the "iam destroy" command.
func NewDestroyCommand() *cobra.Command {
	opts := &DestroyOptions{}

	cmd := &cobra.Command{
		Use:   "destroy <infra-id>",
		Short: "Destroy the IAM resources of one installation",
		Long: `Destroy every IAM resource attributable to one installation in the
project, from the infra ID alone.

Destroy is CR-less by design: the control plane needs this IAM to tear down
its own resources, so the documented flow is cluster-delete first, 'iam
destroy' last — by which time the Cluster (and its CR) is always gone. The
installation's namespace is discovered from the project: its custom roles,
component service accounts, workload identity pools and providers, the
project bindings on its roles, and its members on the shared worker
service account.

The found set is shown in full and must be confirmed before anything is
removed. Removal is convergent (re-running completes the remainder) and
ordered: project bindings, this installation's members on the shared
worker account, the component accounts, the providers, the pools, and the
custom roles last. The shared worker service account itself is never
deleted — sibling installations in the same project keep their grants.

Exit codes: 0 destroyed (or nothing to destroy), 1 aborted at the
confirmation, 2 error.`,
		Args:         exactArgs(1),
		SilenceUsage: true,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			opts.InfraID = args[0]
			opts.ProjectID, _ = cmd.Flags().GetString("project")
			return usageError(opts.ValidateInputs())
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.runDestroy(cmd)
		},
	}

	cmd.Flags().BoolVar(&opts.SkipConfirm, "yes", false, "Skip confirmation prompt")

	return cmd
}

func (o *DestroyOptions) ValidateInputs() error {
	if o.InfraID == "" {
		return fmt.Errorf("infra-id is required")
	}
	if o.ProjectID == "" {
		return fmt.Errorf("project is required")
	}
	return nil
}

// runDestroy discovers, confirms and tears down. Exit codes: 0 destroyed,
// 1 aborted at the confirmation, 2 error.
func (o *DestroyOptions) runDestroy(cmd *cobra.Command) error {
	ctx := cmd.Context()
	cloud, err := gcpiam.NewClient(ctx, o.ProjectID)
	if err != nil {
		return &exit.Error{Code: 2, Err: err}
	}
	manifest, err := DiscoverTeardown(ctx, cloud, o.ProjectID, o.InfraID)
	if err != nil {
		return &exit.Error{Code: 2, Err: err}
	}
	if manifest.Empty() {
		if len(manifest.Unconfirmed) > 0 {
			if err := renderUnconfirmed(humanOut(cmd), manifest); err != nil {
				return &exit.Error{Code: 2, Err: err}
			}
			fmt.Fprintf(humanOut(cmd), "Nothing confirmed to destroy for infra ID %s in project %s: no IAM resource carries this installation's ownership stamp. The %d name-matched resource(s) above could not be identity-confirmed — inspect them manually; this command never removes them.\n",
				o.InfraID, o.ProjectID, len(manifest.Unconfirmed))
			return nil
		}
		fmt.Fprintf(humanOut(cmd), "Nothing to destroy: no IAM resources attributable to infra ID %s in project %s — the installation is already clean.\n", o.InfraID, o.ProjectID)
		return nil
	}
	if err := renderManifest(humanOut(cmd), manifest); err != nil {
		return &exit.Error{Code: 2, Err: err}
	}
	if !o.SkipConfirm {
		if !confirmTeardown(manifest) {
			return &exit.Error{Code: 1, Err: fmt.Errorf("destroy aborted: nothing was removed")}
		}
	}
	result, err := RunTeardown(ctx, cloud, manifest, logr.FromSlogHandler(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	return reportTeardown(cmd, o.InfraID, manifest, result, err)
}

// reportTeardown writes the teardown outcome and maps it to the exit code.
// In structured modes the result is emitted even when teardown failed, so
// callers see what was removed and which accounts were kept and why; the
// failure still exits 2, with any serialization error folded into it.
func reportTeardown(cmd *cobra.Command, infraID string, manifest *TeardownManifest, result *TeardownResult, teardownErr error) error {
	if access.Format(cmd) != output.FormatText {
		if result != nil {
			if err := access.Structured(cmd, result); err != nil {
				if teardownErr == nil {
					return &exit.Error{Code: 2, Err: err}
				}
				teardownErr = errors.Join(teardownErr, fmt.Errorf("writing the teardown result: %w", err))
			}
		}
		if teardownErr != nil {
			return &exit.Error{Code: 2, Err: teardownErr}
		}
		return nil
	}
	if teardownErr != nil {
		return &exit.Error{Code: 2, Err: teardownErr}
	}
	fmt.Fprintf(humanOut(cmd), "Destroyed %d resource(s) for infra ID %s; the shared worker service account %s was kept (only this installation's members were stripped).\n",
		len(result.Removed), infraID, manifest.WorkerServiceAccount)
	return nil
}

// humanOut is stdout in text mode. In structured modes (-o json/yaml)
// stdout must carry only the structured result so it can be piped to jq,
// so human-readable output goes to stderr — the same contract iam create
// keeps.
func humanOut(cmd *cobra.Command) io.Writer {
	if access.Format(cmd) != output.FormatText {
		return cmd.ErrOrStderr()
	}
	return cmd.OutOrStdout()
}

// renderManifest writes the confirmation document: everything that was
// found and will be removed.
func renderManifest(w io.Writer, manifest *TeardownManifest) error {
	lines := []string{
		fmt.Sprintf("Project: %s (number: %s)", manifest.ProjectID, manifest.ProjectNumber),
		fmt.Sprintf("Infra ID: %s", manifest.InfraID),
		fmt.Sprintf("Shared worker service account (never deleted, only this installation's members stripped): %s", manifest.WorkerServiceAccount),
		fmt.Sprintf("Custom roles (%d):", len(manifest.Roles)),
	}
	for _, id := range manifest.Roles {
		lines = append(lines, "  "+id)
	}
	if len(manifest.TombstonedRoles) > 0 {
		lines = append(lines, fmt.Sprintf("Already soft-deleted roles (%d, listed for visibility only):", len(manifest.TombstonedRoles)))
		for _, id := range manifest.TombstonedRoles {
			lines = append(lines, "  "+id)
		}
	}
	if len(manifest.TombstonedPools) > 0 {
		lines = append(lines, fmt.Sprintf("Already soft-deleted workload identity pools (%d, listed for visibility only; their reserved names block reusing this infra ID until Google purges them):", len(manifest.TombstonedPools)))
		for _, id := range manifest.TombstonedPools {
			lines = append(lines, "  "+id)
		}
	}
	deletable := manifest.DeletableServiceAccounts()
	lines = append(lines, fmt.Sprintf("Service accounts to delete (%d):", len(deletable)))
	for _, email := range deletable {
		lines = append(lines, "  "+email)
	}
	if kept := manifest.KeptAccounts(); len(kept) > 0 {
		lines = append(lines, fmt.Sprintf("Service accounts that will be kept (%d; the run exits as failed until they can be removed):", len(kept)))
		for _, account := range kept {
			lines = append(lines, fmt.Sprintf("  %s (%s)", account.ID, account.Reason))
		}
	}
	lines = append(lines, fmt.Sprintf("Workload identity pools (%d):", len(manifest.Pools)))
	for _, pool := range manifest.Pools {
		line := "  " + pool.ID
		if len(pool.Providers) > 0 {
			line += fmt.Sprintf(" (providers: %s)", strings.Join(pool.Providers, ", "))
		}
		lines = append(lines, line)
	}
	lines = append(lines, fmt.Sprintf("Project bindings to remove (%d):", len(manifest.ProjectBindings)))
	for _, binding := range manifest.ProjectBindings {
		lines = append(lines, fmt.Sprintf("  %s: %s", binding.Role, strings.Join(binding.Members, ", ")))
	}
	lines = append(lines, fmt.Sprintf("Worker service-account members to strip (%d):", len(manifest.WorkerGrantMembers)))
	for _, member := range manifest.WorkerGrantMembers {
		lines = append(lines, "  "+member)
	}
	if manifest.DefaultComputeServiceAccount != "" {
		lines = append(lines, fmt.Sprintf("Project default Compute Engine service account: %s", manifest.DefaultComputeServiceAccount))
	}
	for _, grant := range manifest.SharedAccountGrants {
		lines = append(lines, fmt.Sprintf("Shared service account (never deleted) members to strip from %s (%d):", grant.ServiceAccount, len(grant.Members)))
		for _, member := range grant.Members {
			lines = append(lines, "  "+member)
		}
	}
	if len(manifest.Unconfirmed) > 0 {
		lines = append(lines, fmt.Sprintf("Name-matched but NOT identity-confirmed (%d, never removed by this command — inspect manually):", len(manifest.Unconfirmed)))
		for _, resource := range manifest.Unconfirmed {
			lines = append(lines, fmt.Sprintf("  %s %s (%s)", resource.Kind, resource.ID, resource.Detail))
		}
	}
	_, err := fmt.Fprintln(w, strings.Join(lines, "\n"))
	return err
}

// renderUnconfirmed writes the unconfirmed-report document: resources
// whose names resemble the installation's namespace but whose recorded
// identity does not prove ownership. Nothing in it is removed.
func renderUnconfirmed(w io.Writer, manifest *TeardownManifest) error {
	lines := []string{
		fmt.Sprintf("Project: %s (number: %s)", manifest.ProjectID, manifest.ProjectNumber),
		fmt.Sprintf("Infra ID: %s", manifest.InfraID),
		fmt.Sprintf("Name-matched but NOT identity-confirmed resources (%d):", len(manifest.Unconfirmed)),
	}
	for _, resource := range manifest.Unconfirmed {
		lines = append(lines, fmt.Sprintf("  %s %s (%s)", resource.Kind, resource.ID, resource.Detail))
	}
	_, err := fmt.Fprintln(w, strings.Join(lines, "\n"))
	return err
}

// teardownSummary restates what the confirmation puts at stake. It counts
// only the service accounts teardown will try to delete, by the same rules
// RunTeardown applies.
func teardownSummary(manifest *TeardownManifest) string {
	summary := fmt.Sprintf("\nThe %d role(s), %d service account(s), %d pool(s) and their bindings listed above will be destroyed.\n",
		len(manifest.Roles), len(manifest.DeletableServiceAccounts()), len(manifest.Pools))
	if kept := len(manifest.KeptAccounts()); kept > 0 {
		summary += fmt.Sprintf("%d service account(s) will be kept for the reasons listed above.\n", kept)
	}
	return summary + "This cannot be undone (soft-deleted names stay reserved).\n"
}

// confirmTeardown shows the destruction summary and reads the answer. The
// manifest itself was already rendered; the prompt restates what is at
// stake.
func confirmTeardown(manifest *TeardownManifest) bool {
	fmt.Fprint(os.Stderr, teardownSummary(manifest))
	fmt.Fprintf(os.Stderr, "Are you sure? [y/N]: ")

	reader := bufio.NewReader(os.Stdin)
	response, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	response = strings.TrimSpace(strings.ToLower(response))
	return response == "y" || response == "yes"
}
