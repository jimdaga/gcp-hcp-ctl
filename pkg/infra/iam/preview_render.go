package iam

import (
	"fmt"
	"io"
)

// renderPreview writes the human-readable plan and preflight summary. In the
// create flow it is shown before any cloud write (to stderr in text mode);
// blocking conditions are listed explicitly. Nothing here mutates state.
func renderPreview(w io.Writer, preview *Preview) error {
	write := func(format string, args ...any) error {
		_, err := fmt.Fprintf(w, format, args...)
		return err
	}
	if err := write("Version: %s (channel group: %s)\n", preview.Version, preview.ChannelGroup); err != nil {
		return err
	}
	// Contract name and UID come from the platform API response and are
	// quoted so control characters cannot alter the terminal output.
	if err := write("Contract: %q (UID: %q, digest: %s)\n", preview.ContractName, preview.ContractUID, preview.ContractDigest); err != nil {
		return err
	}
	if err := write("Project: %s (number: %s)\n", preview.ProjectID, preview.ProjectNumber); err != nil {
		return err
	}
	if err := write("Infra ID: %s\n", preview.InfraID); err != nil {
		return err
	}
	worker := preview.Worker.Status
	if preview.Worker.UniqueID != "" {
		worker = fmt.Sprintf("%s (unique ID: %s)", worker, preview.Worker.UniqueID)
	}
	if err := write("Worker service account: %s: %s\n", preview.Worker.Email, worker); err != nil {
		return err
	}
	if def := preview.Worker.ProjectDefault; def != nil {
		status := def.Status
		if def.UniqueID != "" {
			status = fmt.Sprintf("%s (unique ID: %s)", status, def.UniqueID)
		}
		if err := write("Project default Compute Engine service account (NodePool VMs boot with it; worker grants applied here too): %s: %s\n", def.Email, status); err != nil {
			return err
		}
	}
	if err := write("OIDC issuer: %s\n", preview.Plan.OIDCIssuerURL); err != nil {
		return err
	}
	if err := write("\nPlan fingerprint: %s\n\n", preview.Fingerprint); err != nil {
		return err
	}
	if err := write("Custom roles:\n"); err != nil {
		return err
	}
	for _, role := range preview.CustomRoles {
		if err := write("  %s (%d permissions): %s\n", role.ID, role.Permissions, role.Status); err != nil {
			return err
		}
	}
	if err := write("Service accounts:\n"); err != nil {
		return err
	}
	for _, account := range preview.Accounts {
		if err := write("  %s: %s\n", account.Email, account.Status); err != nil {
			return err
		}
	}
	if err := write("Workload identity pool %s: %s\n", preview.Pool.ID, preview.Pool.Status); err != nil {
		return err
	}
	if err := write("Workload identity provider %s: %s\n", preview.Provider.ID, preview.Provider.Status); err != nil {
		return err
	}
	if err := write("\nGrants: %d project role bindings, %d workload identity bindings, %d worker service-account grants\n", len(preview.Plan.ProjectRoleBindings), len(preview.Plan.WorkloadIdentityBindings), len(preview.Plan.WorkerServiceAccountGrants)); err != nil {
		return err
	}
	if err := write("\nPreflight:\n  Required Google Cloud services: %s\n", preview.Services); err != nil {
		return err
	}
	if err := write("  Custom-role quota: %d existing, %d new, headroom %d of %d\n", preview.Quota.Existing, preview.Quota.Planned, preview.Quota.Headroom, preview.Quota.Limit); err != nil {
		return err
	}
	if err := write("  Permission support: %d permissions checked\n", len(preview.Permissions)); err != nil {
		return err
	}
	if len(preview.Blocking) > 0 {
		if err := write("\nBlocking conditions (%d):\n", len(preview.Blocking)); err != nil {
			return err
		}
		for _, reason := range preview.Blocking {
			if err := write("  - %s\n", reason); err != nil {
				return err
			}
		}
	}
	if len(preview.Warnings) > 0 {
		if err := write("\nWarnings (%d):\n", len(preview.Warnings)); err != nil {
			return err
		}
		for _, reason := range preview.Warnings {
			if err := write("  - %s\n", reason); err != nil {
				return err
			}
		}
	}
	status := "READY"
	if !preview.Ready {
		status = "BLOCKED"
	}
	if err := write("\nPreflight: %s\n", status); err != nil {
		return err
	}
	_, err := fmt.Fprint(w, "Nothing has been created yet.\n")
	return err
}
