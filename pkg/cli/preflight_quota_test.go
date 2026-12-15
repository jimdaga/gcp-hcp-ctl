package cli

import (
	"encoding/json"
	"net/http"
	"strings"

	"google.golang.org/api/compute/v1"
)

func quotaTestMetricValues(regional bool) []*compute.Quota {
	if regional {
		return []*compute.Quota{{Metric: "N2_CPUS", Limit: 32}, {Metric: "DISKS_TOTAL_GB", Limit: 1000}, {Metric: "IN_USE_ADDRESSES", Limit: 20}}
	}
	return []*compute.Quota{{Metric: "NETWORKS", Limit: 5}, {Metric: "FIREWALLS", Limit: 100}, {Metric: "ROUTERS", Limit: 5}}
}

func preflightQuotaRequest(path string) string {
	switch {
	case strings.HasPrefix(path, "/projects/") && strings.Contains(path, "/regions/") && strings.Count(path, "/") == 4:
		return "regional"
	case strings.HasPrefix(path, "/projects/") && strings.Count(path, "/") == 2:
		return "project"
	case strings.HasPrefix(path, "/v1/projects/") && strings.HasSuffix(path, "/serviceAccounts"):
		return "accounts"
	case strings.HasPrefix(path, "/v1/projects/") && strings.HasSuffix(path, "/locations/global/workloadIdentityPools"):
		return "pools"
	case strings.HasPrefix(path, "/dns/v1/projects/") && strings.HasSuffix(path, "/managedZones"):
		return "dns"
	}
	return ""
}

func servePreflightQuotaResponse(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	var response interface{}
	switch preflightQuotaRequest(r.URL.Path) {
	case "regional":
		response = map[string]interface{}{"quotas": quotaTestMetricValues(true)}
	case "project":
		// Compute projects.get also reports the project's default service
		// account, which the IAM checks read; the fake ignores field masks.
		response = map[string]interface{}{
			"quotas":                quotaTestMetricValues(false),
			"defaultServiceAccount": "123456789-compute@developer.gserviceaccount.com",
		}
	case "accounts":
		response = map[string]interface{}{"accounts": []interface{}{}}
	case "pools":
		response = map[string]interface{}{"workloadIdentityPools": []interface{}{}}
	case "dns":
		response = map[string]interface{}{"managedZones": []interface{}{}}
	default:
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
	return true
}
