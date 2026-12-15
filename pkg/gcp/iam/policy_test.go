package iam

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cloudresourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

func TestRemoveProjectPolicyMemberDropsEmptyBinding(t *testing.T) {
	policy := &cloudresourcemanager.Policy{
		Bindings: []*cloudresourcemanager.Binding{
			{Role: "roles/viewer", Members: []string{"user:a@example.com"}},
			{Role: "roles/dns.admin", Members: []string{"serviceAccount:sa@example.com", "user:b@example.com"}},
		},
	}

	if !RemoveProjectPolicyMember(policy, "roles/viewer", "user:a@example.com") {
		t.Fatal("expected the member to be removed")
	}
	if len(policy.Bindings) != 1 || policy.Bindings[0].Role != "roles/dns.admin" {
		t.Fatalf("a binding that lost its last member must be dropped, got %+v", policy.Bindings)
	}
	if got := len(policy.Bindings[0].Members); got != 2 {
		t.Fatalf("unrelated binding changed, got %d members", got)
	}

	// Removing one of several members keeps the binding.
	if !RemoveProjectPolicyMember(policy, "roles/dns.admin", "serviceAccount:sa@example.com") {
		t.Fatal("expected the member to be removed")
	}
	if len(policy.Bindings) != 1 {
		t.Fatalf("binding with a remaining member must stay, got %+v", policy.Bindings)
	}
	if got := policy.Bindings[0].Members; len(got) != 1 || got[0] != "user:b@example.com" {
		t.Fatalf("unexpected remaining members %v", got)
	}

	// The last member takes the binding with it.
	if !RemoveProjectPolicyMember(policy, "roles/dns.admin", "user:b@example.com") {
		t.Fatal("expected the member to be removed")
	}
	if len(policy.Bindings) != 0 {
		t.Fatalf("expected no bindings left, got %+v", policy.Bindings)
	}
}

// TestAddServiceAccountIAMRolesPreservesConditions checks the service-account
// read-modify-write requests policy version 3, writes version 3 with the read
// etag, and leaves an existing conditional binding for the same role intact:
// the new member gets its own unconditional binding.
func TestAddServiceAccountIAMRolesPreservesConditions(t *testing.T) {
	const resource = "projects/test-project/serviceAccounts/123456789-legacy@developer.gserviceaccount.com"
	const role = "roles/iam.serviceAccountUser"
	const member = "serviceAccount:abc-nodepool-mgmt@test-project.iam.gserviceaccount.com"
	const expression = `request.time.getHours("UTC") < 17`
	var written *iam.Policy
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/"+resource+":getIamPolicy":
			if got := r.URL.Query().Get("options.requestedPolicyVersion"); got != "3" {
				t.Errorf("getIamPolicy requested policy version %q, want 3", got)
			}
			if _, err := fmt.Fprint(w, `{"version":3,"etag":"BwXyz123","bindings":[{"role":"roles/iam.serviceAccountUser","members":["user:ops@example.com"],"condition":{"title":"business-hours","expression":"request.time.getHours(\"UTC\") < 17"}}]}`); err != nil {
				t.Errorf("writing getIamPolicy response: %v", err)
			}
		case r.URL.Path == "/v1/"+resource+":setIamPolicy":
			var request iam.SetIamPolicyRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decoding setIamPolicy: %v", err)
			}
			written = request.Policy
			if _, err := fmt.Fprint(w, `{}`); err != nil {
				t.Errorf("writing setIamPolicy response: %v", err)
			}
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	client, err := NewClient(context.Background(), "test-project", option.WithEndpoint(server.URL), option.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}

	added, err := client.AddServiceAccountIAMRoles(t.Context(), resource, member, []string{role})
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || added[0] != role {
		t.Fatalf("added = %v, want [%s]", added, role)
	}
	if written == nil {
		t.Fatal("policy was not written")
	}
	if written.Version != 3 {
		t.Errorf("written policy version = %d, want 3", written.Version)
	}
	if written.Etag != "BwXyz123" {
		t.Errorf("written etag = %q, want the read etag", written.Etag)
	}
	if len(written.Bindings) != 2 {
		t.Fatalf("bindings = %+v, want the conditional binding plus a new unconditional one", written.Bindings)
	}
	conditional, unconditional := written.Bindings[0], written.Bindings[1]
	if conditional.Condition == nil || conditional.Condition.Title != "business-hours" || conditional.Condition.Expression != expression ||
		len(conditional.Members) != 1 || conditional.Members[0] != "user:ops@example.com" {
		t.Errorf("conditional binding changed: %+v", conditional)
	}
	if unconditional.Condition != nil || unconditional.Role != role ||
		len(unconditional.Members) != 1 || unconditional.Members[0] != member {
		t.Errorf("new binding = %+v, want an unconditional %s binding for %s", unconditional, role, member)
	}
}

// TestAddServiceAccountPolicyMemberSkipsConditionalBindings checks a member
// joins an existing unconditional binding but never a conditional one.
func TestAddServiceAccountPolicyMemberSkipsConditionalBindings(t *testing.T) {
	const role = "roles/iam.serviceAccountUser"
	policy := &iam.Policy{Bindings: []*iam.Binding{
		{Role: role, Members: []string{"user:a@example.com"}, Condition: &iam.Expr{Expression: "true"}},
		{Role: role, Members: []string{"user:b@example.com"}},
	}}
	if !AddServiceAccountPolicyMember(policy, role, "serviceAccount:sa@example.com") {
		t.Fatal("expected the member to be added")
	}
	if got := policy.Bindings[0].Members; len(got) != 1 {
		t.Fatalf("conditional binding gained members: %v", got)
	}
	if got := policy.Bindings[1].Members; len(got) != 2 || got[1] != "serviceAccount:sa@example.com" {
		t.Fatalf("unconditional binding members = %v", got)
	}
	if len(policy.Bindings) != 2 {
		t.Fatalf("bindings = %d, want the member to join the unconditional binding", len(policy.Bindings))
	}
}

// TestGetDefaultComputeServiceAccount checks the project default is read
// from Compute Engine and that a response omitting it is an error rather
// than an empty "standard default".
func TestGetDefaultComputeServiceAccount(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		wantErr          bool
	}{
		{name: "present", body: `{"defaultServiceAccount":"123456789-legacy@developer.gserviceaccount.com"}`, want: "123456789-legacy@developer.gserviceaccount.com"},
		{name: "omitted", body: `{}`, wantErr: true},
	} {
		t.Run("When the field is "+tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/projects/test-project") {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if _, err := fmt.Fprint(w, tc.body); err != nil {
					t.Errorf("writing response: %v", err)
				}
			}))
			t.Cleanup(server.Close)
			client, err := NewClient(context.Background(), "test-project", option.WithEndpoint(server.URL), option.WithHTTPClient(server.Client()))
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.GetDefaultComputeServiceAccount(t.Context())
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "no defaultServiceAccount") {
					t.Fatalf("got %q, err = %v, want an omitted-field error", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, err = %v, want %q", got, err, tc.want)
			}
		})
	}
}

// TestSetServiceAccountIAMPolicyWritesVersion3 checks a policy read without a
// version (a policy that has never held conditions) is written back at
// version 3, so the write never downgrades conditional bindings.
func TestSetServiceAccountIAMPolicyWritesVersion3(t *testing.T) {
	const resource = "projects/test-project/serviceAccounts/123456789-compute@developer.gserviceaccount.com"
	var written *iam.Policy
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/" + resource + ":getIamPolicy":
			if _, err := fmt.Fprint(w, `{"etag":"BwAbc","bindings":[{"role":"roles/iam.serviceAccountUser","members":["user:ops@example.com"]}]}`); err != nil {
				t.Errorf("writing getIamPolicy response: %v", err)
			}
		case "/v1/" + resource + ":setIamPolicy":
			var request iam.SetIamPolicyRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decoding setIamPolicy: %v", err)
			}
			written = request.Policy
			if _, err := fmt.Fprint(w, `{}`); err != nil {
				t.Errorf("writing setIamPolicy response: %v", err)
			}
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	client, err := NewClient(context.Background(), "test-project", option.WithEndpoint(server.URL), option.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.AddServiceAccountIAMRoles(t.Context(), resource, "serviceAccount:sa@test-project.iam.gserviceaccount.com", []string{"roles/iam.serviceAccountUser"}); err != nil {
		t.Fatal(err)
	}
	if written == nil || written.Version != 3 {
		t.Fatalf("written policy = %+v, want version 3", written)
	}
}
