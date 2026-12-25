package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func enrolledCompanyNode(id, email, subject string) approvalNode {
	n := approvalNode{node: node{ID: id, Name: "work-" + id, GivenName: "work-" + id, IPs: []string{"100.64.0." + id}, Expiry: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}, MachineKey: "mkey:work-" + id}
	n.UserIdentity.user = user{ID: id, Email: email, Provider: "oidc"}
	n.UserIdentity.ProviderID = "https://accounts.google.com/" + subject
	return n
}

func approvedCompanyRequest(email, subject string, access *companyAccess) companyRequest {
	return companyRequest{ID: randomToken(), Subject: subject, Email: email, Reason: "Work", Status: "approved", CreatedAt: time.Now().UTC().Format(time.RFC3339), AutoAccess: access}
}

func runAutomaticAdmission(t *testing.T, f *approvalFixture) {
	t.Helper()
	f.a.workflow.opMu.Lock()
	defer f.a.workflow.opMu.Unlock()
	if err := f.a.admitApprovedCompanyDevices(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestApprovedCompanySubjectAutomaticallyAdmitsCurrentAndLaterDevices(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.workflow.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "alice@example.com", "subject-1"))
	f.nodes = append(f.nodes, enrolledCompanyNode("4", "alice@example.com", "different-subject"))
	runAutomaticAdmission(t, f)
	if !slices.Equal(f.a.workflow.state.Plan.Devices, []string{"1", "3"}) || len(f.a.workflow.state.Plan.Grants) != 0 || len(f.a.workflow.state.Receipts) != 2 {
		t.Fatalf("wrong automatic device set: %+v", f.a.workflow.state.Plan)
	}
	if len(f.a.workflow.state.Proposals) != 1 || f.a.workflow.state.Proposals[0].Status != "approved" {
		t.Fatal("automatic device admission did not use reviewed policy transaction")
	}
	f.nodes = append(f.nodes, enrolledCompanyNode("5", "alice@example.com", "subject-1"))
	runAutomaticAdmission(t, f)
	if !slices.Equal(f.a.workflow.state.Plan.Devices, []string{"1", "3", "5"}) || len(f.a.workflow.state.Receipts) != 3 {
		t.Fatalf("later enrollment was not approved: %+v", f.a.workflow.state.Plan)
	}
	member, _ := memberSession(t, f.a, "alice@example.com", "subject-1", true)
	f.a.google = &googleAuth{memberDomains: map[string]bool{"example.com": true}}
	r := call(f.a, "GET", "/api/member", "", member, "", "", "127.0.0.1:18100")
	var view struct {
		Devices []struct{ Name, Status string } `json:"devices"`
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &view) != nil || len(view.Devices) != 3 {
		t.Fatalf("member devices missing or leaked: %d %s", r.Code, r.Body.String())
	}
	for _, device := range view.Devices {
		if device.Status != "approved" {
			t.Fatalf("unexpected device status: %+v", device)
		}
	}
}

func TestAutomaticCompanyServiceGrantIsExactAndPreservesExistingPolicy(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	prior := f.a.workflow.state.Plan.Grants[0]
	f.a.workflow.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", &companyAccess{Service: "Satellite", DestinationID: "2", Port: "tcp:8443"})}
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "alice@example.com", "subject-1"))
	runAutomaticAdmission(t, f)
	plan := f.a.workflow.state.Plan
	if len(plan.Grants) != 2 || !slices.Contains(plan.Devices, "3") || !slices.ContainsFunc(plan.Grants, func(g accessGrant) bool {
		return g.Team == prior.Team && slices.Equal(g.Ports, prior.Ports) && slices.Equal(g.Destinations, prior.Destinations)
	}) {
		t.Fatalf("existing policy changed: %+v", plan)
	}
	var compiled compiledPolicy
	if json.Unmarshal([]byte(f.policy), &compiled) != nil || len(compiled.Grants) != 2 {
		t.Fatal("service policy missing")
	}
	sources := []string{f.a.workflow.state.Receipts["1"].Tag, f.a.workflow.state.Receipts["3"].Tag}
	slices.Sort(sources)
	destination := f.a.workflow.state.Receipts["2"].Tag
	if !slices.ContainsFunc(compiled.Grants, func(g compiledGrant) bool {
		return slices.Equal(g.Src, sources) && slices.Equal(g.Dst, []string{destination}) && slices.Equal(g.IP, []string{"tcp:8443"})
	}) {
		t.Fatalf("wrong automatic service grant: %+v", compiled.Grants)
	}
}

func TestApprovedCompanyServiceAppliesToAnAlreadyAdmittedDevice(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.workflow.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", &companyAccess{Service: "Satellite", DestinationID: "2", Port: "tcp:8443"})}
	runAutomaticAdmission(t, f)
	if len(f.a.workflow.state.Plan.Grants) != 2 || len(f.a.workflow.state.Plan.Devices) != 2 {
		t.Fatalf("existing approved device did not receive service: %+v", f.a.workflow.state.Plan)
	}
}

func TestUnapprovedOrMismatchedCompanyIdentityDoesNotAutoAdmit(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.workflow.state.Requests = []companyRequest{{ID: randomToken(), Subject: "subject-1", Email: "alice@example.com", Reason: "Work", Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339)}}
	runAutomaticAdmission(t, f)
	if len(f.a.workflow.state.Plan.Devices) != 0 || len(f.mutations) != 0 {
		t.Fatal("pending company request admitted a device")
	}
	f.a.workflow.state.Requests[0].Status = "approved"
	f.nodes[0].UserIdentity.ProviderID = "https://accounts.google.com/other-subject"
	runAutomaticAdmission(t, f)
	if len(f.a.workflow.state.Plan.Devices) != 0 || len(f.mutations) != 0 {
		t.Fatal("email-only match admitted a device")
	}
}

func TestRevokedCompanyAccessWithdrawsDevicesAndStopsLaterAdmission(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.workflow.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", &companyAccess{Service: "Satellite", DestinationID: "2", Port: "tcp:8443"})}
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "alice@example.com", "subject-1"))
	runAutomaticAdmission(t, f)
	id := f.a.workflow.state.Requests[0].ID
	r := call(f.a, "POST", "/api/requests/review", `{"id":"`+id+`","decision":"revoked"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if r.Code != 200 {
		t.Fatalf("company revoke: %d %s", r.Code, r.Body.String())
	}
	if f.a.workflow.state.Requests[0].Status != "revoked" || f.a.workflow.state.Requests[0].AutoAccess != nil || !slices.Equal(f.a.workflow.state.Plan.Devices, []string{"2"}) || len(f.a.workflow.state.Plan.Grants) != 0 {
		t.Fatalf("company devices or service retained: %+v", f.a.workflow.state.Plan)
	}
	f.nodes = append(f.nodes, enrolledCompanyNode("4", "alice@example.com", "subject-1"))
	runAutomaticAdmission(t, f)
	if len(f.a.workflow.state.Plan.Devices) != 1 {
		t.Fatal("revoked identity was readmitted")
	}
}

func TestCompanyAutoAccessRequiresCatalogService(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	request := approvedCompanyRequest("alice@example.com", "subject-1", nil)
	request.Status = "pending"
	f.a.workflow.state.Requests = []companyRequest{request}
	f.a.workflow.state.Services = []serviceDefinition{{Name: "Satellite", Destination: "2", Port: "tcp:8443"}}
	review := func(port string) int {
		body := `{"id":"` + request.ID + `","decision":"approved","auto_access":{"service":"Satellite","destination_id":"2","port":"` + port + `"}}`
		return call(f.a, "POST", "/api/requests/review", body, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100").Code
	}
	if code := review("tcp:5432"); code != 409 || f.a.workflow.state.Requests[0].Status != "pending" {
		t.Fatalf("uncatalogued port accepted: %d %+v", code, f.a.workflow.state.Requests[0])
	}
	if code := review("tcp:8443"); code != 200 {
		t.Fatalf("catalogued service refused: %d", code)
	}
	audit := f.a.workflow.state.Audit[len(f.a.workflow.state.Audit)-1]
	if audit.Action != "company-approved" || audit.Detail != "automatic access Satellite on 2 tcp:8443" {
		t.Fatalf("audit lacks automatic access target: %+v", audit)
	}
}

func TestRevokedCompanyUserCanBeReapprovedAndDevicesReadmitted(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.workflow.state.Services = []serviceDefinition{{Name: "Satellite", Destination: "2", Port: "tcp:8443"}}
	f.a.workflow.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", &companyAccess{Service: "Satellite", DestinationID: "2", Port: "tcp:8443"})}
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "alice@example.com", "subject-1"))
	runAutomaticAdmission(t, f)
	id := f.a.workflow.state.Requests[0].ID

	// Revoke company access: withdraws devices "1" and "3" and records AutoExcluded.
	r := call(f.a, "POST", "/api/requests/review", `{"id":"`+id+`","decision":"revoked"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if r.Code != 200 {
		t.Fatalf("revoke: %d %s", r.Code, r.Body.String())
	}
	if f.a.workflow.state.Requests[0].Status != "revoked" || slices.Contains(f.a.workflow.state.Plan.Devices, "3") {
		t.Fatalf("expected revoked status and withdrawn device 3: %+v", f.a.workflow.state.Plan.Devices)
	}
	if _, excluded := f.a.workflow.state.AutoExcluded["3"]; !excluded {
		t.Fatalf("expected AutoExcluded entry for withdrawn device 3: %+v", f.a.workflow.state.AutoExcluded)
	}

	// Re-approve the revoked request with a catalog service grant.
	body := `{"id":"` + id + `","decision":"approved","note":"Returning contractor","auto_access":{"service":"Satellite","destination_id":"2","port":"tcp:8443"}}`
	r = call(f.a, "POST", "/api/requests/review", body, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if r.Code != 200 {
		t.Fatalf("re-approve: %d %s", r.Code, r.Body.String())
	}
	if f.a.workflow.state.Requests[0].Status != "approved" {
		t.Fatalf("expected approved status after re-approval, got %q", f.a.workflow.state.Requests[0].Status)
	}
	if _, excluded := f.a.workflow.state.AutoExcluded["3"]; excluded {
		t.Fatalf("stale AutoExcluded entry was not cleared on re-approval: %+v", f.a.workflow.state.AutoExcluded)
	}
	audit := f.a.workflow.state.Audit[len(f.a.workflow.state.Audit)-1]
	if audit.Action != "company-approved" || audit.Proposal != id {
		t.Fatalf("unexpected re-approval audit entry: %+v", audit)
	}

	// Automatic admission now re-admits alice's eligible device "3" and restores service grant.
	runAutomaticAdmission(t, f)
	if !slices.Contains(f.a.workflow.state.Plan.Devices, "3") {
		t.Fatalf("eligible device 3 was not re-admitted after re-approval: %+v", f.a.workflow.state.Plan.Devices)
	}
}

func TestCompanyReapprovalPreservesPerDeviceExclusionsAndSkipsSharedDevices(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.workflow.state.Services = []serviceDefinition{{Name: "Satellite", Destination: "2", Port: "tcp:8443"}}
	f.a.workflow.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", &companyAccess{Service: "Satellite", DestinationID: "2", Port: "tcp:8443"})}
	// Device "3": personal device that will be revoked individually before company revocation.
	// Device "4": personal device that stays admitted until company revocation.
	// Device "5": shared device (device_class == "shared", exclude_user_grants == true).
	f.nodes = append(f.nodes,
		enrolledCompanyNode("3", "alice@example.com", "subject-1"),
		enrolledCompanyNode("4", "alice@example.com", "subject-1"),
		enrolledCompanyNode("5", "alice@example.com", "subject-1"),
	)
	runAutomaticAdmission(t, f)
	for _, devID := range []string{"3", "4", "5"} {
		if !slices.Contains(f.a.workflow.state.Plan.Devices, devID) {
			t.Fatalf("expected device %s admitted initially: %+v", devID, f.a.workflow.state.Plan.Devices)
		}
	}
	// Mark device "5" as a shared device.
	r5 := f.a.workflow.state.Receipts["5"]
	r5.DeviceClass = "shared"
	r5.ExcludeUserGrants = true
	f.a.workflow.state.Receipts["5"] = r5

	// Individually revoke device "3" via /api/workflow/revoke.
	if w := call(f.a, "POST", "/api/workflow/revoke", `{"id":"3"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("individual revoke device 3: %d %s", w.Code, w.Body.String())
	}
	if _, excluded := f.a.workflow.state.AutoExcluded["3"]; !excluded {
		t.Fatalf("expected AutoExcluded for individually revoked device 3")
	}
	if _, companyExcluded := f.a.workflow.state.CompanyRevokedExcluded["3"]; companyExcluded {
		t.Fatalf("individually revoked device 3 must not be marked CompanyRevokedExcluded")
	}

	// Now revoke Alice's company access: withdraws devices "1", "4", and "5".
	reqID := f.a.workflow.state.Requests[0].ID
	if w := call(f.a, "POST", "/api/requests/review", `{"id":"`+reqID+`","decision":"revoked"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("company revoke: %d %s", w.Code, w.Body.String())
	}
	if _, companyExcluded := f.a.workflow.state.CompanyRevokedExcluded["4"]; !companyExcluded {
		t.Fatalf("expected CompanyRevokedExcluded for company-revoked device 4")
	}

	// Re-approve Alice's company access.
	body := `{"id":"` + reqID + `","decision":"approved","auto_access":{"service":"Satellite","destination_id":"2","port":"tcp:8443"}}`
	if w := call(f.a, "POST", "/api/requests/review", body, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("company re-approve: %d %s", w.Code, w.Body.String())
	}

	// Device "3" (individually excluded) and device "5" (shared) must keep their AutoExcluded entries.
	if _, excluded := f.a.workflow.state.AutoExcluded["3"]; !excluded {
		t.Fatalf("per-device AutoExcluded entry for device 3 was wiped on re-approval")
	}
	if _, excluded := f.a.workflow.state.AutoExcluded["5"]; !excluded {
		t.Fatalf("shared device 5 AutoExcluded entry was wiped on re-approval")
	}
	// Device "4" (personal, company-revoked) must have its exclusion cleared.
	if _, excluded := f.a.workflow.state.AutoExcluded["4"]; excluded {
		t.Fatalf("company-revoked device 4 AutoExcluded entry was not cleared on re-approval")
	}

	// Also test admitApprovedCompanyDevices directly when shared device "5" has NO AutoExcluded entry.
	delete(f.a.workflow.state.AutoExcluded, "5")

	runAutomaticAdmission(t, f)
	if slices.Contains(f.a.workflow.state.Plan.Devices, "3") {
		t.Fatalf("individually revoked device 3 was silently re-admitted: %+v", f.a.workflow.state.Plan.Devices)
	}
	if !slices.Contains(f.a.workflow.state.Plan.Devices, "4") {
		t.Fatalf("company-revoked personal device 4 was not re-admitted: %+v", f.a.workflow.state.Plan.Devices)
	}
	if slices.Contains(f.a.workflow.state.Plan.Devices, "5") {
		t.Fatalf("shared device 5 was auto-re-admitted on user-level company re-approval: %+v", f.a.workflow.state.Plan.Devices)
	}
}

func TestAutomaticCompanyAdmissionPrunesLedgerBudget(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.workflow.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "alice@example.com", "subject-1"))

	// Fill historical non-pending proposals beyond the ledger byte ceiling (maxResponse-4096).
	pad := strings.Repeat("x", 60*1024)
	for i := range 40 {
		f.a.workflow.state.Proposals = append(f.a.workflow.state.Proposals, accessProposal{
			ID:      fmt.Sprintf("hist-%d", i),
			Status:  "approved",
			Comment: pad,
			Actor:   "admin",
		})
	}
	beforeCount := len(f.a.workflow.state.Proposals)

	runAutomaticAdmission(t, f)

	if !slices.Contains(f.a.workflow.state.Plan.Devices, "3") {
		t.Fatalf("expected device 3 to be admitted after ledger-budget pruning, got %+v", f.a.workflow.state.Plan.Devices)
	}
	if len(f.a.workflow.state.Proposals) >= beforeCount {
		t.Fatalf("expected non-pending proposals to be pruned for ledger budget: before=%d after=%d", beforeCount, len(f.a.workflow.state.Proposals))
	}
}

func TestAutomaticCompanyAdmissionRollsBackOnWriteError(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.workflow.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "alice@example.com", "subject-1"))

	f.a.workflow.mu.Lock()
	origStorePath := f.a.workflow.store.path
	origProposals := len(f.a.workflow.state.Proposals)
	origAudit := len(f.a.workflow.state.Audit)
	f.a.workflow.store.path = filepath.Join(t.TempDir(), "missing-dir", "state.json")
	f.a.workflow.mu.Unlock()
	t.Cleanup(func() {
		f.a.workflow.mu.Lock()
		f.a.workflow.store.path = origStorePath
		f.a.workflow.mu.Unlock()
	})

	f.a.workflow.opMu.Lock()
	err := f.a.admitApprovedCompanyDevices(context.Background())
	f.a.workflow.opMu.Unlock()
	if err == nil {
		t.Fatal("expected admitApprovedCompanyDevices to fail when store.write fails")
	}

	f.a.workflow.mu.RLock()
	gotProposals := len(f.a.workflow.state.Proposals)
	gotAudit := len(f.a.workflow.state.Audit)
	gotDevices := slices.Clone(f.a.workflow.state.Plan.Devices)
	f.a.workflow.mu.RUnlock()
	if gotProposals != origProposals {
		t.Fatalf("expected proposals count to remain %d after failed store.write, got %d", origProposals, gotProposals)
	}
	if gotAudit != origAudit {
		t.Fatalf("expected audit count to remain %d after failed store.write, got %d", origAudit, gotAudit)
	}
	if len(gotDevices) != 0 {
		t.Fatalf("expected plan devices to remain empty after failed store.write, got %+v", gotDevices)
	}
}
