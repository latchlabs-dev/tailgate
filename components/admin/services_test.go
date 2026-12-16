package main

import (
	"context"
	"encoding/json"
	"testing"
)

func TestServiceCatalogDoesNotGrantAccessAndUsesRevisionGuard(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	before := f.policy
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"revision": v.Revision, "inventory": v.Inventory, "service": serviceDefinition{Name: "Internal dashboard", Destination: "2", Port: "tcp:8443"}}
	if r := f.request("service-save", payload); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if f.policy != before {
		t.Fatal("saving a service changed access")
	}
	if len(f.a.workflow.state.Services) != 1 {
		t.Fatal("service not saved")
	}
	if r := f.request("service-save", payload); r.Code != 409 {
		t.Fatal("stale revision accepted")
	}
	v, err = f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Services) != 2 {
		t.Fatalf("expected saved and existing granted endpoints, got %+v", v.Services)
	}
	b, _ := json.Marshal(f.a.workflow.state)
	var saved workflowState
	if json.Unmarshal(b, &saved) != nil || len(saved.Services) != 1 {
		t.Fatal("catalog missing from durable state")
	}
}
func TestServiceCatalogRejectsInvalidEndpointsAndReadOnlyChanges(t *testing.T) {
	for _, service := range []serviceDefinition{
		{Name: "Wildcard", Destination: "2", Port: "tcp:*"},
		{Name: "Range", Destination: "2", Port: "tcp:1-100"},
		{Name: "Too high", Destination: "2", Port: "tcp:65536"},
		{Name: "Zero", Destination: "2", Port: "tcp:0"},
		{Name: "Bad host", Destination: "100.64.0.1", Port: "tcp:443"},
		{Name: "", Destination: "2", Port: "tcp:443"},
	} {
		if validateServices([]serviceDefinition{service}) == nil {
			t.Fatalf("accepted %+v", service)
		}
	}
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.o.accessWrites = false
	if r := f.request("service-save", map[string]any{}); r.Code != 403 {
		t.Fatal("read-only catalog mutation allowed")
	}
	if r := f.request("service-update", map[string]any{}); r.Code != 403 {
		t.Fatal("read-only service update allowed")
	}
	if r := f.request("service-delete", map[string]any{}); r.Code != 403 {
		t.Fatal("read-only service delete allowed")
	}
}

func TestServiceUpdateUnusedDirect(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	before := f.policy
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service":   serviceDefinition{Name: "Build cache", Destination: "2", Port: "tcp:9000"},
	}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	v, err = f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	updatePayload := map[string]any{
		"revision":                v.Revision,
		"inventory":               v.Inventory,
		"original_destination_id": "2",
		"original_port":           "tcp:9000",
		"service":                 serviceDefinition{Name: "Build cache UDP", Destination: "1", Port: "udp:9001"},
	}
	r := f.request("service-update", updatePayload)
	if r.Code != 200 {
		t.Fatalf("expected 200, got %d: %s", r.Code, r.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(r.Body.Bytes(), &resp)
	if resp["proposal_id"] != nil {
		t.Fatalf("unused service edit created unexpected proposal: %+v", resp)
	}
	if f.policy != before {
		t.Fatal("unused service edit modified Headscale policy")
	}
	if len(f.a.workflow.state.Services) != 1 || f.a.workflow.state.Services[0].Destination != "1" || f.a.workflow.state.Services[0].Port != "udp:9001" || f.a.workflow.state.Services[0].Name != "Build cache UDP" {
		t.Fatalf("unexpected services after direct update: %+v", f.a.workflow.state.Services)
	}
	// Stale revision must be rejected.
	if r := f.request("service-update", updatePayload); r.Code != 409 {
		t.Fatalf("stale revision accepted: %d", r.Code)
	}
}

func TestServiceUpdateActiveMigratesGrantsAtomically(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	alice := permissionIdentity("accounts.google.com/subject-1")
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service":   serviceDefinition{Name: "Internal dashboard", Destination: "2", Port: "tcp:443"},
	}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	propID := proposeUserService(t, f, []string{alice})
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}

	// Rename-only (same endpoint) updates catalog directly without policy change.
	policyBeforeRename := f.policy
	v, _ = f.a.workflowSnapshot(context.Background())
	r := f.request("service-update", map[string]any{
		"revision":                v.Revision,
		"inventory":               v.Inventory,
		"original_destination_id": "2",
		"original_port":           "tcp:443",
		"service":                 serviceDefinition{Name: "Dashboard v2", Destination: "2", Port: "tcp:443"},
	})
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if f.policy != policyBeforeRename {
		t.Fatal("rename-only changed Headscale policy")
	}

	// Endpoint change on active service must create a reviewable proposal.
	policyBeforeMove := f.policy
	v, _ = f.a.workflowSnapshot(context.Background())
	r = f.request("service-update", map[string]any{
		"revision":                v.Revision,
		"inventory":               v.Inventory,
		"original_destination_id": "2",
		"original_port":           "tcp:443",
		"service":                 serviceDefinition{Name: "Dashboard v2", Destination: "2", Port: "tcp:8443"},
		"comment":                 "Move dashboard to 8443",
	})
	if r.Code != 200 {
		t.Fatalf("expected 200, got %d: %s", r.Code, r.Body.String())
	}
	var resp struct {
		ProposalID   string     `json:"proposal_id"`
		AddedEdges   []planEdge `json:"added_edges"`
		RemovedEdges []planEdge `json:"removed_edges"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &resp)
	if resp.ProposalID == "" {
		t.Fatal("active service endpoint edit did not create a proposal")
	}
	if len(resp.AddedEdges) != 1 || resp.AddedEdges[0].Port != "tcp:8443" || len(resp.RemovedEdges) != 1 || resp.RemovedEdges[0].Port != "tcp:443" {
		t.Fatalf("unexpected edge diff: added=%+v removed=%+v", resp.AddedEdges, resp.RemovedEdges)
	}
	if f.policy != policyBeforeMove {
		t.Fatal("proposal creation mutated live Headscale policy before approval")
	}
	if f.a.workflow.state.Services[0].Port != "tcp:443" {
		t.Fatal("proposal creation mutated catalog before approval")
	}

	// Approving the proposal commits Services, UserAccess, Plan, and Headscale policy atomically.
	if r := f.request("approve", map[string]string{"id": resp.ProposalID}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if len(f.a.workflow.state.Services) != 1 || f.a.workflow.state.Services[0].Port != "tcp:8443" {
		t.Fatalf("catalog not migrated: %+v", f.a.workflow.state.Services)
	}
	if len(f.a.workflow.state.UserAccess) != 1 || f.a.workflow.state.UserAccess[0].Port != "tcp:8443" || len(f.a.workflow.state.UserAccess[0].Users) != 1 || f.a.workflow.state.UserAccess[0].Users[0] != alice {
		t.Fatalf("user access not migrated: %+v", f.a.workflow.state.UserAccess)
	}
	if !planHasSource(f.a.workflow.state.Plan, "1", "2", "tcp:8443") || planHasSource(f.a.workflow.state.Plan, "1", "2", "tcp:443") {
		t.Fatalf("plan grants not migrated: %+v", f.a.workflow.state.Plan)
	}
	if f.policy == policyBeforeMove {
		t.Fatal("Headscale policy was not updated on approval")
	}
}

func TestServiceUpdateRejectsCollisionsInvalidAndUnapproved(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	v, _ := f.a.workflowSnapshot(context.Background())
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service":   serviceDefinition{Name: "API", Destination: "2", Port: "tcp:8443"},
	}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	v, _ = f.a.workflowSnapshot(context.Background())
	// Collision with existing granted service (2, tcp:443).
	if r := f.request("service-update", map[string]any{
		"revision":                v.Revision,
		"inventory":               v.Inventory,
		"original_destination_id": "2",
		"original_port":           "tcp:8443",
		"service":                 serviceDefinition{Name: "API", Destination: "2", Port: "tcp:443"},
	}); r.Code != 409 {
		t.Fatalf("collision was not rejected: %d %s", r.Code, r.Body.String())
	}
	// Unapproved destination device.
	if r := f.request("service-update", map[string]any{
		"revision":                v.Revision,
		"inventory":               v.Inventory,
		"original_destination_id": "2",
		"original_port":           "tcp:8443",
		"service":                 serviceDefinition{Name: "API", Destination: "99", Port: "tcp:8443"},
	}); r.Code != 409 {
		t.Fatalf("unapproved destination was not rejected: %d %s", r.Code, r.Body.String())
	}
	// Invalid port.
	if r := f.request("service-update", map[string]any{
		"revision":                v.Revision,
		"inventory":               v.Inventory,
		"original_destination_id": "2",
		"original_port":           "tcp:8443",
		"service":                 serviceDefinition{Name: "API", Destination: "2", Port: "tcp:0"},
	}); r.Code != 409 {
		t.Fatalf("invalid port was not rejected: %d %s", r.Code, r.Body.String())
	}
	// Blocked workflow rejects both update and delete.
	f.a.workflow.state.Blocked = "blocked for test"
	if r := f.request("service-update", map[string]any{
		"revision":                v.Revision,
		"inventory":               v.Inventory,
		"original_destination_id": "2",
		"original_port":           "tcp:8443",
		"service":                 serviceDefinition{Name: "API 2", Destination: "2", Port: "tcp:8443"},
	}); r.Code != 409 {
		t.Fatalf("blocked workflow allowed update: %d", r.Code)
	}
	if r := f.request("service-delete", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"destination_id": "2",
		"port":           "tcp:8443",
	}); r.Code != 409 {
		t.Fatalf("blocked workflow allowed delete: %d", r.Code)
	}
}

func TestServiceDeleteActiveUnusedAndOrphaned(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	alice := permissionIdentity("accounts.google.com/subject-1")

	// 1. Delete an unused service directly without policy change.
	v, _ := f.a.workflowSnapshot(context.Background())
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service":   serviceDefinition{Name: "Temp", Destination: "2", Port: "tcp:9000"},
	}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	beforePolicy := f.policy
	v, _ = f.a.workflowSnapshot(context.Background())
	r := f.request("service-delete", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"destination_id": "2",
		"port":           "tcp:9000",
	})
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if f.policy != beforePolicy {
		t.Fatal("deleting unused service changed Headscale policy")
	}
	if len(f.a.workflow.state.Services) != 0 {
		t.Fatalf("unused service remained: %+v", f.a.workflow.state.Services)
	}

	// 2. Delete an active service via proposal approval (and verify deleting the last service clears state across reload).
	v, _ = f.a.workflowSnapshot(context.Background())
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service":   serviceDefinition{Name: "Dashboard", Destination: "2", Port: "tcp:443"},
	}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	propID := proposeUserService(t, f, []string{alice})
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	policyBeforeDelete := f.policy
	v, _ = f.a.workflowSnapshot(context.Background())
	r = f.request("service-delete", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"destination_id": "2",
		"port":           "tcp:443",
	})
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var delResp struct {
		ProposalID   string     `json:"proposal_id"`
		RemovedEdges []planEdge `json:"removed_edges"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &delResp)
	if delResp.ProposalID == "" || len(delResp.RemovedEdges) != 1 {
		t.Fatalf("active delete did not create expected proposal: %+v", delResp)
	}
	if f.policy != policyBeforeDelete {
		t.Fatal("active delete mutated Headscale policy before approval")
	}
	// Simulate durable JSON round-trip of pending proposal before approving.
	var reloaded workflowState
	if ok, err := f.a.workflow.store.read(&reloaded); err != nil || !ok {
		t.Fatalf("failed reading durable state: %v", err)
	}
	f.a.workflow.state = reloaded
	if r := f.request("approve", map[string]string{"id": delResp.ProposalID}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if len(f.a.workflow.state.Services) != 0 || len(f.a.workflow.state.UserAccess) != 0 || len(serviceInventory(f.a.workflow.state)) != 0 {
		t.Fatalf("active service was not completely removed: services=%+v access=%+v inv=%+v", f.a.workflow.state.Services, f.a.workflow.state.UserAccess, serviceInventory(f.a.workflow.state))
	}
	if planHasSource(f.a.workflow.state.Plan, "1", "2", "tcp:443") || f.policy == policyBeforeDelete {
		t.Fatal("active service grant was not revoked from plan and Headscale policy")
	}

	// 3. Delete an orphaned service (unapproved destination) directly and reclaim a slot under the 128-service cap.
	f.a.workflow.state.Services = make([]serviceDefinition, 0, 128)
	for i := 1; i <= 127; i++ {
		f.a.workflow.state.Services = append(f.a.workflow.state.Services, serviceDefinition{
			Name: "Svc", Destination: "2", Port: "tcp:" + string(rune('0'+i/100)) + string(rune('0'+(i/10)%10)) + string(rune('0'+i%10)),
		})
	}
	// Fix ports to valid positive numbers without leading zeros.
	for i := range f.a.workflow.state.Services {
		f.a.workflow.state.Services[i].Port = "tcp:" + jsonPort(1000+i)
	}
	f.a.workflow.state.Services = append(f.a.workflow.state.Services, serviceDefinition{
		Name: "Legacy staging DB", Destination: "99", Port: "tcp:5432",
	})
	f.a.workflow.state.UserAccess = []userServiceAccess{
		{Destination: "99", Port: "tcp:5432", Users: []string{alice}},
	}
	v, _ = f.a.workflowSnapshot(context.Background())
	// At 128 services, adding another must fail.
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service":   serviceDefinition{Name: "Overflow", Destination: "2", Port: "tcp:8080"},
	}); r.Code != 409 {
		t.Fatalf("129th service was accepted: %d", r.Code)
	}
	policyBeforeOrphan := f.policy
	r = f.request("service-delete", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"destination_id": "99",
		"port":           "tcp:5432",
	})
	if r.Code != 200 {
		t.Fatalf("orphaned delete failed: %d %s", r.Code, r.Body.String())
	}
	if f.policy != policyBeforeOrphan {
		t.Fatal("orphaned delete modified Headscale policy")
	}
	if len(f.a.workflow.state.Services) != 127 || len(f.a.workflow.state.UserAccess) != 0 {
		t.Fatalf("orphaned delete did not clean Services/UserAccess: services=%d access=%d", len(f.a.workflow.state.Services), len(f.a.workflow.state.UserAccess))
	}
	// Now adding a new service succeeds in the reclaimed slot.
	v, _ = f.a.workflowSnapshot(context.Background())
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service":   serviceDefinition{Name: "Reclaimed", Destination: "2", Port: "tcp:8080"},
	}); r.Code != 200 {
		t.Fatalf("failed to reuse reclaimed slot: %d %s", r.Code, r.Body.String())
	}
}

func jsonPort(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
