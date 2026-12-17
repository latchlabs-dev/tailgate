package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func proposeUserService(t *testing.T, f *approvalFixture, ids []string) string {
	t.Helper()
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := f.request("service-propose", map[string]any{"destination_id": "2", "port": "tcp:443", "user_ids": ids, "revision": v.Revision, "inventory": v.Inventory})
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var response struct {
		ID string `json:"proposal_id"`
	}
	json.Unmarshal(r.Body.Bytes(), &response)
	return response.ID
}
func planHasSource(plan accessPlan, device, dst, port string) bool {
	for _, g := range plan.Grants {
		if slices.Contains(g.Destinations, dst) && slices.Contains(g.Ports, port) {
			for _, team := range plan.Teams {
				if team.Name == g.Team && slices.Contains(team.Devices, device) {
					return true
				}
			}
		}
	}
	return false
}
func TestUserServiceGrantPersistsAndFollowsApprovedDevices(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	alice := permissionIdentity("accounts.google.com/subject-1")
	before := f.policy
	id := proposeUserService(t, f, []string{alice})
	if f.policy != before || len(f.a.workflow.state.UserAccess) != 0 {
		t.Fatal("review mutated permissions")
	}
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	// A different Google subject with the same email must never inherit a grant.
	f.mu.Lock()
	device := f.nodes[0]
	device.ID = "3"
	device.MachineKey = "new-device"
	device.Tags = nil
	device.UserIdentity.user = user{ID: "1", Email: "alice@example.com", Provider: "oidc"}
	device.UserIdentity.ProviderID = "accounts.google.com/subject-1"
	f.nodes = append(f.nodes, device)
	impostor := device
	impostor.ID = "4"
	impostor.MachineKey = "impostor"
	impostor.UserIdentity.ProviderID = "accounts.google.com/different-subject"
	f.nodes = append(f.nodes, impostor)
	f.mu.Unlock()
	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Devices = append(plan.Devices, "3", "4")
	id = f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if !planHasSource(f.a.workflow.state.Plan, "3", "2", "tcp:443") || planHasSource(f.a.workflow.state.Plan, "4", "2", "tcp:443") {
		t.Fatal("subject-bound device inheritance failed")
	}
	id = proposeUserService(t, f, []string{})
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if planHasSource(f.a.workflow.state.Plan, "1", "2", "tcp:443") || planHasSource(f.a.workflow.state.Plan, "3", "2", "tcp:443") {
		t.Fatal("revoke left access")
	}
	// Legacy/device requests cannot restore an explicit user-service revocation.
	plan = copyPlan(f.a.workflow.state.Plan)
	plan.Teams = append(plan.Teams, accessTeam{Name: "legacy", Devices: []string{"1"}})
	plan.Grants = append(plan.Grants, accessGrant{Team: "legacy", Destinations: []string{"2"}, Ports: []string{"tcp:443"}})
	id = f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if planHasSource(f.a.workflow.state.Plan, "1", "2", "tcp:443") {
		t.Fatal("legacy grant bypassed user revoke")
	}
	var saved workflowState
	if ok, err := f.a.workflow.store.read(&saved); err != nil || !ok || len(saved.UserAccess) != 1 || len(saved.UserAccess[0].Users) != 0 {
		t.Fatal("revocation not durable", err)
	}
}

func TestUserServiceRevokeSurvivesAutomaticCompanyAdmission(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	id := proposeUserService(t, f, []string{})
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	f.a.workflow.state.Requests = []companyRequest{{ID: randomToken(), Subject: "subject-1", Email: "alice@example.com", Status: "approved", AutoAccess: &companyAccess{Service: "App", DestinationID: "2", Port: "tcp:443"}}}
	f.mu.Lock()
	device := f.nodes[0]
	device.ID = "3"
	device.MachineKey = "future-device"
	device.Tags = nil
	device.UserIdentity.user = user{ID: "1", Email: "alice@example.com", Provider: "oidc"}
	device.UserIdentity.ProviderID = "accounts.google.com/subject-1"
	f.nodes = append(f.nodes, device)
	f.mu.Unlock()
	if err := f.a.admitApprovedCompanyDevices(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.a.workflow.state.Plan.Devices, "3") {
		t.Fatal("future device not admitted")
	}
	if planHasSource(f.a.workflow.state.Plan, "1", "2", "tcp:443") || planHasSource(f.a.workflow.state.Plan, "3", "2", "tcp:443") {
		t.Fatal("automatic enrollment restored revoked access")
	}
}
func TestUserServiceCompilerPreservesWorkloadsAndOtherEndpoints(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	nodes, _ := f.a.approvalInventory(context.Background())
	plan := copyPlan(w.state.Plan)
	plan.Devices = append(plan.Devices, "9")
	plan.Teams = append(plan.Teams, accessTeam{Name: "infra", Devices: []string{"9"}})
	plan.Grants = append(plan.Grants, accessGrant{Team: "infra", Destinations: []string{"2"}, Ports: []string{"tcp:443", "tcp:22"}})
	plan.Grants[0].Ports = append(plan.Grants[0].Ports, "tcp:22")
	result := compileUserServices(plan, []userServiceAccess{{Destination: "2", Port: "tcp:443", Users: []string{}}}, nodes, w)
	if planHasSource(result, "1", "2", "tcp:443") || !planHasSource(result, "1", "2", "tcp:22") || !planHasSource(result, "9", "2", "tcp:443") || !planHasSource(result, "9", "2", "tcp:22") {
		t.Fatal("unrelated/workload access changed")
	}
}

func TestOperatorUserMigrationIsExplicitReviewedAndDurable(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	request := operatorRequest{Actor: "operator:test", MigrateUserServices: true}
	b, _ := json.Marshal(request)
	path := credential(t, "user-migration.json", string(b))
	var out bytes.Buffer
	before, _ := json.Marshal(f.a.workflow.state)
	if err := f.a.operatorApproval(path, false, &out); err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(f.a.workflow.state)
	if !bytes.Equal(before, after) {
		t.Fatal("migration review mutated state")
	}
	if err := f.a.operatorApproval(path, true, &out); err == nil {
		t.Fatal("stale migration applied")
	}
	request.Revision = f.a.workflow.state.Revision
	request.Inventory = inventoryDigest(f.nodes)
	b, _ = json.Marshal(request)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.a.operatorApproval(path, true, &out); err != nil {
		t.Fatal(err)
	}
	if len(f.a.workflow.state.UserAccess) != 1 || !slices.Contains(f.a.workflow.state.UserAccess[0].Users, permissionIdentity("accounts.google.com/subject-1")) {
		t.Fatal("migration lost original owner")
	}
}

func TestUserServiceReconciliationDoesNotReapplyUnchangedPolicy(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Grants = append(plan.Grants, accessGrant{Team: "developers", Destinations: []string{"2"}, Ports: []string{"tcp:22", "tcp:8443"}})
	id := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	id = proposeUserService(t, f, []string{permissionIdentity("accounts.google.com/subject-1")})
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	before := f.a.workflow.state.Revision
	for i := 0; i < 2; i++ {
		if err := f.a.admitApprovedCompanyDevices(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if before != f.a.workflow.state.Revision {
		t.Fatal("unchanged user policy was reapplied")
	}
}

func TestPermissionUsersEnrichesRequestMetadataAndRejectsRevokedServiceGrants(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)

	// Seed an older approved member more than 20 requests ago, plus a revoked member and a re-approved member.
	oldReqID := randomToken()
	revokedReqID := randomToken()
	earlierRevokedID := randomToken()
	reapprovedID := randomToken()
	f.a.workflow.state.Requests = []companyRequest{
		{
			ID: oldReqID, Subject: "subject-1", Email: "alice@example.com",
			Reason: "Initial engineering access", Status: "approved",
			CreatedAt: "2026-01-01T10:00:00Z", ReviewedAt: "2026-01-01T11:00:00Z",
			Reviewer: "admin@example.com [admin-subject]",
		},
		{
			ID: randomToken(), Subject: "subject-revoked", Email: "former@example.com", Status: "approved", ReviewedAt: "2026-01-01T12:00:00Z",
		},
		{
			ID: revokedReqID, Subject: "subject-revoked", Email: "former@example.com",
			Reason: "Contractor access", Status: "revoked",
			CreatedAt: "2026-01-02T10:00:00Z", ReviewedAt: "2026-01-03T12:00:00Z",
			Reviewer: "admin@example.com [admin-subject]",
		},
		{
			ID: earlierRevokedID, Subject: "subject-reapproved", Email: "rehire@example.com",
			Reason: "First stint", Status: "revoked",
			CreatedAt: "2026-01-04T10:00:00Z", ReviewedAt: "2026-01-05T12:00:00Z",
			Reviewer: "admin@example.com [admin-subject]",
		},
		{
			ID: reapprovedID, Subject: "subject-reapproved", Email: "rehire@example.com",
			Reason: "Returning member", Status: "approved",
			CreatedAt: "2026-01-06T10:00:00Z", ReviewedAt: "2026-01-07T12:00:00Z",
			Reviewer: "admin@example.com [admin-subject]",
		},
	}
	for i := 0; i < 20; i++ {
		f.a.workflow.state.Requests = append(f.a.workflow.state.Requests, companyRequest{
			ID: randomToken(), Subject: "subject-filler-" + string(rune('a'+i)), Email: "filler" + string(rune('a'+i)) + "@example.com",
			Reason: "Access", Status: "rejected",
			CreatedAt: "2026-02-01T10:00:00Z", ReviewedAt: "2026-02-01T11:00:00Z",
			Reviewer: "admin@example.com [admin-subject]",
		})
	}
	// Add a node with a different Google subject reusing alice@example.com: must NOT inherit alice's request_id.
	f.mu.Lock()
	impostor := f.nodes[0]
	impostor.ID = "9"
	impostor.MachineKey = "impostor-key"
	impostor.Tags = nil
	impostor.UserIdentity.user = user{ID: "9", Email: "alice@example.com", DisplayName: "Alice Impostor", Provider: "oidc"}
	impostor.UserIdentity.ProviderID = "accounts.google.com/other-subject"
	f.nodes = append(f.nodes, impostor)
	f.mu.Unlock()

	aliceID := permissionIdentity("accounts.google.com/subject-1")
	revokedID := permissionIdentity("accounts.google.com/subject-revoked")
	reapprovedUserID := permissionIdentity("accounts.google.com/subject-reapproved")
	impostorID := permissionIdentity("accounts.google.com/other-subject")

	// Grant service access to alice first.
	propID := proposeUserService(t, f, []string{aliceID})
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}

	view, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]permissionUser{}
	for _, u := range view.Users {
		byID[u.ID] = u
	}

	alice := byID[aliceID]
	if alice.RequestID != oldReqID || alice.Status != "approved" || alice.ReviewedAt != "2026-01-01T11:00:00Z" || alice.Reviewer != "admin@example.com [admin-subject]" {
		t.Fatalf("unexpected alice metadata: %+v", alice)
	}
	former := byID[revokedID]
	if former.RequestID != revokedReqID || former.Status != "revoked" || former.ReviewedAt != "2026-01-03T12:00:00Z" {
		t.Fatalf("revoked member missing or wrong metadata: %+v", former)
	}
	rehire := byID[reapprovedUserID]
	if rehire.RequestID != reapprovedID || rehire.Status != "approved" {
		t.Fatalf("approved request did not take precedence over earlier revoked: %+v", rehire)
	}
	imp := byID[impostorID]
	if imp.Status != "legacy" || imp.RequestID != "" {
		t.Fatalf("email collision inherited request metadata: %+v", imp)
	}

	// Revoked users cannot be granted service permissions.
	if r := f.request("service-propose", map[string]any{
		"destination_id": "2", "port": "tcp:443", "user_ids": []string{revokedID},
		"revision": view.Revision, "inventory": view.Inventory,
	}); r.Code == 200 {
		t.Fatalf("revoked user was allowed a service grant: %s", r.Body.String())
	}

	// Revoking the 20+ requests-old approved member via /api/requests/review withdraws devices and UserAccess and flips status to revoked.
	w := call(f.a, "POST", "/api/requests/review", `{"id":"`+oldReqID+`","decision":"revoked","note":"Offboarded"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("revoke failed: %d %s", w.Code, w.Body.String())
	}
	after, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var aliceAfter permissionUser
	for _, u := range after.Users {
		if u.ID == aliceID {
			aliceAfter = u
		}
	}
	if aliceAfter.Status != "revoked" || len(aliceAfter.Devices) != 0 || len(aliceAfter.Services) != 0 {
		t.Fatalf("revoked member retained access or wrong status: %+v", aliceAfter)
	}
}

func TestRevokeDevicePreservesServicesAndUserAccess(t *testing.T) {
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
		"service":   serviceDefinition{Name: "App on 2", Destination: "2", Port: "tcp:443"},
	}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	v, _ = f.a.workflowSnapshot(context.Background())
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service":   serviceDefinition{Name: "App on 1", Destination: "1", Port: "tcp:8080"},
	}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	id := proposeUserService(t, f, []string{alice})
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	v, _ = f.a.workflowSnapshot(context.Background())
	r := f.request("service-propose", map[string]any{
		"destination_id": "1",
		"port":           "tcp:8080",
		"user_ids":       []string{alice},
		"revision":       v.Revision,
		"inventory":      v.Inventory,
	})
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var prop struct {
		ID string `json:"proposal_id"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &prop)
	if r := f.request("approve", map[string]string{"id": prop.ID}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}

	// Revoking device 2 removes its active network grants from Plan while preserving
	// catalog Services and UserAccess so user-to-service access survives withdrawal.
	if r := f.request("revoke", map[string]string{"id": "2"}); r.Code != 200 {
		t.Fatalf("revoke failed: %d %s", r.Code, r.Body.String())
	}
	if planHasSource(f.a.workflow.state.Plan, "1", "2", "tcp:443") {
		t.Fatal("revoked device still had active grant in Plan")
	}
	if len(f.a.workflow.state.Services) != 2 || len(f.a.workflow.state.UserAccess) != 2 {
		t.Fatalf("revoking device unexpectedly deleted Services or UserAccess: services=%+v access=%+v", f.a.workflow.state.Services, f.a.workflow.state.UserAccess)
	}
	// Operators can explicitly delete the orphaned service via service-delete.
	v, _ = f.a.workflowSnapshot(context.Background())
	if r := f.request("service-delete", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"destination_id": "2",
		"port":           "tcp:443",
	}); r.Code != 200 {
		t.Fatalf("explicit orphaned service-delete failed: %d %s", r.Code, r.Body.String())
	}
	var saved workflowState
	if ok, err := f.a.workflow.store.read(&saved); err != nil || !ok || len(saved.Services) != 1 || len(saved.UserAccess) != 1 || saved.Services[0].Destination != "1" {
		t.Fatalf("explicit orphaned delete not durable: err=%v services=%+v access=%+v", err, saved.Services, saved.UserAccess)
	}
}

func TestServiceMigrationPreservesUserIdentityInheritance(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	alice := permissionIdentity("accounts.google.com/subject-1")
	id := proposeUserService(t, f, []string{alice})
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	v, _ := f.a.workflowSnapshot(context.Background())
	r := f.request("service-update", map[string]any{
		"revision":                v.Revision,
		"inventory":               v.Inventory,
		"original_destination_id": "2",
		"original_port":           "tcp:443",
		"service":                 serviceDefinition{Name: "HTTPS", Destination: "2", Port: "tcp:8443"},
	})
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var resp struct {
		ID string `json:"proposal_id"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &resp)
	if r := f.request("approve", map[string]string{"id": resp.ID}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	// Admit a second device for Alice and verify it inherits tcp:8443, not tcp:443.
	f.mu.Lock()
	device := f.nodes[0]
	device.ID = "3"
	device.MachineKey = "alice-laptop"
	device.Tags = nil
	device.UserIdentity.user = user{ID: "1", Email: "alice@example.com", Provider: "oidc"}
	device.UserIdentity.ProviderID = "accounts.google.com/subject-1"
	f.nodes = append(f.nodes, device)
	f.mu.Unlock()
	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Devices = append(plan.Devices, "3")
	id = f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if !planHasSource(f.a.workflow.state.Plan, "3", "2", "tcp:8443") || planHasSource(f.a.workflow.state.Plan, "3", "2", "tcp:443") {
		t.Fatalf("new device did not inherit migrated service endpoint: %+v", f.a.workflow.state.Plan)
	}
}
