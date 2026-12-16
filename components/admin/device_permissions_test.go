package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func policyHasTagGrant(t *testing.T, rawPolicy, srcTag, dstTag, port string) bool {
	t.Helper()
	var pol compiledPolicy
	if err := json.Unmarshal([]byte(rawPolicy), &pol); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	for _, g := range pol.Grants {
		if slices.Contains(g.Src, srcTag) && slices.Contains(g.Dst, dstTag) && (slices.Contains(g.IP, port) || slices.Contains(g.IP, "*")) {
			return true
		}
	}
	return false
}

func policyHasSSH(t *testing.T, rawPolicy, srcTag, dstTag, sshUser string) bool {
	t.Helper()
	var pol compiledPolicy
	if err := json.Unmarshal([]byte(rawPolicy), &pol); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	for _, s := range pol.SSH {
		if slices.Contains(s.Src, srcTag) && slices.Contains(s.Dst, dstTag) && slices.Contains(s.Users, sshUser) {
			return true
		}
	}
	return false
}

func addSecondAliceDevice(f *approvalFixture, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	device := f.nodes[0]
	device.ID = id
	device.Name = "alice-shared"
	device.GivenName = "alice-shared"
	device.MachineKey = "shared-device-key-" + id
	device.Tags = nil
	device.UserIdentity.user = user{ID: "1", Email: "alice@example.com", DisplayName: "Alice", Provider: "oidc"}
	device.UserIdentity.ProviderID = "accounts.google.com/subject-1"
	f.nodes = append(f.nodes, device)
}

func TestSharedDeviceExcludesUserAccessSSHIdentityAndInventoryGroupRules(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addSecondAliceDevice(f, "3")

	// Approve device 3 into the plan.
	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Devices = append(plan.Devices, "3")
	propID := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatalf("approve device 3 failed: %s", r.Body.String())
	}

	// Mark device 3 as shared via the authenticated admin HTTP endpoint.
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r := f.request("device-class", map[string]any{
		"id":                  "3",
		"device_class":        "shared",
		"exclude_user_grants": true,
		"revision":            v.Revision,
		"inventory":           v.Inventory,
	}); r.Code != 200 {
		t.Fatalf("set device-class failed: %d %s", r.Code, r.Body.String())
	}

	// Verify receipt state and snapshot projection.
	r3 := f.a.workflow.state.Receipts["3"]
	if r3.DeviceClass != "shared" || !r3.ExcludeUserGrants || !r3.excludesUserGrants() {
		t.Fatalf("unexpected receipt for shared device: %+v", r3)
	}
	v, err = f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var pd1, pd3 pendingDevice
	for _, d := range v.Devices {
		if d.ID == "1" {
			pd1 = d
		}
		if d.ID == "3" {
			pd3 = d
		}
	}
	if pd1.DeviceClass != "personal" || pd1.ExcludeUserGrants {
		t.Fatalf("expected personal device 1, got %+v", pd1)
	}
	if pd3.DeviceClass != "shared" || !pd3.ExcludeUserGrants || !pd3.CanSetDeviceClass {
		t.Fatalf("expected shared device 3, got %+v", pd3)
	}

	// 1) UserAccess: grant Alice tcp:443 on device 2 -> personal device 1 inherits, shared device 3 does NOT.
	alice := permissionIdentity("accounts.google.com/subject-1")
	propID = proposeUserService(t, f, []string{alice})
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatalf("approve user service failed: %s", r.Body.String())
	}
	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag2 := f.a.workflow.state.Receipts["2"].Tag
	tag3 := f.a.workflow.state.Receipts["3"].Tag
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:443") {
		t.Fatalf("personal device 1 did not inherit UserAccess grant")
	}
	if policyHasTagGrant(t, f.policy, tag3, tag2, "tcp:443") {
		t.Fatalf("shared device 3 unexpectedly inherited UserAccess grant")
	}

	// 2) sshIdentityAccess: personal device 1 gets SSH pin, shared device 3 does NOT;
	// explicit device-bound sshAccess pin for device 3 still applies.
	f.a.workflow.sshIdentityAccess = []sshIdentityAccess{{
		Subject:                "subject-1",
		Email:                  "alice@example.com",
		Destination:            "2",
		DestinationFingerprint: f.a.workflow.state.Receipts["2"].Fingerprint,
		User:                   "ops",
	}}
	f.a.workflow.sshAccess = []sshAccessPin{{
		Source:                 "3",
		SourceFingerprint:      f.a.workflow.state.Receipts["3"].Fingerprint,
		Destination:            "2",
		DestinationFingerprint: f.a.workflow.state.Receipts["2"].Fingerprint,
		User:                   "kiosk",
	}}
	// Give both device 1 (via team) and device 3 (via DeviceGrants) tcp:22 so SSH pin activation is tested cleanly.
	plan22 := copyPlan(f.a.workflow.state.Plan)
	plan22.Teams = append(plan22.Teams, accessTeam{Name: "ssh-team", Devices: []string{"1"}})
	plan22.Grants = append(plan22.Grants, accessGrant{Team: "ssh-team", Destinations: []string{"2"}, Ports: []string{"tcp:22"}})
	plan22.DeviceGrants = []deviceServiceGrant{{Destination: "2", Port: "tcp:22", Devices: []string{"3"}}}
	propID = f.propose(t, plan22)
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatalf("approve tcp:22 plan failed: %s", r.Body.String())
	}
	if !policyHasSSH(t, f.policy, tag1, tag2, "ops") {
		t.Fatalf("personal device 1 missing identity SSH pin: %s", f.policy)
	}
	if policyHasSSH(t, f.policy, tag3, tag2, "ops") {
		t.Fatalf("shared device 3 unexpectedly inherited identity SSH pin: %s", f.policy)
	}
	if !policyHasSSH(t, f.policy, tag3, tag2, "kiosk") {
		t.Fatalf("shared device 3 missing explicit device-bound SSH pin: %s", f.policy)
	}

	// 3) inventory_access group rules: personal device 1 gets group grant, shared device 3 does NOT.
	f.a.workflow.state.Requests = []companyRequest{{
		ID: randomToken(), Subject: "subject-1", Email: "alice@example.com",
		Status: "approved", ReviewedAt: time.Now().UTC().Format(time.RFC3339),
	}}
	extFP := digest("external-server-2")
	f.a.workflow.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      filepath.Join(t.TempDir(), "inv.json"),
		MaxAgeSeconds: 300,
		Groups:        map[string][]string{"eng": {"subject-1"}},
		Bindings: map[string]struct {
			ExternalFingerprint string `json:"external_fingerprint"`
			Node                string `json:"node_id"`
			Fingerprint         string `json:"fingerprint"`
		}{
			"srv-2": {ExternalFingerprint: extFP, Node: "2", Fingerprint: f.a.workflow.state.Receipts["2"].Fingerprint},
		},
		Rules: []inventoryAccessRule{{Group: "eng", Tag: "prod", Ports: []string{"tcp:8443"}}},
	}
	snap := inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Identities: map[string]string{"srv-2": extFP},
		Devices:    map[string][]string{"srv-2": {"prod"}},
	}
	grants, _ := f.a.workflow.inventoryGrantsFor(f.a.workflow.state.Plan, snap)
	if len(grants) != 1 || !slices.Contains(grants[0].Src, tag1) || slices.Contains(grants[0].Src, tag3) {
		t.Fatalf("inventory group grant should include personal device 1 and exclude shared device 3, got %+v", grants)
	}
	// Also verify activeInventoryGrantsFor filters out a shared device even if cached in InventoryGrants.
	cached := []compiledGrant{{Src: []string{tag1, tag3}, Dst: []string{tag2}, IP: []string{"tcp:8443"}}}
	active := f.a.workflow.activeInventoryGrantsFor(f.a.workflow.state.Plan, cached, time.Now().Add(time.Hour).Unix(), true, time.Now())
	if len(active) != 1 || !slices.Contains(active[0].Src, tag1) || slices.Contains(active[0].Src, tag3) {
		t.Fatalf("activeInventoryGrantsFor failed to filter shared device 3: %+v", active)
	}
}

func TestDeviceClassEndpointGatesCASAndImmediatelyReconciles(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	alice := permissionIdentity("accounts.google.com/subject-1")
	propID := proposeUserService(t, f, []string{alice})
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag2 := f.a.workflow.state.Receipts["2"].Tag
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:443") {
		t.Fatal("expected device 1 to have tcp:443 before marking shared")
	}

	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Disagreeing fields rejected.
	if r := f.request("device-class", map[string]any{
		"id": "1", "device_class": "shared", "exclude_user_grants": false,
		"revision": v.Revision, "inventory": v.Inventory,
	}); r.Code != 409 {
		t.Fatalf("expected 409 for conflicting fields, got %d", r.Code)
	}
	// Stale revision rejected.
	if r := f.request("device-class", map[string]any{
		"id": "1", "device_class": "shared", "revision": v.Revision + 99, "inventory": v.Inventory,
	}); r.Code != 409 {
		t.Fatalf("expected 409 for stale revision, got %d", r.Code)
	}
	// WritesPaused gate rejected.
	f.a.workflow.state.WritesPaused = true
	if r := f.request("device-class", map[string]any{
		"id": "1", "device_class": "shared", "revision": v.Revision, "inventory": v.Inventory,
	}); r.Code != 409 {
		t.Fatalf("expected 409 while writes paused, got %d", r.Code)
	}
	f.a.workflow.state.WritesPaused = false

	// Valid transition to shared immediately reconciles and removes device 1 from Headscale policy.
	if r := f.request("device-class", map[string]any{
		"id": "1", "device_class": "shared", "revision": v.Revision, "inventory": v.Inventory,
	}); r.Code != 200 {
		t.Fatalf("expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:443") {
		t.Fatalf("device 1 still has tcp:443 in live policy after marking shared: %s", f.policy)
	}

	// Operator CLI dry-run & apply back to personal.
	v, err = f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	req := operatorRequest{
		Actor:     "operator:alice",
		Revision:  v.Revision,
		Inventory: v.Inventory,
		DeviceClass: &operatorDeviceClass{
			ID:          "1",
			DeviceClass: "personal",
		},
	}
	raw, _ := json.Marshal(req)
	path := credential(t, "op-device-class.json", string(raw))
	var dryOut bytes.Buffer
	if err := f.a.operatorApproval(path, false, &dryOut); err != nil {
		t.Fatalf("operator dry-run failed: %v", err)
	}
	var dryResp struct {
		Apply      bool       `json:"apply"`
		AddedEdges []planEdge `json:"added_edges"`
	}
	if err := json.Unmarshal(dryOut.Bytes(), &dryResp); err != nil || dryResp.Apply {
		t.Fatalf("unexpected dry-run response: %s", dryOut.String())
	}
	if len(dryResp.AddedEdges) != 1 || dryResp.AddedEdges[0] != (planEdge{Source: "1", Destination: "2", Port: "tcp:443"}) {
		t.Fatalf("expected dry-run to preview restored edge 1->2/tcp:443, got %+v", dryResp.AddedEdges)
	}
	// Dry-run must not mutate state.
	if !f.a.workflow.state.Receipts["1"].excludesUserGrants() {
		t.Fatal("dry-run mutated receipt state")
	}

	var applyOut bytes.Buffer
	if err := f.a.operatorApproval(path, true, &applyOut); err != nil {
		t.Fatalf("operator apply failed: %v", err)
	}
	if f.a.workflow.state.Receipts["1"].excludesUserGrants() {
		t.Fatal("operator apply did not switch device 1 back to personal")
	}
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:443") {
		t.Fatalf("device 1 did not regain tcp:443 after returning to personal: %s", f.policy)
	}
}

func TestExplicitDeviceGrantPreservedByCompileUserServicesAndStrippedOnQuarantine(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addSecondAliceDevice(f, "3")

	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Devices = append(plan.Devices, "3")
	plan.DeviceGrants = []deviceServiceGrant{{
		Destination: "2",
		Port:        "tcp:443",
		Devices:     []string{"3"},
	}}
	propID := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatalf("approve plan with device grant failed: %s", r.Body.String())
	}

	// Mark device 3 shared so it does not inherit UserAccess.
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r := f.request("device-class", map[string]any{
		"id": "3", "device_class": "shared", "revision": v.Revision, "inventory": v.Inventory,
	}); r.Code != 200 {
		t.Fatalf("mark shared failed: %s", r.Body.String())
	}

	// Now manage 2/tcp:443 via UserAccess (first grant Alice, then revoke Alice).
	// Device 3's explicit DeviceGrant MUST survive both UserAccess updates!
	alice := permissionIdentity("accounts.google.com/subject-1")
	propID = proposeUserService(t, f, []string{alice})
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatalf("approve user grant failed: %s", r.Body.String())
	}
	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag2 := f.a.workflow.state.Receipts["2"].Tag
	tag3 := f.a.workflow.state.Receipts["3"].Tag
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:443") || !policyHasTagGrant(t, f.policy, tag3, tag2, "tcp:443") {
		t.Fatalf("expected union of personal UserAccess (1) and explicit DeviceGrant (3): %s", f.policy)
	}

	// Revoke Alice from UserAccess: device 1 loses access, device 3 KEEPS its explicit DeviceGrant!
	propID = proposeUserService(t, f, []string{})
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatalf("revoke user grant failed: %s", r.Body.String())
	}
	if policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:443") {
		t.Fatal("device 1 kept access after UserAccess revoke")
	}
	if !policyHasTagGrant(t, f.policy, tag3, tag2, "tcp:443") {
		t.Fatalf("explicit DeviceGrant for device 3 was clobbered by compileUserServices: %s", f.policy)
	}

	// Quarantine device 3 (simulate machine key drift) -> reconciler must strip device 3 from effective policy.
	f.mu.Lock()
	for i := range f.nodes {
		if f.nodes[i].ID == "3" {
			f.nodes[i].MachineKey = "drifted-key"
		}
	}
	f.mu.Unlock()
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if _, quarantined := f.a.workflow.state.Quarantined["3"]; !quarantined {
		t.Fatal("expected device 3 to be quarantined")
	}
	if policyHasTagGrant(t, f.policy, tag3, tag2, "tcp:443") {
		t.Fatalf("quarantined device 3 retained DeviceGrant in compiled policy: %s", f.policy)
	}
}

func TestPrivilegedServiceRejectsUserAccessAndSSHIdentityAutoAdmission(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)

	// Save a privileged service (2, tcp:22, privileged: true).
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service": serviceDefinition{
			Name:        "Production SSH",
			Destination: "2",
			Port:        "tcp:22",
			Privileged:  true,
		},
	}); r.Code != 200 {
		t.Fatalf("save privileged service failed: %d %s", r.Code, r.Body.String())
	}

	alice := permissionIdentity("accounts.google.com/subject-1")
	v, err = f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// 1) /api/workflow/service-propose MUST reject user-wide access to privileged service.
	if r := f.request("service-propose", map[string]any{
		"destination_id": "2",
		"port":           "tcp:22",
		"user_ids":       []string{alice},
		"revision":       v.Revision,
		"inventory":      v.Inventory,
	}); r.Code != 409 {
		t.Fatalf("expected 409 for privileged service-propose, got %d: %s", r.Code, r.Body.String())
	}

	// 2) operatorApproval with UserService MUST reject privileged service.
	opReq := operatorRequest{
		Actor:       "operator:test",
		Revision:    v.Revision,
		Inventory:   v.Inventory,
		UserService: &userServiceAccess{Destination: "2", Port: "tcp:22", Users: []string{alice}},
	}
	raw, _ := json.Marshal(opReq)
	path := credential(t, "op-priv-user.json", string(raw))
	var out bytes.Buffer
	if err := f.a.operatorApproval(path, false, &out); err == nil {
		t.Fatal("operatorApproval allowed UserService on privileged service")
	}

	// 3) validateUserAccessAgainstServices MUST reject non-empty users on privileged service.
	if err := validateUserAccessAgainstServices(
		[]userServiceAccess{{Destination: "2", Port: "tcp:22", Users: []string{alice}}},
		f.a.workflow.state.Services,
	); err == nil {
		t.Fatal("validateUserAccessAgainstServices allowed user grant on privileged service")
	}

	// 4) Explicit per-device grant on the privileged service IS allowed and compiles cleanly.
	plan := copyPlan(f.a.workflow.state.Plan)
	plan.DeviceGrants = []deviceServiceGrant{{Destination: "2", Port: "tcp:22", Devices: []string{"1"}}}
	propID := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatalf("explicit device grant on privileged service failed: %s", r.Body.String())
	}
	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag2 := f.a.workflow.state.Receipts["2"].Tag
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:22") {
		t.Fatalf("explicit device grant on privileged service missing from policy: %s", f.policy)
	}

	// 5) sshIdentityAccess auto-admission (canAdmitSSHIdentity) MUST reject when tcp:22 is privileged.
	f.a.workflow.sshIdentityAccess = []sshIdentityAccess{{
		Subject:                "subject-1",
		Email:                  "alice@example.com",
		Destination:            "2",
		DestinationFingerprint: f.a.workflow.state.Receipts["2"].Fingerprint,
		User:                   "ops",
	}}
	// Even if a stale UserAccess entry somehow existed, canAdmitSSHIdentity must still reject because tcp:22 is privileged.
	f.a.workflow.state.UserAccess = []userServiceAccess{{Destination: "2", Port: "tcp:22", Users: []string{alice}}}
	candidate := f.nodes[0]
	candidate.ID = "9"
	candidate.MachineKey = "new-laptop"
	candidate.Tags = nil
	if f.a.workflow.canAdmitSSHIdentity(candidate) {
		t.Fatal("canAdmitSSHIdentity admitted device for privileged tcp:22 destination")
	}
	// And sshPins must not expand identity-wide SSH pins for privileged tcp:22.
	pins := f.a.workflow.sshPins(f.a.workflow.state.Plan, f.a.workflow.state.Receipts)
	if len(pins) != 0 {
		t.Fatalf("sshPins expanded identity SSH for privileged tcp:22: %+v", pins)
	}

	// 6) Marking an existing service with active UserAccess as privileged is rejected.
	f.a.workflow.state.UserAccess = []userServiceAccess{{Destination: "2", Port: "tcp:443", Users: []string{alice}}}
	v, err = f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service": serviceDefinition{
			Name:        "Web",
			Destination: "2",
			Port:        "tcp:443",
			Privileged:  true,
		},
	}); r.Code != 409 {
		t.Fatalf("expected 409 when marking service with active UserAccess privileged, got %d", r.Code)
	}
}

func TestEdgeDiffPreviewInProposeServiceProposeSnapshotAndOperatorDryRun(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)

	// Unit test diffPlanEdges directly.
	before := accessPlan{
		Devices: []string{"1", "2"},
		Teams:   []accessTeam{{Name: "dev", Devices: []string{"1"}}},
		Grants:  []accessGrant{{Team: "dev", Destinations: []string{"2"}, Ports: []string{"tcp:443"}}},
	}
	after := accessPlan{
		Devices:      []string{"1", "2"},
		Teams:        []accessTeam{},
		Grants:       []accessGrant{},
		DeviceGrants: []deviceServiceGrant{{Destination: "2", Port: "tcp:22", Devices: []string{"1"}}},
	}
	added, removed := diffPlanEdges(before, after)
	if len(added) != 1 || added[0] != (planEdge{Source: "1", Destination: "2", Port: "tcp:22"}) {
		t.Fatalf("unexpected added edges: %+v", added)
	}
	if len(removed) != 1 || removed[0] != (planEdge{Source: "1", Destination: "2", Port: "tcp:443"}) {
		t.Fatalf("unexpected removed edges: %+v", removed)
	}

	// Propose via HTTP and inspect added_edges / removed_edges in response and workflowSnapshot.
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nextPlan := copyPlan(v.Plan)
	nextPlan.DeviceGrants = []deviceServiceGrant{{Destination: "2", Port: "tcp:8443", Devices: []string{"1"}}}
	r := f.request("propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"plan":      nextPlan,
		"comment":   "Add device grant",
	})
	if r.Code != 200 {
		t.Fatalf("propose failed: %s", r.Body.String())
	}
	var propResp struct {
		ProposalID   string     `json:"proposal_id"`
		AddedEdges   []planEdge `json:"added_edges"`
		RemovedEdges []planEdge `json:"removed_edges"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &propResp); err != nil {
		t.Fatal(err)
	}
	if len(propResp.AddedEdges) != 1 || propResp.AddedEdges[0] != (planEdge{Source: "1", Destination: "2", Port: "tcp:8443"}) || len(propResp.RemovedEdges) != 0 {
		t.Fatalf("unexpected propose edge diff: %+v", propResp)
	}
	v, err = f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	snapDiff, ok := v.ProposalEdges[propResp.ProposalID]
	if !ok || len(snapDiff.Added) != 1 || snapDiff.Added[0] != (planEdge{Source: "1", Destination: "2", Port: "tcp:8443"}) {
		t.Fatalf("unexpected snapshot proposal_edges: %+v", v.ProposalEdges)
	}

	// Operator dry-run includes added_edges and removed_edges.
	opReq := operatorRequest{
		Actor:     "operator:test",
		Revision:  v.Revision,
		Inventory: v.Inventory,
		Plan:      nextPlan,
	}
	raw, _ := json.Marshal(opReq)
	path := credential(t, "op-diff.json", string(raw))
	var out bytes.Buffer
	if err := f.a.operatorApproval(path, false, &out); err != nil {
		t.Fatalf("operator dry-run failed: %v", err)
	}
	var opResp struct {
		AddedEdges   []planEdge `json:"added_edges"`
		RemovedEdges []planEdge `json:"removed_edges"`
	}
	if err := json.Unmarshal(out.Bytes(), &opResp); err != nil {
		t.Fatal(err)
	}
	if len(opResp.AddedEdges) != 1 || opResp.AddedEdges[0] != (planEdge{Source: "1", Destination: "2", Port: "tcp:8443"}) || len(opResp.RemovedEdges) != 0 {
		t.Fatalf("unexpected operator dry-run edge diff: %+v", opResp)
	}
}

func TestLegacyApprovalsJSONLoadsCleanlyWithBackwardCompatibleDefaults(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "approvals.json")
	legacyJSON := `{
  "version": 1,
  "revision": 3,
  "plan": {
    "device_ids": ["1", "2"],
    "teams": [{"name": "developers", "device_ids": ["1"]}],
    "grants": [{"team": "developers", "destination_ids": ["2"], "ports": ["tcp:443"]}]
  },
  "services": [
    {"name": "Web", "destination_id": "2", "port": "tcp:443"}
  ],
  "receipts": {
    "1": {
      "id": "1",
      "fingerprint": "` + digest("fp-1") + `",
      "tag": "tag:tailgate-0123456789abcdef0123456789abcdef",
      "original": {"id": "1", "email": "alice@example.com", "provider": "oidc"},
      "provider_id": "accounts.google.com/subject-1",
      "expiry": "2099-01-01T00:00:00Z",
      "approved_at": "2026-01-01T00:00:00Z"
    },
    "2": {
      "id": "2",
      "fingerprint": "` + digest("fp-2") + `",
      "tag": "tag:tailgate-fedcba9876543210fedcba9876543210",
      "original": {"id": "", "email": "", "provider": ""},
      "provider_id": "",
      "expiry": "2099-01-01T00:00:00Z",
      "approved_at": "2026-01-01T00:00:00Z",
      "workload": true,
      "enrollment_tag": "tag:app-server"
    }
  },
  "proposals": [],
  "audit": []
}`
	if err := os.WriteFile(statePath, []byte(legacyJSON), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "workflow.json")
	cfgJSON := `{"state_path": "` + statePath + `", "allowed_domains": ["example.com"]}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0600); err != nil {
		t.Fatal(err)
	}
	w, err := loadWorkflow(cfgPath)
	if err != nil {
		t.Fatalf("legacy approvals.json failed to load: %v", err)
	}
	defer w.store.close()

	r1 := w.state.Receipts["1"]
	if r1.effectiveDeviceClass() != "personal" || r1.excludesUserGrants() {
		t.Fatalf("legacy human receipt should default to personal and inherit user grants, got %+v", r1)
	}
	r2 := w.state.Receipts["2"]
	if r2.effectiveDeviceClass() != "workload" || !r2.excludesUserGrants() {
		t.Fatalf("legacy workload receipt should never inherit user grants, got %+v", r2)
	}
	if isPrivilegedService(w.state.Services, "2", "tcp:443") {
		t.Fatal("legacy service should default to non-privileged")
	}
}

func TestPrivilegedServiceBlockedInCompanyAutoAccessAndCompiler(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	a := f.a
	w := a.workflow

	reqID := randomToken()
	w.mu.Lock()
	w.state.Services = append(w.state.Services, serviceDefinition{
		Name:        "Controller SSH",
		Destination: "2",
		Port:        "tcp:22",
		Privileged:  true,
	})
	w.state.UserAccess = append(w.state.UserAccess, userServiceAccess{
		Destination: "2",
		Port:        "tcp:22",
		Users:       []string{},
	})
	w.state.Requests = append(w.state.Requests, companyRequest{
		ID:          reqID,
		Subject:     "subject-1",
		Email:       "alice@example.com",
		Reason:      "Need access",
		Status:      "pending",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err := w.store.write(w.state); err != nil {
		w.mu.Unlock()
		t.Fatal(err)
	}
	w.mu.Unlock()

	// 1. reviewRequest HTTP handler must reject AutoAccess targeting a privileged service (409).
	body := `{"id":"` + reqID + `","decision":"approved","note":"test","auto_access":{"service":"Controller SSH","destination_id":"2","port":"tcp:22"}}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/requests/review", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	a.reviewRequest(rec, req, session{email: "admin@example.com", subject: "admin-sub"})
	if rec.Code != 409 {
		t.Fatalf("expected 409 for privileged AutoAccess in reviewRequest, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. saveCompanyRequests must not append user into UserAccess for a privileged service.
	w.mu.Lock()
	reqs := append([]companyRequest{}, w.state.Requests...)
	reqs[len(reqs)-1].Status = "approved"
	reqs[len(reqs)-1].AutoAccess = &companyAccess{Service: "Controller SSH", DestinationID: "2", Port: "tcp:22"}
	if err := w.saveCompanyRequests(reqs, "admin@example.com", "company-approved", reqID); err != nil {
		w.mu.Unlock()
		t.Fatal(err)
	}
	for _, ua := range w.state.UserAccess {
		if ua.Destination == "2" && ua.Port == "tcp:22" && len(ua.Users) > 0 {
			w.mu.Unlock()
			t.Fatalf("saveCompanyRequests leaked user into privileged UserAccess: %+v", ua)
		}
	}
	// 3. Defense-in-depth: compileUserServices must never expand Users for a privileged service.
	nodes, err := a.approvalInventory(context.Background())
	if err != nil {
		w.mu.Unlock()
		t.Fatal(err)
	}
	aliceID := permissionIdentity("accounts.google.com/subject-1")
	compiled := compileUserServices(w.state.Plan, []userServiceAccess{{
		Destination: "2",
		Port:        "tcp:22",
		Users:       []string{aliceID},
	}}, nodes, w)
	w.mu.Unlock()
	for _, g := range compiled.Grants {
		if slices.Contains(g.Destinations, "2") && slices.Contains(g.Ports, "tcp:22") {
			t.Fatalf("compileUserServices expanded privileged service into plan grants: %+v", g)
		}
	}
}

func TestParkedClassRequiresOriginalIdentity(t *testing.T) {
	f := newApprovalFixture(t)
	original := f.nodes[0].UserIdentity
	proposal := f.propose(t, fixturePlan())
	if r := f.request("approve", map[string]any{"id": proposal}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	w := f.a.workflow
	n := f.nodes[0]
	n.Tags = nil
	n.UserIdentity = original
	w.state.Plan = withoutDevice(w.state.Plan, n.ID)
	w.state.EffectivePlan = nil
	valid := func(shared bool) bool { return w.classChangeCandidate(n.ID, shared, []approvalNode{n}) }
	if !valid(true) || valid(false) {
		t.Fatal("parked class must be restrictive only")
	}
	n.UserIdentity.Email = "other@example.com"
	if valid(true) {
		t.Fatal("different owner")
	}
	n.UserIdentity = original
	n.MachineKey = "changed"
	if valid(true) {
		t.Fatal("different machine")
	}
	n.MachineKey = f.nodes[0].MachineKey
	n.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if valid(true) {
		t.Fatal("expired")
	}
}
