package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// C1: Emergency deny-all reconciliation and manual Access Editor removals must
// NEVER be auto-re-admitted by admitApprovedCompanyDevices.
func TestCompanyAutoDoesNotReAdmitAfterDenyAllOrManualRemoval(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.workflow.state.Requests = []companyRequest{
		approvedCompanyRequest("alice@example.com", "subject-1", nil),
	}
	f.nodes = append(f.nodes,
		enrolledCompanyNode("3", "alice@example.com", "subject-1"),
		enrolledCompanyNode("4", "alice@example.com", "subject-1"),
	)
	runAutomaticAdmission(t, f)
	if !slices.Contains(f.a.workflow.state.Plan.Devices, "3") || !slices.Contains(f.a.workflow.state.Plan.Devices, "4") {
		t.Fatalf("expected devices 3 and 4 admitted initially: %+v", f.a.workflow.state.Plan.Devices)
	}

	// 1. Manually remove device "3" via Access Editor (/api/workflow/propose + approve).
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	without3 := withoutDevice(f.a.workflow.state.Plan, "3")
	propResp := f.request("propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"plan":      without3,
		"comment":   "Manually remove device 3",
	})
	if propResp.Code != 200 {
		t.Fatalf("propose remove device 3: %d %s", propResp.Code, propResp.Body.String())
	}
	var propBody struct {
		ProposalID string `json:"proposal_id"`
	}
	if err := json.Unmarshal(propResp.Body.Bytes(), &propBody); err != nil || propBody.ProposalID == "" {
		t.Fatalf("decode proposal_id: %v %s", err, propResp.Body.String())
	}
	if appResp := f.request("approve", map[string]any{"id": propBody.ProposalID}); appResp.Code != 200 {
		t.Fatalf("approve remove device 3: %d %s", appResp.Code, appResp.Body.String())
	}
	if slices.Contains(f.a.workflow.state.Plan.Devices, "3") {
		t.Fatalf("device 3 should be removed from plan: %+v", f.a.workflow.state.Plan.Devices)
	}
	runAutomaticAdmission(t, f)
	if slices.Contains(f.a.workflow.state.Plan.Devices, "3") {
		t.Fatalf("manually removed device 3 was silently re-admitted by workflowMonitor: %+v", f.a.workflow.state.Plan.Devices)
	}

	// 2. Emergency deny-all reconciliation (from a blocked workflow) must clear plan and NOT auto-re-admit any personal device.
	f.a.workflow.opMu.Lock()
	_ = f.a.blockWorkflow("Out-of-band policy drift")
	err = f.a.reconcileWorkflow(context.Background(), true, "admin@example.com")
	f.a.workflow.opMu.Unlock()
	if err != nil {
		t.Fatalf("explicit deny-all reconcile failed: %v", err)
	}
	if len(f.a.workflow.state.Plan.Devices) != 0 {
		t.Fatalf("expected empty plan after explicit deny-all, got %+v", f.a.workflow.state.Plan.Devices)
	}
	runAutomaticAdmission(t, f)
	if len(f.a.workflow.state.Plan.Devices) != 0 {
		t.Fatalf("emergency deny-all was defeated by auto-re-admission: %+v", f.a.workflow.state.Plan.Devices)
	}
}

// H1: redeemCompanyInvite must not mutate ledger when --allow-access-changes is disabled.
func TestRedeemCompanyInviteBlockedWhenAccessWritesDisabled(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	admin, adminCSRF := memberSession(t, f.a, "admin@example.com", "admin-subject", false)
	if w := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"ro@example.com"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 201 {
		t.Fatalf("invite failed: %d %s", w.Code, w.Body.String())
	}
	f.a.o.accessWrites = false
	redeemed, err := f.a.redeemCompanyInvite("ro@example.com", "ro-subject")
	if err != nil || redeemed {
		t.Fatalf("expected no-op in read-only mode, got redeemed=%v err=%v", redeemed, err)
	}
	if len(f.a.workflow.state.Invites) != 1 || len(f.a.workflow.state.Requests) != 0 {
		t.Fatalf("read-only mode mutated ledger: invites=%d requests=%d", len(f.a.workflow.state.Invites), len(f.a.workflow.state.Requests))
	}
}

// H2: Multi-request revocation must revoke all approved requests for the subject
// and GET /api/member must report approved=false without leaking devices/services.
func TestMultiRequestRevocationBlocksMemberPortal(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	admin, adminCSRF := memberSession(t, f.a, "admin@example.com", "admin-subject", false)

	req1 := approvedCompanyRequest("alice@example.com", "subject-1", nil)
	req1.ID = "req-1"
	req1.ReviewedAt = "2026-10-01T10:00:00Z"
	req2 := approvedCompanyRequest("alice@example.com", "subject-1", nil)
	req2.ID = "req-2"
	req2.ReviewedAt = "2026-10-02T10:00:00Z"
	f.a.workflow.state.Requests = []companyRequest{req1, req2}

	// Revoke req-2; req-1 must also transition to revoked.
	if w := call(f.a, http.MethodPost, "/api/requests/review", `{"id":"req-2","decision":"revoked","note":"Offboarded"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("revoke req-2 failed: %d %s", w.Code, w.Body.String())
	}
	for _, r := range f.a.workflow.state.Requests {
		if r.Status != "revoked" {
			t.Fatalf("expected all requests for subject-1 to be revoked, got %+v", f.a.workflow.state.Requests)
		}
	}

	memberCookie, _ := memberSession(t, f.a, "alice@example.com", "subject-1", true)
	resp := call(f.a, http.MethodGet, "/api/member", "", memberCookie, "", "", "127.0.0.1:18100")
	if resp.Code != 200 {
		t.Fatalf("GET /api/member: %d %s", resp.Code, resp.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["approved"] != false {
		t.Fatalf("revoked member with multiple prior requests received approved=true: %v", payload)
	}
	if _, hasDevices := payload["devices"]; hasDevices {
		t.Fatalf("revoked member leaked devices field: %v", payload)
	}
	if _, hasServices := payload["services"]; hasServices {
		t.Fatalf("revoked member leaked services field: %v", payload)
	}
}

// H3 & H4: Privileged tcp:22 service migration must not activate identity SSH in
// applyProposal; toggling Privileged on tcp:22 with SSH identity rules must require
// a proposal; saveService must reject marking a service with team grants privileged.
func TestPrivilegedServiceEnforcementAcrossSaveUpdateAndApply(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	dstReceipt := f.a.workflow.state.Receipts["2"]

	// 1. Add a team grant to (2, tcp:8080) and verify saveService rejects Privileged=true.
	v, _ := f.a.workflowSnapshot(context.Background())
	teamPlan := copyPlan(f.a.workflow.state.Plan)
	teamPlan.Teams = []accessTeam{{Name: "ops", Devices: []string{"1"}}}
	teamPlan.Grants = []accessGrant{{Team: "ops", Destinations: []string{"2"}, Ports: []string{"tcp:8080"}}}
	pResp := f.request("propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "plan": teamPlan, "comment": "add team grant"})
	if pResp.Code != 200 {
		t.Fatalf("propose team grant: %d %s", pResp.Code, pResp.Body.String())
	}
	var pID struct {
		ProposalID string `json:"proposal_id"`
	}
	_ = json.Unmarshal(pResp.Body.Bytes(), &pID)
	if aResp := f.request("approve", map[string]any{"id": pID.ProposalID}); aResp.Code != 200 {
		t.Fatalf("approve team grant: %d %s", aResp.Code, aResp.Body.String())
	}
	v, _ = f.a.workflowSnapshot(context.Background())
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service":   serviceDefinition{Name: "Ops Web", Destination: "2", Port: "tcp:8080", Privileged: true},
	}); r.Code != 409 {
		t.Fatalf("expected saveService to reject Privileged=true when team grant exists, got %d %s", r.Code, r.Body.String())
	}

	// 2. Add a ledger SSH identity rule for Alice -> node 2, plus a Privileged service on (2, tcp:2222)
	// with a per-device grant for device 1, then migrate it to (2, tcp:22, Privileged: true).
	f.a.workflow.mu.Lock()
	f.a.workflow.state.SSHIdentityAccess = []sshIdentityAccess{{
		Subject:                "subject-1",
		Email:                  "alice@example.com",
		Destination:            "2",
		DestinationFingerprint: dstReceipt.Fingerprint,
		User:                   "deploy",
		Action:                 "accept",
	}}
	f.a.workflow.state.Services = []serviceDefinition{{
		Name: "Admin SSH Alt", Destination: "2", Port: "tcp:2222", Privileged: true,
	}}
	f.a.workflow.state.Plan.DeviceGrants = []deviceServiceGrant{{
		Destination: "2", Port: "tcp:2222", Devices: []string{"1"},
	}}
	f.a.workflow.mu.Unlock()
	// Sync policy hash to current baseline before service-update.
	f.a.workflow.opMu.Lock()
	_ = f.a.reconcileWorkflow(context.Background(), false, "admin")
	f.a.workflow.opMu.Unlock()

	v, _ = f.a.workflowSnapshot(context.Background())
	updResp := f.request("service-update", map[string]any{
		"revision":                v.Revision,
		"inventory":               v.Inventory,
		"original_destination_id": "2",
		"original_port":           "tcp:2222",
		"service":                 serviceDefinition{Name: "Admin SSH", Destination: "2", Port: "tcp:22", Privileged: true},
		"comment":                 "Move privileged service to tcp:22",
	})
	if updResp.Code != 200 {
		t.Fatalf("service-update failed: %d %s", updResp.Code, updResp.Body.String())
	}
	var updBody struct {
		ProposalID string `json:"proposal_id"`
	}
	_ = json.Unmarshal(updResp.Body.Bytes(), &updBody)
	if updBody.ProposalID == "" {
		t.Fatalf("expected proposal for migrating privileged service with DeviceGrants")
	}
	if appResp := f.request("approve", map[string]any{"id": updBody.ProposalID}); appResp.Code != 200 {
		t.Fatalf("approve migrated privileged tcp:22 service failed: %d %s", appResp.Code, appResp.Body.String())
	}
	var appliedPolicy compiledPolicy
	if err := json.Unmarshal([]byte(f.policy), &appliedPolicy); err != nil {
		t.Fatalf("unmarshal live policy: %v", err)
	}
	if len(appliedPolicy.SSH) != 0 {
		t.Fatalf("identity SSH rule was activated on privileged tcp:22 service during applyProposal: %+v", appliedPolicy.SSH)
	}

	// 3. Toggling Privileged true -> false on tcp:22 with SSH identity rules must require a proposal.
	v, _ = f.a.workflowSnapshot(context.Background())
	toggleResp := f.request("service-update", map[string]any{
		"revision":                v.Revision,
		"inventory":               v.Inventory,
		"original_destination_id": "2",
		"original_port":           "tcp:22",
		"service":                 serviceDefinition{Name: "Admin SSH", Destination: "2", Port: "tcp:22", Privileged: false},
		"comment":                 "Unmark privileged",
	})
	if toggleResp.Code != 200 {
		t.Fatalf("service-update toggle privileged: %d %s", toggleResp.Code, toggleResp.Body.String())
	}
	var toggleBody struct {
		ProposalID string `json:"proposal_id"`
	}
	_ = json.Unmarshal(toggleResp.Body.Bytes(), &toggleBody)
	if toggleBody.ProposalID == "" {
		t.Fatalf("toggling Privileged on tcp:22 with active SSH identity rules bypassed proposal review")
	}
}

// H5: Revoking a user without devices/UserAccess bumps revision and blocks SSH expansion + admission.
func TestRevokedUserCannotBeAdmittedOrGrantedSSHViaIdentityRule(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	admin, adminCSRF := memberSession(t, f.a, "admin@example.com", "admin-subject", false)

	dstReceipt := f.a.workflow.state.Receipts["2"]
	bobReq := approvedCompanyRequest("bob@example.com", "subject-bob", nil)
	bobReq.ID = "req-bob"
	f.a.workflow.state.Requests = []companyRequest{bobReq}
	f.a.workflow.state.SSHIdentityAccess = []sshIdentityAccess{{
		Subject:                "subject-bob",
		Email:                  "bob@example.com",
		Destination:            "2",
		DestinationFingerprint: dstReceipt.Fingerprint,
		User:                   "deploy",
		Action:                 "accept",
	}}
	revBefore := f.a.workflow.state.Revision

	if w := call(f.a, http.MethodPost, "/api/requests/review", `{"id":"req-bob","decision":"revoked"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("revoke bob failed: %d %s", w.Code, w.Body.String())
	}
	if f.a.workflow.state.Revision <= revBefore {
		t.Fatalf("expected Revision to increment on company-revoked even with no devices/UserAccess")
	}

	bobNode := enrolledCompanyNode("9", "bob@example.com", "subject-bob")
	f.a.workflow.state.UserAccess = []userServiceAccess{{
		Destination: "2", Port: "tcp:22", Users: []string{permissionIdentity("accounts.google.com/subject-bob")},
	}}
	if f.a.workflow.canAdmitSSHIdentity(bobNode) {
		t.Fatalf("canAdmitSSHIdentity returned true for revoked user")
	}
	bobReceipt := deviceReceipt{
		ID: "9", Fingerprint: nodeFingerprint(bobNode), Tag: "tag:tailgate-bob",
		Original: bobNode.UserIdentity.user, ProviderID: bobNode.UserIdentity.ProviderID,
		Expiry: time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
	}
	receipts := map[string]deviceReceipt{"2": dstReceipt, "9": bobReceipt}
	pins := f.a.workflow.sshPins(accessPlan{Devices: []string{"2", "9"}}, receipts)
	if len(pins) != 0 {
		t.Fatalf("sshPins expanded SSH identity rule for revoked user: %+v", pins)
	}
}

// H6: inventoryGrantsFor must exclude privileged services (exact port and wildcard "*").
func TestInventoryGrantsExcludePrivilegedServices(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	r2 := f.a.workflow.state.Receipts["2"]
	f.a.workflow.state.Requests = []companyRequest{
		approvedCompanyRequest("alice@example.com", "subject-1", nil),
	}
	f.a.workflow.state.Services = []serviceDefinition{
		{Name: "Priv DB", Destination: "2", Port: "tcp:5432", Privileged: true},
	}
	extFP := strings.Repeat("a", 64)
	f.a.workflow.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      filepath.Join(t.TempDir(), "snap.json"),
		MaxAgeSeconds: 300,
		Groups:        map[string][]string{"ops": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"ext-2": {ExternalFingerprint: extFP, Node: "2", Fingerprint: r2.Fingerprint},
		},
		Rules: []inventoryAccessRule{
			{Group: "ops", Tag: "db", Ports: []string{"tcp:5432", "tcp:443"}},
			{Group: "ops", Tag: "all", Ports: []string{"*"}},
		},
	}
	snap := inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Identities: map[string]string{"ext-2": extFP},
		Devices:    map[string][]string{"ext-2": {"db", "all"}},
	}
	grants, _ := f.a.workflow.inventoryGrantsFor(f.a.workflow.state.Plan, snap)
	if len(grants) != 1 {
		t.Fatalf("expected only non-privileged port grant (1 grant), got %+v", grants)
	}
	if !slices.Equal(grants[0].IP, []string{"tcp:443"}) {
		t.Fatalf("expected privileged tcp:5432 and wildcard '*' excluded, got %+v", grants[0].IP)
	}
}

// M3: guardStatus tolerates minor negative clock skew (concurrent heartbeat update).
func TestGuardStatusToleratesMinorClockSkew(t *testing.T) {
	f := newApprovalFixture(t)
	hb := filepath.Join(t.TempDir(), "heartbeat")
	if err := os.WriteFile(hb, []byte(f.a.workflow.store.path), 0644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(500 * time.Millisecond)
	if err := os.Chtimes(hb, future, future); err != nil {
		t.Fatal(err)
	}
	f.a.workflow.guardHeartbeat = hb
	ok, _, invErr := f.a.workflow.guardStatus(time.Now())
	if !ok || invErr != nil {
		t.Fatalf("expected minor negative clock skew to be tolerated, got ok=%v err=%+v", ok, invErr)
	}
}

// M4: cappedEnableKeyExpiry caps Headscale enable expiry to receipt.Expiry.
func TestCappedEnableKeyExpiryRespectsReceiptDeadline(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	now := time.Now().UTC()
	shorter := now.Add(10 * 24 * time.Hour).Truncate(time.Second)
	r := f.a.workflow.state.Receipts["1"]
	r.Expiry = shorter.Format(time.RFC3339)
	r.ExpiryDisabled = false
	f.a.workflow.state.Receipts["1"] = r

	got := f.a.workflow.cappedEnableKeyExpiry("1", now)
	if !got.Equal(shorter) {
		t.Fatalf("expected enable expiry capped at receipt deadline %v, got %v", shorter, got)
	}
}

// H11 / M5: snapshotETag ignores volatile bridge last_poll_at and guard_heartbeat_at timestamps.
func TestSnapshotETagIgnoresVolatilePollingTimestamps(t *testing.T) {
	s1 := snapshot{
		UpdatedAt: "2026-12-17T09:00:00Z",
		Bridge:    json.RawMessage(`{"revision":3,"gateways":{},"telemetry":{"gw-1":{"status":"connected","last_poll_at":"2026-12-17T09:00:00Z","served_revision":3}}}`),
		Workflow: &workflowView{
			InventoryStatus: &inventoryStatusView{
				Configured:       true,
				GuardReady:       true,
				GuardHeartbeatAt: "2026-12-17T09:00:00Z",
			},
		},
	}
	s2 := snapshot{
		UpdatedAt: "2026-12-17T09:00:15Z",
		Bridge:    json.RawMessage(`{"revision":3,"gateways":{},"telemetry":{"gw-1":{"status":"connected","last_poll_at":"2026-12-17T09:00:15Z","served_revision":3}}}`),
		Workflow: &workflowView{
			InventoryStatus: &inventoryStatusView{
				Configured:       true,
				GuardReady:       true,
				GuardHeartbeatAt: "2026-12-17T09:00:15Z",
			},
		},
	}
	if snapshotETag(s1) != snapshotETag(s2) {
		t.Fatalf("expected identical ETag when only volatile polling timestamps changed: %s != %s", snapshotETag(s1), snapshotETag(s2))
	}
	s3 := s2
	s3.Bridge = json.RawMessage(`{"revision":3,"gateways":{},"telemetry":{"gw-1":{"status":"offline","last_poll_at":"2026-12-17T09:00:15Z","served_revision":3}}}`)
	if snapshotETag(s1) == snapshotETag(s3) {
		t.Fatalf("expected ETag to change when telemetry status changes")
	}
}
