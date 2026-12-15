package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReconcilerQuarantinesExpiredHumanDeviceWhilePreservingOtherDevices(t *testing.T) {
	f := newApprovalFixture(t)
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "carol@example.com", "subject-3"))
	plan := accessPlan{
		Devices: []string{"1", "2", "3"},
		Teams: []accessTeam{
			{Name: "alice-team", Devices: []string{"1"}},
			{Name: "carol-team", Devices: []string{"3"}},
		},
		Grants: []accessGrant{
			{Team: "alice-team", Destinations: []string{"2"}, Ports: []string{"tcp:443", "tcp:22"}},
			{Team: "carol-team", Destinations: []string{"2"}, Ports: []string{"tcp:8443", "tcp:22"}},
		},
	}
	id := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatalf("approve failed: %d %s", r.Code, r.Body.String())
	}
	w := f.a.workflow
	w.sshAccess = []sshAccessPin{
		{Source: "1", Destination: "2", SourceFingerprint: w.state.Receipts["1"].Fingerprint, DestinationFingerprint: w.state.Receipts["2"].Fingerprint, User: "alice"},
		{Source: "3", Destination: "2", SourceFingerprint: w.state.Receipts["3"].Fingerprint, DestinationFingerprint: w.state.Receipts["2"].Fingerprint, User: "carol"},
	}
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("initial SSH reconcile failed: %v", err)
	}

	// Expire only device 1's receipt; devices 2 and 3 remain healthy.
	r1 := w.state.Receipts["1"]
	r1.Expiry = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	w.state.Receipts["1"] = r1
	f.nodes[0].Expiry = ""

	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("expected isolated quarantine without error, got: %v", err)
	}
	if w.state.Blocked != "" || w.state.WritesPaused || w.state.Degraded != "" {
		t.Fatalf("single-device expiry should not block or degrade fleet: blocked=%q degraded=%q paused=%v", w.state.Blocked, w.state.Degraded, w.state.WritesPaused)
	}
	q1, ok := w.state.Quarantined["1"]
	if !ok || q1.ID != "1" || q1.Reason == "" || q1.Since == "" {
		t.Fatalf("expected device 1 quarantined, got: %+v", w.state.Quarantined)
	}
	if len(w.state.Quarantined) != 1 {
		t.Fatalf("expected only device 1 quarantined, got: %+v", w.state.Quarantined)
	}
	if w.state.EffectivePlan == nil || len(w.state.EffectivePlan.Devices) != 2 {
		t.Fatalf("expected effective plan with 2 healthy devices, got: %+v", w.state.EffectivePlan)
	}
	// Desired plan retains device 1 for observability and recovery.
	if len(w.state.Plan.Devices) != 3 {
		t.Fatalf("desired plan should preserve device 1, got: %+v", w.state.Plan.Devices)
	}

	// Verify compiled live Headscale policy: carol -> server remains, alice -> server is dropped.
	var live compiledPolicy
	if err := json.Unmarshal([]byte(f.policy), &live); err != nil {
		t.Fatal(err)
	}
	if len(live.Grants) != 1 {
		t.Fatalf("expected exactly 1 active grant (carol->server), got %d: %+v", len(live.Grants), live.Grants)
	}
	if len(live.Grants[0].Src) != 1 || live.Grants[0].Src[0] != w.state.Receipts["3"].Tag {
		t.Fatalf("expected carol's tag as grant source, got %+v", live.Grants[0].Src)
	}
	if len(live.Grants[0].Dst) != 1 || live.Grants[0].Dst[0] != w.state.Receipts["2"].Tag {
		t.Fatalf("expected server's tag as grant dst, got %+v", live.Grants[0].Dst)
	}
	if len(live.SSH) != 1 || live.SSH[0].Src[0] != w.state.Receipts["3"].Tag || live.SSH[0].Users[0] != "carol" {
		t.Fatalf("expected only carol's SSH rule active, got %+v", live.SSH)
	}
	// All receipt tags remain admin-owned and unclaimable.
	for _, id := range []string{"1", "2", "3"} {
		owners, exists := live.TagOwners[w.state.Receipts[id].Tag]
		if !exists || len(owners) != 0 {
			t.Fatalf("tag ownership invariant broken for device %s", id)
		}
	}

	// Snapshot projects quarantine cleanly.
	view, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if view.Blocked != "" || len(view.Quarantined) != 1 || view.EffectivePlan == nil {
		t.Fatalf("snapshot missing quarantine projection: %+v", view)
	}
	foundQuarantinedDevice := false
	for _, d := range view.Devices {
		if d.ID == "1" && d.Quarantined && d.QuarantineReason != "" {
			foundQuarantinedDevice = true
		}
	}
	if !foundQuarantinedDevice {
		t.Fatalf("snapshot devices list did not mark device 1 quarantined: %+v", view.Devices)
	}

	// Subsequent steady-state reconcile is a pure no-op (no policy write, no revision bump).
	revBefore := w.state.Revision
	f.mu.Lock()
	f.mutations = nil
	f.mu.Unlock()
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("steady-state reconcile failed: %v", err)
	}
	if w.state.Revision != revBefore || len(f.mutations) != 0 {
		t.Fatalf("steady-state reconcile caused unnecessary writes: rev %d->%d mutations=%v", revBefore, w.state.Revision, f.mutations)
	}
}

func TestReconcilerQuarantinesExpiredWorkloadPinWhilePreservingOtherDevices(t *testing.T) {
	f := newApprovalFixture(t)
	pin2 := pinFixtureWorkload(f)
	// Add human device 3 and second workload 4.
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "carol@example.com", "subject-3"))
	n4 := approvalNode{
		node:       node{ID: "4", Name: "workload-4", GivenName: "workload-4", IPs: []string{"100.64.0.4"}, Tags: []string{"tag:batch-worker"}, Expiry: time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)},
		MachineKey: "mkey:test-key-4",
	}
	n4.UserIdentity.user = user{ID: "0", DisplayName: "Tagged Devices"}
	f.nodes = append(f.nodes, n4)
	pin4 := workloadPin{ID: "4", Fingerprint: nodeFingerprint(n4), Tag: "tag:batch-worker", Expiry: time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)}
	f.a.workflow.workloads = map[string]workloadPin{"2": pin2, "4": pin4}

	plan := accessPlan{
		Devices: []string{"1", "2", "3", "4"},
		Teams: []accessTeam{
			{Name: "alice-team", Devices: []string{"1"}},
			{Name: "carol-team", Devices: []string{"3"}},
		},
		Grants: []accessGrant{
			{Team: "alice-team", Destinations: []string{"2"}, Ports: []string{"tcp:443"}},
			{Team: "carol-team", Destinations: []string{"4"}, Ports: []string{"tcp:9000"}},
		},
	}
	id := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatalf("approve failed: %d %s", r.Code, r.Body.String())
	}

	// Expire workload 4's pin while workload 2 remains valid.
	expiredPin4 := pin4
	expiredPin4.Expiry = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	f.a.workflow.workloads["4"] = expiredPin4

	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("expired workload pin should quarantine cleanly: %v", err)
	}
	w := f.a.workflow
	if w.state.Blocked != "" {
		t.Fatalf("expired workload pin should not block fleet: %s", w.state.Blocked)
	}
	if _, q := w.state.Quarantined["4"]; !q || len(w.state.Quarantined) != 1 {
		t.Fatalf("expected only workload 4 quarantined, got %+v", w.state.Quarantined)
	}
	var live compiledPolicy
	if err := json.Unmarshal([]byte(f.policy), &live); err != nil {
		t.Fatal(err)
	}
	if len(live.Grants) != 1 || live.Grants[0].Dst[0] != w.state.Receipts["2"].Tag {
		t.Fatalf("expected workload 2 grant intact and workload 4 dropped, got %+v", live.Grants)
	}
}

func TestReconcilerAutoRestoresQuarantinedDeviceWhenEligibleAgain(t *testing.T) {
	f := newApprovalFixture(t)
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "carol@example.com", "subject-3"))
	originalAlice := f.nodes[0].UserIdentity
	plan := accessPlan{
		Devices: []string{"1", "2", "3"},
		Teams: []accessTeam{
			{Name: "alice-team", Devices: []string{"1"}},
			{Name: "carol-team", Devices: []string{"3"}},
		},
		Grants: []accessGrant{
			{Team: "alice-team", Destinations: []string{"2"}, Ports: []string{"tcp:443"}},
			{Team: "carol-team", Destinations: []string{"2"}, Ports: []string{"tcp:8443"}},
		},
	}
	id := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatalf("approve failed: %d %s", r.Code, r.Body.String())
	}

	// Device 1 expires in Headscale -> quarantined while device 3 keeps access.
	f.nodes[0].Tags = nil
	f.nodes[0].UserIdentity = originalAlice
	f.nodes[0].Expiry = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)

	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	w := f.a.workflow
	if _, q := w.state.Quarantined["1"]; !q {
		t.Fatalf("expected device 1 quarantined")
	}
	var live compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &live)
	if len(live.Grants) != 1 || live.Grants[0].Src[0] != w.state.Receipts["3"].Tag {
		t.Fatalf("expected only carol's grant while alice is quarantined, got %+v", live.Grants)
	}

	// Device 1 reauthenticates with Headscale (fresh node expiry, same machine key & Google sub).
	f.nodes[0].Expiry = time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("reconcile after recovery failed: %v", err)
	}
	if len(w.state.Quarantined) != 0 || w.state.EffectivePlan != nil {
		t.Fatalf("expected device 1 restored from quarantine, got q=%+v eff=%+v", w.state.Quarantined, w.state.EffectivePlan)
	}
	if len(f.nodes[0].Tags) != 1 || f.nodes[0].Tags[0] != w.state.Receipts["1"].Tag {
		t.Fatalf("expected device 1 approval tag restored, got %v", f.nodes[0].Tags)
	}
	_ = json.Unmarshal([]byte(f.policy), &live)
	if len(live.Grants) != 2 {
		t.Fatalf("expected both grants restored automatically, got %+v", live.Grants)
	}
	restoredAudited := false
	for _, entry := range w.state.Audit {
		if entry.Action == "device restored" && strings.Contains(entry.Detail, "device 1") {
			restoredAudited = true
		}
	}
	if !restoredAudited {
		t.Fatalf("expected 'device restored' audit entry, got %+v", w.state.Audit)
	}
}

func TestReconcilerTransientHeadscaleFailureFreezesWritesAndPreservesLiveACL(t *testing.T) {
	f := newApprovalFixture(t)
	var failNodes, failPolicyPut bool
	var mu sync.Mutex
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fn := failNodes
		fp := failPolicyPut
		mu.Unlock()
		if fn && r.Method == "GET" && r.URL.Path == "/api/v1/node" {
			w.WriteHeader(503)
			return
		}
		if fp && r.Method == "PUT" && r.URL.Path == "/api/v1/policy" {
			w.WriteHeader(503)
			return
		}
		f.serve(w, r)
	}))
	t.Cleanup(proxy.Close)
	f.a.o.upstream = proxy.URL

	f.approve(t)
	liveBefore := f.policy
	w := f.a.workflow

	// 1. Transient /api/v1/node 503 freezes writes and preserves live ACL.
	mu.Lock()
	failNodes = true
	mu.Unlock()
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err == nil {
		t.Fatal("expected transient node fetch error")
	}
	if w.state.Blocked != "" {
		t.Fatalf("transient upstream error must NOT block workflow: %s", w.state.Blocked)
	}
	if !w.state.WritesPaused || w.state.Degraded == "" {
		t.Fatalf("expected degraded/writes_paused state, got degraded=%q paused=%v", w.state.Degraded, w.state.WritesPaused)
	}
	if f.policy != liveBefore {
		t.Fatal("transient upstream error mutated live Headscale ACL")
	}

	// 2. Node fetch recovers, device 1 expires, but PUT /api/v1/policy fails transiently -> still preserves live ACL without global deny-all.
	mu.Lock()
	failNodes = false
	failPolicyPut = true
	mu.Unlock()
	r1 := w.state.Receipts["1"]
	origExpiry := r1.Expiry
	r1.Expiry = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	w.state.Receipts["1"] = r1
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err == nil {
		t.Fatal("expected transient policy PUT error")
	}
	if w.state.Blocked != "" || !w.state.WritesPaused || f.policy != liveBefore {
		t.Fatalf("transient policy write failure should freeze writes and preserve live ACL: blocked=%q paused=%v", w.state.Blocked, w.state.WritesPaused)
	}

	// 3. Upstream recovers -> degraded clears and reconciler converges cleanly.
	r1.Expiry = origExpiry
	w.state.Receipts["1"] = r1
	mu.Lock()
	failPolicyPut = false
	mu.Unlock()
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("expected clean recovery after upstream returns: %v", err)
	}
	if w.state.Degraded != "" || w.state.WritesPaused || w.state.Blocked != "" {
		t.Fatalf("expected degraded/writes_paused cleared on recovery: degraded=%q paused=%v blocked=%q", w.state.Degraded, w.state.WritesPaused, w.state.Blocked)
	}
}

func TestReconcilerSingleDeviceReauthTagFailureQuarantinesOnlyThatDevice(t *testing.T) {
	f := newApprovalFixture(t)
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "carol@example.com", "subject-3"))
	origAlice := f.nodes[0].UserIdentity
	origCarol := f.nodes[2].UserIdentity
	plan := accessPlan{
		Devices: []string{"1", "2", "3"},
		Teams: []accessTeam{
			{Name: "alice-team", Devices: []string{"1"}},
			{Name: "carol-team", Devices: []string{"3"}},
		},
		Grants: []accessGrant{
			{Team: "alice-team", Destinations: []string{"2"}, Ports: []string{"tcp:443"}},
			{Team: "carol-team", Destinations: []string{"2"}, Ports: []string{"tcp:8443"}},
		},
	}
	id := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatalf("approve failed: %d %s", r.Code, r.Body.String())
	}

	// Both alice (1) and carol (3) reauthenticate, but tagging fails ONLY for device 1.
	f.nodes[0].Tags = nil
	f.nodes[0].UserIdentity = origAlice
	f.nodes[2].Tags = nil
	f.nodes[2].UserIdentity = origCarol
	f.failTagID = "1"

	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("single-device tag restore failure should quarantine device 1, not fail fleet: %v", err)
	}
	w := f.a.workflow
	if w.state.Blocked != "" {
		t.Fatalf("single-device tag restore failure should not block fleet: %s", w.state.Blocked)
	}
	if _, q1 := w.state.Quarantined["1"]; !q1 || len(w.state.Quarantined) != 1 {
		t.Fatalf("expected only device 1 quarantined, got %+v", w.state.Quarantined)
	}
	if len(f.nodes[2].Tags) != 1 || f.nodes[2].Tags[0] != w.state.Receipts["3"].Tag {
		t.Fatalf("expected device 3 tag restored despite device 1 failure, got %v", f.nodes[2].Tags)
	}
	var live compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &live)
	if len(live.Grants) != 1 || live.Grants[0].Src[0] != w.state.Receipts["3"].Tag {
		t.Fatalf("expected carol's grant active while alice is quarantined, got %+v", live.Grants)
	}

	// When tag endpoint succeeds again, device 1 self-heals on next tick.
	f.failTagID = ""
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("recovery tick failed: %v", err)
	}
	if len(w.state.Quarantined) != 0 || len(f.nodes[0].Tags) != 1 {
		t.Fatalf("device 1 did not self-heal after tag failure cleared: q=%+v tags=%v", w.state.Quarantined, f.nodes[0].Tags)
	}
	_ = json.Unmarshal([]byte(f.policy), &live)
	if len(live.Grants) != 2 {
		t.Fatalf("expected both grants restored, got %+v", live.Grants)
	}
}

func TestLegacyApprovalsJSONMigrationPreservesAllState(t *testing.T) {
	for _, tc := range []struct {
		name        string
		pending     string
		blocked     string
		denialVerif bool
		wantBlocked bool
	}{
		{"clean legacy", "", "", false, false},
		{"legacy blocked with verified denial", "", "Legacy drift block", true, true},
		{"legacy pending interrupted transition", "prop-old-123", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t)
			f.approve(t)
			w := f.a.workflow
			req := approvedCompanyRequest("alice@example.com", "subject-1", nil)
			w.state.Requests = []companyRequest{req}
			w.state.Services = []serviceDefinition{{Name: "Web", Destination: "2", Port: "tcp:443"}}
			w.state.UserAccess = []userServiceAccess{{Destination: "2", Port: "tcp:443", Users: []string{permissionIdentity("accounts.google.com/subject-1")}}}
			savedPlan := clonePlan(w.state.Plan)
			w.state.LastPlan = &savedPlan
			w.state.Pending = tc.pending
			w.state.Blocked = tc.blocked
			w.state.DenialVerified = tc.denialVerif
			origRev := w.state.Revision

			// Write a raw legacy JSON blob without any new Option 1B fields.
			raw, err := json.Marshal(w.state)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			delete(m, "effective_plan")
			delete(m, "quarantined")
			delete(m, "degraded")
			delete(m, "writes_paused")
			legacyBytes, _ := json.Marshal(m)
			w.store.close()
			if err := os.WriteFile(f.ledgerPath, legacyBytes, 0600); err != nil {
				t.Fatal(err)
			}

			cfg := credential(t, "legacy-migrate.json", `{"state_path":"`+f.ledgerPath+`","allowed_domains":["example.com"]}`)
			reopened, err := loadWorkflow(cfg)
			if err != nil {
				t.Fatalf("legacy ledger failed to load: %v", err)
			}
			t.Cleanup(reopened.store.close)
			f.a.workflow = reopened

			// Pending must never remain wedged after load.
			if reopened.state.Pending != "" {
				t.Fatalf("expected legacy pending cleared on load, got %q", reopened.state.Pending)
			}
			if (reopened.state.Blocked != "") != tc.wantBlocked {
				t.Fatalf("unexpected blocked state: got %q wantBlocked=%v", reopened.state.Blocked, tc.wantBlocked)
			}
			// All durable collections preserved.
			if reopened.state.Revision != origRev || len(reopened.state.Receipts) != 2 || len(reopened.state.Requests) != 1 || len(reopened.state.Services) != 1 || len(reopened.state.UserAccess) != 1 || reopened.state.LastPlan == nil {
				t.Fatalf("legacy state lost fields during migration: %+v", reopened.state)
			}
			if tc.wantBlocked {
				if r := f.request("reconcile", map[string]any{}); r.Code != 200 {
					t.Fatalf("explicit reconcile of migrated legacy state failed: %d %s", r.Code, r.Body.String())
				}
				if reopened.state.Blocked != "" || reopened.state.Pending != "" {
					t.Fatalf("reconcile did not clear legacy block: blocked=%q pending=%q", reopened.state.Blocked, reopened.state.Pending)
				}
			} else {
				if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
					t.Fatalf("steady-state reconcile of clean legacy state failed: %v", err)
				}
			}
		})
	}
}

func TestOperatorCLIAndHTTPAPIConcurrentWithDeclarativeReconciler(t *testing.T) {
	f := newApprovalFixture(t)
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "carol@example.com", "subject-3"))

	// 1. Operator CLI review & apply.
	plan := accessPlan{
		Devices: []string{"1", "2", "3"},
		Teams: []accessTeam{
			{Name: "alice-team", Devices: []string{"1"}},
			{Name: "carol-team", Devices: []string{"3"}},
		},
		Grants: []accessGrant{
			{Team: "alice-team", Destinations: []string{"2"}, Ports: []string{"tcp:443"}},
			{Team: "carol-team", Destinations: []string{"2"}, Ports: []string{"tcp:8443"}},
		},
	}
	req := operatorRequest{Actor: "operator:ci", Plan: plan, Comment: "Declarative operator apply"}
	b, _ := json.Marshal(req)
	path := credential(t, "op-declarative.json", string(b))
	var out bytes.Buffer
	if err := f.a.operatorApproval(path, false, &out); err != nil {
		t.Fatalf("operator dry-run failed: %v", err)
	}
	var review struct {
		Revision  uint64 `json:"revision"`
		Inventory string `json:"inventory"`
	}
	if err := json.Unmarshal(out.Bytes(), &review); err != nil {
		t.Fatal(err)
	}
	req.Revision = review.Revision
	req.Inventory = review.Inventory
	b, _ = json.Marshal(req)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := f.a.operatorApproval(path, true, &out); err != nil {
		t.Fatalf("operator apply failed: %v", err)
	}

	// 2. Run concurrent reconciler ticks alongside HTTP GET /api/workflow and POST /api/workflow/revoke under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				f.a.workflow.opMu.Lock()
				_ = f.a.reconcileWorkflow(context.Background(), false, "system")
				f.a.workflow.opMu.Unlock()
			}
		}()
	}
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				r := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
				if r.Code != 200 {
					t.Errorf("GET /api/workflow failed: %d %s", r.Code, r.Body.String())
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		r := f.request("revoke", map[string]string{"id": "1"})
		if r.Code != 200 {
			t.Errorf("POST /api/workflow/revoke failed: %d %s", r.Code, r.Body.String())
		}
	}()
	wg.Wait()

	if f.a.workflow.state.Blocked != "" {
		t.Fatalf("concurrent workload blocked unexpectedly: %s", f.a.workflow.state.Blocked)
	}
	var live compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &live)
	if len(live.Grants) != 1 || live.Grants[0].Src[0] != f.a.workflow.state.Receipts["3"].Tag {
		t.Fatalf("expected only carol's grant after revoking device 1, got %+v", live.Grants)
	}
}

func TestAdmitCompanyDevicesWithQuarantineDetectsOutOfBandACLTampering(t *testing.T) {
	f := newApprovalFixture(t)
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "carol@example.com", "subject-3"))
	plan := accessPlan{
		Devices: []string{"1", "2", "3"},
		Teams: []accessTeam{
			{Name: "alice-team", Devices: []string{"1"}},
			{Name: "carol-team", Devices: []string{"3"}},
		},
		Grants: []accessGrant{
			{Team: "alice-team", Destinations: []string{"2"}, Ports: []string{"tcp:443"}},
			{Team: "carol-team", Destinations: []string{"2"}, Ports: []string{"tcp:8443"}},
		},
	}
	id := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatalf("approve failed: %d %s", r.Code, r.Body.String())
	}
	w := f.a.workflow
	// Quarantine device 1.
	r1 := w.state.Receipts["1"]
	r1.Expiry = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	w.state.Receipts["1"] = r1
	f.nodes[0].Expiry = ""
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("reconcile quarantine failed: %v", err)
	}
	if _, q := w.state.Quarantined["1"]; !q {
		t.Fatal("expected device 1 quarantined")
	}

	// Add approved company request + new eligible node 4.
	w.state.Requests = append(w.state.Requests, approvedCompanyRequest("dave@example.com", "subject-4", nil))
	f.nodes = append(f.nodes, enrolledCompanyNode("4", "dave@example.com", "subject-4"))

	// Tamper with live Headscale ACL out-of-band before auto-admission runs.
	f.policy = `{"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}],"tagOwners":{}}`

	if err := f.a.admitApprovedCompanyDevices(context.Background()); err == nil {
		t.Fatal("expected out-of-band ACL tampering to fail closed during quarantine admission")
	}
	if w.state.Blocked == "" || !w.state.DenialVerified {
		t.Fatalf("expected fail-closed verified deny-all, got blocked=%q denialVerified=%v", w.state.Blocked, w.state.DenialVerified)
	}
	if _, admitted := w.state.Receipts["4"]; admitted {
		t.Fatal("device 4 should not have been admitted after ACL tampering")
	}
	var live compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &live)
	if len(live.Grants) != 0 {
		t.Fatalf("expected deny-all live policy after tampering, got %+v", live.Grants)
	}
}

func TestWritesPausedGatesAllMutatingPaths(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	// Create a pending proposal and a pending company request BEFORE pausing writes.
	propID := f.propose(t, fixturePlan())
	reqID := randomToken()
	w.state.Requests = append(w.state.Requests, companyRequest{
		ID:        reqID,
		Subject:   "subject-9",
		Email:     "member@example.com",
		Reason:    "Need access",
		Status:    "pending",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	})
	w.state.Services = []serviceDefinition{{Name: "Web", Destination: "2", Port: "tcp:443"}}
	if err := w.store.write(w.state); err != nil {
		t.Fatal(err)
	}

	f.a.setDegraded("Headscale transient 503")
	if !w.state.WritesPaused || w.state.Degraded == "" {
		t.Fatal("expected WritesPaused and Degraded to be set")
	}

	// Read-only GET /api/workflow still works and exposes degraded/writes_paused.
	getRes := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	if getRes.Code != 200 {
		t.Fatalf("GET /api/workflow should remain available while paused: %d %s", getRes.Code, getRes.Body.String())
	}
	var view workflowView
	if err := json.Unmarshal(getRes.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if !view.WritesPaused || view.Degraded == "" {
		t.Fatalf("expected view to expose writes_paused & degraded, got %+v", view)
	}

	// Mutating workflow endpoints must reject while WritesPaused.
	if r := f.request("propose", map[string]any{"revision": w.state.Revision, "inventory": inventoryDigest(f.nodes), "plan": fixturePlan()}); r.Code != 409 {
		t.Fatalf("propose should fail while paused, got %d %s", r.Code, r.Body.String())
	}
	if r := f.request("service-propose", map[string]any{"revision": w.state.Revision, "inventory": inventoryDigest(f.nodes), "destination_id": "2", "port": "tcp:443", "user_ids": []string{}}); r.Code != 409 {
		t.Fatalf("service-propose should fail while paused, got %d %s", r.Code, r.Body.String())
	}
	if r := f.request("approve", map[string]any{"id": propID}); r.Code != 409 {
		t.Fatalf("approve should fail while paused, got %d %s", r.Code, r.Body.String())
	}
	if !w.state.WritesPaused {
		t.Fatal("failed approve must not clear WritesPaused")
	}
	if r := f.request("reject", map[string]any{"id": propID}); r.Code != 409 {
		t.Fatalf("reject should fail while paused, got %d %s", r.Code, r.Body.String())
	}
	if r := f.request("revoke", map[string]any{"id": "1"}); r.Code != 409 {
		t.Fatalf("revoke should fail while paused, got %d %s", r.Code, r.Body.String())
	}
	if r := f.request("service-save", map[string]any{"revision": w.state.Revision, "inventory": inventoryDigest(f.nodes), "service": serviceDefinition{Name: "API", Destination: "2", Port: "tcp:8443"}}); r.Code != 409 {
		t.Fatalf("service-save should fail while paused, got %d %s", r.Code, r.Body.String())
	}
	if msg, code := w.routeChangeAllowed("1"); code != 409 || msg == "" {
		t.Fatalf("routeChangeAllowed should fail 409 while paused, got %d %q", code, msg)
	}

	// Operator CLI must also reject mutations while paused.
	opReq := operatorRequest{
		Actor:     "operator:test",
		Revision:  w.state.Revision,
		Inventory: inventoryDigest(f.nodes),
		Plan:      fixturePlan(),
		Comment:   "Should fail while paused",
	}
	opBytes, _ := json.Marshal(opReq)
	opPath := credential(t, "op-paused.json", string(opBytes))
	var out bytes.Buffer
	if err := f.a.operatorApproval(opPath, true, &out); err == nil {
		t.Fatal("operatorApproval apply should fail while paused")
	}

	// Admin reviewRequest must reject while paused.
	reviewRes := call(f.a, "POST", "/api/requests/review", `{"id":"`+reqID+`","decision":"approved","note":"ok"}`, f.cookie, f.csrf, "http://127.0.0.1:18100", "127.0.0.1:18100")
	if reviewRes.Code != 409 {
		t.Fatalf("request-review should fail 409 while paused, got %d %s", reviewRes.Code, reviewRes.Body.String())
	}

	// Explicit reconcile clears WritesPaused and Degraded.
	if r := f.request("reconcile", map[string]any{}); r.Code != 200 {
		t.Fatalf("explicit reconcile should recover from paused state, got %d %s", r.Code, r.Body.String())
	}
	if w.state.WritesPaused || w.state.Degraded != "" {
		t.Fatalf("reconcile did not clear paused/degraded: paused=%v degraded=%q", w.state.WritesPaused, w.state.Degraded)
	}
}

func TestLegacyPendingForcesDenialVerifiedFalseAndValidatesEffectivePlan(t *testing.T) {
	// 1. Legacy ledger with Pending != "" AND DenialVerified == true must force DenialVerified = false.
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Pending = "prop-interrupted"
	w.state.Blocked = "Interrupted transition"
	w.state.DenialVerified = true
	if err := w.store.write(w.state); err != nil {
		t.Fatal(err)
	}
	w.store.close()
	cfg := credential(t, "legacy-pending-denial.json", `{"state_path":"`+f.ledgerPath+`","allowed_domains":["example.com"]}`)
	reopened, err := loadWorkflow(cfg)
	if err != nil {
		t.Fatalf("loadWorkflow failed: %v", err)
	}
	defer reopened.store.close()
	if reopened.state.Pending != "" {
		t.Fatalf("expected Pending cleared, got %q", reopened.state.Pending)
	}
	if reopened.state.DenialVerified {
		t.Fatal("expected DenialVerified forced false when legacy Pending was non-empty")
	}
	if reopened.state.Blocked == "" {
		t.Fatal("expected Blocked to remain set")
	}

	// 2. Corrupt EffectivePlan containing a quarantined device must be rejected by loadWorkflow.
	reopened.state.Blocked = ""
	reopened.state.Quarantined = map[string]quarantinedDevice{
		"1": {ID: "1", Reason: "expired", Since: time.Now().UTC().Format(time.RFC3339)},
	}
	badEff := clonePlan(reopened.state.Plan) // still includes quarantined device "1"!
	reopened.state.EffectivePlan = &badEff
	// Defensively, effectiveBaselinePlan must strip quarantined device "1" even if EffectivePlan is stale.
	baseline := reopened.effectiveBaselinePlan()
	for _, id := range baseline.Devices {
		if id == "1" {
			t.Fatal("effectiveBaselinePlan leaked quarantined device 1")
		}
	}
	if err := reopened.store.write(reopened.state); err != nil {
		t.Fatal(err)
	}
	reopened.store.close()
	if _, err := loadWorkflow(cfg); err == nil {
		t.Fatal("expected loadWorkflow to reject EffectivePlan containing quarantined device")
	}
}

func TestServiceProposeAndOperatorWorkWhileUnrelatedDeviceQuarantined(t *testing.T) {
	f := newApprovalFixture(t)
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "carol@example.com", "subject-3"))
	plan := accessPlan{
		Devices: []string{"1", "2", "3"},
		Teams: []accessTeam{
			{Name: "alice-team", Devices: []string{"1"}},
			{Name: "carol-team", Devices: []string{"3"}},
		},
		Grants: []accessGrant{
			{Team: "alice-team", Destinations: []string{"2"}, Ports: []string{"tcp:443"}},
		},
	}
	id := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatalf("approve failed: %d %s", r.Code, r.Body.String())
	}
	w := f.a.workflow
	// Save service on device 2 port tcp:443.
	if r := f.request("service-save", map[string]any{
		"revision":  w.state.Revision,
		"inventory": inventoryDigest(f.nodes),
		"service":   serviceDefinition{Name: "Web", Destination: "2", Port: "tcp:443"},
	}); r.Code != 200 {
		t.Fatalf("service-save failed: %d %s", r.Code, r.Body.String())
	}

	// Expire and quarantine device 1 (alice).
	r1 := w.state.Receipts["1"]
	r1.Expiry = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	w.state.Receipts["1"] = r1
	f.nodes[0].Expiry = ""
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if _, q := w.state.Quarantined["1"]; !q {
		t.Fatal("expected device 1 quarantined")
	}

	// Propose and approve user-service update for carol while alice (1) is quarantined.
	carolID := permissionIdentity("accounts.google.com/subject-3")
	propRes := f.request("service-propose", map[string]any{
		"revision":       w.state.Revision,
		"inventory":      inventoryDigest(f.nodes),
		"destination_id": "2",
		"port":           "tcp:443",
		"user_ids":       []string{carolID},
		"comment":        "Grant carol while alice quarantined",
	})
	if propRes.Code != 200 {
		t.Fatalf("service-propose failed while unrelated device quarantined: %d %s", propRes.Code, propRes.Body.String())
	}
	var propOut struct {
		ProposalID string `json:"proposal_id"`
	}
	_ = json.Unmarshal(propRes.Body.Bytes(), &propOut)
	if appRes := f.request("approve", map[string]any{"id": propOut.ProposalID}); appRes.Code != 200 {
		t.Fatalf("approve of service-propose failed while unrelated device quarantined: %d %s", appRes.Code, appRes.Body.String())
	}
	// Verify carol has grant, alice (quarantined) does NOT, and quarantine is preserved.
	if _, q := w.state.Quarantined["1"]; !q {
		t.Fatal("device 1 quarantine was lost after service-propose approval")
	}
	var live compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &live)
	if len(live.Grants) != 1 || len(live.Grants[0].Src) != 1 || live.Grants[0].Src[0] != w.state.Receipts["3"].Tag {
		t.Fatalf("expected only carol's tag in live grant, got %+v", live.Grants)
	}

	// Operator CLI UserService change also succeeds while device 1 is quarantined.
	opReq := operatorRequest{
		Actor:       "operator:test",
		Revision:    w.state.Revision,
		Inventory:   inventoryDigest(f.nodes),
		UserService: &userServiceAccess{Destination: "2", Port: "tcp:443", Users: []string{carolID}},
		Comment:     "Operator service update under quarantine",
	}
	opBytes, _ := json.Marshal(opReq)
	opPath := credential(t, "op-svc-quarantine.json", string(opBytes))
	var out bytes.Buffer
	if err := f.a.operatorApproval(opPath, true, &out); err != nil {
		t.Fatalf("operatorApproval UserService failed under quarantine: %v", err)
	}
	if _, q := w.state.Quarantined["1"]; !q {
		t.Fatal("device 1 quarantine was lost after operator UserService apply")
	}
}

func TestBlockedDenialVerifiedClearsDegradedOnHealthyPolicyRead(t *testing.T) {
	f := newApprovalFixture(t)
	var failPolicyGet bool
	var mu sync.Mutex
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fp := failPolicyGet
		mu.Unlock()
		if fp && r.Method == "GET" && r.URL.Path == "/api/v1/policy" {
			w.WriteHeader(503)
			return
		}
		f.serve(w, r)
	}))
	t.Cleanup(proxy.Close)
	f.a.o.upstream = proxy.URL

	f.approve(t)
	_ = f.a.blockWorkflow("Test block")
	w := f.a.workflow
	if !w.state.DenialVerified {
		t.Fatal("expected DenialVerified")
	}

	// Transient policy GET failure while blocked sets Degraded/WritesPaused.
	mu.Lock()
	failPolicyGet = true
	mu.Unlock()
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err == nil {
		t.Fatal("expected policy read error")
	}
	if !w.state.WritesPaused || w.state.Degraded == "" {
		t.Fatalf("expected degraded state while blocked policy read failed, got paused=%v degraded=%q", w.state.WritesPaused, w.state.Degraded)
	}

	// Policy GET recovers -> Degraded/WritesPaused must clear while remaining blocked.
	mu.Lock()
	failPolicyGet = false
	mu.Unlock()
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("expected healthy policy read to succeed: %v", err)
	}
	if w.state.WritesPaused || w.state.Degraded != "" {
		t.Fatalf("expected degraded/writes_paused cleared on healthy policy read, got paused=%v degraded=%q", w.state.WritesPaused, w.state.Degraded)
	}
	if w.state.Blocked == "" || !w.state.DenialVerified {
		t.Fatalf("workflow should remain blocked with DenialVerified, got blocked=%q dv=%v", w.state.Blocked, w.state.DenialVerified)
	}
}
