package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestInventoryAccessLifecycle(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	baseline, _ := canonicalPolicy(f.policy)
	path := privateFilename(t, "inventory.json")
	external := digest("hardware")
	config := map[string]any{"snapshot": path, "max_age_seconds": 600, "groups": map[string][]string{"support": {"subject-1"}}, "bindings": map[string]any{"device-A": map[string]string{"node_id": "2", "fingerprint": w.state.Receipts["2"].Fingerprint, "external_fingerprint": external}}, "rules": []any{map[string]any{"group": "support", "tag": "floor-a", "ports": []string{"tcp:2222"}}}}
	raw, _ := json.Marshal(config)
	var c inventoryAccessConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	w.inventoryAccess = &c
	snapshot := inventorySnapshot{Version: 1, Generated: time.Now().UTC(), Devices: map[string][]string{"device-A": {"floor-a"}}, Identities: map[string]string{"device-A": external}}
	apply := func(want string) {
		t.Helper()
		b, _ := json.Marshal(snapshot)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		if err := f.a.reconcileWorkflow(context.Background(), false, "test"); err != nil {
			t.Fatal(err)
		}
		if want == "" {
			got, _ := canonicalPolicy(f.policy)
			if got != baseline {
				t.Fatal("baseline not restored")
			}
			return
		}
		var policy compiledPolicy
		if err := json.Unmarshal([]byte(f.policy), &policy); err != nil {
			t.Fatal(err)
		}
		g := policy.Grants[len(policy.Grants)-1]
		if len(g.Src) != 1 || len(g.Dst) != 1 || len(g.IP) != 1 || g.Src[0] != w.state.Receipts["1"].Tag || g.Dst[0] != w.state.Receipts["2"].Tag || g.IP[0] != want {
			t.Fatalf("unexpected grant: %+v", g)
		}
	}
	apply("tcp:2222")
	// A no-op generation must persist before subsequent deliveries or restarts.
	firstTime := snapshot.Generated
	snapshot.Generated = time.Now().UTC()
	apply("tcp:2222")
	var persisted workflowState
	if ok, err := w.store.read(&persisted); err != nil || !ok || persisted.InventoryGeneration != snapshot.Generated.Format(time.RFC3339Nano) {
		t.Fatal("no-op generation lost")
	}
	newer := snapshot.Generated
	snapshot.Generated = firstTime
	apply("")
	snapshot.Generated = newer
	apply("tcp:2222")
	revision := w.state.Revision
	apply("tcp:2222")
	if w.state.Revision != revision {
		t.Fatal("unnecessary policy update")
	}
	c.Rules[0].Ports = []string{"*"}
	apply("*")
	snapshot.Generated = time.Now().UTC()
	snapshot.Devices["device-A"] = []string{"floor-b"}
	apply("")
	snapshot.Generated = time.Now().UTC()
	snapshot.Devices["device-A"] = []string{"floor-a"}
	snapshot.Identities["device-A"] = digest("replacement")
	apply("")
	snapshot.Generated = time.Now().UTC()
	snapshot.Identities["device-A"] = external
	apply("*")
	valid := snapshot.Generated
	snapshot.Generated = valid.Add(-time.Second)
	apply("")
	snapshot.Generated = valid
	apply("*")
	snapshot.Devices["device-A"] = []string{"floor-b"}
	apply("")
	snapshot.Devices["device-A"] = []string{"floor-a"}
	w.state.Requests[0].Status = "revoked"
	if len(w.activeInventoryGrants(w.state.Plan)) != 0 {
		t.Fatal("cached grant bypassed company revocation")
	}
	apply("")
	w.state.Requests[0].Status = "approved"
	apply("")
	snapshot.Generated = time.Now().UTC()
	apply("*")
	if err := f.a.withdrawInventory(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hash, _ := canonicalPolicy(f.policy); hash != baseline {
		t.Fatal("offline withdrawal failed")
	}
	apply("*")
	snapshot.Generated = time.Now().Add(-time.Hour)
	apply("")
}

func TestOfflineInventoryWithdrawalUsesOnlyPinnedLedger(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	baseline, _ := canonicalPolicy(f.policy)
	var installed compiledPolicy
	if err := json.Unmarshal([]byte(f.policy), &installed); err != nil {
		t.Fatal(err)
	}
	g := compiledGrant{Src: []string{w.state.Receipts["1"].Tag}, Dst: []string{w.state.Receipts["2"].Tag}, IP: []string{"udp:1234"}}
	installed.Grants = append(installed.Grants, g)
	raw, _ := json.Marshal(installed)
	f.policy = string(raw)
	w.state.InventoryGrants = []compiledGrant{g}
	w.state.InventoryExpires = time.Now().Add(-time.Minute).Unix()
	w.state.PolicyHash, _ = canonicalPolicy(f.policy)
	if err := w.store.write(w.state); err != nil {
		t.Fatal(err)
	}
	w.store.close() // writer stopped; a different process must take the real ledger lock
	guard := &app{o: f.a.o, client: f.a.client}
	guard.o.workflowFile = "/missing/invalid/workflow.json"
	if err := guard.withdrawFromLedger(context.Background(), f.ledgerPath); err != nil {
		t.Fatal(err)
	}
	if got, _ := canonicalPolicy(f.policy); got != baseline {
		t.Fatal("offline recovery changed baseline")
	}
	var persisted workflowState
	if ok, err := w.store.read(&persisted); err != nil || !ok || len(persisted.InventoryGrants) != 0 || persisted.PolicyHash != baseline {
		t.Fatal("independent withdrawal lost durable state")
	}
}

func TestRestoredEmptyLedgerCannotAttestInstalledGrants(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	var policy compiledPolicy
	if err := json.Unmarshal([]byte(f.policy), &policy); err != nil {
		t.Fatal(err)
	}
	policy.Grants = append(policy.Grants, compiledGrant{Src: []string{w.state.Receipts["1"].Tag}, Dst: []string{w.state.Receipts["2"].Tag}, IP: []string{"*"}})
	raw, _ := json.Marshal(policy)
	f.policy = string(raw)
	verifier := &app{o: f.a.o, client: f.a.client}
	if err := verifier.verifyInventoryBaseline(context.Background(), f.ledgerPath); err == nil {
		t.Fatal("restored ledger concealed installed access")
	}
	w.store.close()
	_ = verifier.withdrawFromLedger(context.Background(), f.ledgerPath)
	if err := json.Unmarshal([]byte(f.policy), &policy); err != nil || len(policy.Grants) != 0 {
		t.Fatal("unverified installed access survived emergency withdrawal")
	}
}

func TestInventoryAccessConfigLoadCache(t *testing.T) {
	path := privateFilename(t, "inventory-cache.json")
	external := digest("cache-hw")
	c := &inventoryAccessConfig{
		Snapshot:      path,
		MaxAgeSeconds: 60,
	}

	now := time.Now().UTC().Truncate(time.Second)
	snap1 := inventorySnapshot{
		Version:    1,
		Generated:  now,
		Labels:     map[string]string{"floor-a": "Floor A"},
		Identities: map[string]string{"dev-1": external},
		Devices:    map[string][]string{"dev-1": {"floor-a"}},
	}
	b1, _ := json.Marshal(snap1)
	if err := os.WriteFile(path, b1, 0600); err != nil {
		t.Fatal(err)
	}

	// Initial load parses from disk; repeated loads on unchanged file hit cache.
	got1, err := c.load(now.Add(5 * time.Second))
	if err != nil {
		t.Fatalf("initial load failed: %v", err)
	}
	if c.cacheParses.Load() != 1 {
		t.Fatalf("expected 1 parse after initial load, got %d", c.cacheParses.Load())
	}
	got2, err := c.load(now.Add(10 * time.Second))
	if err != nil {
		t.Fatalf("cached load failed: %v", err)
	}
	if c.cacheParses.Load() != 1 {
		t.Fatalf("expected cache hit without reparse, got %d parses", c.cacheParses.Load())
	}
	if digest(got1) != digest(got2) {
		t.Fatal("cached snapshot digest mismatch")
	}

	// Expiration and future-timestamp checks still run on cache hits without reparsing.
	if _, err := c.load(now.Add(61 * time.Second)); err == nil {
		t.Fatal("expected expired cached snapshot to be rejected")
	}
	if _, err := c.load(now.Add(-time.Second)); err == nil {
		t.Fatal("expected future-dated cached snapshot to be rejected")
	}
	if c.cacheParses.Load() != 1 {
		t.Fatalf("expected expiration/future checks on cache hit without reparse, got %d parses", c.cacheParses.Load())
	}

	// Untrusted permissions must be rejected even when the file was previously cached.
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := c.load(now.Add(15 * time.Second)); err == nil {
		t.Fatal("expected untrusted cached file to be rejected")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.load(now.Add(15 * time.Second)); err != nil {
		t.Fatalf("expected restored trusted file to load, got: %v", err)
	}

	// Atomic replacement (new inode) invalidates cache and serves updated data.
	snap2 := inventorySnapshot{
		Version:    1,
		Generated:  now.Add(20 * time.Second),
		Labels:     map[string]string{"floor-b": "Floor B"},
		Identities: map[string]string{"dev-1": external},
		Devices:    map[string][]string{"dev-1": {"floor-b"}},
	}
	b2, _ := json.Marshal(snap2)
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, b2, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		t.Fatal(err)
	}
	got3, err := c.load(now.Add(25 * time.Second))
	if err != nil {
		t.Fatalf("load after atomic rename failed: %v", err)
	}
	if c.cacheParses.Load() != 2 {
		t.Fatalf("expected reparse after file update, got %d parses", c.cacheParses.Load())
	}
	if len(got3.Devices["dev-1"]) != 1 || got3.Devices["dev-1"][0] != "floor-b" || got3.Labels["floor-b"] != "Floor B" {
		t.Fatalf("expected updated snapshot data, got %+v", got3)
	}

	// Concurrent readers share cached snapshot safely without data races or redundant parses.
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			for range 20 {
				s, loadErr := c.load(now.Add(25 * time.Second))
				if loadErr != nil {
					errs <- loadErr
					return
				}
				if s.Labels["floor-b"] != "Floor B" || len(s.Devices["dev-1"]) != 1 {
					errs <- os.ErrInvalid
					return
				}
			}
			errs <- nil
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent cached load failed: %v", err)
		}
	}
	if c.cacheParses.Load() != 2 {
		t.Fatalf("expected concurrent cache hits without reparsing, got %d parses", c.cacheParses.Load())
	}
}

func TestInventoryPolicyProposeApproveAndSync(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	snapPath := privateFilename(t, "inventory-console.json")
	externalFP := digest("kiosk-17-hw")
	seed := &inventoryAccessConfig{
		Snapshot:      snapPath,
		MaxAgeSeconds: 900,
		Groups:        map[string][]string{"seedgroup": {"subject-1"}},
		Bindings:      map[string]inventoryBinding{},
		Rules:         []inventoryAccessRule{},
	}
	if err := seed.validate(); err != nil {
		t.Fatal(err)
	}
	w.inventoryAccess = seed

	snap := inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Labels:     map[string]string{"folder:west": "West office"},
		Identities: map[string]string{"kiosk-17": externalFP},
		Devices:    map[string][]string{"kiosk-17": {"folder:west"}},
	}
	writeSnap := func(s inventorySnapshot) {
		t.Helper()
		b, _ := json.Marshal(s)
		if err := os.WriteFile(snapPath, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeSnap(snap)

	// Before any console proposal, GET /api/workflow falls back to workflow.json seed values.
	getWorkflow := func() (workflowView, string) {
		t.Helper()
		res := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
		if res.Code != 200 {
			t.Fatalf("GET /api/workflow failed: %d %s", res.Code, res.Body.String())
		}
		var v workflowView
		if err := json.Unmarshal(res.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v, res.Body.String()
	}

	view, rawJSON := getWorkflow()
	if view.InventoryStatus == nil || !view.InventoryStatus.Configured || view.InventoryStatus.Source != "config" {
		t.Fatalf("expected config source, got %+v", view.InventoryStatus)
	}
	if len(view.InventoryGroups["seedgroup"]) != 1 || view.InventoryGroups["seedgroup"][0] != "subject-1" {
		t.Fatalf("expected seedgroup fallback, got %+v", view.InventoryGroups)
	}
	// Ensure raw machine keys are never exposed.
	if bytes.Contains([]byte(rawJSON), []byte("mkey:")) {
		t.Fatal("raw machine key leaked in /api/workflow response")
	}

	// Propose a new group, device binding, and tag rule via /api/workflow/inventory-propose.
	proposed := inventoryPolicy{
		Groups: map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-17": {
				Node:                "2",
				Fingerprint:         w.state.Receipts["2"].Fingerprint,
				ExternalFingerprint: externalFP,
			},
		},
		Rules: []inventoryAccessRule{
			{Group: "support", Tag: "folder:west", Ports: []string{"tcp:443", "tcp:22"}},
		},
	}
	proposeBody, _ := json.Marshal(map[string]any{
		"revision":         view.Revision,
		"inventory":        view.Inventory,
		"inventory_policy": proposed,
		"comment":          "Grant support team SSH and HTTPS to West office",
	})
	res := call(f.a, "POST", "/api/workflow/inventory-propose", string(proposeBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 200 {
		t.Fatalf("inventory-propose failed: %d %s", res.Code, res.Body.String())
	}
	var propResp struct {
		OK         bool   `json:"ok"`
		ProposalID string `json:"proposal_id"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &propResp); err != nil || propResp.ProposalID == "" {
		t.Fatalf("unexpected propose response: %s", res.Body.String())
	}

	// Approve the proposal without restarting; active session f.cookie stays valid.
	approveBody, _ := json.Marshal(map[string]string{"id": propResp.ProposalID})
	res = call(f.a, "POST", "/api/workflow/approve", string(approveBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 200 {
		t.Fatalf("approve inventory proposal failed: %d %s", res.Code, res.Body.String())
	}

	// Verify Headscale policy immediately contains the derived grant.
	var livePolicy compiledPolicy
	if err := json.Unmarshal([]byte(f.policy), &livePolicy); err != nil {
		t.Fatal(err)
	}
	lastGrant := livePolicy.Grants[len(livePolicy.Grants)-1]
	if len(lastGrant.Src) != 1 || lastGrant.Src[0] != w.state.Receipts["1"].Tag ||
		len(lastGrant.Dst) != 1 || lastGrant.Dst[0] != w.state.Receipts["2"].Tag ||
		len(lastGrant.IP) != 2 || lastGrant.IP[0] != "tcp:22" || lastGrant.IP[1] != "tcp:443" {
		t.Fatalf("unexpected derived grant after approve: %+v", lastGrant)
	}

	// Verify approvals.json persisted inventory_policy and GET /api/workflow reports ledger source.
	var persisted workflowState
	if ok, err := w.store.read(&persisted); err != nil || !ok || persisted.InventoryPolicy == nil || len(persisted.InventoryPolicy.Rules) != 1 {
		t.Fatalf("expected persisted inventory_policy in approvals.json, got %+v", persisted.InventoryPolicy)
	}
	view, _ = getWorkflow()
	if view.InventoryStatus.Source != "ledger" || !view.InventoryStatus.GuardReady || view.InventoryStatus.ExpiresAt == "" {
		t.Fatalf("unexpected inventory status after approve: %+v", view.InventoryStatus)
	}
	if len(view.InventoryBindings) != 1 || view.InventoryBindings[0].Status != "matched" {
		t.Fatalf("expected matched binding diagnostic, got %+v", view.InventoryBindings)
	}

	// Verify /api/workflow/inventory-sync works after snapshot update.
	time.Sleep(2 * time.Millisecond)
	snap.Generated = time.Now().UTC()
	snap.Devices["kiosk-17"] = []string{"folder:east"}
	writeSnap(snap)
	res = call(f.a, "POST", "/api/workflow/inventory-sync", `{}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 200 {
		t.Fatalf("inventory-sync failed: %d %s", res.Code, res.Body.String())
	}
	if len(w.state.InventoryGrants) != 0 {
		t.Fatalf("expected grants withdrawn after tag change and sync, got %+v", w.state.InventoryGrants)
	}
	if w.inventoryLastError != nil {
		t.Fatalf("expected no inventory error after valid sync, got %+v", w.inventoryLastError)
	}
}

func TestInventoryPolicyValidationAndDiagnostics(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	snapPath := privateFilename(t, "inventory-diag.json")
	externalFP := digest("device-diag-hw")
	w.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      snapPath,
		MaxAgeSeconds: 300,
		Groups:        map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "2", Fingerprint: w.state.Receipts["2"].Fingerprint, ExternalFingerprint: externalFP},
		},
		Rules: []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}}},
	}
	snap := inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Identities: map[string]string{"kiosk-1": externalFP},
		Devices:    map[string][]string{"kiosk-1": {"folder:west"}},
	}
	writeSnap := func(s inventorySnapshot) {
		b, _ := json.Marshal(s)
		if err := os.WriteFile(snapPath, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeSnap(snap)

	res := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	var view workflowView
	_ = json.Unmarshal(res.Body.Bytes(), &view)

	postPropose := func(p inventoryPolicy, rev uint64, inv string) int {
		body, _ := json.Marshal(map[string]any{
			"revision":         rev,
			"inventory":        inv,
			"inventory_policy": p,
			"comment":          "test",
		})
		r := call(f.a, "POST", "/api/workflow/inventory-propose", string(body), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
		return r.Code
	}

	// 1. Reject unverified Google subject
	if code := postPropose(inventoryPolicy{
		Groups: map[string][]string{"support": {"unverified-subject"}},
	}, view.Revision, view.Inventory); code != 409 {
		t.Fatalf("expected 409 for unverified subject, got %d", code)
	}

	// 2. Reject mismatched node receipt fingerprint
	if code := postPropose(inventoryPolicy{
		Groups: map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "2", Fingerprint: digest("wrong-node"), ExternalFingerprint: externalFP},
		},
	}, view.Revision, view.Inventory); code != 409 {
		t.Fatalf("expected 409 for mismatched node fingerprint, got %d", code)
	}

	// 3. Reject mismatched live snapshot external fingerprint
	if code := postPropose(inventoryPolicy{
		Groups: map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "2", Fingerprint: w.state.Receipts["2"].Fingerprint, ExternalFingerprint: digest("wrong-ext")},
		},
	}, view.Revision, view.Inventory); code != 409 {
		t.Fatalf("expected 409 for mismatched external fingerprint, got %d", code)
	}

	// 4. Reject rule with undefined group or invalid port
	if code := postPropose(inventoryPolicy{
		Groups: map[string][]string{"support": {"subject-1"}},
		Rules:  []inventoryAccessRule{{Group: "missing", Tag: "folder:west", Ports: []string{"tcp:22"}}},
	}, view.Revision, view.Inventory); code != 409 {
		t.Fatalf("expected 409 for undefined group, got %d", code)
	}
	if code := postPropose(inventoryPolicy{
		Groups: map[string][]string{"support": {"subject-1"}},
		Rules:  []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"*", "tcp:22"}}},
	}, view.Revision, view.Inventory); code != 409 {
		t.Fatalf("expected 409 for wildcard mixed with port, got %d", code)
	}

	// 5. Reject stale revision
	if code := postPropose(inventoryPolicy{
		Groups: map[string][]string{"support": {"subject-1"}},
	}, view.Revision+1, view.Inventory); code != 409 {
		t.Fatalf("expected 409 for stale revision, got %d", code)
	}

	// 6. Diagnostics: external fingerprint mismatch
	snap.Identities["kiosk-1"] = digest("rotated-hardware")
	writeSnap(snap)
	res = call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	_ = json.Unmarshal(res.Body.Bytes(), &view)
	if len(view.InventoryBindings) != 1 || view.InventoryBindings[0].Status != "external_mismatch" {
		t.Fatalf("expected external_mismatch diagnostic, got %+v", view.InventoryBindings)
	}

	// 7. Diagnostics: expired snapshot
	snap.Generated = time.Now().UTC().Add(-time.Hour)
	writeSnap(snap)
	res = call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	_ = json.Unmarshal(res.Body.Bytes(), &view)
	if view.InventoryStatus.LastError == nil || view.InventoryStatus.LastError.Category != "expired" {
		t.Fatalf("expected expired error category, got %+v", view.InventoryStatus.LastError)
	}

	// 8. Diagnostics: missing guard heartbeat
	_ = os.Remove(w.guardHeartbeat)
	snap.Generated = time.Now().UTC()
	snap.Identities["kiosk-1"] = externalFP
	writeSnap(snap)
	res = call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	_ = json.Unmarshal(res.Body.Bytes(), &view)
	if view.InventoryStatus.GuardReady || view.InventoryStatus.LastError == nil || view.InventoryStatus.LastError.Category != "guard_unready" {
		t.Fatalf("expected guard_unready diagnostic, got %+v", view.InventoryStatus)
	}
}

func TestInventoryPolicyLedgerCapacityLimit(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	snapPath := privateFilename(t, "inventory-cap.json")
	w.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      snapPath,
		MaxAgeSeconds: 300,
	}
	b, _ := json.Marshal(inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Identities: map[string]string{},
		Devices:    map[string][]string{},
	})
	if err := os.WriteFile(snapPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	// Fill existing audit entries close to the 2 MiB ledger cap so an inventory proposal exceeds maxResponse-4096.
	bigDetail := string(bytes.Repeat([]byte("x"), 4000))
	w.mu.Lock()
	for len(w.state.Audit) < 510 {
		w.state.Audit = append(w.state.Audit, workflowAudit{At: time.Now().UTC().Format(time.RFC3339), Actor: "test", Action: "pad", Detail: bigDetail})
	}
	w.mu.Unlock()

	res := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	var view workflowView
	_ = json.Unmarshal(res.Body.Bytes(), &view)

	body, _ := json.Marshal(map[string]any{
		"revision":  view.Revision,
		"inventory": view.Inventory,
		"inventory_policy": inventoryPolicy{
			Groups: map[string][]string{"support": {"subject-1"}},
			Rules:  []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}}},
		},
		"comment": "capacity test",
	})
	res = call(f.a, "POST", "/api/workflow/inventory-propose", string(body), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 409 {
		t.Fatalf("expected 409 when exceeding ledger capacity, got %d %s", res.Code, res.Body.String())
	}
}

func TestInventorySyncTransientPutPolicyDegradesWithoutBlockingOrMutatingState(t *testing.T) {
	f := newApprovalFixture(t)
	var failPolicyPut bool
	var mu sync.Mutex
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fp := failPolicyPut
		mu.Unlock()
		if fp && r.Method == "PUT" && r.URL.Path == "/api/v1/policy" {
			w.WriteHeader(503)
			return
		}
		f.serve(w, r)
	}))
	t.Cleanup(proxy.Close)
	f.a.o.upstream = proxy.URL

	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	snapPath := privateFilename(t, "inventory-degrade.json")
	externalFP := digest("kiosk-degrade-hw")
	w.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      snapPath,
		MaxAgeSeconds: 600,
		Groups:        map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "2", Fingerprint: w.state.Receipts["2"].Fingerprint, ExternalFingerprint: externalFP},
		},
		Rules: []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}}},
	}
	b, _ := json.Marshal(inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Identities: map[string]string{"kiosk-1": externalFP},
		Devices:    map[string][]string{"kiosk-1": {"folder:west"}},
	})
	if err := os.WriteFile(snapPath, b, 0600); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	failPolicyPut = true
	mu.Unlock()
	res := call(f.a, "POST", "/api/workflow/inventory-sync", `{}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 409 {
		t.Fatalf("expected 409 on transient putPolicy error, got %d %s", res.Code, res.Body.String())
	}
	if w.state.Blocked != "" {
		t.Fatalf("transient putPolicy error must not block workflow, got blocked=%q", w.state.Blocked)
	}
	if !w.state.WritesPaused || w.state.Degraded == "" {
		t.Fatalf("expected degraded/writes_paused on transient putPolicy error, got degraded=%q paused=%v", w.state.Degraded, w.state.WritesPaused)
	}
	if len(w.state.InventoryGrants) != 0 || w.state.InventoryGeneration != "" || w.state.InventoryDigest != "" || w.state.InventoryExpires != 0 {
		t.Fatalf("expected inventory state uncommitted after failed putPolicy, got grants=%d gen=%q digest=%q exp=%d",
			len(w.state.InventoryGrants), w.state.InventoryGeneration, w.state.InventoryDigest, w.state.InventoryExpires)
	}

	// Once Headscale recovers, reconcileWorkflow converges cleanly.
	mu.Lock()
	failPolicyPut = false
	mu.Unlock()
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("expected recovery reconcile to succeed: %v", err)
	}
	if w.state.Degraded != "" || w.state.WritesPaused || len(w.state.InventoryGrants) != 1 {
		t.Fatalf("expected converged inventory grants after recovery, got degraded=%q paused=%v grants=%d",
			w.state.Degraded, w.state.WritesPaused, len(w.state.InventoryGrants))
	}
}

func TestInventoryApproveVerifiesLiveSnapshotAndStagesAtomically(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	snapPath := privateFilename(t, "inventory-approve-check.json")
	externalFP := digest("kiosk-approve-hw")
	w.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      snapPath,
		MaxAgeSeconds: 600,
	}
	snap := inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Identities: map[string]string{"kiosk-1": externalFP},
		Devices:    map[string][]string{"kiosk-1": {"folder:west"}},
	}
	writeSnap := func(s inventorySnapshot) {
		t.Helper()
		b, _ := json.Marshal(s)
		if err := os.WriteFile(snapPath, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeSnap(snap)

	res := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	var view workflowView
	_ = json.Unmarshal(res.Body.Bytes(), &view)

	proposed := inventoryPolicy{
		Groups: map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "2", Fingerprint: w.state.Receipts["2"].Fingerprint, ExternalFingerprint: externalFP},
		},
		Rules: []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}}},
	}
	proposeBody, _ := json.Marshal(map[string]any{
		"revision":         view.Revision,
		"inventory":        view.Inventory,
		"inventory_policy": proposed,
		"comment":          "approve check",
	})
	res = call(f.a, "POST", "/api/workflow/inventory-propose", string(proposeBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 200 {
		t.Fatalf("inventory-propose failed: %d %s", res.Code, res.Body.String())
	}
	var propResp struct {
		ProposalID string `json:"proposal_id"`
	}
	_ = json.Unmarshal(res.Body.Bytes(), &propResp)

	// 1. Mutate snapshot identity between propose and approve -> approve must reject with 409.
	snap.Identities["kiosk-1"] = digest("rotated-before-approve")
	writeSnap(snap)
	revBefore := w.state.Revision
	approveBody, _ := json.Marshal(map[string]string{"id": propResp.ProposalID})
	res = call(f.a, "POST", "/api/workflow/approve", string(approveBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 409 {
		t.Fatalf("expected 409 when snapshot identity changed before approve, got %d %s", res.Code, res.Body.String())
	}
	if w.state.InventoryPolicy != nil || w.state.Revision != revBefore {
		t.Fatalf("expected state unchanged after rejected approve, got policy=%+v rev=%d", w.state.InventoryPolicy, w.state.Revision)
	}

	// 2. Restore snapshot, make ledger directory read-only so w.store.write fails -> in-memory state must remain untouched.
	snap.Identities["kiosk-1"] = externalFP
	writeSnap(snap)
	ledgerDir := filepath.Dir(w.store.path)
	if err := os.Chmod(ledgerDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ledgerDir, 0700) })

	res = call(f.a, "POST", "/api/workflow/approve", string(approveBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 409 {
		t.Fatalf("expected 409 when store.write fails during approve, got %d %s", res.Code, res.Body.String())
	}
	if w.state.InventoryPolicy != nil || w.state.Revision != revBefore || w.state.Blocked != "" {
		t.Fatalf("store.write failure mutated in-memory state: policy=%+v rev=%d (want %d) blocked=%q",
			w.state.InventoryPolicy, w.state.Revision, revBefore, w.state.Blocked)
	}
	for _, p := range w.state.Proposals {
		if p.ID == propResp.ProposalID && p.Status != "pending" {
			t.Fatalf("expected proposal to remain pending after store.write failure, got %q", p.Status)
		}
	}
}

func TestBuildInventoryViewClearsResolvedErrorsAndExcludesExpiredReceiptTags(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	snapPath := privateFilename(t, "inventory-recovery-view.json")
	externalFP := digest("kiosk-recovery-hw")
	w.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      snapPath,
		MaxAgeSeconds: 600,
		Groups:        map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "2", Fingerprint: w.state.Receipts["2"].Fingerprint, ExternalFingerprint: externalFP},
		},
		Rules: []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}}},
	}
	b, _ := json.Marshal(inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Identities: map[string]string{"kiosk-1": externalFP},
		Devices:    map[string][]string{"kiosk-1": {"folder:west"}},
	})
	if err := os.WriteFile(snapPath, b, 0600); err != nil {
		t.Fatal(err)
	}

	// Simulate stale guard_unready and expired errors recorded by a prior reconciler cycle
	// while live guard heartbeat and snapshot are now healthy.
	for _, cat := range []string{"guard_unready", "expired"} {
		w.mu.Lock()
		w.inventoryLastError = &inventoryError{Category: cat, Message: "stale " + cat}
		w.mu.Unlock()
		res := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
		if res.Code != 200 {
			t.Fatalf("GET /api/workflow failed: %d", res.Code)
		}
		var view workflowView
		_ = json.Unmarshal(res.Body.Bytes(), &view)
		if !view.InventoryStatus.GuardReady || view.InventoryStatus.LastError != nil {
			t.Fatalf("expected resolved %s error ignored when fresh reads pass, got %+v", cat, view.InventoryStatus)
		}
	}

	// Non-guard/snapshot errors (e.g. capacity) should still surface.
	w.mu.Lock()
	w.inventoryLastError = &inventoryError{Category: "capacity", Message: "Inventory grants exceed approval ledger capacity"}
	w.mu.Unlock()
	res := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	var view workflowView
	_ = json.Unmarshal(res.Body.Bytes(), &view)
	if view.InventoryStatus.LastError == nil || view.InventoryStatus.LastError.Category != "capacity" {
		t.Fatalf("expected capacity error to remain visible, got %+v", view.InventoryStatus.LastError)
	}

	// Expire node 2's approval receipt: inventory_tags["2"] must be omitted consistently with inventoryGrantsFor.
	w.mu.Lock()
	r2 := w.state.Receipts["2"]
	r2.Expiry = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	w.state.Receipts["2"] = r2
	w.mu.Unlock()
	res = call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	view = workflowView{}
	_ = json.Unmarshal(res.Body.Bytes(), &view)
	if len(view.InventoryTags["2"]) != 0 {
		t.Fatalf("expected expired receipt node to have no inventory_tags, got %+v", view.InventoryTags["2"])
	}
}

func TestInventoryProposeStoreWriteFailureLeavesStateUnchanged(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	snapPath := privateFilename(t, "inventory-propose-fail.json")
	externalFP := digest("kiosk-propose-fail")
	w.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      snapPath,
		MaxAgeSeconds: 600,
	}
	b, _ := json.Marshal(inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Identities: map[string]string{"kiosk-1": externalFP},
		Devices:    map[string][]string{"kiosk-1": {"folder:west"}},
	})
	if err := os.WriteFile(snapPath, b, 0600); err != nil {
		t.Fatal(err)
	}

	// Seed 128 completed proposals so pruning would also run during propose.
	w.mu.Lock()
	for len(w.state.Proposals) < 128 {
		w.state.Proposals = append(w.state.Proposals, accessProposal{
			ID:     "done-" + digest(len(w.state.Proposals))[:8],
			Status: "approved",
		})
	}
	proposalsBefore := len(w.state.Proposals)
	auditBefore := len(w.state.Audit)
	w.mu.Unlock()

	res := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	if res.Code != 200 {
		t.Fatalf("GET /api/workflow failed: %d", res.Code)
	}
	var view workflowView
	_ = json.Unmarshal(res.Body.Bytes(), &view)

	ledgerDir := filepath.Dir(w.store.path)
	if err := os.Chmod(ledgerDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ledgerDir, 0700) })

	proposeBody, _ := json.Marshal(map[string]any{
		"revision":  view.Revision,
		"inventory": view.Inventory,
		"inventory_policy": inventoryPolicy{
			Groups: map[string][]string{"support": {"subject-1"}},
			Bindings: map[string]inventoryBinding{
				"kiosk-1": {Node: "2", Fingerprint: w.state.Receipts["2"].Fingerprint, ExternalFingerprint: externalFP},
			},
			Rules: []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}}},
		},
		"comment": "should fail write",
	})
	res = call(f.a, "POST", "/api/workflow/inventory-propose", string(proposeBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 409 {
		t.Fatalf("expected 409 when store.write fails during inventory-propose, got %d %s", res.Code, res.Body.String())
	}

	w.mu.RLock()
	defer w.mu.RUnlock()
	if len(w.state.Proposals) != proposalsBefore {
		t.Fatalf("expected proposals count unchanged (%d), got %d", proposalsBefore, len(w.state.Proposals))
	}
	if len(w.state.Audit) != auditBefore {
		t.Fatalf("expected audit count unchanged (%d), got %d", auditBefore, len(w.state.Audit))
	}
}

func TestInventoryOutageAllowsRemovalsButRejectsNewBindings(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{
		approvedCompanyRequest("alice@example.com", "subject-1", nil),
		approvedCompanyRequest("bob@example.com", "subject-2", nil),
	}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	snapPath := privateFilename(t, "inventory-outage.json")
	fp1 := digest("kiosk-outage-1")
	fp2 := digest("kiosk-outage-2")
	fp3 := digest("kiosk-outage-3")
	w.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      snapPath,
		MaxAgeSeconds: 600,
		Groups:        map[string][]string{"support": {"subject-1", "subject-2"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "1", Fingerprint: w.state.Receipts["1"].Fingerprint, ExternalFingerprint: fp1},
			"kiosk-2": {Node: "2", Fingerprint: w.state.Receipts["2"].Fingerprint, ExternalFingerprint: fp2},
		},
		Rules: []inventoryAccessRule{
			{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}},
			{Group: "support", Tag: "folder:east", Ports: []string{"tcp:443"}},
		},
	}

	// Write an expired snapshot to simulate an exporter outage.
	expiredSnap, _ := json.Marshal(inventorySnapshot{
		Version:    1,
		Generated:  time.Now().Add(-20 * time.Minute).UTC(),
		Identities: map[string]string{"kiosk-1": fp1, "kiosk-2": fp2, "kiosk-3": fp3},
		Devices:    map[string][]string{"kiosk-1": {"folder:west"}, "kiosk-2": {"folder:east"}, "kiosk-3": {"folder:west"}},
	})
	if err := os.WriteFile(snapPath, expiredSnap, 0600); err != nil {
		t.Fatal(err)
	}

	getView := func() workflowView {
		t.Helper()
		res := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
		if res.Code != 200 {
			t.Fatalf("GET /api/workflow failed: %d", res.Code)
		}
		var v workflowView
		_ = json.Unmarshal(res.Body.Bytes(), &v)
		return v
	}

	// 1. Removing a rule, removing a group member, and unbinding kiosk-2 while keeping kiosk-1 unchanged must succeed.
	view := getView()
	reduced := inventoryPolicy{
		Groups: map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "1", Fingerprint: w.state.Receipts["1"].Fingerprint, ExternalFingerprint: fp1},
		},
		Rules: []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}}},
	}
	proposeBody, _ := json.Marshal(map[string]any{
		"revision":         view.Revision,
		"inventory":        view.Inventory,
		"inventory_policy": reduced,
		"comment":          "emergency removal during outage",
	})
	res := call(f.a, "POST", "/api/workflow/inventory-propose", string(proposeBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 200 {
		t.Fatalf("expected emergency removal propose to succeed during expired snapshot, got %d %s", res.Code, res.Body.String())
	}
	var propResp struct {
		ProposalID string `json:"proposal_id"`
	}
	_ = json.Unmarshal(res.Body.Bytes(), &propResp)
	approveBody, _ := json.Marshal(map[string]string{"id": propResp.ProposalID})
	res = call(f.a, "POST", "/api/workflow/approve", string(approveBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 200 {
		t.Fatalf("expected emergency removal approve to succeed during expired snapshot, got %d %s", res.Code, res.Body.String())
	}
	if w.state.InventoryPolicy == nil || len(w.state.InventoryPolicy.Bindings) != 1 || len(w.state.InventoryPolicy.Rules) != 1 || len(w.state.InventoryPolicy.Groups["support"]) != 1 {
		t.Fatalf("expected reduced inventory policy persisted, got %+v", w.state.InventoryPolicy)
	}

	// 2. Adding a new binding while the snapshot is expired must be rejected.
	view = getView()
	withNewBinding := inventoryPolicy{
		Groups: map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "1", Fingerprint: w.state.Receipts["1"].Fingerprint, ExternalFingerprint: fp1},
			"kiosk-3": {Node: "2", Fingerprint: w.state.Receipts["2"].Fingerprint, ExternalFingerprint: fp3},
		},
		Rules: []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}}},
	}
	proposeBody, _ = json.Marshal(map[string]any{
		"revision":         view.Revision,
		"inventory":        view.Inventory,
		"inventory_policy": withNewBinding,
		"comment":          "add binding during outage",
	})
	res = call(f.a, "POST", "/api/workflow/inventory-propose", string(proposeBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 409 {
		t.Fatalf("expected 409 when adding a new binding during expired snapshot, got %d %s", res.Code, res.Body.String())
	}
}

func TestInventoryRollbackAndConflictRejectNewBindings(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	snapPath := privateFilename(t, "inventory-rollback-conflict.json")
	fp1 := digest("kiosk-rc-1")
	w.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      snapPath,
		MaxAgeSeconds: 600,
	}
	writeSnap := func(s inventorySnapshot) {
		t.Helper()
		b, _ := json.Marshal(s)
		if err := os.WriteFile(snapPath, b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	acceptedTime := time.Now().Add(-2 * time.Minute).UTC().Truncate(time.Second)
	acceptedSnap := inventorySnapshot{
		Version:    1,
		Generated:  acceptedTime,
		Identities: map[string]string{"kiosk-existing": digest("existing")},
		Devices:    map[string][]string{"kiosk-existing": {"folder:west"}},
	}
	w.mu.Lock()
	w.state.InventoryGeneration = acceptedTime.Format(time.RFC3339Nano)
	w.state.InventoryDigest = digest(acceptedSnap)
	w.mu.Unlock()

	res := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	var view workflowView
	_ = json.Unmarshal(res.Body.Bytes(), &view)

	newPolicy := inventoryPolicy{
		Groups: map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "2", Fingerprint: w.state.Receipts["2"].Fingerprint, ExternalFingerprint: fp1},
		},
		Rules: []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}}},
	}
	proposeBody, _ := json.Marshal(map[string]any{
		"revision":         view.Revision,
		"inventory":        view.Inventory,
		"inventory_policy": newPolicy,
		"comment":          "new binding",
	})

	// 1. Rolled-back snapshot (older than accepted generation) must reject new binding on propose.
	rolledBack := inventorySnapshot{
		Version:    1,
		Generated:  acceptedTime.Add(-30 * time.Second),
		Identities: map[string]string{"kiosk-1": fp1},
		Devices:    map[string][]string{"kiosk-1": {"folder:west"}},
	}
	writeSnap(rolledBack)
	res = call(f.a, "POST", "/api/workflow/inventory-propose", string(proposeBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 409 {
		t.Fatalf("expected 409 for rolled-back snapshot during propose, got %d %s", res.Code, res.Body.String())
	}

	// 2. Conflicting snapshot (same generation timestamp, different digest) must reject new binding on propose.
	conflicting := inventorySnapshot{
		Version:    1,
		Generated:  acceptedTime,
		Identities: map[string]string{"kiosk-1": fp1},
		Devices:    map[string][]string{"kiosk-1": {"folder:west"}},
	}
	writeSnap(conflicting)
	res = call(f.a, "POST", "/api/workflow/inventory-propose", string(proposeBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 409 {
		t.Fatalf("expected 409 for conflicting snapshot during propose, got %d %s", res.Code, res.Body.String())
	}

	// 3. Propose succeeds against a valid newer snapshot, then approve rejects if snapshot rolls back or conflicts.
	newer := inventorySnapshot{
		Version:    1,
		Generated:  acceptedTime.Add(30 * time.Second),
		Identities: map[string]string{"kiosk-1": fp1},
		Devices:    map[string][]string{"kiosk-1": {"folder:west"}},
	}
	writeSnap(newer)
	res = call(f.a, "POST", "/api/workflow/inventory-propose", string(proposeBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 200 {
		t.Fatalf("expected propose to succeed against newer snapshot, got %d %s", res.Code, res.Body.String())
	}
	var propResp struct {
		ProposalID string `json:"proposal_id"`
	}
	_ = json.Unmarshal(res.Body.Bytes(), &propResp)
	approveBody, _ := json.Marshal(map[string]string{"id": propResp.ProposalID})

	writeSnap(rolledBack)
	res = call(f.a, "POST", "/api/workflow/approve", string(approveBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 409 {
		t.Fatalf("expected 409 for rolled-back snapshot during approve, got %d %s", res.Code, res.Body.String())
	}

	writeSnap(conflicting)
	res = call(f.a, "POST", "/api/workflow/approve", string(approveBody), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if res.Code != 409 {
		t.Fatalf("expected 409 for conflicting snapshot during approve, got %d %s", res.Code, res.Body.String())
	}
}

func TestBuildInventoryViewReportsQuarantinedBoundNode(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	snapPath := privateFilename(t, "inventory-quarantined.json")
	externalFP := digest("kiosk-quarantined-hw")
	w.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      snapPath,
		MaxAgeSeconds: 600,
		Groups:        map[string][]string{"support": {"subject-1"}},
		Bindings: map[string]inventoryBinding{
			"kiosk-1": {Node: "2", Fingerprint: w.state.Receipts["2"].Fingerprint, ExternalFingerprint: externalFP},
		},
		Rules: []inventoryAccessRule{{Group: "support", Tag: "folder:west", Ports: []string{"tcp:22"}}},
	}
	b, _ := json.Marshal(inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Identities: map[string]string{"kiosk-1": externalFP},
		Devices:    map[string][]string{"kiosk-1": {"folder:west"}},
	})
	if err := os.WriteFile(snapPath, b, 0600); err != nil {
		t.Fatal(err)
	}

	w.mu.Lock()
	if w.state.Quarantined == nil {
		w.state.Quarantined = map[string]quarantinedDevice{}
	}
	w.state.Quarantined["2"] = quarantinedDevice{
		ID:     "2",
		Reason: "suspected compromise",
		Since:  time.Now().UTC().Format(time.RFC3339),
	}
	w.mu.Unlock()

	res := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
	if res.Code != 200 {
		t.Fatalf("GET /api/workflow failed: %d %s", res.Code, res.Body.String())
	}
	var view workflowView
	_ = json.Unmarshal(res.Body.Bytes(), &view)
	if len(view.InventoryBindings) != 1 {
		t.Fatalf("expected 1 binding view, got %d", len(view.InventoryBindings))
	}
	bv := view.InventoryBindings[0]
	if bv.Status != "node_quarantined" {
		t.Fatalf("expected binding status node_quarantined, got %q (detail=%q)", bv.Status, bv.Detail)
	}
	if bv.Detail != "Bound node is currently quarantined" {
		t.Fatalf("unexpected detail for quarantined node: %q", bv.Detail)
	}
	if len(view.InventoryTags["2"]) != 0 {
		t.Fatalf("expected quarantined node to have no inventory_tags, got %+v", view.InventoryTags["2"])
	}
}
