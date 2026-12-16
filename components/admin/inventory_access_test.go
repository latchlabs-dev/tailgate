package main

import (
	"context"
	"encoding/json"
	"os"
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
