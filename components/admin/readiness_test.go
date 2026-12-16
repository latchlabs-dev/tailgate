package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func deviceByID(t *testing.T, v *workflowView, id string) pendingDevice {
	t.Helper()
	for _, d := range v.Devices {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("device %s not found in workflowView", id)
	return pendingDevice{}
}

func TestReadinessNewlyEnrolledOIDCDevice(t *testing.T) {
	f := newApprovalFixture(t)

	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot: %v", err)
	}
	d := deviceByID(t, v, "1")
	if d.Readiness == nil {
		t.Fatalf("expected Readiness to be populated")
	}
	if !d.Readiness.Enrolled {
		t.Errorf("expected enrolled=true, got false")
	}
	if d.Readiness.Approved {
		t.Errorf("expected approved=false, got true")
	}
	if d.Readiness.ActiveTag {
		t.Errorf("expected active_tag=false, got true")
	}
	if d.Readiness.GrantCount != 0 {
		t.Errorf("expected grant_count=0, got %d", d.Readiness.GrantCount)
	}
	if !strings.Contains(strings.ToLower(d.Readiness.Summary), "approval") {
		t.Errorf("expected clear waiting-for-approval summary, got %q", d.Readiness.Summary)
	}
}

func TestReadinessApprovedDeviceWithZeroGrants(t *testing.T) {
	f := newApprovalFixture(t)

	plan := accessPlan{
		Devices: []string{"1"},
		Teams:   []accessTeam{},
		Grants:  []accessGrant{},
	}
	propID := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatalf("approve failed: %s", r.Body.String())
	}

	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot: %v", err)
	}
	d := deviceByID(t, v, "1")
	if d.Readiness == nil {
		t.Fatalf("expected Readiness to be populated")
	}
	if !d.Readiness.Enrolled || !d.Readiness.Approved || !d.Readiness.ActiveTag {
		t.Errorf("expected enrolled=true, approved=true, active_tag=true, got %+v", d.Readiness)
	}
	if d.Readiness.GrantCount != 0 {
		t.Errorf("expected grant_count=0, got %d", d.Readiness.GrantCount)
	}
	if !strings.Contains(d.Readiness.Summary, "0 service grants") {
		t.Errorf("expected '0 service grants' summary, got %q", d.Readiness.Summary)
	}
}

func TestReadinessActiveDeviceWithMultipleGrantSources(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t) // approves devices 1 & 2 with 1 base Grant (team eng -> dst 2, tcp:443)

	// Add an explicit DeviceGrant (1 -> 2 on tcp:22) so we have:
	// 1) Base Grant (eng -> 2, tcp:443)
	// 2) DeviceGrant (1 -> 2, tcp:22)
	plan := copyPlan(f.a.workflow.state.Plan)
	plan.DeviceGrants = []deviceServiceGrant{
		{Destination: "2", Port: "tcp:22", Devices: []string{"1"}},
	}
	propID := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": propID}); r.Code != 200 {
		t.Fatalf("approve with device grant failed: %s", r.Body.String())
	}

	// Add an active SSH pin (1 -> 2, user "ops") and an active InventoryGrant (1 -> 2).
	w := f.a.workflow
	w.mu.Lock()
	r1 := w.state.Receipts["1"]
	r2 := w.state.Receipts["2"]
	w.sshAccess = []sshAccessPin{
		{
			Source:                 "1",
			Destination:            "2",
			SourceFingerprint:      r1.Fingerprint,
			DestinationFingerprint: r2.Fingerprint,
			User:                   "ops",
			Action:                 "accept",
		},
	}
	// Configure an approved company request for Alice so activeInventoryGrantsFor accepts r1 as a source.
	w.state.Requests = append(w.state.Requests, companyRequest{
		ID:         strings.Repeat("a", 43),
		Subject:    googleSubject(r1.ProviderID),
		Email:      r1.Original.Email,
		Reason:     "engineering",
		Status:     "approved",
		CreatedAt:  time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		ReviewedAt: time.Now().Add(-30 * time.Minute).UTC().Format(time.RFC3339),
	})
	// Configure a fresh guard heartbeat and active inventory grant.
	hbPath := filepath.Join(t.TempDir(), "heartbeat")
	if err := os.WriteFile(hbPath, []byte(w.store.path), 0600); err != nil {
		w.mu.Unlock()
		t.Fatalf("write heartbeat: %v", err)
	}
	w.guardHeartbeat = hbPath
	w.inventoryAccess = &inventoryAccessConfig{}
	w.state.InventoryGrants = []compiledGrant{
		{Src: []string{r1.Tag}, Dst: []string{r2.Tag}, IP: []string{"tcp:8443"}},
	}
	w.state.InventoryExpires = time.Now().Add(time.Hour).Unix()
	w.mu.Unlock()

	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot: %v", err)
	}
	// Device 1 participates in 4 grants: base Grant + DeviceGrant + InventoryGrant + active SSH pin.
	for _, id := range []string{"1", "2"} {
		d := deviceByID(t, v, id)
		if d.Readiness == nil {
			t.Fatalf("device %s: expected Readiness", id)
		}
		if !d.Readiness.Enrolled || !d.Readiness.Approved || !d.Readiness.ActiveTag {
			t.Errorf("device %s: expected all gates active, got %+v", id, d.Readiness)
		}
		if d.Readiness.GrantCount != 4 {
			t.Errorf("device %s: expected grant_count=4, got %d (%+v)", id, d.Readiness.GrantCount, d.Readiness)
		}
		if d.Readiness.Summary != "Ready (4 grants)" {
			t.Errorf("device %s: expected 'Ready (4 grants)', got %q", id, d.Readiness.Summary)
		}
	}
}

func TestReadinessQuarantinedAndExpiredDevice(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)

	// Mark device 1 as quarantined due to key expiry.
	w := f.a.workflow
	w.mu.Lock()
	w.state.Quarantined = map[string]quarantinedDevice{
		"1": {
			ID:     "1",
			Reason: "Approval or device has expired; reauthenticate or renew the workload pin",
			Since:  time.Now().UTC().Format(time.RFC3339),
		},
	}
	eff := withoutDevice(w.state.Plan, "1")
	w.state.EffectivePlan = &eff
	w.mu.Unlock()

	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot: %v", err)
	}
	d := deviceByID(t, v, "1")
	if d.Readiness == nil {
		t.Fatalf("expected Readiness to be populated")
	}
	if !d.Readiness.Enrolled || !d.Readiness.Approved {
		t.Errorf("expected enrolled=true, approved=true, got %+v", d.Readiness)
	}
	if d.Readiness.ActiveTag {
		t.Errorf("expected active_tag=false for quarantined device, got true")
	}
	if d.Readiness.GrantCount != 0 {
		t.Errorf("expected grant_count=0 for quarantined device, got %d", d.Readiness.GrantCount)
	}
	if !strings.HasPrefix(d.Readiness.Summary, "Quarantined: ") {
		t.Errorf("expected quarantine summary, got %q", d.Readiness.Summary)
	}

	// Also verify expired device (even before reconciler quarantines it) reports active_tag=false and grant_count=0.
	w.mu.Lock()
	w.state.Quarantined = nil
	w.state.EffectivePlan = nil
	r1 := w.state.Receipts["1"]
	r1.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	w.state.Receipts["1"] = r1
	w.mu.Unlock()

	v2, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot (expired): %v", err)
	}
	d2 := deviceByID(t, v2, "1")
	if d2.Readiness.ActiveTag {
		t.Errorf("expected active_tag=false for expired device")
	}
	if d2.Readiness.GrantCount != 0 {
		t.Errorf("expected grant_count=0 for expired device, got %d", d2.Readiness.GrantCount)
	}
	if !strings.Contains(strings.ToLower(d2.Readiness.Summary), "expired") {
		t.Errorf("expected expired summary, got %q", d2.Readiness.Summary)
	}
}

func TestDuplicateHostnameDetection(t *testing.T) {
	f := newApprovalFixture(t)

	// Add 3 nodes sharing the same hostname (case-insensitive, whitespace-trimmed) across Name / GivenName.
	f.mu.Lock()
	base := f.nodes[0]
	n10 := base
	n10.ID = "10"
	n10.Name = "DESKTOP-7QJ5ODU"
	n10.GivenName = "desktop-7qj5odu"
	n10.MachineKey = "dup-key-10"

	n11 := base
	n11.ID = "11"
	n11.Name = "  desktop-7qj5odu  "
	n11.GivenName = "desktop-7qj5odu-1"
	n11.MachineKey = "dup-key-11"

	n12 := base
	n12.ID = "12"
	n12.Name = "Desktop-7qj5odu"
	n12.GivenName = "desktop-7qj5odu-2"
	n12.MachineKey = "dup-key-12"

	f.nodes = append(f.nodes, n10, n11, n12)
	f.mu.Unlock()

	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot: %v", err)
	}

	d1 := deviceByID(t, v, "1")
	if len(d1.DuplicateHostnameIDs) != 0 {
		t.Errorf("unique node 1 should have no duplicate_hostname_ids, got %v", d1.DuplicateHostnameIDs)
	}

	d10 := deviceByID(t, v, "10")
	if !slices.Equal(d10.DuplicateHostnameIDs, []string{"11", "12"}) {
		t.Errorf("node 10 duplicate_hostname_ids = %v, want [11 12]", d10.DuplicateHostnameIDs)
	}
	d11 := deviceByID(t, v, "11")
	if !slices.Equal(d11.DuplicateHostnameIDs, []string{"10", "12"}) {
		t.Errorf("node 11 duplicate_hostname_ids = %v, want [10 12]", d11.DuplicateHostnameIDs)
	}
	d12 := deviceByID(t, v, "12")
	if !slices.Equal(d12.DuplicateHostnameIDs, []string{"10", "11"}) {
		t.Errorf("node 12 duplicate_hostname_ids = %v, want [10 11]", d12.DuplicateHostnameIDs)
	}
}

func TestStaleOfflineNodeDetection(t *testing.T) {
	f := newApprovalFixture(t)
	now := time.Now().UTC()

	f.mu.Lock()
	// Node 1: online, even with an old LastSeen -> NOT stale.
	f.nodes[0].Online = true
	f.nodes[0].LastSeen = now.Add(-45 * 24 * time.Hour).Format(time.RFC3339)

	// Node 2: offline, seen 5 days ago -> NOT stale.
	f.nodes[1].Online = false
	f.nodes[1].LastSeen = now.Add(-5 * 24 * time.Hour).Format(time.RFC3339)

	// Node 3: offline, seen 45 days ago -> STALE (45 days).
	n3 := f.nodes[0]
	n3.ID = "3"
	n3.Name = "stale-laptop"
	n3.GivenName = "stale-laptop"
	n3.MachineKey = "stale-key-3"
	n3.Online = false
	n3.LastSeen = now.Add(-45*24*time.Hour - time.Hour).Format(time.RFC3339)

	// Node 4: offline, unparseable/missing LastSeen -> NOT stale.
	n4 := f.nodes[0]
	n4.ID = "4"
	n4.Name = "missing-lastseen"
	n4.GivenName = "missing-lastseen"
	n4.MachineKey = "stale-key-4"
	n4.Online = false
	n4.LastSeen = "not-a-timestamp"

	f.nodes = append(f.nodes, n3, n4)
	f.mu.Unlock()

	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot: %v", err)
	}

	d1 := deviceByID(t, v, "1")
	if d1.Stale || d1.StaleDays != 0 {
		t.Errorf("online node 1 should not be stale, got stale=%v days=%d", d1.Stale, d1.StaleDays)
	}

	d2 := deviceByID(t, v, "2")
	if d2.Stale || d2.StaleDays != 0 {
		t.Errorf("recent offline node 2 should not be stale, got stale=%v days=%d", d2.Stale, d2.StaleDays)
	}

	d3 := deviceByID(t, v, "3")
	if !d3.Stale || d3.StaleDays != 45 {
		t.Errorf("stale offline node 3: got stale=%v days=%d, want stale=true days=45", d3.Stale, d3.StaleDays)
	}

	d4 := deviceByID(t, v, "4")
	if d4.Stale || d4.StaleDays != 0 {
		t.Errorf("unparseable lastSeen node 4 should not be stale, got stale=%v days=%d", d4.Stale, d4.StaleDays)
	}
}
