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
	revision := w.state.Revision
	apply("tcp:2222")
	if w.state.Revision != revision {
		t.Fatal("unnecessary policy update")
	}
	c.Rules[0].Ports = []string{"*"}
	apply("*")
	snapshot.Devices["device-A"] = []string{"floor-b"}
	apply("")
	snapshot.Devices["device-A"] = []string{"floor-a"}
	snapshot.Identities["device-A"] = digest("replacement")
	apply("")
	snapshot.Identities["device-A"] = external
	apply("*")
	snapshot.Generated = time.Now().Add(-time.Hour)
	apply("")
}
