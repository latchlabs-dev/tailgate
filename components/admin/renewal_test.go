package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestVerifiedRenewalDeadline(t *testing.T) {
	for _, key := range []string{"", time.Now().Add(200 * 24 * time.Hour).UTC().Format(time.RFC3339), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)} {
		f := newApprovalFixture(t)
		original := f.nodes[0].UserIdentity
		f.approve(t)
		w := f.a.workflow
		r := w.state.Receipts["1"]
		r.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
		w.state.Receipts["1"] = r
		f.nodes[0].Tags = nil
		f.nodes[0].UserIdentity = original
		f.nodes[0].Expiry = key
		start := time.Now()
		if err := f.a.reconcileWorkflow(context.Background(), false, "monitor"); err != nil {
			t.Fatal(err)
		}
		var saved workflowState
		if ok, err := w.store.read(&saved); err != nil || !ok {
			t.Fatal(err)
		}
		got := saved.Receipts["1"]
		until, err := time.Parse(time.RFC3339Nano, got.Expiry)
		if err != nil || got.Tag != r.Tag || until.After(time.Now().Add(humanReceiptTTL)) || (got.Expiry != key && until.Before(start.Add(humanReceiptTTL))) || !until.After(start) {
			t.Fatal("incorrect renewal deadline or tag")
		}
		found := false
		for _, a := range saved.Audit {
			if a.Actor == "monitor" && strings.Contains(a.Detail, got.Expiry) {
				found = true
			}
		}
		if !found {
			t.Fatal("no durable renewal audit")
		}
	}
}

func TestDeniedRenewal(t *testing.T) {
	for _, status := range []string{"rejected", "revoked"} {
		f := newApprovalFixture(t)
		original := f.nodes[0].UserIdentity
		f.approve(t)
		w := f.a.workflow
		f.nodes[0].Tags = nil
		f.nodes[0].UserIdentity = original
		w.state.Requests = []companyRequest{{Subject: googleSubject(original.ProviderID), Email: "old@example.com", Status: status}}
		if _, ids := w.reauthProjection(w.state.Plan, f.nodes); len(ids) != 0 {
			t.Fatal(status)
		}
	}
}

func TestRenewalReadbackFailure(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	before := w.state.Receipts["1"]
	before.PendingRenewal = humanDeadline("")
	w.state.Receipts["1"] = before
	f.nodes[0].MachineKey = "replacement"
	failures := map[string]string{}
	if err := w.finishReauth(f.nodes, map[string]string{"1": before.PendingRenewal}, "system", nil, failures); err != nil || failures["1"] == "" || w.state.Receipts["1"] != before {
		t.Fatal("wrong readback accepted")
	}
}

func TestPinRenewal(t *testing.T) {
	for _, change := range []string{"later", "earlier", "key", "tag", "excluded", "expired node"} {
		t.Run(change, func(t *testing.T) {
			f := newApprovalFixture(t)
			pin := pinFixtureWorkload(f)
			f.approve(t)
			w := f.a.workflow
			old := w.state.Receipts["2"]
			pin.Expiry = time.Now().Add(100 * time.Hour).UTC().Format(time.RFC3339)
			switch change {
			case "earlier":
				pin.Expiry = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			case "key":
				pin.Fingerprint = strings.Repeat("a", 64)
			case "tag":
				pin.Tag = "tag:other"
			case "excluded":
				w.state.AutoExcluded = map[string]string{"2": pin.Fingerprint}
			case "expired node":
				f.nodes[1].Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
			case "later":
				old.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
				w.state.Receipts["2"] = old
			}
			w.workloads["2"] = pin
			if err := f.a.reconcileWorkflow(context.Background(), false, "monitor"); err != nil {
				t.Fatal(err)
			}
			_, q := w.state.Quarantined["2"]
			if change == "later" {
				old.Expiry = pin.Expiry
			}
			if w.state.Receipts["2"] != old || q == (change == "later") {
				t.Fatal("unexpected workload admission")
			}
			rev := w.state.Revision
			if err := f.a.reconcileWorkflow(context.Background(), false, "monitor"); err != nil || rev != w.state.Revision {
				t.Fatal("repeat reconciliation changed revision")
			}
		})
	}
}

func TestApprovalExpiryUI(t *testing.T) {
	f := newApprovalFixture(t)
	pinFixtureWorkload(f)
	f.approve(t)
	w := f.a.workflow
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil || !v.Devices[0].CanToggleExpiry || v.Devices[1].CanToggleExpiry {
		t.Fatal("wrong toggle visibility")
	}
	input := map[string]any{"id": "2", "disabled": true, "revision": v.Revision, "inventory": v.Inventory}
	if f.request("expiry", input).Code != 409 {
		t.Fatal("workload override accepted")
	}
	input["id"] = "1"
	if res := f.request("expiry", input); res.Code != 200 {
		t.Fatal(res.Body.String())
	}
	input["disabled"] = false
	if f.request("expiry", input).Code != 409 {
		t.Fatal("stale revision accepted")
	}
	r := w.state.Receipts["1"]
	r.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	w.state.Receipts["1"] = r
	if ok, _ := w.eligible(f.nodes[0]); !ok || !r.ExpiryDisabled {
		t.Fatal("disabled deadline enforced")
	}
	expired := f.nodes[0]
	expired.Expiry = r.Expiry
	if ok, _ := w.eligible(expired); ok {
		t.Fatal("Headscale expiry bypassed")
	}
	input["revision"] = w.state.Revision
	if res := f.request("expiry", input); res.Code != 200 {
		t.Fatal(res.Body.String())
	}
	if r = w.state.Receipts["1"]; r.ExpiryDisabled || r.Expiry != f.nodes[0].Expiry {
		t.Fatal("deadline not restored")
	}
}

func TestDisabledReceiptSurvivesReauthAndFailedWrite(t *testing.T) {
	f := newApprovalFixture(t)
	original := f.nodes[0].UserIdentity
	f.approve(t)
	w := f.a.workflow
	set := func(disabled bool) int {
		v, err := f.a.workflowSnapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return f.request("expiry", map[string]any{"id": "1", "disabled": disabled, "revision": v.Revision, "inventory": v.Inventory}).Code
	}
	if set(true) != 200 {
		t.Fatal("disable failed")
	}
	f.nodes[0].Tags = nil
	f.nodes[0].UserIdentity = original
	if err := f.a.reconcileWorkflow(context.Background(), false, "monitor"); err != nil {
		t.Fatal(err)
	}
	var saved workflowState
	if ok, err := w.store.read(&saved); err != nil || !ok || !saved.Receipts["1"].ExpiryDisabled {
		t.Fatal("override lost after sign-in")
	}
	before := digest(w.state)
	w.store.path = t.TempDir() + "/missing/state.json"
	if set(false) != 409 || before != digest(w.state) {
		t.Fatal("failed write changed approval state")
	}
}
