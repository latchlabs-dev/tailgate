package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReauthenticationRestoresOnlyOriginalApprovedIdentity(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*approvalNode, *workflow)
		allowed bool
	}{
		{"same identity", func(n *approvalNode, w *workflow) {}, true},
		{"different machine", func(n *approvalNode, w *workflow) { n.MachineKey = "new-machine" }, false},
		{"different subject", func(n *approvalNode, w *workflow) { n.UserIdentity.ProviderID = "https://accounts.google.com/other" }, false},
		{"different email", func(n *approvalNode, w *workflow) { n.UserIdentity.Email = "other@example.com" }, false},
		{"different user", func(n *approvalNode, w *workflow) { n.UserIdentity.ID = "other" }, false},
		{"foreign tag", func(n *approvalNode, w *workflow) { n.Tags = []string{"tag:other"} }, false},
		{"expired device", func(n *approvalNode, w *workflow) { n.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) }, false},
		{"expired approval renewed via OIDC", func(n *approvalNode, w *workflow) {
			r := w.state.Receipts[n.ID]
			r.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
			w.state.Receipts[n.ID] = r
		}, true},
		{"excluded", func(n *approvalNode, w *workflow) {
			w.state.AutoExcluded = map[string]string{n.ID: nodeFingerprint(*n)}
		}, false},
		{"revoked company request", func(n *approvalNode, w *workflow) {
			r := w.state.Receipts[n.ID]
			r.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
			w.state.Receipts[n.ID] = r
			w.state.Requests = append(w.state.Requests, companyRequest{
				ID:         randomToken(),
				Subject:    googleSubject(r.ProviderID),
				Email:      r.Original.Email,
				Reason:     "Revoked",
				Status:     "revoked",
				CreatedAt:  time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339),
				ReviewedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
			})
		}, false},
		{"rejected company request", func(n *approvalNode, w *workflow) {
			r := w.state.Receipts[n.ID]
			r.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
			w.state.Receipts[n.ID] = r
			w.state.Requests = append(w.state.Requests, companyRequest{
				ID:         randomToken(),
				Subject:    googleSubject(r.ProviderID),
				Email:      r.Original.Email,
				Reason:     "Rejected",
				Status:     "rejected",
				CreatedAt:  time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339),
				ReviewedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
			})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t)
			original := f.nodes[0].UserIdentity
			p := fixturePlan()
			id := f.propose(t, p)
			if r := f.request("approve", map[string]any{"id": id}); r.Code != 200 {
				t.Fatal(r.Body.String())
			}
			before := f.policy
			f.nodes[0].Tags = nil
			f.nodes[0].UserIdentity = original
			tc.change(&f.nodes[0], f.a.workflow)
			err := f.a.reconcileWorkflow(context.Background(), false, "system")
			if err != nil && tc.allowed {
				t.Fatal(err)
			}
			if tc.allowed {
				if f.a.workflow.state.Blocked != "" || len(f.nodes[0].Tags) != 1 || f.policy != before {
					t.Fatal("safe reauth did not preserve access")
				}
				if f.a.workflow.state.Pending != "" {
					t.Fatal("pending restoration remains")
				}
			} else {
				if err != nil {
					t.Fatalf("unsafe reauth should quarantine device without erroring: %v", err)
				}
				if f.a.workflow.state.Blocked != "" {
					t.Fatalf("single-device unsafe reauth should quarantine, not block fleet: %s", f.a.workflow.state.Blocked)
				}
				if _, q := f.a.workflow.state.Quarantined["1"]; !q {
					t.Fatal("unsafe identity was not quarantined")
				}
				var p compiledPolicy
				_ = json.Unmarshal([]byte(f.policy), &p)
				if len(p.Grants) != 0 {
					t.Fatal("quarantined device retained grants")
				}
			}
		})
	}
}

func TestOperatorCanReviewAndRestoreBlockedReauthentication(t *testing.T) {
	testOperatorRestore(t, true)
}

func TestOperatorIsolatesActiveDeviceBeforeTagging(t *testing.T) {
	testOperatorRestore(t, false)
}

func testOperatorRestore(t *testing.T, blocked bool) {
	t.Helper()
	f := newApprovalFixture(t)
	original := f.nodes[0].UserIdentity
	f.approve(t)
	f.nodes[0].Tags = nil
	f.nodes[0].UserIdentity = original
	if blocked {
		_ = f.a.blockWorkflow("Existing release paused after reauthentication")
	}
	f.mutations = nil
	req := operatorRequest{Actor: "operator:test", Plan: fixturePlan(), Reconcile: blocked, RestoreReauthenticated: true}
	b, _ := json.Marshal(req)
	path := credential(t, "restore.json", string(b))
	var output bytes.Buffer
	if err := f.a.operatorApproval(path, false, &output); err != nil {
		t.Fatal(err)
	}
	if len(f.nodes[0].Tags) != 0 {
		t.Fatal("review mutated approval tags")
	}
	var review struct {
		Revision  uint64 `json:"revision"`
		Inventory string `json:"inventory"`
	}
	if json.Unmarshal(output.Bytes(), &review) != nil {
		t.Fatal("invalid review")
	}
	req.Revision = review.Revision
	req.Inventory = review.Inventory
	b, _ = json.Marshal(req)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := f.a.operatorApproval(path, true, &output); err != nil {
		t.Fatal(err)
	}
	if !blocked && strings.Join(f.mutations, ",") != "policy,tag:1,policy" {
		t.Fatalf("unexpected restoration sequence %v", f.mutations)
	}
	if f.a.workflow.state.Blocked != "" || len(f.a.workflow.state.Plan.Grants) != 1 || len(f.nodes[0].Tags) != 1 {
		t.Fatal("reviewed recovery incomplete")
	}
}

func TestHumanOIDCInPlaceRenewalRecoversFromExpiredReceiptQuarantine(t *testing.T) {
	f := newApprovalFixture(t)
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "carol@example.com", "subject-3"))
	origAlice := f.nodes[0].UserIdentity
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

	// 1. Expire device 1's approval receipt -> quarantined while carol keeps access.
	r1 := w.state.Receipts["1"]
	r1.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	w.state.Receipts["1"] = r1
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("quarantine reconcile failed: %v", err)
	}
	if _, q := w.state.Quarantined["1"]; !q {
		t.Fatal("expected device 1 quarantined after receipt expiry")
	}
	var live compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &live)
	if len(live.Grants) != 1 || live.Grants[0].Src[0] != w.state.Receipts["3"].Tag {
		t.Fatalf("expected only carol's grant during quarantine, got %+v", live.Grants)
	}

	// 2. Device 1 reauthenticates via OIDC with fresh node expiry (bounded by 90d TTL).
	f.nodes[0].Tags = nil
	f.nodes[0].UserIdentity = origAlice
	f.nodes[0].Expiry = time.Now().Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339)

	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("reconcile after OIDC reauth failed: %v", err)
	}
	if len(w.state.Quarantined) != 0 || w.state.EffectivePlan != nil {
		t.Fatalf("expected device 1 un-quarantined after OIDC renewal, got q=%+v eff=%+v", w.state.Quarantined, w.state.EffectivePlan)
	}
	renewed := w.state.Receipts["1"]
	if expiredAt(renewed.Expiry) {
		t.Fatalf("receipt expiry was not renewed: %s", renewed.Expiry)
	}
	renewedTime, err := time.Parse(time.RFC3339Nano, renewed.Expiry)
	if err != nil {
		t.Fatalf("invalid renewed expiry %q: %v", renewed.Expiry, err)
	}
	// Must be bounded by humanReceiptTTL (90d), not 180d.
	if renewedTime.After(time.Now().Add(humanReceiptTTL + time.Minute)) {
		t.Fatalf("renewed expiry %s exceeded humanReceiptTTL", renewed.Expiry)
	}
	if len(f.nodes[0].Tags) != 1 || f.nodes[0].Tags[0] != renewed.Tag {
		t.Fatalf("expected approval tag restored on device 1, got %v", f.nodes[0].Tags)
	}
	_ = json.Unmarshal([]byte(f.policy), &live)
	if len(live.Grants) != 2 {
		t.Fatalf("expected both grants restored after in-place OIDC renewal, got %+v", live.Grants)
	}
	foundAudit := false
	for _, entry := range w.state.Audit {
		if strings.Contains(entry.Action, "renewed approval receipt and restored tag for device 1") {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected renewal audit entry, got %+v", w.state.Audit)
	}
}
