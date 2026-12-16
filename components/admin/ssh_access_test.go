package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func sshFixture() (*workflow, accessPlan) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	w := &workflow{sshAccess: []sshAccessPin{{Source: "1", Destination: "2", SourceFingerprint: a, DestinationFingerprint: b, User: "operator"}}, state: workflowState{Receipts: map[string]deviceReceipt{"1": {Tag: "tag:tailgate-" + strings.Repeat("a", 32), Fingerprint: a}, "2": {Tag: "tag:tailgate-" + strings.Repeat("b", 32), Fingerprint: b}}}}
	p := accessPlan{Devices: []string{"1", "2"}, Teams: []accessTeam{{Name: "operators", Devices: []string{"1"}}}, Grants: []accessGrant{{Team: "operators", Destinations: []string{"2"}, Ports: []string{"tcp:22"}}}}
	return w, p
}
func TestSSHAccessRequiresExactApprovedNetworkEdge(t *testing.T) {
	for _, scenario := range []string{"allowed", "withdrawn", "wrong-port", "identity-drift", "deny-all"} {
		t.Run(scenario, func(t *testing.T) {
			w, p := sshFixture()
			switch scenario {
			case "withdrawn":
				p.Grants = nil
			case "wrong-port":
				p.Grants[0].Ports = []string{"tcp:443"}
			case "identity-drift":
				r := w.state.Receipts["1"]
				r.Fingerprint = strings.Repeat("c", 64)
				w.state.Receipts["1"] = r
			case "deny-all":
				p = emptyPlan()
			}
			raw, err := w.compileAccess(p)
			if err != nil {
				t.Fatal(err)
			}
			var v compiledPolicy
			if err = json.Unmarshal([]byte(raw), &v); err != nil {
				t.Fatal(err)
			}
			if scenario == "allowed" {
				if len(v.SSH) != 1 || v.SSH[0].Users[0] != "operator" || v.SSH[0].Src[0] != w.state.Receipts["1"].Tag {
					t.Fatal("missing exact SSH rule")
				}
			} else if len(v.SSH) != 0 {
				t.Fatal("SSH survived withdrawal or identity change")
			}
		})
	}
}
func TestSSHAccessRejectsWildcardAccounts(t *testing.T) {
	w, _ := sshFixture()
	for _, u := range []string{"*", "autogroup:nonroot", "alice@example.com", "a b", "-bad", "root"} {
		p := w.sshAccess[0]
		p.User = u
		if validateSSHAccess([]sshAccessPin{p}) == nil {
			t.Fatalf("accepted account %q", u)
		}
	}
}
func TestNativeSSHAccessPolicy(t *testing.T) {
	_, a, _, _ := nativeApprovalFixture(t)
	w, p := sshFixture()
	raw, err := w.compileAccess(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.putPolicy(context.Background(), raw); err != nil {
		t.Fatal("native controller rejected exact tagged SSH policy:", err)
	}
}
func TestSSHAccessActionValidation(t *testing.T) {
	w, _ := sshFixture()
	for _, c := range []struct {
		action, period string
		ok             bool
	}{{"", "", true}, {"accept", "", true}, {"check", "", false}, {"check", "12h", false}, {"accept", "12h", false}, {"deny", "", false}} {
		p := w.sshAccess[0]
		p.Action, p.CheckPeriod = c.action, c.period
		if (validateSSHAccess([]sshAccessPin{p}) == nil) != c.ok {
			t.Fatalf("action %q period %q: want ok=%v", c.action, c.period, c.ok)
		}
	}
}
func TestSSHAccessStatusExplainsActivation(t *testing.T) {
	w, p := sshFixture()
	if s := w.sshAccessUnder(p); len(s) != 1 || !s[0].Active || s[0].Action != "accept" {
		t.Fatalf("expected active pin: %+v", s)
	}
	p.Grants = nil
	if s := w.sshAccessUnder(p); len(s) != 1 || s[0].Active || s[0].Reason == "" {
		t.Fatalf("expected inactive pin with reason: %+v", s)
	}
}
func TestSSHAccessPreviewProjectsNewDeviceReceipts(t *testing.T) {
	w, p := sshFixture()
	n := approvalNode{MachineKey: "mkey:new"}
	n.ID = "1"
	w.sshAccess[0].SourceFingerprint = nodeFingerprint(n)
	delete(w.state.Receipts, "1")
	if s := w.sshAccessUnder(p); s[0].Active {
		t.Fatal("unprojected view unexpectedly active")
	}
	if s := w.sshAccessProjected(p, []approvalNode{n}); !s[0].Active {
		t.Fatalf("preview under-reports SSH that approval would activate: %+v", s)
	}
}
func TestSSHConfigDriftIsAppliedByReconciler(t *testing.T) {
	f := newApprovalFixture(t)
	plan := fixturePlan()
	plan.Grants[0].Ports = []string{"tcp:22"}
	id := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatalf("approve failed: %d %s", r.Code, r.Body.String())
	}
	w := f.a.workflow
	pin := sshAccessPin{
		Source:                 "1",
		Destination:            "2",
		SourceFingerprint:      w.state.Receipts["1"].Fingerprint,
		DestinationFingerprint: w.state.Receipts["2"].Fingerprint,
		User:                   "operator",
	}
	w.sshAccess = []sshAccessPin{pin}
	ctx := context.Background()
	if err := f.a.reconcileWorkflow(ctx, false, "system"); err != nil {
		t.Fatalf("adding SSH pin failed: %v", err)
	}
	var v compiledPolicy
	if json.Unmarshal([]byte(f.policy), &v) != nil || len(v.SSH) != 1 || v.SSH[0].Users[0] != "operator" {
		t.Fatalf("SSH pin was not applied by reconciler: %s", f.policy)
	}
	rev := w.state.Revision
	if err := f.a.reconcileWorkflow(ctx, false, "system"); err != nil || w.state.Revision != rev {
		t.Fatalf("no-op reconcile changed state: err=%v rev=%d->%d", err, rev, w.state.Revision)
	}
	// Removing the pin from configuration must revoke it without a plan approval.
	w.sshAccess = nil
	if err := f.a.reconcileWorkflow(ctx, false, "system"); err != nil {
		t.Fatalf("removing SSH pin failed: %v", err)
	}
	v = compiledPolicy{}
	if json.Unmarshal([]byte(f.policy), &v) != nil || len(v.SSH) != 0 || w.state.Revision != rev+1 {
		t.Fatalf("removed SSH pin still enforced: %s", f.policy)
	}
}
