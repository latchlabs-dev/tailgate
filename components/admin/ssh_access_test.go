package main

import (
	"context"
	"encoding/json"
	"path/filepath"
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

func TestSSHIdentityActionAndCheckPeriodValidation(t *testing.T) {
	w := &workflow{domains: map[string]bool{"example.com": true}}
	base := sshIdentityAccess{
		Subject:                "subject-1",
		Email:                  "alice@example.com",
		Destination:            "2",
		DestinationFingerprint: strings.Repeat("b", 64),
		User:                   "deploy",
	}
	for _, c := range []struct {
		name, action, period, user string
		ok                         bool
	}{
		{"default accept", "", "", "deploy", true},
		{"explicit accept", "accept", "", "deploy", true},
		{"check disallowed", "check", "", "deploy", false},
		{"check with period disallowed", "check", "12h", "deploy", false},
		{"accept with period", "accept", "12h", "deploy", false},
		{"invalid action", "deny", "", "deploy", false},
		{"root forbidden", "accept", "", "root", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := base
			r.Action = c.action
			r.CheckPeriod = c.period
			r.User = c.user
			if (w.validateSSHIdentityAccess([]sshIdentityAccess{r}) == nil) != c.ok {
				t.Fatalf("case %s: want ok=%v, got err=%v", c.name, c.ok, w.validateSSHIdentityAccess([]sshIdentityAccess{r}))
			}
		})
	}
	if err := w.validateSSHIdentityAccess([]sshIdentityAccess{base, base}); err == nil {
		t.Fatal("accepted duplicate identity rule")
	}
}

func TestLedgerSSHProposalAddEditRevokeIdentityAndDevice(t *testing.T) {
	f := newApprovalFixture(t)
	plan := fixturePlan()
	plan.Grants[0].Ports = []string{"tcp:22"}
	id := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": id}); r.Code != 200 {
		t.Fatalf("approve base plan failed: %d %s", r.Code, r.Body.String())
	}

	// Keep a startup config-pinned rule to verify merging and read-only enforcement.
	w := f.a.workflow
	configPin := sshAccessPin{
		Source:                 "1",
		Destination:            "2",
		SourceFingerprint:      w.state.Receipts["1"].Fingerprint,
		DestinationFingerprint: w.state.Receipts["2"].Fingerprint,
		User:                   "configuser",
		Action:                 "accept",
	}
	w.sshAccess = []sshAccessPin{configPin}
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatalf("reconcile startup config pin: %v", err)
	}

	aliceID := permissionIdentity("accounts.google.com/subject-1")
	snap := func() *workflowView {
		v, err := f.a.workflowSnapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	// 1. Add identity-based SSH rule with accept mode (no hashes supplied).
	v := snap()
	r := f.request("ssh-propose", map[string]any{
		"ssh_operation": "add",
		"ssh_rule": map[string]any{
			"type":           "identity",
			"source_user_id": aliceID,
			"destination_id": "2",
			"user":           "deploy",
			"action":         "accept",
		},
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"comment":   "Grant deploy SSH to Alice",
	})
	if r.Code != 200 {
		t.Fatalf("ssh-propose add identity failed: %d %s", r.Code, r.Body.String())
	}
	var propResp struct {
		ProposalID   string            `json:"proposal_id"`
		ProjectedSSH []sshAccessStatus `json:"projected_ssh"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &propResp); err != nil || propResp.ProposalID == "" {
		t.Fatalf("bad ssh-propose response: %s", r.Body.String())
	}
	// Verify pending proposal shows projected SSH login before approval.
	v = snap()
	projected := v.ProposalSSH[propResp.ProposalID]
	if len(projected) != 2 {
		t.Fatalf("expected 2 projected SSH logins (config + proposed identity), got %+v", projected)
	}
	if projected[1].User != "deploy" || projected[1].Action != "accept" || projected[1].CheckPeriod != "" || !projected[1].Active {
		t.Fatalf("unexpected projected identity SSH status: %+v", projected[1])
	}
	// Approve and verify Headscale policy + ledger persistence.
	if r := f.request("approve", map[string]string{"id": propResp.ProposalID}); r.Code != 200 {
		t.Fatalf("approve identity SSH failed: %d %s", r.Code, r.Body.String())
	}
	var pol compiledPolicy
	if err := json.Unmarshal([]byte(f.policy), &pol); err != nil || len(pol.SSH) != 2 {
		t.Fatalf("expected 2 compiled SSH rules in Headscale policy, got %s", f.policy)
	}
	if pol.SSH[1].Action != "accept" || pol.SSH[1].CheckPeriod != "" || pol.SSH[1].Users[0] != "deploy" {
		t.Fatalf("unexpected compiled identity SSH rule: %+v", pol.SSH[1])
	}
	// Verify session remains valid and workflowView labels origins properly.
	v = snap()
	if len(v.SSHRules) != 2 || v.SSHRules[0].Origin != "ledger" || v.SSHRules[1].Origin != "config" {
		t.Fatalf("unexpected ssh_rules origins: %+v", v.SSHRules)
	}

	// 2. Edit the ledger identity rule (update host account user to ops).
	r = f.request("ssh-propose", map[string]any{
		"ssh_operation": "edit",
		"ssh_target": map[string]any{
			"type":           "identity",
			"source_user_id": aliceID,
			"destination_id": "2",
			"user":           "deploy",
		},
		"ssh_rule": map[string]any{
			"type":           "identity",
			"source_user_id": aliceID,
			"destination_id": "2",
			"user":           "ops",
			"action":         "accept",
		},
		"revision":  v.Revision,
		"inventory": v.Inventory,
	})
	if r.Code != 200 {
		t.Fatalf("ssh-propose edit failed: %d %s", r.Code, r.Body.String())
	}
	json.Unmarshal(r.Body.Bytes(), &propResp)
	if r := f.request("approve", map[string]string{"id": propResp.ProposalID}); r.Code != 200 {
		t.Fatalf("approve edit failed: %d %s", r.Code, r.Body.String())
	}
	pol = compiledPolicy{}
	if err := json.Unmarshal([]byte(f.policy), &pol); err != nil || len(pol.SSH) != 2 || pol.SSH[1].Users[0] != "ops" || pol.SSH[1].Action != "accept" {
		t.Fatalf("edited SSH rule not applied: %s", f.policy)
	}

	// 3. Add a device-pinned SSH rule.
	v = snap()
	r = f.request("ssh-propose", map[string]any{
		"ssh_operation": "add",
		"ssh_rule": map[string]any{
			"type":           "device",
			"source_id":      "1",
			"destination_id": "2",
			"user":           "maintainer",
			"action":         "accept",
		},
		"revision":  v.Revision,
		"inventory": v.Inventory,
	})
	if r.Code != 200 {
		t.Fatalf("ssh-propose add device failed: %d %s", r.Code, r.Body.String())
	}
	json.Unmarshal(r.Body.Bytes(), &propResp)
	if r := f.request("approve", map[string]string{"id": propResp.ProposalID}); r.Code != 200 {
		t.Fatalf("approve device SSH failed: %d %s", r.Code, r.Body.String())
	}
	var saved workflowState
	if ok, err := w.store.read(&saved); err != nil || !ok || len(saved.SSHAccess) != 1 || len(saved.SSHIdentityAccess) != 1 {
		t.Fatalf("ledger did not persist SSH rules: ok=%v err=%v dev=%d id=%d", ok, err, len(saved.SSHAccess), len(saved.SSHIdentityAccess))
	}

	// 4. Revoke both ledger rules and verify empty slices persist cleanly.
	v = snap()
	r = f.request("ssh-propose", map[string]any{
		"ssh_operation": "revoke",
		"ssh_rule": map[string]any{
			"type":           "identity",
			"source_user_id": aliceID,
			"destination_id": "2",
			"user":           "ops",
		},
		"revision":  v.Revision,
		"inventory": v.Inventory,
	})
	if r.Code != 200 {
		t.Fatalf("ssh-propose revoke identity failed: %d %s", r.Code, r.Body.String())
	}
	json.Unmarshal(r.Body.Bytes(), &propResp)
	if r := f.request("approve", map[string]string{"id": propResp.ProposalID}); r.Code != 200 {
		t.Fatalf("approve revoke identity failed: %d %s", r.Code, r.Body.String())
	}
	v = snap()
	r = f.request("ssh-propose", map[string]any{
		"ssh_operation": "revoke",
		"ssh_rule": map[string]any{
			"type":           "device",
			"source_id":      "1",
			"destination_id": "2",
			"user":           "maintainer",
		},
		"revision":  v.Revision,
		"inventory": v.Inventory,
	})
	if r.Code != 200 {
		t.Fatalf("ssh-propose revoke device failed: %d %s", r.Code, r.Body.String())
	}
	json.Unmarshal(r.Body.Bytes(), &propResp)
	if r := f.request("approve", map[string]string{"id": propResp.ProposalID}); r.Code != 200 {
		t.Fatalf("approve revoke device failed: %d %s", r.Code, r.Body.String())
	}
	saved = workflowState{}
	if ok, err := w.store.read(&saved); err != nil || !ok || len(saved.SSHAccess) != 0 || len(saved.SSHIdentityAccess) != 0 {
		t.Fatalf("revoked SSH rules still in ledger: dev=%d id=%d", len(saved.SSHAccess), len(saved.SSHIdentityAccess))
	}
	// Startup config-pinned rule remains active in Headscale policy.
	pol = compiledPolicy{}
	if err := json.Unmarshal([]byte(f.policy), &pol); err != nil || len(pol.SSH) != 1 || pol.SSH[0].Users[0] != "configuser" {
		t.Fatalf("startup config pin did not survive ledger revocations: %s", f.policy)
	}
}

func TestLedgerSSHProposalValidationAndGuardrails(t *testing.T) {
	f := newApprovalFixture(t)
	// Approve base plan WITHOUT tcp:22 to verify SSH rules never create tcp:22 grants.
	f.approve(t)
	w := f.a.workflow
	w.sshAccess = []sshAccessPin{{
		Source:                 "1",
		Destination:            "2",
		SourceFingerprint:      w.state.Receipts["1"].Fingerprint,
		DestinationFingerprint: w.state.Receipts["2"].Fingerprint,
		User:                   "configuser",
		Action:                 "accept",
	}}
	aliceID := permissionIdentity("accounts.google.com/subject-1")
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	assertRejected := func(name string, payload map[string]any, wantSubstr string) {
		t.Helper()
		r := f.request("ssh-propose", payload)
		if r.Code != 409 {
			t.Fatalf("%s: expected 409, got %d: %s", name, r.Code, r.Body.String())
		}
		if wantSubstr != "" && !strings.Contains(strings.ToLower(r.Body.String()), strings.ToLower(wantSubstr)) {
			t.Fatalf("%s: expected error containing %q, got %s", name, wantSubstr, r.Body.String())
		}
	}

	// Stale revision
	assertRejected("stale revision", map[string]any{
		"ssh_operation": "add",
		"ssh_rule":      map[string]any{"type": "identity", "source_user_id": aliceID, "destination_id": "2", "user": "deploy", "action": "accept"},
		"revision":      v.Revision + 1,
		"inventory":     v.Inventory,
	}, "revision")

	// Changed inventory digest
	assertRejected("changed inventory", map[string]any{
		"ssh_operation": "add",
		"ssh_rule":      map[string]any{"type": "identity", "source_user_id": aliceID, "destination_id": "2", "user": "deploy", "action": "accept"},
		"revision":      v.Revision,
		"inventory":     strings.Repeat("0", 64),
	}, "inventory")

	// Root account
	assertRejected("root account", map[string]any{
		"ssh_operation": "add",
		"ssh_rule":      map[string]any{"type": "identity", "source_user_id": aliceID, "destination_id": "2", "user": "root", "action": "accept"},
		"revision":      v.Revision,
		"inventory":     v.Inventory,
	}, "root")

	// Check action disallowed for tagged sources
	assertRejected("check action disallowed", map[string]any{
		"ssh_operation": "add",
		"ssh_rule":      map[string]any{"type": "identity", "source_user_id": aliceID, "destination_id": "2", "user": "deploy", "action": "check", "check_period": "12h"},
		"revision":      v.Revision,
		"inventory":     v.Inventory,
	}, "unsupported")

	// Unapproved destination
	assertRejected("unapproved destination", map[string]any{
		"ssh_operation": "add",
		"ssh_rule":      map[string]any{"type": "identity", "source_user_id": aliceID, "destination_id": "99", "user": "deploy", "action": "accept"},
		"revision":      v.Revision,
		"inventory":     v.Inventory,
	}, "approved")

	// Duplicate of startup workflow.json rule
	assertRejected("duplicate of config pin", map[string]any{
		"ssh_operation": "add",
		"ssh_rule":      map[string]any{"type": "device", "source_id": "1", "destination_id": "2", "user": "configuser", "action": "accept"},
		"revision":      v.Revision,
		"inventory":     v.Inventory,
	}, "workflow.json")

	// Revoking startup workflow.json rule is forbidden
	assertRejected("revoke config pin", map[string]any{
		"ssh_operation": "revoke",
		"ssh_rule":      map[string]any{"type": "device", "source_id": "1", "destination_id": "2", "user": "configuser"},
		"revision":      v.Revision,
		"inventory":     v.Inventory,
	}, "read-only")

	// Adding SSH rule without tcp:22 grant succeeds as inactive and never creates a tcp:22 grant.
	r := f.request("ssh-propose", map[string]any{
		"ssh_operation": "add",
		"ssh_rule":      map[string]any{"type": "identity", "source_user_id": aliceID, "destination_id": "2", "user": "deploy", "action": "accept"},
		"revision":      v.Revision,
		"inventory":     v.Inventory,
	})
	if r.Code != 200 {
		t.Fatalf("add inactive SSH rule failed: %d %s", r.Code, r.Body.String())
	}
	var resp struct {
		ProposalID string `json:"proposal_id"`
	}
	json.Unmarshal(r.Body.Bytes(), &resp)
	if r := f.request("approve", map[string]string{"id": resp.ProposalID}); r.Code != 200 {
		t.Fatalf("approve inactive SSH rule failed: %d %s", r.Code, r.Body.String())
	}
	var pol compiledPolicy
	if err := json.Unmarshal([]byte(f.policy), &pol); err != nil || len(pol.SSH) != 0 {
		t.Fatalf("SSH rule activated without tcp:22 grant: %s", f.policy)
	}
	for _, g := range pol.Grants {
		for _, port := range g.IP {
			if port == "tcp:22" {
				t.Fatalf("SSH rule unexpectedly created tcp:22 grant: %s", f.policy)
			}
		}
	}
}

func TestResolveVerifiedGoogleUserChecksLatestReviewedRequest(t *testing.T) {
	subject := "subject-latest"
	userID := permissionIdentity("accounts.google.com/" + subject)

	// Older approved request followed by a newer rejected request must NOT resolve as approved.
	w := &workflow{
		domains: map[string]bool{"example.com": true},
		state: workflowState{
			Requests: []companyRequest{
				{ID: "req-1", Email: "carol@example.com", Subject: subject, Status: "approved", ReviewedAt: "2026-01-01T10:00:00Z"},
				{ID: "req-2", Email: "carol@example.com", Subject: subject, Status: "rejected", ReviewedAt: "2026-01-02T10:00:00Z"},
			},
		},
	}
	if email, subj, ok := w.resolveVerifiedGoogleUser(nil, userID); ok {
		t.Fatalf("expected user superseded by rejected request to fail resolution, got %q %q", email, subj)
	}

	// Older rejected request followed by a newer approved request MUST resolve as approved.
	w.state.Requests = []companyRequest{
		{ID: "req-1", Email: "carol@example.com", Subject: subject, Status: "rejected", ReviewedAt: "2026-01-01T10:00:00Z"},
		{ID: "req-2", Email: "carol@example.com", Subject: subject, Status: "approved", ReviewedAt: "2026-01-02T10:00:00Z"},
	}
	email, subj, ok := w.resolveVerifiedGoogleUser(nil, userID)
	if !ok || email != "carol@example.com" || subj != subject {
		t.Fatalf("expected user with latest approved request to resolve, got ok=%v email=%q subj=%q", ok, email, subj)
	}
}

func TestSSHProposeFailedStoreWriteLeavesStateUnchanged(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	aliceID := permissionIdentity("accounts.google.com/subject-1")
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	proposalsBefore := len(w.state.Proposals)
	auditBefore := len(w.state.Audit)
	origPath := w.store.path
	w.store.path = filepath.Join(t.TempDir(), "nonexistent-dir", "state.json")
	defer func() { w.store.path = origPath }()

	r := f.request("ssh-propose", map[string]any{
		"ssh_operation": "add",
		"ssh_rule": map[string]any{
			"type":           "identity",
			"source_user_id": aliceID,
			"destination_id": "2",
			"user":           "deploy",
			"action":         "accept",
		},
		"revision":  v.Revision,
		"inventory": v.Inventory,
	})
	if r.Code != 409 {
		t.Fatalf("expected 409 on store.write failure, got %d: %s", r.Code, r.Body.String())
	}
	if len(w.state.Proposals) != proposalsBefore {
		t.Fatalf("w.state.Proposals mutated on failed write: before=%d after=%d", proposalsBefore, len(w.state.Proposals))
	}
	if len(w.state.Audit) != auditBefore {
		t.Fatalf("w.state.Audit mutated on failed write: before=%d after=%d", auditBefore, len(w.state.Audit))
	}
}

func TestSSHProposeRejectsQuarantinedAndExpiredDevices(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	aliceID := permissionIdentity("accounts.google.com/subject-1")
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	assertRejected := func(name string, rule map[string]any, wantSubstr string) {
		t.Helper()
		r := f.request("ssh-propose", map[string]any{
			"ssh_operation": "add",
			"ssh_rule":      rule,
			"revision":      v.Revision,
			"inventory":     v.Inventory,
		})
		if r.Code != 409 {
			t.Fatalf("%s: expected 409, got %d: %s", name, r.Code, r.Body.String())
		}
		if !strings.Contains(strings.ToLower(r.Body.String()), strings.ToLower(wantSubstr)) {
			t.Fatalf("%s: expected error containing %q, got %s", name, wantSubstr, r.Body.String())
		}
	}

	// Quarantined destination rejects both identity and device SSH rules.
	w.state.Quarantined = map[string]quarantinedDevice{"2": {Reason: "key drift"}}
	assertRejected("quarantined destination (identity)", map[string]any{
		"type": "identity", "source_user_id": aliceID, "destination_id": "2", "user": "deploy", "action": "accept",
	}, "quarantined")
	assertRejected("quarantined destination (device)", map[string]any{
		"type": "device", "source_id": "1", "destination_id": "2", "user": "deploy", "action": "accept",
	}, "quarantined")

	// Quarantined source rejects device SSH rules.
	w.state.Quarantined = map[string]quarantinedDevice{"1": {Reason: "key drift"}}
	assertRejected("quarantined source (device)", map[string]any{
		"type": "device", "source_id": "1", "destination_id": "2", "user": "deploy", "action": "accept",
	}, "quarantined")
	w.state.Quarantined = nil

	// Expired destination receipt rejects both identity and device SSH rules.
	origDst := w.state.Receipts["2"]
	expiredDst := origDst
	expiredDst.Expiry = "2020-01-01T00:00:00Z"
	w.state.Receipts["2"] = expiredDst
	assertRejected("expired destination (identity)", map[string]any{
		"type": "identity", "source_user_id": aliceID, "destination_id": "2", "user": "deploy", "action": "accept",
	}, "expired")
	assertRejected("expired destination (device)", map[string]any{
		"type": "device", "source_id": "1", "destination_id": "2", "user": "deploy", "action": "accept",
	}, "expired")
	w.state.Receipts["2"] = origDst

	// Expired source receipt rejects device SSH rules.
	origSrc := w.state.Receipts["1"]
	expiredSrc := origSrc
	expiredSrc.Expiry = "2020-01-01T00:00:00Z"
	w.state.Receipts["1"] = expiredSrc
	assertRejected("expired source (device)", map[string]any{
		"type": "device", "source_id": "1", "destination_id": "2", "user": "deploy", "action": "accept",
	}, "expired")
	w.state.Receipts["1"] = origSrc
}

func TestSSHProposeRejectsPrivilegedTCP22IdentityRuleAllowsDeviceRule(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Services = []serviceDefinition{
		{Name: "Bastion SSH", Destination: "2", Port: "tcp:22", Privileged: true},
	}
	aliceID := permissionIdentity("accounts.google.com/subject-1")
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Identity SSH rule targeting a privileged tcp:22 destination must be rejected.
	r := f.request("ssh-propose", map[string]any{
		"ssh_operation": "add",
		"ssh_rule": map[string]any{
			"type":           "identity",
			"source_user_id": aliceID,
			"destination_id": "2",
			"user":           "deploy",
			"action":         "accept",
		},
		"revision":  v.Revision,
		"inventory": v.Inventory,
	})
	if r.Code != 409 {
		t.Fatalf("expected 409 for privileged tcp:22 identity rule, got %d: %s", r.Code, r.Body.String())
	}
	bodyLower := strings.ToLower(r.Body.String())
	if !strings.Contains(bodyLower, "privileged") || !strings.Contains(bodyLower, "device") {
		t.Fatalf("expected error directing admin to use per-device SSH rule, got %s", r.Body.String())
	}

	// Explicit per-device SSH rule targeting the same privileged tcp:22 destination must succeed.
	r = f.request("ssh-propose", map[string]any{
		"ssh_operation": "add",
		"ssh_rule": map[string]any{
			"type":           "device",
			"source_id":      "1",
			"destination_id": "2",
			"user":           "deploy",
			"action":         "accept",
		},
		"revision":  v.Revision,
		"inventory": v.Inventory,
	})
	if r.Code != 200 {
		t.Fatalf("expected 200 for per-device SSH rule on privileged tcp:22 destination, got %d: %s", r.Code, r.Body.String())
	}
}
