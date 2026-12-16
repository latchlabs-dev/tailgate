package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestSharedLoginTransfer(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	old := w.state.Receipts["1"]
	n := &f.nodes[0]
	n.Tags = nil
	n.UserIdentity = enrolledCompanyNode("9", "new@example.com", "subject-9").UserIdentity
	approved := approvedCompanyRequest("new@example.com", "subject-9", nil)
	approved.ReviewedAt = time.Now().UTC().Format(time.RFC3339Nano)
	revoked := approved
	revoked.ID = randomToken()
	revoked.Status = "revoked"
	revoked.ReviewedAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	w.state.Requests = []companyRequest{revoked, approved}
	if _, ok := w.transferCandidate(*n); ok {
		t.Fatal("active personal device")
	}
	old.DeviceClass = "shared"
	old.ExcludeUserGrants = true
	w.state.Receipts["1"] = old
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatal(err)
	}
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v.Devices[0].TransferTo != "new@example.com" {
		t.Fatal("missing candidate", v.Devices[0])
	}
	for _, change := range []func(*approvalNode){
		func(a *approvalNode) { a.MachineKey = "foreign" },
		func(a *approvalNode) { a.Tags = []string{"tag:other"} },
		func(a *approvalNode) { a.UserIdentity.ProviderID = "https://accounts.google.com/other" },
		func(a *approvalNode) { a.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) },
	} {
		bad := *n
		change(&bad)
		if _, ok := w.transferCandidate(bad); ok {
			t.Fatal("invalid transfer")
		}
	}
	tr := sharedTransfer{"1", old.Original.Email, "new@example.com"}
	req := operatorRequest{Actor: "operator:test", Transfer: &tr, Revision: v.Revision}
	if _, err := f.a.executeOperatorRequest(context.Background(), req, false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.executeOperatorRequest(context.Background(), req, true); err == nil {
		t.Fatal("missing inventory")
	}
	payload := map[string]any{"transfer": tr, "revision": v.Revision, "inventory": v.Inventory}
	if r := f.request("transfer-shared", payload); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	got := w.state.Receipts["1"]
	if got.Tag != old.Tag || got.Fingerprint != old.Fingerprint || got.Original.Email != tr.To || !got.excludesUserGrants() || got.ExpiryDisabled || len(w.state.Quarantined) > 0 || !strings.Contains(f.policy, old.Tag) {
		t.Fatal("binding or restoration failed", w.state.Quarantined)
	}
	if r := f.request("transfer-shared", payload); r.Code == 200 {
		t.Fatal("replay")
	}
	revoked.ReviewedAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	w.state.Requests = []companyRequest{approved, revoked}
	if !w.renewalDenied(got) {
		t.Fatal("revocation ignored")
	}
	if ok, _ := w.eligible(*n); ok {
		t.Fatal("revoked login eligible")
	}
}

func TestParkedSharedTransferDoesNotAdmit(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	old := w.state.Receipts["1"]
	w.state.Plan = withoutDevice(w.state.Plan, "1")
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
		t.Fatal(err)
	}
	n := &f.nodes[0]
	n.Tags = nil
	n.UserIdentity = enrolledCompanyNode("9", "new@example.com", "subject-9").UserIdentity
	approved := approvedCompanyRequest("new@example.com", "subject-9", nil)
	approved.ReviewedAt = time.Now().UTC().Format(time.RFC3339Nano)
	w.state.Requests = []companyRequest{approved}
	before := f.policy
	tr := sharedTransfer{"1", old.Original.Email, "new@example.com"}
	req := operatorRequest{Actor: "operator:test", Transfer: &tr, Revision: w.state.Revision}
	v, err := f.a.executeOperatorRequest(context.Background(), req, false)
	if err != nil {
		t.Fatal(err)
	}
	req.Inventory = v["inventory"].(string)
	if _, err = f.a.executeOperatorRequest(context.Background(), req, true); err != nil {
		t.Fatal(err)
	}
	if len(n.Tags) != 0 || before != f.policy || w.state.Receipts["1"].Original.Email != tr.To || w.classChangeCandidate("1", false, f.nodes) {
		t.Fatal("parked device received access or can inherit personal rights")
	}
}
