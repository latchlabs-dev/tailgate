package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestSSHIdentityAdmitsLaterDevicesForOneReviewedService(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	rule := sshIdentityAccess{
		Subject: "reviewer", Email: "reviewer@example.com", Destination: "2",
		DestinationFingerprint: w.state.Receipts["2"].Fingerprint, User: "review",
	}
	w.sshIdentityAccess = []sshIdentityAccess{rule}
	id := permissionIdentity("accounts.google.com/reviewer")

	f.nodes = append(f.nodes, enrolledCompanyNode("3", rule.Email, rule.Subject))
	runAutomaticAdmission(t, f)
	if slices.Contains(w.state.Plan.Devices, "3") {
		t.Fatal("identity rule alone admitted a device")
	}

	w.state.Services = []serviceDefinition{{Name: "Review SSH", Destination: "2", Port: "tcp:22"}}
	_, access, err := w.withUserService(f.nodes, w.state.UserAccess, userServiceAccess{
		Destination: "2", Port: "tcp:22", Users: []string{id},
	})
	if err != nil {
		t.Fatal(err)
	}
	w.state.UserAccess = access
	f.nodes = append(f.nodes, enrolledCompanyNode("4", rule.Email, "different-subject"))
	runAutomaticAdmission(t, f)
	f.nodes = append(f.nodes, enrolledCompanyNode("5", rule.Email, rule.Subject))
	runAutomaticAdmission(t, f)

	if !slices.Equal(w.state.Plan.Devices, []string{"1", "2", "3", "5"}) || len(w.state.Requests) != 0 {
		t.Fatalf("unexpected eligible devices or company membership: %+v", w.state.Plan)
	}
	var policy compiledPolicy
	err = json.Unmarshal([]byte(f.policy), &policy)
	if err != nil || len(policy.SSH) != 2 || len(policy.Grants) != 2 {
		t.Fatalf("unexpected policy: %+v (%v)", policy, err)
	}
	for i, node := range []string{"3", "5"} {
		ssh := policy.SSH[i]
		if !slices.Equal(ssh.Src, []string{w.state.Receipts[node].Tag}) ||
			!slices.Equal(ssh.Dst, []string{w.state.Receipts["2"].Tag}) ||
			!slices.Equal(ssh.Users, []string{"review"}) {
			t.Fatalf("unexpected SSH rule: %+v", ssh)
		}
	}

	// Removing TCP22 from a reviewed plan also removes both SSH logins.
	for i, grant := range w.state.Plan.Grants {
		if slices.Equal(grant.Ports, []string{"tcp:22"}) {
			w.state.Plan.Grants = slices.Delete(w.state.Plan.Grants, i, i+1)
			break
		}
	}
	for _, status := range w.sshAccessUnder(w.state.Plan) {
		if status.Active {
			t.Fatal("SSH survived withdrawal of TCP 22")
		}
	}
}

func TestNativeSSHIdentityUsesRealControllerPolicy(t *testing.T) {
	_, a, _, _ := nativeApprovalFixture(t)
	ctx := context.Background()
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byEmail := map[string]approvalNode{}
	for _, node := range nodes {
		byEmail[node.UserIdentity.Email] = node
	}
	src, dst := byEmail["alice@example.com"], byEmail["bob@example.com"]
	w := a.workflow
	initial := accessPlan{Devices: []string{dst.ID}}
	w.state.Proposals = []accessProposal{{
		ID: "initial", Inventory: inventoryDigest(nodes), Status: "pending", Plan: initial,
	}}
	if err := a.applyProposal(ctx, "initial", "test"); err != nil {
		t.Fatal(err)
	}
	w.sshIdentityAccess = []sshIdentityAccess{{
		Subject: "test-native-alice", Email: "alice@example.com", Destination: dst.ID,
		DestinationFingerprint: nodeFingerprint(dst), User: "review",
	}}
	nodes, err = a.approvalInventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inventory := inventoryDigest(nodes)
	if err := a.saveService(ctx, serviceDefinition{
		Name: "Review SSH", Destination: dst.ID, Port: "tcp:22",
	}, w.state.Revision, inventory, "test"); err != nil {
		t.Fatal(err)
	}
	req := operatorRequest{
		Actor: "operator:test", Revision: w.state.Revision,
		UserService: &userServiceAccess{
			Destination: dst.ID, Port: "tcp:22",
			Users: []string{permissionIdentity("accounts.google.com/test-native-alice")},
		},
	}
	data, _ := json.Marshal(req)
	path := credential(t, "identity-service-request.json", string(data))
	var review bytes.Buffer
	if err := a.operatorApproval(path, false, &review); err != nil {
		t.Fatal(err)
	}
	var result struct{ Inventory string }
	if err := json.Unmarshal(review.Bytes(), &result); err != nil || result.Inventory != inventory {
		t.Fatal("wrong review inventory", err)
	}
	req.Inventory = result.Inventory
	data, _ = json.Marshal(req)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.operatorApproval(path, true, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := a.admitApprovedCompanyDevices(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := a.currentPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var policy compiledPolicy
	if err := json.Unmarshal([]byte(raw), &policy); err != nil {
		t.Fatal(err)
	}
	if len(w.state.Plan.Devices) != 2 || len(policy.Grants) != 1 || len(policy.SSH) != 1 ||
		!slices.Equal(policy.SSH[0].Src, []string{w.state.Receipts[src.ID].Tag}) ||
		!slices.Equal(policy.SSH[0].Dst, []string{w.state.Receipts[dst.ID].Tag}) ||
		!slices.Equal(policy.SSH[0].Users, []string{"review"}) {
		t.Fatalf("native policy did not preserve the scoped Google identity rule: %s", raw)
	}
}
