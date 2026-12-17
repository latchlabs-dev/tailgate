package main

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCheckpointsFilePermissionsBoundsAndFingerprintRedaction(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)

	cpPath := f.a.workflow.checkpointPath()
	info, err := os.Lstat(cpPath)
	if err != nil {
		t.Fatalf("expected sibling checkpoints file at %s: %v", cpPath, err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 mode on checkpoints file, got %o", info.Mode().Perm())
	}

	// Verify GET /api/workflow/checkpoints redacts all receipt fingerprints.
	rec := call(f.a, "GET", "/api/workflow/checkpoints", "", f.cookie, "", f.a.o.origin, "127.0.0.1:18100")
	if rec.Code != 200 {
		t.Fatalf("GET /api/workflow/checkpoints failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), f.a.workflow.state.Receipts["1"].Fingerprint) {
		t.Fatal("checkpoints endpoint leaked receipt fingerprint")
	}
	var resp struct {
		Checkpoints []policyCheckpointView `json:"checkpoints"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || len(resp.Checkpoints) == 0 {
		t.Fatalf("expected at least 1 checkpoint view, got %s", rec.Body.String())
	}

	// Verify ring buffer caps at maxPolicyCheckpoints (25) without inflating approvals.json.
	for i := uint64(100); i < 135; i++ {
		st := f.a.workflow.state
		st.Revision = i
		f.a.workflow.recordCheckpoint(st, "admin@example.com", "test checkpoint", "", "")
	}
	ledger, err := readCheckpointsFile(cpPath)
	if err != nil {
		t.Fatalf("readCheckpointsFile: %v", err)
	}
	if len(ledger.Checkpoints) != maxPolicyCheckpoints {
		t.Fatalf("expected checkpoint ring buffer capped at %d, got %d", maxPolicyCheckpoints, len(ledger.Checkpoints))
	}
	if ledger.Checkpoints[0].Revision != 110 || ledger.Checkpoints[len(ledger.Checkpoints)-1].Revision != 134 {
		t.Fatalf("unexpected ring buffer range: first=%d last=%d", ledger.Checkpoints[0].Revision, ledger.Checkpoints[len(ledger.Checkpoints)-1].Revision)
	}
}

func TestRollbackRestoresPolicyAndTaxonomySafelyWithoutResurrectingRevoked(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")
	addApprovedCompanyMember(t, f, "subject-2", "bob@example.com")

	addFixtureNode(f, "3", "alice-laptop-2", "key-alice-3", "subject-1", "alice@example.com")
	addFixtureNode(f, "5", "bob-laptop", "key-bob-5", "subject-2", "bob@example.com")

	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Devices = append(plan.Devices, "3", "5")
	plan.Teams = []accessTeam{}
	plan.Grants = []accessGrant{}
	pid := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": pid}); r.Code != 200 {
		t.Fatalf("approve extra devices failed: %s", r.Body.String())
	}

	// Classify devices and grant PrivilegedApproved to 1, 3, and 5.
	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "3", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "5", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "germany"}},
		},
	})
	var taxRes taxonomyProposalResult
	_ = json.Unmarshal(tr.Body.Bytes(), &taxRes)
	_ = f.request("approve", map[string]string{"id": taxRes.ProposalID})

	v = wfSnapshot(t, f)
	pr := f.request("privileged-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", PrivilegedApproved: boolPtr(true)},
			{DeviceID: "3", PrivilegedApproved: boolPtr(true)},
			{DeviceID: "5", PrivilegedApproved: boolPtr(true)},
		},
	})
	var privRes taxonomyProposalResult
	_ = json.Unmarshal(pr.Body.Bytes(), &privRes)
	_ = f.request("approve", map[string]string{"id": privRes.ProposalID})

	aliceID := permissionIdentity("accounts.google.com/subject-1")
	bobID := permissionIdentity("accounts.google.com/subject-2")

	// Apply dynamic SSH rule for devops (Alice + Bob) -> germany-servers (#2).
	v = wfSnapshot(t, f)
	sshPol := dynamicPolicy{
		IdentityGroups: []identityGroup{{Name: "devops", UserIDs: []string{aliceID, bobID}}},
		DynamicGroups:  []dynamicGroup{{Name: "germany-servers", Match: dynamicGroupMatch{AssetTypes: []string{"server"}, Countries: []string{"germany"}}}},
		Rules: []dynamicAccessRule{{
			ID:          "devops-ssh",
			Kind:        "ssh",
			Name:        "DevOps SSH",
			Source:      dynamicSelector{Kind: "identity_group", Name: "devops"},
			Destination: dynamicSelector{Kind: "dynamic_group", Name: "germany-servers"},
			SSHUsers:    []string{"devops"},
			Privileged:  true,
			Enabled:     true,
		}},
	}
	pdr := f.request("privileged-dynamic-propose", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"dynamic_policy": sshPol,
	})
	var dynRes dynamicProposalResult
	_ = json.Unmarshal(pdr.Body.Bytes(), &dynRes)
	if ar := f.request("approve", map[string]string{"id": dynRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve devops-ssh failed: %s", ar.Body.String())
	}
	goodRev := f.a.workflow.state.Revision

	// Now make breaking changes + revoke device #3 + revoke Bob's company access!
	// 1. Revoke device #3.
	if rr := f.request("revoke", map[string]string{"id": "3"}); rr.Code != 200 {
		t.Fatalf("revoke device 3 failed: %s", rr.Body.String())
	}
	// 2. Revoke Bob's company request.
	f.a.workflow.mu.Lock()
	for i := range f.a.workflow.state.Requests {
		if f.a.workflow.state.Requests[i].Subject == "subject-2" {
			f.a.workflow.state.Requests[i].Status = "revoked"
			f.a.workflow.state.Requests[i].ReviewedAt = time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
		}
	}
	_ = f.a.workflow.store.write(f.a.workflow.state)
	f.a.workflow.mu.Unlock()

	// 3. Accidentally delete devops-ssh rule and set server #2 country to unknown.
	v = wfSnapshot(t, f)
	emptyRulesPol := cloneDynamicPolicy(sshPol)
	emptyRulesPol.IdentityGroups[0].UserIDs = []string{aliceID}
	emptyRulesPol.Rules = []dynamicAccessRule{}
	rm := f.request("privileged-dynamic-propose", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"dynamic_policy": emptyRulesPol,
	})
	if rm.Code != 200 {
		t.Fatalf("remove devops-ssh failed: %d %s", rm.Code, rm.Body.String())
	}
	var rmRes dynamicProposalResult
	_ = json.Unmarshal(rm.Body.Bytes(), &rmRes)
	_ = f.request("approve", map[string]string{"id": rmRes.ProposalID})

	v = wfSnapshot(t, f)
	badTax := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "unknown"}},
		},
	})
	var badTaxRes taxonomyProposalResult
	_ = json.Unmarshal(badTax.Body.Bytes(), &badTaxRes)
	_ = f.request("approve", map[string]string{"id": badTaxRes.ProposalID})

	// Propose rollback back to goodRev!
	v = wfSnapshot(t, f)
	rb := f.request("rollback-propose", map[string]any{
		"revision":          v.Revision,
		"inventory":         v.Inventory,
		"rollback_revision": goodRev,
		"comment":           "Restore devops SSH after accidental removal",
	})
	if rb.Code != 200 {
		t.Fatalf("rollback-propose failed: %d %s", rb.Code, rb.Body.String())
	}
	var rbRes rollbackProposalResult
	_ = json.Unmarshal(rb.Body.Bytes(), &rbRes)
	if rbRes.RollbackRevision != goodRev || !rbRes.PrivilegedImpact {
		t.Fatalf("expected rollback to rev %d with PrivilegedImpact=true, got %+v", goodRev, rbRes)
	}
	if rbRes.SkippedUsers != 1 {
		t.Fatalf("expected revoked Bob skipped from identity group (skipped_users=1), got %+v", rbRes)
	}
	foundSkipped3 := false
	for _, s := range rbRes.SkippedDevices {
		if s.DeviceID == "3" {
			foundSkipped3 = true
		}
	}
	if !foundSkipped3 {
		t.Fatalf("expected revoked device #3 in skipped_devices, got %+v", rbRes.SkippedDevices)
	}

	// Approve rollback and verify:
	// - Alice #1 -> Server #2 SSH restored!
	// - Revoked device #3 is NOT in Plan.Devices and has NO SSH/grants!
	// - Revoked Bob (#5) is NOT in devops and has NO SSH/grants!
	if ar := f.request("approve", map[string]string{"id": rbRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve rollback failed: %s", ar.Body.String())
	}
	if slices.Contains(f.a.workflow.state.Plan.Devices, "3") {
		t.Fatal("rollback resurrected revoked device #3 into Plan.Devices!")
	}
	if f.a.workflow.state.Receipts["3"].PrivilegedApproved {
		t.Fatal("rollback restored PrivilegedApproved on revoked device #3!")
	}
	if slices.Contains(f.a.workflow.state.IdentityGroups[0].UserIDs, bobID) {
		t.Fatal("rollback resurrected revoked user Bob in devops!")
	}
	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag2 := f.a.workflow.state.Receipts["2"].Tag
	tag3 := f.a.workflow.state.Receipts["3"].Tag
	tag5 := f.a.workflow.state.Receipts["5"].Tag
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:22") || !policyHasSSH(t, f.policy, tag1, tag2, "devops") {
		t.Fatalf("expected Alice #1 -> Server #2 SSH restored after rollback: %s", f.policy)
	}
	if policyHasTagGrant(t, f.policy, tag3, tag2, "tcp:22") || policyHasSSH(t, f.policy, tag3, tag2, "devops") {
		t.Fatalf("revoked device #3 leaked into policy after rollback: %s", f.policy)
	}
	if policyHasTagGrant(t, f.policy, tag5, tag2, "tcp:22") || policyHasSSH(t, f.policy, tag5, tag2, "devops") {
		t.Fatalf("revoked user Bob device #5 leaked into policy after rollback: %s", f.policy)
	}
}

func TestOperatorRollbackPreviewAndApply(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	baseRev := f.a.workflow.state.Revision

	// Classify server #2 as Germany.
	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "uat-server", Hosting: "hetzner", Country: "germany"}},
		},
	})
	var taxRes taxonomyProposalResult
	_ = json.Unmarshal(tr.Body.Bytes(), &taxRes)
	_ = f.request("approve", map[string]string{"id": taxRes.ProposalID})

	// Headless operator rollback preview + apply back to baseRev (reverts #2 back to unknown).
	req := operatorRequest{
		Actor:            "operator:recovery",
		Comment:          "Rollback test via operator socket",
		RollbackRevision: baseRev,
	}
	preview, err := f.a.executeOperatorRequest(context.Background(), req, false)
	if err != nil {
		t.Fatalf("operator rollback preview failed: %v", err)
	}
	req.Revision = preview["revision"].(uint64)
	req.Inventory = preview["inventory"].(string)
	applied, err := f.a.executeOperatorRequest(context.Background(), req, true)
	if err != nil {
		t.Fatalf("operator rollback apply failed: %v", err)
	}
	if applied["status"] != "approved" {
		t.Fatalf("expected approved status, got %+v", applied)
	}
	if f.a.workflow.state.Receipts["2"].Taxonomy.Country != "unknown" {
		t.Fatalf("expected device #2 reverted to unknown country, got %+v", f.a.workflow.state.Receipts["2"].Taxonomy)
	}
}
