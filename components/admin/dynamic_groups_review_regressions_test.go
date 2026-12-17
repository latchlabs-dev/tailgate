package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// C1: verifyInventoryBaseline / checkInstalledBaseline and withdrawInventory
// must include active dynamic grants so dynamic rules do not trigger false
// tamper alerts and withdrawing expired inventory grants preserves dynamic access.
func TestDynamicGroupsInventoryBaselineAndWithdrawPreserveDynamicGrants(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")

	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "uat-server", Hosting: "hetzner", Country: "germany"}},
		},
	})
	if tr.Code != 200 {
		t.Fatalf("taxonomy-propose failed: %d %s", tr.Code, tr.Body.String())
	}
	var taxRes taxonomyProposalResult
	_ = json.Unmarshal(tr.Body.Bytes(), &taxRes)
	if ar := f.request("approve", map[string]string{"id": taxRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("taxonomy approve failed: %s", ar.Body.String())
	}

	aliceID := permissionIdentity("accounts.google.com/subject-1")
	v = wfSnapshot(t, f)
	dynPol := dynamicPolicy{
		IdentityGroups: []identityGroup{{Name: "devs", UserIDs: []string{aliceID}}},
		DynamicGroups:  []dynamicGroup{{Name: "de-servers", Match: dynamicGroupMatch{AssetTypes: []string{"server"}, Countries: []string{"germany"}}}},
		Rules: []dynamicAccessRule{{
			ID:          "devs-http",
			Kind:        "app",
			Name:        "Devs HTTP",
			Source:      dynamicSelector{Kind: "identity_group", Name: "devs"},
			Destination: dynamicSelector{Kind: "dynamic_group", Name: "de-servers"},
			Ports:       []string{"tcp:8443"},
			Enabled:     true,
		}},
	}
	dr := f.request("dynamic-propose", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"dynamic_policy": dynPol,
	})
	if dr.Code != 200 {
		t.Fatalf("dynamic-propose failed: %d %s", dr.Code, dr.Body.String())
	}
	var dynRes dynamicProposalResult
	_ = json.Unmarshal(dr.Body.Bytes(), &dynRes)
	if ar := f.request("approve", map[string]string{"id": dynRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("dynamic approve failed: %s", ar.Body.String())
	}

	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag2 := f.a.workflow.state.Receipts["2"].Tag
	invGrant := compiledGrant{Src: []string{tag1}, Dst: []string{tag2}, IP: []string{"tcp:9000"}}

	// Simulate active inventory grant compiled after dynamic grants.
	f.a.workflow.mu.Lock()
	f.a.workflow.guardHeartbeat = credential(t, "heartbeat", f.a.workflow.store.path)
	f.a.workflow.inventoryAccess = &inventoryAccessConfig{Snapshot: privateFilename(t, "inv-c1.json"), MaxAgeSeconds: 600}
	f.a.workflow.state.InventoryGrants = []compiledGrant{invGrant}
	f.a.workflow.state.InventoryExpires = time.Now().Add(time.Hour).Unix()
	compiled, err := f.a.workflow.compileAccessWithDynamicAndServices(f.a.workflow.effectiveBaselinePlan(), f.a.workflow.allSSHAccess(nil), f.a.workflow.allSSHIdentityAccess(nil), nil, f.a.workflow.state.Services)
	if err != nil {
		f.a.workflow.mu.Unlock()
		t.Fatalf("compileAccessWithDynamicAndServices: %v", err)
	}
	f.policy = compiled
	f.a.workflow.state.PolicyHash, _ = canonicalPolicy(compiled)
	_ = f.a.workflow.store.write(f.a.workflow.state)
	f.a.workflow.mu.Unlock()

	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:9000") || !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:8443") {
		t.Fatalf("setup expected both dynamic tcp:8443 and inventory tcp:9000 grants: %s", f.policy)
	}

	// Expire inventory grants and withdraw: must drop tcp:9000 while keeping dynamic grant tcp:8443.
	f.a.workflow.mu.Lock()
	f.a.workflow.state.InventoryExpires = time.Now().Add(-time.Minute).Unix()
	_ = f.a.workflow.store.write(f.a.workflow.state)
	f.a.workflow.mu.Unlock()
	if err := f.a.withdrawInventory(context.Background()); err != nil {
		t.Fatalf("withdrawInventory failed: %v", err)
	}
	if policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:9000") {
		t.Fatalf("expected expired inventory grant tcp:9000 withdrawn: %s", f.policy)
	}
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:8443") {
		t.Fatalf("expected dynamic grant tcp:8443 preserved after inventory withdraw: %s", f.policy)
	}

	// checkInstalledBaseline must accept the baseline policy containing active dynamic grants (no false tamper!).
	if baseErr := f.a.checkInstalledBaseline(context.Background()); baseErr != nil {
		t.Fatalf("expected checkInstalledBaseline to succeed with active dynamic grants, got: %v", baseErr)
	}
}

// C2: Applying a taxonomy proposal must preserve active InventoryGrants via cloneWithReceipts.
func TestTaxonomyApplyPreservesInventoryGrants(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")

	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag2 := f.a.workflow.state.Receipts["2"].Tag
	invGrant := compiledGrant{Src: []string{tag1}, Dst: []string{tag2}, IP: []string{"tcp:9090"}}

	f.a.workflow.mu.Lock()
	f.a.workflow.guardHeartbeat = credential(t, "heartbeat", f.a.workflow.store.path)
	f.a.workflow.inventoryAccess = &inventoryAccessConfig{Snapshot: privateFilename(t, "inv-c2.json"), MaxAgeSeconds: 600}
	f.a.workflow.state.InventoryGrants = []compiledGrant{invGrant}
	f.a.workflow.state.InventoryExpires = time.Now().Add(time.Hour).Unix()
	compiled, err := f.a.workflow.compileAccessWithDynamicAndServices(f.a.workflow.effectiveBaselinePlan(), f.a.workflow.allSSHAccess(nil), f.a.workflow.allSSHIdentityAccess(nil), nil, f.a.workflow.state.Services)
	if err != nil {
		f.a.workflow.mu.Unlock()
		t.Fatalf("compile failed: %v", err)
	}
	f.policy = compiled
	f.a.workflow.state.PolicyHash, _ = canonicalPolicy(compiled)
	_ = f.a.workflow.store.write(f.a.workflow.state)
	f.a.workflow.mu.Unlock()
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:9090") {
		t.Fatalf("setup expected inventory grant tcp:9090 in policy: %s", f.policy)
	}

	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "germany"}},
		},
	})
	if tr.Code != 200 {
		t.Fatalf("taxonomy-propose failed: %d %s", tr.Code, tr.Body.String())
	}
	var taxRes taxonomyProposalResult
	_ = json.Unmarshal(tr.Body.Bytes(), &taxRes)
	if ar := f.request("approve", map[string]string{"id": taxRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("taxonomy approve failed: %s", ar.Body.String())
	}
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:9090") {
		t.Fatalf("taxonomy apply dropped active InventoryGrants from policy: %s", f.policy)
	}
}

// C3 & M3: Rollback must never elevate PrivilegedApproved false -> true, never
// revert a non-transferred shared device to personal-device, skip revoked owner
// devices, persist skipped metadata on the proposal, and flag PrivilegedImpact
// when restoring an enabled privileged/SSH rule even if 0 devices currently match.
func TestRollbackSafetyBlocksPrivElevationSharedRevertAndRevokedOwner(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")
	addApprovedCompanyMember(t, f, "subject-2", "bob@example.com")
	addFixtureNode(f, "3", "alice-shared", "key-alice-3", "subject-1", "alice@example.com")
	addFixtureNode(f, "5", "bob-laptop", "key-bob-5", "subject-2", "bob@example.com")

	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Devices = append(plan.Devices, "3", "5")
	plan.Teams = []accessTeam{}
	plan.Grants = []accessGrant{}
	pid := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": pid}); r.Code != 200 {
		t.Fatalf("approve extra devices failed: %s", r.Body.String())
	}

	// Classify #1, #3, #5 as personal-device and grant PrivilegedApproved on #1.
	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "3", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "5", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "germany"}},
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
		},
	})
	var privRes taxonomyProposalResult
	_ = json.Unmarshal(pr.Body.Bytes(), &privRes)
	_ = f.request("approve", map[string]string{"id": privRes.ProposalID})

	// Add an enabled SSH rule targeting an empty dynamic group (no matching servers yet).
	aliceID := permissionIdentity("accounts.google.com/subject-1")
	v = wfSnapshot(t, f)
	sshPol := dynamicPolicy{
		IdentityGroups: []identityGroup{{Name: "ops", UserIDs: []string{aliceID}}},
		DynamicGroups:  []dynamicGroup{{Name: "empty-db", Match: dynamicGroupMatch{AssetTypes: []string{"server"}, AssetRoles: []string{"database"}}}},
		Rules: []dynamicAccessRule{{
			ID:          "ops-db-ssh",
			Kind:        "ssh",
			Name:        "Ops DB SSH",
			Source:      dynamicSelector{Kind: "identity_group", Name: "ops"},
			Destination: dynamicSelector{Kind: "dynamic_group", Name: "empty-db"},
			SSHUsers:    []string{"ops"},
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
		t.Fatalf("approve ops-db-ssh failed: %s", ar.Body.String())
	}
	goodRev := f.a.workflow.state.Revision

	// Now:
	// 1. Revoke PrivilegedApproved on #1.
	v = wfSnapshot(t, f)
	revPriv := f.request("privileged-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", PrivilegedApproved: boolPtr(false)},
		},
	})
	var revPrivRes taxonomyProposalResult
	_ = json.Unmarshal(revPriv.Body.Bytes(), &revPrivRes)
	_ = f.request("approve", map[string]string{"id": revPrivRes.ProposalID})

	// 2. Reclassify #3 to shared-device (without TransferApproval).
	v = wfSnapshot(t, f)
	sh := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "3", Taxonomy: &deviceTaxonomy{AssetType: "shared-device", AssetRole: "kiosk", Hosting: "on-prem", Country: "japan"}},
		},
	})
	var shRes taxonomyProposalResult
	_ = json.Unmarshal(sh.Body.Bytes(), &shRes)
	_ = f.request("approve", map[string]string{"id": shRes.ProposalID})

	// 3. Revoke Bob's company access (subject-2) while leaving #5 in Plan.Devices for this test.
	f.a.workflow.mu.Lock()
	for i := range f.a.workflow.state.Requests {
		if f.a.workflow.state.Requests[i].Subject == "subject-2" {
			f.a.workflow.state.Requests[i].Status = "revoked"
			f.a.workflow.state.Requests[i].ReviewedAt = time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
		}
	}
	_ = f.a.workflow.store.write(f.a.workflow.state)
	f.a.workflow.mu.Unlock()

	// 4. Remove ops-db-ssh rule.
	v = wfSnapshot(t, f)
	rmPol := cloneDynamicPolicy(sshPol)
	rmPol.Rules = []dynamicAccessRule{}
	rm := f.request("privileged-dynamic-propose", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"dynamic_policy": rmPol,
	})
	var rmRes dynamicProposalResult
	_ = json.Unmarshal(rm.Body.Bytes(), &rmRes)
	_ = f.request("approve", map[string]string{"id": rmRes.ProposalID})

	// Propose rollback to goodRev!
	v = wfSnapshot(t, f)
	rb := f.request("rollback-propose", map[string]any{
		"revision":          v.Revision,
		"inventory":         v.Inventory,
		"rollback_revision": goodRev,
	})
	if rb.Code != 200 {
		t.Fatalf("rollback-propose failed: %d %s", rb.Code, rb.Body.String())
	}
	var rbRes rollbackProposalResult
	_ = json.Unmarshal(rb.Body.Bytes(), &rbRes)

	// M3: Even though empty-db matches 0 servers, restoring an enabled SSH rule MUST set PrivilegedImpact=true.
	if !rbRes.PrivilegedImpact {
		t.Fatalf("expected PrivilegedImpact=true when restoring enabled SSH rule matching 0 servers")
	}

	// Verify skipped reasons for #1 (priv elevation blocked), #3 (shared revert blocked), #5 (revoked owner).
	skippedByID := map[string]string{}
	for _, s := range rbRes.SkippedDevices {
		skippedByID[s.DeviceID] = s.Reason
	}
	if !strings.Contains(skippedByID["1"], "privileged authorization") {
		t.Fatalf("expected #1 skipped for privileged elevation, got %+v", rbRes.SkippedDevices)
	}
	if !strings.Contains(skippedByID["3"], "shared device") {
		t.Fatalf("expected #3 skipped for shared->personal revert, got %+v", rbRes.SkippedDevices)
	}
	if !strings.Contains(skippedByID["5"], "revoked") {
		t.Fatalf("expected #5 skipped for revoked owner, got %+v", rbRes.SkippedDevices)
	}

	// Verify proposal persisted RollbackSkippedDevices for UI review.
	snap := wfSnapshot(t, f)
	var foundProp *accessProposal
	for i := range snap.Proposals {
		if snap.Proposals[i].ID == rbRes.ProposalID {
			foundProp = &snap.Proposals[i]
			break
		}
	}
	if foundProp == nil || len(foundProp.RollbackSkippedDevices) < 3 {
		t.Fatalf("expected RollbackSkippedDevices persisted on proposal, got %+v", foundProp)
	}

	// Approve rollback and verify invariants held!
	if ar := f.request("approve", map[string]string{"id": rbRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve rollback failed: %s", ar.Body.String())
	}
	if f.a.workflow.state.Receipts["1"].PrivilegedApproved {
		t.Fatal("rollback illegally re-elevated PrivilegedApproved false -> true on #1")
	}
	if !f.a.workflow.state.Receipts["3"].excludesUserGrants() || f.a.workflow.state.Receipts["3"].Taxonomy.AssetType != "shared-device" {
		t.Fatalf("rollback illegally reverted shared device #3 to personal: %+v", f.a.workflow.state.Receipts["3"])
	}
}

// C4: Rollback with >64 taxonomy changes must pass validation, apply, and reload via loadWorkflow.
func TestRollbackWithOver64TaxonomyChangesPersistsAndReloads(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")

	// Add 68 extra nodes so total > 64.
	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Teams = []accessTeam{}
	plan.Grants = []accessGrant{}
	nowRFC := time.Now().UTC().Format(time.RFC3339)
	f.a.workflow.mu.Lock()
	for i := 10; i < 78; i++ {
		id := fmt.Sprintf("%d", i)
		addFixtureNode(f, id, "srv-"+id, "key-srv-"+id, "subject-1", "alice@example.com")
		tag := "tag:tailgate-" + digest("tag-"+id)[:32]
		f.mu.Lock()
		n := &f.nodes[len(f.nodes)-1]
		n.Tags = []string{tag}
		fp := nodeFingerprint(*n)
		f.mu.Unlock()
		plan.Devices = append(plan.Devices, id)
		f.a.workflow.state.Receipts[id] = deviceReceipt{
			ID:                id,
			Fingerprint:       fp,
			Tag:               tag,
			Original:          user{Name: "alice", Email: "alice@example.com", Provider: "oidc"},
			ProviderID:        "accounts.google.com/subject-1",
			Expiry:            time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
			ApprovedAt:        nowRFC,
			DeviceClass:       "shared",
			ExcludeUserGrants: true,
			Taxonomy:          &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "germany"},
		}
	}
	f.a.workflow.state.Plan = plan
	f.a.workflow.state.Revision++
	_ = f.a.workflow.store.write(f.a.workflow.state)
	baseRev := f.a.workflow.state.Revision
	f.a.workflow.recordCheckpoint(f.a.workflow.state, "admin@example.com", "bulk baseline", "", "")

	// Mutate all 68 devices' Country from germany -> japan.
	for i := 10; i < 78; i++ {
		id := fmt.Sprintf("%d", i)
		r := f.a.workflow.state.Receipts[id]
		r.Taxonomy.Country = "japan"
		f.a.workflow.state.Receipts[id] = r
	}
	f.a.workflow.state.Revision++
	_ = f.a.workflow.store.write(f.a.workflow.state)
	f.a.workflow.mu.Unlock()

	v := wfSnapshot(t, f)
	rb := f.request("rollback-propose", map[string]any{
		"revision":          v.Revision,
		"inventory":         v.Inventory,
		"rollback_revision": baseRev,
	})
	if rb.Code != 200 {
		t.Fatalf("expected rollback with 68 taxonomy changes to succeed, got %d: %s", rb.Code, rb.Body.String())
	}
	var rbRes rollbackProposalResult
	_ = json.Unmarshal(rb.Body.Bytes(), &rbRes)
	if len(rbRes.TaxonomyDiffs) != 68 {
		t.Fatalf("expected 68 taxonomy diffs, got %d", len(rbRes.TaxonomyDiffs))
	}

	// Verify loadWorkflow reloads the state cleanly while the >64-change rollback proposal is stored!
	cfgPath := filepath.Join(filepath.Dir(f.a.workflow.store.path), "reload-wf.json")
	cfgBytes, _ := json.Marshal(map[string]any{
		"state_path":      f.a.workflow.store.path,
		"allowed_domains": []string{"example.com"},
	})
	if err := os.WriteFile(cfgPath, cfgBytes, 0600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	f.a.workflow.store.close()
	reloaded, err := loadWorkflow(cfgPath)
	if err != nil {
		t.Fatalf("loadWorkflow failed with >64-change rollback proposal: %v", err)
	}
	reloaded.store.close()
}

// H1, H2, H3: Wide explicit port ranges, identity_group/my-devices destinations
// with privileged services, quarantined sensitive destinations, and indirect
// widening of privileged-referenced groups/profiles must all require privileged lane.
func TestDynamicPolicyPrivilegeGatesWidePortsAllDestinationsAndIndirectWidening(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")
	addApprovedCompanyMember(t, f, "subject-2", "bob@example.com")
	addFixtureNode(f, "3", "bob-laptop", "key-bob-3", "subject-2", "bob@example.com")

	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Devices = append(plan.Devices, "3")
	plan.Teams = []accessTeam{}
	plan.Grants = []accessGrant{}
	pid := f.propose(t, plan)
	_ = f.request("approve", map[string]string{"id": pid})

	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "germany"}},
			{DeviceID: "3", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
		},
	})
	var taxRes taxonomyProposalResult
	_ = json.Unmarshal(tr.Body.Bytes(), &taxRes)
	_ = f.request("approve", map[string]string{"id": taxRes.ProposalID})

	aliceID := permissionIdentity("accounts.google.com/subject-1")
	bobID := permissionIdentity("accounts.google.com/subject-2")

	// H1: Wide explicit port range mimicking all-non-ssh on a group rule must be rejected on standard lane.
	v = wfSnapshot(t, f)
	widePol := dynamicPolicy{
		IdentityGroups: []identityGroup{{Name: "devs", UserIDs: []string{aliceID}}},
		DynamicGroups:  []dynamicGroup{{Name: "de-apps", Match: dynamicGroupMatch{AssetTypes: []string{"server"}, Countries: []string{"germany"}}}},
		PortProfiles:   []portProfile{{Name: "sneaky-all", Ports: []string{"tcp:1-21", "tcp:23-65535"}}},
		Rules: []dynamicAccessRule{{
			ID:           "wide-app",
			Kind:         "app",
			Name:         "Wide Ports",
			Source:       dynamicSelector{Kind: "identity_group", Name: "devs"},
			Destination:  dynamicSelector{Kind: "dynamic_group", Name: "de-apps"},
			PortProfiles: []string{"sneaky-all"},
			Enabled:      true,
		}},
	}
	if r := f.request("dynamic-propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "dynamic_policy": widePol}); r.Code != 409 {
		t.Fatalf("H1: expected wide port range rejected on standard lane (409), got %d %s", r.Code, r.Body.String())
	}

	// H2: Rule targeting identity_group whose member device #3 hosts a Privileged: true service must be rejected on standard lane.
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Services = []serviceDefinition{{Name: "admin-api", Destination: "3", Port: "tcp:9443", Privileged: true}}
	_ = f.a.workflow.store.write(f.a.workflow.state)
	f.a.workflow.mu.Unlock()

	v = wfSnapshot(t, f)
	igDstPol := dynamicPolicy{
		IdentityGroups: []identityGroup{
			{Name: "devs", UserIDs: []string{aliceID}},
			{Name: "bobs", UserIDs: []string{bobID}},
		},
		Rules: []dynamicAccessRule{{
			ID:          "to-bob-priv-svc",
			Kind:        "app",
			Name:        "Devs to Bob",
			Source:      dynamicSelector{Kind: "identity_group", Name: "devs"},
			Destination: dynamicSelector{Kind: "identity_group", Name: "bobs"},
			Ports:       []string{"tcp:9443"},
			Enabled:     true,
		}},
	}
	if r := f.request("dynamic-propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "dynamic_policy": igDstPol}); r.Code != 409 {
		t.Fatalf("H2: expected identity_group destination overlapping privileged service rejected on standard lane (409), got %d %s", r.Code, r.Body.String())
	}

	// H3: Create a disabled SSH rule referencing identity_group "ops" and dynamic_group "de-apps" and port_profile "admin-ports" via privileged lane.
	v = wfSnapshot(t, f)
	privPol := dynamicPolicy{
		IdentityGroups: []identityGroup{{Name: "ops", UserIDs: []string{aliceID}}},
		DynamicGroups:  []dynamicGroup{{Name: "de-apps", Match: dynamicGroupMatch{AssetTypes: []string{"server"}, Countries: []string{"germany"}}}},
		PortProfiles:   []portProfile{{Name: "admin-ports", Ports: []string{"tcp:8443"}}},
		Rules: []dynamicAccessRule{
			{
				ID:          "ops-ssh",
				Kind:        "ssh",
				Name:        "Ops SSH",
				Source:      dynamicSelector{Kind: "identity_group", Name: "ops"},
				Destination: dynamicSelector{Kind: "dynamic_group", Name: "de-apps"},
				SSHUsers:    []string{"ops"},
				Privileged:  true,
				Enabled:     false, // disabled!
			},
			{
				ID:           "ops-priv-app",
				Kind:         "app",
				Name:         "Ops Priv App",
				Source:       dynamicSelector{Kind: "identity_group", Name: "ops"},
				Destination:  dynamicSelector{Kind: "dynamic_group", Name: "de-apps"},
				PortProfiles: []string{"admin-ports"},
				Privileged:   true,
				Enabled:      false,
			},
		},
	}
	pr := f.request("privileged-dynamic-propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "dynamic_policy": privPol})
	if pr.Code != 200 {
		t.Fatalf("setup privileged-dynamic-propose failed: %d %s", pr.Code, pr.Body.String())
	}
	var pRes dynamicProposalResult
	_ = json.Unmarshal(pr.Body.Bytes(), &pRes)
	if ar := f.request("approve", map[string]string{"id": pRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve setup privPol failed: %s", ar.Body.String())
	}

	// Now try adding Bob to "ops" via standard dynamic-propose -> MUST BE REJECTED (even though ops-ssh is disabled!).
	v = wfSnapshot(t, f)
	widenIG := cloneDynamicPolicy(privPol)
	widenIG.IdentityGroups[0].UserIDs = []string{aliceID, bobID}
	if r := f.request("dynamic-propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "dynamic_policy": widenIG}); r.Code != 409 {
		t.Fatalf("H3: expected adding member to privileged-referenced identity group rejected on standard lane, got %d %s", r.Code, r.Body.String())
	}
	// Adding Bob via privileged-dynamic-propose MUST SUCCEED.
	if r := f.request("privileged-dynamic-propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "dynamic_policy": widenIG}); r.Code != 200 {
		t.Fatalf("H3: expected adding member to privileged-referenced identity group accepted on privileged lane, got %d %s", r.Code, r.Body.String())
	}

	// Widening port profile "admin-ports" via standard lane -> MUST BE REJECTED.
	widenPP := cloneDynamicPolicy(privPol)
	widenPP.PortProfiles[0].Ports = []string{"tcp:8443", "tcp:9000"}
	if r := f.request("dynamic-propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "dynamic_policy": widenPP}); r.Code != 409 {
		t.Fatalf("H3: expected widening privileged-referenced port profile rejected on standard lane, got %d %s", r.Code, r.Body.String())
	}

	// Modifying dynamic_group "de-apps" selector via standard lane -> MUST BE REJECTED.
	widenDG := cloneDynamicPolicy(privPol)
	widenDG.DynamicGroups[0].Match.Countries = []string{"germany", "japan"}
	if r := f.request("dynamic-propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "dynamic_policy": widenDG}); r.Code != 409 {
		t.Fatalf("H3: expected modifying privileged-referenced dynamic group rejected on standard lane, got %d %s", r.Code, r.Body.String())
	}

	// H3: Quarantined server #2 with sensitive role "database" must STILL trigger privileged gate on standard lane.
	f.a.workflow.mu.Lock()
	r2 := f.a.workflow.state.Receipts["2"]
	r2.Taxonomy.AssetRole = "database"
	f.a.workflow.state.Receipts["2"] = r2
	f.a.workflow.state.Quarantined = map[string]quarantinedDevice{"2": {ID: "2", Reason: "test quarantine"}}
	_ = f.a.workflow.store.write(f.a.workflow.state)
	f.a.workflow.mu.Unlock()

	v = wfSnapshot(t, f)
	qPol := cloneDynamicPolicy(privPol)
	qPol.DynamicGroups = append(qPol.DynamicGroups, dynamicGroup{Name: "hetzner-srvs", Match: dynamicGroupMatch{AssetTypes: []string{"server"}, Hostings: []string{"hetzner"}}})
	qPol.Rules = append(qPol.Rules, dynamicAccessRule{
		ID:          "to-quarantined-db",
		Kind:        "app",
		Name:        "To Quarantined DB",
		Source:      dynamicSelector{Kind: "identity_group", Name: "ops"},
		Destination: dynamicSelector{Kind: "dynamic_group", Name: "hetzner-srvs"},
		Ports:       []string{"tcp:5432"},
		Enabled:     true,
	})
	if r := f.request("dynamic-propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "dynamic_policy": qPol}); r.Code != 409 {
		t.Fatalf("H3: expected quarantined database destination rejected on standard lane, got %d %s", r.Code, r.Body.String())
	}
}

// H4, H5, H6, H7, H9, M4: Consolidated hardening regressions.
func TestDynamicGroupsHardeningRegressions(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")
	aliceID := permissionIdentity("accounts.google.com/subject-1")

	// Classify #1 as personal-device and #2 as server (non-workload human receipt in fixture).
	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "germany"}},
		},
	})
	var taxRes taxonomyProposalResult
	_ = json.Unmarshal(tr.Body.Bytes(), &taxRes)
	_ = f.request("approve", map[string]string{"id": taxRes.ProposalID})

	// H4: setDeviceClass(shared=false) must reject a non-workload device classified as server.
	v = wfSnapshot(t, f)
	if r := f.request("device-class", map[string]any{
		"id":           "2",
		"device_class": "personal",
		"revision":     v.Revision,
		"inventory":    v.Inventory,
	}); r.Code != 409 {
		t.Fatalf("H4: expected device-class personal rejected on server receipt #2, got %d %s", r.Code, r.Body.String())
	}

	// Grant PrivilegedApproved on #1 and add a dynamic rule to #2 on tcp:8080.
	v = wfSnapshot(t, f)
	pr := f.request("privileged-propose", map[string]any{
		"revision":         v.Revision,
		"inventory":        v.Inventory,
		"taxonomy_changes": []taxonomyChange{{DeviceID: "1", PrivilegedApproved: boolPtr(true)}},
	})
	var privRes taxonomyProposalResult
	_ = json.Unmarshal(pr.Body.Bytes(), &privRes)
	_ = f.request("approve", map[string]string{"id": privRes.ProposalID})

	v = wfSnapshot(t, f)
	dynPol := dynamicPolicy{
		IdentityGroups: []identityGroup{{Name: "devs", UserIDs: []string{aliceID}}},
		DynamicGroups:  []dynamicGroup{{Name: "de-srvs", Match: dynamicGroupMatch{AssetTypes: []string{"server"}, Countries: []string{"germany"}}}},
		Rules: []dynamicAccessRule{{
			ID:          "devs-app",
			Kind:        "app",
			Name:        "Devs App",
			Source:      dynamicSelector{Kind: "identity_group", Name: "devs"},
			Destination: dynamicSelector{Kind: "dynamic_group", Name: "de-srvs"},
			Ports:       []string{"tcp:8080"},
			Enabled:     true,
		}},
	}
	dr := f.request("dynamic-propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "dynamic_policy": dynPol})
	var dynRes dynamicProposalResult
	_ = json.Unmarshal(dr.Body.Bytes(), &dynRes)
	_ = f.request("approve", map[string]string{"id": dynRes.ProposalID})

	// M4: Creating a privileged service overlapping active dynamic rule (device 2, tcp:8080) must be rejected.
	v = wfSnapshot(t, f)
	svcReq := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service": map[string]any{
			"name":           "secret-app",
			"destination_id": "2",
			"port":           "tcp:8080",
			"privileged":     true,
		},
	})
	if svcReq.Code != 409 {
		t.Fatalf("M4: expected privileged service overlapping dynamic rule rejected (409), got %d %s", svcReq.Code, svcReq.Body.String())
	}

	// H7: Quarantined device cannot be reclassified via taxonomy-propose.
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Quarantined = map[string]quarantinedDevice{"2": {ID: "2", Reason: "key drift"}}
	_ = f.a.workflow.store.write(f.a.workflow.state)
	f.a.workflow.mu.Unlock()
	v = wfSnapshot(t, f)
	if r := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "japan"}},
		},
	}); r.Code != 409 {
		t.Fatalf("H7: expected taxonomy-propose on quarantined device #2 rejected (409), got %d %s", r.Code, r.Body.String())
	}
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Quarantined = nil
	_ = f.a.workflow.store.write(f.a.workflow.state)
	f.a.workflow.mu.Unlock()

	// H9: Operator taxonomy dry-run must report dynamic removed edges when server #2 leaves de-srvs,
	// and operator rollback must reject PrivilegedOnly=true.
	opPreview, err := f.a.executeOperatorRequest(context.Background(), operatorRequest{
		Actor: "operator:test",
		TaxonomyChanges: []taxonomyChange{
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "japan"}},
		},
	}, false)
	if err != nil {
		t.Fatalf("H9: operator taxonomy preview failed: %v", err)
	}
	removedEdges, _ := opPreview["removed_edges"].([]planEdge)
	if !slices.Contains(removedEdges, planEdge{Source: "1", Destination: "2", Port: "tcp:8080"}) {
		t.Fatalf("H9: expected dynamic removed edge 1->2 tcp:8080 in operator preview, got %+v", removedEdges)
	}
	if _, err := f.a.executeOperatorRequest(context.Background(), operatorRequest{
		Actor:            "operator:test",
		RollbackRevision: 1,
		PrivilegedOnly:   true,
	}, false); err == nil {
		t.Fatal("expected operator rollback with PrivilegedOnly=true to be rejected")
	}

	// H5: Company revocation via saveCompanyRequests scrubs IdentityGroups and clears PrivilegedApproved.
	f.a.workflow.mu.Lock()
	reqs := slices.Clone(f.a.workflow.state.Requests)
	reqs[0].Status = "revoked"
	reqs[0].ReviewedAt = time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
	err = f.a.workflow.saveCompanyRequests(reqs, "admin@example.com", "company-revoked", reqs[0].ID)
	f.a.workflow.mu.Unlock()
	if err != nil {
		t.Fatalf("H5: saveCompanyRequests revoke failed: %v", err)
	}
	if slices.Contains(f.a.workflow.state.IdentityGroups[0].UserIDs, aliceID) {
		t.Fatal("H5: expected revoked user scrubbed from IdentityGroups")
	}
	if f.a.workflow.state.Receipts["1"].PrivilegedApproved {
		t.Fatal("H5: expected revoked user's receipt PrivilegedApproved cleared")
	}
	// resolveDynamicGroupDevices must also exclude personal device of a revoked user.
	f.a.workflow.mu.RLock()
	matchedPersonal, _ := f.a.workflow.resolveDynamicGroupDevices(
		dynamicGroup{Name: "all-personal", Match: dynamicGroupMatch{AssetTypes: []string{"personal-device"}}},
		f.a.workflow.effectiveBaselinePlan(),
		f.a.workflow.state.Receipts,
	)
	f.a.workflow.mu.RUnlock()
	if slices.Contains(matchedPersonal, "1") {
		t.Fatalf("H5: expected revoked user's personal device #1 excluded from dynamic group, got %+v", matchedPersonal)
	}

	// H6: Dropping a device via Access Editor proposal clears PrivilegedApproved,
	// and explicit deny-all reconciliation clears PrivilegedApproved.
	f.a.workflow.mu.Lock()
	r1 := f.a.workflow.state.Receipts["1"]
	r1.PrivilegedApproved = true
	f.a.workflow.state.Receipts["1"] = r1
	f.a.workflow.mu.Unlock()

	dropPlan := accessPlan{Devices: []string{"2"}, Teams: []accessTeam{}, Grants: []accessGrant{}}
	dropID := f.propose(t, dropPlan)
	if ar := f.request("approve", map[string]string{"id": dropID}); ar.Code != 200 {
		t.Fatalf("H6: approve dropPlan failed: %s", ar.Body.String())
	}
	if f.a.workflow.state.Receipts["1"].PrivilegedApproved {
		t.Fatal("H6: expected dropping #1 from Plan.Devices to clear PrivilegedApproved")
	}

	// Re-set PrivilegedApproved on #1 and run explicit deny-all reconcile.
	f.a.workflow.mu.Lock()
	r1 = f.a.workflow.state.Receipts["1"]
	r1.PrivilegedApproved = true
	f.a.workflow.state.Receipts["1"] = r1
	f.a.workflow.state.Blocked = "force deny-all"
	f.a.workflow.mu.Unlock()
	if err := f.a.reconcileWorkflow(context.Background(), true, "admin@example.com"); err != nil {
		t.Fatalf("H6: deny-all reconcile failed: %v", err)
	}
	if f.a.workflow.state.Receipts["1"].PrivilegedApproved {
		t.Fatal("H6: expected deny-all reconcile to clear PrivilegedApproved")
	}
}

// H8: Checkpoints file must evict oldest checkpoints under the 2 MiB ceiling
// instead of failing permanently, and pruneProposalsForLedgerBudget must evict
// old non-pending proposals so new proposals do not deadlock.
func TestCheckpointsAndLedgerCompactionUnderSizePressure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	cpPath := filepath.Join(dir, "approvals-checkpoints.json")

	// Build 15 checkpoints each ~200 KiB (~3 MiB total > 2 MiB maxResponse).
	bigComment := strings.Repeat("x", 200*1024)
	ledger := checkpointLedger{Version: 1}
	for i := uint64(1); i <= 15; i++ {
		ledger.Checkpoints = append(ledger.Checkpoints, policyCheckpoint{
			Revision: i,
			AppliedAt: time.Now().UTC().Format(time.RFC3339),
			Actor:    "admin@example.com",
			Action:   "test",
			Comment:  bigComment,
		})
	}
	if err := writeCheckpointsFile(cpPath, ledger); err != nil {
		t.Fatalf("H8: expected writeCheckpointsFile to evict oldest checkpoints and succeed, got: %v", err)
	}
	got, err := readCheckpointsFile(cpPath)
	if err != nil {
		t.Fatalf("H8: readCheckpointsFile after eviction failed: %v", err)
	}
	if len(got.Checkpoints) == 0 || got.Checkpoints[len(got.Checkpoints)-1].Revision != 15 {
		t.Fatalf("H8: expected latest checkpoint rev 15 preserved, got %d entries", len(got.Checkpoints))
	}
	if len(got.Checkpoints) >= 15 {
		t.Fatalf("H8: expected oldest checkpoints evicted below 15, got %d", len(got.Checkpoints))
	}

	// Test pruneProposalsForLedgerBudget evicts old non-pending proposals while keeping pending ones.
	st := workflowState{Version: 1, Receipts: map[string]deviceReceipt{}, Plan: emptyPlan()}
	for i := 0; i < 12; i++ {
		st.Proposals = append(st.Proposals, accessProposal{
			ID:      fmt.Sprintf("hist-%d", i),
			Status:  "approved",
			Comment: bigComment,
			Plan:    emptyPlan(),
		})
	}
	st.Proposals = append(st.Proposals, accessProposal{
		ID:      "pending-new",
		Status:  "pending",
		Comment: "new proposal",
		Plan:    emptyPlan(),
	})
	if err := pruneProposalsForLedgerBudget(&st, maxResponse-4096); err != nil {
		t.Fatalf("H8: pruneProposalsForLedgerBudget failed: %v", err)
	}
	if len(st.Proposals) == 0 || st.Proposals[len(st.Proposals)-1].ID != "pending-new" {
		t.Fatalf("H8: expected pending-new preserved after pruning, got %d proposals", len(st.Proposals))
	}
	if len(st.Proposals) >= 13 {
		t.Fatalf("H8: expected old approved proposals pruned, got %d", len(st.Proposals))
	}
}
