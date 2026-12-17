package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func addApprovedCompanyMember(t *testing.T, f *approvalFixture, subject, email string) {
	t.Helper()
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Requests = append(f.a.workflow.state.Requests, companyRequest{
		ID:         randomToken(),
		Subject:    subject,
		Email:      email,
		Reason:     "Approved test member",
		Status:     "approved",
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		ReviewedAt: time.Now().UTC().Format(time.RFC3339),
		Reviewer:   "admin@example.com",
	})
	if err := f.a.workflow.store.write(f.a.workflow.state); err != nil {
		f.a.workflow.mu.Unlock()
		t.Fatal(err)
	}
	f.a.workflow.mu.Unlock()
}

func addFixtureNode(f *approvalFixture, id, name, key, subject, email string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	base := f.nodes[0]
	base.ID = id
	base.Name = name
	base.GivenName = name
	base.MachineKey = key
	base.Tags = nil
	base.UserIdentity.user = user{ID: id, Email: email, DisplayName: name, Provider: "oidc"}
	base.UserIdentity.ProviderID = "accounts.google.com/" + subject
	f.nodes = append(f.nodes, base)
}

func TestDynamicPolicyValidationAndSSHIsolation(t *testing.T) {
	// Port spec validation: must reject *, tcp:22, and any TCP range covering 22.
	for _, bad := range []string{"*", "tcp:*", "udp:*", "tcp:22", "tcp:1-22", "tcp:22-80", "tcp:1-100", "tcp:20-25", "icmp:0", "tcp:0", "tcp:70000", "tcp:80-80", "tcp:90-80"} {
		if err := validateNonSSHPortSpec(bad); err == nil {
			t.Fatalf("expected validateNonSSHPortSpec(%q) to fail", bad)
		}
	}
	for _, good := range []string{"tcp:21", "tcp:23", "tcp:443", "tcp:1-21", "tcp:23-65535", "tcp:19267-19269", "udp:22", "udp:53", "udp:1-65535"} {
		if err := validateNonSSHPortSpec(good); err != nil {
			t.Fatalf("expected validateNonSSHPortSpec(%q) to pass, got %v", good, err)
		}
	}

	// Dynamic group match rejects empty criteria and "unknown".
	if err := validateDynamicGroupMatch(dynamicGroupMatch{}); err == nil {
		t.Fatal("expected empty dynamicGroupMatch to fail")
	}
	if err := validateDynamicGroupMatch(dynamicGroupMatch{AssetTypes: []string{"unknown"}}); err == nil {
		t.Fatal("expected unknown asset_type predicate to fail")
	}
	if err := validateDynamicGroupMatch(dynamicGroupMatch{Countries: []string{"unknown"}}); err == nil {
		t.Fatal("expected unknown country predicate to fail")
	}

	// Reserved names and mismatched my-devices selectors rejected.
	badPolicies := []struct {
		name string
		pol  dynamicPolicy
	}{
		{
			name: "reserved my-devices group name",
			pol: dynamicPolicy{
				DynamicGroups: []dynamicGroup{{Name: "my-devices", Match: dynamicGroupMatch{AssetTypes: []string{"personal-device"}}}},
			},
		},
		{
			name: "reserved all-non-ssh profile name",
			pol: dynamicPolicy{
				PortProfiles: []portProfile{{Name: "all-non-ssh", Ports: []string{"tcp:443"}}},
			},
		},
		{
			name: "my-devices targeting dynamic group",
			pol: dynamicPolicy{
				DynamicGroups: []dynamicGroup{{Name: "servers", Match: dynamicGroupMatch{AssetTypes: []string{"server"}}}},
				Rules: []dynamicAccessRule{{
					ID:          "bad-self",
					Kind:        "app",
					Name:        "Bad self rule",
					Source:      dynamicSelector{Kind: "builtin_my_devices", Name: "my-devices"},
					Destination: dynamicSelector{Kind: "dynamic_group", Name: "servers"},
					Ports:       []string{"tcp:443"},
					Enabled:     true,
				}},
			},
		},
		{
			name: "ssh kind blocked in phase 2",
			pol: dynamicPolicy{
				DynamicGroups: []dynamicGroup{{Name: "servers", Match: dynamicGroupMatch{AssetTypes: []string{"server"}}}},
				Rules: []dynamicAccessRule{{
					ID:          "ssh-rule",
					Kind:        "ssh",
					Name:        "SSH rule",
					Source:      dynamicSelector{Kind: "dynamic_group", Name: "servers"},
					Destination: dynamicSelector{Kind: "dynamic_group", Name: "servers"},
					SSHUsers:    []string{"devops"},
					Enabled:     true,
				}},
			},
		},
	}
	for _, tc := range badPolicies {
		t.Run(tc.name, func(t *testing.T) {
			if err := normalizeDynamicPolicy(tc.pol).validateStructure(); err == nil {
				t.Fatalf("expected structural validation failure for %s", tc.name)
			}
		})
	}

	// Privileged criteria rejected on non-privileged dynamic-propose endpoint.
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")
	aliceID := permissionIdentity("accounts.google.com/subject-1")

	v := wfSnapshot(t, f)
	for _, tc := range []struct {
		name string
		pol  dynamicPolicy
	}{
		{
			name: "all-non-ssh on group rule",
			pol: dynamicPolicy{
				IdentityGroups: []identityGroup{{Name: "devs", UserIDs: []string{aliceID}}},
				DynamicGroups:  []dynamicGroup{{Name: "uat", Match: dynamicGroupMatch{AssetTypes: []string{"server"}}}},
				Rules: []dynamicAccessRule{{
					ID:           "broad-group",
					Kind:         "app",
					Name:         "Broad group access",
					Source:       dynamicSelector{Kind: "identity_group", Name: "devs"},
					Destination:  dynamicSelector{Kind: "dynamic_group", Name: "uat"},
					PortProfiles: []string{"all-non-ssh"},
					Enabled:      true,
				}},
			},
		},
		{
			name: "sensitive database role",
			pol: dynamicPolicy{
				IdentityGroups: []identityGroup{{Name: "devs", UserIDs: []string{aliceID}}},
				DynamicGroups:  []dynamicGroup{{Name: "dbs", Match: dynamicGroupMatch{AssetRoles: []string{"database"}}}},
				Rules: []dynamicAccessRule{{
					ID:          "db-access",
					Kind:        "app",
					Name:        "Database access",
					Source:      dynamicSelector{Kind: "identity_group", Name: "devs"},
					Destination: dynamicSelector{Kind: "dynamic_group", Name: "dbs"},
					Ports:       []string{"tcp:5432"},
					Enabled:     true,
				}},
			},
		},
	} {
		t.Run("privileged_gate/"+tc.name, func(t *testing.T) {
			res := f.request("dynamic-propose", map[string]any{
				"revision":       v.Revision,
				"inventory":      v.Inventory,
				"dynamic_policy": tc.pol,
			})
			if res.Code != 409 {
				t.Fatalf("expected 409 rejecting privileged rule %s, got %d: %s", tc.name, res.Code, res.Body.String())
			}
		})
	}
}

func TestDynamicGroupsCompileIdentityGroupPortProfilesAndLifecycle(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")
	addApprovedCompanyMember(t, f, "subject-2", "bob@example.com")

	// Add Alice second personal laptop (#3), Alice shared kiosk (#4), Bob laptop (#5).
	addFixtureNode(f, "3", "alice-laptop-2", "key-alice-3", "subject-1", "alice@example.com")
	addFixtureNode(f, "4", "alice-kiosk", "key-kiosk-4", "subject-1", "alice@example.com")
	addFixtureNode(f, "5", "bob-laptop", "key-bob-5", "subject-2", "bob@example.com")

	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Devices = append(plan.Devices, "3", "4", "5")
	// Clear legacy grant so we inspect dynamic grants cleanly.
	plan.Teams = []accessTeam{}
	plan.Grants = []accessGrant{}
	pid := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": pid}); r.Code != 200 {
		t.Fatalf("approve extra devices failed: %s", r.Body.String())
	}

	// Classify devices:
	// 1, 3: Alice personal-device
	// 2: Mashreq UAT server in Germany (hetzner, uat, project mashreq)
	// 4: Alice shared-device kiosk in Japan
	// 5: Bob personal-device (left unclassified/unknown in one test, then classified)
	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "3", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "workstation", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "uat-server", Hosting: "hetzner", Country: "germany", Environment: "uat", Projects: []string{"mashreq"}}},
			{DeviceID: "4", Taxonomy: &deviceTaxonomy{AssetType: "shared-device", AssetRole: "kiosk", Hosting: "on-prem", Country: "japan"}},
		},
		"comment": "Classify fleet for dynamic groups",
	})
	if tr.Code != 200 {
		t.Fatalf("taxonomy-propose failed: %d %s", tr.Code, tr.Body.String())
	}
	var taxRes taxonomyProposalResult
	_ = json.Unmarshal(tr.Body.Bytes(), &taxRes)
	if ar := f.request("approve", map[string]string{"id": taxRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve taxonomy failed: %s", ar.Body.String())
	}

	// Propose dynamic policy: new-stack-dev (Alice) -> mashreq-uat-servers via mashreq-uat port profile.
	aliceID := permissionIdentity("accounts.google.com/subject-1")
	v = wfSnapshot(t, f)
	dynPol := dynamicPolicy{
		IdentityGroups: []identityGroup{
			{Name: "new-stack-dev", Description: "New stack developers", UserIDs: []string{aliceID}},
		},
		DynamicGroups: []dynamicGroup{
			{
				Name:        "mashreq-uat-servers",
				Description: "Mashreq UAT servers in Germany",
				Match: dynamicGroupMatch{
					AssetTypes:   []string{"server"},
					Countries:    []string{"germany"},
					Environments: []string{"uat"},
					Projects:     []string{"mashreq"},
				},
			},
		},
		PortProfiles: []portProfile{
			{Name: "mashreq-uat", Description: "Approved UAT ports", Ports: []string{"tcp:8443", "tcp:19267-19269"}},
		},
		Rules: []dynamicAccessRule{
			{
				ID:           "dev-to-uat",
				Kind:         "app",
				Name:         "New stack dev to Mashreq UAT",
				Source:       dynamicSelector{Kind: "identity_group", Name: "new-stack-dev"},
				Destination:  dynamicSelector{Kind: "dynamic_group", Name: "mashreq-uat-servers"},
				PortProfiles: []string{"mashreq-uat"},
				Enabled:      true,
			},
		},
	}

	dr := f.request("dynamic-propose", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"dynamic_policy": dynPol,
		"comment":        "Add dev-to-uat dynamic rule",
	})
	if dr.Code != 200 {
		t.Fatalf("dynamic-propose failed: %d %s", dr.Code, dr.Body.String())
	}
	var dynRes dynamicProposalResult
	_ = json.Unmarshal(dr.Body.Bytes(), &dynRes)
	// Expect 4 edges: (1->2, tcp:19267-19269), (1->2, tcp:8443), (3->2, tcp:19267-19269), (3->2, tcp:8443).
	if len(dynRes.AddedEdges) != 4 || len(dynRes.RemovedEdges) != 0 {
		t.Fatalf("expected 4 added edges (personal devices 1 & 3 only), got added=%+v removed=%+v", dynRes.AddedEdges, dynRes.RemovedEdges)
	}
	for _, e := range dynRes.AddedEdges {
		if e.Source == "4" || e.Source == "5" {
			t.Fatalf("shared or non-member device leaked into dynamic grant: %+v", e)
		}
	}

	if ar := f.request("approve", map[string]string{"id": dynRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve dynamic policy failed: %s", ar.Body.String())
	}

	// Verify compiled Headscale policy tags and ports.
	var compiled compiledPolicy
	if err := json.Unmarshal([]byte(f.policy), &compiled); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	if len(compiled.Grants) != 1 {
		t.Fatalf("expected 1 compiled dynamic grant, got %+v", compiled.Grants)
	}
	g := compiled.Grants[0]
	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag2 := f.a.workflow.state.Receipts["2"].Tag
	tag3 := f.a.workflow.state.Receipts["3"].Tag
	tag4 := f.a.workflow.state.Receipts["4"].Tag
	tag5 := f.a.workflow.state.Receipts["5"].Tag
	wantSrc := []string{tag1, tag3}
	slices.Sort(wantSrc)
	if !slices.Equal(g.Src, wantSrc) || !slices.Equal(g.Dst, []string{tag2}) || !slices.Equal(g.IP, []string{"tcp:19267-19269", "tcp:8443"}) {
		t.Fatalf("unexpected compiled grant: %+v (want src=%v dst=[%s])", g, wantSrc, tag2)
	}
	if slices.Contains(g.Src, tag4) || slices.Contains(g.Src, tag5) {
		t.Fatalf("shared/unclassified device leaked into compiled policy: %+v", g)
	}

	// Verify workflowView surfaces DynamicGroups and readiness grant counts.
	v = wfSnapshot(t, f)
	var dev1, dev2, dev4 pendingDevice
	for _, d := range v.Devices {
		switch d.ID {
		case "1":
			dev1 = d
		case "2":
			dev2 = d
		case "4":
			dev4 = d
		}
	}
	if !slices.Equal(dev2.DynamicGroups, []string{"mashreq-uat-servers"}) {
		t.Fatalf("expected device 2 in mashreq-uat-servers, got %+v", dev2.DynamicGroups)
	}
	if dev1.Readiness == nil || dev1.Readiness.GrantCount < 1 || dev2.Readiness == nil || dev2.Readiness.GrantCount < 1 {
		t.Fatalf("expected dynamic grants reflected in readiness counts: dev1=%+v dev2=%+v", dev1.Readiness, dev2.Readiness)
	}
	if dev4.Readiness == nil || dev4.Readiness.GrantCount != 0 {
		t.Fatalf("expected shared kiosk #4 to have 0 grants, got %+v", dev4.Readiness)
	}

	// Reclassifying server #2 to country=unknown previews removed dynamic edges BEFORE approval
	// and drops the grant completely once approved.
	tr2 := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "uat-server", Hosting: "hetzner", Country: "unknown", Environment: "uat", Projects: []string{"mashreq"}}},
		},
	})
	if tr2.Code != 200 {
		t.Fatalf("reclassify server to unknown country failed: %s", tr2.Body.String())
	}
	var taxRes2 taxonomyProposalResult
	_ = json.Unmarshal(tr2.Body.Bytes(), &taxRes2)
	if len(taxRes2.RemovedEdges) != 4 {
		t.Fatalf("expected 4 removed dynamic edges in taxonomy preview, got %+v", taxRes2.RemovedEdges)
	}
	if ar := f.request("approve", map[string]string{"id": taxRes2.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve server reclassification failed: %s", ar.Body.String())
	}
	compiled = compiledPolicy{}
	_ = json.Unmarshal([]byte(f.policy), &compiled)
	if len(compiled.Grants) != 0 {
		t.Fatalf("expected 0 compiled grants after server country became unknown, got %+v", compiled.Grants)
	}
}

func TestMyDevicesPairwiseIsolationAndAllNonSSH(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")
	addApprovedCompanyMember(t, f, "subject-2", "bob@example.com")

	addFixtureNode(f, "3", "alice-phone", "key-alice-3", "subject-1", "alice@example.com")
	addFixtureNode(f, "4", "alice-shared", "key-alice-4", "subject-1", "alice@example.com")
	addFixtureNode(f, "5", "bob-laptop", "key-bob-5", "subject-2", "bob@example.com")
	addFixtureNode(f, "6", "bob-phone", "key-bob-6", "subject-2", "bob@example.com")

	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Devices = append(plan.Devices, "3", "4", "5", "6")
	plan.Teams = []accessTeam{}
	plan.Grants = []accessGrant{}
	pid := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": pid}); r.Code != 200 {
		t.Fatalf("approve devices failed: %s", r.Body.String())
	}

	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "3", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "phone", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "4", Taxonomy: &deviceTaxonomy{AssetType: "shared-device", AssetRole: "kiosk", Hosting: "on-prem", Country: "pakistan"}},
			{DeviceID: "5", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "6", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "phone", Hosting: "mobile", Country: "unknown"}},
		},
	})
	var taxRes taxonomyProposalResult
	_ = json.Unmarshal(tr.Body.Bytes(), &taxRes)
	if ar := f.request("approve", map[string]string{"id": taxRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve taxonomy failed: %s", ar.Body.String())
	}

	// Enable my-devices -> my-devices using built-in all-non-ssh profile.
	v = wfSnapshot(t, f)
	dr := f.request("dynamic-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"dynamic_policy": dynamicPolicy{
			Rules: []dynamicAccessRule{{
				ID:           "personal-mesh",
				Kind:         "app",
				Name:         "My personal devices",
				Source:       dynamicSelector{Kind: "builtin_my_devices", Name: "my-devices"},
				Destination:  dynamicSelector{Kind: "builtin_my_devices", Name: "my-devices"},
				PortProfiles: []string{"all-non-ssh"},
				Enabled:      true,
			}},
		},
	})
	if dr.Code != 200 {
		t.Fatalf("dynamic-propose my-devices failed: %d %s", dr.Code, dr.Body.String())
	}
	var dynRes dynamicProposalResult
	_ = json.Unmarshal(dr.Body.Bytes(), &dynRes)
	if ar := f.request("approve", map[string]string{"id": dynRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve my-devices failed: %s", ar.Body.String())
	}

	var compiled compiledPolicy
	if err := json.Unmarshal([]byte(f.policy), &compiled); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	if len(compiled.Grants) != 2 {
		t.Fatalf("expected exactly 2 owner-isolated my-devices grants (Alice + Bob), got %d: %+v", len(compiled.Grants), compiled.Grants)
	}
	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag3 := f.a.workflow.state.Receipts["3"].Tag
	tag4 := f.a.workflow.state.Receipts["4"].Tag
	tag5 := f.a.workflow.state.Receipts["5"].Tag
	tag6 := f.a.workflow.state.Receipts["6"].Tag
	aliceTags := []string{tag1, tag3}
	slices.Sort(aliceTags)
	bobTags := []string{tag5, tag6}
	slices.Sort(bobTags)

	seenAlice, seenBob := false, false
	for _, g := range compiled.Grants {
		if !slices.Equal(g.IP, allNonSSHPorts) {
			t.Fatalf("expected all-non-ssh ports %v, got %v", allNonSSHPorts, g.IP)
		}
		if slices.Contains(g.IP, "*") || slices.Contains(g.IP, "tcp:22") {
			t.Fatalf("SSH or raw wildcard leaked into my-devices grant: %v", g.IP)
		}
		if slices.Contains(g.Src, tag4) || slices.Contains(g.Dst, tag4) {
			t.Fatalf("shared device #4 leaked into my-devices grant: %+v", g)
		}
		if slices.Equal(g.Src, aliceTags) && slices.Equal(g.Dst, aliceTags) {
			seenAlice = true
		} else if slices.Equal(g.Src, bobTags) && slices.Equal(g.Dst, bobTags) {
			seenBob = true
		} else {
			t.Fatalf("unexpected cross-user or malformed my-devices grant: %+v", g)
		}
	}
	if !seenAlice || !seenBob {
		t.Fatalf("expected isolated grants for both Alice and Bob, seenAlice=%v seenBob=%v", seenAlice, seenBob)
	}

	// Revoking Alice's device #3 drops Alice's pairwise grant (only 1 personal device left)
	// while keeping Bob's pairwise grant intact!
	if rr := f.request("revoke", map[string]string{"id": "3"}); rr.Code != 200 {
		t.Fatalf("revoke device 3 failed: %s", rr.Body.String())
	}
	compiled = compiledPolicy{}
	_ = json.Unmarshal([]byte(f.policy), &compiled)
	if len(compiled.Grants) != 1 || !slices.Equal(compiled.Grants[0].Src, bobTags) {
		t.Fatalf("expected only Bob's my-devices grant after revoking Alice's 2nd device, got %+v", compiled.Grants)
	}
}

func TestOperatorDynamicPolicyPreviewAndApply(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")
	aliceID := permissionIdentity("accounts.google.com/subject-1")

	pol := dynamicPolicy{
		IdentityGroups: []identityGroup{{Name: "devs", UserIDs: []string{aliceID}}},
		DynamicGroups:  []dynamicGroup{{Name: "germany-servers", Match: dynamicGroupMatch{AssetTypes: []string{"server"}, Countries: []string{"germany"}}}},
		PortProfiles:   []portProfile{{Name: "web", Ports: []string{"tcp:443", "tcp:8443"}}},
		Rules: []dynamicAccessRule{{
			ID:           "devs-web",
			Kind:         "app",
			Name:         "Devs web",
			Source:       dynamicSelector{Kind: "identity_group", Name: "devs"},
			Destination:  dynamicSelector{Kind: "dynamic_group", Name: "germany-servers"},
			PortProfiles: []string{"web"},
			Enabled:      true,
		}},
	}
	req := operatorRequest{
		Actor:         "operator:policy-admin",
		Comment:       "Configure initial dynamic groups",
		DynamicPolicy: &pol,
	}
	preview, err := f.a.executeOperatorRequest(context.Background(), req, false)
	if err != nil {
		t.Fatalf("operator dynamic preview failed: %v", err)
	}
	if len(f.a.workflow.state.DynamicRules) != 0 {
		t.Fatal("preview mutated workflow state")
	}
	req.Revision = preview["revision"].(uint64)
	req.Inventory = preview["inventory"].(string)

	applied, err := f.a.executeOperatorRequest(context.Background(), req, true)
	if err != nil {
		t.Fatalf("operator dynamic apply failed: %v", err)
	}
	if applied["status"] != "approved" {
		t.Fatalf("expected approved status, got %+v", applied)
	}

	// Reload from disk to prove persisted schema validates cleanly.
	f.a.workflow.store.close()
	reloaded, err := loadWorkflow(f.a.o.workflowFile)
	if err != nil {
		t.Fatalf("reload ledger after dynamic policy failed: %v", err)
	}
	defer reloaded.store.close()
	if len(reloaded.state.DynamicRules) != 1 || reloaded.state.DynamicRules[0].ID != "devs-web" || !strings.EqualFold(reloaded.state.PortProfiles[0].Name, "web") {
		t.Fatalf("reloaded ledger missing dynamic policy: %+v", reloaded.state)
	}
}
