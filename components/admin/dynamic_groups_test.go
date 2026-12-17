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
			name: "ssh kind rejects root user",
			pol: dynamicPolicy{
				DynamicGroups: []dynamicGroup{{Name: "servers", Match: dynamicGroupMatch{AssetTypes: []string{"server"}}}},
				Rules: []dynamicAccessRule{{
					ID:          "ssh-root",
					Kind:        "ssh",
					Name:        "SSH root",
					Source:      dynamicSelector{Kind: "dynamic_group", Name: "servers"},
					Destination: dynamicSelector{Kind: "dynamic_group", Name: "servers"},
					SSHUsers:    []string{"root"},
					Privileged:  true,
					Enabled:     true,
				}},
			},
		},
		{
			name: "ssh kind rejects extra ports",
			pol: dynamicPolicy{
				DynamicGroups: []dynamicGroup{{Name: "servers", Match: dynamicGroupMatch{AssetTypes: []string{"server"}}}},
				Rules: []dynamicAccessRule{{
					ID:          "ssh-extra-ports",
					Kind:        "ssh",
					Name:        "SSH extra ports",
					Source:      dynamicSelector{Kind: "dynamic_group", Name: "servers"},
					Destination: dynamicSelector{Kind: "dynamic_group", Name: "servers"},
					Ports:       []string{"tcp:443"},
					SSHUsers:    []string{"devops"},
					Privileged:  true,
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
		{
			name: "explicit ssh rule on standard lane",
			pol: dynamicPolicy{
				IdentityGroups: []identityGroup{{Name: "devs", UserIDs: []string{aliceID}}},
				DynamicGroups:  []dynamicGroup{{Name: "germany-servers", Match: dynamicGroupMatch{AssetTypes: []string{"server"}, Countries: []string{"germany"}}}},
				Rules: []dynamicAccessRule{{
					ID:          "devops-ssh",
					Kind:        "ssh",
					Name:        "DevOps SSH",
					Source:      dynamicSelector{Kind: "identity_group", Name: "devs"},
					Destination: dynamicSelector{Kind: "dynamic_group", Name: "germany-servers"},
					SSHUsers:    []string{"devops"},
					Privileged:  true,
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

func TestPrivilegedDynamicSSHRequiresExplicitDeviceOptInAndSeparation(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")
	addApprovedCompanyMember(t, f, "subject-2", "bob@example.com")

	// Add Alice second personal laptop (#3), Bob personal laptop (#5), and second Germany server (#6).
	addFixtureNode(f, "3", "alice-new-laptop", "key-alice-3", "subject-1", "alice@example.com")
	addFixtureNode(f, "5", "bob-laptop", "key-bob-5", "subject-2", "bob@example.com")
	addFixtureNode(f, "6", "de-server-2", "key-srv-6", "subject-1", "alice@example.com")

	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Devices = append(plan.Devices, "3", "5", "6")
	plan.Teams = []accessTeam{}
	plan.Grants = []accessGrant{}
	pid := f.propose(t, plan)
	if r := f.request("approve", map[string]string{"id": pid}); r.Code != 200 {
		t.Fatalf("approve extra devices failed: %s", r.Body.String())
	}

	// Classify devices: 1, 3 (Alice personal), 5 (Bob personal), 2 (Germany server), 6 (unclassified server initially).
	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "3", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "5", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "germany"}},
			{DeviceID: "6", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "unknown"}},
		},
	})
	var taxRes taxonomyProposalResult
	_ = json.Unmarshal(tr.Body.Bytes(), &taxRes)
	if ar := f.request("approve", map[string]string{"id": taxRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve taxonomy failed: %s", ar.Body.String())
	}

	// Grant explicit PrivilegedApproved ONLY to Alice's device #1 and Bob's device #5 (NOT Alice's new laptop #3).
	v = wfSnapshot(t, f)
	pr := f.request("privileged-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", PrivilegedApproved: boolPtr(true)},
			{DeviceID: "5", PrivilegedApproved: boolPtr(true)},
		},
		"comment": "Authorize existing laptops for privileged access",
	})
	if pr.Code != 200 {
		t.Fatalf("privileged-propose failed: %d %s", pr.Code, pr.Body.String())
	}
	var privRes taxonomyProposalResult
	_ = json.Unmarshal(pr.Body.Bytes(), &privRes)
	if ar := f.request("approve", map[string]string{"id": privRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve privileged opt-in failed: %s", ar.Body.String())
	}

	aliceID := permissionIdentity("accounts.google.com/subject-1")
	bobID := permissionIdentity("accounts.google.com/subject-2")

	// 1. Seed identity group + dynamic group via standard dynamic-propose.
	v = wfSnapshot(t, f)
	basePol := dynamicPolicy{
		IdentityGroups: []identityGroup{{Name: "devops", UserIDs: []string{aliceID}}},
		DynamicGroups:  []dynamicGroup{{Name: "germany-servers", Match: dynamicGroupMatch{AssetTypes: []string{"server"}, Countries: []string{"germany"}}}},
	}
	dr := f.request("dynamic-propose", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"dynamic_policy": basePol,
	})
	if dr.Code != 200 {
		t.Fatalf("seed dynamic groups failed: %d %s", dr.Code, dr.Body.String())
	}
	var dynRes dynamicProposalResult
	_ = json.Unmarshal(dr.Body.Bytes(), &dynRes)
	if ar := f.request("approve", map[string]string{"id": dynRes.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve base groups failed: %s", ar.Body.String())
	}

	// 2. Bundling a non-privileged rule inside privileged-dynamic-propose must be rejected.
	v = wfSnapshot(t, f)
	bundled := cloneDynamicPolicy(basePol)
	bundled.Rules = []dynamicAccessRule{
		{
			ID:          "devops-ssh",
			Kind:        "ssh",
			Name:        "DevOps SSH",
			Source:      dynamicSelector{Kind: "identity_group", Name: "devops"},
			Destination: dynamicSelector{Kind: "dynamic_group", Name: "germany-servers"},
			SSHUsers:    []string{"devops"},
			Privileged:  true,
			Enabled:     true,
		},
		{
			ID:          "ordinary-http",
			Kind:        "app",
			Name:        "Ordinary HTTPS",
			Source:      dynamicSelector{Kind: "identity_group", Name: "devops"},
			Destination: dynamicSelector{Kind: "dynamic_group", Name: "germany-servers"},
			Ports:       []string{"tcp:443"},
			Enabled:     true,
		},
	}
	if r := f.request("privileged-dynamic-propose", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"dynamic_policy": bundled,
	}); r.Code != 409 {
		t.Fatalf("expected 409 rejecting bundled non-privileged rule, got %d: %s", r.Code, r.Body.String())
	}

	// 3. Submit explicit SSH rule via separate privileged-dynamic-propose.
	sshPol := cloneDynamicPolicy(basePol)
	sshPol.Rules = []dynamicAccessRule{{
		ID:          "devops-ssh",
		Kind:        "ssh",
		Name:        "DevOps SSH to Germany servers",
		Source:      dynamicSelector{Kind: "identity_group", Name: "devops"},
		Destination: dynamicSelector{Kind: "dynamic_group", Name: "germany-servers"},
		SSHUsers:    []string{"devops"},
		Privileged:  true,
		Enabled:     true,
	}}
	pdr := f.request("privileged-dynamic-propose", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"dynamic_policy": sshPol,
		"comment":        "Enable DevOps SSH to Germany servers",
	})
	if pdr.Code != 200 {
		t.Fatalf("privileged-dynamic-propose SSH failed: %d %s", pdr.Code, pdr.Body.String())
	}
	var sshProp dynamicProposalResult
	_ = json.Unmarshal(pdr.Body.Bytes(), &sshProp)
	if !sshProp.PrivilegedOnly || len(sshProp.AddedEdges) != 1 || sshProp.AddedEdges[0] != (planEdge{Source: "1", Destination: "2", Port: "tcp:22"}) {
		t.Fatalf("expected only privileged device #1 -> #2 tcp:22 edge, got %+v", sshProp)
	}
	if len(sshProp.ProjectedSSH) != 1 || sshProp.ProjectedSSH[0].Source != "1" || sshProp.ProjectedSSH[0].Destination != "2" || sshProp.ProjectedSSH[0].User != "devops" {
		t.Fatalf("expected projected SSH for device #1 -> #2 only, got %+v", sshProp.ProjectedSSH)
	}
	if ar := f.request("approve", map[string]string{"id": sshProp.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve SSH dynamic rule failed: %s", ar.Body.String())
	}

	// Verify live policy: device #1 has tcp:22 + SSH, unprivileged laptop #3 has NEITHER!
	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag2 := f.a.workflow.state.Receipts["2"].Tag
	tag3 := f.a.workflow.state.Receipts["3"].Tag
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:22") || !policyHasSSH(t, f.policy, tag1, tag2, "devops") {
		t.Fatalf("expected tcp:22 and SSH for privileged device #1 -> #2: %s", f.policy)
	}
	if policyHasTagGrant(t, f.policy, tag3, tag2, "tcp:22") || policyHasSSH(t, f.policy, tag3, tag2, "devops") {
		t.Fatalf("unprivileged new laptop #3 leaked into SSH policy: %s", f.policy)
	}

	// Verify workflowView reports BlockedUnprivilegedSrc=1 and active dynamic SSH status.
	v = wfSnapshot(t, f)
	if len(v.DynamicRuleMatches) != 1 || v.DynamicRuleMatches[0].SourceDevices != 1 || v.DynamicRuleMatches[0].BlockedUnprivilegedSrc != 1 || v.DynamicRuleMatches[0].CompiledSSH != 1 {
		t.Fatalf("unexpected DynamicRuleMatches: %+v", v.DynamicRuleMatches)
	}
	if len(v.SSHAccess) != 1 || v.SSHAccess[0].Source != "1" || !v.SSHAccess[0].Active {
		t.Fatalf("expected dynamic SSH in workflowView.SSHAccess, got %+v", v.SSHAccess)
	}

	// 4. Attempting to add Bob (who has privileged device #5) to devops via STANDARD dynamic-propose must be rejected!
	expandPol := cloneDynamicPolicy(sshPol)
	expandPol.IdentityGroups[0].UserIDs = []string{aliceID, bobID}
	if r := f.request("dynamic-propose", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"dynamic_policy": expandPol,
	}); r.Code != 409 {
		t.Fatalf("expected 409 rejecting sneaky privileged SSH expansion on standard lane, got %d: %s", r.Code, r.Body.String())
	}

	// 5. Explicitly granting PrivilegedApproved to Alice's new laptop #3 previews new SSH edge & activates SSH on approve.
	pr3 := f.request("privileged-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "3", PrivilegedApproved: boolPtr(true)},
		},
		"comment": "Authorize Alice new laptop #3",
	})
	if pr3.Code != 200 {
		t.Fatalf("privileged-propose device 3 failed: %d %s", pr3.Code, pr3.Body.String())
	}
	var privRes3 taxonomyProposalResult
	_ = json.Unmarshal(pr3.Body.Bytes(), &privRes3)
	if len(privRes3.AddedEdges) != 1 || privRes3.AddedEdges[0].Source != "3" || privRes3.AddedEdges[0].Port != "tcp:22" {
		t.Fatalf("expected device #3 tcp:22 edge in preview, got %+v", privRes3.AddedEdges)
	}
	if ar := f.request("approve", map[string]string{"id": privRes3.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve device 3 privileged failed: %s", ar.Body.String())
	}
	if !policyHasTagGrant(t, f.policy, tag3, tag2, "tcp:22") || !policyHasSSH(t, f.policy, tag3, tag2, "devops") {
		t.Fatalf("expected tcp:22 and SSH for device #3 after explicit privileged approval: %s", f.policy)
	}

	// 6. Reclassifying server #6 into Germany flags PrivilegedImpact=true and activates SSH to #6 after approval.
	v = wfSnapshot(t, f)
	tr6 := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "6", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "application", Hosting: "hetzner", Country: "germany"}},
		},
	})
	if tr6.Code != 200 {
		t.Fatalf("reclassify server 6 failed: %d %s", tr6.Code, tr6.Body.String())
	}
	var taxRes6 taxonomyProposalResult
	_ = json.Unmarshal(tr6.Body.Bytes(), &taxRes6)
	if !taxRes6.PrivilegedImpact || len(taxRes6.AddedEdges) != 2 {
		t.Fatalf("expected PrivilegedImpact=true and 2 added tcp:22 edges (1->6, 3->6), got %+v", taxRes6)
	}
	if ar := f.request("approve", map[string]string{"id": taxRes6.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve server 6 reclassification failed: %s", ar.Body.String())
	}
	tag6 := f.a.workflow.state.Receipts["6"].Tag
	if !policyHasSSH(t, f.policy, tag1, tag6, "devops") || !policyHasSSH(t, f.policy, tag3, tag6, "devops") {
		t.Fatalf("expected SSH activated to newly classified Germany server #6: %s", f.policy)
	}
}

func TestPrivilegedDynamicOperatorAndAllNonSSHGroupRule(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	addApprovedCompanyMember(t, f, "subject-1", "alice@example.com")
	aliceID := permissionIdentity("accounts.google.com/subject-1")

	// Classify 1 as personal, 2 as server, grant PrivilegedApproved on 1.
	v := wfSnapshot(t, f)
	tr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{
			{DeviceID: "1", Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}},
			{DeviceID: "2", Taxonomy: &deviceTaxonomy{AssetType: "server", AssetRole: "database", Hosting: "hetzner", Country: "germany"}},
		},
	})
	var taxRes taxonomyProposalResult
	_ = json.Unmarshal(tr.Body.Bytes(), &taxRes)
	_ = f.request("approve", map[string]string{"id": taxRes.ProposalID})

	v = wfSnapshot(t, f)
	pr := f.request("privileged-propose", map[string]any{
		"revision":         v.Revision,
		"inventory":        v.Inventory,
		"taxonomy_changes": []taxonomyChange{{DeviceID: "1", PrivilegedApproved: boolPtr(true)}},
	})
	var privRes taxonomyProposalResult
	_ = json.Unmarshal(pr.Body.Bytes(), &privRes)
	_ = f.request("approve", map[string]string{"id": privRes.ProposalID})

	// Operator request creates a privileged all-non-ssh group rule + OpenSSH-only (empty SSHUsers) rule.
	pol := dynamicPolicy{
		IdentityGroups: []identityGroup{{Name: "devops", UserIDs: []string{aliceID}}},
		DynamicGroups:  []dynamicGroup{{Name: "all-databases", Match: dynamicGroupMatch{AssetRoles: []string{"database"}}}},
		Rules: []dynamicAccessRule{
			{
				ID:           "db-all-non-ssh",
				Kind:         "app",
				Name:         "DevOps broad DB app ports",
				Source:       dynamicSelector{Kind: "identity_group", Name: "devops"},
				Destination:  dynamicSelector{Kind: "dynamic_group", Name: "all-databases"},
				PortProfiles: []string{"all-non-ssh"},
				Privileged:   true,
				Enabled:      true,
			},
			{
				ID:          "db-openssh",
				Kind:        "ssh",
				Name:        "DevOps OpenSSH TCP 22 only",
				Source:      dynamicSelector{Kind: "identity_group", Name: "devops"},
				Destination: dynamicSelector{Kind: "dynamic_group", Name: "all-databases"},
				Privileged:  true,
				Enabled:     true,
			},
		},
	}
	req := operatorRequest{
		Actor:          "operator:sec-admin",
		Comment:        "Apply privileged DB dynamic rules",
		DynamicPolicy:  &pol,
		PrivilegedOnly: true,
	}
	preview, err := f.a.executeOperatorRequest(context.Background(), req, false)
	if err != nil {
		t.Fatalf("operator privileged dynamic preview failed: %v", err)
	}
	req.Revision = preview["revision"].(uint64)
	req.Inventory = preview["inventory"].(string)
	if _, err := f.a.executeOperatorRequest(context.Background(), req, true); err != nil {
		t.Fatalf("operator privileged dynamic apply failed: %v", err)
	}

	var compiled compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &compiled)
	if len(compiled.SSH) != 0 {
		t.Fatalf("expected 0 Tailscale SSH stanzas when SSHUsers is empty (OpenSSH TCP 22 only), got %+v", compiled.SSH)
	}
	tag1 := f.a.workflow.state.Receipts["1"].Tag
	tag2 := f.a.workflow.state.Receipts["2"].Tag
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:22") {
		t.Fatalf("expected explicit tcp:22 OpenSSH grant: %s", f.policy)
	}
	if !policyHasTagGrant(t, f.policy, tag1, tag2, "tcp:23-65535") {
		t.Fatalf("expected all-non-ssh grant on db-all-non-ssh: %s", f.policy)
	}
}
