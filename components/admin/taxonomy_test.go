package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

func wfSnapshot(t *testing.T, f *approvalFixture) *workflowView {
	t.Helper()
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot: %v", err)
	}
	return v
}

func TestTaxonomyValidationAndReceiptInvariants(t *testing.T) {
	baseHuman := deviceReceipt{
		ID:          "1",
		Fingerprint: strings.Repeat("a", 64),
		Tag:         "tag:tailgate-" + strings.Repeat("1", 32),
		Original:    user{ID: "1", Email: "alice@example.com", Provider: "oidc"},
		ProviderID:  "accounts.google.com/subject-1",
		Expiry:      "2030-01-01T00:00:00Z",
		ApprovedAt:  "2026-12-17T00:00:00Z",
	}
	baseWorkload := deviceReceipt{
		ID:            "2",
		Fingerprint:   strings.Repeat("b", 64),
		Tag:           "tag:tailgate-" + strings.Repeat("2", 32),
		Workload:      true,
		EnrollmentTag: "tag:server-1",
		Expiry:        "2030-01-01T00:00:00Z",
		ApprovedAt:    "2026-12-17T00:00:00Z",
	}

	validCases := []struct {
		name string
		rec  deviceReceipt
	}{
		{
			name: "personal with taxonomy and privileged opt-in",
			rec: func() deviceReceipt {
				r := baseHuman
				r.Taxonomy = &deviceTaxonomy{
					AssetType:   "personal-device",
					AssetRole:   "laptop",
					Hosting:     "mobile",
					Country:     "unknown",
					Environment: "prod",
					Projects:    []string{"mashreq", "rakuten"},
				}
				r.PrivilegedApproved = true
				return r
			}(),
		},
		{
			name: "shared device with shared-device taxonomy",
			rec: func() deviceReceipt {
				r := baseHuman
				r.DeviceClass = "shared"
				r.ExcludeUserGrants = true
				r.Taxonomy = &deviceTaxonomy{
					AssetType: "shared-device",
					AssetRole: "kiosk",
					Hosting:   "on-prem",
					Country:   "japan",
				}
				return r
			}(),
		},
		{
			name: "workload with server taxonomy",
			rec: func() deviceReceipt {
				r := baseWorkload
				r.Taxonomy = &deviceTaxonomy{
					AssetType:   "server",
					AssetRole:   "uat-server",
					Hosting:     "hetzner",
					Country:     "germany",
					Environment: "uat",
					Projects:    []string{"mashreq"},
				}
				return r
			}(),
		},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := validateReceiptTaxonomy(tc.rec); err != nil {
				t.Fatalf("expected valid receipt, got error: %v", err)
			}
		})
	}

	invalidCases := []struct {
		name string
		rec  deviceReceipt
	}{
		{
			name: "shared receipt with personal-device taxonomy",
			rec: func() deviceReceipt {
				r := baseHuman
				r.DeviceClass = "shared"
				r.ExcludeUserGrants = true
				r.Taxonomy = &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}
				return r
			}(),
		},
		{
			name: "shared-device taxonomy without ExcludeUserGrants",
			rec: func() deviceReceipt {
				r := baseHuman
				r.Taxonomy = &deviceTaxonomy{AssetType: "shared-device", AssetRole: "kiosk", Hosting: "on-prem", Country: "japan"}
				return r
			}(),
		},
		{
			name: "human server taxonomy without ExcludeUserGrants",
			rec: func() deviceReceipt {
				r := baseHuman
				r.Taxonomy = &deviceTaxonomy{AssetType: "server", AssetRole: "database", Hosting: "hetzner", Country: "germany"}
				return r
			}(),
		},
		{
			name: "workload with personal-device taxonomy",
			rec: func() deviceReceipt {
				r := baseWorkload
				r.Taxonomy = &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"}
				return r
			}(),
		},
		{
			name: "workload with privileged approved",
			rec: func() deviceReceipt {
				r := baseWorkload
				r.PrivilegedApproved = true
				return r
			}(),
		},
		{
			name: "shared device with privileged approved",
			rec: func() deviceReceipt {
				r := baseHuman
				r.DeviceClass = "shared"
				r.ExcludeUserGrants = true
				r.PrivilegedApproved = true
				return r
			}(),
		},
		{
			name: "privileged approved without personal-device taxonomy",
			rec: func() deviceReceipt {
				r := baseHuman
				r.Taxonomy = &deviceTaxonomy{AssetType: "unknown", AssetRole: "unknown", Hosting: "unknown", Country: "unknown"}
				r.PrivilegedApproved = true
				return r
			}(),
		},
		{
			name: "unknown literal in environment",
			rec: func() deviceReceipt {
				r := baseHuman
				r.Taxonomy = &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown", Environment: "unknown"}
				return r
			}(),
		},
		{
			name: "invalid slug in project",
			rec: func() deviceReceipt {
				r := baseHuman
				r.Taxonomy = &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown", Projects: []string{"tag:admin"}}
				return r
			}(),
		},
		{
			name: "too many projects",
			rec: func() deviceReceipt {
				r := baseHuman
				r.Taxonomy = &deviceTaxonomy{
					AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown",
					Projects: []string{"p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9"},
				}
				return r
			}(),
		},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := validateReceiptTaxonomy(tc.rec); err == nil {
				t.Fatalf("expected invalid receipt error for %s", tc.name)
			}
		})
	}
}

func TestTaxonomyAndPrivilegedProposalsEnforceSeparationAndEdgeDiffs(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)

	// Save a non-privileged service on device 2 and assign user-wide access to Alice (device 1).
	v := wfSnapshot(t, f)
	if r := f.request("service-save", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"service":   serviceDefinition{Name: "App HTTPS", Destination: "2", Port: "tcp:443"},
	}); r.Code != 200 {
		t.Fatalf("service-save failed: %s", r.Body.String())
	}
	v = wfSnapshot(t, f)
	aliceID := v.Users[0].ID
	r := f.request("service-propose", map[string]any{
		"revision":       v.Revision,
		"inventory":      v.Inventory,
		"destination_id": "2",
		"port":           "tcp:443",
		"user_ids":       []string{aliceID},
		"comment":        "Grant App HTTPS to Alice",
	})
	if r.Code != 200 {
		t.Fatalf("service-propose failed: %s", r.Body.String())
	}
	var propResp struct {
		ProposalID string `json:"proposal_id"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &propResp)
	if ar := f.request("approve", map[string]string{"id": propResp.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve service failed: %s", ar.Body.String())
	}

	// 1. Attempting to grant PrivilegedApproved via taxonomy-propose must be rejected.
	v = wfSnapshot(t, f)
	r = f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{{
			DeviceID:           "1",
			Taxonomy:           &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"},
			PrivilegedApproved: boolPtr(true),
		}},
	})
	if r.Code != 409 {
		t.Fatalf("expected 409 rejecting bundled privileged elevation, got %d: %s", r.Code, r.Body.String())
	}

	// 2. Classify device 1 as personal-device first via taxonomy-propose.
	r = f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{{
			DeviceID: "1",
			Taxonomy: &deviceTaxonomy{
				AssetType:   "personal-device",
				AssetRole:   "laptop",
				Hosting:     "mobile",
				Country:     "unknown",
				Environment: "prod",
				Projects:    []string{"rakuten", "mashreq", "rakuten"},
			},
		}},
		"comment": "Classify Alice laptop",
	})
	if r.Code != 200 {
		t.Fatalf("taxonomy-propose personal failed: %d %s", r.Code, r.Body.String())
	}
	var taxResp taxonomyProposalResult
	_ = json.Unmarshal(r.Body.Bytes(), &taxResp)
	if len(taxResp.TaxonomyDiffs) != 1 || taxResp.TaxonomyDiffs[0].After == nil || !slices.Equal(taxResp.TaxonomyDiffs[0].After.Projects, []string{"mashreq", "rakuten"}) {
		t.Fatalf("unexpected taxonomy diff: %+v", taxResp.TaxonomyDiffs)
	}
	if ar := f.request("approve", map[string]string{"id": taxResp.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve personal taxonomy failed: %s", ar.Body.String())
	}

	// 3. Privileged-propose rejects bundling taxonomy changes.
	v = wfSnapshot(t, f)
	r = f.request("privileged-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{{
			DeviceID:           "1",
			Taxonomy:           &deviceTaxonomy{AssetType: "personal-device", AssetRole: "workstation", Hosting: "mobile", Country: "unknown"},
			PrivilegedApproved: boolPtr(true),
		}},
	})
	if r.Code != 409 {
		t.Fatalf("expected 409 rejecting taxonomy inside privileged-propose, got %d: %s", r.Code, r.Body.String())
	}

	// 4. Separate privileged-propose grants PrivilegedApproved on device 1.
	r = f.request("privileged-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{{
			DeviceID:           "1",
			PrivilegedApproved: boolPtr(true),
		}},
		"comment": "Authorize Alice laptop for privileged rules",
	})
	if r.Code != 200 {
		t.Fatalf("privileged-propose failed: %d %s", r.Code, r.Body.String())
	}
	var privResp taxonomyProposalResult
	_ = json.Unmarshal(r.Body.Bytes(), &privResp)
	if !privResp.PrivilegedOnly || len(privResp.TaxonomyDiffs) != 1 || !privResp.TaxonomyDiffs[0].AfterPrivileged {
		t.Fatalf("unexpected privileged proposal response: %+v", privResp)
	}
	if ar := f.request("approve", map[string]string{"id": privResp.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve privileged proposal failed: %s", ar.Body.String())
	}
	if !f.a.workflow.state.Receipts["1"].PrivilegedApproved {
		t.Fatal("expected device 1 PrivilegedApproved=true after approval")
	}

	// 5. Reclassifying device 1 to shared-device previews removed edges, clears PrivilegedApproved,
	// sets ExcludeUserGrants=true, and withdraws the user-wide TCP 443 grant from live policy.
	v = wfSnapshot(t, f)
	r = f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{{
			DeviceID: "1",
			Taxonomy: &deviceTaxonomy{
				AssetType:   "shared-device",
				AssetRole:   "kiosk",
				Hosting:     "on-prem",
				Country:     "japan",
				Environment: "uat",
				Projects:    []string{"rakuten"},
			},
		}},
		"comment": "Reclassify device 1 as Japan kiosk",
	})
	if r.Code != 200 {
		t.Fatalf("taxonomy-propose shared failed: %d %s", r.Code, r.Body.String())
	}
	var sharedResp taxonomyProposalResult
	_ = json.Unmarshal(r.Body.Bytes(), &sharedResp)
	if len(sharedResp.RemovedEdges) == 0 {
		t.Fatalf("expected removed_edges when reclassifying personal -> shared, got %+v", sharedResp)
	}
	if sharedResp.TaxonomyDiffs[0].AfterPrivileged || sharedResp.TaxonomyDiffs[0].AfterClass != "shared" {
		t.Fatalf("expected shared class and cleared privileged status in diff: %+v", sharedResp.TaxonomyDiffs[0])
	}
	// Verify pending workflow snapshot also projects ProposalTaxonomy.
	vPending := wfSnapshot(t, f)
	if len(vPending.ProposalTaxonomy[sharedResp.ProposalID]) != 1 {
		t.Fatalf("expected ProposalTaxonomy entry in workflowView, got %+v", vPending.ProposalTaxonomy)
	}
	if ar := f.request("approve", map[string]string{"id": sharedResp.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve shared reclassification failed: %s", ar.Body.String())
	}

	rec1 := f.a.workflow.state.Receipts["1"]
	if rec1.PrivilegedApproved || !rec1.excludesUserGrants() || rec1.Taxonomy == nil || rec1.Taxonomy.AssetType != "shared-device" || rec1.Taxonomy.Country != "japan" {
		t.Fatalf("unexpected receipt after shared reclassification: %+v", rec1)
	}
	if rec1.Taxonomy.VerifiedAt == "" || rec1.Taxonomy.VerifiedBy == "" {
		t.Fatalf("expected VerifiedAt/VerifiedBy stamped on receipt: %+v", rec1.Taxonomy)
	}
	rec2 := f.a.workflow.state.Receipts["2"]
	if policyHasTagGrant(t, f.policy, rec1.Tag, rec2.Tag, "tcp:443") {
		t.Fatalf("expected user-wide tcp:443 grant removed from live policy after shared reclassification: %s", f.policy)
	}
}

func TestRevokeClearsPrivilegedApproved(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)

	v := wfSnapshot(t, f)
	r := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{{
			DeviceID: "1",
			Taxonomy: &deviceTaxonomy{AssetType: "personal-device", AssetRole: "laptop", Hosting: "mobile", Country: "unknown"},
		}},
	})
	var res taxonomyProposalResult
	_ = json.Unmarshal(r.Body.Bytes(), &res)
	if ar := f.request("approve", map[string]string{"id": res.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve taxonomy failed: %s", ar.Body.String())
	}

	v = wfSnapshot(t, f)
	r = f.request("privileged-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{{
			DeviceID:           "1",
			PrivilegedApproved: boolPtr(true),
		}},
	})
	_ = json.Unmarshal(r.Body.Bytes(), &res)
	if ar := f.request("approve", map[string]string{"id": res.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve privileged failed: %s", ar.Body.String())
	}
	if !f.a.workflow.state.Receipts["1"].PrivilegedApproved {
		t.Fatal("expected PrivilegedApproved=true before revoke")
	}

	if rr := f.request("revoke", map[string]string{"id": "1"}); rr.Code != 200 {
		t.Fatalf("revoke failed: %s", rr.Body.String())
	}
	if f.a.workflow.state.Receipts["1"].PrivilegedApproved {
		t.Fatal("expected revoke to clear PrivilegedApproved")
	}
}

func TestLedgerTaxonomyOverridesFileAndFlagsDrift(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)

	// Install descriptive inventory file with different country for device 1.
	f.mu.Lock()
	n1 := f.nodes[0]
	f.mu.Unlock()
	assetPath := filepath.Join(t.TempDir(), "asset-inventory.json")
	rawAssets, _ := json.Marshal(map[string]any{
		"version": 1,
		"nodes": map[string]assetRecord{
			"1": {
				Fingerprint: nodeFingerprint(n1),
				AssetLabels: AssetLabels{AssetType: "personal-device", AssetRole: "laptop", Location: "mobile", Country: "pakistan"},
			},
		},
	})
	if err := os.WriteFile(assetPath, rawAssets, 0640); err != nil {
		t.Fatal(err)
	}
	f.a.o.assetInventoryFile = assetPath

	// Before ledger taxonomy is set, snapshot uses inventory-file without drift.
	rec := call(f.a, "GET", "/api/snapshot", "", f.cookie, "", f.a.o.origin, "127.0.0.1:18100")
	if rec.Code != 200 {
		t.Fatalf("snapshot failed: %d %s", rec.Code, rec.Body.String())
	}
	var snap snapshot
	_ = json.Unmarshal(rec.Body.Bytes(), &snap)
	if snap.Nodes[0].TaxonomySource != "inventory-file" || snap.Nodes[0].TaxonomyDrift || snap.Nodes[0].Country != "pakistan" {
		t.Fatalf("expected inventory-file labels before ledger taxonomy, got %+v", snap.Nodes[0])
	}

	// Set ledger taxonomy with different country + environment + projects.
	v := wfSnapshot(t, f)
	pr := f.request("taxonomy-propose", map[string]any{
		"revision":  v.Revision,
		"inventory": v.Inventory,
		"taxonomy_changes": []taxonomyChange{{
			DeviceID: "1",
			Taxonomy: &deviceTaxonomy{
				AssetType:   "personal-device",
				AssetRole:   "laptop",
				Hosting:     "mobile",
				Country:     "germany",
				Environment: "uat",
				Projects:    []string{"mashreq"},
			},
		}},
	})
	var taxResp taxonomyProposalResult
	_ = json.Unmarshal(pr.Body.Bytes(), &taxResp)
	if ar := f.request("approve", map[string]string{"id": taxResp.ProposalID}); ar.Code != 200 {
		t.Fatalf("approve taxonomy failed: %s", ar.Body.String())
	}

	rec = call(f.a, "GET", "/api/snapshot", "", f.cookie, "", f.a.o.origin, "127.0.0.1:18100")
	if rec.Code != 200 {
		t.Fatalf("snapshot failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), f.a.workflow.state.Receipts["1"].Fingerprint) {
		t.Fatal("snapshot leaked receipt fingerprint")
	}
	snap = snapshot{}
	_ = json.Unmarshal(rec.Body.Bytes(), &snap)
	got := snap.Nodes[0]
	if got.TaxonomySource != "ledger" || !got.TaxonomyDrift || got.Country != "germany" || got.Environment != "uat" || !slices.Equal(got.Projects, []string{"mashreq"}) {
		t.Fatalf("expected ledger taxonomy with drift flag, got %+v", got)
	}
}

func TestOperatorTaxonomyBulkSeedPreviewAndApply(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)

	rec1 := f.a.workflow.state.Receipts["1"]
	rec2 := f.a.workflow.state.Receipts["2"]

	req := operatorRequest{
		Actor:   "operator:seeder",
		Comment: "Seed initial ledger taxonomy",
		TaxonomyChanges: []taxonomyChange{
			{
				DeviceID:    "1",
				Fingerprint: rec1.Fingerprint,
				Taxonomy: &deviceTaxonomy{
					AssetType: "personal-device",
					AssetRole: "laptop",
					Hosting:   "mobile",
					Country:   "unknown",
				},
			},
			{
				DeviceID:    "2",
				Fingerprint: rec2.Fingerprint,
				Taxonomy: &deviceTaxonomy{
					AssetType:   "server",
					AssetRole:   "uat-server",
					Hosting:     "hetzner",
					Country:     "germany",
					Environment: "uat",
					Projects:    []string{"mashreq"},
				},
			},
		},
	}

	// Preview (apply=false) does not mutate state.
	preview, err := f.a.executeOperatorRequest(context.Background(), req, false)
	if err != nil {
		t.Fatalf("operator preview failed: %v", err)
	}
	if f.a.workflow.state.Receipts["1"].Taxonomy != nil || f.a.workflow.state.Receipts["2"].Taxonomy != nil {
		t.Fatal("operator preview mutated receipts")
	}
	req.Revision = preview["revision"].(uint64)
	req.Inventory = preview["inventory"].(string)

	// Apply with mismatched fingerprint fails closed.
	bad := req
	bad.TaxonomyChanges = cloneTaxonomyChanges(req.TaxonomyChanges)
	bad.TaxonomyChanges[0].Fingerprint = strings.Repeat("f", 64)
	if _, err := f.a.executeOperatorRequest(context.Background(), bad, true); err == nil {
		t.Fatal("expected fingerprint mismatch to fail")
	}

	// Apply with reviewed revision & inventory succeeds atomically.
	applied, err := f.a.executeOperatorRequest(context.Background(), req, true)
	if err != nil {
		t.Fatalf("operator apply failed: %v", err)
	}
	if applied["status"] != "approved" {
		t.Fatalf("expected approved status, got %+v", applied)
	}
	got2 := f.a.workflow.state.Receipts["2"]
	if got2.Taxonomy == nil || got2.Taxonomy.AssetType != "server" || got2.Taxonomy.Environment != "uat" || !slices.Equal(got2.Taxonomy.Projects, []string{"mashreq"}) || !got2.excludesUserGrants() {
		t.Fatalf("unexpected seeded server receipt: %+v", got2)
	}

	// Release exclusive lock and reload ledger from disk to prove persisted schema validates cleanly.
	f.a.workflow.store.close()
	reloaded, err := loadWorkflow(f.a.o.workflowFile)
	if err != nil {
		t.Fatalf("reload ledger after taxonomy seed failed: %v", err)
	}
	defer reloaded.store.close()
	if reloaded.state.Receipts["2"].Taxonomy == nil || reloaded.state.Receipts["2"].Taxonomy.Country != "germany" {
		t.Fatalf("reloaded ledger lost taxonomy: %+v", reloaded.state.Receipts["2"])
	}
}
