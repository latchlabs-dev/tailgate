package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSnapshotHeadscaleCallCounts(t *testing.T) {
	t.Run("workflow+database-policy issues 3 calls", func(t *testing.T) {
		var mu sync.Mutex
		counts := map[string]int{}
		expiry := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
		n := approvalNode{
			node:       node{ID: "1", Name: "device-1", GivenName: "device-1", IPs: []string{"100.64.0.1"}, Expiry: expiry},
			MachineKey: "mkey:test-key-1",
		}
		n.UserIdentity.user = user{ID: "1", Name: "alice", Email: "alice@example.com", Provider: "oidc"}
		n.UserIdentity.ProviderID = "https://accounts.google.com/subject-1"

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			counts[r.Method+" "+r.URL.Path]++
			mu.Unlock()
			switch r.URL.Path {
			case "/api/v1/node":
				respond(w, 200, map[string]any{"nodes": []approvalNode{n}})
			case "/api/v1/user":
				respond(w, 200, map[string]any{"users": []user{n.UserIdentity.user}})
			case "/api/v1/policy":
				respond(w, 200, map[string]string{"policy": `{"grants":[]}`})
			default:
				w.WriteHeader(404)
			}
		}))
		defer server.Close()

		ledger := privateFilename(t, "approvals.json")
		wfCfg, _ := json.Marshal(map[string]any{"state_path": ledger, "allowed_domains": []string{"example.com"}})
		a, err := newApp(options{
			listen:       "127.0.0.1:18100",
			origin:       "http://127.0.0.1:18100",
			upstream:     server.URL,
			keyFile:      credential(t, "api", testKey),
			loginFile:    credential(t, "login", testLogin),
			configFile:   credential(t, "headscale.json", `{"policy":{"mode":"database"}}`),
			workflowFile: credential(t, "workflow.json", string(wfCfg)),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer a.workflow.store.close()

		cookie, _ := authorized(t, a)
		w := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w.Code != 200 {
			t.Fatalf("snapshot status %d: %s", w.Code, w.Body.String())
		}
		total := 0
		for _, c := range counts {
			total += c
		}
		if total != 3 || counts["GET /api/v1/node"] != 1 || counts["GET /api/v1/user"] != 1 || counts["GET /api/v1/policy"] != 1 {
			t.Fatalf("unexpected Headscale calls: total=%d breakdown=%v", total, counts)
		}
	})

	t.Run("no-workflow+file-policy issues 2 calls", func(t *testing.T) {
		var mu sync.Mutex
		counts := map[string]int{}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			counts[r.Method+" "+r.URL.Path]++
			mu.Unlock()
			switch r.URL.Path {
			case "/api/v1/node":
				respond(w, 200, map[string]any{"nodes": []node{{ID: "1", Name: "device-1", GivenName: "device-1"}}})
			case "/api/v1/user":
				respond(w, 200, map[string]any{"users": []user{{ID: "1", Name: "alice"}}})
			default:
				w.WriteHeader(404)
			}
		}))
		defer server.Close()

		policyFile := credential(t, "policy.hujson", `{"grants":[]}`)
		cfg, _ := json.Marshal(map[string]any{"policy": map[string]string{"mode": "file", "path": policyFile}})
		a, err := newApp(options{
			listen:     "127.0.0.1:18100",
			origin:     "http://127.0.0.1:18100",
			upstream:   server.URL,
			keyFile:    credential(t, "api", testKey),
			loginFile:  credential(t, "login", testLogin),
			configFile: credential(t, "headscale.json", string(cfg)),
		})
		if err != nil {
			t.Fatal(err)
		}

		cookie, _ := authorized(t, a)
		w := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w.Code != 200 {
			t.Fatalf("snapshot status %d: %s", w.Code, w.Body.String())
		}
		total := 0
		for _, c := range counts {
			total += c
		}
		if total != 2 || counts["GET /api/v1/node"] != 1 || counts["GET /api/v1/user"] != 1 || counts["GET /api/v1/policy"] != 0 {
			t.Fatalf("unexpected Headscale calls: total=%d breakdown=%v", total, counts)
		}
		var snap snapshot
		if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
			t.Fatal(err)
		}
		if snap.Policy != `{"grants":[]}` {
			t.Fatalf("expected file policy to be preserved, got %q", snap.Policy)
		}
	})
}

func TestSnapshotHeadscaleRequestsOverlapInFlight(t *testing.T) {
	// Require all 3 upstream requests (/api/v1/node, /api/v1/user, /api/v1/policy)
	// to arrive concurrently before any of them responds. Sequential execution
	// will deadlock until the barrier timeout fires and fail the test.
	var (
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
		arrived     sync.WaitGroup
	)
	arrived.Add(3)
	release := make(chan struct{})
	go func() {
		arrived.Wait()
		close(release)
	}()

	expiry := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	n := approvalNode{
		node:       node{ID: "1", Name: "device-1", GivenName: "device-1", Expiry: expiry},
		MachineKey: "mkey:concurrent-key-1",
	}
	n.UserIdentity.user = user{ID: "1", Name: "alice", Email: "alice@example.com", Provider: "oidc"}
	n.UserIdentity.ProviderID = "https://accounts.google.com/subject-1"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		arrived.Done()
		select {
		case <-release:
		case <-time.After(1500 * time.Millisecond):
			w.WriteHeader(504)
			return
		case <-r.Context().Done():
			return
		}
		time.Sleep(40 * time.Millisecond)
		switch r.URL.Path {
		case "/api/v1/node":
			respond(w, 200, map[string]any{"nodes": []approvalNode{n}})
		case "/api/v1/user":
			respond(w, 200, map[string]any{"users": []user{n.UserIdentity.user}})
		case "/api/v1/policy":
			respond(w, 200, map[string]string{"policy": `{"grants":[]}`})
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()

	ledger := privateFilename(t, "approvals.json")
	wfCfg, _ := json.Marshal(map[string]any{"state_path": ledger, "allowed_domains": []string{"example.com"}})
	a, err := newApp(options{
		listen:       "127.0.0.1:18100",
		origin:       "http://127.0.0.1:18100",
		upstream:     server.URL,
		keyFile:      credential(t, "api", testKey),
		loginFile:    credential(t, "login", testLogin),
		configFile:   credential(t, "headscale.json", `{"policy":{"mode":"database"}}`),
		workflowFile: credential(t, "workflow.json", string(wfCfg)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.workflow.store.close()

	cookie, _ := authorized(t, a)
	start := time.Now()
	w := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
	elapsed := time.Since(start)
	if w.Code != 200 {
		t.Fatalf("expected concurrent overlap to succeed, got %d (%s)", w.Code, w.Body.String())
	}
	if maxInFlight.Load() < 3 {
		t.Fatalf("expected 3 concurrent upstream requests in flight, got %d", maxInFlight.Load())
	}
	if elapsed >= 120*time.Millisecond {
		t.Fatalf("expected ~1 RTT latency, took %v", elapsed)
	}
}

func TestSnapshotWorkflowProjectionDigestAndMetadata(t *testing.T) {
	f := newApprovalFixture(t)
	// Add a 3rd unapproved node alongside approved nodes 1 and 2, with preAuthKey/nodeKey/discoKey
	// in the raw upstream JSON to verify strict credential projection.
	expiry := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	n3 := approvalNode{
		node:       node{ID: "3", Name: "device-3", GivenName: "device-3", IPs: []string{"100.64.0.3"}, Expiry: expiry},
		MachineKey: "mkey:test-key-3",
	}
	n3.UserIdentity.user = user{ID: "3", Name: "carol", DisplayName: "Carol Diaz", Email: "carol@example.com", Provider: "oidc"}
	n3.UserIdentity.ProviderID = "https://accounts.google.com/subject-3"
	f.mu.Lock()
	f.nodes = append(f.nodes, n3)
	f.mu.Unlock()

	// Approve nodes 1 and 2 (which rewrites their upstream user to TaggedDevices),
	// leaving node 3 unapproved with its direct Headscale user.
	f.approve(t)

	// Attach fresh device metadata to verify metadata is applied to snapshot.Nodes
	// without altering workflow.Inventory digest compared to GET /api/workflow.
	collectedAt := time.Now().UTC().Format(time.RFC3339)
	metaJSON := fmt.Sprintf(`{"collectedAt":%q,"nodes":{"1":{"hostname":"device-1","os":"Linux","osVersion":"6.8","model":"ThinkPad","architecture":"amd64","version":"1.80.0"},"3":{"hostname":"device-3","os":"macOS","osVersion":"15.0","model":"MacBookPro","architecture":"arm64","version":"1.80.0"}}}`, collectedAt)
	f.a.o.deviceMetadataFile = credential(t, "device-metadata.json", metaJSON)
	assets := fmt.Sprintf(`{"version":1,"nodes":{"3":{"fingerprint":%q,"assetType":"shared-device","assetRole":"lab","location":"on-prem","country":"japan"}}}`, nodeFingerprint(n3))
	f.a.o.assetInventoryFile = credential(t, "assets.json", assets)

	snapRes := call(f.a, "GET", "/api/snapshot", "", f.cookie, "", f.a.o.origin, "127.0.0.1:18100")
	if snapRes.Code != 200 {
		t.Fatalf("snapshot failed: %d %s", snapRes.Code, snapRes.Body.String())
	}
	wfRes := call(f.a, "GET", "/api/workflow", "", f.cookie, "", f.a.o.origin, "127.0.0.1:18100")
	if wfRes.Code != 200 {
		t.Fatalf("workflow failed: %d %s", wfRes.Code, wfRes.Body.String())
	}

	rawBody := snapRes.Body.String()
	for _, forbidden := range []string{"machineKey", "preAuthKey", "nodeKey", "discoKey", "providerId", "provider_id", "mkey:test-key", "subject-1", "subject-3"} {
		if strings.Contains(rawBody, forbidden) {
			t.Fatalf("sensitive field or value %q leaked in snapshot response", forbidden)
		}
	}

	var snap snapshot
	if err := json.Unmarshal(snapRes.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	var wf workflowView
	if err := json.Unmarshal(wfRes.Body.Bytes(), &wf); err != nil {
		t.Fatal(err)
	}
	if snap.Workflow == nil {
		t.Fatal("expected workflow view in snapshot")
	}
	if snap.Workflow.Inventory != wf.Inventory {
		t.Fatalf("inventoryDigest mismatch: snapshot=%s workflow=%s", snap.Workflow.Inventory, wf.Inventory)
	}

	byID := map[string]node{}
	for _, n := range snap.Nodes {
		byID[n.ID] = n
	}
	if byID["3"].Country != "japan" || byID["3"].AssetRole != "lab" || strings.Contains(rawBody, nodeFingerprint(n3)) {
		t.Fatal("asset projection missing or disclosed identity")
	}
	// Approved node 1 should have original owner override + device metadata.
	if byID["1"].User.Email != "alice@example.com" {
		t.Fatalf("expected approved node 1 owner email alice@example.com, got %+v", byID["1"].User)
	}
	if byID["1"].OS != "Linux" || byID["1"].Model != "ThinkPad" || byID["1"].MetadataCollectedAt != collectedAt {
		t.Fatalf("expected device metadata on node 1, got %+v", byID["1"])
	}
	// Unapproved node 3 must have its User populated from UserIdentity.user (not shadowed to empty) + device metadata.
	if byID["3"].User.ID != "3" || byID["3"].User.Name != "carol" || byID["3"].User.Email != "carol@example.com" || byID["3"].User.DisplayName != "Carol Diaz" {
		t.Fatalf("expected unapproved node 3 user populated, got %+v", byID["3"].User)
	}
	if byID["3"].OS != "macOS" || byID["3"].Model != "MacBookPro" || byID["3"].MetadataCollectedAt != collectedAt {
		t.Fatalf("expected device metadata on node 3, got %+v", byID["3"])
	}
}

func TestSnapshotErrorPathsAndCancellation(t *testing.T) {
	t.Run("node error returns 502 with precedence over user error and cancels siblings", func(t *testing.T) {
		userStarted := make(chan struct{})
		policyStarted := make(chan struct{})
		userCancelled := make(chan bool, 1)
		policyCancelled := make(chan bool, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/node":
				<-userStarted
				<-policyStarted
				w.WriteHeader(503)
			case "/api/v1/user":
				close(userStarted)
				select {
				case <-r.Context().Done():
					userCancelled <- true
				case <-time.After(2 * time.Second):
					userCancelled <- false
					w.WriteHeader(500)
				}
			case "/api/v1/policy":
				close(policyStarted)
				select {
				case <-r.Context().Done():
					policyCancelled <- true
				case <-time.After(2 * time.Second):
					policyCancelled <- false
					respond(w, 200, map[string]string{"policy": `{"grants":[]}`})
				}
			}
		}))
		defer server.Close()

		a, err := newApp(options{
			listen:     "127.0.0.1:18100",
			origin:     "http://127.0.0.1:18100",
			upstream:   server.URL,
			keyFile:    credential(t, "api", testKey),
			loginFile:  credential(t, "login", testLogin),
			configFile: credential(t, "headscale.json", `{"policy":{"mode":"database"}}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		cookie, _ := authorized(t, a)
		w := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w.Code != 502 || !strings.Contains(w.Body.String(), "503") {
			t.Fatalf("expected 502 with node error (503), got %d: %s", w.Code, w.Body.String())
		}
		if !<-userCancelled || !<-policyCancelled {
			t.Fatal("expected sibling user and policy requests to be cancelled on node error")
		}
	})

	t.Run("both node and user fail simultaneously returns node error", func(t *testing.T) {
		nodeSent := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/node":
				w.WriteHeader(503)
				close(nodeSent)
			case "/api/v1/user":
				select {
				case <-nodeSent:
				case <-r.Context().Done():
					return
				}
				select {
				case <-time.After(15 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(500)
			}
		}))
		defer server.Close()

		a := testApp(t, server.URL, false)
		cookie, _ := authorized(t, a)
		w := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w.Code != 502 || !strings.Contains(w.Body.String(), "503") {
			t.Fatalf("expected 502 with node error precedence (503), got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("user error returns 502 and cancels sibling node request", func(t *testing.T) {
		nodeStarted := make(chan struct{})
		nodeCancelled := make(chan bool, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/user":
				<-nodeStarted
				w.WriteHeader(500)
			case "/api/v1/node":
				close(nodeStarted)
				select {
				case <-r.Context().Done():
					nodeCancelled <- true
				case <-time.After(2 * time.Second):
					nodeCancelled <- false
					respond(w, 200, map[string]any{"nodes": []node{}})
				}
			}
		}))
		defer server.Close()

		a := testApp(t, server.URL, false)
		cookie, _ := authorized(t, a)
		w := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w.Code != 502 {
			t.Fatalf("expected 502 on user failure, got %d: %s", w.Code, w.Body.String())
		}
		if !<-nodeCancelled {
			t.Fatal("expected sibling node request to be cancelled on user error")
		}
	})

	t.Run("validateApprovalInventory failure returns 502 in workflow mode", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/node":
				// Missing machineKey triggers validateApprovalInventory failure.
				respond(w, 200, map[string]any{"nodes": []map[string]any{{"id": "1", "name": "device-1"}}})
			case "/api/v1/user":
				respond(w, 200, map[string]any{"users": []user{}})
			case "/api/v1/policy":
				respond(w, 200, map[string]string{"policy": `{"grants":[]}`})
			}
		}))
		defer server.Close()

		ledger := privateFilename(t, "approvals.json")
		wfCfg, _ := json.Marshal(map[string]any{"state_path": ledger, "allowed_domains": []string{"example.com"}})
		a, err := newApp(options{
			listen:       "127.0.0.1:18100",
			origin:       "http://127.0.0.1:18100",
			upstream:     server.URL,
			keyFile:      credential(t, "api", testKey),
			loginFile:    credential(t, "login", testLogin),
			configFile:   credential(t, "headscale.json", `{"policy":{"mode":"database"}}`),
			workflowFile: credential(t, "workflow.json", string(wfCfg)),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer a.workflow.store.close()

		cookie, _ := authorized(t, a)
		w := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w.Code != 502 || !strings.Contains(w.Body.String(), "incomplete") {
			t.Fatalf("expected 502 from validateApprovalInventory, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("non-workflow mode does not apply validateApprovalInventory limits", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/node":
				// Missing machineKey is fine when workflow is nil.
				respond(w, 200, map[string]any{"nodes": []map[string]any{{"id": "1", "name": "device-1"}}})
			case "/api/v1/user":
				respond(w, 200, map[string]any{"users": []user{}})
			}
		}))
		defer server.Close()

		a := testApp(t, server.URL, false)
		cookie, _ := authorized(t, a)
		w := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w.Code != 200 {
			t.Fatalf("expected 200 in non-workflow mode without machineKey, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("policy error is non-fatal and returns 200 with empty policy without cancelling siblings", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/policy":
				w.WriteHeader(500)
			case "/api/v1/node":
				time.Sleep(30 * time.Millisecond)
				if r.Context().Err() != nil {
					t.Error("node request was cancelled by non-fatal policy error")
					return
				}
				respond(w, 200, map[string]any{"nodes": []node{{ID: "1", Name: "device-1"}}})
			case "/api/v1/user":
				time.Sleep(30 * time.Millisecond)
				if r.Context().Err() != nil {
					t.Error("user request was cancelled by non-fatal policy error")
					return
				}
				respond(w, 200, map[string]any{"users": []user{{ID: "1", Name: "alice"}}})
			}
		}))
		defer server.Close()

		a, err := newApp(options{
			listen:     "127.0.0.1:18100",
			origin:     "http://127.0.0.1:18100",
			upstream:   server.URL,
			keyFile:    credential(t, "api", testKey),
			loginFile:  credential(t, "login", testLogin),
			configFile: credential(t, "headscale.json", `{"policy":{"mode":"database"}}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		cookie, _ := authorized(t, a)
		w := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w.Code != 200 {
			t.Fatalf("expected 200 on non-fatal policy error, got %d: %s", w.Code, w.Body.String())
		}
		var snap snapshot
		if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
			t.Fatal(err)
		}
		if snap.Policy != "" || len(snap.Nodes) != 1 || len(snap.Users) != 1 {
			t.Fatalf("unexpected snapshot after policy error: %+v", snap)
		}
	})
}

func TestSnapshotWithActiveInventoryGrantsIssuesSinglePolicyCall(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Requests = []companyRequest{approvedCompanyRequest("alice@example.com", "subject-1", nil)}
	w.guardHeartbeat = credential(t, "heartbeat", w.store.path)
	if err := w.store.write(w.state); err != nil {
		t.Fatal(err)
	}

	invPath := privateFilename(t, "inventory-snapshot.json")
	external := digest("hardware-1")
	cfgRaw, _ := json.Marshal(map[string]any{
		"snapshot":        invPath,
		"max_age_seconds": 600,
		"groups":          map[string][]string{"support": {"subject-1"}},
		"bindings": map[string]any{
			"device-A": map[string]string{
				"node_id":              "2",
				"fingerprint":          w.state.Receipts["2"].Fingerprint,
				"external_fingerprint": external,
			},
		},
		"rules": []any{
			map[string]any{"group": "support", "tag": "floor-a", "ports": []string{"tcp:2222"}},
		},
	})
	var invCfg inventoryAccessConfig
	if err := json.Unmarshal(cfgRaw, &invCfg); err != nil {
		t.Fatal(err)
	}
	if err := invCfg.validate(); err != nil {
		t.Fatal(err)
	}
	w.inventoryAccess = &invCfg

	invSnap := inventorySnapshot{
		Version:    1,
		Generated:  time.Now().UTC(),
		Labels:     map[string]string{"floor-a": "Floor A"},
		Identities: map[string]string{"device-A": external},
		Devices:    map[string][]string{"device-A": {"floor-a"}},
	}
	b, _ := json.Marshal(invSnap)
	if err := os.WriteFile(invPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.a.reconcileWorkflow(t.Context(), false, "test"); err != nil {
		t.Fatal(err)
	}
	if len(w.state.InventoryGrants) == 0 {
		t.Fatal("expected active InventoryGrants after reconcileWorkflow")
	}

	var (
		mu         sync.Mutex
		counts     = map[string]int{}
		failPolicy bool
	)
	countingServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.Method+" "+r.URL.Path]++
		shouldFail := failPolicy && r.URL.Path == "/api/v1/policy"
		mu.Unlock()
		if shouldFail {
			rw.WriteHeader(500)
			return
		}
		f.serve(rw, r)
	}))
	defer countingServer.Close()

	f.a.o.upstream = countingServer.URL
	f.a.o.configFile = credential(t, "headscale-inv.json", `{"policy":{"mode":"database"}}`)

	snapRes := call(f.a, "GET", "/api/snapshot", "", f.cookie, "", f.a.o.origin, "127.0.0.1:18100")
	if snapRes.Code != 200 {
		t.Fatalf("GET /api/snapshot failed: %d %s", snapRes.Code, snapRes.Body.String())
	}
	mu.Lock()
	snapPolicyCalls := counts["GET /api/v1/policy"]
	snapNodeCalls := counts["GET /api/v1/node"]
	snapUserCalls := counts["GET /api/v1/user"]
	counts = map[string]int{}
	mu.Unlock()
	if snapPolicyCalls != 1 || snapNodeCalls != 1 || snapUserCalls != 1 {
		t.Fatalf("expected 1 call each to node/user/policy on GET /api/snapshot, got node=%d user=%d policy=%d", snapNodeCalls, snapUserCalls, snapPolicyCalls)
	}

	var snap snapshot
	if err := json.Unmarshal(snapRes.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Workflow == nil {
		t.Fatal("expected workflow view in snapshot")
	}
	if snap.Workflow.InheritedUnverified {
		t.Fatal("expected InheritedUnverified=false with valid prefetched policy")
	}
	if len(snap.Workflow.Inherited) != 1 || snap.Workflow.Inherited[0].Rule.Group != "support" {
		t.Fatalf("unexpected inherited access: %+v", snap.Workflow.Inherited)
	}
	if snap.Workflow.InventoryUnavailable || len(snap.Workflow.InventoryTags["2"]) != 1 || snap.Workflow.InventoryCounts["floor-a"] != 1 || snap.Workflow.InventoryLabels["floor-a"] != "Floor A" {
		t.Fatalf("unexpected inventory projection: unavailable=%v tags=%v counts=%v labels=%v", snap.Workflow.InventoryUnavailable, snap.Workflow.InventoryTags, snap.Workflow.InventoryCounts, snap.Workflow.InventoryLabels)
	}

	// GET /api/workflow does not prefetch policy; it must fetch once outside lock and produce identical workflowView fields.
	wfRes := call(f.a, "GET", "/api/workflow", "", f.cookie, "", f.a.o.origin, "127.0.0.1:18100")
	if wfRes.Code != 200 {
		t.Fatalf("GET /api/workflow failed: %d %s", wfRes.Code, wfRes.Body.String())
	}
	mu.Lock()
	wfPolicyCalls := counts["GET /api/v1/policy"]
	counts = map[string]int{}
	mu.Unlock()
	if wfPolicyCalls != 1 {
		t.Fatalf("expected 1 GET /api/v1/policy call on GET /api/workflow, got %d", wfPolicyCalls)
	}
	var wf workflowView
	if err := json.Unmarshal(wfRes.Body.Bytes(), &wf); err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, "GET /api/workflow vs GET /api/snapshot workflow", wf, *snap.Workflow)

	// When GET /api/v1/policy fails in GET /api/snapshot, do not issue a second policy call; mark InheritedUnverified=true.
	mu.Lock()
	failPolicy = true
	mu.Unlock()
	errRes := call(f.a, "GET", "/api/snapshot", "", f.cookie, "", f.a.o.origin, "127.0.0.1:18100")
	if errRes.Code != 200 {
		t.Fatalf("GET /api/snapshot on policy error failed: %d %s", errRes.Code, errRes.Body.String())
	}
	mu.Lock()
	errPolicyCalls := counts["GET /api/v1/policy"]
	mu.Unlock()
	if errPolicyCalls != 1 {
		t.Fatalf("expected at most 1 GET /api/v1/policy call on policy failure, got %d", errPolicyCalls)
	}
	var errSnap snapshot
	if err := json.Unmarshal(errRes.Body.Bytes(), &errSnap); err != nil {
		t.Fatal(err)
	}
	if errSnap.Workflow == nil || !errSnap.Workflow.InheritedUnverified || len(errSnap.Workflow.Inherited) != 0 {
		t.Fatalf("expected InheritedUnverified=true with empty Inherited on policy error, got %+v", errSnap.Workflow)
	}
}

func callWithHeaders(a *app, method, path, payload, cookie, csrf, origin, host string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(payload))
	r.Host = host
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	r.Header.Set("X-CSRF-Token", csrf)
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, r)
	return w
}

func TestSnapshotConditionalETag(t *testing.T) {
	t.Run("live mode emits deterministic ETag, returns 304 on match, and rotates ETag on state change", func(t *testing.T) {
		var mu sync.Mutex
		nodes := []node{{ID: "1", Name: "device-1", GivenName: "device-1", Online: true}}
		users := []user{{ID: "1", Name: "alice", Email: "alice@example.com"}}
		policy := `{"grants":[]}`

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch r.URL.Path {
			case "/api/v1/node":
				respond(w, 200, map[string]any{"nodes": nodes})
			case "/api/v1/user":
				respond(w, 200, map[string]any{"users": users})
			case "/api/v1/policy":
				respond(w, 200, map[string]string{"policy": policy})
			default:
				w.WriteHeader(404)
			}
		}))
		defer server.Close()

		a, err := newApp(options{
			listen:     "127.0.0.1:18100",
			origin:     "http://127.0.0.1:18100",
			upstream:   server.URL,
			keyFile:    credential(t, "api", testKey),
			loginFile:  credential(t, "login", testLogin),
			configFile: credential(t, "headscale.json", `{"policy":{"mode":"database"}}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		cookie, _ := authorized(t, a)

		// 1. Initial GET returns 200 OK with ETag and preserves Cache-Control: no-store.
		w1 := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w1.Code != 200 {
			t.Fatalf("expected 200, got %d: %s", w1.Code, w1.Body.String())
		}
		etag1 := w1.Header().Get("ETag")
		if etag1 == "" {
			t.Fatal("expected non-empty ETag header on 200 response")
		}
		if cc := w1.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("expected Cache-Control: no-store, got %q", cc)
		}

		// 2. Second GET without If-None-Match emits identical ETag despite UpdatedAt volatility.
		w2 := call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
		if w2.Code != 200 {
			t.Fatalf("expected 200, got %d", w2.Code)
		}
		if etag2 := w2.Header().Get("ETag"); etag2 != etag1 {
			t.Fatalf("expected deterministic ETag %s, got %s", etag1, etag2)
		}
		if snapshotETag(snapshot{Nodes: nodes, UpdatedAt: "2026-01-01T00:00:00Z"}) != snapshotETag(snapshot{Nodes: nodes, UpdatedAt: "2026-12-31T23:59:59Z"}) {
			t.Fatal("snapshotETag must ignore UpdatedAt")
		}

		// 3. Matching If-None-Match (exact, weak, and comma-separated list) returns 304 with ETag and empty body.
		for _, inm := range []string{etag1, "W/" + etag1, `"other", ` + etag1} {
			w304 := callWithHeaders(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100", map[string]string{
				"If-None-Match": inm,
			})
			if w304.Code != http.StatusNotModified {
				t.Fatalf("If-None-Match=%s: expected 304, got %d", inm, w304.Code)
			}
			if w304.Header().Get("ETag") != etag1 {
				t.Fatalf("If-None-Match=%s: expected ETag %s on 304, got %q", inm, etag1, w304.Header().Get("ETag"))
			}
			if cc := w304.Header().Get("Cache-Control"); cc != "no-store" {
				t.Fatalf("If-None-Match=%s: expected Cache-Control: no-store on 304, got %q", inm, cc)
			}
			if w304.Body.Len() != 0 {
				t.Fatalf("If-None-Match=%s: expected empty body on 304, got %d bytes", inm, w304.Body.Len())
			}
		}

		// 4. Changing any non-UpdatedAt field produces a new ETag and returns 200 OK even when sending the old ETag.
		mu.Lock()
		nodes[0].Online = false
		mu.Unlock()
		wChanged := callWithHeaders(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100", map[string]string{
			"If-None-Match": etag1,
		})
		if wChanged.Code != 200 {
			t.Fatalf("expected 200 after state change, got %d", wChanged.Code)
		}
		etagChanged := wChanged.Header().Get("ETag")
		if etagChanged == "" || etagChanged == etag1 {
			t.Fatalf("expected new ETag after state change, got %q (old %q)", etagChanged, etag1)
		}
		var snap snapshot
		if err := json.Unmarshal(wChanged.Body.Bytes(), &snap); err != nil {
			t.Fatalf("expected JSON body on 200 after state change: %v", err)
		}
		if snap.Nodes[0].Online != false {
			t.Fatalf("expected updated node state in 200 body, got %+v", snap.Nodes[0])
		}
	})

	t.Run("demo mode emits deterministic ETag, returns 304 on match, and rotates ETag on mutation", func(t *testing.T) {
		a, err := newApp(options{
			demo:   true,
			listen: "127.0.0.1:18100",
			origin: "http://127.0.0.1:18100",
		})
		if err != nil {
			t.Fatal(err)
		}

		w1 := call(a, "GET", "/api/snapshot", "", "", "", a.o.origin, "127.0.0.1:18100")
		if w1.Code != 200 {
			t.Fatalf("demo snapshot status %d: %s", w1.Code, w1.Body.String())
		}
		etag1 := w1.Header().Get("ETag")
		if etag1 == "" || w1.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected ETag and Cache-Control: no-store in demo mode, got etag=%q cc=%q", etag1, w1.Header().Get("Cache-Control"))
		}

		w304 := callWithHeaders(a, "GET", "/api/snapshot", "", "", "", a.o.origin, "127.0.0.1:18100", map[string]string{
			"If-None-Match": etag1,
		})
		if w304.Code != http.StatusNotModified || w304.Body.Len() != 0 || w304.Header().Get("ETag") != etag1 || w304.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected 304 with ETag, Cache-Control: no-store, and empty body in demo mode, got code=%d len=%d etag=%q cc=%q", w304.Code, w304.Body.Len(), w304.Header().Get("ETag"), w304.Header().Get("Cache-Control"))
		}

		// Mutate a demo device and verify ETag rotates.
		a.mu.Lock()
		a.demo.Nodes[0].GivenName = "renamed-demo-device"
		a.mu.Unlock()

		w2 := callWithHeaders(a, "GET", "/api/snapshot", "", "", "", a.o.origin, "127.0.0.1:18100", map[string]string{
			"If-None-Match": etag1,
		})
		if w2.Code != 200 {
			t.Fatalf("expected 200 after demo mutation, got %d", w2.Code)
		}
		if etag2 := w2.Header().Get("ETag"); etag2 == "" || etag2 == etag1 {
			t.Fatalf("expected rotated ETag after demo mutation, got %q (old %q)", etag2, etag1)
		}
	})
}
