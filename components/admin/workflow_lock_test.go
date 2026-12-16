package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"
)

func newDelayedWorkflowFixture(t *testing.T, rtt time.Duration, onNodeGet func()) (*approvalFixture, string, string, string) {
	t.Helper()
	f := &approvalFixture{policy: `{"grants":[]}`, ledgerPath: privateFilename(t, "approvals-lock.json")}
	for i, id := range []string{"1", "2"} {
		n := approvalNode{node: node{ID: id, Name: "device-" + id, GivenName: "device-" + id, IPs: []string{"100.64.0." + id}, Expiry: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}, MachineKey: "mkey:test-key-" + id}
		n.UserIdentity.user = user{ID: id, Email: []string{"alice@example.com", "bob@example.com"}[i], Provider: "oidc"}
		n.UserIdentity.ProviderID = "https://accounts.google.com/subject-" + id
		f.nodes = append(f.nodes, n)
	}
	var delayMu sync.RWMutex
	curDelay := time.Duration(0)
	hookActive := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delayMu.RLock()
		d := curDelay
		active := hookActive
		delayMu.RUnlock()
		if active && onNodeGet != nil && r.Method == "GET" && r.URL.Path == "/api/v1/node" {
			onNodeGet()
		}
		if d > 0 {
			time.Sleep(d)
		}
		f.serve(w, r)
	}))
	t.Cleanup(server.Close)
	b, _ := json.Marshal(map[string]any{"state_path": f.ledgerPath, "allowed_domains": []string{"example.com"}})
	config := credential(t, "workflow-lock.json", string(b))
	headscale := credential(t, "headscale-lock.json", `{"server_url":"https://hs.example.com","policy":{"mode":"database"}}`)
	a, err := newApp(options{
		listen:       "127.0.0.1:18100",
		origin:       "http://127.0.0.1:18100",
		upstream:     server.URL,
		keyFile:      credential(t, "api-lock", testKey),
		loginFile:    credential(t, "login-lock", testLogin),
		configFile:   headscale,
		workflowFile: config,
		accessWrites: true,
		writes:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.a = a
	t.Cleanup(a.workflow.store.close)
	f.cookie, f.csrf = authorized(t, a)
	f.approve(t)
	req := approvedCompanyRequest("alice@example.com", "subject-1", nil)
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Requests = []companyRequest{req}
	if err := f.a.workflow.store.write(f.a.workflow.state); err != nil {
		f.a.workflow.mu.Unlock()
		t.Fatal(err)
	}
	f.a.workflow.mu.Unlock()

	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	memberCookie, memberCSRF := memberSession(t, f.a, "alice@example.com", "subject-1", true)
	f.cookie, f.csrf = memberSession(t, f.a, "admin@example.com", "admin-subject", false)

	delayMu.Lock()
	curDelay = rtt
	hookActive = true
	delayMu.Unlock()
	return f, memberCookie, memberCSRF, req.ID
}

func runConcurrentMax(n int, fn func()) time.Duration {
	var wg sync.WaitGroup
	var maxMu sync.Mutex
	var maxDur time.Duration
	start := make(chan struct{})
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			t0 := time.Now()
			fn()
			d := time.Since(t0)
			maxMu.Lock()
			if d > maxDur {
				maxDur = d
			}
			maxMu.Unlock()
		}()
	}
	close(start)
	wg.Wait()
	return maxDur
}

func TestWorkflowLockNotHeldAcrossHeadscaleIO(t *testing.T) {
	const rtt = 50 * time.Millisecond
	f, memberCookie, _, _ := newDelayedWorkflowFixture(t, rtt, nil)
	newMemberCookie, newMemberCSRF := memberSession(t, f.a, "carol@example.com", "subject-3", true)

	// 1-caller vs 8-caller GET /api/member
	oneMember := runConcurrentMax(1, func() {
		r := call(f.a, "GET", "/api/member", "", memberCookie, "", "", "127.0.0.1:18100")
		if r.Code != 200 {
			t.Errorf("GET /api/member failed: %d %s", r.Code, r.Body.String())
		}
	})
	eightMember := runConcurrentMax(8, func() {
		r := call(f.a, "GET", "/api/member", "", memberCookie, "", "", "127.0.0.1:18100")
		if r.Code != 200 {
			t.Errorf("GET /api/member failed: %d %s", r.Code, r.Body.String())
		}
	})

	// 1-caller vs 8-caller GET /api/snapshot
	oneSnapshot := runConcurrentMax(1, func() {
		r := call(f.a, "GET", "/api/snapshot", "", f.cookie, "", "", "127.0.0.1:18100")
		if r.Code != 200 {
			t.Errorf("GET /api/snapshot failed: %d %s", r.Code, r.Body.String())
		}
	})
	eightSnapshot := runConcurrentMax(8, func() {
		r := call(f.a, "GET", "/api/snapshot", "", f.cookie, "", "", "127.0.0.1:18100")
		if r.Code != 200 {
			t.Errorf("GET /api/snapshot failed: %d %s", r.Code, r.Body.String())
		}
	})

	// 8-caller GET /api/member during reconcileWorkflow
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		f.a.workflow.opMu.Lock()
		if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
			t.Errorf("reconcileWorkflow failed: %v", err)
		}
		f.a.workflow.opMu.Unlock()
	}()
	time.Sleep(10 * time.Millisecond)
	memberDuringReconcile := runConcurrentMax(8, func() {
		r := call(f.a, "GET", "/api/member", "", memberCookie, "", "", "127.0.0.1:18100")
		if r.Code != 200 {
			t.Errorf("GET /api/member during reconcile failed: %d %s", r.Code, r.Body.String())
		}
	})
	wg.Wait()

	// Concurrent GET /api/member, GET /api/snapshot, POST /api/member/request during full monitor tick
	var postDur time.Duration
	wg.Add(1)
	go func() {
		defer wg.Done()
		f.a.workflow.opMu.Lock()
		if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err != nil {
			t.Errorf("reconcileWorkflow failed: %v", err)
		} else if err := f.a.admitApprovedCompanyDevices(context.Background()); err != nil {
			t.Errorf("admitApprovedCompanyDevices failed: %v", err)
		}
		f.a.workflow.opMu.Unlock()
	}()
	time.Sleep(10 * time.Millisecond)

	var mixedWG sync.WaitGroup
	mixedWG.Add(2)
	go func() {
		defer mixedWG.Done()
		t0 := time.Now()
		r := call(f.a, "POST", "/api/member/request", `{"reason":"Need access"}`, newMemberCookie, newMemberCSRF, f.a.o.origin, "127.0.0.1:18100")
		postDur = time.Since(t0)
		if r.Code != 201 {
			t.Errorf("POST /api/member/request failed: %d %s", r.Code, r.Body.String())
		}
	}()
	go func() {
		defer mixedWG.Done()
		r := call(f.a, "GET", "/api/snapshot", "", f.cookie, "", "", "127.0.0.1:18100")
		if r.Code != 200 {
			t.Errorf("GET /api/snapshot during monitor failed: %d %s", r.Code, r.Body.String())
		}
	}()
	memberDuringMonitor := runConcurrentMax(8, func() {
		r := call(f.a, "GET", "/api/member", "", memberCookie, "", "", "127.0.0.1:18100")
		if r.Code != 200 {
			t.Errorf("GET /api/member during monitor failed: %d %s", r.Code, r.Body.String())
		}
	})
	mixedWG.Wait()
	wg.Wait()

	// Measure max w.mu block duration during a steady-state monitor tick
	var maxMuBlock time.Duration
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		f.a.workflow.opMu.Lock()
		if f.a.reconcileWorkflow(context.Background(), false, "system") == nil {
			_ = f.a.admitApprovedCompanyDevices(context.Background())
		}
		f.a.workflow.opMu.Unlock()
		close(done)
	}()
	time.Sleep(5 * time.Millisecond)
	for {
		select {
		case <-done:
			goto finished
		default:
			t0 := time.Now()
			f.a.workflow.mu.Lock()
			f.a.workflow.mu.Unlock()
			if d := time.Since(t0); d > maxMuBlock {
				maxMuBlock = d
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
finished:
	wg.Wait()

	t.Logf("POST-FIX 1-caller GET /api/member: %v", oneMember)
	t.Logf("POST-FIX 8-caller GET /api/member: %v (%.2fx)", eightMember, float64(eightMember)/float64(oneMember))
	t.Logf("POST-FIX 1-caller GET /api/snapshot: %v", oneSnapshot)
	t.Logf("POST-FIX 8-caller GET /api/snapshot: %v (%.2fx)", eightSnapshot, float64(eightSnapshot)/float64(oneSnapshot))
	t.Logf("POST-FIX 8-caller GET /api/member during reconcileWorkflow: %v", memberDuringReconcile)
	t.Logf("POST-FIX 8-caller GET /api/member during full monitor tick: %v", memberDuringMonitor)
	t.Logf("POST-FIX POST /api/member/request during full monitor tick: %v", postDur)
	t.Logf("POST-FIX max w.mu block during steady-state monitor tick: %v", maxMuBlock)

	if eightMember >= 85*time.Millisecond || float64(eightMember)/float64(oneMember) >= 1.6 {
		t.Fatalf("8-caller GET /api/member serialized behind lock: 1=%v 8=%v (%.2fx)", oneMember, eightMember, float64(eightMember)/float64(oneMember))
	}
	if eightSnapshot >= 250*time.Millisecond || float64(eightSnapshot)/float64(oneSnapshot) >= 1.6 {
		t.Fatalf("8-caller GET /api/snapshot serialized behind lock: 1=%v 8=%v (%.2fx)", oneSnapshot, eightSnapshot, float64(eightSnapshot)/float64(oneSnapshot))
	}
	if memberDuringReconcile >= 85*time.Millisecond {
		t.Fatalf("GET /api/member blocked during reconcileWorkflow: %v", memberDuringReconcile)
	}
	if memberDuringMonitor >= 85*time.Millisecond {
		t.Fatalf("GET /api/member blocked during full monitor tick: %v", memberDuringMonitor)
	}
	if postDur >= 25*time.Millisecond {
		t.Fatalf("POST /api/member/request blocked behind monitor Headscale I/O: %v", postDur)
	}
	if maxMuBlock >= 5*time.Millisecond {
		t.Fatalf("workflowMonitor held w.mu too long during steady-state tick: %v", maxMuBlock)
	}
}

func TestMemberPollRevocationConsistency(t *testing.T) {
	inventoryEntered := make(chan struct{})
	releaseInventory := make(chan struct{})
	var once sync.Once
	f, memberCookie, _, reqID := newDelayedWorkflowFixture(t, 0, func() {
		once.Do(func() {
			close(inventoryEntered)
			<-releaseInventory
		})
	})

	memberDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		memberDone <- call(f.a, "GET", "/api/member", "", memberCookie, "", "", "127.0.0.1:18100")
	}()

	select {
	case <-inventoryEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("GET /api/member did not reach Headscale inventory fetch")
	}

	// Revoke the member while GET /api/member is paused mid-flight in approvalInventory.
	rev := call(f.a, "POST", "/api/requests/review", `{"id":"`+reqID+`","decision":"revoked","note":"Offboarded"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if rev.Code != 200 {
		close(releaseInventory)
		t.Fatalf("revoke failed: %d %s", rev.Code, rev.Body.String())
	}

	close(releaseInventory)
	r := <-memberDone
	if r.Code != 200 {
		t.Fatalf("GET /api/member failed: %d %s", r.Code, r.Body.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(r.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid member JSON: %v", err)
	}
	if approved, _ := payload["approved"].(bool); approved {
		t.Fatalf("revoked member poll returned stale approved=true: %s", r.Body.String())
	}
	if _, hasDevices := payload["devices"]; hasDevices {
		t.Fatalf("revoked member poll returned stale devices: %s", r.Body.String())
	}
	if _, hasControlURL := payload["controlURL"]; hasControlURL {
		t.Fatalf("revoked member poll returned stale controlURL: %s", r.Body.String())
	}
	var view struct {
		Requests []companyRequest `json:"requests"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &view); err != nil || len(view.Requests) != 1 || view.Requests[0].Status != "revoked" {
		t.Fatalf("expected revoked request status in member view, got: %s", r.Body.String())
	}
}

func TestSnapshotWithInventoryAccessDoesNotHoldWorkflowLock(t *testing.T) {
	const rtt = 200 * time.Millisecond
	f, memberCookie, _, _ := newDelayedWorkflowFixture(t, 0, nil)
	w := f.a.workflow
	w.guardHeartbeat = credential(t, "heartbeat-lock", w.store.path)

	invPath := privateFilename(t, "inventory-lock.json")
	external := digest("hardware-lock")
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
	if err := f.a.reconcileWorkflow(context.Background(), false, "test"); err != nil {
		t.Fatal(err)
	}
	if len(w.state.InventoryGrants) == 0 {
		t.Fatal("expected active InventoryGrants")
	}

	var (
		mu            sync.Mutex
		policyEntered chan struct{}
	)
	delayedServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/policy" {
			mu.Lock()
			ch := policyEntered
			policyEntered = nil
			mu.Unlock()
			if ch != nil {
				close(ch)
			}
			time.Sleep(rtt)
		}
		f.serve(rw, r)
	}))
	defer delayedServer.Close()
	f.a.o.upstream = delayedServer.URL

	checkEndpoint := func(name, path string) {
		t.Helper()
		entered := make(chan struct{})
		mu.Lock()
		policyEntered = entered
		mu.Unlock()

		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			done <- call(f.a, "GET", path, "", f.cookie, "", f.a.o.origin, "127.0.0.1:18100")
		}()

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not reach GET /api/v1/policy", name)
		}

		// While the 200ms policy fetch is in flight, both workflow.mu.Lock() and
		// GET /api/member must complete promptly without stalling behind Headscale RTT.
		lockStart := time.Now()
		w.mu.Lock()
		w.mu.Unlock()
		lockDur := time.Since(lockStart)

		memberStart := time.Now()
		memberRes := call(f.a, "GET", "/api/member", "", memberCookie, "", "", "127.0.0.1:18100")
		memberDur := time.Since(memberStart)

		res := <-done
		if res.Code != 200 {
			t.Fatalf("%s failed: %d %s", name, res.Code, res.Body.String())
		}
		if memberRes.Code != 200 {
			t.Fatalf("GET /api/member during %s failed: %d %s", name, memberRes.Code, memberRes.Body.String())
		}
		if lockDur >= 50*time.Millisecond {
			t.Fatalf("workflow.mu.Lock() stalled behind %s Headscale RTT: %v", name, lockDur)
		}
		if memberDur >= 100*time.Millisecond {
			t.Fatalf("GET /api/member stalled behind %s Headscale RTT: %v", name, memberDur)
		}
	}

	checkEndpoint("GET /api/snapshot", "/api/snapshot")
	checkEndpoint("GET /api/workflow", "/api/workflow")
}

func TestWorkflowLockNotHeldAcrossInventoryPolicyIO(t *testing.T) {
	f, _, _, _ := newDelayedWorkflowFixture(t, 60*time.Millisecond, nil)

	// Populate InventoryGrants so GET /api/workflow must fetch /api/v1/policy
	// from Headscale, and ensure w.mu is never held across that HTTP call.
	f.a.workflow.mu.Lock()
	r1 := f.a.workflow.state.Receipts["1"]
	r2 := f.a.workflow.state.Receipts["2"]
	f.a.workflow.state.InventoryGrants = []compiledGrant{{Src: []string{r1.Tag}, Dst: []string{r2.Tag}, IP: []string{"tcp:22"}}}
	f.a.workflow.state.InventoryOrigins = []inventoryAccessRule{{Group: "ops", Tag: "lab", Ports: []string{"tcp:22"}}}
	f.a.workflow.mu.Unlock()

	done := make(chan struct{})
	var status int
	go func() {
		resp := call(f.a, "GET", "/api/workflow", "", f.cookie, "", "", "127.0.0.1:18100")
		status = resp.Code
		close(done)
	}()

	var maxMuBlock time.Duration
	for {
		select {
		case <-done:
			goto checked
		default:
			t0 := time.Now()
			f.a.workflow.mu.Lock()
			f.a.workflow.mu.Unlock()
			if d := time.Since(t0); d > maxMuBlock {
				maxMuBlock = d
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
checked:
	if status != 200 {
		t.Fatalf("GET /api/workflow failed: %d", status)
	}
	if maxMuBlock >= 15*time.Millisecond {
		t.Fatalf("w.mu blocked across inventory policy I/O: %v", maxMuBlock)
	}
}
