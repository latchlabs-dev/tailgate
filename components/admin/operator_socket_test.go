package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "tg-op-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestOperatorPeerAllowedPolicy(t *testing.T) {
	const svcUID uint32 = 998
	cases := []struct {
		name    string
		peerUID uint32
		allowed bool
	}{
		{name: "root allowed", peerUID: 0, allowed: true},
		{name: "service user allowed", peerUID: svcUID, allowed: true},
		{name: "other non-root rejected", peerUID: 1000, allowed: false},
		{name: "nobody rejected", peerUID: 65534, allowed: false},
		{name: "uid 1 rejected", peerUID: 1, allowed: false},
	}
	for _, tc := range cases {
		if got := operatorPeerAllowed(tc.peerUID, svcUID); got != tc.allowed {
			t.Fatalf("%s: operatorPeerAllowed(%d, %d) = %v, want %v", tc.name, tc.peerUID, svcUID, got, tc.allowed)
		}
	}
}

func TestOperatorSocketLiveDaemonHTTPAndCLI(t *testing.T) {
	f := newApprovalFixture(t)
	sockPath := filepath.Join(shortSocketDir(t), "operator.sock")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := f.a.startOperatorSocket(ctx, sockPath)
	if err != nil {
		t.Fatalf("startOperatorSocket failed: %v", err)
	}
	defer srv.Close()

	// Verify socket permissions are 0600 and owned by current process UID/GID.
	info, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected Unix domain socket, got mode %v", info.Mode())
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected socket mode 0600, got %#o", info.Mode().Perm())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Gid != uint32(os.Getegid()) {
		t.Fatalf("unexpected socket ownership: uid=%d gid=%d", stat.Uid, stat.Gid)
	}

	// Start live HTTP server serving the same app concurrently.
	httpSrv := httptest.NewServer(f.a.handler())
	defer httpSrv.Close()
	checkHTTP := func() {
		t.Helper()
		req, err := http.NewRequest("GET", httpSrv.URL+"/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "127.0.0.1:18100"
		resp, err := httpSrv.Client().Do(req)
		if err != nil {
			t.Fatalf("HTTP /health failed while operator socket active: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("HTTP /health status = %d, want 200", resp.StatusCode)
		}
		snap := call(f.a, "GET", "/api/snapshot", "", f.cookie, "", "", "127.0.0.1:18100")
		if snap.Code != 200 {
			t.Fatalf("GET /api/snapshot failed: %d %s", snap.Code, snap.Body.String())
		}
	}
	checkHTTP()

	// 1. Dry-run (apply=false) over Unix socket via runOperatorCLI.
	opReq := operatorRequest{
		Actor:   "operator:oncall",
		Plan:    fixturePlan(),
		Comment: "Non-disruptive live socket review",
	}
	rawReq, _ := json.Marshal(opReq)
	reqPath := credential(t, "op-live.json", string(rawReq))

	beforeState, _ := json.Marshal(f.a.workflow.state)
	var out bytes.Buffer
	if err := runOperatorCLI(options{operatorSocket: sockPath}, reqPath, false, false, "", &out); err != nil {
		t.Fatalf("socket dry-run failed: %v", err)
	}
	afterDryRun, _ := json.Marshal(f.a.workflow.state)
	if !bytes.Equal(beforeState, afterDryRun) || len(f.mutations) != 0 {
		t.Fatal("socket dry-run mutated workflow state or Headscale policy")
	}
	var review struct {
		Revision  uint64     `json:"revision"`
		Inventory string     `json:"inventory"`
		Plan      accessPlan `json:"plan"`
		Apply     bool       `json:"apply"`
	}
	if err := json.Unmarshal(out.Bytes(), &review); err != nil {
		t.Fatalf("invalid dry-run JSON %q: %v", out.String(), err)
	}
	if review.Apply || review.Inventory == "" {
		t.Fatalf("unexpected dry-run response: %+v", review)
	}

	// 2. Apply with stale/missing revision & inventory must fail cleanly.
	out.Reset()
	if err := runOperatorCLI(options{operatorSocket: sockPath}, reqPath, true, false, "", &out); err == nil {
		t.Fatal("expected apply without reviewed revision/inventory to fail")
	}

	// 3. Apply with fresh revision & inventory succeeds without stopping daemon.
	opReq.Revision = review.Revision
	opReq.Inventory = review.Inventory
	rawReq, _ = json.Marshal(opReq)
	if err := os.WriteFile(reqPath, rawReq, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	// Also exercise auto-discovery via defaultSocket when o.operatorSocket is empty.
	if err := runOperatorCLI(options{}, reqPath, true, false, sockPath, &out); err != nil {
		t.Fatalf("socket apply failed: %v", err)
	}
	var applied struct {
		Revision uint64     `json:"revision"`
		Proposal string     `json:"proposal"`
		Status   string     `json:"status"`
		Plan     accessPlan `json:"plan"`
	}
	if err := json.Unmarshal(out.Bytes(), &applied); err != nil {
		t.Fatalf("invalid apply JSON %q: %v", out.String(), err)
	}
	if applied.Status != "approved" || applied.Proposal == "" || applied.Revision <= review.Revision {
		t.Fatalf("unexpected apply response: %+v", applied)
	}
	if len(applied.Plan.Devices) != 2 || len(applied.Plan.Grants) != 1 {
		t.Fatalf("unexpected applied plan: %+v", applied.Plan)
	}
	// Daemon HTTP endpoints still healthy after live operator apply.
	checkHTTP()

	// 4. Graceful shutdown cleans up the Unix socket file.
	if err := srv.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket file to be removed on graceful shutdown, err=%v", err)
	}
}

func TestOperatorSocketConcurrentWithReconcilerRace(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	sockPath := filepath.Join(shortSocketDir(t), "operator-race.sock")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := f.a.startOperatorSocket(ctx, sockPath)
	if err != nil {
		t.Fatalf("startOperatorSocket failed: %v", err)
	}
	defer srv.Close()

	opReq := operatorRequest{
		Actor:   "operator:race-test",
		Plan:    fixturePlan(),
		Comment: "Concurrent serialization test",
	}
	rawReq, _ := json.Marshal(opReq)
	reqPath := credential(t, "op-race.json", string(rawReq))

	var wg sync.WaitGroup
	// Concurrent operator socket requests
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				var out bytes.Buffer
				if err := sendOperatorSocketRequest(sockPath, reqPath, false, &out); err != nil {
					t.Errorf("concurrent socket dry-run failed: %v", err)
				}
			}
		}()
	}
	// Concurrent reconciler ticks acquiring w.opMu
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				f.a.workflow.opMu.Lock()
				err := f.a.reconcileWorkflow(context.Background(), false, "system")
				f.a.workflow.opMu.Unlock()
				if err != nil {
					t.Errorf("concurrent reconcileWorkflow failed: %v", err)
				}
			}
		}()
	}
	// Concurrent HTTP snapshot reads
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				r := call(f.a, "GET", "/api/snapshot", "", f.cookie, "", "", "127.0.0.1:18100")
				if r.Code != 200 {
					t.Errorf("concurrent GET /api/snapshot failed: %d %s", r.Code, r.Body.String())
				}
			}
		}()
	}
	wg.Wait()
}

func TestOperatorSocketPeerCredEnforcement(t *testing.T) {
	f := newApprovalFixture(t)
	sockPath := filepath.Join(shortSocketDir(t), "operator-cred.sock")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := f.a.startOperatorSocket(ctx, sockPath)
	if err != nil {
		t.Fatalf("startOperatorSocket failed: %v", err)
	}
	defer srv.Close()

	opReq := operatorRequest{Actor: "operator:cred-test", Plan: fixturePlan()}
	rawReq, _ := json.Marshal(opReq)
	reqPath := credential(t, "op-cred.json", string(rawReq))

	// First verify native kernel peercred works for current process UID.
	var nativeUID uint32
	var nativeCalled bool
	var mu sync.Mutex
	srv.setPeerAuth(uint32(os.Geteuid()), func(conn *net.UnixConn) (uint32, error) {
		uid, err := unixPeerUID(conn)
		mu.Lock()
		nativeUID = uid
		nativeCalled = true
		mu.Unlock()
		return uid, err
	})
	var out bytes.Buffer
	if err := sendOperatorSocketRequest(sockPath, reqPath, false, &out); err != nil {
		t.Fatalf("native kernel peercred request failed: %v", err)
	}
	mu.Lock()
	if !nativeCalled || nativeUID != uint32(os.Geteuid()) {
		mu.Unlock()
		t.Fatalf("unexpected native peer UID: called=%v uid=%d want=%d", nativeCalled, nativeUID, os.Geteuid())
	}
	mu.Unlock()

	// Next simulate an unauthorized peer UID (65534); connection must be closed before reading any bytes.
	unauthUID := uint32(65534)
	if uint32(os.Geteuid()) == unauthUID {
		unauthUID = 65533
	}
	srv.setPeerAuth(uint32(os.Geteuid()), func(*net.UnixConn) (uint32, error) {
		return unauthUID, nil
	})
	out.Reset()
	err = sendOperatorSocketRequest(sockPath, reqPath, false, &out)
	if err == nil {
		t.Fatal("expected unauthorized peer UID to be rejected")
	}
	if out.Len() != 0 {
		t.Fatalf("expected no output for rejected peer, got %q", out.String())
	}

	// Verify peer UID 0 (root) is always accepted even when serviceUID is non-zero.
	srv.setPeerAuth(999, func(*net.UnixConn) (uint32, error) {
		return 0, nil
	})
	out.Reset()
	if err := sendOperatorSocketRequest(sockPath, reqPath, false, &out); err != nil {
		t.Fatalf("expected root peer UID 0 to be allowed, got: %v", err)
	}
}

func TestOperatorSocketRejectsInvalidPathsAndPayloads(t *testing.T) {
	f := newApprovalFixture(t)
	dir := shortSocketDir(t)

	// 1. Existing regular file at socket path must be rejected and NOT deleted.
	regFile := filepath.Join(dir, "not-a-socket")
	if err := os.WriteFile(regFile, []byte("keep-me"), 0600); err != nil {
		t.Fatal(err)
	}
	if srv, err := f.a.startOperatorSocket(context.Background(), regFile); err == nil {
		_ = srv.Close()
		t.Fatal("expected regular file at socket path to be rejected")
	}
	if b, err := os.ReadFile(regFile); err != nil || string(b) != "keep-me" {
		t.Fatalf("regular file at socket path was modified or deleted: err=%v data=%q", err, string(b))
	}

	// 2. Existing symlink at socket path must be rejected and NOT deleted.
	linkPath := filepath.Join(dir, "link-socket")
	if err := os.Symlink(regFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if srv, err := f.a.startOperatorSocket(context.Background(), linkPath); err == nil {
		_ = srv.Close()
		t.Fatal("expected symlink at socket path to be rejected")
	}
	if _, err := os.Lstat(linkPath); err != nil {
		t.Fatalf("symlink was removed: %v", err)
	}

	// 3. World-readable parent directory must be rejected.
	unsafeDir := shortSocketDir(t)
	if err := os.Chmod(unsafeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if srv, err := f.a.startOperatorSocket(context.Background(), filepath.Join(unsafeDir, "op.sock")); err == nil {
		_ = srv.Close()
		t.Fatal("expected unsafe 0755 parent directory to be rejected")
	}

	// 4. Stale actual Unix socket IS safely removed and replaced.
	sockPath := filepath.Join(dir, "stale.sock")
	staleLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	staleLn.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = staleLn.Close()
	if info, err := os.Lstat(sockPath); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected stale socket to exist before start: err=%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := f.a.startOperatorSocket(ctx, sockPath)
	if err != nil {
		t.Fatalf("expected stale Unix socket to be replaced cleanly, got: %v", err)
	}
	defer srv.Close()

	sendRaw := func(payload []byte) operatorSocketResponse {
		t.Helper()
		conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
		if err != nil {
			t.Fatalf("dial socket: %v", err)
		}
		defer conn.Close()
		uconn := conn.(*net.UnixConn)
		_ = uconn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = uconn.Write(payload)
		_ = uconn.CloseWrite()
		b, err := io.ReadAll(io.LimitReader(uconn, maxResponse+1))
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		var resp operatorSocketResponse
		if err := json.Unmarshal(b, &resp); err != nil {
			t.Fatalf("unmarshal response %q: %v", string(b), err)
		}
		return resp
	}

	// 5. Oversized payload rejected safely.
	oversized := bytes.Repeat([]byte("a"), maxResponse+64)
	resp := sendRaw(oversized)
	if resp.OK || !strings.Contains(resp.Error, "too large") {
		t.Fatalf("expected oversized payload error, got: %+v", resp)
	}

	// 6. Unknown JSON field in envelope rejected.
	resp = sendRaw([]byte(`{"request":{"actor":"operator:alice","plan":{}},"apply":false,"rogue":true}`))
	if resp.OK || !strings.Contains(resp.Error, "invalid operator request") {
		t.Fatalf("expected unknown field rejection, got: %+v", resp)
	}

	// 7. Unknown JSON field inside nested request rejected.
	resp = sendRaw([]byte(`{"request":{"actor":"operator:alice","plan":{},"extra":"nope"},"apply":false}`))
	if resp.OK || !strings.Contains(resp.Error, "invalid operator request") {
		t.Fatalf("expected nested unknown field rejection, got: %+v", resp)
	}

	// 8. Duplicate JSON key rejected.
	resp = sendRaw([]byte(`{"request":{"actor":"operator:alice","actor":"operator:bob","plan":{}},"apply":false}`))
	if resp.OK || !strings.Contains(resp.Error, "invalid operator request") {
		t.Fatalf("expected duplicate key rejection, got: %+v", resp)
	}

	// 9. Invalid actor prefix rejected.
	resp = sendRaw([]byte(`{"request":{"actor":"admin:alice","plan":{}},"apply":false}`))
	if resp.OK || !strings.Contains(resp.Error, "invalid operator request") {
		t.Fatalf("expected invalid actor rejection, got: %+v", resp)
	}

	// 10. Trailing garbage after valid JSON rejected.
	resp = sendRaw([]byte(`{"request":{"actor":"operator:alice","plan":{}},"apply":false}{"extra":1}`))
	if resp.OK || !strings.Contains(resp.Error, "invalid operator request") {
		t.Fatalf("expected trailing garbage rejection, got: %+v", resp)
	}
}

func TestOperatorOfflineEmergencyFallbackAndLockConflict(t *testing.T) {
	// Build a real Google-authenticated workflow options set so both daemon and
	// --offline-emergency CLI use the exact same durable state files and flock.
	f := &approvalFixture{policy: `{"grants":[]}`, ledgerPath: privateFilename(t, "approvals-offline.json")}
	for i, id := range []string{"1", "2"} {
		n := approvalNode{
			node:       node{ID: id, Name: "device-" + id, GivenName: "device-" + id, IPs: []string{"100.64.0." + id}, Expiry: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)},
			MachineKey: "mkey:test-key-" + id,
		}
		n.UserIdentity.user = user{ID: id, Email: []string{"alice@example.com", "bob@example.com"}[i], Provider: "oidc"}
		n.UserIdentity.ProviderID = "https://accounts.google.com/subject-" + id
		f.nodes = append(f.nodes, n)
	}
	upstream := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(upstream.Close)

	wfBytes, _ := json.Marshal(map[string]any{"state_path": f.ledgerPath, "allowed_domains": []string{"example.com"}})
	wfConfig := credential(t, "workflow-offline.json", string(wfBytes))
	hsConfig := credential(t, "headscale-offline.json", `{"server_url":"https://hs.example.com","policy":{"mode":"database"}}`)
	gCfg := googleConfig{
		ClientID:          googleTestID,
		ClientSecretFile:  credential(t, "google-secret-offline", googleTestSecret),
		AdminEmails:       []string{"alice@example.com"},
		IdentityStoreFile: privateFilename(t, "identities-offline.json"),
	}
	gBytes, _ := json.Marshal(gCfg)
	googleFile := credential(t, "google-offline.json", string(gBytes))

	baseOpts := options{
		listen:       "127.0.0.1:18100",
		origin:       "https://admin.example.com",
		upstream:     upstream.URL,
		keyFile:      credential(t, "api-offline", testKey),
		googleFile:   googleFile,
		configFile:   hsConfig,
		workflowFile: wfConfig,
		accessWrites: true,
		writes:       true,
	}

	opReq := operatorRequest{
		Actor:   "operator:dr",
		Plan:    fixturePlan(),
		Comment: "Offline disaster recovery",
	}
	rawReq, _ := json.Marshal(opReq)
	reqPath := credential(t, "op-offline.json", string(rawReq))

	// 1. Start daemon (holds flock on workflow & identity stores).
	daemon, err := newApp(baseOpts)
	if err != nil {
		t.Fatalf("newApp daemon failed: %v", err)
	}
	defer daemon.close()

	// 2. --offline-emergency while daemon is running MUST fail cleanly with a lock error.
	var out bytes.Buffer
	err = runOperatorCLI(baseOpts, reqPath, false, true, "", &out)
	if err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatalf("expected clear lock-held error while daemon running, got: %v", err)
	}

	// 3. Combining --offline-emergency with --operator-socket MUST fail cleanly.
	withSock := baseOpts
	withSock.operatorSocket = "/tmp/some.sock"
	if err := runOperatorCLI(withSock, reqPath, false, true, "", &out); err == nil {
		t.Fatal("expected --offline-emergency + --operator-socket to fail")
	}

	// 4. Without --operator-socket and without --offline-emergency when default socket is absent MUST fail cleanly.
	if err := runOperatorCLI(baseOpts, reqPath, false, false, filepath.Join(shortSocketDir(t), "missing.sock"), &out); err == nil {
		t.Fatal("expected missing socket without --offline-emergency to fail")
	}

	// 5. Stop daemon (releasing flocks); --offline-emergency dry-run + apply MUST succeed.
	daemon.close()

	out.Reset()
	if err := runOperatorCLI(baseOpts, reqPath, false, true, "", &out); err != nil {
		t.Fatalf("offline emergency dry-run failed when daemon stopped: %v", err)
	}
	var review struct {
		Revision  uint64 `json:"revision"`
		Inventory string `json:"inventory"`
	}
	if err := json.Unmarshal(out.Bytes(), &review); err != nil {
		t.Fatalf("invalid offline dry-run JSON %q: %v", out.String(), err)
	}

	opReq.Revision = review.Revision
	opReq.Inventory = review.Inventory
	rawReq, _ = json.Marshal(opReq)
	if err := os.WriteFile(reqPath, rawReq, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runOperatorCLI(baseOpts, reqPath, true, true, "", &out); err != nil {
		t.Fatalf("offline emergency apply failed when daemon stopped: %v", err)
	}
	var applied struct {
		Status   string     `json:"status"`
		Revision uint64     `json:"revision"`
		Plan     accessPlan `json:"plan"`
	}
	if err := json.Unmarshal(out.Bytes(), &applied); err != nil {
		t.Fatalf("invalid offline apply JSON %q: %v", out.String(), err)
	}
	if applied.Status != "approved" || len(applied.Plan.Devices) != 2 || len(applied.Plan.Grants) != 1 {
		t.Fatalf("unexpected offline apply result: %+v", applied)
	}
}

func TestOperatorRequestPrunesNonPendingAndLedgerBudget(t *testing.T) {
	t.Run("prunes non-pending at 128 proposals", func(t *testing.T) {
		f := newApprovalFixture(t)
		for i := range 128 {
			f.a.workflow.state.Proposals = append(f.a.workflow.state.Proposals, accessProposal{
				ID:     fmt.Sprintf("done-%d", i),
				Status: "approved",
				Actor:  "admin",
			})
		}
		review, err := f.a.executeOperatorRequest(context.Background(), operatorRequest{
			Actor:   "operator:oncall",
			Plan:    fixturePlan(),
			Comment: "Apply with 128 historical proposals",
		}, false)
		if err != nil {
			t.Fatalf("dry-run failed: %v", err)
		}
		res, err := f.a.executeOperatorRequest(context.Background(), operatorRequest{
			Actor:     "operator:oncall",
			Plan:      fixturePlan(),
			Comment:   "Apply with 128 historical proposals",
			Revision:  review["revision"].(uint64),
			Inventory: review["inventory"].(string),
		}, true)
		if err != nil {
			t.Fatalf("executeOperatorRequest failed with 128 non-pending proposals: %v", err)
		}
		if res["status"] != "approved" {
			t.Fatalf("expected approved status, got %+v", res)
		}
		if len(f.a.workflow.state.Proposals) != 1 {
			t.Fatalf("expected 128 non-pending proposals to be pruned leaving 1 applied proposal, got %d", len(f.a.workflow.state.Proposals))
		}
	})

	t.Run("prunes non-pending for ledger byte budget", func(t *testing.T) {
		f := newApprovalFixture(t)
		pad := strings.Repeat("y", 60*1024)
		for i := range 40 {
			f.a.workflow.state.Proposals = append(f.a.workflow.state.Proposals, accessProposal{
				ID:      fmt.Sprintf("big-%d", i),
				Status:  "approved",
				Comment: pad,
				Actor:   "admin",
			})
		}
		beforeCount := len(f.a.workflow.state.Proposals)
		review, err := f.a.executeOperatorRequest(context.Background(), operatorRequest{
			Actor:   "operator:oncall",
			Plan:    fixturePlan(),
			Comment: "Apply under ledger byte budget pressure",
		}, false)
		if err != nil {
			t.Fatalf("dry-run failed: %v", err)
		}
		res, err := f.a.executeOperatorRequest(context.Background(), operatorRequest{
			Actor:     "operator:oncall",
			Plan:      fixturePlan(),
			Comment:   "Apply under ledger byte budget pressure",
			Revision:  review["revision"].(uint64),
			Inventory: review["inventory"].(string),
		}, true)
		if err != nil {
			t.Fatalf("executeOperatorRequest failed under ledger budget pressure: %v", err)
		}
		if res["status"] != "approved" {
			t.Fatalf("expected approved status, got %+v", res)
		}
		if len(f.a.workflow.state.Proposals) >= beforeCount {
			t.Fatalf("expected non-pending proposals to be pruned for ledger budget: before=%d after=%d", beforeCount, len(f.a.workflow.state.Proposals))
		}
	})
}

func TestOperatorRequestRollsBackOnWriteError(t *testing.T) {
	f := newApprovalFixture(t)
	review, err := f.a.executeOperatorRequest(context.Background(), operatorRequest{
		Actor:   "operator:oncall",
		Plan:    fixturePlan(),
		Comment: "Rollback check on store write error",
	}, false)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}

	f.a.workflow.mu.Lock()
	origStorePath := f.a.workflow.store.path
	origProposals := len(f.a.workflow.state.Proposals)
	origAudit := len(f.a.workflow.state.Audit)
	f.a.workflow.store.path = filepath.Join(t.TempDir(), "missing-dir", "state.json")
	f.a.workflow.mu.Unlock()
	t.Cleanup(func() {
		f.a.workflow.mu.Lock()
		f.a.workflow.store.path = origStorePath
		f.a.workflow.mu.Unlock()
	})

	_, err = f.a.executeOperatorRequest(context.Background(), operatorRequest{
		Actor:     "operator:oncall",
		Plan:      fixturePlan(),
		Comment:   "Rollback check on store write error",
		Revision:  review["revision"].(uint64),
		Inventory: review["inventory"].(string),
	}, true)
	if err == nil {
		t.Fatal("expected executeOperatorRequest to fail when store.write fails")
	}

	f.a.workflow.mu.RLock()
	gotProposals := len(f.a.workflow.state.Proposals)
	gotAudit := len(f.a.workflow.state.Audit)
	f.a.workflow.mu.RUnlock()
	if gotProposals != origProposals {
		t.Fatalf("expected proposals count to remain %d after failed store.write, got %d", origProposals, gotProposals)
	}
	if gotAudit != origAudit {
		t.Fatalf("expected audit count to remain %d after failed store.write, got %d", origAudit, gotAudit)
	}
}
