package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const bridgeTestToken = "disposable-bridge-reader-credential-long-enough"

func bridgeFixture(t *testing.T) (*app, string, string, string) {
	t.Helper()
	a := testApp(t, "http://127.0.0.1:1", false)
	a.o.configWrites = true
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{"state_path": filepath.Join(dir, "bridge.json"), "gateways": []map[string]string{{"id": "test-gateway", "token_file": credential(t, "reader", bridgeTestToken)}, {"id": "other-gateway", "token_file": credential(t, "other-reader", bridgeTestToken+"-other")}}}
	b, _ := json.Marshal(cfg)
	path := credential(t, "registry.json", string(b))
	var err error
	a.bridge, err = loadBridgeService(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.bridge.store.close() })
	cookie, csrf := authorized(t, a)
	return a, cookie, csrf, path
}
func gatewayRead(a *app, id, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/gateway-config/v1/"+id, nil)
	r.Host = "127.0.0.1:18100"
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, r)
	return w
}
func TestBridgeConfigAuthorizationPersistenceAndConflict(t *testing.T) {
	a, cookie, csrf, path := bridgeFixture(t)
	save := func(payload string) *httptest.ResponseRecorder {
		return call(a, "POST", "/api/bridge-config", payload, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	}
	if r := gatewayRead(a, "test-gateway", bridgeTestToken); r.Code != 200 || !strings.Contains(r.Body.String(), `"enabled":false`) {
		t.Fatal("not initially closed")
	}
	for _, c := range []struct{ id, token string }{{"other-gateway", bridgeTestToken}, {"test-gateway", "bad"}, {"missing", bridgeTestToken}} {
		if r := gatewayRead(a, c.id, c.token); r.Code != 401 {
			t.Fatal("reader scope bypass")
		}
	}
	payload := `{"id":"test-gateway","revision":1,"enabled":true,"allowed_users":["alice@example.com"]}`
	if r := call(a, "POST", "/api/bridge-config", payload, "", csrf, a.o.origin, "127.0.0.1:18100"); r.Code != 401 {
		t.Fatal("unauthenticated write")
	}
	if r := call(a, "POST", "/api/bridge-config", payload, cookie, "bad", a.o.origin, "127.0.0.1:18100"); r.Code != 403 {
		t.Fatal("CSRF bypass")
	}
	if r := call(a, "POST", "/api/bridge-config", payload, cookie, csrf, "https://evil.example", "127.0.0.1:18100"); r.Code != 403 {
		t.Fatal("origin bypass")
	}
	member := session{id: "member", csrf: "member-csrf", email: "member@example.com", member: true, expires: time.Now().Add(time.Hour)}
	a.sessions[member.id] = member
	if r := call(a, "GET", "/api/bridge-config", "", a.sessionCookieName()+"="+member.id, "", "", "127.0.0.1:18100"); r.Code != 403 {
		t.Fatal("member read bypass")
	}
	if r := call(a, "POST", "/api/bridge-config", payload, a.sessionCookieName()+"="+member.id, member.csrf, a.o.origin, "127.0.0.1:18100"); r.Code != 403 {
		t.Fatal("member write bypass")
	}
	a.o.configWrites = false
	if r := save(payload); r.Code != 403 {
		t.Fatal("read-only bypass")
	}
	a.o.configWrites = true
	for _, users := range []string{`["*"]`, `["tag:bridge"]`, `["Alice@example.com"]`, `["alice@example.com","alice@example.com"]`} {
		if r := save(`{"id":"test-gateway","revision":1,"enabled":true,"allowed_users":` + users + `}`); r.Code != 400 {
			t.Fatal("invalid rule accepted", users, r.Code)
		}
	}
	if r := save(payload); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if r := save(payload); r.Code != 409 {
		t.Fatal("stale edit accepted")
	}
	if r := gatewayRead(a, "test-gateway", bridgeTestToken); r.Code != 200 || !strings.Contains(r.Body.String(), "alice@example.com") || strings.Contains(r.Body.String(), "audit") {
		t.Fatal("wrong reader projection")
	}
	a.bridge.store.close()
	svc, err := loadBridgeService(path)
	if err != nil {
		t.Fatal(err)
	}
	a.bridge = svc
	if svc.state.Revision != 2 || len(svc.state.Audit) != 1 || svc.state.Audit[0].Rule.AllowedUsers[0] != "alice@example.com" {
		t.Fatal("state/audit not durable")
	}
	if r := save(`{"id":"test-gateway","revision":2,"enabled":false,"allowed_users":[]}`); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if r := gatewayRead(a, "test-gateway", bridgeTestToken); !strings.Contains(r.Body.String(), `"enabled":false`) {
		t.Fatal("disable not published")
	}
}

func gatewayReadWithHeaders(a *app, id, token string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/gateway-config/v1/"+id, nil)
	r.Host = "127.0.0.1:18100"
	r.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, r)
	return w
}

func TestBridgeValidationSpecificErrors(t *testing.T) {
	a, cookie, csrf, _ := bridgeFixture(t)
	save := func(users string) *httptest.ResponseRecorder {
		return call(a, "POST", "/api/bridge-config", `{"id":"test-gateway","revision":1,"enabled":true,"allowed_users":`+users+`}`, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	}
	cases := []struct {
		name  string
		users string
		want  string
	}{
		{"uppercase", `["Alice@example.com"]`, "Alice@example.com"},
		{"duplicate", `["alice@example.com","alice@example.com"]`, "duplicate account email"},
		{"wildcard", `["*"]`, `"*"`},
		{"group_tag", `["tag:bridge"]`, "tag:bridge"},
		{"bad_domain", `["alice@-bad.example.com"]`, "alice@-bad.example.com"},
		{"whitespace", `[" alice@example.com "]`, "alice@example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := save(tc.users)
			if r.Code != 400 {
				t.Fatalf("expected 400, got %d: %s", r.Code, r.Body.String())
			}
			var resp struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(r.Body.Bytes(), &resp); err != nil {
				t.Fatalf("invalid error JSON: %v (%s)", err, r.Body.String())
			}
			if !strings.Contains(resp.Error, tc.want) {
				t.Fatalf("expected error containing %q, got %q", tc.want, resp.Error)
			}
		})
	}
}

func TestBridgeTelemetryLifecycleAndMemoryOnly(t *testing.T) {
	a, cookie, csrf, _ := bridgeFixture(t)
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	a.bridge.now = func() time.Time { return now }

	readTelemetry := func() (map[string]gatewayTelemetryView, map[string]gatewayTelemetryView) {
		t.Helper()
		cfg := call(a, "GET", "/api/bridge-config", "", cookie, "", "", "127.0.0.1:18100")
		if cfg.Code != 200 {
			t.Fatalf("GET /api/bridge-config failed: %d %s", cfg.Code, cfg.Body.String())
		}
		var cfgResp struct {
			Telemetry map[string]gatewayTelemetryView `json:"telemetry"`
		}
		if err := json.Unmarshal(cfg.Body.Bytes(), &cfgResp); err != nil {
			t.Fatal(err)
		}
		var snapResp struct {
			Telemetry map[string]gatewayTelemetryView `json:"telemetry"`
		}
		if err := json.Unmarshal(a.bridgeSnapshot(), &snapResp); err != nil {
			t.Fatal(err)
		}
		return cfgResp.Telemetry, snapResp.Telemetry
	}

	// Initially never_seen for all gateways.
	cfgTel, snapTel := readTelemetry()
	if cfgTel["test-gateway"].Status != "never_seen" || snapTel["test-gateway"].Status != "never_seen" {
		t.Fatalf("expected never_seen, got cfg=%+v snap=%+v", cfgTel["test-gateway"], snapTel["test-gateway"])
	}

	// Record file mtime before polls to prove telemetry never writes to disk.
	beforeInfo, err := os.Stat(a.bridge.store.path)
	if err != nil {
		t.Fatal(err)
	}

	// Legacy gateway without telemetry headers -> polling with served_revision.
	if r := gatewayRead(a, "other-gateway", bridgeTestToken+"-other"); r.Code != 200 {
		t.Fatalf("legacy poll failed: %d", r.Code)
	}
	cfgTel, _ = readTelemetry()
	if cfgTel["other-gateway"].Status != "polling" || cfgTel["other-gateway"].ServedRevision != 1 || cfgTel["other-gateway"].AppliedRevision != nil {
		t.Fatalf("expected legacy polling status, got %+v", cfgTel["other-gateway"])
	}

	// Upgraded gateway with NeedsLogin -> client_not_ready.
	if r := gatewayReadWithHeaders(a, "test-gateway", bridgeTestToken, map[string]string{
		headerAppliedRevision:  "0",
		headerClientState:      "NeedsLogin",
		headerPermittedDevices: "0",
	}); r.Code != 200 {
		t.Fatalf("client_not_ready poll failed: %d", r.Code)
	}
	cfgTel, _ = readTelemetry()
	if cfgTel["test-gateway"].Status != "client_not_ready" || cfgTel["test-gateway"].ClientState != "NeedsLogin" {
		t.Fatalf("expected client_not_ready, got %+v", cfgTel["test-gateway"])
	}

	// Upgraded gateway Running with applied_revision == 1 -> connected.
	if r := gatewayReadWithHeaders(a, "test-gateway", bridgeTestToken, map[string]string{
		headerAppliedRevision:  "1",
		headerClientState:      "Running",
		headerPermittedDevices: "3",
	}); r.Code != 200 {
		t.Fatalf("connected poll failed: %d", r.Code)
	}
	cfgTel, snapTel = readTelemetry()
	tg := cfgTel["test-gateway"]
	if tg.Status != "connected" || tg.AppliedRevision == nil || *tg.AppliedRevision != 1 || tg.PermittedDevices == nil || *tg.PermittedDevices != 3 || snapTel["test-gateway"].Status != "connected" {
		t.Fatalf("expected connected rev 1 devices 3, got cfg=%+v snap=%+v", tg, snapTel["test-gateway"])
	}

	// Verify polls did not write to durable disk storage.
	afterInfo, err := os.Stat(a.bridge.store.path)
	if err != nil {
		t.Fatal(err)
	}
	if !afterInfo.ModTime().Equal(beforeInfo.ModTime()) || afterInfo.Size() != beforeInfo.Size() {
		t.Fatal("gateway polls modified durable state file")
	}
	rawDisk, err := os.ReadFile(a.bridge.store.path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawDisk), "telemetry") || strings.Contains(string(rawDisk), "last_poll_at") {
		t.Fatal("telemetry leaked into durable state file")
	}

	// Save revision 2 -> gateway still at applied_revision 1 -> syncing.
	if r := call(a, "POST", "/api/bridge-config", `{"id":"test-gateway","revision":1,"enabled":true,"allowed_users":["alice@example.com"]}`, cookie, csrf, a.o.origin, "127.0.0.1:18100"); r.Code != 200 {
		t.Fatalf("save rev 2 failed: %d %s", r.Code, r.Body.String())
	}
	cfgTel, _ = readTelemetry()
	if cfgTel["test-gateway"].Status != "syncing" {
		t.Fatalf("expected syncing after rev 2 save, got %+v", cfgTel["test-gateway"])
	}

	// Gateway polls with applied_revision 2 -> connected.
	if r := gatewayReadWithHeaders(a, "test-gateway", bridgeTestToken, map[string]string{
		headerAppliedRevision:  "2",
		headerClientState:      "Running",
		headerPermittedDevices: "1",
	}); r.Code != 200 {
		t.Fatalf("rev 2 poll failed: %d", r.Code)
	}
	cfgTel, _ = readTelemetry()
	if cfgTel["test-gateway"].Status != "connected" || cfgTel["test-gateway"].AppliedRevision == nil || *cfgTel["test-gateway"].AppliedRevision != 2 {
		t.Fatalf("expected connected rev 2, got %+v", cfgTel["test-gateway"])
	}

	// Advance clock past 5s staleness threshold -> offline.
	now = now.Add(6 * time.Second)
	cfgTel, _ = readTelemetry()
	if cfgTel["test-gateway"].Status != "offline" || cfgTel["test-gateway"].AppliedRevision == nil || *cfgTel["test-gateway"].AppliedRevision != 2 {
		t.Fatalf("expected offline retaining last applied revision, got %+v", cfgTel["test-gateway"])
	}

	// Malformed telemetry headers are ignored without rejecting config fetch.
	if r := gatewayReadWithHeaders(a, "test-gateway", bridgeTestToken, map[string]string{
		headerAppliedRevision:  "not-a-number",
		headerClientState:      "Bad State!<script>",
		headerPermittedDevices: "999999999",
	}); r.Code != 200 {
		t.Fatalf("malformed telemetry headers rejected config fetch: %d", r.Code)
	}
	cfgTel, _ = readTelemetry()
	if cfgTel["test-gateway"].Status != "polling" || cfgTel["test-gateway"].AppliedRevision != nil || cfgTel["test-gateway"].ClientState != "" || cfgTel["test-gateway"].PermittedDevices != nil {
		t.Fatalf("malformed telemetry headers were not ignored: %+v", cfgTel["test-gateway"])
	}
}
func TestBridgeStorageFailureClosesReader(t *testing.T) {
	a, cookie, csrf, _ := bridgeFixture(t)
	a.bridge.store.path = filepath.Join(t.TempDir(), "missing", "state.json")
	r := call(a, "POST", "/api/bridge-config", `{"id":"test-gateway","revision":1,"enabled":true,"allowed_users":["alice@example.com"]}`, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	if r.Code != 503 || gatewayRead(a, "test-gateway", bridgeTestToken).Code != 503 {
		t.Fatal("storage failure did not block service")
	}
}

func TestBridgeAuditBudgetDoesNotInterruptService(t *testing.T) {
	a, cookie, csrf, _ := bridgeFixture(t)
	rule := bridgeRule{Enabled: true}
	for i := 0; i < 120; i++ {
		rule.AllowedUsers = append(rule.AllowedUsers, fmt.Sprintf("person%d@example.com", i))
	}
	for i := 0; i < 512; i++ {
		a.bridge.state.Audit = append(a.bridge.state.Audit, bridgeAudit{At: "2026-01-01T00:00:00Z", Actor: "admin@example.com", Gateway: "test-gateway", Revision: 1, Rule: rule})
	}
	r := call(a, "POST", "/api/bridge-config", `{"id":"test-gateway","revision":1,"enabled":true,"allowed_users":["alice@example.com"]}`, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	if r.Code != 200 || a.bridge.blocked || len(a.bridge.state.Audit) >= 512 {
		t.Fatal("audit growth blocked configuration", r.Code)
	}
	if r := gatewayRead(a, "test-gateway", bridgeTestToken); r.Code != 200 {
		t.Fatal("audit growth blocked readers")
	}
}

func TestBridgeReadersDoNotStallBehindSlowWrite(t *testing.T) {
	a, cookie, csrf, _ := bridgeFixture(t)
	writeStarted := make(chan struct{})
	releaseWrite := make(chan struct{})
	a.bridge.persist = func(next bridgeState) error {
		close(writeStarted)
		<-releaseWrite
		return a.bridge.store.write(next)
	}

	writeDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		payload := `{"id":"test-gateway","revision":1,"enabled":true,"allowed_users":["alice@example.com"]}`
		writeDone <- call(a, "POST", "/api/bridge-config", payload, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	}()

	select {
	case <-writeStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("writer did not reach persistence")
	}

	readDone := make(chan error, 1)
	go func() {
		gw := gatewayRead(a, "test-gateway", bridgeTestToken)
		if gw.Code != 200 {
			readDone <- fmt.Errorf("gatewayConfig status=%d body=%s", gw.Code, gw.Body.String())
			return
		}
		var gwResp struct {
			Revision     uint64   `json:"revision"`
			Enabled      bool     `json:"enabled"`
			AllowedUsers []string `json:"allowed_users"`
		}
		if err := json.Unmarshal(gw.Body.Bytes(), &gwResp); err != nil {
			readDone <- err
			return
		}
		if gwResp.Revision != 1 || gwResp.Enabled || len(gwResp.AllowedUsers) != 0 {
			readDone <- fmt.Errorf("gatewayConfig observed uncommitted state: %+v", gwResp)
			return
		}

		cfg := call(a, "GET", "/api/bridge-config", "", cookie, "", "", "127.0.0.1:18100")
		if cfg.Code != 200 {
			readDone <- fmt.Errorf("GET /api/bridge-config status=%d", cfg.Code)
			return
		}
		var cfgResp struct {
			Revision uint64 `json:"revision"`
		}
		if err := json.Unmarshal(cfg.Body.Bytes(), &cfgResp); err != nil {
			readDone <- err
			return
		}
		if cfgResp.Revision != 1 {
			readDone <- fmt.Errorf("GET /api/bridge-config observed uncommitted revision %d", cfgResp.Revision)
			return
		}

		snap := a.bridgeSnapshot()
		var snapResp struct {
			Revision uint64 `json:"revision"`
		}
		if err := json.Unmarshal(snap, &snapResp); err != nil {
			readDone <- err
			return
		}
		if snapResp.Revision != 1 {
			readDone <- fmt.Errorf("bridgeSnapshot observed uncommitted revision %d", snapResp.Revision)
			return
		}
		readDone <- nil
	}()

	select {
	case err := <-readDone:
		if err != nil {
			close(releaseWrite)
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		close(releaseWrite)
		t.Fatal("readers stalled behind in-flight store write")
	}

	close(releaseWrite)
	w := <-writeDone
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"revision":2`) {
		t.Fatalf("expected committed revision 2, got status=%d body=%s", w.Code, w.Body.String())
	}

	gw := gatewayRead(a, "test-gateway", bridgeTestToken)
	if gw.Code != 200 || !strings.Contains(gw.Body.String(), `"revision":2`) || !strings.Contains(gw.Body.String(), "alice@example.com") {
		t.Fatalf("gatewayConfig did not observe committed revision 2: status=%d body=%s", gw.Code, gw.Body.String())
	}
	if !strings.Contains(string(a.bridgeSnapshot()), `"revision":2`) {
		t.Fatalf("bridgeSnapshot did not observe committed revision 2: %s", string(a.bridgeSnapshot()))
	}
}

func TestBridgeStorageFailureBlocksQueuedWriterAndReaders(t *testing.T) {
	a, cookie, csrf, _ := bridgeFixture(t)
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var persistCalls atomic.Int32
	a.bridge.persist = func(next bridgeState) error {
		if persistCalls.Add(1) == 1 {
			close(firstStarted)
			<-releaseFirst
		}
		return errors.New("simulated storage failure")
	}

	payload := `{"id":"test-gateway","revision":1,"enabled":true,"allowed_users":["alice@example.com"]}`
	w1Done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w1Done <- call(a, "POST", "/api/bridge-config", payload, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	}()

	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first writer did not reach persistence")
	}

	// Queue a second writer behind writeMu while the first write is still in-flight.
	w2Done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w2Done <- call(a, "POST", "/api/bridge-config", payload, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	}()
	time.Sleep(25 * time.Millisecond)

	// Readers still observe the committed revision while the first write is in-flight.
	if gw := gatewayRead(a, "test-gateway", bridgeTestToken); gw.Code != 200 || !strings.Contains(gw.Body.String(), `"revision":1`) {
		close(releaseFirst)
		t.Fatalf("expected committed revision 1 before failure, got status=%d body=%s", gw.Code, gw.Body.String())
	}

	close(releaseFirst)
	w1 := <-w1Done
	w2 := <-w2Done
	if w1.Code != 503 {
		t.Fatalf("expected first writer 503, got %d (%s)", w1.Code, w1.Body.String())
	}
	if w2.Code != 503 {
		t.Fatalf("expected queued writer 503, got %d (%s)", w2.Code, w2.Body.String())
	}
	if got := persistCalls.Load(); got != 1 {
		t.Fatalf("queued writer attempted persistence after storage failure: persistCalls=%d", got)
	}
	if gw := gatewayRead(a, "test-gateway", bridgeTestToken); gw.Code != 503 {
		t.Fatalf("expected gatewayConfig 503 after storage failure, got %d", gw.Code)
	}
	if cfg := call(a, "GET", "/api/bridge-config", "", cookie, "", "", "127.0.0.1:18100"); cfg.Code != 503 {
		t.Fatalf("expected GET /api/bridge-config 503 after storage failure, got %d", cfg.Code)
	}
	if !strings.Contains(string(a.bridgeSnapshot()), "bridge reads are closed") {
		t.Fatalf("expected bridgeSnapshot fail-shut error, got %s", string(a.bridgeSnapshot()))
	}
}

func TestBridgeConcurrentReadsAndWritesRace(t *testing.T) {
	a, cookie, csrf, _ := bridgeFixture(t)
	stop := make(chan struct{})
	var errMu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	var readers sync.WaitGroup
	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			var lastRev uint64
			for {
				select {
				case <-stop:
					return
				default:
				}
				gw := gatewayRead(a, "test-gateway", bridgeTestToken)
				if gw.Code != 200 {
					recordErr(fmt.Errorf("gatewayConfig status=%d", gw.Code))
					return
				}
				var gwResp struct {
					Revision uint64 `json:"revision"`
				}
				if err := json.Unmarshal(gw.Body.Bytes(), &gwResp); err != nil {
					recordErr(err)
					return
				}
				if gwResp.Revision < lastRev {
					recordErr(fmt.Errorf("gatewayConfig revision regressed from %d to %d", lastRev, gwResp.Revision))
					return
				}
				lastRev = gwResp.Revision

				cfg := call(a, "GET", "/api/bridge-config", "", cookie, "", "", "127.0.0.1:18100")
				if cfg.Code != 200 {
					recordErr(fmt.Errorf("GET /api/bridge-config status=%d", cfg.Code))
					return
				}
				var snapResp struct {
					Revision uint64 `json:"revision"`
				}
				if err := json.Unmarshal(a.bridgeSnapshot(), &snapResp); err != nil {
					recordErr(err)
					return
				}
				if snapResp.Revision < 1 {
					recordErr(fmt.Errorf("invalid snapshot revision %d", snapResp.Revision))
					return
				}
			}
		}()
	}

	// Competing stale writer should observe 409 conflicts without corrupting state.
	readers.Add(1)
	go func() {
		defer readers.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			w := call(a, "POST", "/api/bridge-config", `{"id":"test-gateway","revision":999,"enabled":true,"allowed_users":["stale@example.com"]}`, cookie, csrf, a.o.origin, "127.0.0.1:18100")
			if w.Code != 409 {
				recordErr(fmt.Errorf("expected 409 for stale revision, got %d", w.Code))
				return
			}
		}
	}()

	for rev := uint64(1); rev <= 10; rev++ {
		payload := fmt.Sprintf(`{"id":"test-gateway","revision":%d,"enabled":true,"allowed_users":["user%d@example.com"]}`, rev, rev)
		w := call(a, "POST", "/api/bridge-config", payload, cookie, csrf, a.o.origin, "127.0.0.1:18100")
		if w.Code != 200 {
			close(stop)
			readers.Wait()
			t.Fatalf("write rev %d failed: status=%d body=%s", rev, w.Code, w.Body.String())
		}
	}
	close(stop)
	readers.Wait()
	if firstErr != nil {
		t.Fatal(firstErr)
	}
}

func bridgeBenchApp(b *testing.B, auditEntries, auditUsers, gatewayUsers int) (*app, string, string) {
	b.Helper()
	dir := b.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		b.Fatal(err)
	}
	writePriv := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			b.Fatal(err)
		}
		return p
	}
	tokenFile := writePriv("reader", bridgeTestToken)
	otherTokenFile := writePriv("other-reader", bridgeTestToken+"-other")
	cfg := map[string]any{
		"state_path": filepath.Join(dir, "bridge.json"),
		"gateways": []map[string]string{
			{"id": "test-gateway", "token_file": tokenFile},
			{"id": "other-gateway", "token_file": otherTokenFile},
		},
	}
	cfgBytes, _ := json.Marshal(cfg)
	registryPath := writePriv("registry.json", string(cfgBytes))
	svc, err := loadBridgeService(registryPath)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { svc.store.close() })

	gwRule := bridgeRule{Enabled: true, AllowedUsers: make([]string, gatewayUsers)}
	for i := 0; i < gatewayUsers; i++ {
		gwRule.AllowedUsers[i] = fmt.Sprintf("user%03d@example.com", i)
	}
	auditRule := bridgeRule{Enabled: true, AllowedUsers: make([]string, auditUsers)}
	for i := 0; i < auditUsers; i++ {
		auditRule.AllowedUsers[i] = fmt.Sprintf("audit%03d@example.com", i)
	}
	svc.state.Gateways["test-gateway"] = gwRule
	svc.state.Audit = make([]bridgeAudit, auditEntries)
	for i := 0; i < auditEntries; i++ {
		svc.state.Audit[i] = bridgeAudit{
			At:       "2026-01-01T00:00:00Z",
			Actor:    "admin@example.com",
			Gateway:  "test-gateway",
			Revision: 1,
			Rule:     auditRule,
		}
	}

	a, err := newApp(options{
		listen:    "127.0.0.1:18100",
		origin:    "http://127.0.0.1:18100",
		upstream:  "http://127.0.0.1:1",
		keyFile:   writePriv("api", testKey),
		loginFile: writePriv("login", testLogin),
	})
	if err != nil {
		b.Fatal(err)
	}
	a.o.configWrites = true
	a.bridge = svc
	a.sessions["bench-admin"] = session{
		id:      "bench-admin",
		csrf:    "bench-csrf",
		email:   "admin@example.com",
		expires: time.Now().Add(time.Hour),
	}
	cookie := a.sessionCookieName() + "=bench-admin"
	return a, cookie, "bench-csrf"
}

func reportLatencyPercentiles(b *testing.B, samples []time.Duration) {
	b.Helper()
	if len(samples) == 0 {
		return
	}
	slices.Sort(samples)
	p50 := samples[(len(samples)-1)*50/100]
	p99 := samples[(len(samples)-1)*99/100]
	b.ReportMetric(float64(p50)/float64(time.Millisecond), "p50-ms")
	b.ReportMetric(float64(p99)/float64(time.Millisecond), "p99-ms")
}

func startBridgeBenchWriter(b *testing.B, a *app, cookie, csrf string, gatewayUsers int) (stop func()) {
	b.Helper()
	users := make([]string, gatewayUsers)
	for i := 0; i < gatewayUsers; i++ {
		users[i] = fmt.Sprintf("user%03d@example.com", i)
	}
	usersJSON, _ := json.Marshal(users)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rev := uint64(1)
		for {
			select {
			case <-done:
				return
			default:
			}
			payload := fmt.Sprintf(`{"id":"test-gateway","revision":%d,"enabled":true,"allowed_users":%s}`, rev, usersJSON)
			w := call(a, "POST", "/api/bridge-config", payload, cookie, csrf, a.o.origin, "127.0.0.1:18100")
			if w.Code != 200 {
				return
			}
			rev++
		}
	}()
	return func() {
		close(done)
		wg.Wait()
	}
}

func BenchmarkBridgeGatewayConfigIsolated(b *testing.B) {
	a, _, _ := bridgeBenchApp(b, 512, 16, 256)
	samples := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		w := gatewayRead(a, "test-gateway", bridgeTestToken)
		samples = append(samples, time.Since(start))
		if w.Code != 200 {
			b.Fatalf("unexpected status %d", w.Code)
		}
	}
	b.StopTimer()
	reportLatencyPercentiles(b, samples)
}

func BenchmarkBridgeGatewayConfigConcurrentSteadyWrite(b *testing.B) {
	a, cookie, csrf := bridgeBenchApp(b, 512, 16, 256)
	stop := startBridgeBenchWriter(b, a, cookie, csrf, 256)
	defer stop()
	samples := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		w := gatewayRead(a, "test-gateway", bridgeTestToken)
		samples = append(samples, time.Since(start))
		if w.Code != 200 {
			b.Fatalf("unexpected status %d", w.Code)
		}
	}
	b.StopTimer()
	reportLatencyPercentiles(b, samples)
}

func BenchmarkBridgeGatewayConfigConcurrentPruningWrite(b *testing.B) {
	a, cookie, csrf := bridgeBenchApp(b, 512, 256, 256)
	stop := startBridgeBenchWriter(b, a, cookie, csrf, 256)
	defer stop()
	samples := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		w := gatewayRead(a, "test-gateway", bridgeTestToken)
		samples = append(samples, time.Since(start))
		if w.Code != 200 {
			b.Fatalf("unexpected status %d", w.Code)
		}
	}
	b.StopTimer()
	reportLatencyPercentiles(b, samples)
}

func BenchmarkBridgeSnapshotIsolated(b *testing.B) {
	a, _, _ := bridgeBenchApp(b, 512, 16, 256)
	samples := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		raw := a.bridgeSnapshot()
		samples = append(samples, time.Since(start))
		if len(raw) == 0 {
			b.Fatal("empty snapshot")
		}
	}
	b.StopTimer()
	reportLatencyPercentiles(b, samples)
}

func BenchmarkBridgeSnapshotConcurrentSteadyWrite(b *testing.B) {
	a, cookie, csrf := bridgeBenchApp(b, 512, 16, 256)
	stop := startBridgeBenchWriter(b, a, cookie, csrf, 256)
	defer stop()
	samples := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		raw := a.bridgeSnapshot()
		samples = append(samples, time.Since(start))
		if len(raw) == 0 {
			b.Fatal("empty snapshot")
		}
	}
	b.StopTimer()
	reportLatencyPercentiles(b, samples)
}
