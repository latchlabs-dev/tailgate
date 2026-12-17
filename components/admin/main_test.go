package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const testLogin = "test-only-administrator-token-32-characters"
const testKey = "test-only-headscale-key"

func credential(t testing.TB, name, value string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if e := os.WriteFile(p, []byte(value), 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func testApp(t *testing.T, upstream string, writes bool) *app {
	t.Helper()
	a, e := newApp(options{listen: "127.0.0.1:18100", origin: "http://127.0.0.1:18100", upstream: upstream, keyFile: credential(t, "api", testKey), loginFile: credential(t, "login", testLogin), writes: writes})
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func call(a *app, method, path, payload, cookie, csrf, origin, host string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(payload))
	r.Host = host
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	r.Header.Set("X-CSRF-Token", csrf)
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, r)
	return w
}
func authorized(t testing.TB, a *app) (string, string) {
	t.Helper()
	w := call(a, "POST", "/api/login", `{"token":"`+testLogin+`"}`, "", "", a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("login status %d", w.Code)
	}
	var result struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Value == testLogin {
		t.Fatal("unsafe cookie")
	}
	return cookie.Name + "=" + cookie.Value, result.CSRF
}

func TestRejectUnsafeStartup(t *testing.T) {
	for _, listen := range []string{"0.0.0.0:18100", "localhost:18100", "[::]:18100"} {
		if _, e := newApp(options{demo: true, listen: listen, origin: "http://127.0.0.1:18100"}); e == nil {
			t.Fatal("unsafe listener accepted")
		}
	}
	for _, origin := range []string{"https://example.com/", "https://user@example.com", "https://example.com?token=x", "https://example.com#fragment"} {
		if _, e := newApp(options{demo: true, listen: "127.0.0.1:18100", origin: origin}); e == nil {
			t.Fatal("invalid origin accepted")
		}
	}
	p := credential(t, "bad", "long-enough-but-world-readable-secret")
	_ = os.Chmod(p, 0644)
	if _, e := secret(p, 16); e == nil {
		t.Fatal("world-readable credential accepted")
	}
	if _, e := newApp(options{listen: "127.0.0.1:18100", origin: "http://127.0.0.1:18100", upstream: "http://example.com"}); e == nil {
		t.Fatal("nonlocal cleartext API accepted")
	}
}
func TestPublicInformationOriginIsStrictAndSeparate(t *testing.T) {
	base := options{demo: true, listen: "127.0.0.1:18100", origin: "https://console.example.com", publicSite: "https://control.example.com/"}
	a, err := newApp(base)
	if err != nil || a.o.publicSite != "https://control.example.com" {
		t.Fatal("valid public origin rejected")
	}
	for _, site := range []string{"http://example.com", "javascript:alert(1)", "https://user:password@example.com", "https://example.com/path", "https://example.com?secret=x", "https://127.0.0.1", "https://console.example.com", "https://example.com:8443", "https://app.localhost"} {
		o := base
		o.publicSite = site
		if _, err := newApp(o); err == nil {
			t.Fatalf("unsafe public origin accepted %s", site)
		}
	}
}
func TestPublicInformationAndGoogleAssetNeverExposeInventory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("public metadata requested live inventory")
		w.WriteHeader(500)
	}))
	defer server.Close()
	a, err := newApp(options{listen: "127.0.0.1:18100", origin: "http://127.0.0.1:18100", upstream: server.URL, keyFile: credential(t, "api", testKey), loginFile: credential(t, "login", testLogin), publicSite: "https://control.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	r := call(a, "GET", "/api/session", "", "", "", a.o.origin, "127.0.0.1:18100")
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"publicSiteURL":"https://control.example.com"`) || strings.Contains(r.Body.String(), testKey) || strings.Contains(r.Body.String(), "nodes") {
		t.Fatal("unexpected public metadata")
	}
	r = call(a, "GET", "/google-sign-in.png", "", "", "", a.o.origin, "127.0.0.1:18100")
	if r.Code != 200 || r.Header().Get("Content-Type") != "image/png" || fmt.Sprintf("%x", sha256.Sum256(r.Body.Bytes())) != "892062091f35e69dd838ba4a4f238d37a0562d52ecda6406eb343a1127251409" {
		t.Fatal("official locally served button differs")
	}
	r = call(a, "GET", "/api/snapshot", "", "", "", a.o.origin, "127.0.0.1:18100")
	if r.Code != 401 {
		t.Fatal("public pages bypassed inventory authentication")
	}
}
func TestAuthenticationHostOriginAndCSRF(t *testing.T) {
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"nodes":[],"users":[]}`) }))
	defer u.Close()
	a := testApp(t, u.URL, true)
	checks := []struct {
		method, path, body, origin, host string
		status                           int
	}{
		{"GET", "/api/snapshot", "", "", "127.0.0.1:18100", 401},
		{"GET", "/api/session", "", "", "attacker.example", 403},
		{"POST", "/api/login", `{"token":"` + testLogin + `"}`, "http://attacker.example", "127.0.0.1:18100", 403},
		{"POST", "/api/login", `{"token":"wrong"}`, a.o.origin, "127.0.0.1:18100", 401},
		{"POST", "/api/login", `{"token":"x","extra":true}`, a.o.origin, "127.0.0.1:18100", 400},
	}
	for _, v := range checks {
		w := call(a, v.method, v.path, v.body, "", "", v.origin, v.host)
		if w.Code != v.status {
			t.Fatalf("%s status %d, want %d", v.path, w.Code, v.status)
		}
	}
	cookie, csrf := authorized(t, a)
	if w := call(a, "POST", "/api/machines/1/delete", `{"confirmation":"device"}`, cookie, "wrong", a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatal("CSRF accepted")
	}
	if w := call(a, "POST", "/api/logout", `{}`, cookie, csrf, a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatal("logout failed")
	}
	if w := call(a, "GET", "/api/snapshot", "", cookie, "", "", "127.0.0.1:18100"); w.Code != 401 {
		t.Fatal("logout did not revoke session")
	}
}
func TestCredentialProjectionAndReadOnlyDefault(t *testing.T) {
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			t.Error("missing server-side API authorization")
		}
		switch r.URL.Path {
		case "/api/v1/node":
			_, _ = io.WriteString(w, `{"nodes":[{"id":"1","givenName":"device","preAuthKey":{"key":"must-never-be-sent"},"machineKey":"hidden-machine","nodeKey":"hidden-node","discoKey":"hidden-disco","user":{"id":"1","name":"alice","providerId":"private-provider-id"}}]}`)
		case "/api/v1/user":
			_, _ = io.WriteString(w, `{"users":[{"id":"1","name":"alice","providerId":"private-provider-id"}]}`)
		}
	}))
	defer u.Close()
	a := testApp(t, u.URL, false)
	cookie, csrf := authorized(t, a)
	w := call(a, "GET", "/api/snapshot", "", cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatal("snapshot failed")
	}
	for _, s := range []string{testKey, testLogin, "must-never-be-sent", "hidden-machine", "hidden-node", "hidden-disco", "private-provider-id"} {
		if strings.Contains(w.Body.String(), s) {
			t.Fatal("private value exposed")
		}
	}
	if w := call(a, "POST", "/api/machines/1/delete", `{"confirmation":"device"}`, cookie, csrf, a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatal("read-only default bypassed")
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("missing browser isolation")
	}
}
func TestMutationAllowlistAndConfirmation(t *testing.T) {
	var actions []string
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			_, _ = io.WriteString(w, `{"node":{"id":"1","givenName":"device"}}`)
			return
		}
		actions = append(actions, r.Method+" "+r.URL.Path)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer u.Close()
	a := testApp(t, u.URL, true)
	cookie, csrf := authorized(t, a)
	for _, v := range []struct {
		path, body string
		status     int
	}{
		{"/api/machines/1/delete", `{"confirmation":"wrong"}`, 409},
		{"/api/machines/1/rename", `{"name":"../../api/v1/user"}`, 400},
		{"/api/machines/abc/delete", `{}`, 400},
		{"/api/machines/1/tags", `{}`, 404},
		{"/api/machines/1/rename", `{"name":"new-name"}`, 200},
		{"/api/machines/1/expire", `{"confirmation":"device"}`, 200},
		{"/api/machines/1/delete", `{"confirmation":"device"}`, 200},
	} {
		w := call(a, "POST", v.path, v.body, cookie, csrf, a.o.origin, "127.0.0.1:18100")
		if w.Code != v.status {
			t.Fatalf("status for %s: %d", v.path, w.Code)
		}
	}
	if strings.Join(actions, "|") != "POST /api/v1/node/1/rename/new-name|POST /api/v1/node/1/expire|DELETE /api/v1/node/1" {
		t.Fatal("unexpected mutation mapping")
	}
}
func TestRedirectAndErrorDoNotLeakCredential(t *testing.T) {
	received := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received = true }))
	defer target.Close()
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 302) }))
	defer u.Close()
	a := testApp(t, u.URL, false)
	if e := a.upstream("GET", "/api/v1/node", nil, &struct{}{}); e == nil {
		t.Fatal("redirect accepted")
	}
	if received {
		t.Fatal("followed redirect with API credential")
	}
	u.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500); _, _ = io.WriteString(w, testKey) })
	if e := a.upstream("GET", "/api/v1/node", nil, &struct{}{}); e == nil || strings.Contains(e.Error(), testKey) {
		t.Fatal("upstream error handling failed")
	}
}
func TestLoginRateLimit(t *testing.T) {
	u := httptest.NewServer(http.NotFoundHandler())
	defer u.Close()
	a := testApp(t, u.URL, false)
	for i := 0; i < 6; i++ {
		w := call(a, "POST", "/api/login", `{"token":"wrong"}`, "", "", a.o.origin, "127.0.0.1:18100")
		expected := 401
		if i == 5 {
			expected = 429
		}
		if w.Code != expected {
			t.Fatalf("attempt %d status %d", i, w.Code)
		}
	}
}
func TestDemoIsolationConcurrentActions(t *testing.T) {
	a, e := newApp(options{listen: "127.0.0.1:18100", origin: "http://127.0.0.1:18100", demo: true})
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path, payload, method := "/api/snapshot", "", "GET"
			if i%2 == 0 {
				path = "/api/machines/1/rename"
				payload = fmt.Sprintf(`{"name":"device-%d"}`, i)
				method = "POST"
			}
			w := call(a, method, path, payload, "", "local-demo", a.o.origin, "127.0.0.1:18100")
			if w.Code != 200 {
				t.Errorf("demo status %d", w.Code)
			}
		}(i)
	}
	wg.Wait()
	if a.o.keyFile != "" || a.o.upstream != "" {
		t.Fatal("demo connected to upstream")
	}
}

func TestLoginBudgetIsPerProxiedClientAndCheckedBeforeToken(t *testing.T) {
	u := httptest.NewServer(http.NotFoundHandler())
	defer u.Close()
	a := testApp(t, u.URL, false)
	a.o.trustRealIP = true
	login := func(token, remote, realIP string) int {
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"token":"`+token+`"}`))
		r.Host = "127.0.0.1:18100"
		r.RemoteAddr = remote
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", a.o.origin)
		if realIP != "" {
			r.Header.Set("X-Real-IP", realIP)
		}
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 8; i++ {
		code := login("wrong", "127.0.0.1:40000", "198.51.100.7")
		if (i < 5 && code != 401) || (i >= 5 && code != 429) {
			t.Fatalf("invalid attempt %d returned %d", i, code)
		}
	}
	if code := login(testLogin, "127.0.0.1:40000", "198.51.100.7"); code != 429 {
		t.Fatalf("exhausted client could still test a token: %d", code)
	}
	if code := login(testLogin, "127.0.0.1:40001", "198.51.100.8"); code != 200 {
		t.Fatalf("another proxied client was locked out: %d", code)
	}
	// X-Real-IP from a non-loopback peer is ignored.
	for i := 0; i < 5; i++ {
		login("wrong", "192.0.2.50:1234", "198.51.100."+strconv.Itoa(10+i))
	}
	if code := login("wrong", "192.0.2.50:1234", "198.51.100.99"); code != 429 {
		t.Fatalf("remote peer bypassed its budget with X-Real-IP: %d", code)
	}
	// A correct token returns its reserved attempt.
	for i := 0; i < 6; i++ {
		if code := login(testLogin, "127.0.0.1:40002", "198.51.100.9"); code != 200 {
			t.Fatalf("repeated correct sign-in %d consumed the budget: %d", i, code)
		}
	}
	// A full client table refuses unknown wrong guesses but still admits a correct token.
	a.mu.Lock()
	for i := 0; len(a.attempts) < 256; i++ {
		a.attempts["203.0.113."+strconv.Itoa(i%250)+"-"+strconv.Itoa(i)] = attempt{count: 1, until: time.Now().Add(time.Minute)}
	}
	a.mu.Unlock()
	if code := login(testLogin, "127.0.0.1:40004", "198.51.100.41"); code != 200 {
		t.Fatalf("full table locked out a correct token: %d", code)
	}
	for i := 0; i < 5; i++ {
		if code := login("wrong", "127.0.0.1:40004", "198.51.100."+strconv.Itoa(50+i)); code != 401 {
			t.Fatalf("overflow guess %d returned %d", i, code)
		}
	}
	if code := login("wrong", "127.0.0.1:40004", "198.51.100.60"); code != 429 {
		t.Fatalf("full table allowed unlimited guesses from new clients: %d", code)
	}
	a.mu.Lock()
	a.attempts = map[string]attempt{}
	a.mu.Unlock()
	// Without the opt-in, X-Real-IP is ignored and loopback callers share one budget.
	a.o.trustRealIP = false
	for i := 0; i < 5; i++ {
		login("wrong", "127.0.0.1:40003", "198.51.100."+strconv.Itoa(20+i))
	}
	if code := login("wrong", "127.0.0.1:40003", "198.51.100.30"); code != 429 {
		t.Fatalf("X-Real-IP trusted without opt-in: %d", code)
	}
}

func TestHeadscaleAPIKeyRotationAndFailClosed(t *testing.T) {
	var received []string
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = append(received, r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{}`)
	}))
	defer u.Close()
	a := testApp(t, u.URL, false)
	cookie, _ := authorized(t, a)
	if e := a.upstream("GET", "/api/v1/node", nil, nil); e != nil {
		t.Fatal(e)
	}
	rotated := a.o.keyFile + ".replacement"
	if e := os.WriteFile(rotated, []byte("rotated-test-only-api-key"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(rotated, a.o.keyFile); e != nil {
		t.Fatal(e)
	}
	if e := a.upstream("GET", "/api/v1/node", nil, nil); e != nil {
		t.Fatal(e)
	}
	for _, corrupt := range []string{"short", "long-enough-but\nmultiple-lines"} {
		if e := os.WriteFile(a.o.keyFile, []byte(corrupt), 0600); e != nil {
			t.Fatal(e)
		}
		if e := a.upstream("GET", "/api/v1/node", nil, nil); e == nil {
			t.Fatal("malformed replacement credential accepted")
		}
	}
	if e := os.WriteFile(a.o.keyFile, []byte("rotated-test-only-api-key"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(a.o.keyFile, 0644); e != nil {
		t.Fatal(e)
	}
	if e := a.upstream("GET", "/api/v1/node", nil, nil); e == nil {
		t.Fatal("overly permissive replacement credential accepted")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Cookie", cookie)
	if _, valid := a.auth(r); !valid {
		t.Fatal("API-key rotation incorrectly revoked browser session")
	}
	if e := os.Remove(a.o.keyFile); e != nil {
		t.Fatal(e)
	}
	if e := a.upstream("GET", "/api/v1/node", nil, nil); e == nil {
		t.Fatal("missing credential used cached old key")
	}
	if strings.Join(received, "|") != "Bearer "+testKey+"|Bearer rotated-test-only-api-key" {
		t.Fatal("rotation was not applied, or invalid key reached upstream")
	}
}

func TestBulkMachinesValidationAndReadOnly(t *testing.T) {
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("upstream should not be called for invalid/read-only bulk request: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(500)
	}))
	defer u.Close()

	// Read-only mode must reject bulk mutations.
	ro := testApp(t, u.URL, false)
	roCookie, roCSRF := authorized(t, ro)
	if w := call(ro, "POST", "/api/machines/bulk", `{"action":"expire","confirmation":"dev-1","devices":[{"id":"1","name":"dev-1"}]}`, roCookie, roCSRF, ro.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("read-only bulk status %d, want 403", w.Code)
	}

	// Write mode validation checks.
	a := testApp(t, u.URL, true)
	cookie, csrf := authorized(t, a)

	tooMany := make([]bulkDevice, 51)
	for i := range tooMany {
		tooMany[i] = bulkDevice{ID: fmt.Sprintf("%d", i+1), Name: fmt.Sprintf("dev-%d", i+1)}
	}
	tooManyPayload, _ := json.Marshal(map[string]any{"action": "expire", "confirmation": "expire 51", "devices": tooMany})

	cases := []struct {
		name   string
		body   string
		csrf   string
		status int
	}{
		{"wrong csrf", `{"action":"expire","confirmation":"dev-1","devices":[{"id":"1","name":"dev-1"}]}`, "wrong-csrf", 403},
		{"unknown action", `{"action":"rename","confirmation":"dev-1","devices":[{"id":"1","name":"dev-1"}]}`, csrf, 400},
		{"empty devices", `{"action":"expire","confirmation":"expire 0","devices":[]}`, csrf, 400},
		{"over 50 devices", string(tooManyPayload), csrf, 400},
		{"invalid device id", `{"action":"delete","confirmation":"dev-1","devices":[{"id":"abc","name":"dev-1"}]}`, csrf, 400},
		{"duplicate device id", `{"action":"delete","confirmation":"remove 2","devices":[{"id":"1","name":"dev-1"},{"id":"1","name":"dev-1"}]}`, csrf, 400},
		{"missing device name", `{"action":"expire","confirmation":"expire 1","devices":[{"id":"1","name":""}]}`, csrf, 400},
		{"unknown field", `{"action":"expire","confirmation":"dev-1","devices":[{"id":"1","name":"dev-1"}],"extra":true}`, csrf, 400},
		{"missing confirmation", `{"action":"delete","devices":[{"id":"1","name":"dev-1"}]}`, csrf, 409},
		{"single device rejects count phrase", `{"action":"delete","confirmation":"remove 1","devices":[{"id":"1","name":"dev-1"}]}`, csrf, 409},
		{"multi device rejects wrong confirmation", `{"action":"delete","confirmation":"expire 2","devices":[{"id":"1","name":"dev-1"},{"id":"2","name":"dev-2"}]}`, csrf, 409},
	}
	for _, tc := range cases {
		w := call(a, "POST", "/api/machines/bulk", tc.body, cookie, tc.csrf, a.o.origin, "127.0.0.1:18100")
		if w.Code != tc.status {
			t.Fatalf("%s: status %d, want %d (body: %s)", tc.name, w.Code, tc.status, w.Body.String())
		}
	}
}

func TestBulkMachinesMismatchedNameAndPartialFailure(t *testing.T) {
	var actions []string
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/node/1":
			_, _ = io.WriteString(w, `{"node":{"id":"1","givenName":"alpha"}}`)
		case r.Method == "GET" && r.URL.Path == "/api/v1/node/2":
			_, _ = io.WriteString(w, `{"node":{"id":"2","givenName":"beta-actual"}}`)
		case r.Method == "GET" && r.URL.Path == "/api/v1/node/3":
			_, _ = io.WriteString(w, `{"node":{"id":"3","givenName":"gamma"}}`)
		case r.Method == "GET" && r.URL.Path == "/api/v1/node/4":
			_, _ = io.WriteString(w, `{"node":{"id":"4","givenName":"delta"}}`)
		case r.Method == "POST" && r.URL.Path == "/api/v1/node/3/expire":
			actions = append(actions, r.Method+" "+r.URL.Path)
			w.WriteHeader(500)
			_, _ = io.WriteString(w, `{"error":"boom"}`)
		default:
			actions = append(actions, r.Method+" "+r.URL.Path)
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	defer u.Close()

	a := testApp(t, u.URL, true)
	cookie, csrf := authorized(t, a)
	payload := `{"action":"expire","confirmation":"expire 4","devices":[{"id":"1","name":"alpha"},{"id":"2","name":"beta-wrong"},{"id":"3","name":"gamma"},{"id":"4","name":"delta"}]}`
	w := call(a, "POST", "/api/machines/bulk", payload, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("bulk expire status %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Succeeded []bulkResult `json:"succeeded"`
		Failed    []bulkResult `json:"failed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Succeeded) != 2 || resp.Succeeded[0].ID != "1" || resp.Succeeded[1].ID != "4" {
		t.Fatalf("unexpected succeeded: %+v", resp.Succeeded)
	}
	if len(resp.Failed) != 2 || resp.Failed[0].ID != "2" || !strings.Contains(resp.Failed[0].Error, "does not match") || resp.Failed[1].ID != "3" || !strings.Contains(resp.Failed[1].Error, "500") {
		t.Fatalf("unexpected failed: %+v", resp.Failed)
	}
	if strings.Join(actions, "|") != "POST /api/v1/node/1/expire|POST /api/v1/node/3/expire|POST /api/v1/node/4/expire" {
		t.Fatalf("unexpected upstream actions: %v", actions)
	}
}

func TestBulkMachinesWorkflowWithdrawal(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.mutations = nil
	beforeRev := f.a.workflow.state.Revision

	// When workflow is active but accessWrites is false, bulk mutations must be rejected.
	f.a.o.accessWrites = false
	if w := call(f.a, "POST", "/api/machines/bulk", `{"action":"delete","confirmation":"device-1","devices":[{"id":"1","name":"device-1"}]}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 when accessWrites is disabled, got %d", w.Code)
	}

	// Re-enable accessWrites and bulk delete both approved devices.
	f.a.o.accessWrites = true
	w := call(f.a, "POST", "/api/machines/bulk", `{"action":"delete","confirmation":"remove 2","devices":[{"id":"1","name":"device-1"},{"id":"2","name":"device-2"}]}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("bulk delete status %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Succeeded []bulkResult `json:"succeeded"`
		Failed    []bulkResult `json:"failed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Succeeded) != 2 || len(resp.Failed) != 0 {
		t.Fatalf("unexpected workflow bulk result: %+v / %+v", resp.Succeeded, resp.Failed)
	}
	// Policy withdrawal must happen in one combined update before device deletions.
	if strings.Join(f.mutations, ",") != "policy,delete:1,delete:2" {
		t.Fatalf("unexpected workflow mutation order: %v", f.mutations)
	}
	if f.a.workflow.state.Revision != beforeRev+1 {
		t.Fatalf("workflow revision %d, want %d (single combined revision bump)", f.a.workflow.state.Revision, beforeRev+1)
	}
	var p compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &p)
	if len(p.Grants) != 0 {
		t.Fatalf("expected all grants withdrawn, got %+v", p.Grants)
	}
}

func TestBulkMachinesOverallDeadline(t *testing.T) {
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/node/1":
			_, _ = io.WriteString(w, `{"node":{"id":"1","givenName":"alpha"}}`)
		case r.Method == "GET" && r.URL.Path == "/api/v1/node/2":
			_, _ = io.WriteString(w, `{"node":{"id":"2","givenName":"beta"}}`)
		case r.Method == "POST" && r.URL.Path == "/api/v1/node/1/expire":
			time.Sleep(120 * time.Millisecond)
			_, _ = io.WriteString(w, `{}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	defer u.Close()

	a := testApp(t, u.URL, true)
	cookie, csrf := authorized(t, a)
	payload := `{"action":"expire","confirmation":"expire 2","devices":[{"id":"1","name":"alpha"},{"id":"2","name":"beta"}]}`
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest("POST", "/api/machines/bulk", strings.NewReader(payload)).WithContext(ctx)
	req.Host = "127.0.0.1:18100"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", cookie)
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Origin", a.o.origin)
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("deadline bulk status %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Succeeded []bulkResult `json:"succeeded"`
		Failed    []bulkResult `json:"failed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Succeeded) != 0 || len(resp.Failed) != 2 {
		t.Fatalf("expected both devices failed on deadline, got %+v / %+v", resp.Succeeded, resp.Failed)
	}
	for _, f := range resp.Failed {
		if !strings.Contains(f.Error, "timed out") {
			t.Fatalf("expected timeout error for device %s, got %q", f.ID, f.Error)
		}
	}
}

func TestBulkMachinesDemoMode(t *testing.T) {
	a, err := newApp(options{listen: "127.0.0.1:18100", origin: "http://127.0.0.1:18100", demo: true})
	if err != nil {
		t.Fatal(err)
	}
	w := call(a, "POST", "/api/machines/bulk", `{"action":"delete","confirmation":"remove 2","devices":[{"id":"3","name":"design-desktop"},{"id":"6","name":"wrong-name"}]}`, "", "local-demo", a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("demo bulk delete status %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Succeeded []bulkResult `json:"succeeded"`
		Failed    []bulkResult `json:"failed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Succeeded) != 1 || resp.Succeeded[0].ID != "3" || len(resp.Failed) != 1 || resp.Failed[0].ID != "6" {
		t.Fatalf("unexpected demo bulk result: %+v / %+v", resp.Succeeded, resp.Failed)
	}
}

func TestRouteProjectionAndApprovalValidation(t *testing.T) {
	var approvedPayloads [][]string
	var paths []string
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/node":
			_, _ = io.WriteString(w, `{"nodes":[{"id":"4","givenName":"exit-london","approvedRoutes":["0.0.0.0/0","::/0","10.20.0.0/16"],"availableRoutes":["0.0.0.0/0","::/0","10.20.0.0/16","10.30.0.0/16"],"preAuthKey":{"key":"secret-key"},"nodeKey":"secret-node"}]}`)
		case r.Method == "GET" && r.URL.Path == "/api/v1/user":
			_, _ = io.WriteString(w, `{"users":[]}`)
		case r.Method == "GET" && r.URL.Path == "/api/v1/node/4":
			_, _ = io.WriteString(w, `{"node":{"id":"4","givenName":"exit-london","approvedRoutes":["0.0.0.0/0","::/0","10.20.0.0/16"],"availableRoutes":["0.0.0.0/0","::/0","10.20.0.0/16","10.30.0.0/16"]}}`)
		case r.Method == "POST" && r.URL.Path == "/api/v1/node/4/approve_routes":
			paths = append(paths, r.Method+" "+r.URL.Path)
			var body struct {
				Routes []string `json:"routes"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode approve_routes body: %v", err)
			}
			approvedPayloads = append(approvedPayloads, body.Routes)
			_, _ = io.WriteString(w, `{"node":{"id":"4"}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer u.Close()

	// Read-only mode projects both approvedRoutes and availableRoutes, and blocks route writes.
	ro := testApp(t, u.URL, false)
	roCookie, roCSRF := authorized(t, ro)
	snap := call(ro, "GET", "/api/snapshot", "", roCookie, "", "", "127.0.0.1:18100")
	if snap.Code != 200 {
		t.Fatalf("snapshot status %d", snap.Code)
	}
	if strings.Contains(snap.Body.String(), "secret-key") || strings.Contains(snap.Body.String(), "secret-node") {
		t.Fatal("snapshot leaked node credentials")
	}
	var parsed snapshot
	if err := json.Unmarshal(snap.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(parsed.Nodes) != 1 || len(parsed.Nodes[0].Routes) != 3 || len(parsed.Nodes[0].AvailableRoutes) != 4 {
		t.Fatalf("unexpected route projection: approved=%v available=%v", parsed.Nodes[0].Routes, parsed.Nodes[0].AvailableRoutes)
	}
	if w := call(ro, "POST", "/api/machines/4/routes", `{"routes":["10.20.0.0/16"]}`, roCookie, roCSRF, ro.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("read-only route write status %d, want 403", w.Code)
	}

	// Writable mode validates CIDRs and advertised set, then forwards to Headscale approve_routes.
	rw := testApp(t, u.URL, true)
	cookie, csrf := authorized(t, rw)
	for _, bad := range []struct {
		name, body string
		status     int
	}{
		{"missing routes", `{}`, 400},
		{"unknown field", `{"routes":[],"extra":true}`, 400},
		{"malformed cidr", `{"routes":["not-a-cidr"]}`, 400},
		{"non-canonical host bits", `{"routes":["10.20.0.1/16"]}`, 400},
		{"unadvertised cidr", `{"routes":["192.168.99.0/24"]}`, 400},
	} {
		w := call(rw, "POST", "/api/machines/4/routes", bad.body, cookie, csrf, rw.o.origin, "127.0.0.1:18100")
		if w.Code != bad.status {
			t.Fatalf("%s: status %d, want %d", bad.name, w.Code, bad.status)
		}
	}
	if w := call(rw, "POST", "/api/machines/4/routes", `{"routes":["10.20.0.0/16"]}`, cookie, "bad-csrf", rw.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("bad csrf status %d, want 403", w.Code)
	}
	if len(paths) != 0 {
		t.Fatalf("invalid requests reached upstream: %v", paths)
	}

	// Approve exit node + both subnets (with duplicate deduplicated) and then clear all routes.
	if w := call(rw, "POST", "/api/machines/4/routes", `{"routes":["0.0.0.0/0","::/0","10.20.0.0/16","10.30.0.0/16","10.20.0.0/16"]}`, cookie, csrf, rw.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("valid route approval status %d: %s", w.Code, w.Body.String())
	}
	if w := call(rw, "POST", "/api/machines/4/routes", `{"routes":[]}`, cookie, csrf, rw.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("clear routes status %d: %s", w.Code, w.Body.String())
	}
	if len(paths) != 2 || paths[0] != "POST /api/v1/node/4/approve_routes" || paths[1] != "POST /api/v1/node/4/approve_routes" {
		t.Fatalf("unexpected upstream calls: %v", paths)
	}
	if strings.Join(approvedPayloads[0], ",") != "0.0.0.0/0,::/0,10.20.0.0/16,10.30.0.0/16" {
		t.Fatalf("unexpected approved routes payload: %v", approvedPayloads[0])
	}
	if approvedPayloads[1] == nil || len(approvedPayloads[1]) != 0 {
		t.Fatalf("expected empty slice for cleared routes, got %#v", approvedPayloads[1])
	}
}

func TestDemoModeRouteToggleAndValidation(t *testing.T) {
	a, err := newApp(options{listen: "127.0.0.1:18100", origin: "http://127.0.0.1:18100", demo: true})
	if err != nil {
		t.Fatal(err)
	}
	if w := call(a, "POST", "/api/machines/4/routes", `{"routes":["192.168.1.0/24"]}`, "", "local-demo", a.o.origin, "127.0.0.1:18100"); w.Code != 400 {
		t.Fatalf("unadvertised demo route status %d, want 400", w.Code)
	}
	if w := call(a, "POST", "/api/machines/4/routes", `{"routes":["0.0.0.0/0","::/0","10.20.0.0/16","10.30.0.0/16"]}`, "", "local-demo", a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("demo route update status %d: %s", w.Code, w.Body.String())
	}
	snap := call(a, "GET", "/api/snapshot", "", "", "", "", "127.0.0.1:18100")
	var parsed snapshot
	if err := json.Unmarshal(snap.Body.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	var exitNode node
	for _, n := range parsed.Nodes {
		if n.ID == "4" {
			exitNode = n
		}
	}
	if strings.Join(exitNode.Routes, ",") != "0.0.0.0/0,::/0,10.20.0.0/16,10.30.0.0/16" {
		t.Fatalf("demo snapshot routes not updated: %v", exitNode.Routes)
	}
}

func TestMachineKeyExpiryToggleAndValidation(t *testing.T) {
	var upstreamCalls []url.Values
	nodeExpiry := time.Now().UTC().Add(14 * 24 * time.Hour).Format(time.RFC3339)
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/api/v1/node/1" {
			_, _ = fmt.Fprintf(w, `{"node":{"id":"1","givenName":"exit-london","expiry":%q}}`, nodeExpiry)
			return
		}
		if r.Method == "POST" && r.URL.Path == "/api/v1/node/1/expire" {
			q := r.URL.Query()
			upstreamCalls = append(upstreamCalls, q)
			if q.Get("disableExpiry") == "true" {
				nodeExpiry = ""
			} else if exp := q.Get("expiry"); exp != "" {
				nodeExpiry = exp
			}
			_, _ = io.WriteString(w, `{}`)
			return
		}
		w.WriteHeader(404)
	}))
	defer u.Close()

	ro := testApp(t, u.URL, false)
	roCookie, roCSRF := authorized(t, ro)
	if w := call(ro, "POST", "/api/machines/1/expiry", `{"mode":"disable","confirmation":"exit-london"}`, roCookie, roCSRF, ro.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("read-only expiry toggle status %d, want 403", w.Code)
	}

	rw := testApp(t, u.URL, true)
	cookie, csrf := authorized(t, rw)
	for _, tc := range []struct {
		name   string
		body   string
		csrf   string
		status int
	}{
		{"missing mode", `{"confirmation":"exit-london"}`, csrf, 400},
		{"invalid mode", `{"mode":"extend","confirmation":"exit-london"}`, csrf, 400},
		{"wrong confirmation", `{"mode":"disable","confirmation":"wrong-name"}`, csrf, 409},
		{"wrong csrf", `{"mode":"disable","confirmation":"exit-london"}`, "bad-csrf", 403},
		{"enable while finite expiry active", `{"mode":"enable","confirmation":"exit-london"}`, csrf, 409},
	} {
		w := call(rw, "POST", "/api/machines/1/expiry", tc.body, cookie, tc.csrf, rw.o.origin, "127.0.0.1:18100")
		if w.Code != tc.status {
			t.Fatalf("%s: status %d, want %d (body: %s)", tc.name, w.Code, tc.status, w.Body.String())
		}
	}
	if len(upstreamCalls) != 0 {
		t.Fatalf("invalid requests reached upstream: %v", upstreamCalls)
	}

	// Already-expired node must reject both disable and enable.
	nodeExpiry = time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	for _, mode := range []string{"disable", "enable"} {
		w := call(rw, "POST", "/api/machines/1/expiry", fmt.Sprintf(`{"mode":%q,"confirmation":"exit-london"}`, mode), cookie, csrf, rw.o.origin, "127.0.0.1:18100")
		if w.Code != 409 {
			t.Fatalf("expired node mode=%s: status %d, want 409 (body: %s)", mode, w.Code, w.Body.String())
		}
	}
	if len(upstreamCalls) != 0 {
		t.Fatalf("expired-node requests reached upstream: %v", upstreamCalls)
	}

	// Restore active finite expiry and verify disable uses ?disableExpiry=true (without expiry=...).
	nodeExpiry = time.Now().UTC().Add(14 * 24 * time.Hour).Format(time.RFC3339)
	if w := call(rw, "POST", "/api/machines/1/expiry", `{"mode":"disable","confirmation":"exit-london"}`, cookie, csrf, rw.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("disable expiry status %d: %s", w.Code, w.Body.String())
	}
	// Now that nodeExpiry is cleared (""), enabling expiry succeeds.
	beforeEnable := time.Now().UTC()
	if w := call(rw, "POST", "/api/machines/1/expiry", `{"mode":"enable","confirmation":"exit-london"}`, cookie, csrf, rw.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("enable expiry status %d: %s", w.Code, w.Body.String())
	}
	// Enabling expiry when node has legacy 0001- zero timestamp also succeeds.
	nodeExpiry = "0001-01-01T00:00:00Z"
	if w := call(rw, "POST", "/api/machines/1/expiry", `{"mode":"enable","confirmation":"exit-london"}`, cookie, csrf, rw.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("enable expiry from zero timestamp status %d: %s", w.Code, w.Body.String())
	}
	if len(upstreamCalls) != 3 {
		t.Fatalf("expected 3 upstream expire calls, got %v", upstreamCalls)
	}
	if upstreamCalls[0].Get("disableExpiry") != "true" || upstreamCalls[0].Has("expiry") {
		t.Fatalf("disable expiry sent %v, want disableExpiry=true without expiry param", upstreamCalls[0])
	}
	if upstreamCalls[1].Has("disableExpiry") {
		t.Fatalf("enable expiry unexpectedly sent disableExpiry: %v", upstreamCalls[1])
	}
	enabledAt, err := time.Parse(time.RFC3339, upstreamCalls[1].Get("expiry"))
	if err != nil {
		t.Fatalf("enable expiry sent non-RFC3339 timestamp %q: %v", upstreamCalls[1].Get("expiry"), err)
	}
	minExpected := beforeEnable.Add(humanReceiptTTL - time.Minute)
	maxExpected := beforeEnable.Add(humanReceiptTTL + time.Minute)
	if enabledAt.Before(minExpected) || enabledAt.After(maxExpected) {
		t.Fatalf("enable expiry timestamp %v outside expected 90d window [%v, %v]", enabledAt, minExpected, maxExpected)
	}
}

func TestMachineKeyExpiryWorkflowAccessWrites(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.mutations = nil

	// Workflow mode with accessWrites=false must reject key expiry changes even when writes=true.
	f.a.o.writes = true
	f.a.o.accessWrites = false
	if w := call(f.a, "POST", "/api/machines/1/expiry", `{"mode":"disable","confirmation":"device-1"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("workflow expiry toggle without accessWrites: status %d, want 403 (body: %s)", w.Code, w.Body.String())
	}
	if len(f.mutations) != 0 {
		t.Fatalf("unauthorized workflow expiry toggle mutated upstream: %v", f.mutations)
	}

	// With accessWrites=true, toggling key expiry succeeds without withdrawing the device.
	f.a.o.accessWrites = true
	if w := call(f.a, "POST", "/api/machines/1/expiry", `{"mode":"disable","confirmation":"device-1"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("workflow expiry toggle with accessWrites: status %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	for _, m := range f.mutations {
		if m == "policy" {
			t.Fatalf("toggling key expiry must not withdraw workflow policy: %v", f.mutations)
		}
	}
}

func TestMachineKeyExpiryWorkflowBlockedPausedAndWorkload(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.o.writes = true
	f.a.o.accessWrites = true
	f.mutations = nil

	// Blocked workflow must reject key expiry changes with 409.
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Blocked = "reconciliation required"
	f.a.workflow.mu.Unlock()
	if w := call(f.a, "POST", "/api/machines/1/expiry", `{"mode":"disable","confirmation":"device-1"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("blocked workflow expiry toggle: status %d, want 409 (body: %s)", w.Code, w.Body.String())
	}
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Blocked = ""
	f.a.workflow.state.WritesPaused = true
	f.a.workflow.mu.Unlock()

	// Paused workflow writes must reject key expiry changes with 409.
	if w := call(f.a, "POST", "/api/machines/1/expiry", `{"mode":"disable","confirmation":"device-1"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("paused workflow expiry toggle: status %d, want 409 (body: %s)", w.Code, w.Body.String())
	}
	f.a.workflow.mu.Lock()
	f.a.workflow.state.WritesPaused = false
	f.a.workflow.workloads = map[string]workloadPin{"1": {ID: "1"}}
	f.a.workflow.mu.Unlock()

	// Pinned workload (via workloads map) must reject mode="enable" with 409.
	f.nodes[0].Expiry = ""
	if w := call(f.a, "POST", "/api/machines/1/expiry", `{"mode":"enable","confirmation":"device-1"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("pinned workload enable expiry: status %d, want 409 (body: %s)", w.Code, w.Body.String())
	}

	// Workload receipt (via state.Receipts[id].Workload) must also reject mode="enable" with 409.
	f.a.workflow.mu.Lock()
	f.a.workflow.workloads = map[string]workloadPin{}
	r := f.a.workflow.state.Receipts["1"]
	r.Workload = true
	f.a.workflow.state.Receipts["1"] = r
	f.a.workflow.mu.Unlock()
	if w := call(f.a, "POST", "/api/machines/1/expiry", `{"mode":"enable","confirmation":"device-1"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("workload receipt enable expiry: status %d, want 409 (body: %s)", w.Code, w.Body.String())
	}
	if len(f.mutations) != 0 {
		t.Fatalf("rejected workflow expiry toggles mutated upstream: %v", f.mutations)
	}
}

func TestDemoModeKeyExpiryToggle(t *testing.T) {
	a, err := newApp(options{listen: "127.0.0.1:18100", origin: "http://127.0.0.1:18100", demo: true})
	if err != nil {
		t.Fatal(err)
	}
	if w := call(a, "POST", "/api/machines/1/expiry", `{"mode":"disable","confirmation":"wrong"}`, "", "local-demo", a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("wrong demo confirmation status %d, want 409", w.Code)
	}
	// Node 1 starts with a finite future expiry, so enable must be rejected.
	if w := call(a, "POST", "/api/machines/1/expiry", `{"mode":"enable","confirmation":"alice-macbook"}`, "", "local-demo", a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("demo enable on finite expiry status %d, want 409", w.Code)
	}
	if w := call(a, "POST", "/api/machines/1/expiry", `{"mode":"disable","confirmation":"alice-macbook"}`, "", "local-demo", a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("demo disable expiry status %d: %s", w.Code, w.Body.String())
	}
	getNode := func(id string) node {
		snap := call(a, "GET", "/api/snapshot", "", "", "", "", "127.0.0.1:18100")
		var parsed snapshot
		if err := json.Unmarshal(snap.Body.Bytes(), &parsed); err != nil {
			t.Fatal(err)
		}
		for _, n := range parsed.Nodes {
			if n.ID == id {
				return n
			}
		}
		t.Fatalf("node %s not found", id)
		return node{}
	}
	if got := getNode("1").Expiry; got != "" {
		t.Fatalf("expected demo node 1 expiry cleared, got %q", got)
	}
	if w := call(a, "POST", "/api/machines/1/expiry", `{"mode":"enable","confirmation":"alice-macbook"}`, "", "local-demo", a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("demo enable expiry status %d: %s", w.Code, w.Body.String())
	}
	got := getNode("1").Expiry
	parsed, err := time.Parse(time.RFC3339, got)
	if err != nil || time.Until(parsed) < 89*24*time.Hour {
		t.Fatalf("expected demo node 1 expiry set ~90d out, got %q", got)
	}
	// Expire node 1 and verify both disable and enable are rejected.
	if w := call(a, "POST", "/api/machines/1/expire", `{"confirmation":"alice-macbook"}`, "", "local-demo", a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("demo expire status %d: %s", w.Code, w.Body.String())
	}
	for _, mode := range []string{"disable", "enable"} {
		if w := call(a, "POST", "/api/machines/1/expiry", fmt.Sprintf(`{"mode":%q,"confirmation":"alice-macbook"}`, mode), "", "local-demo", a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
			t.Fatalf("demo expired node mode=%s status %d, want 409", mode, w.Code)
		}
	}
}

