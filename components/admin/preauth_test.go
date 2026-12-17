package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testPreAuthApp(t *testing.T, upstream string, keyWrites bool) *app {
	t.Helper()
	a, err := newApp(options{
		listen:    "127.0.0.1:18100",
		origin:    "http://127.0.0.1:18100",
		upstream:  upstream,
		keyFile:   credential(t, "api", testKey),
		loginFile: credential(t, "login", testLogin),
		keyWrites: keyWrites,
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPreAuthKeysConnectedLifecycleAndRedaction(t *testing.T) {
	const rawSecret = "hskey-auth-supersecretvalue9876543210"
	const createdSecret = "hskey-auth-newlycreatedsecret1234567890"

	var mu sync.Mutex
	var expiredID string
	var createdReq map[string]any
	keys := []upstreamPreAuthKey{
		{
			ID:         "11",
			Key:        rawSecret,
			Reusable:   true,
			Ephemeral:  false,
			Used:       false,
			Expiration: time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339),
			CreatedAt:  time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339),
			ACLTags:    []string{"tag:build"},
		},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/preauthkey":
			respond(w, 200, map[string]any{"preAuthKeys": keys})
		case r.Method == "POST" && r.URL.Path == "/api/v1/preauthkey":
			var req map[string]any
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(400)
				return
			}
			createdReq = req
			newKey := upstreamPreAuthKey{
				ID:         "12",
				Key:        createdSecret,
				Reusable:   req["reusable"] == true,
				Ephemeral:  req["ephemeral"] == true,
				Used:       false,
				Expiration: req["expiration"].(string),
				CreatedAt:  time.Now().UTC().Format(time.RFC3339),
				ACLTags:    []string{"tag:worker"},
			}
			keys = append(keys, newKey)
			respond(w, 200, map[string]any{"preAuthKey": newKey})
		case r.Method == "POST" && r.URL.Path == "/api/v1/preauthkey/expire":
			var req struct {
				ID string `json:"id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
				w.WriteHeader(400)
				return
			}
			expiredID = req.ID
			for i := range keys {
				if keys[i].ID == req.ID {
					keys[i].Expiration = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
				}
			}
			respond(w, 200, map[string]any{})
		case r.Method == "GET" && r.URL.Path == "/api/v1/node":
			respond(w, 200, map[string]any{"nodes": []map[string]any{
				{"id": "1", "name": "srv-1", "givenName": "srv-1", "preAuthKey": map[string]any{"key": rawSecret}},
			}})
		case r.Method == "GET" && r.URL.Path == "/api/v1/user":
			respond(w, 200, map[string]any{"users": []user{}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()

	a := testPreAuthApp(t, server.URL, true)
	cookie, csrf := authorized(t, a)

	// 1. GET /api/preauth-keys returns metadata only and never leaks rawSecret.
	w := call(a, "GET", "/api/preauth-keys", "", cookie, "", a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/preauth-keys status %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), rawSecret) {
		t.Fatalf("GET /api/preauth-keys leaked raw secret: %s", w.Body.String())
	}
	var listResp struct {
		PreAuthKeys []preAuthKeyMeta `json:"preAuthKeys"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.PreAuthKeys) != 1 || listResp.PreAuthKeys[0].ID != "11" || !strings.HasSuffix(listResp.PreAuthKeys[0].Prefix, "…") {
		t.Fatalf("unexpected list response: %+v", listResp.PreAuthKeys)
	}

	// 2. POST /api/preauth-keys returns raw key once.
	exp := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	createPayload := `{"aclTags":["tag:worker"],"reusable":false,"ephemeral":true,"expiration":"` + exp + `"}`
	w = call(a, "POST", "/api/preauth-keys", createPayload, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("POST /api/preauth-keys status %d: %s", w.Code, w.Body.String())
	}
	var createResp struct {
		PreAuthKey preAuthKeyMeta `json:"preAuthKey"`
		Key        string         `json:"key"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &createResp); err != nil {
		t.Fatal(err)
	}
	if createResp.Key != createdSecret || createResp.PreAuthKey.ID != "12" || strings.Contains(createResp.PreAuthKey.Prefix, createdSecret) {
		t.Fatalf("unexpected create response: %+v", createResp)
	}
	mu.Lock()
	if createdReq == nil || createdReq["ephemeral"] != true {
		t.Fatalf("upstream did not receive expected payload: %+v", createdReq)
	}
	mu.Unlock()

	// 3. Subsequent GET /api/preauth-keys and GET /api/snapshot never expose createdSecret or rawSecret.
	w = call(a, "GET", "/api/preauth-keys", "", cookie, "", a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 || strings.Contains(w.Body.String(), createdSecret) || strings.Contains(w.Body.String(), rawSecret) {
		t.Fatalf("list leaked secret after create: %s", w.Body.String())
	}
	w = call(a, "GET", "/api/snapshot", "", cookie, "", a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 || strings.Contains(w.Body.String(), createdSecret) || strings.Contains(w.Body.String(), rawSecret) || strings.Contains(w.Body.String(), "preAuthKey") {
		t.Fatalf("snapshot leaked secret or preAuthKey: %s", w.Body.String())
	}
	var snap snapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil || !snap.KeyWrites {
		t.Fatalf("expected snapshot.keyWrites=true, got %+v err=%v", snap.KeyWrites, err)
	}

	// 4. POST /api/preauth-keys/12/expire revokes key via Headscale.
	w = call(a, "POST", "/api/preauth-keys/12/expire", `{"confirm":true}`, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("expire status %d: %s", w.Code, w.Body.String())
	}
	mu.Lock()
	if expiredID != "12" {
		t.Fatalf("expected expiredID=12, got %q", expiredID)
	}
	mu.Unlock()

	// 5. Key creation and revocation appear in /api/audit and /api/audit/export without leaking raw secrets.
	w = call(a, "GET", "/api/audit?category=device", "", cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/audit status %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), createdSecret) || strings.Contains(w.Body.String(), rawSecret) {
		t.Fatalf("audit endpoint leaked raw secret: %s", w.Body.String())
	}
	var auditResp auditResponse
	if err := json.Unmarshal(w.Body.Bytes(), &auditResp); err != nil {
		t.Fatal(err)
	}
	if len(auditResp.Events) != 2 || auditResp.Events[0].Action != "preauth-key-expired" || auditResp.Events[1].Action != "preauth-key-created" {
		t.Fatalf("expected preauth-key-expired and preauth-key-created in audit log, got %+v", auditResp.Events)
	}
	if !strings.Contains(auditResp.Events[1].Details, "tags=tag:worker") {
		t.Fatalf("expected created audit details to include tags, got %q", auditResp.Events[1].Details)
	}
	w = call(a, "GET", "/api/audit/export?format=json&category=device", "", cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "preauth-key-created") || !strings.Contains(w.Body.String(), "preauth-key-expired") || strings.Contains(w.Body.String(), createdSecret) {
		t.Fatalf("unexpected audit export: code=%d body=%s", w.Code, w.Body.String())
	}
}

func TestPreAuthKeyPrefixFormats(t *testing.T) {
	cases := []struct {
		name   string
		prefix string
		rawKey string
		want   string
	}{
		{
			name:   "Headscale v0.29.7 masked list key preserves full 12-char prefix",
			rawKey: "hskey-auth-a1b2c3d4e5f6-***",
			want:   "hskey-auth-a1b2c3d4e5f6…",
		},
		{
			name:   "Headscale v0.29.7 unmasked create key matches list prefix without leaking secret",
			rawKey: "hskey-auth-a1b2c3d4e5f6-supersecret9876543210",
			want:   "hskey-auth-a1b2c3d4e5f6…",
		},
		{
			name:   "Explicit 23-char prefix field preserved intact",
			prefix: "hskey-auth-a1b2c3d4e5f6",
			rawKey: "hskey-auth-a1b2c3d4e5f6-secretpart",
			want:   "hskey-auth-a1b2c3d4e5f6…",
		},
		{
			name:   "Unmasked legacy hskey without delimiter is redacted",
			rawKey: "hskey-auth-supersecretvalue9876543210",
			want:   "hskey-auth-supe…",
		},
		{
			name:   "Unmasked legacy hex key is redacted",
			rawKey: "abcdef1234567890abcdef1234567890",
			want:   "abcdef123456789…",
		},
		{
			name:   "Empty key falls back cleanly",
			rawKey: "",
			want:   "key…",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := preAuthKeyPrefix(tc.prefix, tc.rawKey)
			if got != tc.want {
				t.Fatalf("preAuthKeyPrefix(%q, %q) = %q, want %q", tc.prefix, tc.rawKey, got, tc.want)
			}
		})
	}
}

func TestPreAuthKeysWorkflowRequiresSingleTag(t *testing.T) {
	var upstreamCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		if r.Method == "POST" && r.URL.Path == "/api/v1/preauthkey" {
			respond(w, 200, map[string]any{
				"preAuthKey": upstreamPreAuthKey{
					ID:         "21",
					Key:        "hskey-auth-1234567890ab-secretvalue999",
					ACLTags:    []string{"tag:build"},
					Expiration: time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
				},
			})
			return
		}
		w.WriteHeader(404)
	}))
	defer server.Close()

	a := testPreAuthApp(t, server.URL, true)
	// Enable workflow to verify single-tag admission constraint.
	a.workflow = &workflow{}
	cookie, csrf := authorized(t, a)
	validExp := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)

	// Multi-tag key must be rejected with 400 when workflow is enabled.
	w := call(a, "POST", "/api/preauth-keys", `{"aclTags":["tag:build","tag:ci"],"expiration":"`+validExp+`"}`, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	if w.Code != 400 {
		t.Fatalf("expected 400 for multi-tag key with workflow enabled, got %d: %s", w.Code, w.Body.String())
	}
	if upstreamCalls != 0 {
		t.Fatalf("upstream should not be called when multi-tag key is rejected")
	}

	// Single-tag key succeeds.
	w = call(a, "POST", "/api/preauth-keys", `{"aclTags":["tag:build"],"expiration":"`+validExp+`"}`, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("expected 200 for single-tag key with workflow enabled, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPreAuthKeysSecurityGuardsAndReadOnlyMode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/preauthkey" && r.Method == "GET" {
			respond(w, 200, map[string]any{"preAuthKeys": []any{}})
			return
		}
		t.Errorf("unexpected upstream call: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(500)
	}))
	defer server.Close()

	// Read-only mode (--allow-key-changes omitted / false)
	a := testPreAuthApp(t, server.URL, false)
	cookie, csrf := authorized(t, a)
	exp := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	validCreate := `{"aclTags":["tag:build"],"reusable":false,"ephemeral":false,"expiration":"` + exp + `"}`

	// List is allowed in read-only mode.
	if w := call(a, "GET", "/api/preauth-keys", "", cookie, "", a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("expected 200 for GET in read-only mode, got %d", w.Code)
	}
	// Writes return 403 in read-only mode.
	if w := call(a, "POST", "/api/preauth-keys", validCreate, cookie, csrf, a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 for POST create in read-only mode, got %d", w.Code)
	}
	if w := call(a, "POST", "/api/preauth-keys/1/expire", `{"confirm":true}`, cookie, csrf, a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 for POST expire in read-only mode, got %d", w.Code)
	}

	// Write-enabled app: test missing CSRF, bad Origin, bad Host, member session, unauthenticated.
	aw := testPreAuthApp(t, server.URL, true)
	wCookie, wCSRF := authorized(t, aw)

	if w := call(aw, "GET", "/api/preauth-keys", "", "", "", aw.o.origin, "127.0.0.1:18100"); w.Code != 401 {
		t.Fatalf("expected 401 unauthenticated, got %d", w.Code)
	}
	if w := call(aw, "POST", "/api/preauth-keys", validCreate, wCookie, "", aw.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 missing CSRF, got %d", w.Code)
	}
	if w := call(aw, "POST", "/api/preauth-keys/1/expire", `{"confirm":true}`, wCookie, "wrong-csrf", aw.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 wrong CSRF on expire, got %d", w.Code)
	}
	if w := call(aw, "POST", "/api/preauth-keys", validCreate, wCookie, wCSRF, "http://evil.example.com", "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 wrong Origin, got %d", w.Code)
	}
	if w := call(aw, "POST", "/api/preauth-keys", validCreate, wCookie, wCSRF, aw.o.origin, "evil.example.com"); w.Code != 403 {
		t.Fatalf("expected 403 wrong Host, got %d", w.Code)
	}

	// Non-admin member session receives 403 on all pre-auth key endpoints.
	memberRec := httptest.NewRecorder()
	memberSess, ok := aw.issueRoleSession(memberRec, "member@example.com", "sub-1", time.Now().Add(time.Hour), true)
	if !ok {
		t.Fatal("failed to issue member session")
	}
	memberCookie := memberRec.Result().Cookies()[0]
	mc := memberCookie.Name + "=" + memberCookie.Value
	if w := call(aw, "GET", "/api/preauth-keys", "", mc, "", aw.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 member GET, got %d", w.Code)
	}
	if w := call(aw, "POST", "/api/preauth-keys", validCreate, mc, memberSess.csrf, aw.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 member POST create, got %d", w.Code)
	}
	if w := call(aw, "POST", "/api/preauth-keys/1/expire", `{"confirm":true}`, mc, memberSess.csrf, aw.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 member POST expire, got %d", w.Code)
	}
}

func TestPreAuthKeysValidationRejectsInvalidInput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("upstream should not be called for invalid input: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(500)
	}))
	defer server.Close()

	a := testPreAuthApp(t, server.URL, true)
	cookie, csrf := authorized(t, a)
	validExp := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)

	cases := []struct {
		name    string
		path    string
		payload string
	}{
		{"empty tags", "/api/preauth-keys", `{"aclTags":[],"expiration":"` + validExp + `"}`},
		{"reserved tag:tailgate- prefix", "/api/preauth-keys", `{"aclTags":["tag:tailgate-0123456789abcdef0123456789abcdef"],"expiration":"` + validExp + `"}`},
		{"reserved tag:tailgate- short", "/api/preauth-keys", `{"aclTags":["tag:tailgate-custom"],"expiration":"` + validExp + `"}`},
		{"missing tag prefix", "/api/preauth-keys", `{"aclTags":["build"],"expiration":"` + validExp + `"}`},
		{"uppercase tag", "/api/preauth-keys", `{"aclTags":["tag:Build"],"expiration":"` + validExp + `"}`},
		{"invalid tag chars", "/api/preauth-keys", `{"aclTags":["tag:build_01"],"expiration":"` + validExp + `"}`},
		{"expiry below 1h", "/api/preauth-keys", `{"aclTags":["tag:build"],"expiration":"` + time.Now().UTC().Add(30*time.Minute).Format(time.RFC3339) + `"}`},
		{"expiry beyond 90d", "/api/preauth-keys", `{"aclTags":["tag:build"],"expiration":"` + time.Now().UTC().Add(91*24*time.Hour).Format(time.RFC3339) + `"}`},
		{"invalid expiry format", "/api/preauth-keys", `{"aclTags":["tag:build"],"expiration":"not-a-date"}`},
		{"unknown JSON field", "/api/preauth-keys", `{"aclTags":["tag:build"],"expiration":"` + validExp + `","user":"alice"}`},
		{"expire without confirm", "/api/preauth-keys/1/expire", `{"confirm":false}`},
		{"expire with unknown field", "/api/preauth-keys/1/expire", `{"confirm":true,"extra":1}`},
		{"expire invalid id", "/api/preauth-keys/abc/expire", `{"confirm":true}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := call(a, "POST", tc.path, tc.payload, cookie, csrf, a.o.origin, "127.0.0.1:18100")
			if w.Code != 400 {
				t.Fatalf("%s: expected 400, got %d: %s", tc.name, w.Code, w.Body.String())
			}
		})
	}
}

func TestPreAuthKeysDemoMode(t *testing.T) {
	a, err := newApp(options{demo: true, listen: "127.0.0.1:18100", origin: "http://127.0.0.1:18100"})
	if err != nil {
		t.Fatal(err)
	}

	// List initial demo keys.
	w := call(a, "GET", "/api/preauth-keys", "", "", "", a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("demo GET status %d: %s", w.Code, w.Body.String())
	}
	var listResp struct {
		PreAuthKeys []preAuthKeyMeta `json:"preAuthKeys"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil || len(listResp.PreAuthKeys) != 3 {
		t.Fatalf("expected 3 demo keys, got %+v err=%v", listResp.PreAuthKeys, err)
	}

	// Create a new demo key.
	exp := time.Now().UTC().Add(7 * 24 * time.Hour).Format(time.RFC3339)
	w = call(a, "POST", "/api/preauth-keys", `{"aclTags":["tag:ci"],"reusable":true,"ephemeral":false,"expiration":"`+exp+`"}`, "", "local-demo", a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("demo POST create status %d: %s", w.Code, w.Body.String())
	}
	var createResp struct {
		PreAuthKey preAuthKeyMeta `json:"preAuthKey"`
		Key        string         `json:"key"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &createResp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(createResp.Key, "tskey-auth-") || createResp.PreAuthKey.ID == "" {
		t.Fatalf("unexpected demo key response: %+v", createResp)
	}

	// Subsequent list omits raw key.
	w = call(a, "GET", "/api/preauth-keys", "", "", "", a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 || strings.Contains(w.Body.String(), createResp.Key) {
		t.Fatalf("demo list leaked raw key: %s", w.Body.String())
	}

	// Expire the newly created key.
	w = call(a, "POST", "/api/preauth-keys/"+createResp.PreAuthKey.ID+"/expire", `{"confirm":true}`, "", "local-demo", a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("demo expire status %d: %s", w.Code, w.Body.String())
	}
}

func TestPreAuthKeyClockSkewSlackAndHyphenPrefix(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	// 90 days + 30s (within 1-minute clock skew slack) is accepted.
	if _, _, err := validatePreAuthKeyRequest([]string{"tag:build"}, now.Add(90*24*time.Hour+30*time.Second).Format(time.RFC3339), now, false); err != nil {
		t.Fatalf("expected 90d+30s skew slack to pass, got %v", err)
	}
	// 90 days + 2m (beyond 1-minute slack) is rejected.
	if _, _, err := validatePreAuthKeyRequest([]string{"tag:build"}, now.Add(90*24*time.Hour+2*time.Minute).Format(time.RFC3339), now, false); err == nil {
		t.Fatal("expected 90d+2m expiration to be rejected")
	}

	// URL-safe base64 12-char prefix containing '-' must preserve all 12 chars
	// so create response matches Headscale list response (<prefix>-***).
	rawCreate := "hskey-auth-ab-def123456-supersecretpayloadvalue123456"
	rawList := "hskey-auth-ab-def123456-***"
	gotCreate := preAuthKeyPrefix("", rawCreate)
	gotList := preAuthKeyPrefix("", rawList)
	want := "hskey-auth-ab-def123456…"
	if gotCreate != want || gotList != want {
		t.Fatalf("prefix mismatch with hyphenated base64 prefix: create=%q list=%q want=%q", gotCreate, gotList, want)
	}
}
