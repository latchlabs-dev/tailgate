package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeviceAuditPersistenceAcrossRestartAndActorAttribution(t *testing.T) {
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			_, _ = io.WriteString(w, `{"node":{"id":"7","givenName":"build-01"}}`)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer u.Close()

	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "device-audit.json")
	opts := options{
		listen:          "127.0.0.1:18100",
		origin:          "http://127.0.0.1:18100",
		upstream:        u.URL,
		keyFile:         credential(t, "api", testKey),
		loginFile:       credential(t, "login", testLogin),
		deviceAuditFile: auditPath,
		writes:          true,
	}

	a, err := newApp(opts)
	if err != nil {
		t.Fatal(err)
	}
	cookie, csrf := authorized(t, a)

	// Simulate a Google-authenticated admin session alongside token admin session.
	googleSess := session{
		id:      "google-admin-sess",
		csrf:    "google-admin-csrf",
		email:   "alice@example.com",
		subject: "sub-alice",
		expires: time.Now().Add(time.Hour),
	}
	a.sessions[googleSess.id] = googleSess
	googleCookie := a.sessionCookieName() + "=" + googleSess.id

	if w := call(a, "POST", "/api/machines/7/rename", `{"name":"build-prod-01"}`, googleCookie, googleSess.csrf, a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("rename failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(a, "POST", "/api/machines/7/expire", `{"confirmation":"build-01"}`, cookie, csrf, a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("expire failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(a, "POST", "/api/machines/7/delete", `{"confirmation":"build-01"}`, googleCookie, googleSess.csrf, a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("delete failed: %d %s", w.Code, w.Body.String())
	}

	info, err := os.Stat(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("device audit file permissions not owner-only: %o", info.Mode().Perm())
	}

	// Simulate server restart by closing store and creating a fresh app pointing at the same file.
	a.deviceAudit.close()
	restarted, err := newApp(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.deviceAudit.close()
	cookie2, _ := authorized(t, restarted)

	w := call(restarted, "GET", "/api/audit?category=device", "", cookie2, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/audit failed: %d %s", w.Code, w.Body.String())
	}
	var resp auditResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 3 || len(resp.Events) != 3 {
		t.Fatalf("expected 3 persisted device events, got total=%d len=%d", resp.Total, len(resp.Events))
	}
	// Reverse-chronological order: delete, expire, rename.
	if resp.Events[0].Action != "device-deleted" || resp.Events[0].Actor != "alice@example.com" || !strings.Contains(resp.Events[0].Details, "build-01 (#7)") {
		t.Fatalf("unexpected latest event: %+v", resp.Events[0])
	}
	if resp.Events[1].Action != "device-expired" || resp.Events[1].Actor != "token-administrator" {
		t.Fatalf("unexpected expire event: %+v", resp.Events[1])
	}
	if resp.Events[2].Action != "device-renamed" || resp.Events[2].Actor != "alice@example.com" || resp.Events[2].NewName != "build-prod-01" || !strings.Contains(resp.Events[2].Details, "build-01 renamed to build-prod-01 (#7)") {
		t.Fatalf("unexpected rename event: %+v", resp.Events[2])
	}
}

func TestDeviceAuditRetentionBound(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	svc, err := loadDeviceAuditService(filepath.Join(dir, "device-audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.close()

	for i := 0; i < 530; i++ {
		if err := svc.record(deviceAudit{
			At:       time.Now().UTC().Format(time.RFC3339),
			Actor:    "alice@example.com",
			Action:   "device-renamed",
			DeviceID: fmt.Sprintf("%d", i+1),
			Device:   fmt.Sprintf("dev-%d", i),
			NewName:  fmt.Sprintf("dev-%d-new", i),
		}); err != nil {
			t.Fatalf("record %d failed: %v", i, err)
		}
	}
	entries := svc.entries()
	if len(entries) != maxAuditRetention {
		t.Fatalf("expected %d retained entries, got %d", maxAuditRetention, len(entries))
	}
	if entries[0].DeviceID != "19" || entries[len(entries)-1].DeviceID != "530" {
		t.Fatalf("unexpected retention window: first=%s last=%s", entries[0].DeviceID, entries[len(entries)-1].DeviceID)
	}
}

func TestAuditUnifiedMergeBridgeDiffsFiltersAndPagination(t *testing.T) {
	a, cookie, csrf, _ := bridgeFixture(t)
	now := time.Now().UTC()

	// Seed workflow audit entries directly.
	a.workflow = &workflow{
		state: workflowState{
			Version:  1,
			Revision: 10,
			Audit: []workflowAudit{
				{At: now.Add(-48 * time.Hour).Format(time.RFC3339), Actor: "bob@example.com", Action: "company-approved", Proposal: "dev@example.com", Revision: 9},
				{At: now.Add(-2 * time.Hour).Format(time.RFC3339), Actor: "alice@example.com", Action: "approved", Proposal: "prop-42", Revision: 10},
			},
		},
	}

	// Make two consecutive bridge updates on test-gateway to verify added/removed diffs.
	if r := call(a, "POST", "/api/bridge-config", `{"id":"test-gateway","revision":1,"enabled":true,"allowed_users":["alice@example.com","carol@example.com"]}`, cookie, csrf, a.o.origin, "127.0.0.1:18100"); r.Code != 200 {
		t.Fatalf("bridge save 1 failed: %d %s", r.Code, r.Body.String())
	}
	if r := call(a, "POST", "/api/bridge-config", `{"id":"test-gateway","revision":2,"enabled":true,"allowed_users":["alice@example.com","bob@example.com"]}`, cookie, csrf, a.o.origin, "127.0.0.1:18100"); r.Code != 200 {
		t.Fatalf("bridge save 2 failed: %d %s", r.Code, r.Body.String())
	}

	// Verify GET /api/bridge-config includes added/removed account diffs.
	br := call(a, "GET", "/api/bridge-config", "", cookie, "", "", "127.0.0.1:18100")
	if br.Code != 200 {
		t.Fatalf("GET /api/bridge-config failed: %d", br.Code)
	}
	var brView struct {
		Audit []bridgeAudit `json:"audit"`
	}
	if err := json.Unmarshal(br.Body.Bytes(), &brView); err != nil {
		t.Fatal(err)
	}
	if len(brView.Audit) != 2 {
		t.Fatalf("expected 2 bridge audit entries, got %d", len(brView.Audit))
	}
	if strings.Join(brView.Audit[1].AddedAccounts, ",") != "bob@example.com" || strings.Join(brView.Audit[1].RemovedAccounts, ",") != "carol@example.com" {
		t.Fatalf("unexpected bridge diff: added=%v removed=%v", brView.Audit[1].AddedAccounts, brView.Audit[1].RemovedAccounts)
	}

	// Record a device audit entry.
	if err := a.deviceAudit.record(deviceAudit{
		At:       now.Add(-1 * time.Hour).Format(time.RFC3339),
		Actor:    "alice@example.com",
		Action:   "device-expired",
		DeviceID: "3",
		Device:   "design-desktop",
	}); err != nil {
		t.Fatal(err)
	}

	// Fetch unified list and verify count, ordering, and facets.
	w := call(a, "GET", "/api/audit", "", cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/audit failed: %d %s", w.Code, w.Body.String())
	}
	var all auditResponse
	if err := json.Unmarshal(w.Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	if all.Total != 5 || len(all.Events) != 5 {
		t.Fatalf("expected 5 unified events, got total=%d len=%d", all.Total, len(all.Events))
	}
	// Latest event should be bridge rev 3 with +bob@example.com, -carol@example.com.
	if all.Events[0].Category != "bridge" || !strings.Contains(all.Events[0].Details, "+bob@example.com") || !strings.Contains(all.Events[0].Details, "-carol@example.com") {
		t.Fatalf("unexpected latest unified event: %+v", all.Events[0])
	}

	// Filter by category=access
	w = call(a, "GET", "/api/audit?category=access", "", cookie, "", "", "127.0.0.1:18100")
	var acc auditResponse
	_ = json.Unmarshal(w.Body.Bytes(), &acc)
	if acc.Total != 2 {
		t.Fatalf("expected 2 access events, got %d", acc.Total)
	}
	if acc.Events[0].Action != "approved" || acc.Events[0].Details != "Proposal prop-42 applied · revision 10" {
		t.Fatalf("unexpected formatted approved event: %+v", acc.Events[0])
	}

	// Filter by query text matching removed account email
	w = call(a, "GET", "/api/audit?q=carol@example.com", "", cookie, "", "", "127.0.0.1:18100")
	var qResp auditResponse
	_ = json.Unmarshal(w.Body.Bytes(), &qResp)
	if qResp.Total != 2 {
		t.Fatalf("expected 2 events matching carol@example.com, got %d", qResp.Total)
	}

	// Filter by actor and time range (24h should exclude the 48h-old bob event)
	w = call(a, "GET", "/api/audit?actor=bob@example.com&range=24h", "", cookie, "", "", "127.0.0.1:18100")
	var rangeResp auditResponse
	_ = json.Unmarshal(w.Body.Bytes(), &rangeResp)
	if rangeResp.Total != 0 {
		t.Fatalf("expected 0 bob events in 24h, got %d", rangeResp.Total)
	}

	// Pagination
	w = call(a, "GET", "/api/audit?limit=2&offset=2", "", cookie, "", "", "127.0.0.1:18100")
	var pageResp auditResponse
	_ = json.Unmarshal(w.Body.Bytes(), &pageResp)
	if pageResp.Total != 5 || len(pageResp.Events) != 2 || pageResp.Offset != 2 || pageResp.Limit != 2 {
		t.Fatalf("unexpected pagination response: total=%d len=%d offset=%d limit=%d", pageResp.Total, len(pageResp.Events), pageResp.Offset, pageResp.Limit)
	}

	// Invalid filter rejected with 400
	if w := call(a, "GET", "/api/audit?category=invalid", "", cookie, "", "", "127.0.0.1:18100"); w.Code != 400 {
		t.Fatalf("expected 400 for invalid category, got %d", w.Code)
	}
}

func TestAuditExportCSVFormulaEscapingJSONAndAuth(t *testing.T) {
	a := testApp(t, "http://127.0.0.1:1", true)
	cookie, _ := authorized(t, a)

	// Unauthenticated requests rejected with 401
	if w := call(a, "GET", "/api/audit", "", "", "", "", "127.0.0.1:18100"); w.Code != 401 {
		t.Fatalf("unauthenticated /api/audit status %d", w.Code)
	}
	if w := call(a, "GET", "/api/audit/export?format=csv", "", "", "", "", "127.0.0.1:18100"); w.Code != 401 {
		t.Fatalf("unauthenticated /api/audit/export status %d", w.Code)
	}

	// Member sessions rejected with 403
	member := session{id: "member-audit", csrf: "member-csrf", email: "member@example.com", member: true, expires: time.Now().Add(time.Hour)}
	a.sessions[member.id] = member
	memberCookie := a.sessionCookieName() + "=" + member.id
	if w := call(a, "GET", "/api/audit", "", memberCookie, "", "", "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("member /api/audit status %d", w.Code)
	}
	if w := call(a, "GET", "/api/audit/export?format=json", "", memberCookie, "", "", "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("member /api/audit/export status %d", w.Code)
	}

	// Seed entries with formula-injection prefixes (=, +, -, @)
	now := time.Now().UTC()
	for _, entry := range []deviceAudit{
		{At: now.Add(-4 * time.Minute).Format(time.RFC3339), Actor: "=cmd|' /C calc'!A0", Action: "device-renamed", DeviceID: "1", Device: "+evil", NewName: "safe"},
		{At: now.Add(-3 * time.Minute).Format(time.RFC3339), Actor: "-danger@example.com", Action: "device-expired", DeviceID: "2", Device: "@mention"},
		{At: now.Add(-2 * time.Minute).Format(time.RFC3339), Actor: "alice@example.com", Action: "device-deleted", DeviceID: "3", Device: "normal-box"},
	} {
		if err := a.deviceAudit.record(entry); err != nil {
			t.Fatal(err)
		}
	}

	// CSV export
	csvResp := call(a, "GET", "/api/audit/export?format=csv&category=device", "", cookie, "", "", "127.0.0.1:18100")
	if csvResp.Code != 200 {
		t.Fatalf("CSV export failed: %d %s", csvResp.Code, csvResp.Body.String())
	}
	if !strings.Contains(csvResp.Header().Get("Content-Type"), "text/csv") || !strings.Contains(csvResp.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("unexpected CSV headers: %v", csvResp.Header())
	}
	rows, err := csv.NewReader(strings.NewReader(csvResp.Body.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("expected header + 3 rows, got %d", len(rows))
	}
	// Row 3 (oldest): actor starts with '=', target starts with '+'
	if !strings.HasPrefix(rows[3][3], "'=") || !strings.HasPrefix(rows[3][4], "'+") {
		t.Fatalf("formula injection not escaped in row 3: actor=%q target=%q", rows[3][3], rows[3][4])
	}
	// Row 2: actor starts with '-', target starts with '@'
	if !strings.HasPrefix(rows[2][3], "'-") || !strings.HasPrefix(rows[2][4], "'@") {
		t.Fatalf("formula injection not escaped in row 2: actor=%q target=%q", rows[2][3], rows[2][4])
	}
	// Row 1: normal actor untouched
	if rows[1][3] != "alice@example.com" {
		t.Fatalf("normal cell unexpectedly modified: %q", rows[1][3])
	}

	// JSON export with actor filter
	jsonResp := call(a, "GET", "/api/audit/export?format=json&actor=alice@example.com", "", cookie, "", "", "127.0.0.1:18100")
	if jsonResp.Code != 200 {
		t.Fatalf("JSON export failed: %d", jsonResp.Code)
	}
	if !strings.Contains(jsonResp.Header().Get("Content-Disposition"), "tailgate-audit-logs.json") {
		t.Fatalf("missing JSON attachment header: %v", jsonResp.Header())
	}
	var exported struct {
		Total  int          `json:"total"`
		Events []auditEvent `json:"events"`
	}
	if err := json.Unmarshal(jsonResp.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if exported.Total != 1 || len(exported.Events) != 1 || exported.Events[0].Actor != "alice@example.com" {
		t.Fatalf("unexpected JSON export payload: %+v", exported)
	}

	// Unsupported format rejected
	if w := call(a, "GET", "/api/audit/export?format=xml", "", cookie, "", "", "127.0.0.1:18100"); w.Code != 400 {
		t.Fatalf("expected 400 for unsupported format, got %d", w.Code)
	}
}

func TestMachineActionSucceedsWhenDeviceAuditWriteFails(t *testing.T) {
	deleted := false
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET":
			_, _ = io.WriteString(w, `{"node":{"id":"7","givenName":"build-01"}}`)
		case r.Method == "DELETE":
			deleted = true
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(500)
		}
	}))
	defer u.Close()

	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "device-audit.json")
	a, err := newApp(options{
		listen:          "127.0.0.1:18100",
		origin:          "http://127.0.0.1:18100",
		upstream:        u.URL,
		keyFile:         credential(t, "api", testKey),
		loginFile:       credential(t, "login", testLogin),
		deviceAuditFile: auditPath,
		writes:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.deviceAudit.close()

	// Point the store at a missing directory so the post-mutation audit write fails.
	a.deviceAudit.store.path = filepath.Join(dir, "missing", "device-audit.json")

	cookie, csrf := authorized(t, a)
	w := call(a, "POST", "/api/machines/7/delete", `{"confirmation":"build-01"}`, cookie, csrf, a.o.origin, "127.0.0.1:18100")
	if !deleted {
		t.Fatalf("expected upstream delete to be invoked")
	}
	if w.Code != 200 {
		t.Fatalf("expected 200 when audit storage fails after Headscale delete, got %d %s", w.Code, w.Body.String())
	}
}

func TestAuditActionAndDateFiltersAndValidation(t *testing.T) {
	a := testApp(t, "http://127.0.0.1:1", true)
	cookie, _ := authorized(t, a)

	for _, entry := range []deviceAudit{
		{At: "2026-12-01T10:00:00Z", Actor: "alice@example.com", Action: "device-renamed", DeviceID: "1", Device: "box-1", NewName: "box-one"},
		{At: "2026-12-05T15:30:00Z", Actor: "bob@example.com", Action: "device-expired", DeviceID: "2", Device: "box-2"},
		{At: "2026-12-10T20:45:00Z", Actor: "alice@example.com", Action: "device-routes-updated", DeviceID: "3", Device: "exit-1", AddedRoutes: []string{"10.30.0.0/16"}},
	} {
		if err := a.deviceAudit.record(entry); err != nil {
			t.Fatal(err)
		}
	}

	// Filter by exact action on /api/audit
	w := call(a, "GET", "/api/audit?action=device-routes-updated", "", cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/audit?action=device-routes-updated failed: %d %s", w.Code, w.Body.String())
	}
	var resp auditResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 1 || len(resp.Events) != 1 || resp.Events[0].Action != "device-routes-updated" {
		t.Fatalf("unexpected action filter result: %+v", resp)
	}
	if len(resp.Actions) != 3 {
		t.Fatalf("expected 3 action facets, got %v", resp.Actions)
	}

	// Filter by custom from and to date bounds on /api/audit
	w = call(a, "GET", "/api/audit?from=2026-12-02&to=2026-12-08", "", cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/audit?from&to failed: %d %s", w.Code, w.Body.String())
	}
	resp = auditResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 1 || len(resp.Events) != 1 || resp.Events[0].Action != "device-expired" {
		t.Fatalf("unexpected custom date range result: %+v", resp)
	}

	// Same-day range (from == to) is valid and inclusive of the whole day
	w = call(a, "GET", "/api/audit?from=2026-12-10&to=2026-12-10", "", cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/audit same-day failed: %d %s", w.Code, w.Body.String())
	}
	resp = auditResponse{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.Total != 1 || resp.Events[0].DeviceID != "3" {
		t.Fatalf("unexpected same-day result: %+v", resp)
	}

	// /api/audit/export honors action, from, and to for both JSON and CSV
	jsonExp := call(a, "GET", "/api/audit/export?format=json&action=device-expired&from=2026-12-01&to=2026-12-10", "", cookie, "", "", "127.0.0.1:18100")
	if jsonExp.Code != 200 {
		t.Fatalf("JSON export with action/date failed: %d %s", jsonExp.Code, jsonExp.Body.String())
	}
	var exported struct {
		Total  int          `json:"total"`
		Events []auditEvent `json:"events"`
	}
	if err := json.Unmarshal(jsonExp.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if exported.Total != 1 || len(exported.Events) != 1 || exported.Events[0].Action != "device-expired" {
		t.Fatalf("unexpected JSON export result: %+v", exported)
	}

	csvExp := call(a, "GET", "/api/audit/export?format=csv&from=2026-12-09&to=2026-12-10", "", cookie, "", "", "127.0.0.1:18100")
	if csvExp.Code != 200 {
		t.Fatalf("CSV export with date range failed: %d %s", csvExp.Code, csvExp.Body.String())
	}
	rows, err := csv.NewReader(strings.NewReader(csvExp.Body.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[1][2] != "device-routes-updated" {
		t.Fatalf("unexpected CSV export rows: %v", rows)
	}

	// Inverted custom range (from > to) rejected with HTTP 400 on both endpoints
	if w := call(a, "GET", "/api/audit?from=2026-12-12&to=2026-12-10", "", cookie, "", "", "127.0.0.1:18100"); w.Code != 400 {
		t.Fatalf("expected 400 for inverted date range on /api/audit, got %d %s", w.Code, w.Body.String())
	}
	if w := call(a, "GET", "/api/audit/export?format=json&from=2026-12-12&to=2026-12-10", "", cookie, "", "", "127.0.0.1:18100"); w.Code != 400 {
		t.Fatalf("expected 400 for inverted date range on /api/audit/export, got %d %s", w.Code, w.Body.String())
	}
}

func TestMachineRoutesRecordsStructuredDeviceAuditDemoAndUpstream(t *testing.T) {
	// 1. Demo mode
	demoApp, err := newApp(options{listen: "127.0.0.1:18100", origin: "http://127.0.0.1:18100", demo: true})
	if err != nil {
		t.Fatal(err)
	}
	// exit-london (#4) starts with ["0.0.0.0/0", "::/0", "10.20.0.0/16"] and advertises "10.30.0.0/16".
	// Add 10.30.0.0/16 and remove 10.20.0.0/16.
	if w := call(demoApp, "POST", "/api/machines/4/routes", `{"routes":["0.0.0.0/0","::/0","10.30.0.0/16"]}`, "", "local-demo", demoApp.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("demo route update failed: %d %s", w.Code, w.Body.String())
	}
	w := call(demoApp, "GET", "/api/audit?category=device&action=device-routes-updated&q=10.20.0.0/16", "", "", "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("demo GET /api/audit failed: %d %s", w.Code, w.Body.String())
	}
	var demoResp auditResponse
	if err := json.Unmarshal(w.Body.Bytes(), &demoResp); err != nil {
		t.Fatal(err)
	}
	if demoResp.Total != 1 {
		t.Fatalf("expected 1 route event matching removed CIDR in demo mode, got %+v", demoResp)
	}
	ev := demoResp.Events[0]
	if ev.Actor != "preview-administrator" || ev.DeviceID != "4" || ev.DeviceName != "exit-london" {
		t.Fatalf("unexpected demo route event metadata: %+v", ev)
	}
	if strings.Join(ev.AddedRoutes, ",") != "10.30.0.0/16" || strings.Join(ev.RemovedRoutes, ",") != "10.20.0.0/16" {
		t.Fatalf("unexpected demo route diffs: added=%v removed=%v", ev.AddedRoutes, ev.RemovedRoutes)
	}
	if ev.Details != "Updated routes for exit-london (#4) · +10.30.0.0/16, -10.20.0.0/16" {
		t.Fatalf("unexpected demo route details: %q", ev.Details)
	}

	// 2. Upstream mode
	currentRoutes := []string{"10.20.0.0/16"}
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/node/4":
			respond(w, 200, map[string]any{
				"node": node{
					ID:              "4",
					GivenName:       "exit-london",
					Routes:          currentRoutes,
					AvailableRoutes: []string{"10.20.0.0/16", "10.30.0.0/16"},
				},
			})
		case r.Method == "POST" && r.URL.Path == "/api/v1/node/4/approve_routes":
			var body struct {
				Routes []string `json:"routes"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			currentRoutes = body.Routes
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer u.Close()

	upApp := testApp(t, u.URL, true)
	cookie, csrf := authorized(t, upApp)
	if w := call(upApp, "POST", "/api/machines/4/routes", `{"routes":["10.30.0.0/16"]}`, cookie, csrf, upApp.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("upstream route update failed: %d %s", w.Code, w.Body.String())
	}
	w = call(upApp, "GET", "/api/audit?action=device-routes-updated&q=10.30.0.0/16", "", cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("upstream GET /api/audit failed: %d %s", w.Code, w.Body.String())
	}
	var upResp auditResponse
	if err := json.Unmarshal(w.Body.Bytes(), &upResp); err != nil {
		t.Fatal(err)
	}
	if upResp.Total != 1 || upResp.Events[0].Details != "Updated routes for exit-london (#4) · +10.30.0.0/16, -10.20.0.0/16" {
		t.Fatalf("unexpected upstream route audit event: %+v", upResp)
	}
}

func TestAuditCollectsMemberAuditEvents(t *testing.T) {
	a := testApp(t, "http://127.0.0.1:1", true)
	cookie, _ := authorized(t, a)
	now := time.Now().UTC()

	a.workflow = &workflow{
		state: workflowState{
			Version:  1,
			Revision: 5,
			Audit: []workflowAudit{
				{At: now.Add(-3 * time.Hour).Format(time.RFC3339), Actor: "admin@example.com", Action: "company-approved", Proposal: "req-1", Revision: 5},
			},
			MemberAudit: []workflowAudit{
				{At: now.Add(-4 * time.Hour).Format(time.RFC3339), Actor: "carol@example.com", Action: "company-requested", Proposal: "req-1", Revision: 4},
				{At: now.Add(-2 * time.Hour).Format(time.RFC3339), Actor: "carol@example.com", Action: "company-request-edited", Proposal: "req-1", Revision: 5},
				{At: now.Add(-1 * time.Hour).Format(time.RFC3339), Actor: "dave@example.com", Action: "company-request-cancelled", Proposal: "req-2", Revision: 5},
			},
		},
	}

	w := call(a, "GET", "/api/audit?category=access", "", cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/audit?category=access failed: %d %s", w.Code, w.Body.String())
	}
	var resp auditResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 4 || len(resp.Events) != 4 {
		t.Fatalf("expected 4 access events including MemberAudit, got total=%d len=%d", resp.Total, len(resp.Events))
	}
	actionSet := map[string]bool{}
	for _, act := range resp.Actions {
		actionSet[act] = true
	}
	for _, expected := range []string{"company-approved", "company-requested", "company-request-edited", "company-request-cancelled"} {
		if !actionSet[expected] {
			t.Fatalf("missing action facet %q in %v", expected, resp.Actions)
		}
	}

	// Filtering by member action returns the exact event
	w = call(a, "GET", "/api/audit?action=company-request-cancelled", "", cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/audit?action=company-request-cancelled failed: %d %s", w.Code, w.Body.String())
	}
	resp = auditResponse{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.Total != 1 || resp.Events[0].Actor != "dave@example.com" || resp.Events[0].Category != "access" {
		t.Fatalf("unexpected filtered member audit event: %+v", resp)
	}
}

func TestRouteAuditPersistsInWorkflowLedgerWithoutDeviceAuditFile(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.o.writes = true
	f.a.o.accessWrites = true
	f.a.workflow.state.Plan.Devices = []string{"1"}
	f.nodes[0].AvailableRoutes = []string{"10.20.0.0/16", "10.30.0.0/16"}
	f.nodes[0].Routes = []string{"10.20.0.0/16"}
	// Ensure no --device-audit-file is configured (matches default workflow deployment).
	if f.a.deviceAudit.store != nil {
		t.Fatalf("expected in-memory deviceAudit in default fixture")
	}

	if w := call(f.a, "POST", "/api/machines/1/routes", `{"routes":["10.30.0.0/16"]}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("route update failed: %d %s", w.Code, w.Body.String())
	}

	// Verify persisted durably in approvals.json and surfaced once under category=device.
	var persisted workflowState
	raw, err := os.ReadFile(f.ledgerPath)
	if err != nil || json.Unmarshal(raw, &persisted) != nil {
		t.Fatalf("failed reading workflow ledger: %v", err)
	}
	if len(persisted.Audit) != 1 || persisted.Audit[0].Action != "device-routes-updated" || !strings.Contains(persisted.Audit[0].Detail, "+10.30.0.0/16, -10.20.0.0/16") {
		t.Fatalf("expected durable route audit in workflow ledger, got %+v", persisted.Audit)
	}
	w := call(f.a, "GET", "/api/audit?category=device&action=device-routes-updated", "", f.cookie, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/audit failed: %d %s", w.Code, w.Body.String())
	}
	var resp auditResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 1 || len(resp.Events) != 1 || resp.Events[0].Category != "device" || resp.Events[0].DeviceID != "1" {
		t.Fatalf("expected 1 non-duplicated device route event, got %+v", resp)
	}
}

func TestDeviceKeyExpiryAuditEvents(t *testing.T) {
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			_, _ = io.WriteString(w, `{"node":{"id":"9","givenName":"exit-london"}}`)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer u.Close()

	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "device-audit.json")
	opts := options{
		listen:          "127.0.0.1:18100",
		origin:          "http://127.0.0.1:18100",
		upstream:        u.URL,
		keyFile:         credential(t, "api", testKey),
		loginFile:       credential(t, "login", testLogin),
		deviceAuditFile: auditPath,
		writes:          true,
	}
	a, err := newApp(opts)
	if err != nil {
		t.Fatal(err)
	}
	cookie, csrf := authorized(t, a)
	if w := call(a, "POST", "/api/machines/9/expiry", `{"mode":"disable","confirmation":"exit-london"}`, cookie, csrf, a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("disable expiry failed: %d %s", w.Code, w.Body.String())
	}
	if w := call(a, "POST", "/api/machines/9/expiry", `{"mode":"enable","confirmation":"exit-london"}`, cookie, csrf, a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("enable expiry failed: %d %s", w.Code, w.Body.String())
	}
	a.deviceAudit.close()

	restarted, err := newApp(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.deviceAudit.close()
	cookie2, _ := authorized(t, restarted)

	w := call(restarted, "GET", "/api/audit?category=device", "", cookie2, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/audit failed: %d %s", w.Code, w.Body.String())
	}
	var resp auditResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 2 || len(resp.Events) != 2 {
		t.Fatalf("expected 2 device expiry events, got %d", resp.Total)
	}
	if resp.Events[0].Action != "device-expiry-enabled" || resp.Events[0].Details != "Enabled key expiry for exit-london (#9)" {
		t.Fatalf("unexpected enabled event: %+v", resp.Events[0])
	}
	if resp.Events[1].Action != "device-expiry-disabled" || resp.Events[1].Details != "Disabled key expiry for exit-london (#9)" {
		t.Fatalf("unexpected disabled event: %+v", resp.Events[1])
	}
}
