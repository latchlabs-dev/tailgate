package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func memberSession(t *testing.T, a *app, email, subject string, member bool) (string, string) {
	t.Helper()
	w := httptest.NewRecorder()
	s, ok := a.issueRoleSession(w, email, subject, time.Now().Add(time.Hour), member)
	if !ok {
		t.Fatal("session not issued")
	}
	c := w.Result().Cookies()[0]
	return c.Name + "=" + c.Value, s.csrf
}
func memberFixture(t *testing.T) (*approvalFixture, string, string, string, string) {
	f := newApprovalFixture(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	member, token := memberSession(t, f.a, "alice@example.com", "alice-subject", true)
	admin, adminToken := memberSession(t, f.a, "admin@example.com", "admin-subject", false)
	return f, member, token, admin, adminToken
}
func TestMemberCannotReadInventoryOrApproveAndCannotForgeIdentity(t *testing.T) {
	f, member, csrf, _, _ := memberFixture(t)
	for _, path := range []string{"/api/snapshot", "/api/workflow", "/api/workflow/approve", "/api/requests/review", "/api/machines/1/delete"} {
		method := "GET"
		if strings.Contains(path, "approve") || strings.Contains(path, "review") || strings.Contains(path, "delete") {
			method = "POST"
		}
		w := call(f.a, method, path, `{}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
		if w.Code != 403 {
			t.Fatalf("member reached %s: %d", path, w.Code)
		}
	}
	for _, payload := range []string{`{"reason":"Work","subject":"bob-subject"}`, `{"reason":"Work","email":"bob@example.com"}`, `{"reason":"Work","status":"approved"}`} {
		if w := call(f.a, "POST", "/api/member/request", payload, member, csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 400 {
			t.Fatal("client supplied identity accepted")
		}
	}
	if w := call(f.a, "POST", "/api/member/request", `{"reason":"Work"}`, member, "bad-csrf", f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatal("missing CSRF accepted")
	}
	if w := call(f.a, "GET", "/api/member", "", "", "", "", "127.0.0.1:18100"); w.Code != 401 {
		t.Fatal("anonymous request history exposed")
	}
}
func TestCompanyRequestPersistsIsPrivateAndReviewNeverGrantsNetworkAccess(t *testing.T) {
	f, member, csrf, admin, adminCSRF := memberFixture(t)
	submit := func() *httptest.ResponseRecorder {
		return call(f.a, "POST", "/api/member/request", `{"reason":"Need the work dashboard"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	}
	if w := submit(); w.Code != 201 {
		t.Fatalf("submit: %d %s", w.Code, w.Body.String())
	}
	if w := submit(); w.Code != 200 || len(f.a.workflow.state.Requests) != 1 {
		t.Fatal("duplicate request created")
	}
	id := f.a.workflow.state.Requests[0].ID
	other, _ := memberSession(t, f.a, "bob@example.com", "bob-subject", true)
	w := call(f.a, "GET", "/api/member", "", other, "", "", "127.0.0.1:18100")
	if strings.Contains(w.Body.String(), id) || strings.Contains(w.Body.String(), "alice@example.com") {
		t.Fatal("another member's request exposed")
	}
	view, err := f.a.workflowSnapshot(context.Background())
	if err != nil || len(view.Requests) != 1 || view.Requests[0].Email != "alice@example.com" {
		t.Fatal("request absent from administrator queue")
	}
	payload := `{"id":"` + id + `","decision":"approved","note":"Please set up your laptop"}`
	w = call(f.a, "POST", "/api/requests/review", payload, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("review: %d %s", w.Code, w.Body.String())
	}
	if len(f.mutations) != 0 || f.policy != `{"grants":[]}` || f.a.workflow.state.Revision != 0 {
		t.Fatal("company request changed network permissions")
	}
	var stored workflowState
	b, _ := os.ReadFile(f.ledgerPath)
	if json.Unmarshal(b, &stored) != nil || stored.Requests[0].Status != "approved" || stored.Requests[0].Reviewer != "admin@example.com [admin-subject]" {
		t.Fatal("review did not persist")
	}
	w = call(f.a, "GET", "/api/member", "", member, "", "", "127.0.0.1:18100")
	if !strings.Contains(w.Body.String(), `"approved":true`) || strings.Contains(w.Body.String(), "admin@example.com") {
		t.Fatal("wrong member projection")
	}
	w = call(f.a, "POST", "/api/requests/review", payload, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 409 {
		t.Fatal("review can be repeated or overwritten")
	}
	// Reload from disk under the same permissions and locking rules as a restart.
	f.a.workflow.store.close()
	store, err := openPrivateState(f.ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	f.a.workflow.store = store
	var reloaded workflowState
	if ok, err := store.read(&reloaded); !ok || err != nil || reloaded.Requests[0].Status != "approved" {
		t.Fatal("request lost at restart")
	}
}
func TestFailedCompanyReviewDoesNotPublishAnApproval(t *testing.T) {
	f, member, csrf, admin, adminCSRF := memberFixture(t)
	call(f.a, "POST", "/api/member/request", `{"reason":"Work"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	id := f.a.workflow.state.Requests[0].ID
	original := f.a.workflow.store.path
	f.a.workflow.store.path = original + "/missing/ledger.json"
	w := call(f.a, "POST", "/api/requests/review", `{"id":"`+id+`","decision":"approved"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100")
	f.a.workflow.store.path = original
	if w.Code != 503 || f.a.workflow.state.Requests[0].Status != "pending" {
		t.Fatal("failed write published approval")
	}
}
func TestMemberGoogleFlowAcceptsCompanyAccountWithoutAdminElevation(t *testing.T) {
	f := newGoogleFixture(t)
	workflow := newApprovalFixture(t)
	f.a.workflow = workflow.a.workflow
	f.a.google.memberDomains = map[string]bool{"example.com": true}
	f.mode = "unapproved-email"
	w := call(f.a, "GET", "/auth/google/member/start", "", "", "", "", "admin.example.com")
	u, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != 303 {
		t.Fatalf("member login start %d", w.Code)
	}
	flow := f.a.google.flows[u.Query().Get("state")]
	if !flow.member {
		t.Fatal("member purpose not bound to OAuth state")
	}
	f.nonce, f.verifier = flow.nonce, flow.verifier
	c := w.Result().Cookies()[0]
	w = f.callback(u.Query().Get("state"), c.Name+"="+c.Value)
	if w.Code != 303 || w.Header().Get("Location") != "/start" || sessionCookie(w) == nil {
		t.Fatalf("company account denied: %d %s", w.Code, w.Header().Get("Location"))
	}
	member := sessionCookie(w)
	s := f.a.sessions[member.Value]
	if member.MaxAge < int(googleSessionTTL.Seconds())-5 || member.MaxAge > int(googleSessionTTL.Seconds()) || time.Until(s.expires) < googleSessionTTL-5*time.Second || time.Until(s.expires) > googleSessionTTL {
		t.Fatal("company session did not receive the eight-hour lifetime")
	}
	if !s.member || f.a.google.allowed(s.email) || len(f.a.google.identities.Accounts) != 0 {
		t.Fatal("company login elevated or consumed an administrator pin")
	}
	w = call(f.a, "GET", "/api/snapshot", "", member.Name+"="+member.Value, "", "", "admin.example.com")
	if w.Code != 403 {
		t.Fatal("signed company session reached administrator data")
	}
	// A member query cannot loosen the admin verifier or create a member purpose.
	state, binding := f.start(t)
	w = f.callback(state, binding)
	assertGoogleRejection(t, w)
}
func TestMemberGoogleRequiresVerifiedCompanyDomainAndUnchangedTokenValidation(t *testing.T) {
	f := newGoogleFixture(t)
	f.a.google.memberDomains = map[string]bool{"example.com": true}
	for _, mode := range []string{"valid", "unverified", "wrong-domain", "missing-domain", "wrong-audience", "bad-nonce"} {
		claims := f.claims("member-nonce")
		claims["email"] = "member@example.com"
		switch mode {
		case "unverified":
			claims["email_verified"] = false
		case "wrong-domain":
			claims["email"] = "member@elsewhere.example"
			claims["hd"] = "elsewhere.example"
		case "missing-domain":
			claims["hd"] = ""
		case "wrong-audience":
			claims["aud"] = "other-client"
		case "bad-nonce":
			claims["nonce"] = "wrong"
		}
		token := f.sign(t, map[string]string{"alg": "RS256", "kid": "test-key"}, claims)
		_, err := f.a.google.validateRoleIDToken(context.Background(), token, "member-nonce", true)
		if (err == nil) != (mode == "valid") {
			t.Fatalf("wrong token result for %s", mode)
		}
	}
	f.a.google.memberDomains = nil
	s, cookie := memberSession(t, f.a, "member@example.com", "member-subject", true)
	w := call(f.a, http.MethodGet, "/api/member", "", s, cookie, "", "admin.example.com")
	if w.Code != 401 {
		t.Fatal("removed company domain kept its session")
	}
}
func TestOnboardingAssetRouteServedWithJavaScriptMIME(t *testing.T) {
	f, _, _, _, _ := memberFixture(t)
	w := call(f.a, http.MethodGet, "/onboarding.js", "", "", "", f.a.o.origin, "127.0.0.1:18100")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /onboarding.js status %d, want 200", w.Code)
	}
	if got := w.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Fatalf("GET /onboarding.js content-type %q, want text/javascript; charset=utf-8", got)
	}
	if !strings.Contains(w.Body.String(), "TailgateOnboarding") {
		t.Fatal("GET /onboarding.js missing TailgateOnboarding module")
	}
}
func TestApprovedMemberDevicesIncludeOnlineOSAndLastSeenOnlyForOwner(t *testing.T) {
	f, member, csrf, admin, adminCSRF := memberFixture(t)
	lastSeen := "2026-12-10T18:30:00Z"
	f.nodes[0].UserIdentity.ProviderID = "https://accounts.google.com/alice-subject"
	f.nodes[0].Online = true
	f.nodes[0].OS = "macOS"
	f.nodes[0].LastSeen = lastSeen
	f.nodes[1].UserIdentity.ProviderID = "https://accounts.google.com/bob-subject"
	f.nodes[1].Online = false
	f.nodes[1].OS = "Windows"
	f.nodes[1].LastSeen = "2026-12-09T12:00:00Z"

	w := call(f.a, http.MethodPost, "/api/member/request", `{"reason":"Work laptop"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 201 {
		t.Fatalf("submit request: %d %s", w.Code, w.Body.String())
	}
	id := f.a.workflow.state.Requests[0].ID
	w = call(f.a, http.MethodPost, "/api/requests/review", `{"id":"`+id+`","decision":"approved"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("approve request: %d %s", w.Code, w.Body.String())
	}

	w = call(f.a, http.MethodGet, "/api/member", "", member, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/member: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "bob@example.com") || strings.Contains(w.Body.String(), "device-2") || strings.Contains(w.Body.String(), "admin@example.com") {
		t.Fatalf("member payload leaked other user or reviewer data: %s", w.Body.String())
	}
	var resp struct {
		Approved         bool `json:"approved"`
		DevicesAvailable bool `json:"devicesAvailable"`
		Devices          []struct {
			Name     string `json:"name"`
			Status   string `json:"status"`
			Online   bool   `json:"online"`
			OS       string `json:"os"`
			LastSeen string `json:"lastSeen"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /api/member: %v", err)
	}
	if !resp.Approved || !resp.DevicesAvailable || len(resp.Devices) != 1 {
		t.Fatalf("unexpected member devices response: %+v", resp)
	}
	d := resp.Devices[0]
	if d.Name != "device-1" || d.Status != "waiting" || !d.Online || d.OS != "macOS" || d.LastSeen != lastSeen {
		t.Fatalf("unexpected device fields: %+v", d)
	}
}
func TestMemberGoogleErrorPreservesMemberFlowAndRecoveryCopy(t *testing.T) {
	f := newGoogleFixture(t)
	workflow := newApprovalFixture(t)
	f.a.workflow = workflow.a.workflow
	f.a.o.publicSite = "https://control.example.com"
	f.a.google.memberDomains = map[string]bool{"corp.example": true}

	startMember := func() (string, string) {
		t.Helper()
		w := call(f.a, "GET", "/auth/google/member/start", "", "", "", "", "admin.example.com")
		if w.Code != http.StatusSeeOther {
			t.Fatalf("member login start %d", w.Code)
		}
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatalf("invalid redirect: %v", err)
		}
		state := u.Query().Get("state")
		flow := f.a.google.flows[state]
		if flow == nil || !flow.member {
			t.Fatal("member flow not stored")
		}
		f.mu.Lock()
		f.nonce, f.verifier = flow.nonce, flow.verifier
		f.mu.Unlock()
		c := w.Result().Cookies()[0]
		return state, c.Name + "=" + c.Value
	}

	assertMemberErrorRedirect := func(w *httptest.ResponseRecorder, wantReason string) *url.URL {
		t.Helper()
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != http.StatusSeeOther || sessionCookie(w) != nil || u.Scheme != "" || u.Host != "" || u.Path != "/auth/google/error" || len(u.Query()) != 3 || u.Query().Get("reason") != wantReason || u.Query().Get("flow") != "member" || !googleReferencePattern.MatchString(u.Query().Get("ref")) {
			t.Fatalf("member rejection did not preserve flow=member (%d %q)", w.Code, w.Header().Get("Location"))
		}
		return u
	}

	// Rejected member callback (account outside company domain) preserves flow=member.
	state, binding := startMember()
	f.mu.Lock()
	f.mode = "unapproved-email"
	f.mu.Unlock()
	w := f.callback(state, binding)
	u := assertMemberErrorRedirect(w, "account-not-approved")
	page := call(f.a, "GET", u.String(), "", "", "", "", "admin.example.com")
	if page.Code != http.StatusForbidden || page.Header().Get("Content-Type") != "text/html; charset=utf-8" || sessionCookie(page) != nil {
		t.Fatalf("member error page unexpected response: %d", page.Code)
	}
	body := page.Body.String()
	for _, expected := range []string{
		"Sign-in unsuccessful",
		"This Google account is not approved for company access. Sign in with your company Google account, or contact your administrator.",
		u.Query().Get("ref"),
		`href="/auth/google/member/start"`,
		`aria-label="Sign in with Google"`,
		`Administrator? <a href="/">Admin login</a>`,
		"https://control.example.com/privacy",
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("member account-not-approved error page missing %q", expected)
		}
	}
	if strings.Contains(body, `href="/auth/google/start"`) || strings.Contains(body, `href="/start"`) {
		t.Fatal("member error page linked to admin retry or /start")
	}

	// Expired member flow with valid binding hash preserves flow=member.
	state, binding = startMember()
	f.a.google.mu.Lock()
	f.a.google.flows[state].expires = time.Now().Add(-time.Minute)
	f.a.google.mu.Unlock()
	w = f.callback(state, binding)
	u = assertMemberErrorRedirect(w, "expired")
	page = call(f.a, "GET", u.String(), "", "", "", "", "admin.example.com")
	body = page.Body.String()
	for _, expected := range []string{
		"Your company sign-in expired. Start a fresh sign-in using the button below.",
		u.Query().Get("ref"),
		`href="/auth/google/member/start"`,
		`Administrator? <a href="/">Admin login</a>`,
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("member expired error page missing %q", expected)
		}
	}

	// Invalid binding hash on a member flow must not trust flow.member.
	state, _ = startMember()
	w = f.callback(state, googleFlowCookie+"="+state+".wrong-binding-token")
	assertGoogleRejection(t, w)

	// Start-time member rejection preserves flow=member.
	req := httptest.NewRequest("GET", "/auth/google/member/start", nil)
	req.Host = "admin.example.com"
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	f.a.handler().ServeHTTP(rec, req)
	assertMemberErrorRedirect(rec, "not-accepted")
}
