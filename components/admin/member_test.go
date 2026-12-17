package main

import (
	"context"
	"encoding/json"
	"fmt"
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

func TestMemberReadProjectionLiveServicesAndTelemetry(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	f.cookie, f.csrf = memberSession(t, f.a, "admin@example.com", "admin-subject", false)
	now := time.Now().UTC()
	f.nodes[0].GivenName = "alice-macbook"
	f.nodes[0].Online = true
	f.nodes[0].LastSeen = now.Format(time.RFC3339)
	f.nodes[0].Expiry = now.Add(148 * 24 * time.Hour).Format(time.RFC3339)
	f.nodes[0].OS = "macOS"
	f.nodes[0].Version = "1.102.5"

	// Add a second waiting device for Alice and a workload device that must be excluded.
	waiting := approvalNode{
		node: node{
			ID:        "3",
			Name:      "alice-iphone",
			GivenName: "alice-iphone",
			IPs:       []string{"100.64.0.51"},
			Online:    false,
			LastSeen:  now.Add(-2 * time.Hour).Format(time.RFC3339),
			Expiry:    now.Add(12 * 24 * time.Hour).Format(time.RFC3339),
		},
		MachineKey: "mkey:test-key-3",
	}
	waiting.UserIdentity.user = user{ID: "1", Email: "alice@example.com", Provider: "oidc"}
	waiting.UserIdentity.ProviderID = "https://accounts.google.com/subject-1"
	workload := approvalNode{
		node: node{
			ID:        "4",
			Name:      "service-host",
			GivenName: "service-host",
			IPs:       []string{"100.64.0.99"},
			Online:    true,
			Tags:      []string{"tag:tailgate-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		},
		MachineKey: "mkey:test-key-4",
	}
	f.nodes = append(f.nodes, waiting, workload)

	// Configure device metadata file to populate OS/OSVersion/Version for alice-iphone.
	metaBytes, _ := json.Marshal(map[string]any{
		"collectedAt": now.Format(time.RFC3339),
		"nodes": map[string]any{
			"3": map[string]string{
				"hostname":  "alice-iphone",
				"os":        "iOS",
				"osVersion": "18.0",
				"version":   "1.102.5",
			},
		},
	})
	f.a.o.deviceMetadataFile = credential(t, "device-metadata.json", string(metaBytes))

	// Approve device 1 and 2 via workflow plan so device 1 is approved with receipt.
	id := f.propose(t, fixturePlan())
	if w := f.request("approve", map[string]string{"id": id}); w.Code != 200 {
		t.Fatalf("approve plan: %d %s", w.Code, w.Body.String())
	}
	// Mark node 4 as a workload receipt.
	f.a.workflow.state.Receipts["4"] = deviceReceipt{
		ID:            "4",
		Fingerprint:   nodeFingerprint(workload),
		Tag:           "tag:tailgate-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Workload:      true,
		EnrollmentTag: "tag:service",
	}
	// Add named services and UserAccess for Alice's subject.
	uid := permissionIdentity("accounts.google.com/subject-1")
	f.a.workflow.state.Services = []serviceDefinition{
		{Name: "Internal dashboard", Destination: "2", Port: "tcp:8443"},
		{Name: "Review SSH", Destination: "2", Port: "tcp:22"},
		{Name: "Admin only", Destination: "2", Port: "tcp:9000"},
	}
	f.a.workflow.state.UserAccess = []userServiceAccess{
		{Destination: "2", Port: "tcp:8443", Users: []string{uid}},
		{Destination: "2", Port: "tcp:22", Users: []string{uid}},
		{Destination: "2", Port: "tcp:9000", Users: []string{}},
	}
	f.a.workflow.state.Requests = []companyRequest{
		{
			ID:         randomToken(),
			Subject:    "subject-1",
			Email:      "alice@example.com",
			Reason:     "Initial onboarding",
			Status:     "approved",
			CreatedAt:  now.Format(time.RFC3339),
			ReviewedAt: now.Format(time.RFC3339),
			Reviewer:   "admin@example.com [admin-subject]",
			AutoAccess: &companyAccess{Service: "Internal dashboard", DestinationID: "2", Port: "tcp:8443"},
		},
	}

	alice, _ := memberSession(t, f.a, "alice@example.com", "subject-1", true)
	w := call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/member: %d %s", w.Code, w.Body.String())
	}
	raw := w.Body.String()
	if strings.Contains(raw, "destination_id") || strings.Contains(raw, "admin@example.com") || strings.Contains(raw, "service-host") || strings.Contains(raw, "device-2") {
		t.Fatalf("member projection leaked internal or non-owned data: %s", raw)
	}
	var resp struct {
		Approved         bool            `json:"approved"`
		DevicesAvailable bool            `json:"devicesAvailable"`
		Services         []memberService `json:"services"`
		Devices          []memberDevice  `json:"devices"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Approved || !resp.DevicesAvailable {
		t.Fatalf("unexpected flags: %+v", resp)
	}
	if len(resp.Services) != 3 || resp.Services[0].Name != "Internal dashboard" || resp.Services[0].Port != "tcp:8443" || resp.Services[1].Name != "Review SSH" || resp.Services[1].Port != "tcp:22" || resp.Services[2].Name != "TCP 443" || resp.Services[2].Port != "tcp:443" {
		t.Fatalf("unexpected live services: %+v", resp.Services)
	}
	if len(resp.Devices) != 2 {
		t.Fatalf("expected 2 owned devices, got %+v", resp.Devices)
	}
	d0, d1 := resp.Devices[0], resp.Devices[1]
	if d0.ID != "1" || d0.Name != "alice-macbook" || d0.Status != "approved" || !d0.Online || len(d0.IPs) != 1 || d0.IPs[0] != "100.64.0.1" || d0.OS != "macOS" || d0.Version != "1.102.5" || d0.Expiry == "" {
		t.Fatalf("unexpected telemetry for device 1: %+v", d0)
	}
	if d1.ID != "3" || d1.Name != "alice-iphone" || d1.Status != "waiting" || d1.Online || len(d1.IPs) != 1 || d1.IPs[0] != "100.64.0.51" || d1.OS != "iOS" || d1.OSVersion != "18.0" || d1.Version != "1.102.5" || d1.LastSeen == "" {
		t.Fatalf("unexpected telemetry for device 3: %+v", d1)
	}
}

func TestMemberDeviceReturnsQuarantinedWhenReceiptExpiredOrTagStripped(t *testing.T) {
	f, _, _, admin, adminCSRF := memberFixture(t)
	f.cookie, f.csrf = admin, adminCSRF
	now := time.Now().UTC()
	id := f.propose(t, fixturePlan())
	if w := f.request("approve", map[string]string{"id": id}); w.Code != 200 {
		t.Fatalf("approve plan: %d %s", w.Code, w.Body.String())
	}
	f.a.workflow.state.Requests = []companyRequest{
		{
			ID:         randomToken(),
			Subject:    "subject-1",
			Email:      "alice@example.com",
			Reason:     "Initial onboarding",
			Status:     "approved",
			CreatedAt:  now.Format(time.RFC3339),
			ReviewedAt: now.Format(time.RFC3339),
			Reviewer:   "admin@example.com [admin-subject]",
		},
	}
	alice, _ := memberSession(t, f.a, "alice@example.com", "subject-1", true)

	// 1. Receipt expired while Headscale node expiry is disabled (0001-01-01...).
	f.nodes[0].Expiry = "0001-01-01T00:00:00Z"
	receipt := f.a.workflow.state.Receipts["1"]
	receipt.Expiry = now.Add(-time.Hour).Format(time.RFC3339)
	f.a.workflow.state.Receipts["1"] = receipt

	w := call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/member (expired receipt): %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Devices []memberDevice `json:"devices"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Devices) != 1 || resp.Devices[0].Status != "quarantined" {
		t.Fatalf("expected quarantined status for expired receipt, got %+v", resp.Devices)
	}

	// 2. Approval tag stripped (needing tag recovery) while Headscale key expiry is >30 days out.
	receipt.Expiry = now.Add(90 * 24 * time.Hour).Format(time.RFC3339)
	f.a.workflow.state.Receipts["1"] = receipt
	f.nodes[0].Expiry = now.Add(90 * 24 * time.Hour).Format(time.RFC3339)
	f.nodes[0].Tags = nil

	w = call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/member (stripped tag): %d %s", w.Code, w.Body.String())
	}
	resp.Devices = nil
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Devices) != 1 || resp.Devices[0].Status != "quarantined" {
		t.Fatalf("expected quarantined status for stripped tag, got %+v", resp.Devices)
	}
}

func TestMemberDeviceUsesEffectiveReceiptExpiry(t *testing.T) {
	f, _, _, admin, adminCSRF := memberFixture(t)
	f.cookie, f.csrf = admin, adminCSRF
	now := time.Now().UTC().Truncate(time.Second)
	id := f.propose(t, fixturePlan())
	if w := f.request("approve", map[string]string{"id": id}); w.Code != 200 {
		t.Fatalf("approve plan: %d %s", w.Code, w.Body.String())
	}
	f.a.workflow.state.Requests = []companyRequest{
		{
			ID:         randomToken(),
			Subject:    "subject-1",
			Email:      "alice@example.com",
			Reason:     "Initial onboarding",
			Status:     "approved",
			CreatedAt:  now.Format(time.RFC3339),
			ReviewedAt: now.Format(time.RFC3339),
			Reviewer:   "admin@example.com [admin-subject]",
		},
	}
	alice, _ := memberSession(t, f.a, "alice@example.com", "subject-1", true)

	fetchExpiry := func(label string) string {
		t.Helper()
		w := call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100")
		if w.Code != 200 {
			t.Fatalf("GET /api/member (%s): %d %s", label, w.Code, w.Body.String())
		}
		var resp struct {
			Devices []memberDevice `json:"devices"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response (%s): %v", label, err)
		}
		if len(resp.Devices) != 1 {
			t.Fatalf("expected 1 device (%s), got %+v", label, resp.Devices)
		}
		return resp.Devices[0].Expiry
	}

	// 1. Empty n.Expiry with receipt.Expiry 10 days from now -> returns receipt.Expiry.
	tenDays := now.Add(10 * 24 * time.Hour).Format(time.RFC3339)
	f.nodes[0].Expiry = ""
	receipt := f.a.workflow.state.Receipts["1"]
	receipt.Expiry = tenDays
	receipt.ExpiryDisabled = false
	f.a.workflow.state.Receipts["1"] = receipt

	if got := fetchExpiry("empty node expiry"); got != tenDays {
		t.Fatalf("expected receipt expiry %q when node expiry is empty, got %q", tenDays, got)
	}

	// 2. Zero n.Expiry (0001-01-01...) with receipt.Expiry 10 days from now -> returns receipt.Expiry.
	f.nodes[0].Expiry = "0001-01-01T00:00:00Z"
	if got := fetchExpiry("zero node expiry"); got != tenDays {
		t.Fatalf("expected receipt expiry %q when node expiry is zero, got %q", tenDays, got)
	}

	// 3. Earlier n.Expiry (5 days) beats 10-day receipt.Expiry.
	fiveDays := now.Add(5 * 24 * time.Hour).Format(time.RFC3339)
	f.nodes[0].Expiry = fiveDays
	if got := fetchExpiry("earlier node expiry"); got != fiveDays {
		t.Fatalf("expected earlier node expiry %q, got %q", fiveDays, got)
	}

	// 4. Later n.Expiry (30 days) loses to earlier 10-day receipt.Expiry.
	f.nodes[0].Expiry = now.Add(30 * 24 * time.Hour).Format(time.RFC3339)
	if got := fetchExpiry("later node expiry"); got != tenDays {
		t.Fatalf("expected earlier receipt expiry %q, got %q", tenDays, got)
	}

	// 5. receipt.ExpiryDisabled = true with empty n.Expiry -> returns "".
	f.nodes[0].Expiry = ""
	receipt.ExpiryDisabled = true
	f.a.workflow.state.Receipts["1"] = receipt
	if got := fetchExpiry("expiry disabled + empty node expiry"); got != "" {
		t.Fatalf("expected empty expiry when receipt.ExpiryDisabled is true and node expiry is empty, got %q", got)
	}

	// 6. receipt.ExpiryDisabled = true with zero n.Expiry -> returns "".
	f.nodes[0].Expiry = "0001-01-01T00:00:00Z"
	if got := fetchExpiry("expiry disabled + zero node expiry"); got != "" {
		t.Fatalf("expected empty expiry when receipt.ExpiryDisabled is true and node expiry is zero, got %q", got)
	}
}

func TestApprovedMemberFollowUpRequestAndBlockedGuard(t *testing.T) {
	f, member, csrf, admin, adminCSRF := memberFixture(t)
	// Initial request and approval.
	w := call(f.a, "POST", "/api/member/request", `{"reason":"Initial dashboard access"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 201 {
		t.Fatalf("initial request: %d %s", w.Code, w.Body.String())
	}
	firstID := f.a.workflow.state.Requests[0].ID
	w = call(f.a, "POST", "/api/requests/review", `{"id":"`+firstID+`","decision":"approved","note":"Welcome"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("approve initial: %d %s", w.Code, w.Body.String())
	}

	// Blocked workflow rejects follow-up request with 409.
	f.a.workflow.state.Blocked = "reconciliation required"
	if w = call(f.a, "POST", "/api/member/request", `{"reason":"Need Staging Postgres"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("expected 409 when blocked, got %d", w.Code)
	}
	f.a.workflow.state.Blocked = ""

	// Approved member can submit one new pending follow-up request.
	w = call(f.a, "POST", "/api/member/request", `{"reason":"Need Staging Postgres"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 201 || len(f.a.workflow.state.Requests) != 2 {
		t.Fatalf("follow-up request failed: %d %s (count=%d)", w.Code, w.Body.String(), len(f.a.workflow.state.Requests))
	}
	secondID := f.a.workflow.state.Requests[1].ID
	if f.a.workflow.state.Requests[0].Status != "approved" || f.a.workflow.state.Requests[1].Status != "pending" {
		t.Fatalf("unexpected request statuses: %+v", f.a.workflow.state.Requests)
	}

	// Duplicate follow-up while pending is idempotent (200) and does not create a third request.
	w = call(f.a, "POST", "/api/member/request", `{"reason":"Another service"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 || len(f.a.workflow.state.Requests) != 2 || !strings.Contains(w.Body.String(), secondID) {
		t.Fatalf("duplicate pending request mishandled: %d %s", w.Code, w.Body.String())
	}

	// Admin can review the follow-up request normally.
	w = call(f.a, "POST", "/api/requests/review", `{"id":"`+secondID+`","decision":"approved","note":"Granted"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 || f.a.workflow.state.Requests[1].Status != "approved" {
		t.Fatalf("admin review of follow-up failed: %d %s", w.Code, w.Body.String())
	}

	// accessWrites=false returns 403.
	f.a.o.accessWrites = false
	if w = call(f.a, "POST", "/api/member/request", `{"reason":"Third service"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 when accessWrites disabled, got %d", w.Code)
	}
}

func TestMemberEditAndCancelPendingRequest(t *testing.T) {
	f, member, csrf, admin, adminCSRF := memberFixture(t)
	other, otherCSRF := memberSession(t, f.a, "bob@example.com", "bob-subject", true)

	w := call(f.a, "POST", "/api/member/request", `{"reason":"Initial typo reson"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 201 {
		t.Fatalf("create request: %d", w.Code)
	}
	reqID := f.a.workflow.state.Requests[0].ID

	// CSRF enforced on edit and cancel.
	if w = call(f.a, "POST", "/api/member/request/edit", `{"id":"`+reqID+`","reason":"Updated"}`, member, "bad-csrf", f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("edit accepted bad CSRF: %d", w.Code)
	}
	if w = call(f.a, "POST", "/api/member/request/cancel", `{"id":"`+reqID+`"}`, member, "bad-csrf", f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("cancel accepted bad CSRF: %d", w.Code)
	}

	// Another user cannot edit or cancel Alice's request.
	if w = call(f.a, "POST", "/api/member/request/edit", `{"id":"`+reqID+`","reason":"Hijack"}`, other, otherCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("other user edited request: %d", w.Code)
	}
	if w = call(f.a, "POST", "/api/member/request/cancel", `{"id":"`+reqID+`"}`, other, otherCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("other user cancelled request: %d", w.Code)
	}

	// Blocked workflow returns 409 on edit and cancel.
	f.a.workflow.state.Blocked = "drift"
	if w = call(f.a, "POST", "/api/member/request/edit", `{"id":"`+reqID+`","reason":"Updated"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("expected 409 on blocked edit, got %d", w.Code)
	}
	if w = call(f.a, "POST", "/api/member/request/cancel", `{"id":"`+reqID+`"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("expected 409 on blocked cancel, got %d", w.Code)
	}
	f.a.workflow.state.Blocked = ""

	// Member edits own pending request.
	w = call(f.a, "POST", "/api/member/request/edit", `{"id":"`+reqID+`","reason":"Need Staging Postgres for Q4 debugging"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 || f.a.workflow.state.Requests[0].Reason != "Need Staging Postgres for Q4 debugging" {
		t.Fatalf("edit failed: %d %s", w.Code, w.Body.String())
	}

	// Member cancels own pending request: removed from ledger for rollback safety while audited.
	w = call(f.a, "POST", "/api/member/request/cancel", `{"id":"`+reqID+`"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 || len(f.a.workflow.state.Requests) != 0 {
		t.Fatalf("cancel failed: %d %s (requests=%+v)", w.Code, w.Body.String(), f.a.workflow.state.Requests)
	}
	if err := validateCompanyRequests(f.a.workflow.state.Requests); err != nil {
		t.Fatalf("ledger failed validation after cancel: %v", err)
	}

	// Verify member request activity is recorded in MemberAudit, not workflow Audit.
	var sawCreate, sawEdit, sawCancel bool
	for _, entry := range f.a.workflow.state.MemberAudit {
		if entry.Action == "company-requested" && entry.Proposal == reqID && entry.Actor == "alice@example.com" {
			sawCreate = true
		}
		if entry.Action == "company-request-edited" && entry.Proposal == reqID && entry.Actor == "alice@example.com" {
			sawEdit = true
		}
		if entry.Action == "company-request-cancelled" && entry.Proposal == reqID && entry.Actor == "alice@example.com" {
			sawCancel = true
		}
	}
	if !sawCreate || !sawEdit || !sawCancel {
		t.Fatalf("missing member audit entries (create=%t edit=%t cancel=%t): %+v", sawCreate, sawEdit, sawCancel, f.a.workflow.state.MemberAudit)
	}
	for _, entry := range f.a.workflow.state.Audit {
		if entry.Action == "company-requested" || entry.Action == "company-request-edited" || entry.Action == "company-request-cancelled" {
			t.Fatalf("member request activity leaked into workflow Audit: %+v", entry)
		}
	}

	// Cannot edit or cancel an already-cancelled (removed) request.
	if w = call(f.a, "POST", "/api/member/request/edit", `{"id":"`+reqID+`","reason":"Too late"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 404 {
		t.Fatalf("edited cancelled request: %d", w.Code)
	}
	if w = call(f.a, "POST", "/api/member/request/cancel", `{"id":"`+reqID+`"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 404 {
		t.Fatalf("cancelled already cancelled request: %d", w.Code)
	}

	// Create and approve a second request, then verify member cannot cancel a reviewed request.
	w = call(f.a, "POST", "/api/member/request", `{"reason":"New request"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 201 {
		t.Fatalf("second request: %d", w.Code)
	}
	req2ID := f.a.workflow.state.Requests[0].ID
	if w = call(f.a, "POST", "/api/requests/review", `{"id":"`+req2ID+`","decision":"approved"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("approve second request: %d", w.Code)
	}
	var sawAdminApproval bool
	for _, entry := range f.a.workflow.state.Audit {
		if entry.Action == "company-approved" && entry.Proposal == req2ID {
			sawAdminApproval = true
		}
	}
	if !sawAdminApproval {
		t.Fatalf("missing admin approval in workflow Audit: %+v", f.a.workflow.state.Audit)
	}
	if w = call(f.a, "POST", "/api/member/request/cancel", `{"id":"`+req2ID+`"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("cancelled approved request: %d", w.Code)
	}
}

func TestMemberDeviceRemovalOwnershipWorkloadAndPolicyFirst(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	f.cookie, f.csrf = memberSession(t, f.a, "admin@example.com", "admin-subject", false)
	f.nodes[0].GivenName = "alice-laptop"

	// Add a workload device to inventory.
	workload := approvalNode{
		node: node{
			ID:        "3",
			Name:      "prod-service",
			GivenName: "prod-service",
			IPs:       []string{"100.64.0.3"},
			Tags:      []string{"tag:tailgate-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		},
		MachineKey: "mkey:test-key-3",
	}
	f.nodes = append(f.nodes, workload)

	// Approve devices 1 (Alice) and 2 (Bob) via workflow plan.
	propID := f.propose(t, fixturePlan())
	if w := f.request("approve", map[string]string{"id": propID}); w.Code != 200 {
		t.Fatalf("approve plan: %d %s", w.Code, w.Body.String())
	}
	f.a.workflow.state.Receipts["3"] = deviceReceipt{
		ID:            "3",
		Fingerprint:   nodeFingerprint(workload),
		Tag:           "tag:tailgate-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Workload:      true,
		EnrollmentTag: "tag:service",
	}

	alice, aliceCSRF := memberSession(t, f.a, "alice@example.com", "subject-1", true)
	f.mutations = nil

	// CSRF enforced.
	if w := call(f.a, "POST", "/api/member/devices/remove", `{"id":"1","confirmation":"alice-laptop"}`, alice, "bad-csrf", f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("remove accepted bad CSRF: %d", w.Code)
	}
	// Wrong confirmation -> 409.
	if w := call(f.a, "POST", "/api/member/devices/remove", `{"id":"1","confirmation":"wrong-name"}`, alice, aliceCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("expected 409 for wrong confirmation, got %d", w.Code)
	}
	// Another user's device -> 403.
	if w := call(f.a, "POST", "/api/member/devices/remove", `{"id":"2","confirmation":"device-2"}`, alice, aliceCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 for other user's device, got %d", w.Code)
	}
	// Workload device -> 403.
	if w := call(f.a, "POST", "/api/member/devices/remove", `{"id":"3","confirmation":"prod-service"}`, alice, aliceCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 for workload device, got %d", w.Code)
	}
	// Fingerprint mismatch -> 409.
	origReceipt := f.a.workflow.state.Receipts["1"]
	badReceipt := origReceipt
	badReceipt.Fingerprint = strings.Repeat("0", 64)
	f.a.workflow.state.Receipts["1"] = badReceipt
	if w := call(f.a, "POST", "/api/member/devices/remove", `{"id":"1","confirmation":"alice-laptop"}`, alice, aliceCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("expected 409 for fingerprint mismatch, got %d", w.Code)
	}
	f.a.workflow.state.Receipts["1"] = origReceipt

	// Policy-first guard: if withdrawDeviceLocked fails (e.g., policy drift), never delete Headscale node.
	origPolicy := f.policy
	f.policy = `{"grants":[{"src":["tag:rogue"],"dst":["tag:rogue"]}]}`
	if w := call(f.a, "POST", "/api/member/devices/remove", `{"id":"1","confirmation":"alice-laptop"}`, alice, aliceCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("expected 409 on policy drift, got %d", w.Code)
	}
	if len(f.mutations) != 0 {
		t.Fatalf("node deleted or mutated despite policy drift: %+v", f.mutations)
	}
	f.policy = origPolicy

	// Blocked workflow -> 409, no delete.
	f.a.workflow.state.Blocked = "blocked"
	if w := call(f.a, "POST", "/api/member/devices/remove", `{"id":"1","confirmation":"alice-laptop"}`, alice, aliceCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("expected 409 on blocked workflow, got %d", w.Code)
	}
	f.a.workflow.state.Blocked = ""

	// writes=false (device changes disabled, even with accessWrites=true) -> 403 and deviceWrites=false.
	f.a.o.writes = false
	if w := call(f.a, "POST", "/api/member/devices/remove", `{"id":"1","confirmation":"alice-laptop"}`, alice, aliceCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 when device writes disabled, got %d", w.Code)
	}
	if len(f.mutations) != 0 {
		t.Fatalf("device mutated while writes disabled: %+v", f.mutations)
	}
	if w := call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100"); w.Code != 200 || !strings.Contains(w.Body.String(), `"deviceWrites":false`) || !strings.Contains(w.Body.String(), `"writes":true`) {
		t.Fatalf("GET /api/member did not reflect writes=false: %d %s", w.Code, w.Body.String())
	}
	f.a.o.writes = true

	// accessWrites=false -> 403.
	f.a.o.accessWrites = false
	if w := call(f.a, "POST", "/api/member/devices/remove", `{"id":"1","confirmation":"alice-laptop"}`, alice, aliceCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("expected 403 when accessWrites disabled, got %d", w.Code)
	}
	f.a.o.accessWrites = true

	// Valid self-service removal: policy updated BEFORE Headscale node deletion, AutoExcluded persisted.
	f.a.deviceAudit = &deviceAuditService{state: emptyDeviceAuditState()}
	w := call(f.a, "POST", "/api/member/devices/remove", `{"id":"1","confirmation":"alice-laptop"}`, alice, aliceCSRF, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("valid device remove failed: %d %s", w.Code, w.Body.String())
	}
	if len(f.mutations) != 2 || f.mutations[0] != "policy" || f.mutations[1] != "delete:1" {
		t.Fatalf("expected policy withdrawal before node delete, got mutations: %+v", f.mutations)
	}
	if got := f.a.deviceAudit.state.Audit; len(got) != 1 || got[0].Action != "device-deleted" || got[0].DeviceID != "1" || got[0].Actor != "alice@example.com" || got[0].Device != "alice-laptop" {
		t.Fatalf("member removal missing device audit entry: %+v", got)
	}
	if f.a.workflow.state.AutoExcluded["1"] != origReceipt.Fingerprint {
		t.Fatalf("AutoExcluded fingerprint not recorded: %+v", f.a.workflow.state.AutoExcluded)
	}
	for _, devID := range f.a.workflow.state.Plan.Devices {
		if devID == "1" {
			t.Fatal("removed device still in workflow plan")
		}
	}
	var sawRevoke bool
	for _, entry := range f.a.workflow.state.Audit {
		if entry.Action == "revoked" && entry.Proposal == "1" && entry.Actor == "alice@example.com" {
			sawRevoke = true
		}
	}
	if !sawRevoke {
		t.Fatalf("missing member revocation audit entry: %+v", f.a.workflow.state.Audit)
	}
}

func TestMemberRequestActivityCannotEvictWorkflowAudit(t *testing.T) {
	f, member, csrf, _, _ := memberFixture(t)
	w := f.a.workflow

	// Seed workflow Audit with an admin entry and fill MemberAudit near its 512-entry bound.
	adminEntry := workflowAudit{
		At:       time.Now().UTC().Format(time.RFC3339),
		Actor:    "admin@example.com [admin-subject]",
		Action:   "company-approved",
		Proposal: "admin-sentinel-proposal",
		Revision: 1,
	}
	w.mu.Lock()
	w.state.Audit = []workflowAudit{adminEntry}
	w.state.MemberAudit = make([]workflowAudit, 510)
	for i := range w.state.MemberAudit {
		w.state.MemberAudit[i] = workflowAudit{
			At:     time.Now().UTC().Format(time.RFC3339),
			Actor:  "alice@example.com",
			Action: "company-request-edited",
		}
	}
	if err := w.store.write(w.state); err != nil {
		w.mu.Unlock()
		t.Fatal(err)
	}
	w.mu.Unlock()

	// Loop create -> edit -> cancel enough times to overflow the 512-entry MemberAudit cap.
	for i := 0; i < 6; i++ {
		res := call(f.a, "POST", "/api/member/request", `{"reason":"Loop request"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
		if res.Code != 201 {
			t.Fatalf("iteration %d create: %d %s", i, res.Code, res.Body.String())
		}
		var created struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		res = call(f.a, "POST", "/api/member/request/edit", `{"id":"`+created.ID+`","reason":"Edited loop request"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
		if res.Code != 200 {
			t.Fatalf("iteration %d edit: %d %s", i, res.Code, res.Body.String())
		}
		res = call(f.a, "POST", "/api/member/request/cancel", `{"id":"`+created.ID+`"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
		if res.Code != 200 {
			t.Fatalf("iteration %d cancel: %d %s", i, res.Code, res.Body.String())
		}
	}

	w.mu.RLock()
	defer w.mu.RUnlock()
	if len(w.state.Audit) != 1 || w.state.Audit[0].Proposal != "admin-sentinel-proposal" {
		t.Fatalf("member request loop modified workflow Audit: %+v", w.state.Audit)
	}
	if len(w.state.MemberAudit) != 512 {
		t.Fatalf("expected MemberAudit to be bounded at 512, got %d", len(w.state.MemberAudit))
	}
}

func TestMemberRemoveDeviceLockDiscipline(t *testing.T) {
	f := &approvalFixture{policy: `{"grants":[]}`, ledgerPath: privateFilename(t, "approvals-member-lock.json")}
	for i, id := range []string{"1", "2"} {
		name := []string{"alice-laptop", "bob-laptop"}[i]
		n := approvalNode{
			node:       node{ID: id, Name: name, GivenName: name, IPs: []string{"100.64.0." + id}, Expiry: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)},
			MachineKey: "mkey:test-key-" + id,
		}
		n.UserIdentity.user = user{ID: id, Email: []string{"alice@example.com", "bob@example.com"}[i], Provider: "oidc"}
		n.UserIdentity.ProviderID = "https://accounts.google.com/subject-" + id
		f.nodes = append(f.nodes, n)
	}

	var (
		checking    bool
		checkedOps  []string
		lockViolErr string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if checking && f.a != nil && f.a.workflow != nil {
			wf := f.a.workflow
			checkedOps = append(checkedOps, r.Method+" "+r.URL.Path)
			if wf.opMu.TryLock() {
				wf.opMu.Unlock()
				lockViolErr = "opMu was not held during " + r.Method + " " + r.URL.Path
			}
			if !wf.mu.TryLock() {
				lockViolErr = "mu was held across Headscale call " + r.Method + " " + r.URL.Path
			} else {
				wf.mu.Unlock()
			}
		}
		f.serve(w, r)
	}))
	t.Cleanup(server.Close)

	b, _ := json.Marshal(map[string]any{"state_path": f.ledgerPath, "allowed_domains": []string{"example.com"}})
	config := credential(t, "workflow-member-lock.json", string(b))
	headscale := credential(t, "headscale-member-lock.json", `{"server_url":"https://hs.example.com","policy":{"mode":"database"}}`)
	a, err := newApp(options{
		listen:       "127.0.0.1:18100",
		origin:       "http://127.0.0.1:18100",
		upstream:     server.URL,
		keyFile:      credential(t, "api-member-lock", testKey),
		loginFile:    credential(t, "login-member-lock", testLogin),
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
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	member, csrf := memberSession(t, f.a, "alice@example.com", "subject-1", true)

	checking = true
	res := call(f.a, "POST", "/api/member/devices/remove", `{"id":"1","confirmation":"alice-laptop"}`, member, csrf, f.a.o.origin, "127.0.0.1:18100")
	checking = false

	if res.Code != 200 {
		t.Fatalf("member remove device failed: %d %s", res.Code, res.Body.String())
	}
	if lockViolErr != "" {
		t.Fatal(lockViolErr)
	}
	if len(checkedOps) < 3 {
		t.Fatalf("expected Headscale calls for inventory, policy, and delete; got %+v", checkedOps)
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

func TestMemberServicesDeriveHostPrecedenceURLAndSSH(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	f.cookie, f.csrf = memberSession(t, f.a, "admin@example.com", "admin-subject", false)

	// Configure three destination nodes plus one ungranted secret node:
	// Node 2: has DNS A record -> DNS record wins over MagicDNS and IP.
	// Node 3: no DNS record, MagicDNS enabled -> <givenName>.<deviceDomain>.
	// Node 4: offline node with IP only when MagicDNS disabled (tested below) or MagicDNS hostname.
	// Node 5: ungranted node whose hostname and IP must never leak.
	f.nodes[0].GivenName = "alice-macbook"
	f.nodes[0].Online = true
	f.nodes[1].GivenName = "app-node"
	f.nodes[1].Online = true
	node3 := approvalNode{
		node: node{
			ID:        "3",
			Name:      "grafana",
			GivenName: "grafana",
			IPs:       []string{"100.64.0.3"},
			Online:    true,
			Expiry:    time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		},
		MachineKey: "mkey:test-key-3",
	}
	node3.UserIdentity.user = user{ID: "2", Email: "bob@example.com", Provider: "oidc"}
	node3.UserIdentity.ProviderID = "https://accounts.google.com/subject-2"
	node4 := approvalNode{
		node: node{
			ID:        "4",
			Name:      "bastion",
			GivenName: "bastion",
			IPs:       []string{"100.64.0.4"},
			Online:    false,
			Expiry:    time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		},
		MachineKey: "mkey:test-key-4",
	}
	node4.UserIdentity.user = user{ID: "2", Email: "bob@example.com", Provider: "oidc"}
	node4.UserIdentity.ProviderID = "https://accounts.google.com/subject-2"
	secretNode := approvalNode{
		node: node{
			ID:        "5",
			Name:      "ungranted-secret",
			GivenName: "ungranted-secret",
			IPs:       []string{"100.64.0.99"},
			Online:    true,
			Expiry:    time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		},
		MachineKey: "mkey:test-key-5",
	}
	secretNode.UserIdentity.user = user{ID: "2", Email: "bob@example.com", Provider: "oidc"}
	secretNode.UserIdentity.ProviderID = "https://accounts.google.com/subject-2"
	f.nodes = append(f.nodes, node3, node4, secretNode)

	extraRecords := credential(t, "extra-records.json", `[
		{"name":"dashboard.apps.example.com.","type":"A","value":"100.64.0.2"},
		{"name":"secret.apps.example.com","type":"A","value":"100.64.0.99"}
	]`)
	headscaleCfg, _ := json.Marshal(map[string]any{
		"server_url": "https://hs.example.com",
		"policy":     map[string]any{"mode": "database"},
		"dns": map[string]any{
			"magic_dns":          true,
			"base_domain":        "mesh.example.com",
			"extra_records_path": extraRecords,
		},
	})
	f.a.o.configFile = credential(t, "headscale-dns.json", string(headscaleCfg))

	plan := accessPlan{
		Devices: []string{"1", "2", "3", "4", "5"},
		Teams:   []accessTeam{{Name: "eng", Devices: []string{"1"}}},
		Grants: []accessGrant{
			{Team: "eng", Destinations: []string{"2"}, Ports: []string{"tcp:443", "tcp:8443", "tcp:80"}},
			{Team: "eng", Destinations: []string{"3"}, Ports: []string{"tcp:3000"}},
			{Team: "eng", Destinations: []string{"4"}, Ports: []string{"tcp:22"}},
		},
	}
	propID := f.propose(t, plan)
	if w := f.request("approve", map[string]string{"id": propID}); w.Code != 200 {
		t.Fatalf("approve plan: %d %s", w.Code, w.Body.String())
	}

	uid := permissionIdentity("accounts.google.com/subject-1")
	f.a.workflow.state.Services = []serviceDefinition{
		{Name: "Internal dashboard", Destination: "2", Port: "tcp:443"},
		{Name: "Admin console", Destination: "2", Port: "tcp:8443"},
		{Name: "Legacy HTTP", Destination: "2", Port: "tcp:80"},
		{Name: "Grafana", Destination: "3", Port: "tcp:3000"},
		{Name: "Production SSH", Destination: "4", Port: "tcp:22"},
		{Name: "Secret DB", Destination: "5", Port: "tcp:5432"},
	}
	f.a.workflow.state.UserAccess = []userServiceAccess{
		{Destination: "2", Port: "tcp:443", Users: []string{uid}},
		{Destination: "2", Port: "tcp:8443", Users: []string{uid}},
		{Destination: "2", Port: "tcp:80", Users: []string{uid}},
		{Destination: "3", Port: "tcp:3000", Users: []string{uid}},
		{Destination: "4", Port: "tcp:22", Users: []string{uid}},
		{Destination: "5", Port: "tcp:5432", Users: []string{}},
	}
	f.a.workflow.sshAccess = []sshAccessPin{
		{
			Source:                 "1",
			Destination:            "4",
			SourceFingerprint:      nodeFingerprint(f.nodes[0]),
			DestinationFingerprint: nodeFingerprint(node4),
			User:                   "deploy",
			Action:                 "check",
			CheckPeriod:            "6h",
		},
	}

	alice, _ := memberSession(t, f.a, "alice@example.com", "subject-1", true)
	w := call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/member: %d %s", w.Code, w.Body.String())
	}
	raw := w.Body.String()
	for _, forbidden := range []string{"destination_id", "ungranted-secret", "secret.apps.example.com", "100.64.0.99", "admin@example.com"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("member payload leaked forbidden data %q: %s", forbidden, raw)
		}
	}

	var resp struct {
		Approved bool            `json:"approved"`
		Services []memberService `json:"services"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Approved {
		t.Fatalf("expected direct UserAccess grant to unlock member portal")
	}
	byName := map[string]memberService{}
	for _, svc := range resp.Services {
		byName[svc.Name] = svc
	}
	if len(byName) != 5 {
		t.Fatalf("expected 5 granted services, got %+v", resp.Services)
	}
	if dash := byName["Internal dashboard"]; dash.Host != "dashboard.apps.example.com" || dash.IP != "100.64.0.2" || dash.URL != "https://dashboard.apps.example.com" || dash.Online == nil || !*dash.Online {
		t.Fatalf("unexpected Internal dashboard service: %+v", dash)
	}
	if adminSvc := byName["Admin console"]; adminSvc.Host != "dashboard.apps.example.com" || adminSvc.URL != "https://dashboard.apps.example.com:8443" {
		t.Fatalf("unexpected Admin console service: %+v", adminSvc)
	}
	if httpSvc := byName["Legacy HTTP"]; httpSvc.Host != "dashboard.apps.example.com" || httpSvc.URL != "http://dashboard.apps.example.com" {
		t.Fatalf("unexpected Legacy HTTP service: %+v", httpSvc)
	}
	if graf := byName["Grafana"]; graf.Host != "grafana.mesh.example.com" || graf.IP != "100.64.0.3" || graf.URL != "" || graf.Online == nil || !*graf.Online {
		t.Fatalf("unexpected Grafana service: %+v", graf)
	}
	if sshSvc := byName["Production SSH"]; sshSvc.Host != "bastion.mesh.example.com" || sshSvc.IP != "100.64.0.4" || sshSvc.URL != "" || sshSvc.Online == nil || *sshSvc.Online || sshSvc.SSH == nil || sshSvc.SSH.User != "deploy" || sshSvc.SSH.Command != "ssh deploy@bastion.mesh.example.com" || sshSvc.SSH.CheckPeriod != "6h" {
		t.Fatalf("unexpected Production SSH service: %+v", sshSvc)
	}

	// Disable MagicDNS and clear DNS records -> host must fall back to primary IP.
	noDNSCfg, _ := json.Marshal(map[string]any{
		"server_url": "https://hs.example.com",
		"policy":     map[string]any{"mode": "database"},
		"dns":        map[string]any{"magic_dns": false},
	})
	f.a.o.configFile = credential(t, "headscale-nodns.json", string(noDNSCfg))
	w = call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/member without DNS: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response without DNS: %v", err)
	}
	byName = map[string]memberService{}
	for _, svc := range resp.Services {
		byName[svc.Name] = svc
	}
	if dash := byName["Internal dashboard"]; dash.Host != "100.64.0.2" || dash.URL != "https://100.64.0.2" {
		t.Fatalf("expected IP fallback for Internal dashboard, got %+v", dash)
	}
	if sshSvc := byName["Production SSH"]; sshSvc.Host != "100.64.0.4" || sshSvc.SSH == nil || sshSvc.SSH.Command != "ssh deploy@100.64.0.4" {
		t.Fatalf("expected IP fallback for Production SSH, got %+v", sshSvc)
	}
}

func TestMemberPortalUnlocksForSSHIdentityRuleWithoutCompanyRequest(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	f.cookie, f.csrf = memberSession(t, f.a, "admin@example.com", "admin-subject", false)
	f.nodes[0].GivenName = "alice-laptop"
	f.nodes[0].Online = true
	f.nodes[1].GivenName = "bastion"
	f.nodes[1].Online = true

	headscaleCfg, _ := json.Marshal(map[string]any{
		"server_url": "https://hs.example.com",
		"policy":     map[string]any{"mode": "database"},
		"dns": map[string]any{
			"magic_dns":   true,
			"base_domain": "mesh.example.com",
		},
	})
	f.a.o.configFile = credential(t, "headscale-ssh-id.json", string(headscaleCfg))

	propID := f.propose(t, accessPlan{Devices: []string{"2"}})
	if w := f.request("approve", map[string]string{"id": propID}); w.Code != 200 {
		t.Fatalf("approve destination: %d %s", w.Code, w.Body.String())
	}

	uid := permissionIdentity("accounts.google.com/subject-1")
	f.a.workflow.state.Services = []serviceDefinition{
		{Name: "Production SSH", Destination: "2", Port: "tcp:22"},
	}
	f.a.workflow.state.UserAccess = []userServiceAccess{
		{Destination: "2", Port: "tcp:22", Users: []string{uid}},
	}
	f.a.workflow.sshIdentityAccess = []sshIdentityAccess{
		{
			Subject:                "subject-1",
			Email:                  "alice@example.com",
			Destination:            "2",
			DestinationFingerprint: nodeFingerprint(f.nodes[1]),
			User:                   "deploy",
		},
	}

	// No companyRequest exists for Alice, yet SSH identity + tcp:22 unlocks /api/member.
	alice, _ := memberSession(t, f.a, "alice@example.com", "subject-1", true)
	w := call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("GET /api/member for SSH-identity user: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Approved         bool            `json:"approved"`
		DevicesAvailable bool            `json:"devicesAvailable"`
		Services         []memberService `json:"services"`
		Devices          []memberDevice  `json:"devices"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Approved || !resp.DevicesAvailable || len(resp.Devices) != 1 || len(resp.Services) != 1 {
		t.Fatalf("expected unlocked portal with 1 device and 1 SSH service, got %+v", resp)
	}
	svc := resp.Services[0]
	if svc.Name != "Production SSH" || svc.Port != "tcp:22" || svc.Host != "bastion.mesh.example.com" || svc.SSH == nil || svc.SSH.User != "deploy" || svc.SSH.Command != "ssh deploy@bastion.mesh.example.com" {
		t.Fatalf("unexpected SSH identity service: %+v", svc)
	}

	// Unrelated member without companyRequest, UserAccess, or sshIdentityAccess remains unapproved.
	charlie, _ := memberSession(t, f.a, "charlie@example.com", "charlie-subject", true)
	w = call(f.a, "GET", "/api/member", "", charlie, "", "", "127.0.0.1:18100")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"approved":false`) {
		t.Fatalf("expected charlie to remain unapproved: %d %s", w.Code, w.Body.String())
	}
}

func TestMemberServicesDegradeGracefullyWhenInventoryUnavailable(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	uid := permissionIdentity("accounts.google.com/subject-1")
	f.a.workflow.state.Plan.Devices = []string{"2"}
	f.a.workflow.state.Services = []serviceDefinition{
		{Name: "Internal dashboard", Destination: "2", Port: "tcp:443"},
	}
	f.a.workflow.state.UserAccess = []userServiceAccess{
		{Destination: "2", Port: "tcp:443", Users: []string{uid}},
	}
	// Point upstream to a closed/failing server so approvalInventory fails.
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream down", http.StatusBadGateway)
	}))
	t.Cleanup(failing.Close)
	f.a.o.upstream = failing.URL

	alice, _ := memberSession(t, f.a, "alice@example.com", "subject-1", true)
	w := call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("expected 200 even when approvalInventory fails, got %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Approved         bool            `json:"approved"`
		DevicesAvailable bool            `json:"devicesAvailable"`
		Services         []memberService `json:"services"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Approved || resp.DevicesAvailable || len(resp.Services) != 1 {
		t.Fatalf("unexpected fallback response: %+v", resp)
	}
	svc := resp.Services[0]
	if svc.Name != "Internal dashboard" || svc.Port != "tcp:443" || svc.Host != "" || svc.IP != "" || svc.URL != "" || svc.Online != nil || svc.SSH != nil {
		t.Fatalf("expected degraded service with name and port only, got %+v", svc)
	}
}

func TestMemberSSHIdentityPreconditionsGatePortalApproval(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	f.cookie, f.csrf = memberSession(t, f.a, "admin@example.com", "admin-subject", false)
	f.nodes[1].GivenName = "bastion"
	f.nodes[1].Online = true

	propID := f.propose(t, accessPlan{Devices: []string{"2"}})
	if w := f.request("approve", map[string]string{"id": propID}); w.Code != 200 {
		t.Fatalf("approve destination: %d %s", w.Code, w.Body.String())
	}

	wf := f.a.workflow
	uid := permissionIdentity("accounts.google.com/subject-1")
	alice, _ := memberSession(t, f.a, "alice@example.com", "subject-1", true)

	getApproved := func() (bool, []memberService) {
		t.Helper()
		w := call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100")
		if w.Code != 200 {
			t.Fatalf("GET /api/member: %d %s", w.Code, w.Body.String())
		}
		var resp struct {
			Approved bool            `json:"approved"`
			Services []memberService `json:"services"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return resp.Approved, resp.Services
	}

	wf.sshIdentityAccess = []sshIdentityAccess{
		{
			Subject:                "subject-1",
			Email:                  "alice@example.com",
			Destination:            "2",
			DestinationFingerprint: nodeFingerprint(f.nodes[1]),
			User:                   "deploy",
		},
	}
	wf.state.Services = []serviceDefinition{
		{Name: "Production SSH", Destination: "2", Port: "tcp:22"},
	}

	// 1. Dormant sshIdentityAccess rule without tcp:22 UserAccess grant must NOT unlock /start.
	wf.state.UserAccess = nil
	if approved, _ := getApproved(); approved {
		t.Fatal("expected approved=false when sshIdentityAccess rule has no saved tcp:22 UserAccess grant")
	}

	// 2. Grant tcp:22 UserAccess -> now unlocks /start.
	wf.state.UserAccess = []userServiceAccess{
		{Destination: "2", Port: "tcp:22", Users: []string{uid}},
	}
	if approved, svcs := getApproved(); !approved || len(svcs) != 1 || svcs[0].SSH == nil {
		t.Fatalf("expected approved=true with SSH command, got approved=%v svcs=%+v", approved, svcs)
	}

	// 3. Privileged tcp:22 service must NOT unlock /start or project SSH via sshIdentityAccess.
	wf.state.Services[0].Privileged = true
	if approved, _ := getApproved(); approved {
		t.Fatal("expected approved=false when tcp:22 service is marked privileged")
	}
	wf.mu.RLock()
	if wf.hasSSHIdentityRuleLocked("subject-1", "alice@example.com", uid) {
		wf.mu.RUnlock()
		t.Fatal("hasSSHIdentityRuleLocked returned true for privileged tcp:22 service")
	}
	if ssh := wf.resolveMemberSSHLocked("subject-1", "alice@example.com", "2", "100.64.0.2", map[string]bool{"2": true}, nil, nil); ssh != nil {
		wf.mu.RUnlock()
		t.Fatalf("resolveMemberSSHLocked returned %+v for privileged tcp:22 service", ssh)
	}
	wf.mu.RUnlock()
	wf.state.Services[0].Privileged = false

	// 4. Quarantined destination must NOT unlock /start.
	wf.state.Quarantined = map[string]quarantinedDevice{
		"2": {Reason: "key expired", Since: time.Now().UTC().Format(time.RFC3339)},
	}
	if approved, _ := getApproved(); approved {
		t.Fatal("expected approved=false when destination is quarantined")
	}
	wf.state.Quarantined = nil

	// 5. Destination removed from Plan.Devices must NOT unlock /start.
	savedDevices := append([]string{}, wf.state.Plan.Devices...)
	wf.state.Plan.Devices = nil
	if approved, _ := getApproved(); approved {
		t.Fatal("expected approved=false when destination is not in Plan.Devices")
	}
	wf.state.Plan.Devices = savedDevices

	// 6. Expired destination receipt fails hasSSHIdentityRuleLocked and omits SSH command.
	savedReceipt := wf.state.Receipts["2"]
	expiredReceipt := savedReceipt
	expiredReceipt.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	wf.state.Receipts["2"] = expiredReceipt
	wf.mu.RLock()
	if wf.hasSSHIdentityRuleLocked("subject-1", "alice@example.com", uid) {
		wf.mu.RUnlock()
		t.Fatal("hasSSHIdentityRuleLocked returned true for expired destination receipt")
	}
	wf.mu.RUnlock()
	if _, svcs := getApproved(); len(svcs) != 1 || svcs[0].SSH != nil {
		t.Fatalf("expected SSH to be omitted when destination receipt expired, got %+v", svcs)
	}
	wf.state.Receipts["2"] = savedReceipt

	// 7. Revoked company request must NOT be treated as approved even with a dormant sshIdentityAccess rule.
	wf.state.Requests = []companyRequest{
		{
			ID:         randomToken(),
			Subject:    "subject-1",
			Email:      "alice@example.com",
			Reason:     "Need access",
			Status:     "revoked",
			CreatedAt:  time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339),
			ReviewedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		},
	}
	if approved, _ := getApproved(); approved {
		t.Fatal("expected approved=false when user's company request is revoked")
	}
}

func TestMemberServicesOmitDetailsForUnapprovedQuarantinedAndExcludedDevices(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	f.cookie, f.csrf = memberSession(t, f.a, "admin@example.com", "admin-subject", false)

	f.nodes[0].GivenName = "alice-laptop"
	f.nodes[0].Online = true
	f.nodes[1].GivenName = "quarantined-app"
	f.nodes[1].Online = true

	node3 := approvalNode{
		node: node{
			ID:        "3",
			Name:      "removed-app",
			GivenName: "removed-app",
			IPs:       []string{"100.64.0.3"},
			Online:    true,
			Expiry:    time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		},
		MachineKey: "mkey:test-key-3",
	}
	node3.UserIdentity.user = user{ID: "2", Email: "bob@example.com", Provider: "oidc"}
	node3.UserIdentity.ProviderID = "https://accounts.google.com/subject-2"

	node4 := approvalNode{
		node: node{
			ID:        "4",
			Name:      "bastion",
			GivenName: "bastion",
			IPs:       []string{"100.64.0.4"},
			Online:    true,
			Expiry:    time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		},
		MachineKey: "mkey:test-key-4",
	}
	node4.UserIdentity.user = user{ID: "2", Email: "bob@example.com", Provider: "oidc"}
	node4.UserIdentity.ProviderID = "https://accounts.google.com/subject-2"
	f.nodes = append(f.nodes, node3, node4)

	headscaleCfg, _ := json.Marshal(map[string]any{
		"server_url": "https://hs.example.com",
		"policy":     map[string]any{"mode": "database"},
		"dns": map[string]any{
			"magic_dns":   true,
			"base_domain": "mesh.example.com",
		},
	})
	f.a.o.configFile = credential(t, "headscale-quarantine.json", string(headscaleCfg))

	// Approve devices 1, 2, and 4 (device 3 is intentionally NOT in Plan.Devices).
	plan := accessPlan{
		Devices: []string{"1", "2", "4"},
		Teams:   []accessTeam{{Name: "eng", Devices: []string{"1"}}},
		Grants: []accessGrant{
			{Team: "eng", Destinations: []string{"2"}, Ports: []string{"tcp:443"}},
			{Team: "eng", Destinations: []string{"4"}, Ports: []string{"tcp:22"}},
		},
	}
	propID := f.propose(t, plan)
	if w := f.request("approve", map[string]string{"id": propID}); w.Code != 200 {
		t.Fatalf("approve plan: %d %s", w.Code, w.Body.String())
	}

	wf := f.a.workflow
	uid := permissionIdentity("accounts.google.com/subject-1")
	wf.state.Requests = []companyRequest{
		{
			ID:         randomToken(),
			Subject:    "subject-1",
			Email:      "alice@example.com",
			Reason:     "Engineering access",
			Status:     "approved",
			CreatedAt:  time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339),
			ReviewedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		},
	}
	wf.state.Services = []serviceDefinition{
		{Name: "Quarantined App", Destination: "2", Port: "tcp:443"},
		{Name: "Removed App", Destination: "3", Port: "tcp:80"},
		{Name: "Production SSH", Destination: "4", Port: "tcp:22"},
	}
	wf.state.UserAccess = []userServiceAccess{
		{Destination: "2", Port: "tcp:443", Users: []string{uid}},
		{Destination: "3", Port: "tcp:80", Users: []string{uid}},
		{Destination: "4", Port: "tcp:22", Users: []string{uid}},
	}
	wf.sshAccess = []sshAccessPin{
		{
			Source:                 "1",
			Destination:            "4",
			SourceFingerprint:      nodeFingerprint(f.nodes[0]),
			DestinationFingerprint: nodeFingerprint(node4),
			User:                   "deploy",
		},
	}
	// Quarantine destination 2.
	wf.state.Quarantined = map[string]quarantinedDevice{
		"2": {Reason: "tag drift", Since: time.Now().UTC().Format(time.RFC3339)},
	}

	alice, _ := memberSession(t, f.a, "alice@example.com", "subject-1", true)
	fetch := func() (string, []memberService, []memberDevice) {
		t.Helper()
		w := call(f.a, "GET", "/api/member", "", alice, "", "", "127.0.0.1:18100")
		if w.Code != 200 {
			t.Fatalf("GET /api/member: %d %s", w.Code, w.Body.String())
		}
		var resp struct {
			Approved bool            `json:"approved"`
			Services []memberService `json:"services"`
			Devices  []memberDevice  `json:"devices"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if !resp.Approved {
			t.Fatal("expected approved=true")
		}
		return w.Body.String(), resp.Services, resp.Devices
	}

	raw, svcs, _ := fetch()
	for _, forbidden := range []string{"quarantined-app", "100.64.0.2", "removed-app", "100.64.0.3"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("member payload leaked quarantined/unapproved destination detail %q: %s", forbidden, raw)
		}
	}
	byName := map[string]memberService{}
	for _, svc := range svcs {
		byName[svc.Name] = svc
	}
	if q := byName["Quarantined App"]; q.Host != "" || q.IP != "" || q.URL != "" || q.Online != nil || q.SSH != nil {
		t.Fatalf("expected quarantined destination to omit host/ip/url/online/ssh, got %+v", q)
	}
	if rm := byName["Removed App"]; rm.Host != "" || rm.IP != "" || rm.URL != "" || rm.Online != nil || rm.SSH != nil {
		t.Fatalf("expected unapproved destination to omit host/ip/url/online/ssh, got %+v", rm)
	}
	if sshSvc := byName["Production SSH"]; sshSvc.Host != "bastion.mesh.example.com" || sshSvc.SSH == nil || sshSvc.SSH.Command != "ssh deploy@bastion.mesh.example.com" {
		t.Fatalf("expected active SSH service to project command, got %+v", sshSvc)
	}

	// Marking source device 1 as shared (excludesUserGrants) must suppress the sshAccess pin projection.
	r1 := wf.state.Receipts["1"]
	r1.DeviceClass = "shared"
	wf.state.Receipts["1"] = r1
	_, svcs, _ = fetch()
	for _, svc := range svcs {
		if svc.Name == "Production SSH" && svc.SSH != nil {
			t.Fatalf("expected shared/excluded source device to suppress sshAccess command, got %+v", svc.SSH)
		}
	}
	r1.DeviceClass = ""
	wf.state.Receipts["1"] = r1

	// Quarantining source device 1 must also suppress the sshAccess pin projection and report status="quarantined".
	f.nodes[0].Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	r1.Expiry = f.nodes[0].Expiry
	wf.state.Receipts["1"] = r1
	wf.state.Quarantined["1"] = quarantinedDevice{Reason: "expired", Since: time.Now().UTC().Format(time.RFC3339)}
	_, svcs, devs := fetch()
	for _, svc := range svcs {
		if svc.Name == "Production SSH" && svc.SSH != nil {
			t.Fatalf("expected quarantined source device to suppress sshAccess command, got %+v", svc.SSH)
		}
	}
	foundQuarantinedDev := false
	for _, d := range devs {
		if d.ID == "1" && d.Status == "quarantined" {
			foundQuarantinedDev = true
		}
	}
	if !foundQuarantinedDev {
		t.Fatalf("expected device 1 to report status=quarantined, got %+v", devs)
	}
}

func TestValidServiceHostAndMultiVhostResolution(t *testing.T) {
	for _, valid := range []string{
		"100.64.0.2",
		"fd7a:115c:a1e0::1",
		"grafana.example.internal",
		"app-01.prod.internal",
		"localhost",
	} {
		if !validServiceHost(valid) {
			t.Fatalf("expected valid host %q", valid)
		}
	}
	for _, invalid := range []string{
		"",
		"-leading.example.com",
		"trailing-.example.com",
		"evil$(id).example.com",
		"evil`id`.example.com",
		"host;rm",
		"host|cat",
		"host&id",
		"host'quote",
		`host"quote`,
		"host name",
		"host/path",
		"fe80::1%eth0",
	} {
		if validServiceHost(invalid) {
			t.Fatalf("expected invalid host %q to be rejected", invalid)
		}
	}

	dst := approvalNode{
		node: node{
			ID:        "2",
			Name:      "reverse-proxy",
			GivenName: "reverse-proxy",
			IPs:       []string{"100.64.0.10", "fd7a:115c:a1e0::10"},
		},
	}

	// Single hostname across both A and AAAA records resolves unambiguously.
	sameHostCfg := settings{
		MagicDNS:     true,
		DeviceDomain: "tailnet.internal",
		Records: []record{
			{Name: "grafana.example.internal", Type: "A", Value: "100.64.0.10"},
			{Name: "grafana.example.internal", Type: "AAAA", Value: "fd7a:115c:a1e0::10"},
		},
	}
	if host, _ := resolveServiceHost(dst, sameHostCfg, true); host != "grafana.example.internal" {
		t.Fatalf("expected single A+AAAA hostname, got %q", host)
	}

	// Multiple distinct hostnames sharing the same IP are ambiguous -> fall back to MagicDNS.
	multiVhostCfg := settings{
		MagicDNS:     true,
		DeviceDomain: "tailnet.internal",
		Records: []record{
			{Name: "app1.example.internal", Type: "A", Value: "100.64.0.10"},
			{Name: "app2.example.internal", Type: "A", Value: "100.64.0.10"},
		},
	}
	if host, _ := resolveServiceHost(dst, multiVhostCfg, true); host != "reverse-proxy.tailnet.internal" {
		t.Fatalf("expected multi-vhost node to fall back to MagicDNS, got %q", host)
	}

	// Without MagicDNS, multi-vhost falls back to node IP.
	multiVhostCfg.MagicDNS = false
	if host, _ := resolveServiceHost(dst, multiVhostCfg, true); host != "100.64.0.10" {
		t.Fatalf("expected multi-vhost node without MagicDNS to fall back to IP, got %q", host)
	}

	// Shell-metacharacter DNS record is ignored, allowing valid sibling record to win.
	maliciousRecordCfg := settings{
		MagicDNS:     true,
		DeviceDomain: "tailnet.internal",
		Records: []record{
			{Name: "$(id).example.internal", Type: "A", Value: "100.64.0.10"},
			{Name: "clean.example.internal", Type: "A", Value: "100.64.0.10"},
		},
	}
	if host, _ := resolveServiceHost(dst, maliciousRecordCfg, true); host != "clean.example.internal" {
		t.Fatalf("expected malicious DNS record to be ignored in favor of clean.example.internal, got %q", host)
	}
}

func TestUserRoleProjectionFromGoogleAdminsAndDemo(t *testing.T) {
	demo := demoData()
	if len(demo.Users) < 2 || demo.Users[0].Role != "admin" || demo.Users[1].Role != "member" {
		t.Fatalf("unexpected demo user roles: %+v", demo.Users)
	}
	f, _, _, admin, _ := memberFixture(t)
	f.a.workflow.state.Requests = []companyRequest{
		approvedCompanyRequest("admin@example.com", "admin-subject", nil),
		approvedCompanyRequest("alice@example.com", "alice-subject", nil),
	}
	w := call(f.a, http.MethodGet, "/api/snapshot", "", admin, "", "", "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("snapshot: %d %s", w.Code, w.Body.String())
	}
	var snap snapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if snap.Workflow == nil {
		t.Fatal("missing workflow in snapshot")
	}
	roles := map[string]string{}
	for _, u := range snap.Workflow.Users {
		roles[u.Email] = u.Role
	}
	if roles["admin@example.com"] != "admin" || roles["alice@example.com"] != "member" {
		t.Fatalf("unexpected workflow user roles: %+v", roles)
	}
}

func TestCompanyInviteLifecycleAndSubjectBoundRedemption(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.workflow.state.Services = []serviceDefinition{
		{Name: "Satellite", Destination: "2", Port: "tcp:8443"},
		{Name: "RootSSH", Destination: "2", Port: "tcp:22", Privileged: true},
	}

	// Token-auth mode (a.google == nil) rejects invite creation with 403.
	if w := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"maya@example.com"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("invite allowed without Google auth: %d %s", w.Code, w.Body.String())
	}

	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	admin, adminCSRF := memberSession(t, f.a, "admin@example.com", "admin-subject", false)
	member, memberCSRF := memberSession(t, f.a, "alice@example.com", "alice-subject", true)

	// Member cannot invite or cancel.
	if w := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"maya@example.com"}`, member, memberCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 {
		t.Fatalf("member invited user: %d", w.Code)
	}
	// Non-company domain rejected.
	if w := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"outsider@other.invalid"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 400 {
		t.Fatalf("non-company domain accepted: %d %s", w.Code, w.Body.String())
	}
	// Privileged service rejected.
	if w := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"maya@example.com","auto_access":{"service":"RootSSH","destination_id":"2","port":"tcp:22"}}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("privileged service accepted for invite: %d", w.Code)
	}

	// Valid invite with catalog service succeeds.
	w := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"Maya@Example.COM","note":"Welcome aboard","auto_access":{"service":"Satellite","destination_id":"2","port":"tcp:8443"}}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 201 {
		t.Fatalf("invite create: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID        string `json:"id"`
		Email     string `json:"email"`
		ExpiresAt string `json:"expires_at"`
		StartURL  string `json:"start_url"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode invite response: %v", err)
	}
	if created.Email != "maya@example.com" || !strings.HasSuffix(created.StartURL, "/start") || created.ID == "" {
		t.Fatalf("unexpected invite response: %+v", created)
	}

	// Duplicate active invite rejected.
	if dup := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"maya@example.com"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); dup.Code != 409 {
		t.Fatalf("duplicate invite accepted: %d", dup.Code)
	}

	// Unredeemed invite appears in workflow view as invited, but never auto-admits by email alone.
	view, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	foundInvited := false
	for _, u := range view.Users {
		if u.Email == "maya@example.com" && u.Status == "invited" && u.InviteID == created.ID && len(u.Services) == 1 {
			foundInvited = true
		}
	}
	if !foundInvited {
		t.Fatalf("invited user not projected in workflow view: %+v", view.Users)
	}
	f.nodes = append(f.nodes, enrolledCompanyNode("3", "maya@example.com", "maya-subject"))
	runAutomaticAdmission(t, f)
	if len(f.a.workflow.state.Plan.Devices) != 2 {
		t.Fatalf("unredeemed invite admitted device by email alone: %+v", f.a.workflow.state.Plan.Devices)
	}

	// Cancel invite works and records audit event.
	if cancel := call(f.a, http.MethodPost, "/api/requests/invite/cancel", `{"id":"`+created.ID+`"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); cancel.Code != 200 {
		t.Fatalf("cancel invite: %d %s", cancel.Code, cancel.Body.String())
	}
	if len(f.a.workflow.state.Invites) != 0 {
		t.Fatalf("cancelled invite remained: %+v", f.a.workflow.state.Invites)
	}

	// Expired invite is excluded and cannot be redeemed.
	expiredAt := time.Now().UTC().Add(-time.Hour)
	f.a.workflow.state.Invites = []companyInvite{{
		ID:        randomToken(),
		Email:     "maya@example.com",
		InvitedBy: "admin@example.com",
		CreatedAt: expiredAt.Add(-inviteTTL).Format(time.RFC3339),
		ExpiresAt: expiredAt.Format(time.RFC3339),
	}}
	if redeemed, err := f.a.redeemCompanyInvite("maya@example.com", "maya-subject"); redeemed || err != nil {
		t.Fatalf("expired invite was redeemed or errored: redeemed=%v err=%v", redeemed, err)
	}

	// Re-invite and redeem through verified Google sign-in at /start.
	gf := newGoogleFixture(t)
	gf.a.workflow = f.a.workflow
	gf.a.o.accessWrites = true
	gf.a.google.memberDomains = map[string]bool{"example.com": true}
	gf.mode = "unapproved-email"
	w = call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"mallory@example.com","auto_access":{"service":"Satellite","destination_id":"2","port":"tcp:8443"}}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 201 {
		t.Fatalf("re-invite: %d %s", w.Code, w.Body.String())
	}
	startResp := call(gf.a, "GET", "/auth/google/member/start", "", "", "", "", "admin.example.com")
	u, _ := url.Parse(startResp.Header().Get("Location"))
	flow := gf.a.google.flows[u.Query().Get("state")]
	gf.nonce, gf.verifier = flow.nonce, flow.verifier
	c := startResp.Result().Cookies()[0]
	cb := gf.callback(u.Query().Get("state"), c.Name+"="+c.Value)
	if cb.Code != 303 || cb.Header().Get("Location") != "/start" {
		t.Fatalf("member google callback: %d %s", cb.Code, cb.Header().Get("Location"))
	}
	if len(f.a.workflow.state.Invites) != 0 {
		t.Fatalf("redeemed invite was not removed: %+v", f.a.workflow.state.Invites)
	}
	var redeemed *companyRequest
	for i := range f.a.workflow.state.Requests {
		if f.a.workflow.state.Requests[i].Email == "mallory@example.com" && f.a.workflow.state.Requests[i].Status == "approved" {
			redeemed = &f.a.workflow.state.Requests[i]
		}
	}
	if redeemed == nil || redeemed.Subject == "" || redeemed.AutoAccess == nil || redeemed.AutoAccess.Service != "Satellite" {
		t.Fatalf("invite was not converted into subject-bound approved request: %+v", f.a.workflow.state.Requests)
	}
	lastAudit := f.a.workflow.state.Audit[len(f.a.workflow.state.Audit)-1]
	if lastAudit.Action != "company-invite-redeemed" {
		t.Fatalf("expected company-invite-redeemed audit, got %+v", lastAudit)
	}

	// Only a device with the redeemed Google subject is auto-admitted; an impostor subject with the same email is rejected.
	f.nodes = append(f.nodes,
		enrolledCompanyNode("4", "mallory@example.com", redeemed.Subject),
		enrolledCompanyNode("5", "mallory@example.com", "impostor-subject"),
	)
	runAutomaticAdmission(t, f)
	if !strings.Contains(strings.Join(f.a.workflow.state.Plan.Devices, ","), "4") || strings.Contains(strings.Join(f.a.workflow.state.Plan.Devices, ","), "5") {
		t.Fatalf("subject pinning violated after invite redemption: %+v", f.a.workflow.state.Plan.Devices)
	}
}

func TestCompanyInviteRejectsPendingRevokedAndRequestCap(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	admin, adminCSRF := memberSession(t, f.a, "admin@example.com", "admin-subject", false)

	pendingReq := approvedCompanyRequest("pending@example.com", "pending-subject", nil)
	pendingReq.Status = "pending"
	pendingReq.ReviewedAt = ""
	pendingReq.Reviewer = ""
	revokedReq := approvedCompanyRequest("revoked@example.com", "revoked-subject", nil)
	revokedReq.Status = "revoked"
	f.a.workflow.state.Requests = []companyRequest{pendingReq, revokedReq}

	// Reject inviting an email with an existing pending request.
	if w := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"pending@example.com"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("invite allowed for pending request: %d %s", w.Code, w.Body.String())
	}
	// Reject inviting an email with an existing revoked request (must use Re-approve).
	if w := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"revoked@example.com"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("invite allowed for revoked request: %d %s", w.Code, w.Body.String())
	}

	// Create an invite while under the 512-request cap, then fill Requests to 512.
	w := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"capped@example.com"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 201 {
		t.Fatalf("invite before cap: %d %s", w.Code, w.Body.String())
	}
	for len(f.a.workflow.state.Requests) < 512 {
		n := len(f.a.workflow.state.Requests)
		f.a.workflow.state.Requests = append(f.a.workflow.state.Requests, approvedCompanyRequest(fmt.Sprintf("user%d@example.com", n), fmt.Sprintf("sub-%d", n), nil))
	}

	// Creating a new invite at the 512-request cap must fail with 429.
	if capped := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"another@example.com"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); capped.Code != 429 {
		t.Fatalf("invite allowed at 512-request cap: %d %s", capped.Code, capped.Body.String())
	}

	// Redeeming the existing invite via GET /api/member at the 512-request cap must surface a 429 error and record an audit entry.
	memberCookie, _ := memberSession(t, f.a, "capped@example.com", "capped-subject", true)
	resp := call(f.a, http.MethodGet, "/api/member", "", memberCookie, "", "", "127.0.0.1:18100")
	if resp.Code != 429 || !strings.Contains(resp.Body.String(), "request limit") {
		t.Fatalf("expected 429 user-visible error on invite redemption at 512-request cap, got %d %s", resp.Code, resp.Body.String())
	}
	if len(f.a.workflow.state.Invites) != 1 {
		t.Fatalf("invite should remain unconsumed when redemption fails at cap: %+v", f.a.workflow.state.Invites)
	}
	lastAudit := f.a.workflow.state.MemberAudit[len(f.a.workflow.state.MemberAudit)-1]
	if lastAudit.Action != "company-invite-redemption-failed" {
		t.Fatalf("expected company-invite-redemption-failed member audit entry, got %+v", lastAudit)
	}
}

func TestCompanyInviteRejectedWhileWorkflowPending(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.a.google = &googleAuth{admins: map[string]bool{"admin@example.com": true}, memberDomains: map[string]bool{"example.com": true}}
	admin, adminCSRF := memberSession(t, f.a, "admin@example.com", "admin-subject", false)

	// Create an active invite before marking a policy transaction pending.
	created := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"pending-check@example.com"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100")
	if created.Code != 201 {
		t.Fatalf("create invite before pending: %d %s", created.Code, created.Body.String())
	}
	var createdBody struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdBody); err != nil || createdBody.ID == "" {
		t.Fatalf("decode created invite: %v %s", err, created.Body.String())
	}

	// Simulate an in-flight Headscale policy transaction.
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Pending = "prop-in-flight"
	f.a.workflow.mu.Unlock()

	if w := call(f.a, http.MethodPost, "/api/requests/invite", `{"email":"other@example.com"}`, admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("expected 409 for inviteUser while Pending is set, got %d %s", w.Code, w.Body.String())
	}
	if w := call(f.a, http.MethodPost, "/api/requests/invite/cancel", fmt.Sprintf(`{"id":%q}`, createdBody.ID), admin, adminCSRF, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("expected 409 for cancelInvite while Pending is set, got %d %s", w.Code, w.Body.String())
	}
	redeemed, err := f.a.redeemCompanyInvite("pending-check@example.com", "pending-check-sub")
	if err != nil || redeemed {
		t.Fatalf("expected redeemCompanyInvite to defer (false, nil) while Pending is set, got (%v, %v)", redeemed, err)
	}
	if len(f.a.workflow.state.Invites) != 1 {
		t.Fatalf("invite should remain intact while Pending is set: %+v", f.a.workflow.state.Invites)
	}

	// Once the in-flight transition finishes, redemption succeeds cleanly on retry.
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Pending = ""
	f.a.workflow.mu.Unlock()

	redeemed, err = f.a.redeemCompanyInvite("pending-check@example.com", "pending-check-sub")
	if err != nil || !redeemed {
		t.Fatalf("expected redeemCompanyInvite to succeed after Pending clears, got (%v, %v)", redeemed, err)
	}
	if len(f.a.workflow.state.Invites) != 0 {
		t.Fatalf("expected invite to be consumed after Pending clears, got %+v", f.a.workflow.state.Invites)
	}
}
