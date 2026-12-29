package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedCall struct {
	method string
	path   string
	start  time.Time
	end    time.Time
}

type approvalFixture struct {
	mu           sync.Mutex
	nodes        []approvalNode
	policy       string
	mutations    []string
	calls        []recordedCall
	rtt          time.Duration
	failFinal    bool
	failDeny     bool
	failTagID    string
	ledgerPath   string
	ledgerSeen   bool
	a            *app
	cookie, csrf string
}

func newApprovalFixture(t testing.TB) *approvalFixture {
	t.Helper()
	f := &approvalFixture{policy: `{"grants":[]}`, ledgerPath: privateFilename(t, "approvals.json")}
	for i, id := range []string{"1", "2"} {
		n := approvalNode{node: node{ID: id, Name: "device-" + id, GivenName: "device-" + id, IPs: []string{"100.64.0." + id}, Expiry: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}, MachineKey: "mkey:test-key-" + id}
		n.UserIdentity.user = user{ID: id, Email: []string{"alice@example.com", "bob@example.com"}[i], Provider: "oidc"}
		n.UserIdentity.ProviderID = "https://accounts.google.com/subject-" + id
		f.nodes = append(f.nodes, n)
	}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	b, _ := json.Marshal(map[string]any{"state_path": f.ledgerPath, "allowed_domains": []string{"example.com"}})
	config := credential(t, "workflow.json", string(b))
	headscale := credential(t, "headscale.json", `{"policy":{"mode":"database"}}`)
	a, err := newApp(options{listen: "127.0.0.1:18100", origin: "http://127.0.0.1:18100", upstream: server.URL, keyFile: credential(t, "api", testKey), loginFile: credential(t, "login", testLogin), configFile: headscale, workflowFile: config, accessWrites: true, writes: true})
	if err != nil {
		t.Fatal(err)
	}
	f.a = a
	t.Cleanup(a.workflow.store.close)
	f.cookie, f.csrf = authorized(t, a)
	return f
}
func (f *approvalFixture) serve(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	f.mu.Lock()
	rtt := f.rtt
	f.mu.Unlock()
	if rtt > 0 {
		timer := time.NewTimer(rtt)
		select {
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, recordedCall{method: r.Method, path: r.URL.Path, start: start, end: time.Now()})
	if r.Header.Get("Authorization") != "Bearer "+testKey {
		w.WriteHeader(401)
		return
	}
	switch {
	case r.URL.Path == "/api/v1/node" && r.Method == "GET":
		respond(w, 200, map[string]any{"nodes": f.nodes})
	case r.URL.Path == "/api/v1/user":
		respond(w, 200, map[string]any{"users": []user{}})
	case r.URL.Path == "/api/v1/policy" && r.Method == "GET":
		respond(w, 200, map[string]string{"policy": f.policy})
	case r.URL.Path == "/api/v1/policy/check":
		respond(w, 200, map[string]any{})
	case r.URL.Path == "/api/v1/policy" && r.Method == "PUT":
		var p struct {
			Policy string `json:"policy"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		var v compiledPolicy
		_ = json.Unmarshal([]byte(p.Policy), &v)
		if f.failDeny && len(v.Grants) == 0 {
			w.WriteHeader(503)
			return
		}
		if f.failFinal && len(v.Grants) > 0 {
			f.failFinal = false
			w.WriteHeader(503)
			return
		}
		f.mutations = append(f.mutations, "policy")
		f.policy = p.Policy
		respond(w, 200, map[string]string{"policy": p.Policy})
	case strings.HasSuffix(r.URL.Path, "/tags") && r.Method == "POST":
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/node/"), "/tags")
		if f.failTagID != "" && f.failTagID == id {
			w.WriteHeader(503)
			return
		}
		var input struct {
			Tags []string `json:"tags"`
		}
		_ = json.NewDecoder(r.Body).Decode(&input)
		var policy compiledPolicy
		_ = json.Unmarshal([]byte(f.policy), &policy)
		if len(input.Tags) != 1 {
			w.WriteHeader(400)
			return
		}
		if owners, ok := policy.TagOwners[input.Tags[0]]; !ok || len(owners) != 0 {
			w.WriteHeader(400)
			return
		}
		var ledger workflowState
		b, _ := os.ReadFile(f.ledgerPath)
		_ = json.Unmarshal(b, &ledger)
		receipt, ok := ledger.Receipts[id]
		identityRecorded := receipt.Original.Email != "" && receipt.ProviderID != ""
		if receipt.Workload {
			identityRecorded = receipt.Original.Email == "" && receipt.ProviderID == "" && receipt.EnrollmentTag != "" && receipt.Fingerprint != ""
		}
		if !ok || !identityRecorded || receipt.Tag != input.Tags[0] {
			w.WriteHeader(500)
			return
		}
		f.ledgerSeen = true
		for i, n := range f.nodes {
			if n.ID == id {
				f.nodes[i].Tags = input.Tags
				f.nodes[i].UserIdentity.user = user{ID: "0", DisplayName: "TaggedDevices"}
				f.nodes[i].UserIdentity.ProviderID = ""
				f.mutations = append(f.mutations, "tag:"+id)
				respond(w, 200, map[string]any{})
				return
			}
		}
		w.WriteHeader(404)
	case strings.HasSuffix(r.URL.Path, "/approve_routes") && r.Method == "POST":
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/node/"), "/approve_routes")
		var input struct {
			Routes []string `json:"routes"`
		}
		_ = json.NewDecoder(r.Body).Decode(&input)
		for i, n := range f.nodes {
			if n.ID == id {
				f.nodes[i].Routes = append([]string{}, input.Routes...)
				f.mutations = append(f.mutations, "routes:"+id)
				respond(w, 200, map[string]any{"node": f.nodes[i]})
				return
			}
		}
		w.WriteHeader(404)
	case strings.HasSuffix(r.URL.Path, "/expire") && r.Method == "POST":
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/node/"), "/expire")
		for i, n := range f.nodes {
			if n.ID == id {
				q := r.URL.Query()
				switch {
				case q.Get("disableExpiry") == "true":
					f.nodes[i].Expiry = ""
				case q.Get("expiry") != "":
					f.nodes[i].Expiry = q.Get("expiry")
				default:
					f.nodes[i].Expiry = time.Now().UTC().Add(-time.Second).Format(time.RFC3339)
				}
				f.mutations = append(f.mutations, "expire:"+id)
				respond(w, 200, map[string]any{"node": f.nodes[i]})
				return
			}
		}
		w.WriteHeader(404)
	case strings.HasPrefix(r.URL.Path, "/api/v1/node/") && r.Method == "GET":
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/node/")
		for _, n := range f.nodes {
			if n.ID == id {
				respond(w, 200, map[string]any{"node": n})
				return
			}
		}
		w.WriteHeader(404)
	case strings.HasPrefix(r.URL.Path, "/api/v1/node/") && r.Method == "DELETE":
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/node/")
		f.mutations = append(f.mutations, "delete:"+id)
		for i, n := range f.nodes {
			if n.ID == id {
				f.nodes = append(f.nodes[:i], f.nodes[i+1:]...)
				respond(w, 200, map[string]any{})
				return
			}
		}
		w.WriteHeader(404)
	default:
		w.WriteHeader(404)
	}
}
func (f *approvalFixture) request(action string, input any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(input)
	return call(f.a, "POST", "/api/workflow/"+action, string(b), f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
}
func fixturePlan() accessPlan {
	return accessPlan{Devices: []string{"1", "2"}, Teams: []accessTeam{{Name: "developers", Devices: []string{"1"}}}, Grants: []accessGrant{{Team: "developers", Destinations: []string{"2"}, Ports: []string{"tcp:443"}}}}
}
func (f *approvalFixture) propose(t testing.TB, p accessPlan) string {
	t.Helper()
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := f.request("propose", map[string]any{"revision": v.Revision, "inventory": v.Inventory, "plan": p, "comment": "Approved company workflow"})
	if r.Code != 200 {
		t.Fatalf("propose %d %s", r.Code, r.Body.String())
	}
	return f.a.workflow.state.Proposals[len(f.a.workflow.state.Proposals)-1].ID
}
func (f *approvalFixture) approve(t testing.TB) {
	t.Helper()
	id := f.propose(t, fixturePlan())
	r := f.request("approve", map[string]string{"id": id})
	if r.Code != 200 {
		t.Fatalf("approve %d %s", r.Code, r.Body.String())
	}
}

func TestApprovalIsExplicitDurableAndUsesOnlyUnclaimableNodeTags(t *testing.T) {
	f := newApprovalFixture(t)
	id := f.propose(t, fixturePlan())
	if len(f.mutations) != 0 || f.a.workflow.state.Revision != 0 {
		t.Fatal("proposal changed network access")
	}
	r := f.request("approve", map[string]string{"id": id})
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if !f.ledgerSeen || len(f.mutations) != 4 || f.mutations[0] != "policy" || f.mutations[3] != "policy" {
		t.Fatalf("unsafe transition order: %v", f.mutations)
	}
	tags := append([]string{}, f.mutations[1:3]...)
	slices.Sort(tags)
	if strings.Join(tags, ",") != "tag:1,tag:2" {
		t.Fatalf("unsafe tag phase: %v", f.mutations)
	}
	var p compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &p)
	if len(p.Grants) != 1 || p.Grants[0].Src[0] != f.a.workflow.state.Receipts["1"].Tag || p.Grants[0].Dst[0] != f.a.workflow.state.Receipts["2"].Tag {
		t.Fatal("policy did not use exact approval tags")
	}
	for _, owners := range p.TagOwners {
		if len(owners) != 0 {
			t.Fatal("ordinary users may claim tags")
		}
	}
	if strings.Contains(f.policy, "100.64.") || strings.Contains(f.policy, "@example.com") {
		t.Fatal("reusable IP or identity selectors leaked into policy")
	}
	var saved workflowState
	data, _ := os.ReadFile(f.ledgerPath)
	if json.Unmarshal(data, &saved) != nil || saved.Pending != "" || saved.Receipts["1"].ProviderID == "" || saved.Receipts["1"].Original.Email != "alice@example.com" || saved.Proposals[0].Status != "approved" {
		t.Fatal("original identity and committed state missing")
	}
	view, _ := f.a.workflowSnapshot(context.Background())
	if view.Owners["1"].Email != "alice@example.com" {
		t.Fatal("upstream tagged owner erased UI receipt")
	}
}
func TestApprovalStaleOwnerKeyAndRevisionCannotGainAccess(t *testing.T) {
	for _, kind := range []string{"owner", "key", "revision"} {
		t.Run(kind, func(t *testing.T) {
			f := newApprovalFixture(t)
			id := f.propose(t, fixturePlan())
			f.mu.Lock()
			switch kind {
			case "owner":
				f.nodes[0].UserIdentity.Email = "mallory@example.com"
			case "key":
				f.nodes[0].MachineKey = "replacement-key"
			case "revision":
				f.a.workflow.state.Revision++
			}
			f.mu.Unlock()
			r := f.request("approve", map[string]string{"id": id})
			if r.Code != 409 || len(f.mutations) != 0 {
				t.Fatal("stale proposal granted access")
			}
		})
	}
}
func TestApprovalRejectsUntrustedIdentityWildcardPortsAndUnapprovedDestinations(t *testing.T) {
	for _, kind := range []string{"issuer", "domain", "tagged", "wildcard", "range", "destination"} {
		t.Run(kind, func(t *testing.T) {
			f := newApprovalFixture(t)
			p := fixturePlan()
			switch kind {
			case "issuer":
				f.nodes[0].UserIdentity.ProviderID = "https://evil.example/subject"
			case "domain":
				f.nodes[0].UserIdentity.Email = "alice@outside.example"
			case "tagged":
				f.nodes[0].Tags = []string{"tag:existing"}
			case "wildcard":
				p.Grants[0].Ports = []string{"*"}
			case "range":
				p.Grants[0].Ports = []string{"tcp:1-65535"}
			case "destination":
				p.Devices = []string{"1"}
				p.Teams[0].Devices = []string{"1"}
			}
			nodes, _ := f.a.approvalInventory(context.Background())
			if validatePlan(&p, nodes, f.a.workflow) == nil {
				t.Fatal("unreviewable access accepted")
			}
			if len(f.mutations) != 0 {
				t.Fatal("validation changed access")
			}
		})
	}
}
func TestApprovalFailureAfterTaggingForcesVerifiedDenyAllAndBlocks(t *testing.T) {
	f := newApprovalFixture(t)
	id := f.propose(t, fixturePlan())
	f.failFinal = true
	r := f.request("approve", map[string]string{"id": id})
	if r.Code != 409 || f.a.workflow.state.Blocked == "" {
		t.Fatal("failed final policy was reported as success")
	}
	var p compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &p)
	if len(p.Grants) != 0 {
		t.Fatal("uncertain transition retained grants")
	}
	if f.a.workflow.state.Receipts["1"].Original.Email == "" {
		t.Fatal("ownership lost during failed transition")
	}
	r = f.request("reconcile", map[string]any{})
	if r.Code != 200 || f.a.workflow.state.Blocked != "" || len(f.a.workflow.state.Plan.Devices) != 0 {
		t.Fatal("explicit deny-all reconciliation failed")
	}
}
func TestRevocationWithdrawsSourceAndDestinationBeforeDeletion(t *testing.T) {
	for _, id := range []string{"1", "2"} {
		t.Run(id, func(t *testing.T) {
			f := newApprovalFixture(t)
			f.approve(t)
			f.mutations = nil
			r := call(f.a, "POST", "/api/machines/"+id+"/delete", `{"confirmation":"device-`+id+`"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
			if r.Code != 200 {
				t.Fatal(r.Body.String())
			}
			if strings.Join(f.mutations, ",") != "policy,delete:"+id {
				t.Fatal("node deleted before grants removed")
			}
			var p compiledPolicy
			_ = json.Unmarshal([]byte(f.policy), &p)
			if len(p.Grants) != 0 {
				t.Fatal("revoked source/destination remained authorized")
			}
		})
	}
}
func TestWrongDeviceConfirmationDoesNotWithdrawAccess(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.mutations = nil
	r := call(f.a, "POST", "/api/machines/1/delete", `{"confirmation":"wrong"}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if r.Code != 409 || len(f.mutations) != 0 {
		t.Fatal("wrong confirmation changed access")
	}
}
func TestExpiryKeyDriftAndTagReassignmentWithdrawAllGrants(t *testing.T) {
	for _, kind := range []string{"key", "expiry", "reassigned"} {
		t.Run(kind, func(t *testing.T) {
			f := newApprovalFixture(t)
			f.approve(t)
			switch kind {
			case "key":
				f.nodes[0].MachineKey = "changed"
			case "expiry":
				r := f.a.workflow.state.Receipts["1"]
				r.Expiry = time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
				f.a.workflow.state.Receipts["1"] = r
				f.nodes[0].Expiry = ""
			case "reassigned":
				copy := f.nodes[0]
				copy.ID = "3"
				copy.MachineKey = "unapproved-key"
				f.nodes = append(f.nodes, copy)
			}
			err := f.a.reconcileWorkflow(context.Background(), false, "system")
			if kind == "reassigned" {
				if err == nil || f.a.workflow.state.Blocked == "" {
					t.Fatal("tag hijacking did not block access")
				}
			} else {
				if err != nil {
					t.Fatalf("device-scoped %s drift should quarantine instead of failing: %v", kind, err)
				}
				if f.a.workflow.state.Blocked != "" {
					t.Fatalf("device-scoped %s drift should not block workflow: %s", kind, f.a.workflow.state.Blocked)
				}
				if _, q := f.a.workflow.state.Quarantined["1"]; !q {
					t.Fatalf("device 1 was not quarantined on %s drift", kind)
				}
			}
			var p compiledPolicy
			_ = json.Unmarshal([]byte(f.policy), &p)
			if len(p.Grants) != 0 {
				t.Fatal("drift retained grants")
			}
		})
	}
}
func TestWorkflowRejectsAllowAllBootstrapAndOutOfBandPolicyChanges(t *testing.T) {
	f := newApprovalFixture(t)
	f.policy = `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],"grants":[]}`
	id := f.propose(t, fixturePlan())
	r := f.request("approve", map[string]string{"id": id})
	if r.Code != 409 || len(f.mutations) != 0 {
		t.Fatal("unmanaged bootstrap policy overwritten or accepted")
	}
	f.policy = `{"grants":[]}`
	f.approve(t)
	f.policy = `{"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`
	if f.a.reconcileWorkflow(context.Background(), false, "system") == nil {
		t.Fatal("external policy drift unreported")
	}
	var p compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &p)
	if len(p.Grants) != 0 {
		t.Fatal("external policy drift not denied")
	}
}
func TestWorkflowBootstrapRequiresExplicitEmptyGrantArray(t *testing.T) {
	for _, raw := range []string{`{}`, `{"grants":null}`, `{"grants":{}}`, `{"grants":[] ,"acls":[]}`} {
		t.Run(raw, func(t *testing.T) {
			f := newApprovalFixture(t)
			f.policy = raw
			id := f.propose(t, fixturePlan())
			r := f.request("approve", map[string]string{"id": id})
			if r.Code != 409 || len(f.mutations) != 0 {
				t.Fatalf("unsafe bootstrap %s: %d", raw, r.Code)
			}
		})
	}
}
func TestUnverifiedDenialRetriesAfterUpstreamRecovery(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	// Simulate out-of-band ACL tampering (security integrity violation) while
	// Headscale rejects the deny-all write, verifying retry on recovery.
	f.policy = `{"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`
	f.failDeny = true
	if f.a.reconcileWorkflow(context.Background(), false, "system") == nil || f.a.workflow.state.Blocked == "" || f.a.workflow.state.DenialVerified {
		t.Fatal("failed denial was reported as verified")
	}
	var p compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &p)
	if len(p.Grants) == 0 {
		t.Fatal("fixture did not preserve old grants during failure")
	}
	f.failDeny = false
	_ = f.a.reconcileWorkflow(context.Background(), false, "system")
	_ = json.Unmarshal([]byte(f.policy), &p)
	if len(p.Grants) != 0 || !f.a.workflow.state.DenialVerified || f.a.workflow.state.Blocked == "" {
		t.Fatal("recovery did not verify deny-all while keeping changes blocked")
	}
	audits := len(f.a.workflow.state.Audit)
	if f.a.reconcileWorkflow(context.Background(), false, "system") != nil || len(f.a.workflow.state.Audit) != audits {
		t.Fatal("verified blocked polling generated repeated mutations or audit spam")
	}
}
func TestGoogleMemberIdentifierAcceptsOnlyExactOfficialIssuers(t *testing.T) {
	for _, id := range []string{"https://accounts.google.com/123456", "accounts.google.com/123456"} {
		if !googleMemberIdentity(id) {
			t.Fatal("valid Google identifier rejected")
		}
	}
	for _, id := range []string{"https://accounts.google.com/", "https://accounts.google.com.evil.test/123", "https://accounts.google.com/123/456", "accounts.google.com/123?evil=1", "http://accounts.google.com/123"} {
		if googleMemberIdentity(id) {
			t.Fatalf("unsafe identifier accepted %s", id)
		}
	}
}
func TestWorkflowSnapshotsRemainDetachedFromConcurrentProposalUpdates(t *testing.T) {
	f := newApprovalFixture(t)
	id := f.propose(t, fixturePlan())
	snapshot, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_, _ = json.Marshal(snapshot)
		}
	}()
	r := f.request("reject", map[string]string{"id": id})
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	wg.Wait()
	if snapshot.Proposals[0].Status != "pending" {
		t.Fatal("a captured snapshot was mutated by a later request")
	}
}
func TestWorkflowCSRFAndReadOnlyPreventWrites(t *testing.T) {
	f := newApprovalFixture(t)
	v, _ := f.a.workflowSnapshot(context.Background())
	b, _ := json.Marshal(map[string]any{"revision": v.Revision, "inventory": v.Inventory, "plan": fixturePlan()})
	r := call(f.a, "POST", "/api/workflow/propose", string(b), f.cookie, "wrong", f.a.o.origin, "127.0.0.1:18100")
	if r.Code != 403 || len(f.a.workflow.state.Proposals) != 0 {
		t.Fatal("CSRF bypass")
	}
	f.a.o.accessWrites = false
	r = f.request("propose", json.RawMessage(b))
	if r.Code != 403 {
		t.Fatal("read-only bypass")
	}
}
func TestWorkflowSnapshotNeverReturnsProviderOrMachineCredentials(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	r := call(f.a, "GET", "/api/snapshot", "", f.cookie, "", f.a.o.origin, "127.0.0.1:18100")
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	for _, secret := range []string{"machineKey", "providerId", "provider_id", "subject-1", "mkey:test-key"} {
		if strings.Contains(r.Body.String(), secret) {
			t.Fatalf("private receipt leaked %s", secret)
		}
	}
}
func TestOperationsProjectionBoundsAndFreshness(t *testing.T) {
	p := credential(t, "operations.json", `{"generated_at":"2020-01-01T00:00:00Z","checks":[{"name":"Backup","status":"pass","message":"Verified"}]}`)
	_ = os.Chmod(p, 0644)
	s := readOperations(p)
	if len(s.Checks) != 2 || s.Checks[1].Status != "warning" {
		t.Fatal("stale projection not identified")
	}
	_ = os.WriteFile(p, []byte(`{"generated_at":"2020-01-01T00:00:00Z","checks":[{"name":"Backup","status":"unknown","message":"secret"}]}`), 0644)
	if strings.Contains(readOperations(p).Checks[0].Message, "secret") {
		t.Fatal("unvalidated projection forwarded")
	}
	_ = os.Chmod(p, 0666)
	if readOperations(p).Checks[0].Status != "warning" {
		t.Fatal("writable projection accepted")
	}
}
func TestInterruptedApprovalRetainsIdentityAndRequiresDenyAllReconciliation(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.state.Pending = "interrupted"
	if w.store.write(w.state) != nil {
		t.Fatal("save")
	}
	w.store.close()
	config := credential(t, "workflow-reopen.json", `{"state_path":"`+f.ledgerPath+`","allowed_domains":["example.com"]}`)
	reopened, err := loadWorkflow(config)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.store.close()
	f.a.workflow = reopened
	if reopened.state.Blocked == "" || reopened.state.Receipts["1"].ProviderID == "" {
		t.Fatal("interrupted ownership mapping lost")
	}
	r := f.request("reconcile", map[string]any{})
	if r.Code != 200 {
		b, _ := io.ReadAll(r.Result().Body)
		t.Fatal(string(b))
	}
}
func TestUnsafeRestoredReceiptCannotCompileWildcardSelectors(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	w.store.close()
	receipt := w.state.Receipts["1"]
	receipt.Tag = "*"
	w.state.Receipts["1"] = receipt
	b, _ := json.Marshal(w.state)
	if os.WriteFile(f.ledgerPath, b, 0600) != nil {
		t.Fatal("fixture write")
	}
	config := credential(t, "restored.json", `{"state_path":"`+f.ledgerPath+`","allowed_domains":["example.com"]}`)
	if reopened, err := loadWorkflow(config); err == nil {
		reopened.store.close()
		t.Fatal("unsafe restored selector accepted")
	}
}

func TestWorkflowSnapshotEmptyCollectionsAreArraysWithoutChangingLedger(t *testing.T) {
	f := newApprovalFixture(t)
	// A legacy empty ledger and a first company request both lack policy proposals.
	for _, withRequest := range []bool{false, true} {
		w := f.a.workflow
		w.mu.Lock()
		w.state.Proposals = nil
		w.state.Audit = nil
		w.state.Requests = nil
		if withRequest {
			w.state.Requests = []companyRequest{{ID: randomToken(), Subject: "member-subject", Email: "member@example.com", Reason: "Work", Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339)}}
		}
		before, _ := json.Marshal(w.state)
		w.mu.Unlock()
		view, err := f.a.workflowSnapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(view)
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			t.Fatal("bad workflow projection")
		}
		for _, name := range []string{"devices", "proposals", "audit", "requests"} {
			if len(fields[name]) == 0 || fields[name][0] != '[' {
				t.Fatalf("%s is not an array: %s", name, fields[name])
			}
		}
		w.mu.Lock()
		after, _ := json.Marshal(w.state)
		w.mu.Unlock()
		if string(before) != string(after) {
			t.Fatal("normalizing the view changed durable approval state")
		}
	}
}

func TestDriftProjectsBlockedDetailAndPreservesLastPlanAcrossReconciliation(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	expectedPlan := f.a.workflow.state.Plan

	// Simulate cross-node tag hijacking (security integrity violation) to trigger
	// fail-closed lockdown with BlockedDetail and preserved LastPlan.
	hijack := f.nodes[0]
	hijack.ID = "3"
	hijack.MachineKey = "hijack-key"
	f.nodes = append(f.nodes, hijack)

	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err == nil {
		t.Fatal("expected integrity violation error")
	}
	if !strings.Contains(f.a.workflow.state.BlockedDetail, "approval tag") {
		t.Fatalf("expected concrete tag integrity detail, got %q", f.a.workflow.state.BlockedDetail)
	}
	// Remove the hijacked node before recovery approval.
	f.nodes = f.nodes[:2]
	if f.a.workflow.state.LastPlan == nil || len(f.a.workflow.state.LastPlan.Devices) != len(expectedPlan.Devices) {
		t.Fatalf("expected LastPlan to preserve previous approved plan, got %+v", f.a.workflow.state.LastPlan)
	}
	view, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if view.BlockedDetail != f.a.workflow.state.BlockedDetail || view.LastPlan == nil || len(view.LastPlan.Grants) != 1 {
		t.Fatalf("snapshot did not project BlockedDetail and LastPlan: %+v", view)
	}

	// Running blockWorkflow again while already blocked must not overwrite LastPlan with emptyPlan.
	_ = f.a.blockWorkflow("Repeated block while already blocked")
	if f.a.workflow.state.LastPlan == nil || len(f.a.workflow.state.LastPlan.Devices) != len(expectedPlan.Devices) {
		t.Fatalf("second block overwrote LastPlan: %+v", f.a.workflow.state.LastPlan)
	}

	// Explicit reconciliation clears Blocked and BlockedDetail while keeping LastPlan.
	rec := f.request("reconcile", map[string]any{})
	if rec.Code != 200 {
		t.Fatalf("reconcile failed: %d %s", rec.Code, rec.Body.String())
	}
	if f.a.workflow.state.Blocked != "" || f.a.workflow.state.BlockedDetail != "" {
		t.Fatalf("expected Blocked and BlockedDetail cleared, got %q / %q", f.a.workflow.state.Blocked, f.a.workflow.state.BlockedDetail)
	}
	if f.a.workflow.state.LastPlan == nil || len(f.a.workflow.state.LastPlan.Devices) != len(expectedPlan.Devices) {
		t.Fatalf("explicit reconcile cleared LastPlan prematurely: %+v", f.a.workflow.state.LastPlan)
	}

	// Verify LastPlan persists across ledger reload.
	f.a.workflow.store.close()
	cfg := credential(t, "workflow-reload-lastplan.json", `{"state_path":"`+f.ledgerPath+`","allowed_domains":["example.com"]}`)
	reloaded, err := loadWorkflow(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reloaded.store.close)
	f.a.workflow = reloaded
	if reloaded.state.LastPlan == nil || len(reloaded.state.LastPlan.Devices) != len(expectedPlan.Devices) {
		t.Fatalf("LastPlan did not survive reload: %+v", reloaded.state.LastPlan)
	}

	// Applying a new non-empty plan clears LastPlan.
	newPlan := accessPlan{Devices: []string{"2"}, Teams: []accessTeam{}, Grants: []accessGrant{}}
	propID := f.propose(t, newPlan)
	res := f.request("approve", map[string]string{"id": propID})
	if res.Code != 200 {
		t.Fatalf("approve new plan failed: %d %s", res.Code, res.Body.String())
	}
	if f.a.workflow.state.LastPlan != nil {
		t.Fatalf("expected LastPlan cleared after applying non-empty plan, got %+v", f.a.workflow.state.LastPlan)
	}
}

func TestPolicyGuardDriftProjectsBlockedDetail(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	f.policy = `{"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`
	if err := f.a.reconcileWorkflow(context.Background(), false, "system"); err == nil {
		t.Fatal("expected policy drift error")
	}
	if !strings.Contains(f.a.workflow.state.BlockedDetail, "policy changed outside the approval workflow") {
		t.Fatalf("expected policyGuard detail, got %q", f.a.workflow.state.BlockedDetail)
	}
	if f.a.workflow.state.LastPlan == nil || len(f.a.workflow.state.LastPlan.Devices) != 2 {
		t.Fatalf("expected LastPlan saved on policy drift, got %+v", f.a.workflow.state.LastPlan)
	}
}

func TestLegacyLedgerWithoutBlockedDetailOrLastPlanLoadsCleanly(t *testing.T) {
	f := newApprovalFixture(t)
	f.a.workflow.store.close()
	legacy := `{"version":1,"revision":2,"plan":{"device_ids":[],"teams":[],"grants":[]},"receipts":{},"proposals":[],"audit":[],"policy_hash":"","pending":"","blocked":"","denial_verified":false}`
	if err := os.WriteFile(f.ledgerPath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := credential(t, "legacy-workflow.json", `{"state_path":"`+f.ledgerPath+`","allowed_domains":["example.com"]}`)
	reloaded, err := loadWorkflow(cfg)
	if err != nil {
		t.Fatalf("legacy ledger failed to load: %v", err)
	}
	t.Cleanup(reloaded.store.close)
	f.a.workflow = reloaded
	if reloaded.state.BlockedDetail != "" || reloaded.state.LastPlan != nil {
		t.Fatalf("unexpected fields on legacy ledger: detail=%q lastPlan=%+v", reloaded.state.BlockedDetail, reloaded.state.LastPlan)
	}
	view, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(view)
	if strings.Contains(string(raw), "blocked_detail") || strings.Contains(string(raw), "last_plan") {
		t.Fatalf("expected omitempty for absent drift fields, got %s", string(raw))
	}
}

func TestAvailableRoutesIgnoredByInventoryDigest(t *testing.T) {
	f := newApprovalFixture(t)
	beforeDigest := inventoryDigest(f.nodes)
	id := f.propose(t, fixturePlan())
	if id == "" {
		t.Fatal("expected proposal id")
	}
	f.mu.Lock()
	f.nodes[0].AvailableRoutes = []string{"0.0.0.0/0", "::/0", "10.50.0.0/16"}
	afterDigest := inventoryDigest(f.nodes)
	f.mu.Unlock()
	if beforeDigest != afterDigest {
		t.Fatalf("inventoryDigest changed when AvailableRoutes changed: %s != %s", beforeDigest, afterDigest)
	}
	if w := f.request("approve", map[string]string{"id": id}); w.Code != 200 {
		t.Fatalf("pending proposal should not be cancelled by newly advertised routes: status %d: %s", w.Code, w.Body.String())
	}
}

func TestRouteApprovalWorkflowGateAndAudit(t *testing.T) {
	f := newApprovalFixture(t)
	f.mu.Lock()
	f.nodes[0].AvailableRoutes = []string{"0.0.0.0/0", "::/0", "10.20.0.0/16"}
	f.mu.Unlock()

	// Workflow mode with accessWrites=false must reject route approval even when device writes=true.
	f.a.o.writes = true
	f.a.o.accessWrites = false
	if w := call(f.a, "POST", "/api/machines/1/routes", `{"routes":["0.0.0.0/0","::/0","10.20.0.0/16"]}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 || !strings.Contains(w.Body.String(), "Access changes are disabled") {
		t.Fatalf("route approval without accessWrites: status %d body %s", w.Code, w.Body.String())
	}
	if len(f.mutations) != 0 || len(f.a.deviceAudit.entries()) != 0 {
		t.Fatalf("blocked route approval should not mutate upstream or audit: mutations=%v audit=%v", f.mutations, f.a.deviceAudit.entries())
	}

	// Enabling accessWrites still refuses unapproved devices, lockdown, and
	// exit routes on devices that are not pinned workloads.
	f.a.o.accessWrites = true
	if w := call(f.a, "POST", "/api/machines/1/routes", `{"routes":["10.20.0.0/16"]}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 || !strings.Contains(w.Body.String(), "approved devices") {
		t.Fatalf("route approval for unapproved device: status %d body %s", w.Code, w.Body.String())
	}
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Plan.Devices = []string{"1"}
	f.a.workflow.state.Blocked = "test lockdown"
	f.a.workflow.mu.Unlock()
	if w := call(f.a, "POST", "/api/machines/1/routes", `{"routes":["10.20.0.0/16"]}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 409 {
		t.Fatalf("route approval during lockdown: status %d body %s", w.Code, w.Body.String())
	}
	f.a.workflow.mu.Lock()
	f.a.workflow.state.Blocked = ""
	f.a.workflow.mu.Unlock()
	if w := call(f.a, "POST", "/api/machines/1/routes", `{"routes":["0.0.0.0/0","::/0","10.20.0.0/16"]}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 403 || !strings.Contains(w.Body.String(), "pinned workload") {
		t.Fatalf("exit route for unpinned device: status %d body %s", w.Code, w.Body.String())
	}
	if len(f.mutations) != 0 || len(f.a.deviceAudit.entries()) != 0 {
		t.Fatalf("refused route approval should not mutate upstream or audit: mutations=%v audit=%v", f.mutations, f.a.deviceAudit.entries())
	}
	auditPath := privateFilename(t, "device-audit.json")
	devAudit, err := loadDeviceAuditService(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(devAudit.close)
	f.a.deviceAudit = devAudit

	f.a.workflow.mu.Lock()
	f.a.workflow.workloads = map[string]workloadPin{"1": {ID: "1"}}
	f.a.workflow.mu.Unlock()
	if w := call(f.a, "POST", "/api/machines/1/routes", `{"routes":["0.0.0.0/0","::/0","10.20.0.0/16"]}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("route approval with accessWrites: status %d body %s", w.Code, w.Body.String())
	}
	entries := f.a.deviceAudit.entries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 device audit entry, got %d", len(entries))
	}
	entry := entries[0]
	if entry.Actor != "token-administrator" || entry.Action != "device-routes-updated" || entry.DeviceID != "1" || entry.Device != "device-1" || strings.Join(entry.AddedRoutes, ",") != "0.0.0.0/0,10.20.0.0/16,::/0" || len(entry.RemovedRoutes) != 0 {
		t.Fatalf("unexpected device route audit entry: %+v", entry)
	}
	if len(f.a.workflow.state.Audit) != 0 {
		t.Fatalf("route approval should not write freeform entries to workflow audit: %+v", f.a.workflow.state.Audit)
	}
	var persisted deviceAuditState
	raw, err := os.ReadFile(auditPath)
	if err != nil || json.Unmarshal(raw, &persisted) != nil {
		t.Fatalf("failed to read persisted device audit: %v", err)
	}
	if len(persisted.Audit) != 1 || persisted.Audit[0].Action != "device-routes-updated" {
		t.Fatalf("device route audit entry not persisted durably: %+v", persisted.Audit)
	}

	// Clearing routes records removed CIDRs in device audit.
	if w := call(f.a, "POST", "/api/machines/1/routes", `{"routes":[]}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100"); w.Code != 200 {
		t.Fatalf("clear routes with accessWrites: status %d body %s", w.Code, w.Body.String())
	}
	entries = f.a.deviceAudit.entries()
	if len(entries) != 2 || entries[1].Action != "device-routes-updated" || len(entries[1].AddedRoutes) != 0 || strings.Join(entries[1].RemovedRoutes, ",") != "0.0.0.0/0,10.20.0.0/16,::/0" {
		t.Fatalf("unexpected clear routes device audit: %+v", entries)
	}
}

func TestRouteApprovalSucceedsWhenAuditWriteFails(t *testing.T) {
	f := newApprovalFixture(t)
	f.mu.Lock()
	f.nodes[0].AvailableRoutes = []string{"0.0.0.0/0", "::/0", "10.20.0.0/16"}
	f.mu.Unlock()
	f.a.o.writes = true
	f.a.o.accessWrites = true

	auditPath := privateFilename(t, "device-audit.json")
	devAudit, err := loadDeviceAuditService(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(devAudit.close)
	// Point the device audit store at a missing directory so the post-mutation audit write fails.
	devAudit.store.path = filepath.Join(t.TempDir(), "missing", "device-audit.json")
	f.a.deviceAudit = devAudit

	f.a.workflow.state.Plan.Devices = []string{"1"}

	w := call(f.a, "POST", "/api/machines/1/routes", `{"routes":["10.20.0.0/16"]}`, f.cookie, f.csrf, f.a.o.origin, "127.0.0.1:18100")
	if w.Code != 200 {
		t.Fatalf("expected 200 when audit write fails after approve_routes succeeds, got %d %s", w.Code, w.Body.String())
	}
	f.mu.Lock()
	mutations := append([]string{}, f.mutations...)
	f.mu.Unlock()
	if len(mutations) != 1 || mutations[0] != "routes:1" {
		t.Fatalf("expected upstream approve_routes mutation, got %v", mutations)
	}
	if len(f.a.deviceAudit.entries()) != 0 {
		t.Fatalf("failed audit write should not leave unpersisted entry in memory: %+v", f.a.deviceAudit.entries())
	}
}

func sequentialRoundTrips(calls []recordedCall) int {
	if len(calls) == 0 {
		return 0
	}
	sorted := append([]recordedCall{}, calls...)
	slices.SortFunc(sorted, func(a, b recordedCall) int {
		if a.start.Before(b.start) {
			return -1
		}
		if a.start.After(b.start) {
			return 1
		}
		return 0
	})
	dp := make([]int, len(sorted))
	best := 0
	for i := range sorted {
		dp[i] = 1
		for j := 0; j < i; j++ {
			if !sorted[j].end.After(sorted[i].start) && dp[j]+1 > dp[i] {
				dp[i] = dp[j] + 1
			}
		}
		if dp[i] > best {
			best = dp[i]
		}
	}
	return best
}

func peakConcurrency(calls []recordedCall) int {
	type event struct {
		at    time.Time
		delta int
	}
	events := make([]event, 0, len(calls)*2)
	for _, c := range calls {
		events = append(events, event{at: c.start, delta: 1}, event{at: c.end, delta: -1})
	}
	slices.SortFunc(events, func(a, b event) int {
		if a.at.Before(b.at) {
			return -1
		}
		if a.at.After(b.at) {
			return 1
		}
		return a.delta - b.delta
	})
	cur, peak := 0, 0
	for _, e := range events {
		cur += e.delta
		if cur > peak {
			peak = cur
		}
	}
	return peak
}

func addTestNodes(f *approvalFixture, startID, count int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []string
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("%d", startID+i)
		n := approvalNode{
			node: node{
				ID:        id,
				Name:      "device-" + id,
				GivenName: "device-" + id,
				IPs:       []string{fmt.Sprintf("100.64.1.%d", startID+i)},
				Expiry:    time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
			},
			MachineKey: "mkey:test-key-" + id,
		}
		n.UserIdentity.user = user{ID: id, Email: fmt.Sprintf("user%s@example.com", id), Provider: "oidc"}
		n.UserIdentity.ProviderID = "https://accounts.google.com/subject-" + id
		f.nodes = append(f.nodes, n)
		ids = append(ids, id)
	}
	return ids
}

func TestApprovalZeroNewDevicesUsesFiveCallsInFourRoundTrips(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)

	plan := copyPlan(f.a.workflow.state.Plan)
	plan.Grants[0].Ports = []string{"tcp:443", "tcp:8443"}
	id := f.propose(t, plan)

	f.mu.Lock()
	f.calls = nil
	f.mutations = nil
	f.rtt = 20 * time.Millisecond
	f.mu.Unlock()

	r := f.request("approve", map[string]string{"id": id})
	if r.Code != 200 {
		t.Fatalf("approve failed: %d %s", r.Code, r.Body.String())
	}

	f.mu.Lock()
	calls := append([]recordedCall{}, f.calls...)
	mutations := append([]string{}, f.mutations...)
	f.mu.Unlock()

	if len(calls) != 5 {
		t.Fatalf("expected 5 HTTP calls for zero-new-device approval, got %d: %+v", len(calls), calls)
	}
	if rt := sequentialRoundTrips(calls); rt != 4 {
		t.Fatalf("expected 4 sequential round trips for zero-new-device approval, got %d", rt)
	}
	if strings.Join(mutations, ",") != "policy" {
		t.Fatalf("expected only final policy mutation without staging or tagging, got %v", mutations)
	}
	nodeGets := 0
	for _, c := range calls {
		if c.method == "GET" && c.path == "/api/v1/node" {
			nodeGets++
		}
		if strings.HasSuffix(c.path, "/tags") {
			t.Fatalf("unexpected tag call on zero-new-device approval: %+v", c)
		}
	}
	if nodeGets != 1 {
		t.Fatalf("expected 1 GET /api/v1/node call, got %d", nodeGets)
	}
}

func TestServiceProposeFetchesInventoryOnce(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	alice := permissionIdentity("accounts.google.com/subject-1")

	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()

	r := f.request("service-propose", map[string]any{
		"destination_id": "2",
		"port":           "tcp:443",
		"user_ids":       []string{alice},
		"revision":       v.Revision,
		"inventory":      v.Inventory,
	})
	if r.Code != 200 {
		t.Fatalf("service-propose failed: %d %s", r.Code, r.Body.String())
	}

	f.mu.Lock()
	calls := append([]recordedCall{}, f.calls...)
	f.mu.Unlock()

	nodeGets := 0
	for _, c := range calls {
		if c.method == "GET" && c.path == "/api/v1/node" {
			nodeGets++
		}
	}
	if nodeGets != 1 {
		t.Fatalf("expected 1 GET /api/v1/node call for service-propose, got %d (%+v)", nodeGets, calls)
	}
}

func TestApprovalSixteenNewDevicesCompletesAt350msRTT(t *testing.T) {
	f := newApprovalFixture(t)
	f.mu.Lock()
	f.nodes = nil
	f.mu.Unlock()
	ids := addTestNodes(f, 1, 16)
	plan := accessPlan{
		Devices: ids,
		Teams:   []accessTeam{{Name: "developers", Devices: ids[:15]}},
		Grants:  []accessGrant{{Team: "developers", Destinations: []string{ids[15]}, Ports: []string{"tcp:443"}}},
	}
	id := f.propose(t, plan)

	f.mu.Lock()
	f.calls = nil
	f.mutations = nil
	f.rtt = 350 * time.Millisecond
	f.mu.Unlock()

	r := f.request("approve", map[string]string{"id": id})
	if r.Code != 200 {
		t.Fatalf("16-device approval at 350ms RTT failed: %d %s", r.Code, r.Body.String())
	}
	if f.a.workflow.state.Blocked != "" {
		t.Fatalf("workflow unexpectedly blocked: %s", f.a.workflow.state.Blocked)
	}

	f.mu.Lock()
	calls := append([]recordedCall{}, f.calls...)
	mutations := append([]string{}, f.mutations...)
	f.mu.Unlock()

	if len(calls) != 25 {
		t.Fatalf("expected 25 HTTP calls for 16-device approval, got %d", len(calls))
	}
	if rt := sequentialRoundTrips(calls); rt != 12 {
		t.Fatalf("expected 12 sequential round trips for 16-device approval, got %d", rt)
	}
	var tagCalls []recordedCall
	for _, c := range calls {
		if strings.HasSuffix(c.path, "/tags") {
			tagCalls = append(tagCalls, c)
		}
	}
	if peak := peakConcurrency(tagCalls); peak < 2 || peak > maxTagConcurrency {
		t.Fatalf("expected bounded tag concurrency in [2,%d], got %d", maxTagConcurrency, peak)
	}
	if len(mutations) != 18 || mutations[0] != "policy" || mutations[len(mutations)-1] != "policy" {
		t.Fatalf("unsafe mutation phase order for 16 devices: %v", mutations)
	}
}

func TestApprovalConcurrentTagFailureEnforcesDenyAll(t *testing.T) {
	f := newApprovalFixture(t)
	f.mu.Lock()
	f.nodes = nil
	f.mu.Unlock()
	ids := addTestNodes(f, 1, 8)
	plan := accessPlan{
		Devices: ids,
		Teams:   []accessTeam{{Name: "developers", Devices: ids[:7]}},
		Grants:  []accessGrant{{Team: "developers", Destinations: []string{ids[7]}, Ports: []string{"tcp:443"}}},
	}
	id := f.propose(t, plan)

	f.mu.Lock()
	f.calls = nil
	f.mutations = nil
	f.rtt = 25 * time.Millisecond
	f.failTagID = "3"
	f.mu.Unlock()

	r := f.request("approve", map[string]string{"id": id})
	if r.Code != 409 {
		t.Fatalf("expected 409 on concurrent tag failure, got %d %s", r.Code, r.Body.String())
	}
	if f.a.workflow.state.Blocked == "" || !f.a.workflow.state.DenialVerified {
		t.Fatalf("expected blocked workflow with verified deny-all, got blocked=%q verified=%v", f.a.workflow.state.Blocked, f.a.workflow.state.DenialVerified)
	}

	var p compiledPolicy
	_ = json.Unmarshal([]byte(f.policy), &p)
	if len(p.Grants) != 0 {
		t.Fatalf("concurrent tag failure left grants active: %+v", p.Grants)
	}

	f.mu.Lock()
	calls := append([]recordedCall{}, f.calls...)
	f.mu.Unlock()

	// Verify every in-flight tag request completed before post-failure inventory
	// re-read and before deny-all policy enforcement started.
	var lastTagEnd time.Time
	var postFailInv recordedCall
	var denyCheckStart time.Time
	policyChecks := 0
	nodeGets := 0
	for _, c := range calls {
		if strings.HasSuffix(c.path, "/tags") && c.end.After(lastTagEnd) {
			lastTagEnd = c.end
		}
		if c.method == "GET" && c.path == "/api/v1/node" {
			nodeGets++
			if nodeGets == 2 {
				postFailInv = c
			}
		}
		if c.path == "/api/v1/policy/check" {
			policyChecks++
			if policyChecks == 2 {
				denyCheckStart = c.start
			}
		}
	}
	if denyCheckStart.IsZero() {
		t.Fatal("deny-all policy check was not executed")
	}
	if lastTagEnd.IsZero() {
		t.Fatal("no tag requests were recorded")
	}
	if nodeGets < 2 || postFailInv.start.IsZero() {
		t.Fatalf("expected post-failure inventory re-read before deny-all, got %d GET /api/v1/node calls", nodeGets)
	}
	if lastTagEnd.After(postFailInv.start) {
		t.Fatalf("tag request finished (%v) after post-failure inventory re-read started (%v)", lastTagEnd, postFailInv.start)
	}
	if postFailInv.end.After(denyCheckStart) {
		t.Fatalf("post-failure inventory re-read finished (%v) after deny-all enforcement started (%v)", postFailInv.end, denyCheckStart)
	}
	if lastTagEnd.After(denyCheckStart) {
		t.Fatalf("tag request finished (%v) after deny-all enforcement started (%v)", lastTagEnd, denyCheckStart)
	}
}

func BenchmarkApprovalZeroNewDevices(b *testing.B) {
	f := newApprovalFixture(b)
	f.approve(b)
	ports := [][]string{{"tcp:443", "tcp:8443"}, {"tcp:443"}}

	var totalCalls, totalRoundTrips int
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		f.mu.Lock()
		f.rtt = 0
		f.mu.Unlock()
		plan := copyPlan(f.a.workflow.state.Plan)
		plan.Grants[0].Ports = ports[i%2]
		id := f.propose(b, plan)
		f.mu.Lock()
		f.calls = nil
		f.rtt = 20 * time.Millisecond
		f.mu.Unlock()
		b.StartTimer()

		r := f.request("approve", map[string]string{"id": id})
		if r.Code != 200 {
			b.Fatalf("approve failed: %d %s", r.Code, r.Body.String())
		}

		b.StopTimer()
		f.mu.Lock()
		totalCalls += len(f.calls)
		totalRoundTrips += sequentialRoundTrips(f.calls)
		f.mu.Unlock()
		b.StartTimer()
	}
	b.ReportMetric(float64(totalCalls)/float64(b.N), "calls/op")
	b.ReportMetric(float64(totalRoundTrips)/float64(b.N), "roundtrips/op")
}

func BenchmarkApprovalSixteenNewDevices(b *testing.B) {
	var totalCalls, totalRoundTrips int
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		f := newApprovalFixture(b)
		f.mu.Lock()
		f.nodes = nil
		f.mu.Unlock()
		ids := addTestNodes(f, 1, 16)
		plan := accessPlan{
			Devices: ids,
			Teams:   []accessTeam{{Name: "developers", Devices: ids[:15]}},
			Grants:  []accessGrant{{Team: "developers", Destinations: []string{ids[15]}, Ports: []string{"tcp:443"}}},
		}
		id := f.propose(b, plan)
		f.mu.Lock()
		f.calls = nil
		f.rtt = 20 * time.Millisecond
		f.mu.Unlock()
		b.StartTimer()

		r := f.request("approve", map[string]string{"id": id})
		if r.Code != 200 {
			b.Fatalf("approve failed: %d %s", r.Code, r.Body.String())
		}

		b.StopTimer()
		f.mu.Lock()
		totalCalls += len(f.calls)
		totalRoundTrips += sequentialRoundTrips(f.calls)
		f.mu.Unlock()
		b.StartTimer()
	}
	b.ReportMetric(float64(totalCalls)/float64(b.N), "calls/op")
	b.ReportMetric(float64(totalRoundTrips)/float64(b.N), "roundtrips/op")
}

func TestPlanDiffsCalculation(t *testing.T) {
	before := accessPlan{
		Devices: []string{"2", "1", "3"},
		Teams: []accessTeam{
			{Name: "developers", Devices: []string{"1", "2"}},
			{Name: "legacy", Devices: []string{"3"}},
			{Name: "unchanged", Devices: []string{"1"}},
		},
		Grants: []accessGrant{
			{Team: "developers", Destinations: []string{"3"}, Ports: []string{"tcp:443", "tcp:22"}},
			{Team: "legacy", Destinations: []string{"2"}, Ports: []string{"tcp:80"}},
		},
		DeviceGrants: []deviceServiceGrant{
			{Destination: "3", Port: "tcp:22", Devices: []string{"1", "2"}},
			{Destination: "2", Port: "tcp:8443", Devices: []string{"3"}},
			{Destination: "1", Port: "tcp:443", Devices: []string{"2"}},
		},
		Transport: []transportGrant{
			{Kind: "exit-node", Sources: []string{"1", "2"}, Destination: "3"},
			{Kind: "peer-relay", Sources: []string{"1"}, Destination: "3"},
		},
	}
	after := accessPlan{
		Devices: []string{"1", "2", "4"},
		Teams: []accessTeam{
			{Name: "developers", Devices: []string{"4", "1"}},
			{Name: "ops", Devices: []string{"4"}},
			{Name: "unchanged", Devices: []string{"1"}},
		},
		Grants: []accessGrant{
			{Team: "developers", Destinations: []string{"3"}, Ports: []string{"tcp:22", "tcp:443"}},
			{Team: "ops", Destinations: []string{"2"}, Ports: []string{"tcp:5432"}},
		},
		DeviceGrants: []deviceServiceGrant{
			{Destination: "3", Port: "tcp:22", Devices: []string{"4", "1"}},
			{Destination: "4", Port: "tcp:5432", Devices: []string{"1"}},
			{Destination: "1", Port: "tcp:443", Devices: []string{"2"}},
		},
		Transport: []transportGrant{
			{Kind: "exit-node", Sources: []string{"1", "4"}, Destination: "3"},
			{Kind: "peer-relay", Sources: []string{"2"}, Destination: "4"},
		},
	}

	d := diffPlans(before, after)

	if !slices.Equal(d.AddedDevices, []string{"4"}) || !slices.Equal(d.RemovedDevices, []string{"3"}) {
		t.Fatalf("unexpected device diff: added=%v removed=%v", d.AddedDevices, d.RemovedDevices)
	}
	if len(d.AddedTeams) != 1 || d.AddedTeams[0].Name != "ops" || !slices.Equal(d.AddedTeams[0].Devices, []string{"4"}) {
		t.Fatalf("unexpected added teams: %+v", d.AddedTeams)
	}
	if len(d.RemovedTeams) != 1 || d.RemovedTeams[0].Name != "legacy" || !slices.Equal(d.RemovedTeams[0].Devices, []string{"3"}) {
		t.Fatalf("unexpected removed teams: %+v", d.RemovedTeams)
	}
	if len(d.UpdatedTeams) != 1 || d.UpdatedTeams[0].Name != "developers" ||
		!slices.Equal(d.UpdatedTeams[0].AddedDevices, []string{"4"}) ||
		!slices.Equal(d.UpdatedTeams[0].RemovedDevices, []string{"2"}) {
		t.Fatalf("unexpected updated teams: %+v", d.UpdatedTeams)
	}
	if len(d.AddedGrants) != 1 || d.AddedGrants[0].Team != "ops" || !slices.Equal(d.AddedGrants[0].Ports, []string{"tcp:5432"}) {
		t.Fatalf("unexpected added grants: %+v", d.AddedGrants)
	}
	if len(d.RemovedGrants) != 1 || d.RemovedGrants[0].Team != "legacy" || !slices.Equal(d.RemovedGrants[0].Ports, []string{"tcp:80"}) {
		t.Fatalf("unexpected removed grants: %+v", d.RemovedGrants)
	}
	if len(d.AddedDeviceGrants) != 1 || d.AddedDeviceGrants[0].Destination != "4" || d.AddedDeviceGrants[0].Port != "tcp:5432" || !slices.Equal(d.AddedDeviceGrants[0].Devices, []string{"1"}) {
		t.Fatalf("unexpected added device grants: %+v", d.AddedDeviceGrants)
	}
	if len(d.RemovedDeviceGrants) != 1 || d.RemovedDeviceGrants[0].Destination != "2" || d.RemovedDeviceGrants[0].Port != "tcp:8443" || !slices.Equal(d.RemovedDeviceGrants[0].Devices, []string{"3"}) {
		t.Fatalf("unexpected removed device grants: %+v", d.RemovedDeviceGrants)
	}
	if len(d.UpdatedDeviceGrants) != 1 || d.UpdatedDeviceGrants[0].Destination != "3" || d.UpdatedDeviceGrants[0].Port != "tcp:22" ||
		!slices.Equal(d.UpdatedDeviceGrants[0].AddedDevices, []string{"4"}) ||
		!slices.Equal(d.UpdatedDeviceGrants[0].RemovedDevices, []string{"2"}) {
		t.Fatalf("unexpected updated device grants: %+v", d.UpdatedDeviceGrants)
	}
	if len(d.AddedTransport) != 1 || d.AddedTransport[0].Kind != "peer-relay" || d.AddedTransport[0].Destination != "4" {
		t.Fatalf("unexpected added transport: %+v", d.AddedTransport)
	}
	if len(d.RemovedTransport) != 1 || d.RemovedTransport[0].Kind != "peer-relay" || d.RemovedTransport[0].Destination != "3" {
		t.Fatalf("unexpected removed transport: %+v", d.RemovedTransport)
	}
	if len(d.UpdatedTransport) != 1 || d.UpdatedTransport[0].Kind != "exit-node" || d.UpdatedTransport[0].Destination != "3" ||
		!slices.Equal(d.UpdatedTransport[0].AddedSources, []string{"4"}) ||
		!slices.Equal(d.UpdatedTransport[0].RemovedSources, []string{"2"}) {
		t.Fatalf("unexpected updated transport: %+v", d.UpdatedTransport)
	}
}

func TestWorkflowSnapshotProposalDiffs(t *testing.T) {
	f := newApprovalFixture(t)
	basePlan := accessPlan{
		Devices: []string{"1"},
		Teams:   []accessTeam{{Name: "developers", Devices: []string{"1"}}},
		Grants:  []accessGrant{{Team: "developers", Destinations: []string{"1"}, Ports: []string{"tcp:443"}}},
	}
	baseID := f.propose(t, basePlan)
	if r := f.request("approve", map[string]string{"id": baseID}); r.Code != 200 {
		t.Fatalf("approve base plan failed: %d %s", r.Code, r.Body.String())
	}

	nextPlan := accessPlan{
		Devices: []string{"1", "2"},
		Teams:   []accessTeam{{Name: "developers", Devices: []string{"1", "2"}}},
		Grants:  []accessGrant{{Team: "developers", Destinations: []string{"2"}, Ports: []string{"tcp:5432"}}},
	}
	nextID := f.propose(t, nextPlan)

	view, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot failed: %v", err)
	}
	if _, ok := view.ProposalDiffs[baseID]; ok {
		t.Fatalf("approved proposal %s should not be in ProposalDiffs", baseID)
	}
	d, ok := view.ProposalDiffs[nextID]
	if !ok {
		t.Fatalf("pending proposal %s missing from ProposalDiffs", nextID)
	}
	if !slices.Equal(d.AddedDevices, []string{"2"}) {
		t.Fatalf("expected added device 2, got %v", d.AddedDevices)
	}
	if len(d.UpdatedTeams) != 1 || d.UpdatedTeams[0].Name != "developers" || !slices.Equal(d.UpdatedTeams[0].AddedDevices, []string{"2"}) {
		t.Fatalf("expected developers team updated with device 2, got %+v", d.UpdatedTeams)
	}
	if len(d.AddedGrants) != 1 || d.AddedGrants[0].Ports[0] != "tcp:5432" {
		t.Fatalf("expected added grant tcp:5432, got %+v", d.AddedGrants)
	}
	if len(d.RemovedGrants) != 1 || d.RemovedGrants[0].Ports[0] != "tcp:443" {
		t.Fatalf("expected removed grant tcp:443, got %+v", d.RemovedGrants)
	}
}

func TestWorkflowDeviceApprove(t *testing.T) {
	f := newApprovalFixture(t)
	f.mu.Lock()
	ineligible := approvalNode{
		node:       node{ID: "3", Name: "device-3", GivenName: "device-3", IPs: []string{"100.64.0.3"}, Expiry: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)},
		MachineKey: "mkey:test-key-3",
	}
	ineligible.UserIdentity.user = user{ID: "3", Email: "mallory@untrusted.test", Provider: "oidc"}
	ineligible.UserIdentity.ProviderID = "https://accounts.google.com/subject-3"
	f.nodes = append(f.nodes, ineligible)
	f.mu.Unlock()

	view, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot failed: %v", err)
	}

	if r := f.request("device-approve", map[string]any{"id": "1", "revision": view.Revision + 1, "inventory": view.Inventory}); r.Code != 409 {
		t.Fatalf("expected 409 for stale revision, got %d %s", r.Code, r.Body.String())
	}
	if r := f.request("device-approve", map[string]any{"id": "1", "revision": view.Revision, "inventory": "stale-digest"}); r.Code != 409 {
		t.Fatalf("expected 409 for stale inventory, got %d %s", r.Code, r.Body.String())
	}
	if r := f.request("device-approve", map[string]any{"id": "3", "revision": view.Revision, "inventory": view.Inventory}); r.Code != 409 {
		t.Fatalf("expected 409 for ineligible device, got %d %s", r.Code, r.Body.String())
	}
	if r := f.request("device-approve", map[string]any{"id": "999", "revision": view.Revision, "inventory": view.Inventory}); r.Code != 409 {
		t.Fatalf("expected 409 for unknown device, got %d %s", r.Code, r.Body.String())
	}

	r := f.request("device-approve", map[string]any{"id": "1", "revision": view.Revision, "inventory": view.Inventory})
	if r.Code != 200 {
		t.Fatalf("device-approve failed: %d %s", r.Code, r.Body.String())
	}
	var resp struct {
		OK         bool     `json:"ok"`
		ProposalID string   `json:"proposal_id"`
		Diff       planDiff `json:"diff"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode device-approve response: %v", err)
	}
	if !resp.OK || resp.ProposalID == "" {
		t.Fatalf("expected proposal_id in response: %+v", resp)
	}
	if !slices.Equal(resp.Diff.AddedDevices, []string{"1"}) || len(resp.Diff.RemovedDevices) != 0 {
		t.Fatalf("unexpected diff from device-approve: %+v", resp.Diff)
	}
	if len(f.mutations) != 0 {
		t.Fatalf("device-approve mutated Headscale before approval: %v", f.mutations)
	}

	if r := f.request("approve", map[string]string{"id": resp.ProposalID}); r.Code != 200 {
		t.Fatalf("approve single-device proposal failed: %d %s", r.Code, r.Body.String())
	}
	view, err = f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot after approve failed: %v", err)
	}
	if !slices.Equal(view.Plan.Devices, []string{"1"}) {
		t.Fatalf("expected device 1 in applied plan, got %v", view.Plan.Devices)
	}

	if r := f.request("device-approve", map[string]any{"id": "1", "revision": view.Revision, "inventory": view.Inventory}); r.Code != 409 {
		t.Fatalf("expected 409 for already approved device, got %d %s", r.Code, r.Body.String())
	}

	f.a.workflow.mu.Lock()
	f.a.workflow.state.Blocked = "blocked for test"
	f.a.workflow.mu.Unlock()
	if r := f.request("device-approve", map[string]any{"id": "2", "revision": view.Revision, "inventory": view.Inventory}); r.Code != 409 {
		t.Fatalf("expected 409 for blocked workflow, got %d %s", r.Code, r.Body.String())
	}

	f.a.workflow.mu.Lock()
	f.a.workflow.state.Blocked = ""
	f.a.workflow.state.WritesPaused = true
	f.a.workflow.mu.Unlock()
	if r := f.request("device-approve", map[string]any{"id": "2", "revision": view.Revision, "inventory": view.Inventory}); r.Code != 409 {
		t.Fatalf("expected 409 for paused workflow, got %d %s", r.Code, r.Body.String())
	}
}

func TestWorkflowDeviceApproveStoreWriteFailureLeavesStateUnchanged(t *testing.T) {
	f := newApprovalFixture(t)
	view, err := f.a.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot failed: %v", err)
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

	r := f.request("device-approve", map[string]any{"id": "1", "revision": view.Revision, "inventory": view.Inventory})
	if r.Code != 409 {
		t.Fatalf("expected 409 on store.write failure, got %d %s", r.Code, r.Body.String())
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

func TestQueueProposalLockedInvariants(t *testing.T) {
	t.Run("enforces 128 pending limit and preserves state", func(t *testing.T) {
		f := newApprovalFixture(t)
		w := f.a.workflow
		w.mu.Lock()
		defer w.mu.Unlock()
		for i := range 128 {
			w.state.Proposals = append(w.state.Proposals, accessProposal{
				ID:     fmt.Sprintf("pending-%d", i),
				Status: "pending",
				Actor:  "admin",
			})
		}
		origAudit := len(w.state.Audit)
		err := w.queueProposalLocked(accessProposal{ID: "overflow", Status: "pending", Actor: "admin"}, "proposed", "custom capacity error")
		if err == nil || err.Error() != "pending proposal limit reached" {
			t.Fatalf("expected pending proposal limit reached, got %v", err)
		}
		if len(w.state.Proposals) != 128 || len(w.state.Audit) != origAudit {
			t.Fatalf("state mutated on pending limit rejection: proposals=%d audit=%d", len(w.state.Proposals), len(w.state.Audit))
		}
	})

	t.Run("enforces 512 audit cap and custom capacity error", func(t *testing.T) {
		f := newApprovalFixture(t)
		w := f.a.workflow
		w.mu.Lock()
		defer w.mu.Unlock()
		for i := range 512 {
			w.state.Audit = append(w.state.Audit, workflowAudit{Action: fmt.Sprintf("old-%d", i)})
		}
		if err := w.queueProposalLocked(accessProposal{ID: "p-1", Status: "pending", Actor: "alice"}, "inventory policy proposed", "inventory policy proposal exceeds approval ledger capacity"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(w.state.Audit) != 512 {
			t.Fatalf("expected audit log capped at 512, got %d", len(w.state.Audit))
		}
		last := w.state.Audit[len(w.state.Audit)-1]
		if last.Action != "inventory policy proposed" || last.Actor != "alice" || last.Proposal != "p-1" {
			t.Fatalf("unexpected last audit entry: %+v", last)
		}

		// Fill ledger with pending proposals so pruning cannot free space.
		pad := strings.Repeat("z", 60*1024)
		for i := range 40 {
			w.state.Proposals = append(w.state.Proposals, accessProposal{
				ID:      fmt.Sprintf("big-pending-%d", i),
				Status:  "pending",
				Comment: pad,
				Actor:   "admin",
			})
		}
		beforeProposals := len(w.state.Proposals)
		beforeLastAction := w.state.Audit[len(w.state.Audit)-1].Action
		err := w.queueProposalLocked(accessProposal{ID: "p-2", Status: "pending", Actor: "alice"}, "taxonomy proposed", "taxonomy proposal exceeds approval ledger capacity")
		if err == nil || err.Error() != "taxonomy proposal exceeds approval ledger capacity" {
			t.Fatalf("expected custom capacity error string, got %v", err)
		}
		if len(w.state.Proposals) != beforeProposals || w.state.Audit[len(w.state.Audit)-1].Action != beforeLastAction {
			t.Fatalf("state mutated after ledger capacity failure")
		}
	})
}
