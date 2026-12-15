package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type renewalTransport func(*http.Request) (*http.Response, error)

func (rt renewalTransport) RoundTrip(req *http.Request) (*http.Response, error) { return rt(req) }

func restartRenewalWorkflow(t *testing.T, f *approvalFixture) *workflow {
	t.Helper()
	f.a.workflow.store.close()
	w, err := loadWorkflow(f.a.o.workflowFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.store.close)
	f.a.workflow = w
	return w
}

func TestRenewalRecoversAfterTagAndRestart(t *testing.T) {
	for _, failure := range []string{"next device inventory", "final readback", "receipt write"} {
		t.Run(failure, func(t *testing.T) {
			f := newApprovalFixture(t)
			original := append([]approvalNode(nil), f.nodes...)
			f.approve(t)
			w := f.a.workflow
			r := w.state.Receipts["1"]
			r.Expiry = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
			w.state.Receipts["1"] = r
			f.nodes[0] = original[0]
			if failure == "next device inventory" {
				f.nodes[1] = original[1]
			}
			deadline := f.nodes[0].Expiry
			missing := t.TempDir() + "/missing/state"
			var posted atomic.Bool
			f.a.client.Transport = renewalTransport(func(req *http.Request) (*http.Response, error) {
				if posted.Load() && req.URL.Path == "/api/v1/node" && failure != "receipt write" {
					return nil, errors.New("interrupted inventory")
				}
				if req.URL.Path != "/api/v1/node/1/tags" {
					return http.DefaultTransport.RoundTrip(req)
				}
				var saved workflowState
				if ok, err := w.store.read(&saved); err != nil || !ok || saved.Receipts["1"].PendingRenewal != deadline {
					t.Error("missing durable intent before POST")
				}
				var live compiledPolicy
				if json.Unmarshal([]byte(f.policy), &live) != nil || len(live.Grants) != 0 {
					t.Error("device still has grants before readback")
				}
				response, err := http.DefaultTransport.RoundTrip(req)
				posted.Store(true)
				if failure == "receipt write" {
					w.store.path = missing
				}
				return response, err
			})
			if err := f.a.reconcileWorkflow(context.Background(), false, "monitor"); err == nil || !posted.Load() {
				t.Fatal("failure not injected after tag")
			}
			if len(f.nodes[0].Tags) != 1 || w.state.Receipts["1"].Expiry != r.Expiry {
				t.Fatal("unexpected state after interruption")
			}
			f.a.client.Transport = nil
			f.nodes[0].Expiry = "" // Headscale can erase this on conversion.
			w = restartRenewalWorkflow(t, f)
			if ok, _ := w.eligible(f.nodes[0]); ok {
				t.Fatal("uncommitted intent was eligible")
			}
			for i := 0; i < 2; i++ {
				if err := f.a.reconcileWorkflow(context.Background(), false, "monitor"); err != nil {
					t.Fatal(err)
				}
			}
			got := w.state.Receipts["1"]
			if got.PendingRenewal != "" || got.Expiry != deadline || len(w.state.Quarantined) != 0 || w.state.WritesPaused {
				t.Fatalf("failed to recover %s", failure)
			}
			var live compiledPolicy
			if json.Unmarshal([]byte(f.policy), &live) != nil || len(live.Grants) != 1 {
				t.Fatal("grant not restored")
			}
			count := 0
			for _, entry := range w.state.Audit {
				if strings.Contains(entry.Action, "renewed approval receipt and restored tag for device 1") {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("expected one renewal audit, got %d", count)
			}
		})
	}
}

func TestFailedRenewalOverridesValidReceipt(t *testing.T) {
	f := newApprovalFixture(t)
	original := f.nodes[0].UserIdentity
	f.approve(t)
	w := f.a.workflow
	failures := map[string]string{"1": "unverified readback"}
	plan, q, err := w.evaluateDesiredState(f.nodes, time.Now(), failures)
	if err != nil || q["1"].Reason != failures["1"] || len(plan.Grants) != 0 {
		t.Fatal("failure lost to otherwise eligible receipt")
	}
	// Simulate the pre-tag deadline passing while the tag request was in flight.
	r := w.state.Receipts["1"]
	r.PendingRenewal = time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
	w.state.Receipts["1"] = r
	f.nodes[0].Expiry = ""
	failures = map[string]string{}
	if err := w.finishReauth(f.nodes, map[string]string{"1": r.PendingRenewal}, "monitor", nil, failures); err != nil || failures["1"] == "" {
		t.Fatal("expired readback allowed")
	}
	for i := 0; i < 2; i++ {
		if err := f.a.reconcileWorkflow(context.Background(), false, "monitor"); err != nil {
			t.Fatal(err)
		}
		var live compiledPolicy
		if json.Unmarshal([]byte(f.policy), &live) != nil || len(live.Grants) != 0 || w.state.Quarantined["1"].Reason == "" {
			t.Fatal("old approval revived")
		}
		w = restartRenewalWorkflow(t, f)
	}
	f.nodes[0].Tags = nil
	f.nodes[0].UserIdentity = original
	if err := f.a.reconcileWorkflow(context.Background(), false, "monitor"); err != nil || len(w.state.Quarantined) != 0 || w.state.Receipts["1"].PendingRenewal != "" {
		t.Fatal("fresh sign-in did not recover device")
	}
}

func TestExpiryExceptionEndsOnRevoke(t *testing.T) {
	f := newApprovalFixture(t)
	f.approve(t)
	w := f.a.workflow
	set := func(disabled bool) int {
		v, err := f.a.workflowSnapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return f.request("expiry", map[string]any{"id": "1", "disabled": disabled, "revision": v.Revision, "inventory": v.Inventory}).Code
	}
	if set(true) != 200 || f.request("revoke", map[string]string{"id": "1"}).Code != 200 {
		t.Fatal("setup failed")
	}
	w = restartRenewalWorkflow(t, f)
	if w.state.Receipts["1"].ExpiryDisabled {
		t.Fatal("withdrawn receipt retained exception")
	}
	f.approve(t)
	if w.state.Receipts["1"].ExpiryDisabled || set(true) != 409 {
		t.Fatal("reapproval reinstated exception or cleared exclusion")
	}
	// Older ledgers may already contain a reapproved, excluded device with an
	// indefinite receipt. Admins must be able to remove the exception.
	r := w.state.Receipts["1"]
	r.ExpiryDisabled = true
	w.state.Receipts["1"] = r
	v, err := f.a.workflowSnapshot(context.Background())
	if err != nil || !v.Devices[0].CanToggleExpiry || set(false) != 200 || set(true) != 409 {
		t.Fatal("cannot safely remove legacy exception")
	}
}

func TestPendingRenewalCannotBypassIdentityChecks(t *testing.T) {
	for _, reason := range []string{"machine", "tag", "owner", "excluded", "revoked", "expired key"} {
		t.Run(reason, func(t *testing.T) {
			f := newApprovalFixture(t)
			original := f.nodes[0].UserIdentity
			f.approve(t)
			w := f.a.workflow
			r := w.state.Receipts["1"]
			r.PendingRenewal = humanDeadline("")
			w.state.Receipts["1"] = r
			switch reason {
			case "machine":
				f.nodes[0].MachineKey = "replacement"
			case "tag":
				f.nodes[0].Tags = []string{"tag:other"}
			case "owner":
				f.nodes[0].UserIdentity = original
			case "excluded":
				w.state.AutoExcluded = map[string]string{"1": r.Fingerprint}
			case "revoked":
				w.state.Requests = []companyRequest{{Subject: googleSubject(r.ProviderID), Status: "revoked"}}
			case "expired key":
				f.nodes[0].Expiry = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
			}
			if _, ids := w.reauthProjection(w.state.Plan, f.nodes); len(ids) > 0 {
				t.Fatal("unsafe intent projected")
			}
			failures := map[string]string{}
			if err := w.finishReauth(f.nodes, map[string]string{"1": r.PendingRenewal}, "monitor", nil, failures); err != nil || failures["1"] == "" {
				t.Fatal("unsafe readback committed")
			}
			if ok, _ := w.eligible(f.nodes[0]); ok {
				t.Fatal("pending device eligible")
			}
		})
	}
}
