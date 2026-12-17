package main

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"
)

// Both addresses are confirmations. The identity itself always comes from
// the authoritative node inventory, never from the submitted form.
type sharedTransfer struct {
	ID   string `json:"id"`
	From string `json:"from"`
	To   string `json:"to"`
}

// Caller holds mu. Only a parked receipt or an already shared, isolated
// device can change login. An active personal device must never be converted.
func (w *workflow) transferCandidate(n approvalNode) (deviceReceipt, bool) {
	r, ok := w.state.Receipts[n.ID]
	if !ok || r.ID != n.ID || r.Workload || r.PendingRenewal != "" || len(n.Tags) != 0 || n.MachineKey == "" || r.Fingerprint != nodeFingerprint(n) || expiredAt(n.Expiry) || slices.Contains(w.effectiveBaselinePlan().Devices, n.ID) {
		return deviceReceipt{}, false
	}
	_, held := w.state.Quarantined[n.ID]
	if slices.Contains(w.state.Plan.Devices, n.ID) && (!held || !r.excludesUserGrants()) {
		return deviceReceipt{}, false
	}
	u := n.UserIdentity
	if u.ID == "" || u.Email == r.Original.Email || googleSubject(u.ProviderID) == googleSubject(r.ProviderID) {
		return deviceReceipt{}, false
	}
	fresh := &workflow{domains: w.domains}
	if eligible, _ := fresh.eligible(n); !eligible {
		return deviceReceipt{}, false
	}
	approved := w.approvedRequestForIdentity(u.Email, u.ProviderID)
	if approved == nil || approved.ID == "" {
		return deviceReceipt{}, false
	}
	if _, err := time.Parse(time.RFC3339Nano, approved.ReviewedAt); err != nil {
		return deviceReceipt{}, false
	}
	r.Original = u.user
	r.ProviderID = u.ProviderID
	r.TransferApproval = approved.ID
	r.DeviceClass = "shared"
	r.ExcludeUserGrants = true
	r.PrivilegedApproved = false
	if r.Taxonomy != nil {
		nextTax := cloneTaxonomy(r.Taxonomy)
		if nextTax.AssetType == "personal-device" {
			nextTax.AssetType = "shared-device"
		}
		r.Taxonomy = nextTax
	}
	r.ExpiryDisabled = false
	r.Expiry = humanDeadline(n.Expiry)
	r.ApprovedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if w.renewalDenied(r) {
		return deviceReceipt{}, false
	}
	return r, true
}

// Caller serializes operations with opMu. Transfer never creates a grant.
// Parked devices still require a separate plan review before admission.
func (a *app) transferShared(ctx context.Context, t sharedTransfer, rev uint64, inventory, who string, apply bool) (map[string]any, error) {
	w := a.workflow
	if err := a.policyGuard(ctx); err != nil {
		return nil, err
	}
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return nil, err
	}
	hash := inventoryDigest(nodes)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Pending != "" || w.state.Blocked != "" || w.state.Degraded != "" || w.state.WritesPaused || rev != w.state.Revision || apply && inventory != hash {
		return nil, errors.New("workflow or inventory changed, review the transfer again")
	}
	if err := checkTagIntegrity(nodes, w.state.Receipts); err != nil {
		return nil, err
	}
	var next deviceReceipt
	for _, n := range nodes {
		if n.ID == t.ID {
			next, _ = w.transferCandidate(n)
			break
		}
	}
	old := w.state.Receipts[t.ID]
	if next.ID == "" || old.Original.Email != t.From || next.Original.Email != t.To {
		return nil, errors.New("transfer requires an isolated matching machine and a different approved company login")
	}
	plan := copyPlan(w.state.Plan)
	result := map[string]any{"transfer": t, "inventory": hash, "revision": rev, "plan": plan, "apply": apply, "device_class": "shared", "blocked": w.state.Blocked, "admitted": slices.Contains(plan.Devices, t.ID)}
	if !apply {
		return result, nil
	}
	before := w.state
	w.state.Receipts = maps.Clone(before.Receipts)
	w.state.Audit = slices.Clone(before.Audit)
	w.state.Receipts[t.ID] = next
	w.state.Revision++
	w.recordDetail(who, "shared device login transferred", "", "device "+t.ID+" from "+t.From+" to "+t.To+" approval "+next.TransferApproval)
	if err := w.store.write(w.state); err != nil {
		w.state = before
		return nil, err
	}
	w.recordCheckpoint(w.state, who, "shared device login transferred", "", "device "+t.ID+" from "+t.From+" to "+t.To)
	result["revision"] = w.state.Revision
	result["status"] = "transferred"
	return result, nil
}
