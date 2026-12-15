package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

func receiptNeedsRenewal(receiptExpiry, nodeExpiry string, now time.Time) (string, bool) {
	next := humanReceiptExpiry(nodeExpiry, now)
	if expiredAt(receiptExpiry) {
		return next, true
	}
	curT, curErr := time.Parse(time.RFC3339Nano, receiptExpiry)
	nextT, nextErr := time.Parse(time.RFC3339Nano, next)
	if nextErr != nil {
		return receiptExpiry, false
	}
	if curErr != nil || nextT.After(curT) {
		return next, true
	}
	return receiptExpiry, false
}

// isSafeHumanReauth verifies whether an already-approved human device has
// safely reauthenticated via OIDC with its exact original machine key and
// Google subject, with no exclusion or revoked/rejected company request.
// When allowExpiredReceipt is true, an expired human receipt may be renewed
// in place as long as the Headscale node itself is unexpired.
// Returns (eligible, needsTagRestore).
func (w *workflow) isSafeHumanReauth(plan accessPlan, n approvalNode, allowExpiredReceipt bool, now time.Time) (bool, bool) {
	r, exists := w.state.Receipts[n.ID]
	if !exists || !slices.Contains(plan.Devices, n.ID) || r.Workload ||
		r.Fingerprint != nodeFingerprint(n) || expiredAt(n.Expiry) ||
		n.UserIdentity.Provider != "oidc" || n.UserIdentity.ID != r.Original.ID ||
		n.UserIdentity.Email != r.Original.Email || googleSubject(n.UserIdentity.ProviderID) == "" ||
		googleSubject(n.UserIdentity.ProviderID) != googleSubject(r.ProviderID) {
		return false, false
	}
	if !allowExpiredReceipt && expiredAt(r.Expiry) {
		return false, false
	}
	if _, excluded := w.state.AutoExcluded[n.ID]; excluded {
		return false, false
	}
	sub := googleSubject(r.ProviderID)
	for _, request := range w.state.Requests {
		if request.Subject == sub && request.Email == r.Original.Email && (request.Status == "revoked" || request.Status == "rejected") {
			return false, false
		}
	}
	if len(n.Tags) == 0 {
		return true, true
	}
	if allowExpiredReceipt && len(n.Tags) == 1 && n.Tags[0] == r.Tag {
		if _, renew := receiptNeedsRenewal(r.Expiry, n.Expiry, now); renew {
			return true, false
		}
	}
	return false, false
}

// OIDC reauthentication deliberately converts a tagged Headscale node back to
// user ownership. Restore only an existing, unexpired exact-machine approval
// after the original Google identity has authenticated again. Never repair a
// different tag, key, account, workload, exclusion or revoked company request.
func (w *workflow) reauthProjection(plan accessPlan, nodes []approvalNode) ([]approvalNode, []string) {
	projected := append([]approvalNode{}, nodes...)
	ids := []string{}
	now := time.Now()
	for i, n := range projected {
		ok, needsTag := w.isSafeHumanReauth(plan, n, false, now)
		if !ok || !needsTag {
			continue
		}
		projected[i].Tags = []string{w.state.Receipts[n.ID].Tag}
		ids = append(ids, n.ID)
	}
	return projected, ids
}

func (a *app) restoreReauthenticated(ctx context.Context, plan accessPlan, nodes []approvalNode, who string) ([]approvalNode, error) {
	w := a.workflow
	w.mu.RLock()
	projected, ids := w.reauthProjection(plan, nodes)
	if len(ids) == 0 {
		w.mu.RUnlock()
		return nodes, nil
	}
	checked := copyPlan(plan)
	if err := validatePlan(&checked, projected, w); err != nil {
		w.mu.RUnlock()
		return nil, err
	}
	w.mu.RUnlock()
	if err := a.policyGuard(ctx); err != nil {
		return nil, err
	}
	w.mu.Lock()
	if w.state.Pending != "" {
		w.mu.Unlock()
		return nil, errors.New("another approval transition is pending")
	}
	w.state.Pending = "reauth-" + randomToken()
	w.record(who, "reauthentication tag restoration started", "")
	if err := w.store.write(w.state); err != nil {
		w.mu.Unlock()
		return nil, err
	}
	w.mu.Unlock()
	for _, id := range ids {
		// Recheck the original identity immediately before each privileged mutation.
		current, err := a.approvalInventory(ctx)
		if err != nil {
			return nil, a.failReauthentication("Reauthentication inventory could not be verified")
		}
		w.mu.RLock()
		_, safe := w.reauthProjection(plan, current)
		tag := w.state.Receipts[id].Tag
		w.mu.RUnlock()
		if !slices.Contains(safe, id) {
			return nil, a.failReauthentication("Reauthentication identity changed during restoration")
		}
		if err = a.upstreamContext(ctx, "POST", "/api/v1/node/"+id+"/tags", map[string][]string{"tags": {tag}}, nil); err != nil {
			return nil, a.failReauthentication("Reauthentication approval tag could not be restored")
		}
		w.mu.Lock()
		w.record(who, "restored approval tag for device "+id, "")
		w.mu.Unlock()
	}
	result, err := a.approvalInventory(ctx)
	if err == nil {
		w.mu.RLock()
		err = validatePlan(&checked, result, w)
		w.mu.RUnlock()
	}
	if err != nil {
		return nil, a.failReauthentication("Reauthentication tag readback failed")
	}
	w.mu.Lock()
	w.state.Pending = ""
	w.state.Revision++
	err = w.store.write(w.state)
	w.mu.Unlock()
	if err != nil {
		return nil, a.failReauthentication("Reauthentication receipt could not be saved")
	}
	return result, nil
}

func (a *app) failReauthentication(reason string) error {
	if err := a.blockWorkflow(reason); err != nil {
		return err
	}
	return errors.New(reason)
}

// restoreReauthenticatedDeclarative restores tags and renews approval receipts
// in place for eligible reauthenticated human devices inside the declarative
// reconcile loop. Unlike the legacy imperative path, a per-device restore
// failure quarantines only that device (returned in failures) instead of
// blocking the entire fleet.
func (a *app) restoreReauthenticatedDeclarative(ctx context.Context, nodes []approvalNode, who string) ([]approvalNode, map[string]string, error) {
	w := a.workflow
	now := time.Now()
	w.mu.RLock()
	plan := copyPlan(w.state.Plan)
	var candidateIDs []string
	for _, n := range nodes {
		if ok, _ := w.isSafeHumanReauth(plan, n, true, now); ok {
			candidateIDs = append(candidateIDs, n.ID)
		}
	}
	w.mu.RUnlock()
	if len(candidateIDs) == 0 {
		return nodes, nil, nil
	}
	type appliedReauth struct {
		id        string
		restored  bool
		renewed   bool
		newExpiry string
	}
	failures := map[string]string{}
	latest := nodes
	var applied []appliedReauth
	anyTagged := false
	for _, id := range candidateIDs {
		// Recheck the original identity immediately before each privileged mutation.
		current, err := a.approvalInventory(ctx)
		if err != nil {
			return latest, failures, err
		}
		latest = current
		var curNode approvalNode
		foundNode := false
		for _, n := range current {
			if n.ID == id {
				curNode = n
				foundNode = true
				break
			}
		}
		now = time.Now()
		w.mu.RLock()
		tagErr := checkTagIntegrity(current, w.state.Receipts)
		ok, needsTag := false, false
		var r deviceReceipt
		if foundNode {
			ok, needsTag = w.isSafeHumanReauth(plan, curNode, true, now)
			r = w.state.Receipts[id]
		}
		w.mu.RUnlock()
		if tagErr != nil {
			return latest, failures, tagErr
		}
		if !ok {
			failures[id] = "Reauthentication identity changed during restoration"
			continue
		}
		if needsTag {
			if err := a.upstreamContext(ctx, "POST", "/api/v1/node/"+id+"/tags", map[string][]string{"tags": {r.Tag}}, nil); err != nil {
				failures[id] = "Reauthentication approval tag could not be restored"
				continue
			}
			anyTagged = true
		}
		newExpiry, renewed := receiptNeedsRenewal(r.Expiry, curNode.Expiry, now)
		applied = append(applied, appliedReauth{
			id:        id,
			restored:  needsTag,
			renewed:   renewed,
			newExpiry: newExpiry,
		})
	}
	if len(applied) == 0 {
		return latest, failures, nil
	}
	result := latest
	if anyTagged {
		var err error
		result, err = a.approvalInventory(ctx)
		if err != nil {
			return latest, failures, err
		}
		w.mu.RLock()
		tagErr := checkTagIntegrity(result, w.state.Receipts)
		w.mu.RUnlock()
		if tagErr != nil {
			return result, failures, tagErr
		}
	}
	w.mu.Lock()
	previous, snapErr := json.Marshal(w.state)
	if snapErr != nil {
		w.mu.Unlock()
		return result, failures, snapErr
	}
	for _, item := range applied {
		if item.renewed {
			r := w.state.Receipts[item.id]
			r.Expiry = item.newExpiry
			w.state.Receipts[item.id] = r
		}
		switch {
		case item.renewed && item.restored:
			w.record(who, "renewed approval receipt and restored tag for device "+item.id, "")
		case item.renewed:
			w.record(who, "renewed approval receipt for device "+item.id, "")
		default:
			w.record(who, "restored approval tag for device "+item.id, "")
		}
	}
	w.state.Revision++
	persistErr := w.store.write(w.state)
	if persistErr != nil {
		_ = json.Unmarshal(previous, &w.state)
	}
	w.mu.Unlock()
	if persistErr != nil {
		return result, failures, persistErr
	}
	return result, failures, nil
}
