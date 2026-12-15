package main

import (
	"context"
	"errors"
	"maps"
	"slices"
)

// OIDC reauthentication deliberately converts a tagged Headscale node back to
// user ownership. Restore only a previously verified exact-machine approval
// after the original Google identity has authenticated again. Never repair a
// different tag, key, account, workload, exclusion or revoked company request.
func (w *workflow) reauthProjection(plan accessPlan, nodes []approvalNode) ([]approvalNode, map[string]string) {
	projected := append([]approvalNode{}, nodes...)
	ids := map[string]string{}
	for i, n := range projected {
		r, exists := w.state.Receipts[n.ID]
		if !exists || r.Workload || (len(n.Tags) != 0 && r.PendingRenewal == "") || !slices.Contains(plan.Devices, n.ID) || w.renewalDenied(r) {
			continue
		}
		// A previous POST may have succeeded even if its response or the
		// receipt commit was lost. Never derive a new deadline from a tag.
		if len(n.Tags) != 0 {
			if !expiredAt(r.PendingRenewal) && restoredHumanTag(n, r) {
				projected[i].projectedDeadline = r.PendingRenewal
				ids[n.ID] = r.PendingRenewal
			}
			continue
		}
		if r.Fingerprint != nodeFingerprint(n) || expiredAt(n.Expiry) ||
			n.UserIdentity.Provider != "oidc" || n.UserIdentity.ID != r.Original.ID ||
			n.UserIdentity.Email != r.Original.Email || googleSubject(n.UserIdentity.ProviderID) == "" ||
			googleSubject(n.UserIdentity.ProviderID) != googleSubject(r.ProviderID) {
			continue
		}
		projected[i].projectedDeadline = humanDeadline(n.Expiry)
		projected[i].Tags = []string{r.Tag}
		ids[n.ID] = projected[i].projectedDeadline
	}
	return projected, ids
}

// A restored tag must have replaced the personal OIDC owner.
func restoredHumanTag(n approvalNode, r deviceReceipt) bool {
	return !r.Workload && taggedMatch(n, r) && n.UserIdentity.Provider == "" && n.UserIdentity.ProviderID == "" && n.UserIdentity.Email == ""
}

// prepareRestore rechecks the original identity immediately before each
// privileged mutation. Write the intent first, without extending eligibility.
// A tagged retry only needs readback of the original durable intent.
func (w *workflow) prepareRestore(plan accessPlan, current []approvalNode, id string) (tag, deadline string, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := checkTagIntegrity(current, w.state.Receipts); err != nil {
		return "", "", err
	}
	_, safe := w.reauthProjection(plan, current)
	deadline = safe[id]
	if deadline == "" {
		return "", "", nil
	}
	for _, n := range current {
		if n.ID == id && len(n.Tags) > 0 {
			return "", deadline, nil
		}
	}
	r := w.state.Receipts[id]
	if r.PendingRenewal != deadline {
		prior := r
		r.PendingRenewal = deadline
		w.state.Receipts[id] = r
		w.state.Revision++
		if err := w.store.write(w.state); err != nil {
			w.state.Receipts[id] = prior
			w.state.Revision--
			return "", "", err
		}
	}
	return r.Tag, deadline, nil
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
	// Operator recovery usually starts from deny-all, but it can also
	// target an active plan. Withhold returning devices until the normal
	// reviewed application installs its final policy.
	baseline := w.effectiveBaselinePlan()
	activeCount := len(baseline.Devices)
	var stage string
	for id := range ids {
		if slices.Contains(baseline.Devices, id) {
			baseline = withoutDevice(baseline, id)
		}
	}
	if len(baseline.Devices) != activeCount {
		var err error
		stage, err = w.compileAccess(baseline)
		if err != nil {
			w.mu.Unlock()
			return nil, err
		}
	}
	w.state.Pending = "reauth-" + randomToken()
	w.record(who, "reauthentication tag restoration started", "")
	if err := w.store.write(w.state); err != nil {
		w.mu.Unlock()
		return nil, err
	}
	w.mu.Unlock()
	if stage != "" {
		if err := a.putPolicy(ctx, stage); err != nil {
			return nil, a.failReauthentication("Reauthentication isolation could not be verified")
		}
		w.mu.Lock()
		w.state.PolicyHash, _ = canonicalPolicy(stage)
		w.mu.Unlock()
	}
	result, _, err := a.restoreBatch(ctx, plan, nodes, ids, who, true)
	if err != nil {
		return nil, a.failReauthentication("Reauthentication could not be verified and saved")
	}
	return result, nil
}

func (a *app) failReauthentication(reason string) error {
	if err := a.blockWorkflow(reason); err != nil {
		return err
	}
	return errors.New(reason)
}

// restoreReauthenticatedDeclarative restores tags for eligible reauthenticated
// human devices inside the declarative reconcile loop. Unlike the legacy
// imperative path, a per-device restore failure quarantines only that device
// (returned in failures) instead of blocking the entire fleet.
func (a *app) restoreReauthenticatedDeclarative(ctx context.Context, nodes []approvalNode, who string) ([]approvalNode, map[string]string, error) {
	w := a.workflow
	w.mu.RLock()
	plan := copyPlan(w.state.Plan)
	_, ids := w.reauthProjection(plan, nodes)
	w.mu.RUnlock()
	if len(ids) == 0 {
		return nodes, nil, nil
	}
	return a.restoreBatch(ctx, plan, nodes, ids, who, false)
}

// Operator recovery is all-or-nothing. The monitor isolates individual
// devices and can finish the others even when a tag request is rejected.
func (a *app) restoreBatch(ctx context.Context, plan accessPlan, nodes []approvalNode, ids map[string]string, who string, operator bool) ([]approvalNode, map[string]string, error) {
	w := a.workflow
	failures := map[string]string{}
	latest := nodes
	deadlines := map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		current, err := a.approvalInventory(ctx)
		if err != nil {
			return latest, failures, err
		}
		latest = current
		tag, deadline, err := w.prepareRestore(plan, current, id)
		if err != nil {
			return latest, failures, err
		}
		if deadline == "" {
			failures[id] = "Reauthentication identity changed during restoration"
		} else if tag != "" {
			if err := a.upstreamContext(ctx, "POST", "/api/v1/node/"+id+"/tags", map[string][]string{"tags": {tag}}, nil); err != nil {
				failures[id] = "Reauthentication approval tag could not be restored"
			}
		}
		if reason := failures[id]; reason != "" {
			if operator {
				return latest, failures, errors.New(reason)
			}
			continue
		}
		deadlines[id] = deadline
	}
	if len(deadlines) == 0 {
		return latest, failures, nil
	}
	result, err := a.approvalInventory(ctx)
	if err != nil {
		return latest, failures, err
	}
	var checked *accessPlan
	if operator {
		checked = &plan
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return result, failures, w.finishReauth(result, deadlines, who, checked, failures)
}

// Commit only exact readbacks. Operator recovery additionally requires the full
// reviewed plan to validate, while the monitor isolates individual failures.
func (w *workflow) finishReauth(nodes []approvalNode, deadlines map[string]string, who string, plan *accessPlan, failures map[string]string) error {
	if err := checkTagIntegrity(nodes, w.state.Receipts); err != nil {
		return err
	}
	projected := slices.Clone(nodes)
	changes := map[string]deviceReceipt{}
	for i, n := range nodes {
		deadline, ok := deadlines[n.ID]
		if !ok {
			continue
		}
		r := w.state.Receipts[n.ID]
		if deadline == "" || r.PendingRenewal != deadline || !restoredHumanTag(n, r) || expiredAt(deadline) || w.renewalDenied(r) {
			continue
		}
		r.PendingRenewal = ""
		projected[i].projectedDeadline = deadline
		if !r.ExpiryDisabled {
			r.Expiry = deadline
		}
		changes[n.ID] = r
	}
	for id := range deadlines {
		if _, ok := changes[id]; !ok {
			if plan != nil {
				return errors.New("reauthentication readback failed")
			}
			failures[id] = "Reauthentication tag readback failed"
		}
	}
	if plan != nil {
		if err := validatePlan(plan, projected, w); err != nil {
			return err
		}
	}
	return w.saveReceipts(changes, who, "renewed approval receipt and restored tag", plan != nil)
}
