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
		if !exists || !slices.Contains(plan.Devices, n.ID) || r.Workload || len(n.Tags) != 0 ||
			r.Fingerprint != nodeFingerprint(n) || expiredAt(n.Expiry) ||
			n.UserIdentity.Provider != "oidc" || n.UserIdentity.ID != r.Original.ID ||
			n.UserIdentity.Email != r.Original.Email || googleSubject(n.UserIdentity.ProviderID) == "" ||
			googleSubject(n.UserIdentity.ProviderID) != googleSubject(r.ProviderID) {
			continue
		}
		if w.renewalDenied(r) {
			continue
		}
		projected[i].projectedDeadline = humanDeadline(n.Expiry)
		projected[i].Tags = []string{r.Tag}
		ids[n.ID] = projected[i].projectedDeadline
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
	deadlines := map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		// Recheck the original identity immediately before each privileged mutation.
		current, err := a.approvalInventory(ctx)
		if err != nil {
			return nil, a.failReauthentication("Reauthentication inventory could not be verified")
		}
		w.mu.RLock()
		tagErr := checkTagIntegrity(current, w.state.Receipts)
		_, safe := w.reauthProjection(plan, current)
		tag := w.state.Receipts[id].Tag
		w.mu.RUnlock()
		if tagErr != nil || safe[id] == "" {
			return nil, a.failReauthentication("Reauthentication identity changed during restoration")
		}
		if err := a.upstreamContext(ctx, "POST", "/api/v1/node/"+id+"/tags", map[string][]string{"tags": {tag}}, nil); err != nil {
			return nil, a.failReauthentication("Reauthentication approval tag could not be restored")
		}
		deadlines[id] = safe[id]
	}
	result, err := a.approvalInventory(ctx)
	if err != nil {
		return nil, a.failReauthentication("Reauthentication tag readback failed")
	}
	w.mu.Lock()
	err = w.finishReauth(result, deadlines, who, &checked, nil)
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
	failures := map[string]string{}
	latest := nodes
	deadlines := map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		// Recheck the original identity immediately before each privileged mutation.
		current, err := a.approvalInventory(ctx)
		if err != nil {
			return latest, failures, err
		}
		w.mu.RLock()
		latest = current
		tagErr := checkTagIntegrity(current, w.state.Receipts)
		_, safe := w.reauthProjection(plan, current)
		tag := w.state.Receipts[id].Tag
		w.mu.RUnlock()
		if tagErr != nil {
			return latest, failures, tagErr
		}
		if safe[id] == "" {
			failures[id] = "Reauthentication identity changed during restoration"
			continue
		}
		if err := a.upstreamContext(ctx, "POST", "/api/v1/node/"+id+"/tags", map[string][]string{"tags": {tag}}, nil); err != nil {
			failures[id] = "Reauthentication approval tag could not be restored"
			continue
		}
		deadlines[id] = safe[id]
	}
	if len(deadlines) == 0 {
		return latest, failures, nil
	}
	result, err := a.approvalInventory(ctx)
	if err != nil {
		return latest, failures, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return result, failures, w.finishReauth(result, deadlines, who, nil, failures)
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
		if !taggedMatch(n, r) || expiredAt(deadline) || w.renewalDenied(r) {
			continue
		}
		if !r.ExpiryDisabled {
			r.Expiry = deadline
			projected[i].projectedDeadline = deadline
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
