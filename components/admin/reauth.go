package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
)

// OIDC reauthentication deliberately converts a tagged Headscale node back to
// user ownership. Restore only an existing, unexpired exact-machine approval
// after the original Google identity has authenticated again. Never repair a
// different tag, key, account, workload, exclusion or revoked company request.
func (w *workflow) reauthProjection(plan accessPlan, nodes []approvalNode) ([]approvalNode, []string) {
	projected := append([]approvalNode{}, nodes...)
	ids := []string{}
	for i, n := range projected {
		r, exists := w.state.Receipts[n.ID]
		if !exists || !slices.Contains(plan.Devices, n.ID) || r.Workload || len(n.Tags) != 0 ||
			r.Fingerprint != nodeFingerprint(n) || expiredAt(r.Expiry) || expiredAt(n.Expiry) ||
			n.UserIdentity.Provider != "oidc" || n.UserIdentity.ID != r.Original.ID ||
			n.UserIdentity.Email != r.Original.Email || googleSubject(n.UserIdentity.ProviderID) == "" ||
			googleSubject(n.UserIdentity.ProviderID) != googleSubject(r.ProviderID) {
			continue
		}
		if _, excluded := w.state.AutoExcluded[n.ID]; excluded {
			continue
		}
		revoked := false
		for _, request := range w.state.Requests {
			if request.Subject == googleSubject(r.ProviderID) && request.Email == r.Original.Email && (request.Status == "revoked" || request.Status == "rejected") {
				revoked = true
			}
		}
		if revoked {
			continue
		}
		projected[i].Tags = []string{r.Tag}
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
	var restoredIDs []string
	for _, id := range ids {
		// Recheck the original identity immediately before each privileged mutation.
		current, err := a.approvalInventory(ctx)
		if err != nil {
			return latest, failures, err
		}
		latest = current
		w.mu.RLock()
		tagErr := checkTagIntegrity(current, w.state.Receipts)
		_, safe := w.reauthProjection(plan, current)
		tag := w.state.Receipts[id].Tag
		w.mu.RUnlock()
		if tagErr != nil {
			return latest, failures, tagErr
		}
		if !slices.Contains(safe, id) {
			failures[id] = "Reauthentication identity changed during restoration"
			continue
		}
		if err := a.upstreamContext(ctx, "POST", "/api/v1/node/"+id+"/tags", map[string][]string{"tags": {tag}}, nil); err != nil {
			failures[id] = "Reauthentication approval tag could not be restored"
			continue
		}
		restoredIDs = append(restoredIDs, id)
	}
	if len(restoredIDs) == 0 {
		return latest, failures, nil
	}
	result, err := a.approvalInventory(ctx)
	if err != nil {
		return latest, failures, err
	}
	w.mu.RLock()
	tagErr := checkTagIntegrity(result, w.state.Receipts)
	w.mu.RUnlock()
	if tagErr != nil {
		return result, failures, tagErr
	}
	w.mu.Lock()
	previous, snapErr := json.Marshal(w.state)
	if snapErr != nil {
		w.mu.Unlock()
		return result, failures, snapErr
	}
	for _, id := range restoredIDs {
		w.record(who, "restored approval tag for device "+id, "")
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
