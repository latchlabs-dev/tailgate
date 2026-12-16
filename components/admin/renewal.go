package main

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"
)

func (r deviceReceipt) effectiveExpiry() string {
	if r.ExpiryDisabled && !r.Workload {
		return ""
	}
	return r.Expiry
}

const humanReceiptTTL = 90 * 24 * time.Hour

// Headscale can clear the key deadline when tagging, so capture it before POST.
func humanDeadline(expiry string) string {
	limit := time.Now().UTC().Add(humanReceiptTTL)
	if t, err := time.Parse(time.RFC3339Nano, expiry); err == nil && !t.IsZero() && t.Before(limit) {
		return expiry
	}
	return limit.Format(time.RFC3339Nano)
}

func (w *workflow) renewalDenied(r deviceReceipt) bool {
	if _, excluded := w.state.AutoExcluded[r.ID]; excluded {
		return true
	}
	if r.Workload {
		return false
	}
	// Only a separately reviewed shared login may rely on a later
	// approval. A new decision invalidates this exact binding.
	if r.TransferApproval != "" && r.excludesUserGrants() {
		current := w.approvedRequestForIdentity(r.Original.Email, r.ProviderID)
		return current == nil || current.ID != r.TransferApproval
	}
	sub := googleSubject(r.ProviderID)
	if sub == "" {
		return true
	}
	for _, req := range w.state.Requests {
		if req.Subject == sub && (req.Status == "revoked" || req.Status == "rejected") {
			return true
		}
	}
	return false
}

func taggedMatch(n approvalNode, r deviceReceipt) bool {
	return n.ID == r.ID && nodeFingerprint(n) == r.Fingerprint && len(n.Tags) == 1 && n.Tags[0] == r.Tag && !expiredAt(n.Expiry)
}

// Called with mu held. Keep eligibility checks and operator previews read-only.
func (w *workflow) saveReceipts(changes map[string]deviceReceipt, who, action string, clearPending bool) error {
	if len(changes) == 0 {
		return nil
	}
	before := w.state
	w.state.Receipts = maps.Clone(before.Receipts)
	w.state.Audit = slices.Clone(before.Audit)
	for _, id := range slices.Sorted(maps.Keys(changes)) {
		r := changes[id]
		w.state.Receipts[id] = r
		event := action
		if r.ExpiryDisabled && before.Receipts[id].ExpiryDisabled {
			event = "restored tag with approval expiry disabled"
		}
		w.recordDetail(who, event+" for device "+id, "", before.Receipts[id].effectiveExpiry()+" -> "+r.effectiveExpiry())
	}
	if clearPending {
		w.state.Pending = ""
	}
	w.state.Revision++
	if err := w.store.write(w.state); err != nil {
		w.state = before
		return err
	}
	return nil
}

// Preview the exact same extension in eligibility checks and reconciliation.
// Only reconciliation persists it, under the workflow writer lock.
func (w *workflow) extendedPin(n approvalNode, r deviceReceipt) (string, bool) {
	pin, ok := w.workloads[n.ID]
	if !ok || !r.Workload || pin.ID != n.ID || pin.Fingerprint != r.Fingerprint ||
		pin.Tag != r.EnrollmentTag || pin.Expiry == r.Expiry || expiredAt(pin.Expiry) ||
		!taggedMatch(n, r) || w.renewalDenied(r) || !slices.Contains(w.state.Plan.Devices, n.ID) {
		return "", false
	}
	old, e1 := time.Parse(time.RFC3339Nano, r.Expiry)
	next, e2 := time.Parse(time.RFC3339Nano, pin.Expiry)
	return pin.Expiry, e1 == nil && e2 == nil && next.After(old)
}

func (w *workflow) renewWorkloads(nodes []approvalNode, who string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	changes := map[string]deviceReceipt{}
	for _, n := range nodes {
		r := w.state.Receipts[n.ID]
		if expiry, ok := w.extendedPin(n, r); ok {
			r.Expiry = expiry
			changes[n.ID] = r
		}
	}
	return w.saveReceipts(changes, who, "renewed workload receipt", false)
}

func (a *app) setReceiptExpiry(ctx context.Context, id string, disabled bool, revision uint64, inventory, who string) error {
	w := a.workflow
	if err := a.policyGuard(ctx); err != nil {
		return err
	}
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Pending != "" || w.state.Blocked != "" || w.state.WritesPaused || w.state.Degraded != "" || revision != w.state.Revision || inventory != inventoryDigest(nodes) {
		return errors.New("workflow unavailable or changed; refresh and retry")
	}
	if err := checkTagIntegrity(nodes, w.state.Receipts); err != nil {
		return err
	}
	r, ok := w.state.Receipts[id]
	if !ok || r.Workload || (disabled && w.renewalDenied(r)) || !slices.Contains(w.effectiveBaselinePlan().Devices, id) || disabled == r.ExpiryDisabled {
		return errors.New("requires an active human device and a changed expiry setting")
	}
	for _, n := range nodes {
		if n.ID != id {
			continue
		}
		if valid, _ := w.eligible(n); !valid {
			break
		}
		r.ExpiryDisabled = disabled
		action := "disabled approval expiry"
		if !disabled {
			action = "enabled approval expiry"
			r.Expiry = humanDeadline(n.Expiry)
		}
		return w.saveReceipts(map[string]deviceReceipt{id: r}, who, action, false)
	}
	return errors.New("device unavailable or expired")
}
