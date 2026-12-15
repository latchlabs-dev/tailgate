package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"
)

// quarantinedDevice records an approved device temporarily excluded from the
// compiled Headscale ACL because it failed an eligibility check (expiry, key
// drift, missing node, workload pin drift, or tag restore failure). Other
// devices in the fleet remain unaffected.
type quarantinedDevice struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
	Since  string `json:"since"`
}

// integrityViolationError marks fleet-level security invariants (out-of-band
// ACL tampering, invalid bootstrap policy, cross-node approval tag hijacking)
// that must fail closed rather than pause writes or quarantine one device.
type integrityViolationError struct {
	err error
}

func (e integrityViolationError) Error() string { return e.err.Error() }
func (e integrityViolationError) Unwrap() error { return e.err }

func checkTagIntegrity(nodes []approvalNode, receipts map[string]deviceReceipt) error {
	tagNodes := make(map[string]string, len(nodes))
	for _, n := range nodes {
		for _, tag := range n.Tags {
			if strings.HasPrefix(tag, "tag:tailgate-") {
				if previous, exists := tagNodes[tag]; exists && previous != n.ID {
					return integrityViolationError{err: errors.New("an approval tag exists on multiple devices")}
				}
				tagNodes[tag] = n.ID
			}
		}
	}
	for id, receipt := range receipts {
		if holder, exists := tagNodes[receipt.Tag]; exists && holder != id {
			return integrityViolationError{err: errors.New("an approval tag was reassigned outside the workflow")}
		}
	}
	return nil
}

// effectiveBaselinePlan returns the currently eligible subset of the desired
// plan when devices are quarantined, or the desired plan when all devices are
// eligible. Caller must hold w.mu (read or write).
func (w *workflow) effectiveBaselinePlan() accessPlan {
	var base accessPlan
	if w.state.EffectivePlan != nil {
		base = clonePlan(*w.state.EffectivePlan)
	} else {
		base = clonePlan(w.state.Plan)
	}
	for id := range w.state.Quarantined {
		base = withoutDevice(base, id)
	}
	return base
}

func (w *workflow) recordDetail(actor, action, proposal, detail string) {
	w.state.Audit = append(w.state.Audit, workflowAudit{
		At:       time.Now().UTC().Format(time.RFC3339),
		Actor:    actor,
		Action:   action,
		Proposal: proposal,
		Revision: w.state.Revision,
		Detail:   detail,
	})
	if len(w.state.Audit) > 512 {
		w.state.Audit = w.state.Audit[len(w.state.Audit)-512:]
	}
}

// evaluateDesiredState computes the effective plan (eligible devices only) and
// the quarantine map from the desired plan and live Headscale inventory.
// Caller must hold w.mu (read or write).
func (w *workflow) evaluateDesiredState(nodes []approvalNode, now time.Time, extraReasons map[string]string) (accessPlan, map[string]quarantinedDevice, error) {
	if err := checkTagIntegrity(nodes, w.state.Receipts); err != nil {
		return accessPlan{}, nil, err
	}
	nodeByID := make(map[string]approvalNode, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}
	effective := clonePlan(w.state.Plan)
	quarantined := map[string]quarantinedDevice{}
	nowRFC := now.UTC().Format(time.RFC3339)

	for _, id := range w.state.Plan.Devices {
		var reason string
		if n, exists := nodeByID[id]; !exists {
			reason = "Device is missing from Headscale inventory"
		} else if ok, r := w.eligible(n); !ok {
			if extra, hasExtra := extraReasons[id]; hasExtra && extra != "" {
				reason = extra
			} else {
				reason = r
			}
		}
		if reason == "" {
			continue
		}
		since := nowRFC
		if prev, had := w.state.Quarantined[id]; had && prev.Since != "" {
			since = prev.Since
		}
		quarantined[id] = quarantinedDevice{ID: id, Reason: reason, Since: since}
		effective = withoutDevice(effective, id)
	}
	return effective, quarantined, nil
}

// compileDesiredPolicy compiles the canonical Headscale policy for effective,
// combining base grants, transport grants, active inventory grants, and SSH
// pins filtered strictly to devices present in effective.
// Caller must hold w.mu (read or write).
func (w *workflow) compileDesiredPolicy(effective accessPlan, invGrants []compiledGrant, invExpires int64, guardOK bool, now time.Time) (string, error) {
	raw, err := compileAccess(effective, w.state.Receipts)
	if err != nil {
		return "", err
	}
	pins := w.sshPins(effective, w.state.Receipts)
	activeInv := w.activeInventoryGrantsFor(effective, invGrants, invExpires, guardOK, now)
	if len(pins) == 0 && len(activeInv) == 0 {
		return raw, nil
	}
	var policy compiledPolicy
	if err = json.Unmarshal([]byte(raw), &policy); err != nil {
		return "", err
	}
	policy.Grants = append(policy.Grants, activeInv...)
	for i, s := range sshAccessStatusFor(effective, w.state.Receipts, pins) {
		if !s.Active {
			continue
		}
		pin := pins[i]
		policy.SSH = append(policy.SSH, compiledSSH{
			Action:      s.Action,
			CheckPeriod: s.CheckPeriod,
			Src:         []string{w.state.Receipts[pin.Source].Tag},
			Dst:         []string{w.state.Receipts[pin.Destination].Tag},
			Users:       []string{pin.User},
		})
	}
	b, err := json.MarshalIndent(policy, "", "  ")
	return string(b), err
}

func (a *app) checkLivePolicyIntegrity(livePolicy string) (string, error) {
	h, err := canonicalPolicy(livePolicy)
	if err != nil {
		return "", integrityViolationError{err: err}
	}
	w := a.workflow
	w.mu.RLock()
	policyHash := w.state.PolicyHash
	w.mu.RUnlock()
	if policyHash != "" {
		if h != policyHash {
			return "", integrityViolationError{err: errors.New("policy changed outside the approval workflow")}
		}
		return h, nil
	}
	var v compiledPolicy
	if json.Unmarshal([]byte(livePolicy), &v) != nil || v.Grants == nil || len(v.Grants) != 0 {
		return "", integrityViolationError{err: errors.New("workflow bootstrap requires an explicit deny-all policy")}
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal([]byte(livePolicy), &fields)
	for k := range fields {
		if k != "grants" && k != "tagOwners" {
			return "", integrityViolationError{err: errors.New("workflow bootstrap rejects unmanaged policy features")}
		}
	}
	if _, ok := fields["grants"]; !ok {
		return "", integrityViolationError{err: errors.New("workflow bootstrap requires an explicit empty grants list")}
	}
	for _, owners := range v.TagOwners {
		if len(owners) != 0 {
			return "", integrityViolationError{err: errors.New("workflow bootstrap rejects assignable tags")}
		}
	}
	return h, nil
}

// setDegraded freezes Headscale policy mutations on transient upstream or
// persistence errors while preserving the last known-good live ACL intact.
func (a *app) setDegraded(reason string) {
	w := a.workflow
	w.mu.Lock()
	defer w.mu.Unlock()
	changed := w.state.Degraded != reason || !w.state.WritesPaused
	w.state.Degraded = reason
	w.state.WritesPaused = true
	if changed {
		w.recordDetail("system", "reconciler degraded", "", reason)
		if err := w.store.write(w.state); err != nil {
			log.Printf("tailgate reconciler degraded state persistence failed: %v", err)
		}
	}
}

func quarantineEqual(a, b map[string]quarantinedDevice) bool {
	if len(a) != len(b) {
		return false
	}
	for id, qa := range a {
		qb, ok := b[id]
		if !ok || qa.Reason != qb.Reason {
			return false
		}
	}
	return true
}

func (a *app) reconcileWorkflow(ctx context.Context, explicit bool, who string) error {
	w := a.workflow
	w.mu.RLock()
	blocked := w.state.Blocked
	pending := w.state.Pending
	denialVerified := w.state.DenialVerified
	w.mu.RUnlock()

	if blocked != "" || pending != "" {
		if !explicit {
			if denialVerified && pending == "" {
				livePolicy, err := a.currentPolicy(ctx)
				if err != nil {
					a.setDegraded("Headscale policy unavailable: " + err.Error())
					return err
				}
				if _, integrityErr := a.checkLivePolicyIntegrity(livePolicy); integrityErr == nil {
					w.mu.Lock()
					if w.state.Degraded != "" || w.state.WritesPaused {
						w.state.Degraded = ""
						w.state.WritesPaused = false
						w.record(who, "reconciler recovered", "")
						if writeErr := w.store.write(w.state); writeErr != nil {
							log.Printf("tailgate reconciler recovery state persistence failed: %v", writeErr)
						}
					}
					w.mu.Unlock()
					return nil
				}
			}
			reason := blocked
			if reason == "" {
				reason = "Interrupted approval transition"
			}
			return a.blockWorkflow(reason)
		}
		w.mu.RLock()
		p, _ := w.compileAccess(emptyPlan())
		w.mu.RUnlock()
		if err := a.putPolicy(ctx, p); err != nil {
			return errors.New("deny-all reconciliation could not be verified")
		}
		w.mu.Lock()
		w.state.Plan = emptyPlan()
		w.state.EffectivePlan = nil
		w.state.Quarantined = nil
		w.state.Pending = ""
		w.state.Blocked = ""
		w.state.BlockedDetail = ""
		w.state.Degraded = ""
		w.state.WritesPaused = false
		w.state.DenialVerified = false
		w.state.PolicyHash, _ = canonicalPolicy(p)
		w.state.Revision++
		w.record(who, "reconciled deny-all", "")
		err := w.store.write(w.state)
		w.mu.Unlock()
		return err
	}

	// Fetch live inventory and live policy in parallel without holding w.mu.
	var (
		nodes      []approvalNode
		invErr     error
		livePolicy string
		polErr     error
		fetchWg    sync.WaitGroup
	)
	fetchWg.Add(2)
	go func() {
		defer fetchWg.Done()
		nodes, invErr = a.approvalInventory(ctx)
	}()
	go func() {
		defer fetchWg.Done()
		livePolicy, polErr = a.currentPolicy(ctx)
	}()
	fetchWg.Wait()

	if invErr != nil {
		a.setDegraded("Headscale node inventory unavailable: " + invErr.Error())
		return invErr
	}
	if polErr != nil {
		a.setDegraded("Headscale policy unavailable: " + polErr.Error())
		return polErr
	}

	liveHash, integrityErr := a.checkLivePolicyIntegrity(livePolicy)
	if integrityErr != nil {
		return a.blockWorkflowWithDetail("Policy changed outside the approval workflow", integrityErr.Error())
	}

	w.mu.RLock()
	tagErr := checkTagIntegrity(nodes, w.state.Receipts)
	w.mu.RUnlock()
	if tagErr != nil {
		return a.blockWorkflowWithDetail("Approval tag integrity violation; access withdrawn", tagErr.Error())
	}

	// Restore any safely reauthenticated devices without letting a single
	// device's failure block the rest of the fleet.
	nodes, restoreFailures, restoreErr := a.restoreReauthenticatedDeclarative(ctx, nodes, who)
	if restoreErr != nil {
		var iv integrityViolationError
		if errors.As(restoreErr, &iv) {
			return a.blockWorkflowWithDetail("Approval tag integrity violation; access withdrawn", restoreErr.Error())
		}
		a.setDegraded("Reauthentication inventory check failed: " + restoreErr.Error())
		return restoreErr
	}

	// Renew workload receipts in place when an operator extends the pin expiry
	// for an unchanged, exact-key workload node.
	now := time.Now()
	if err := a.renewWorkloadReceipts(nodes, now, who); err != nil {
		return err
	}

	// Perform disk reads for inventory access outside w.mu.
	guardOK := false
	var invSnap inventorySnapshot
	var invLoadErr error
	var invLoaded bool
	if c := w.inventoryAccess; c != nil {
		guardOK = w.guardReady(now)
		if guardOK {
			invSnap, invLoadErr = c.load(now)
			invLoaded = true
			if invLoadErr != nil {
				log.Printf("inventory access: %v", invLoadErr)
			}
		}
	}

	// Pure desired-state evaluation and policy compilation under w.mu.RLock.
	w.mu.RLock()
	effectivePlan, nextQuarantined, evalErr := w.evaluateDesiredState(nodes, now, restoreFailures)
	if evalErr != nil {
		w.mu.RUnlock()
		return a.blockWorkflowWithDetail("Approval tag integrity violation; access withdrawn", evalErr.Error())
	}
	nextInv := w.computeInventoryState(effectivePlan, guardOK, invLoaded, invSnap, invLoadErr, now)
	desiredPolicy, compileErr := w.compileDesiredPolicy(effectivePlan, nextInv.grants, nextInv.expires, guardOK, now)
	bootstrapEmpty := w.state.PolicyHash == "" && !planHasAccess(effectivePlan) && len(nextInv.grants) == 0 && len(w.state.Receipts) == 0
	prevInvGrantsDigest := digest(w.state.InventoryGrants)
	prevInvOriginsDigest := digest(w.state.InventoryOrigins)
	qChanged := !quarantineEqual(w.state.Quarantined, nextQuarantined)
	wasDegraded := w.state.Degraded != "" || w.state.WritesPaused
	effectiveChanged := (w.state.EffectivePlan != nil) != (len(nextQuarantined) > 0)
	if !effectiveChanged && w.state.EffectivePlan != nil {
		effectiveChanged = digest(*w.state.EffectivePlan) != digest(effectivePlan)
	}
	w.mu.RUnlock()

	if compileErr != nil {
		a.setDegraded("Desired policy compilation failed: " + compileErr.Error())
		return compileErr
	}
	desiredHash, hashErr := canonicalPolicy(desiredPolicy)
	if hashErr != nil {
		a.setDegraded("Desired policy canonicalization failed: " + hashErr.Error())
		return hashErr
	}

	policyChanged := !bootstrapEmpty && desiredHash != liveHash
	invChanged := nextInv.metaChanged || digest(nextInv.grants) != prevInvGrantsDigest || digest(nextInv.origins) != prevInvOriginsDigest
	if !policyChanged && !qChanged && !wasDegraded && !invChanged && !effectiveChanged {
		return nil
	}
	if policyChanged {
		if err := a.putPolicy(ctx, desiredPolicy); err != nil {
			a.setDegraded("Headscale policy update failed: " + err.Error())
			return err
		}
	}

	// Commit converged state atomically under w.mu.Lock.
	w.mu.Lock()
	prevQuarantined := w.state.Quarantined
	qChanged = !quarantineEqual(prevQuarantined, nextQuarantined)
	wasDegraded = w.state.Degraded != "" || w.state.WritesPaused
	invChanged = nextInv.metaChanged || digest(nextInv.grants) != digest(w.state.InventoryGrants) || digest(nextInv.origins) != digest(w.state.InventoryOrigins)
	effectiveChanged = (w.state.EffectivePlan != nil) != (len(nextQuarantined) > 0)
	if !effectiveChanged && w.state.EffectivePlan != nil {
		effectiveChanged = digest(*w.state.EffectivePlan) != digest(effectivePlan)
	}
	needWrite := policyChanged || qChanged || wasDegraded || invChanged || effectiveChanged

	if len(nextQuarantined) > 0 {
		ep := clonePlan(effectivePlan)
		w.state.EffectivePlan = &ep
		w.state.Quarantined = nextQuarantined
	} else {
		w.state.EffectivePlan = nil
		w.state.Quarantined = nil
	}
	w.state.Degraded = ""
	w.state.WritesPaused = false
	if nextInv.applyMeta {
		w.state.InventoryGeneration = nextInv.generation
		w.state.InventoryDigest = nextInv.digest
		w.state.InventoryExpires = nextInv.expires
	}
	w.state.InventoryGrants = nextInv.grants
	w.state.InventoryOrigins = nextInv.origins
	if policyChanged {
		w.state.PolicyHash = desiredHash
		w.state.Revision++
	}

	// Record clear, deterministic audit entries for state transitions.
	if qChanged {
		var added, restored []string
		for id := range nextQuarantined {
			if prev, had := prevQuarantined[id]; !had || prev.Reason != nextQuarantined[id].Reason {
				added = append(added, id)
			}
		}
		for id := range prevQuarantined {
			if _, still := nextQuarantined[id]; !still {
				restored = append(restored, id)
			}
		}
		slices.Sort(added)
		slices.Sort(restored)
		for _, id := range added {
			w.recordDetail(who, "device quarantined", "", fmt.Sprintf("device %s: %s", id, nextQuarantined[id].Reason))
		}
		for _, id := range restored {
			w.recordDetail(who, "device restored", "", fmt.Sprintf("device %s eligible again", id))
		}
	}
	if wasDegraded {
		w.record(who, "reconciler recovered", "")
	}
	if policyChanged {
		if digest(nextInv.grants) != prevInvGrantsDigest {
			w.record(who, "inventory access updated", "")
		} else if !qChanged {
			liveRest, ok1 := policyWithoutSSH(livePolicy)
			desiredRest, ok2 := policyWithoutSSH(desiredPolicy)
			if ok1 && ok2 && liveRest == desiredRest {
				w.record(who, "SSH access configuration applied", "")
			} else {
				w.record(who, "policy reconciled", "")
			}
		}
	}

	var writeErr error
	if needWrite {
		writeErr = w.store.write(w.state)
	}
	w.mu.Unlock()

	if writeErr != nil {
		a.setDegraded("Approval state persistence failed: " + writeErr.Error())
		return writeErr
	}
	return nil
}

// renewWorkloadReceipts renews workload approval receipts in place when the
// operator extends a workload pin's Expiry in configuration while fingerprint,
// enrollment tag, and live approval tag all remain unchanged and unexpired.
func (a *app) renewWorkloadReceipts(nodes []approvalNode, now time.Time, who string) error {
	nodeByID := make(map[string]approvalNode, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}
	w := a.workflow
	w.mu.Lock()
	ids := append([]string(nil), w.state.Plan.Devices...)
	slices.Sort(ids)
	var toRenew []string
	for _, id := range ids {
		r, exists := w.state.Receipts[id]
		if !exists || !r.Workload {
			continue
		}
		n, hasNode := nodeByID[id]
		if !hasNode {
			continue
		}
		pin, hasPin := w.workloads[id]
		if !hasPin {
			continue
		}
		if pin.Fingerprint != r.Fingerprint || pin.Tag != r.EnrollmentTag ||
			r.Fingerprint != nodeFingerprint(n) || len(n.Tags) != 1 || n.Tags[0] != r.Tag ||
			expiredAt(pin.Expiry) || expiredAt(n.Expiry) || pin.Expiry == r.Expiry {
			continue
		}
		pinTime, err := time.Parse(time.RFC3339Nano, pin.Expiry)
		if err != nil || pinTime.IsZero() || !now.Before(pinTime) {
			continue
		}
		receiptTime, rErr := time.Parse(time.RFC3339Nano, r.Expiry)
		if rErr == nil && !pinTime.After(receiptTime) {
			continue
		}
		toRenew = append(toRenew, id)
	}
	if len(toRenew) == 0 {
		w.mu.Unlock()
		return nil
	}
	previous, snapErr := json.Marshal(w.state)
	if snapErr != nil {
		w.mu.Unlock()
		return snapErr
	}
	for _, id := range toRenew {
		r := w.state.Receipts[id]
		r.Expiry = w.workloads[id].Expiry
		w.state.Receipts[id] = r
		w.record(who, "renewed workload receipt for device "+id, "")
	}
	w.state.Revision++
	writeErr := w.store.write(w.state)
	if writeErr != nil {
		_ = json.Unmarshal(previous, &w.state)
		w.mu.Unlock()
		a.setDegraded("Approval state persistence failed: " + writeErr.Error())
		return writeErr
	}
	w.mu.Unlock()
	return nil
}
