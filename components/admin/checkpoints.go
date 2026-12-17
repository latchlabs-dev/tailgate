package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const maxPolicyCheckpoints = 25

type receiptCheckpoint struct {
	Fingerprint        string          `json:"fingerprint"`
	DeviceClass        string          `json:"device_class,omitempty"`
	ExcludeUserGrants  bool            `json:"exclude_user_grants,omitempty"`
	Taxonomy           *deviceTaxonomy `json:"taxonomy,omitempty"`
	PrivilegedApproved bool            `json:"privileged_approved,omitempty"`
}

type policyCheckpoint struct {
	Revision      uint64                       `json:"revision"`
	AppliedAt     string                       `json:"applied_at"`
	Actor         string                       `json:"actor"`
	ProposalID    string                       `json:"proposal_id,omitempty"`
	Action        string                       `json:"action"`
	Comment       string                       `json:"comment,omitempty"`
	PolicyHash    string                       `json:"policy_hash,omitempty"`
	DynamicPolicy dynamicPolicy                `json:"dynamic_policy"`
	Receipts      map[string]receiptCheckpoint `json:"receipts,omitempty"`
}

type checkpointLedger struct {
	Version     int                `json:"version"`
	Checkpoints []policyCheckpoint `json:"checkpoints"`
}

// policyCheckpointView is projected to the admin HTTP API with all receipt
// fingerprints strictly redacted.
type policyCheckpointView struct {
	Revision       uint64 `json:"revision"`
	AppliedAt      string `json:"applied_at"`
	Actor          string `json:"actor"`
	ProposalID     string `json:"proposal_id,omitempty"`
	Action         string `json:"action"`
	Comment        string `json:"comment,omitempty"`
	PolicyHash     string `json:"policy_hash,omitempty"`
	IdentityGroups int    `json:"identity_groups"`
	DynamicGroups  int    `json:"dynamic_groups"`
	PortProfiles   int    `json:"port_profiles"`
	DynamicRules   int    `json:"dynamic_rules"`
	Classified     int    `json:"classified_devices"`
	Privileged     int    `json:"privileged_devices"`
}

type rollbackSkippedDevice struct {
	DeviceID string `json:"device_id"`
	Reason   string `json:"reason"`
}

type rollbackProposalResult struct {
	ProposalID       string                  `json:"proposal_id"`
	RollbackRevision uint64                  `json:"rollback_revision"`
	DynamicDiff      dynamicPolicyDiff       `json:"dynamic_diff"`
	TaxonomyDiffs    []taxonomyDiffEntry     `json:"taxonomy_diffs,omitempty"`
	AddedEdges       []planEdge              `json:"added_edges"`
	RemovedEdges     []planEdge              `json:"removed_edges"`
	ProjectedSSH     []sshAccessStatus       `json:"projected_ssh,omitempty"`
	SkippedDevices   []rollbackSkippedDevice `json:"skipped_devices,omitempty"`
	SkippedUsers     int                     `json:"skipped_users,omitempty"`
	PrivilegedImpact bool                    `json:"privileged_impact,omitempty"`
}

func checkpointsPathFor(statePath string) string {
	ext := filepath.Ext(statePath)
	if ext != "" {
		return strings.TrimSuffix(statePath, ext) + "-checkpoints" + ext
	}
	return statePath + "-checkpoints.json"
}

func readCheckpointsFile(path string) (checkpointLedger, error) {
	if path == "" {
		return checkpointLedger{Version: 1, Checkpoints: []policyCheckpoint{}}, nil
	}
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || !ownedPrivate(dirInfo, true) {
		return checkpointLedger{}, errors.New("checkpoint directory permissions are unsafe")
	}
	if linfo, lerr := os.Lstat(path); os.IsNotExist(lerr) {
		return checkpointLedger{Version: 1, Checkpoints: []policyCheckpoint{}}, nil
	} else if lerr != nil || !ownedPrivate(linfo, false) {
		return checkpointLedger{}, errors.New("checkpoint archive permissions are unsafe")
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return checkpointLedger{Version: 1, Checkpoints: []policyCheckpoint{}}, nil
	}
	if err != nil {
		return checkpointLedger{}, errors.New("checkpoint archive is unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !ownedPrivate(info, false) {
		return checkpointLedger{}, errors.New("checkpoint archive permissions are unsafe")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxResponse+1))
	if err != nil || len(b) > maxResponse || uniqueJSON(b) != nil {
		return checkpointLedger{}, errors.New("checkpoint archive is malformed or exceeds size limit")
	}
	var ledger checkpointLedger
	if err := json.Unmarshal(b, &ledger); err != nil || ledger.Version != 1 {
		return checkpointLedger{}, errors.New("checkpoint archive format is invalid")
	}
	if ledger.Checkpoints == nil {
		ledger.Checkpoints = []policyCheckpoint{}
	}
	return ledger, nil
}

func writeCheckpointsFile(path string, ledger checkpointLedger) error {
	if path == "" {
		return nil
	}
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || !ownedPrivate(dirInfo, true) {
		return errors.New("checkpoint directory must be private and owned by this process")
	}
	if info, err := os.Lstat(path); err == nil {
		if !ownedPrivate(info, false) {
			return errors.New("checkpoint archive must be private and owned by this process")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("checkpoint archive is unavailable")
	}
	ledger.Version = 1
	if len(ledger.Checkpoints) > maxPolicyCheckpoints {
		ledger.Checkpoints = ledger.Checkpoints[len(ledger.Checkpoints)-maxPolicyCheckpoints:]
	}
	b, err := json.Marshal(ledger)
	for err == nil && len(b)+1 > maxResponse && len(ledger.Checkpoints) > 1 {
		ledger.Checkpoints = ledger.Checkpoints[1:]
		b, err = json.Marshal(ledger)
	}
	if err != nil || len(b)+1 > maxResponse {
		return errors.New("checkpoint archive exceeds size limit")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tailgate-checkpoints-")
	if err != nil {
		return errors.New("checkpoint archive cannot be staged")
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if f.Chmod(0600) != nil {
		return errors.New("checkpoint archive permissions failed")
	}
	if _, err = f.Write(append(b, '\n')); err != nil || f.Sync() != nil || f.Close() != nil || os.Rename(f.Name(), path) != nil {
		return errors.New("checkpoint archive update failed")
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return errors.New("checkpoint archive durability is uncertain")
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return errors.New("checkpoint archive durability is uncertain")
	}
	return nil
}

func capturePolicyCheckpoint(state workflowState, actor, action, proposalID, comment string) policyCheckpoint {
	approvedSet := make(map[string]bool, len(state.Plan.Devices))
	for _, id := range state.Plan.Devices {
		approvedSet[id] = true
	}
	recs := make(map[string]receiptCheckpoint, len(approvedSet))
	for id, r := range state.Receipts {
		if !approvedSet[id] {
			continue
		}
		tax := cloneTaxonomy(r.Taxonomy)
		if tax != nil {
			tax.VerifiedAt = ""
			tax.VerifiedBy = ""
		}
		recs[id] = receiptCheckpoint{
			Fingerprint:        r.Fingerprint,
			DeviceClass:        r.DeviceClass,
			ExcludeUserGrants:  r.ExcludeUserGrants,
			Taxonomy:           tax,
			PrivilegedApproved: r.PrivilegedApproved,
		}
	}
	pol := normalizeDynamicPolicy(dynamicPolicy{
		IdentityGroups: state.IdentityGroups,
		DynamicGroups:  state.DynamicGroups,
		PortProfiles:   state.PortProfiles,
		Rules:          state.DynamicRules,
	})
	return policyCheckpoint{
		Revision:      state.Revision,
		AppliedAt:     time.Now().UTC().Format(time.RFC3339),
		Actor:         actor,
		ProposalID:    proposalID,
		Action:        action,
		Comment:       comment,
		PolicyHash:    state.PolicyHash,
		DynamicPolicy: pol,
		Receipts:      recs,
	}
}

func projectCheckpointView(cp policyCheckpoint) policyCheckpointView {
	classified := 0
	privileged := 0
	for _, r := range cp.Receipts {
		if r.Taxonomy != nil && r.Taxonomy.AssetType != "" && r.Taxonomy.AssetType != "unknown" {
			classified++
		}
		if r.PrivilegedApproved {
			privileged++
		}
	}
	return policyCheckpointView{
		Revision:       cp.Revision,
		AppliedAt:      cp.AppliedAt,
		Actor:          cp.Actor,
		ProposalID:     cp.ProposalID,
		Action:         cp.Action,
		Comment:        cp.Comment,
		PolicyHash:     cp.PolicyHash,
		IdentityGroups: len(cp.DynamicPolicy.IdentityGroups),
		DynamicGroups:  len(cp.DynamicPolicy.DynamicGroups),
		PortProfiles:   len(cp.DynamicPolicy.PortProfiles),
		DynamicRules:   len(cp.DynamicPolicy.Rules),
		Classified:     classified,
		Privileged:     privileged,
	}
}

func (w *workflow) checkpointPath() string {
	if w == nil || w.store == nil || w.store.path == "" {
		return ""
	}
	return checkpointsPathFor(w.store.path)
}

func (w *workflow) listCheckpointViews() []policyCheckpointView {
	ledger, err := readCheckpointsFile(w.checkpointPath())
	if err != nil || len(ledger.Checkpoints) == 0 {
		return []policyCheckpointView{}
	}
	out := make([]policyCheckpointView, 0, len(ledger.Checkpoints))
	for i := len(ledger.Checkpoints) - 1; i >= 0; i-- {
		out = append(out, projectCheckpointView(ledger.Checkpoints[i]))
	}
	return out
}

// recordCheckpointLocked persists a bounded checkpoint snapshot to the sibling
// owner-only checkpoints file. Call while holding w.mu (or with a detached
// state copy under w.opMu).
func (w *workflow) recordCheckpoint(state workflowState, actor, action, proposalID, comment string) {
	path := w.checkpointPath()
	if path == "" {
		return
	}
	ledger, err := readCheckpointsFile(path)
	if err != nil {
		log.Printf("tailgate checkpoint read failed: %v", err)
		return
	}
	cp := capturePolicyCheckpoint(state, actor, action, proposalID, comment)
	// Replace same-revision entry if present, otherwise append.
	replaced := false
	for i := range ledger.Checkpoints {
		if ledger.Checkpoints[i].Revision == cp.Revision {
			ledger.Checkpoints[i] = cp
			replaced = true
			break
		}
	}
	if !replaced {
		ledger.Checkpoints = append(ledger.Checkpoints, cp)
	}
	if len(ledger.Checkpoints) > maxPolicyCheckpoints {
		ledger.Checkpoints = ledger.Checkpoints[len(ledger.Checkpoints)-maxPolicyCheckpoints:]
	}
	if err := writeCheckpointsFile(path, ledger); err != nil {
		log.Printf("tailgate checkpoint write failed: %v", err)
	}
}

// planRollbackToCheckpoint computes a revocation-safe rollback candidate from
// a saved checkpoint against the current workflow state and live nodes.
// Revoked, deleted, expired, quarantined, key-rotated, or transferred devices
// and revoked company users are NEVER resurrected.
func (w *workflow) planRollbackToCheckpoint(cp policyCheckpoint, nodes []approvalNode, who, nowRFC string) (
	nextDynamic dynamicPolicy,
	taxChanges []taxonomyChange,
	nextPlan accessPlan,
	nextReceipts map[string]deviceReceipt,
	skippedDevices []rollbackSkippedDevice,
	skippedUsers int,
	privImpact bool,
	err error,
) {
	verified := map[string]bool{}
	for subject := range w.verifiedGoogleSubjects() {
		if id := permissionIdentity("accounts.google.com/" + subject); id != "" {
			verified[id] = true
		}
	}

	// 1. Restore dynamic policy while stripping any revoked/unverified users.
	nextDynamic = cloneDynamicPolicy(cp.DynamicPolicy)
	for i := range nextDynamic.IdentityGroups {
		var kept []string
		for _, uid := range nextDynamic.IdentityGroups[i].UserIDs {
			if verified[uid] {
				kept = append(kept, uid)
			} else {
				skippedUsers++
			}
		}
		if kept == nil {
			kept = []string{}
		}
		nextDynamic.IdentityGroups[i].UserIDs = kept
	}
	nextDynamic = normalizeDynamicPolicy(nextDynamic)

	// 2. Restore device taxonomy & privileged opt-in strictly for currently
	// approved, live-eligible, unexpired, non-quarantined, fingerprint-matching receipts.
	// Rollback never resurrects revoked users/devices, never elevates
	// PrivilegedApproved false -> true, and never reverts shared devices to personal-device.
	liveNodes := make(map[string]approvalNode, len(nodes))
	for _, n := range nodes {
		liveNodes[n.ID] = n
	}
	approvedSet := make(map[string]bool, len(w.state.Plan.Devices))
	for _, id := range w.state.Plan.Devices {
		approvedSet[id] = true
	}
	allIDs := make([]string, 0, len(w.state.Receipts)+len(cp.Receipts))
	seenID := map[string]bool{}
	for id := range cp.Receipts {
		seenID[id] = true
		allIDs = append(allIDs, id)
	}
	for id := range w.state.Receipts {
		if !seenID[id] {
			seenID[id] = true
			allIDs = append(allIDs, id)
		}
	}
	slices.Sort(allIDs)

	nextReceipts = maps.Clone(w.state.Receipts)
	for _, id := range allIDs {
		liveRec, hasLive := w.state.Receipts[id]
		cpRec, hasCP := cp.Receipts[id]
		if !hasLive || !approvedSet[id] {
			if hasCP {
				skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: "revoked or not currently approved"})
			}
			continue
		}
		if _, q := w.state.Quarantined[id]; q {
			skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: "currently quarantined"})
			continue
		}
		if expiredAt(liveRec.effectiveExpiry()) {
			skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: "approval expired"})
			continue
		}
		n, hasNode := liveNodes[id]
		if !hasNode {
			if hasCP {
				skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: "device not present in live inventory"})
			}
			continue
		}
		if ok, reason := w.eligible(n); !ok {
			if hasCP {
				skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: "device is not currently eligible: " + reason})
			}
			continue
		}
		if nodeFingerprint(n) != liveRec.Fingerprint {
			if hasCP {
				skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: "live device key fingerprint does not match receipt"})
			}
			continue
		}
		if !liveRec.Workload && !liveRec.excludesUserGrants() && w.hasRevokedRequestLocked(googleSubject(liveRec.ProviderID)) {
			if hasCP {
				skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: "device owner company access is revoked"})
			}
			continue
		}
		if !hasCP {
			// Device was approved after the checkpoint: never revoke/delete it
			// implicitly, but clear privileged opt-in if it didn't exist then.
			if liveRec.PrivilegedApproved {
				v := false
				tc := taxonomyChange{DeviceID: id, Fingerprint: liveRec.Fingerprint, PrivilegedApproved: &v}
				updated, applyErr := applyTaxonomyChangeToReceipt(liveRec, tc, who, nowRFC)
				if applyErr == nil {
					taxChanges = append(taxChanges, tc)
					nextReceipts[id] = updated
				}
			}
			continue
		}
		if liveRec.Fingerprint != cpRec.Fingerprint {
			skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: "machine key fingerprint changed"})
			continue
		}
		// Never promote any currently shared device back to personal-device.
		if liveRec.excludesUserGrants() && cpRec.Taxonomy != nil && cpRec.Taxonomy.AssetType == "personal-device" {
			skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: "shared device cannot revert to personal-device via rollback"})
			continue
		}

		// Never elevate PrivilegedApproved from false -> true via rollback;
		// only allow true -> false.
		wantPriv := cpRec.PrivilegedApproved
		if !liveRec.PrivilegedApproved && cpRec.PrivilegedApproved {
			wantPriv = false
			skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: "privileged authorization cannot be re-granted via rollback; re-grant separately"})
		}

		var wantTax *deviceTaxonomy
		if cpRec.Taxonomy != nil {
			t := normalizeTaxonomy(*cpRec.Taxonomy)
			t.VerifiedAt = ""
			t.VerifiedBy = ""
			wantTax = &t
		} else if liveRec.Taxonomy != nil {
			// Checkpoint predated ledger taxonomy on this device -> revert to unknown.
			wantTax = &deviceTaxonomy{
				AssetType: "unknown",
				AssetRole: "unknown",
				Hosting:   "unknown",
				Country:   "unknown",
			}
		}

		taxChanged := !taxonomyCoreEqual(liveRec.Taxonomy, wantTax)
		privChanged := liveRec.PrivilegedApproved != wantPriv
		if !taxChanged && !privChanged {
			continue
		}
		tc := taxonomyChange{DeviceID: id, Fingerprint: liveRec.Fingerprint}
		if taxChanged && wantTax != nil {
			tc.Taxonomy = wantTax
		}
		if privChanged {
			v := wantPriv
			tc.PrivilegedApproved = &v
		}
		updated, applyErr := applyTaxonomyChangeToReceipt(liveRec, tc, who, nowRFC)
		if applyErr != nil {
			skippedDevices = append(skippedDevices, rollbackSkippedDevice{DeviceID: id, Reason: applyErr.Error()})
			continue
		}
		taxChanges = append(taxChanges, tc)
		nextReceipts[id] = updated
	}

	sim := w.cloneWithReceipts(nextReceipts)
	sim.canonicalizeDynamicRulePrivilege(&nextDynamic)
	if err = nextDynamic.validateStructure(); err != nil {
		return dynamicPolicy{}, nil, accessPlan{}, nil, nil, 0, false, err
	}

	currentDyn := normalizeDynamicPolicy(w.activeDynamicPolicy())
	if digest(currentDyn) == digest(nextDynamic) && len(taxChanges) == 0 {
		return dynamicPolicy{}, nil, accessPlan{}, nil, skippedDevices, skippedUsers, false, errors.New("current dynamic policy and eligible device classifications already match that checkpoint")
	}

	nextPlan = copyPlan(w.state.Plan)
	if len(w.state.UserAccess) > 0 && len(taxChanges) > 0 {
		nextPlan = compileUserServices(nextPlan, w.state.UserAccess, nodes, sim)
	}

	beforeDyn := w.compileDynamicPolicy(w.effectiveBaselinePlan(), w.state.Receipts, currentDyn)
	afterEff := copyPlan(nextPlan)
	for qid := range w.state.Quarantined {
		afterEff = withoutDevice(afterEff, qid)
	}
	afterDyn := sim.compileDynamicPolicy(afterEff, nextReceipts, nextDynamic)
	if privilegedEdgesExpanded(beforeDyn.PrivilegedEdges, afterDyn.PrivilegedEdges) ||
		sshStatusesExpanded(beforeDyn.SSHStatuses, afterDyn.SSHStatuses) ||
		dynamicPolicyAddsOrChangesPrivilegedRule(currentDyn, nextDynamic) {
		privImpact = true
	}

	return nextDynamic, taxChanges, nextPlan, nextReceipts, skippedDevices, skippedUsers, privImpact, nil
}

func dynamicPolicyAddsOrChangesPrivilegedRule(before, after dynamicPolicy) bool {
	beforeRules := make(map[string]dynamicAccessRule, len(before.Rules))
	for _, r := range before.Rules {
		beforeRules[r.ID] = r
	}
	beforeIG := make(map[string]identityGroup, len(before.IdentityGroups))
	for _, g := range before.IdentityGroups {
		beforeIG[g.Name] = g
	}
	afterIG := make(map[string]identityGroup, len(after.IdentityGroups))
	for _, g := range after.IdentityGroups {
		afterIG[g.Name] = g
	}
	beforeDG := make(map[string]dynamicGroup, len(before.DynamicGroups))
	for _, g := range before.DynamicGroups {
		beforeDG[g.Name] = g
	}
	afterDG := make(map[string]dynamicGroup, len(after.DynamicGroups))
	for _, g := range after.DynamicGroups {
		afterDG[g.Name] = g
	}
	beforePP := make(map[string]portProfile, len(before.PortProfiles))
	for _, p := range before.PortProfiles {
		beforePP[p.Name] = p
	}
	afterPP := make(map[string]portProfile, len(after.PortProfiles))
	for _, p := range after.PortProfiles {
		afterPP[p.Name] = p
	}
	selectorChanged := func(sel dynamicSelector) bool {
		switch sel.Kind {
		case "identity_group":
			return digest(beforeIG[sel.Name]) != digest(afterIG[sel.Name])
		case "dynamic_group":
			return digest(beforeDG[sel.Name]) != digest(afterDG[sel.Name])
		}
		return false
	}
	for _, r := range after.Rules {
		if !r.Enabled || (!r.Privileged && r.Kind != "ssh") {
			continue
		}
		prev, ok := beforeRules[r.ID]
		if !ok || !prev.Enabled || digest(prev) != digest(r) {
			return true
		}
		if selectorChanged(r.Source) || selectorChanged(r.Destination) {
			return true
		}
		for _, pp := range r.PortProfiles {
			if digest(beforePP[pp]) != digest(afterPP[pp]) {
				return true
			}
		}
	}
	return false
}

func (a *app) proposeRollback(ctx context.Context, targetRevision uint64, revision uint64, inventory, comment, who string) (rollbackProposalResult, error) {
	if targetRevision == 0 {
		return rollbackProposalResult{}, errors.New("choose a checkpoint revision to roll back to")
	}
	if len(comment) > 512 {
		return rollbackProposalResult{}, errors.New("comment exceeds 512 characters")
	}
	w := a.workflow
	w.mu.RLock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		w.mu.RUnlock()
		return rollbackProposalResult{}, errors.New("workflow is blocked; reconcile first")
	}
	if w.state.WritesPaused {
		w.mu.RUnlock()
		return rollbackProposalResult{}, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	cpPath := w.checkpointPath()
	w.mu.RUnlock()

	ledger, err := readCheckpointsFile(cpPath)
	if err != nil {
		return rollbackProposalResult{}, err
	}
	var target *policyCheckpoint
	for i := range ledger.Checkpoints {
		if ledger.Checkpoints[i].Revision == targetRevision {
			cpCopy := ledger.Checkpoints[i]
			target = &cpCopy
			break
		}
	}
	if target == nil {
		return rollbackProposalResult{}, fmt.Errorf("checkpoint for revision %d not found", targetRevision)
	}

	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return rollbackProposalResult{}, err
	}
	if err = a.policyGuard(ctx); err != nil {
		return rollbackProposalResult{}, err
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		return rollbackProposalResult{}, errors.New("workflow is blocked; reconcile first")
	}
	if w.state.WritesPaused {
		return rollbackProposalResult{}, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	if revision != w.state.Revision || inventory != inventoryDigest(nodes) {
		return rollbackProposalResult{}, errors.New("inventory or revision changed; refresh before proposing rollback")
	}
	if err = checkTagIntegrity(nodes, w.state.Receipts); err != nil {
		return rollbackProposalResult{}, err
	}

	nowRFC := time.Now().UTC().Format(time.RFC3339)
	nextDyn, taxChanges, nextPlan, nextReceipts, skippedDevices, skippedUsers, privImpact, err := w.planRollbackToCheckpoint(*target, nodes, who, nowRFC)
	if err != nil {
		return rollbackProposalResult{}, err
	}
	if err = validateTaxonomyChangesWithMode(taxChanges, false, true); err != nil {
		return rollbackProposalResult{}, err
	}
	sim := w.cloneWithReceipts(nextReceipts)
	if len(w.state.Quarantined) > 0 {
		if err = canonicalizePlan(&nextPlan); err != nil {
			return rollbackProposalResult{}, err
		}
		effectiveCandidate := copyPlan(nextPlan)
		for qid := range w.state.Quarantined {
			effectiveCandidate = withoutDevice(effectiveCandidate, qid)
		}
		if err = validatePlan(&effectiveCandidate, nodes, sim); err != nil {
			return rollbackProposalResult{}, err
		}
	} else if err = validatePlan(&nextPlan, nodes, sim); err != nil {
		return rollbackProposalResult{}, err
	}

	currentDyn := normalizeDynamicPolicy(w.activeDynamicPolicy())
	beforeDyn := w.compileDynamicPolicy(w.effectiveBaselinePlan(), w.state.Receipts, currentDyn)
	afterEff := copyPlan(nextPlan)
	for qid := range w.state.Quarantined {
		afterEff = withoutDevice(afterEff, qid)
	}
	afterDyn := sim.compileDynamicPolicy(afterEff, nextReceipts, nextDyn)
	addedEdges, removedEdges := diffAllEdges(w.state.Plan, beforeDyn.Edges, nextPlan, afterDyn.Edges)
	projectedSSH := mergeSSHStatuses(sim.sshAccessProjected(nextPlan, nodes), afterDyn.SSHStatuses)
	dynDiff := diffDynamicPolicies(currentDyn, nextDyn)
	taxDiffs := w.taxonomyProposalDiffs(taxChanges)

	candidate, err := cloneWorkflowState(w.state)
	if err != nil {
		return rollbackProposalResult{}, errors.New("rollback proposal unavailable")
	}
	if len(candidate.Proposals) >= 128 {
		pruned := make([]accessProposal, 0, len(candidate.Proposals))
		for _, p := range candidate.Proposals {
			if p.Status == "pending" {
				pruned = append(pruned, p)
			}
		}
		candidate.Proposals = pruned
	}
	if len(candidate.Proposals) >= 128 {
		return rollbackProposalResult{}, errors.New("pending proposal limit reached")
	}
	comment = strings.TrimSpace(comment)
	if comment == "" {
		comment = fmt.Sprintf("Rollback dynamic policy & taxonomy to revision %d", targetRevision)
	}
	id := randomToken()
	polCopy := cloneDynamicPolicy(nextDyn)
	candidate.Proposals = append(candidate.Proposals, accessProposal{
		ID:                     id,
		Revision:               candidate.Revision,
		Inventory:              inventory,
		Plan:                   nextPlan,
		DynamicPolicy:          &polCopy,
		TaxonomyChanges:        taxChanges,
		RollbackFromRevision:   targetRevision,
		RollbackSkippedDevices: skippedDevices,
		RollbackSkippedUsers:   skippedUsers,
		PrivilegedImpact:       privImpact,
		Comment:                comment,
		Status:                 "pending",
		CreatedAt:              nowRFC,
		Actor:                  who,
	})
	recordWorkflowAudit(&candidate, who, fmt.Sprintf("rollback proposed (to revision %d)", targetRevision), id)
	if err = pruneProposalsForLedgerBudget(&candidate, maxResponse-4096); err != nil {
		return rollbackProposalResult{}, errors.New("rollback proposal exceeds approval ledger capacity")
	}
	if err = w.store.write(candidate); err != nil {
		return rollbackProposalResult{}, err
	}
	w.state = candidate
	return rollbackProposalResult{
		ProposalID:       id,
		RollbackRevision: targetRevision,
		DynamicDiff:      dynDiff,
		TaxonomyDiffs:    taxDiffs,
		AddedEdges:       addedEdges,
		RemovedEdges:     removedEdges,
		ProjectedSSH:     projectedSSH,
		SkippedDevices:   skippedDevices,
		SkippedUsers:     skippedUsers,
		PrivilegedImpact: privImpact,
	}, nil
}
