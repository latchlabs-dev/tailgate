package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"regexp"

	"time"
)

type operatorDeviceClass struct {
	ID                string `json:"id"`
	DeviceClass       string `json:"device_class,omitempty"`
	ExcludeUserGrants *bool  `json:"exclude_user_grants,omitempty"`
}

var operatorActorPattern = regexp.MustCompile(`^operator:[a-zA-Z0-9._-]{1,64}$`)

// Operator requests execute reviewed access workflow changes either over the
// running daemon's Unix domain control socket or, in disaster recovery, via
// --offline-emergency with exclusive state locks while the daemon is stopped.
type operatorRequest struct {
	Transfer               *sharedTransfer      `json:"transfer,omitempty"`
	MigrateUserServices    bool                 `json:"migrate_user_services"`
	UserService            *userServiceAccess   `json:"user_service,omitempty"`
	DeviceClass            *operatorDeviceClass `json:"device_class,omitempty"`
	TaxonomyChanges        []taxonomyChange     `json:"taxonomy_changes,omitempty"`
	PrivilegedOnly         bool                 `json:"privileged_only,omitempty"`
	DynamicPolicy          *dynamicPolicy       `json:"dynamic_policy,omitempty"`
	RollbackRevision       uint64               `json:"rollback_revision,omitempty"`
	Actor                  string               `json:"actor"`
	Revision               uint64               `json:"revision"`
	Inventory              string               `json:"inventory"`
	Plan                   accessPlan           `json:"plan"`
	Comment                string               `json:"comment"`
	Reconcile              bool                 `json:"reconcile"`
	RestoreReauthenticated bool                 `json:"restore_reauthenticated"`
}

func validateOperatorRequest(request operatorRequest) error {
	if !operatorActorPattern.MatchString(request.Actor) || len(request.Comment) > 512 {
		return errors.New("invalid operator request")
	}
	return nil
}

func parseOperatorRequest(b []byte) (operatorRequest, error) {
	if len(b) > maxResponse || uniqueJSON(b) != nil {
		return operatorRequest{}, errors.New("invalid operator request")
	}
	var request operatorRequest
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&request) != nil || d.Decode(&struct{}{}) != io.EOF {
		return operatorRequest{}, errors.New("invalid operator request")
	}
	if err := validateOperatorRequest(request); err != nil {
		return operatorRequest{}, err
	}
	return request, nil
}

func readOperatorRequestFile(path string) (operatorRequest, error) {
	info, err := os.Lstat(path)
	if err != nil || !ownedPrivate(info, false) {
		return operatorRequest{}, errors.New("operator request must be private and owned by this process")
	}
	b, err := readBounded(path)
	if err != nil {
		return operatorRequest{}, errors.New("invalid operator request")
	}
	return parseOperatorRequest(b)
}

func (a *app) operatorApproval(path string, apply bool, out io.Writer) error {
	if a.workflow == nil || !a.o.accessWrites || a.o.demo {
		return errors.New("operator approval requires the real enabled workflow")
	}
	request, err := readOperatorRequestFile(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := a.executeOperatorRequest(ctx, request, apply)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func (a *app) executeOperatorRequest(ctx context.Context, request operatorRequest, apply bool) (map[string]any, error) {
	if a.workflow == nil || !a.o.accessWrites || a.o.demo {
		return nil, errors.New("operator approval requires the real enabled workflow")
	}
	if err := validateOperatorRequest(request); err != nil {
		return nil, err
	}
	w := a.workflow
	w.opMu.Lock()
	defer w.opMu.Unlock()
	if request.Transfer != nil {
		if request.DeviceClass != nil || len(request.TaxonomyChanges) > 0 || request.PrivilegedOnly || request.DynamicPolicy != nil || request.RollbackRevision > 0 || request.UserService != nil || request.MigrateUserServices || request.Reconcile || request.RestoreReauthenticated || digest(request.Plan) != digest(accessPlan{}) {
			return nil, errors.New("review shared login transfer separately")
		}
		result, err := a.transferShared(ctx, *request.Transfer, request.Revision, request.Inventory, request.Actor, apply)
		if err == nil && apply {
			err = a.reconcileWorkflow(ctx, false, request.Actor)
		}
		return result, err
	}
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return nil, err
	}
	if request.RollbackRevision > 0 {
		if request.DynamicPolicy != nil || len(request.TaxonomyChanges) > 0 || request.PrivilegedOnly || request.DeviceClass != nil || request.UserService != nil || request.MigrateUserServices || request.Reconcile || request.RestoreReauthenticated || digest(request.Plan) != digest(accessPlan{}) {
			return nil, errors.New("rollback must be reviewed separately")
		}
		w.mu.RLock()
		if w.state.Blocked != "" || w.state.Pending != "" {
			w.mu.RUnlock()
			return nil, errors.New("restore workflow before rolling back")
		}
		if w.state.WritesPaused || w.state.Degraded != "" {
			w.mu.RUnlock()
			return nil, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
		}
		cpPath := w.checkpointPath()
		w.mu.RUnlock()
		ledger, err := readCheckpointsFile(cpPath)
		if err != nil {
			return nil, err
		}
		var target *policyCheckpoint
		for i := range ledger.Checkpoints {
			if ledger.Checkpoints[i].Revision == request.RollbackRevision {
				cpCopy := ledger.Checkpoints[i]
				target = &cpCopy
				break
			}
		}
		if target == nil {
			return nil, errors.New("checkpoint for requested rollback_revision not found")
		}
		w.mu.RLock()
		revision := w.state.Revision
		blocked := w.state.Blocked
		nextDyn, taxChanges, nextPlan, nextReceipts, skippedDevices, skippedUsers, privImpact, err := w.planRollbackToCheckpoint(*target, nodes, request.Actor, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			w.mu.RUnlock()
			return nil, err
		}
		sim := w.cloneWithReceipts(nextReceipts)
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
		w.mu.RUnlock()
		inventory := inventoryDigest(nodes)
		if !apply {
			return map[string]any{
				"revision":          revision,
				"inventory":         inventory,
				"rollback_revision": request.RollbackRevision,
				"dynamic_diff":      dynDiff,
				"taxonomy_diffs":    taxDiffs,
				"added_edges":       addedEdges,
				"removed_edges":     removedEdges,
				"projected_ssh":     projectedSSH,
				"skipped_devices":   skippedDevices,
				"skipped_users":     skippedUsers,
				"privileged_impact": privImpact,
				"blocked":           blocked,
				"apply":             false,
			}, nil
		}
		if request.Revision != revision || request.Inventory != inventory {
			return nil, errors.New("operator request inventory or revision changed; review again")
		}
		res, err := a.proposeRollback(ctx, request.RollbackRevision, request.Revision, request.Inventory, request.Comment, request.Actor)
		if err != nil {
			return nil, err
		}
		if err := a.applyProposal(ctx, res.ProposalID, request.Actor); err != nil {
			return nil, err
		}
		w.mu.RLock()
		finalRevision := w.state.Revision
		w.mu.RUnlock()
		return map[string]any{
			"revision":          finalRevision,
			"proposal":          res.ProposalID,
			"status":            "approved",
			"rollback_revision": request.RollbackRevision,
			"skipped_devices":   res.SkippedDevices,
			"skipped_users":     res.SkippedUsers,
		}, nil
	}
	if request.DynamicPolicy != nil {
		if len(request.TaxonomyChanges) > 0 || request.DeviceClass != nil || request.UserService != nil || request.MigrateUserServices || request.Reconcile || request.RestoreReauthenticated || digest(request.Plan) != digest(accessPlan{}) {
			return nil, errors.New("dynamic policy changes must be reviewed separately")
		}
		w.mu.RLock()
		if w.state.Blocked != "" || w.state.Pending != "" {
			w.mu.RUnlock()
			return nil, errors.New("restore workflow before changing dynamic policy")
		}
		if w.state.WritesPaused || w.state.Degraded != "" {
			w.mu.RUnlock()
			return nil, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
		}
		normalized := normalizeDynamicPolicy(*request.DynamicPolicy)
		if request.PrivilegedOnly {
			w.canonicalizeDynamicRulePrivilege(&normalized)
		}
		if err = w.validateDynamicPolicyContext(normalized, nodes, request.PrivilegedOnly); err != nil {
			w.mu.RUnlock()
			return nil, err
		}
		current := normalizeDynamicPolicy(w.activeDynamicPolicy())
		if digest(current) == digest(normalized) {
			w.mu.RUnlock()
			return nil, errors.New("no dynamic policy changes detected")
		}
		revision := w.state.Revision
		blocked := w.state.Blocked
		effective := w.effectiveBaselinePlan()
		beforeDyn := w.compileDynamicPolicy(effective, w.state.Receipts, current)
		afterDyn := w.compileDynamicPolicy(effective, w.state.Receipts, normalized)
		addedEdges, removedEdges := diffAllEdges(w.state.Plan, beforeDyn.Edges, w.state.Plan, afterDyn.Edges)
		projectedSSH := mergeSSHStatuses(w.sshAccessProjected(w.state.Plan, nodes), afterDyn.SSHStatuses)
		dynDiff := diffDynamicPolicies(current, normalized)
		w.mu.RUnlock()
		inventory := inventoryDigest(nodes)
		if !apply {
			return map[string]any{
				"revision":        revision,
				"inventory":       inventory,
				"dynamic_diff":    dynDiff,
				"added_edges":     addedEdges,
				"removed_edges":   removedEdges,
				"projected_ssh":   projectedSSH,
				"privileged_only": request.PrivilegedOnly,
				"blocked":         blocked,
				"apply":           false,
			}, nil
		}
		if request.Revision != revision || request.Inventory != inventory {
			return nil, errors.New("operator request inventory or revision changed; review again")
		}
		res, err := a.proposeDynamicPolicy(ctx, &normalized, request.PrivilegedOnly, request.Revision, request.Inventory, request.Comment, request.Actor)
		if err != nil {
			return nil, err
		}
		if err := a.applyProposal(ctx, res.ProposalID, request.Actor); err != nil {
			return nil, err
		}
		w.mu.RLock()
		finalRevision := w.state.Revision
		finalPolicy := cloneDynamicPolicy(w.activeDynamicPolicy())
		w.mu.RUnlock()
		return map[string]any{
			"revision":        finalRevision,
			"proposal":        res.ProposalID,
			"status":          "approved",
			"privileged_only": request.PrivilegedOnly,
			"dynamic_diff":    res.DynamicDiff,
			"dynamic_policy":  finalPolicy,
		}, nil
	}
	if len(request.TaxonomyChanges) > 0 || request.PrivilegedOnly {
		if len(request.TaxonomyChanges) == 0 {
			return nil, errors.New("privileged_only requires taxonomy_changes")
		}
		if request.DeviceClass != nil || request.UserService != nil || request.MigrateUserServices || request.Reconcile || request.RestoreReauthenticated || digest(request.Plan) != digest(accessPlan{}) {
			return nil, errors.New("taxonomy or privileged access changes must be reviewed separately")
		}
		w.mu.RLock()
		if w.state.Blocked != "" || w.state.Pending != "" {
			w.mu.RUnlock()
			return nil, errors.New("restore workflow before changing taxonomy")
		}
		if w.state.WritesPaused || w.state.Degraded != "" {
			w.mu.RUnlock()
			return nil, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
		}
		revision := w.state.Revision
		blocked := w.state.Blocked
		currentPlan := copyPlan(w.state.Plan)
		resolved := make([]taxonomyChange, len(request.TaxonomyChanges))
		for i, c := range request.TaxonomyChanges {
			r, ok := w.state.Receipts[c.DeviceID]
			if !ok {
				w.mu.RUnlock()
				return nil, errors.New("taxonomy change references a device without an approval receipt")
			}
			fp := c.Fingerprint
			if fp == "" {
				fp = r.Fingerprint
			} else if fp != r.Fingerprint {
				w.mu.RUnlock()
				return nil, errors.New("taxonomy change fingerprint does not match receipt")
			}
			resolved[i] = taxonomyChange{DeviceID: c.DeviceID, Fingerprint: fp}
			if c.Taxonomy != nil {
				norm := normalizeTaxonomy(*c.Taxonomy)
				norm.VerifiedAt = ""
				norm.VerifiedBy = ""
				resolved[i].Taxonomy = &norm
			}
			if c.PrivilegedApproved != nil {
				v := *c.PrivilegedApproved
				resolved[i].PrivilegedApproved = &v
			}
		}
		if err = validateTaxonomyChanges(resolved, request.PrivilegedOnly); err != nil {
			w.mu.RUnlock()
			return nil, err
		}
		projectedPlan, nextReceipts, err := w.simulateTaxonomyChanges(resolved, currentPlan, nodes, request.Actor, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			w.mu.RUnlock()
			return nil, err
		}
		sim := w.cloneWithReceipts(nextReceipts)
		dynPol := w.activeDynamicPolicy()
		beforeDyn := w.compileDynamicPolicy(w.effectiveBaselinePlan(), w.state.Receipts, dynPol)
		afterEff := copyPlan(projectedPlan)
		for qid := range w.state.Quarantined {
			afterEff = withoutDevice(afterEff, qid)
		}
		afterDyn := sim.compileDynamicPolicy(afterEff, nextReceipts, dynPol)
		privImpact := privilegedEdgesExpanded(beforeDyn.PrivilegedEdges, afterDyn.PrivilegedEdges) ||
			sshStatusesExpanded(beforeDyn.SSHStatuses, afterDyn.SSHStatuses)
		if privImpact && !request.PrivilegedOnly && len(resolved) > 1 {
			w.mu.RUnlock()
			return nil, errors.New("classification changes that expand privileged dynamic access or SSH must be reviewed one device at a time")
		}
		addedEdges, removedEdges := diffAllEdges(currentPlan, beforeDyn.Edges, projectedPlan, afterDyn.Edges)
		taxDiffs := w.taxonomyProposalDiffs(resolved)
		projectedSSH := mergeSSHStatuses(sim.sshAccessProjected(projectedPlan, nodes), afterDyn.SSHStatuses)
		w.mu.RUnlock()
		inventory := inventoryDigest(nodes)
		if !apply {
			return map[string]any{
				"revision":          revision,
				"inventory":         inventory,
				"taxonomy_diffs":    taxDiffs,
				"privileged_only":   request.PrivilegedOnly,
				"privileged_impact": privImpact,
				"plan":              projectedPlan,
				"added_edges":       addedEdges,
				"removed_edges":     removedEdges,
				"projected_ssh":     projectedSSH,
				"blocked":           blocked,
				"apply":             false,
			}, nil
		}
		if request.Revision != revision || request.Inventory != inventory {
			return nil, errors.New("operator request inventory or revision changed; review again")
		}
		res, err := a.proposeTaxonomyChanges(ctx, resolved, request.PrivilegedOnly, request.Revision, request.Inventory, request.Comment, request.Actor)
		if err != nil {
			return nil, err
		}
		if err := a.applyProposal(ctx, res.ProposalID, request.Actor); err != nil {
			return nil, err
		}
		w.mu.RLock()
		finalRevision := w.state.Revision
		finalPlan := copyPlan(w.state.Plan)
		w.mu.RUnlock()
		return map[string]any{
			"revision":        finalRevision,
			"proposal":        res.ProposalID,
			"status":          "approved",
			"privileged_only": request.PrivilegedOnly,
			"taxonomy_diffs":  res.TaxonomyDiffs,
			"plan":            finalPlan,
		}, nil
	}
	var userAccess []userServiceAccess
	if request.DeviceClass != nil {
		if request.UserService != nil || request.MigrateUserServices || request.Reconcile || request.RestoreReauthenticated {
			return nil, errors.New("a device class change must be reviewed separately")
		}
		shared, err := parseDeviceClassRequest(request.DeviceClass.DeviceClass, request.DeviceClass.ExcludeUserGrants)
		if err != nil {
			return nil, err
		}
		w.mu.RLock()
		if w.state.Blocked != "" || w.state.Pending != "" {
			w.mu.RUnlock()
			return nil, errors.New("restore workflow before changing device class")
		}
		if w.state.WritesPaused || w.state.Degraded != "" {
			w.mu.RUnlock()
			return nil, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
		}
		r, ok := w.state.Receipts[request.DeviceClass.ID]
		if !ok || r.Workload || !w.classChangeCandidate(request.DeviceClass.ID, shared, nodes) || shared == r.excludesUserGrants() {
			w.mu.RUnlock()
			return nil, errors.New("requires an active human device and a changed device class")
		}
		if !shared && r.Taxonomy != nil && r.Taxonomy.AssetType == "server" {
			w.mu.RUnlock()
			return nil, errors.New("server devices must be reclassified through a reviewed taxonomy proposal")
		}
		if !shared && r.Taxonomy != nil && r.Taxonomy.AssetType == "shared-device" && len(w.state.DynamicRules) > 0 {
			w.mu.RUnlock()
			return nil, errors.New("reclassifying a shared device to personal while dynamic rules exist requires a reviewed taxonomy proposal")
		}
		revision := w.state.Revision
		blocked := w.state.Blocked
		currentPlan := copyPlan(w.state.Plan)
		projectedPlan := copyPlan(w.state.Plan)
		if len(w.state.UserAccess) > 0 {
			nextRecs := maps.Clone(w.state.Receipts)
			r.ExcludeUserGrants = shared
			if shared {
				r.DeviceClass = "shared"
			} else {
				r.DeviceClass = ""
			}
			nextRecs[request.DeviceClass.ID] = r
			sim := w.cloneWithReceipts(nextRecs)
			projectedPlan = compileUserServices(projectedPlan, w.state.UserAccess, nodes, sim)
		}
		w.mu.RUnlock()
		inventory := inventoryDigest(nodes)
		if !apply {
			addedEdges, removedEdges := diffPlanEdges(currentPlan, projectedPlan)
			nextClass := "personal"
			if shared {
				nextClass = "shared"
			}
			return map[string]any{
				"revision":            revision,
				"inventory":           inventory,
				"device_id":           request.DeviceClass.ID,
				"device_class":        nextClass,
				"exclude_user_grants": shared,
				"plan":                projectedPlan,
				"added_edges":         addedEdges,
				"removed_edges":       removedEdges,
				"blocked":             blocked,
				"apply":               false,
			}, nil
		}
		if request.Revision != revision || request.Inventory != inventory {
			return nil, errors.New("operator request inventory or revision changed; review again")
		}
		if err := a.setDeviceClass(ctx, request.DeviceClass.ID, shared, request.Revision, request.Inventory, request.Actor); err != nil {
			return nil, err
		}
		w.mu.RLock()
		finalRevision := w.state.Revision
		finalPlan := copyPlan(w.state.Plan)
		finalClass := w.state.Receipts[request.DeviceClass.ID].effectiveDeviceClass()
		finalExcluded := w.state.Receipts[request.DeviceClass.ID].excludesUserGrants()
		w.mu.RUnlock()
		return map[string]any{
			"revision":            finalRevision,
			"status":              "updated",
			"device_id":           request.DeviceClass.ID,
			"device_class":        finalClass,
			"exclude_user_grants": finalExcluded,
			"plan":                finalPlan,
		}, nil
	}
	w.mu.RLock()
	if request.UserService != nil {
		if request.MigrateUserServices || request.Reconcile || request.RestoreReauthenticated {
			w.mu.RUnlock()
			return nil, errors.New("a user service change must be reviewed separately")
		}
		if w.state.Blocked != "" || w.state.Pending != "" {
			w.mu.RUnlock()
			return nil, errors.New("restore workflow before changing user permissions")
		}
		if w.state.WritesPaused {
			w.mu.RUnlock()
			return nil, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
		}
		request.Plan, userAccess, err = w.withUserService(nodes, w.state.UserAccess, *request.UserService)
		if err != nil {
			w.mu.RUnlock()
			return nil, err
		}
	}
	if request.MigrateUserServices {
		if w.state.Blocked != "" || w.state.Pending != "" {
			w.mu.RUnlock()
			return nil, errors.New("restore workflow before migrating user permissions")
		}
		if w.state.WritesPaused {
			w.mu.RUnlock()
			return nil, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
		}
		userAccess = w.effectiveUserAccess(nodes)
		if err = validateUserAccessAgainstServices(userAccess, w.state.Services); err != nil {
			w.mu.RUnlock()
			return nil, err
		}
		request.Plan = compileUserServices(w.state.Plan, userAccess, nodes, w)
	}
	if userAccess == nil && len(w.state.UserAccess) > 0 {
		request.Plan = compileUserServices(request.Plan, w.state.UserAccess, nodes, w)
	}
	validationNodes := nodes
	if request.RestoreReauthenticated {
		validationNodes, _ = w.reauthProjection(request.Plan, nodes)
	}
	if (request.UserService != nil || request.MigrateUserServices) && len(w.state.Quarantined) > 0 {
		if err = canonicalizePlan(&request.Plan); err != nil {
			w.mu.RUnlock()
			return nil, err
		}
		effectiveCandidate := copyPlan(request.Plan)
		for qid := range w.state.Quarantined {
			effectiveCandidate = withoutDevice(effectiveCandidate, qid)
		}
		if err = validatePlan(&effectiveCandidate, validationNodes, w); err != nil {
			w.mu.RUnlock()
			return nil, err
		}
	} else if err = validatePlan(&request.Plan, validationNodes, w); err != nil {
		w.mu.RUnlock()
		return nil, err
	}
	revision := w.state.Revision
	blocked := w.state.Blocked
	currentPlan := copyPlan(w.state.Plan)
	w.mu.RUnlock()
	inventory := inventoryDigest(nodes)
	if !apply {
		addedEdges, removedEdges := diffPlanEdges(currentPlan, request.Plan)
		return map[string]any{
			"revision":      revision,
			"inventory":     inventory,
			"plan":          request.Plan,
			"user_access":   userAccess,
			"added_edges":   addedEdges,
			"removed_edges": removedEdges,
			"blocked":       blocked,
			"apply":         false,
		}, nil
	}
	if request.Revision != revision || request.Inventory != inventory {
		return nil, errors.New("operator request inventory or revision changed; review again")
	}
	if request.RestoreReauthenticated {
		nodes, err = a.restoreReauthenticated(ctx, request.Plan, nodes, request.Actor)
		if err != nil {
			return nil, err
		}
		inventory = inventoryDigest(nodes)
	}
	if request.Reconcile {
		w.mu.RLock()
		bootstrap := len(w.state.Receipts) == 0 && len(w.state.Plan.Devices) == 0 && len(w.state.Plan.Grants) == 0
		if !bootstrap {
			if w.state.Blocked == "" && w.state.Pending == "" {
				w.mu.RUnlock()
				return nil, errors.New("operator reconciliation requires a blocked approval workflow")
			}
			if !w.state.DenialVerified || w.state.Pending != "" || len(w.state.Plan.Devices) != 0 || len(w.state.Plan.Grants) != 0 {
				w.mu.RUnlock()
				return nil, errors.New("operator recovery requires verified deny-all and an empty current plan")
			}
		}
		w.mu.RUnlock()
		if err = a.reconcileWorkflow(ctx, true, request.Actor); err != nil {
			return nil, err
		}
	}
	w.mu.Lock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		w.mu.Unlock()
		return nil, errors.New("workflow is blocked; explicit reconciliation is required")
	}
	if w.state.WritesPaused {
		w.mu.Unlock()
		return nil, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	if len(w.state.Proposals) >= 128 {
		w.mu.Unlock()
		return nil, errors.New("pending proposal limit reached")
	}
	id := randomToken()
	w.state.Proposals = append(w.state.Proposals, accessProposal{ID: id, Revision: w.state.Revision, Inventory: inventory, Plan: request.Plan, UserAccess: userAccess, Comment: request.Comment, Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339), Actor: request.Actor})
	w.record(request.Actor, "proposed", id)
	if err = w.store.write(w.state); err != nil {
		w.mu.Unlock()
		return nil, err
	}
	w.mu.Unlock()
	if err = a.applyProposal(ctx, id, request.Actor); err != nil {
		return nil, err
	}
	w.mu.RLock()
	finalRevision := w.state.Revision
	finalPlan := copyPlan(w.state.Plan)
	w.mu.RUnlock()
	return map[string]any{"revision": finalRevision, "proposal": id, "status": "approved", "plan": finalPlan}, nil
}
