package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// deviceTaxonomy stores policy-authoritative, fingerprint-bound classification
// on a deviceReceipt inside the approval ledger. Missing or "unknown" values
// never satisfy any dynamic group predicate.
type deviceTaxonomy struct {
	AssetType   string   `json:"asset_type"`
	AssetRole   string   `json:"asset_role"`
	Hosting     string   `json:"hosting"`
	Country     string   `json:"country"`
	Environment string   `json:"environment,omitempty"`
	Projects    []string `json:"projects,omitempty"`
	VerifiedAt  string   `json:"verified_at,omitempty"`
	VerifiedBy  string   `json:"verified_by,omitempty"`
}

// taxonomyChange proposes an authoritative classification or explicit
// privileged-access change for a single receipt-pinned device.
type taxonomyChange struct {
	DeviceID           string          `json:"device_id"`
	Fingerprint        string          `json:"fingerprint,omitempty"`
	Taxonomy           *deviceTaxonomy `json:"taxonomy,omitempty"`
	PrivilegedApproved *bool           `json:"privileged_approved,omitempty"`
}

// taxonomyDiffEntry describes one device's classification or privileged status
// delta in a pending proposal preview.
type taxonomyDiffEntry struct {
	DeviceID         string          `json:"device_id"`
	Before           *deviceTaxonomy `json:"before,omitempty"`
	After            *deviceTaxonomy `json:"after,omitempty"`
	BeforeClass      string          `json:"before_class,omitempty"`
	AfterClass       string          `json:"after_class,omitempty"`
	BeforePrivileged bool            `json:"before_privileged"`
	AfterPrivileged  bool            `json:"after_privileged"`
}

func cloneTaxonomy(t *deviceTaxonomy) *deviceTaxonomy {
	if t == nil {
		return nil
	}
	cp := *t
	if len(t.Projects) > 0 {
		cp.Projects = append([]string(nil), t.Projects...)
	} else {
		cp.Projects = nil
	}
	return &cp
}

func cloneTaxonomyChanges(changes []taxonomyChange) []taxonomyChange {
	if len(changes) == 0 {
		return nil
	}
	out := make([]taxonomyChange, len(changes))
	for i, c := range changes {
		out[i] = taxonomyChange{
			DeviceID:    c.DeviceID,
			Fingerprint: c.Fingerprint,
			Taxonomy:    cloneTaxonomy(c.Taxonomy),
		}
		if c.PrivilegedApproved != nil {
			v := *c.PrivilegedApproved
			out[i].PrivilegedApproved = &v
		}
	}
	return out
}

// projectProposalsForView redacts receipt fingerprints from TaxonomyChanges
// before returning workflow proposals over the admin HTTP API.
func projectProposalsForView(proposals []accessProposal) []accessProposal {
	out := make([]accessProposal, len(proposals))
	for i, p := range proposals {
		out[i] = p
		if len(p.TaxonomyChanges) > 0 {
			changes := cloneTaxonomyChanges(p.TaxonomyChanges)
			for j := range changes {
				changes[j].Fingerprint = ""
			}
			out[i].TaxonomyChanges = changes
		}
	}
	return out
}

func normalizeTaxonomy(t deviceTaxonomy) deviceTaxonomy {
	t.AssetType = strings.TrimSpace(strings.ToLower(t.AssetType))
	t.AssetRole = strings.TrimSpace(strings.ToLower(t.AssetRole))
	t.Hosting = strings.TrimSpace(strings.ToLower(t.Hosting))
	t.Country = strings.TrimSpace(strings.ToLower(t.Country))
	t.Environment = strings.TrimSpace(strings.ToLower(t.Environment))
	if t.Environment == "unknown" {
		t.Environment = ""
	}
	if len(t.Projects) > 0 {
		cleaned := make([]string, 0, len(t.Projects))
		for _, p := range t.Projects {
			p = strings.TrimSpace(strings.ToLower(p))
			if p == "" || p == "unknown" {
				continue
			}
			cleaned = append(cleaned, p)
		}
		slices.Sort(cleaned)
		cleaned = slices.Compact(cleaned)
		if len(cleaned) > 0 {
			t.Projects = cleaned
		} else {
			t.Projects = nil
		}
	} else {
		t.Projects = nil
	}
	t.VerifiedAt = strings.TrimSpace(t.VerifiedAt)
	t.VerifiedBy = strings.TrimSpace(t.VerifiedBy)
	return t
}

func validateTaxonomyFields(t *deviceTaxonomy) error {
	if t == nil {
		return nil
	}
	switch t.AssetType {
	case "unknown", "server", "personal-device", "shared-device":
	default:
		return errors.New("asset_type must be unknown, server, personal-device, or shared-device")
	}
	for _, field := range []struct {
		name, value string
	}{
		{"asset_role", t.AssetRole},
		{"hosting", t.Hosting},
		{"country", t.Country},
	} {
		if field.value == "" || len(field.value) > 48 || !assetSlug.MatchString(field.value) {
			return fmt.Errorf("invalid %s slug", field.name)
		}
	}
	if t.Environment != "" {
		if t.Environment == "unknown" || len(t.Environment) > 48 || !assetSlug.MatchString(t.Environment) {
			return errors.New("invalid environment slug")
		}
	}
	if len(t.Projects) > 8 {
		return errors.New("at most 8 project labels are supported per device")
	}
	seen := make(map[string]bool, len(t.Projects))
	for _, p := range t.Projects {
		if p == "" || p == "unknown" || len(p) > 48 || !assetSlug.MatchString(p) || seen[p] {
			return errors.New("invalid or duplicate project slug")
		}
		seen[p] = true
	}
	if t.VerifiedAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, t.VerifiedAt); err != nil {
			return errors.New("invalid taxonomy verified_at timestamp")
		}
	}
	if len(t.VerifiedBy) > 256 || strings.ContainsAny(t.VerifiedBy, "\x00\r\n") {
		return errors.New("invalid taxonomy verified_by actor")
	}
	return nil
}

// validateReceiptTaxonomy enforces strict consistency between authoritative
// taxonomy, workload status, device class, and explicit privileged opt-in.
func validateReceiptTaxonomy(r deviceReceipt) error {
	if r.PrivilegedApproved && (r.Workload || r.excludesUserGrants()) {
		return errors.New("shared or workload devices cannot hold personal privileged access authorization")
	}
	if r.Taxonomy == nil {
		return nil
	}
	if err := validateTaxonomyFields(r.Taxonomy); err != nil {
		return err
	}
	if r.Workload {
		if r.Taxonomy.AssetType != "server" && r.Taxonomy.AssetType != "unknown" {
			return errors.New("workload device asset_type must be server or unknown")
		}
		return nil
	}
	if r.excludesUserGrants() && r.Taxonomy.AssetType == "personal-device" {
		return errors.New("shared device cannot have asset_type personal-device")
	}
	if (r.Taxonomy.AssetType == "shared-device" || r.Taxonomy.AssetType == "server") && !r.excludesUserGrants() {
		return errors.New("shared-device or server asset_type must exclude personal user grants")
	}
	if r.PrivilegedApproved && r.Taxonomy.AssetType != "personal-device" {
		return errors.New("privileged access authorization requires asset_type personal-device")
	}
	return nil
}

func taxonomyCoreEqual(a, b *deviceTaxonomy) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.AssetType == b.AssetType &&
		a.AssetRole == b.AssetRole &&
		a.Hosting == b.Hosting &&
		a.Country == b.Country &&
		a.Environment == b.Environment &&
		slices.Equal(a.Projects, b.Projects)
}

func (t *deviceTaxonomy) assetLabels() AssetLabels {
	if t == nil {
		return AssetLabels{}
	}
	return AssetLabels{
		AssetType: t.AssetType,
		AssetRole: t.AssetRole,
		Location:  t.Hosting,
		Country:   t.Country,
	}
}

func (a AssetLabels) empty() bool {
	return a.AssetType == "" && a.AssetRole == "" && a.Location == "" && a.Country == ""
}

// applyLedgerTaxonomy projects fingerprint-verified ledger taxonomy onto the
// admin snapshot, preferring ledger authority over descriptive file labels and
// flagging drift when both exist and disagree.
func applyLedgerTaxonomy(receipts map[string]deviceReceipt, source []approvalNode, out []node) {
	if len(source) != len(out) {
		return
	}
	for i, n := range source {
		if out[i].ID != n.ID {
			continue
		}
		fileLabels := out[i].AssetLabels
		if !fileLabels.empty() {
			out[i].TaxonomySource = "inventory-file"
		}
		r, ok := receipts[n.ID]
		if !ok || n.MachineKey == "" || r.Fingerprint != nodeFingerprint(n) || r.Taxonomy == nil {
			continue
		}
		ledgerLabels := r.Taxonomy.assetLabels()
		if !fileLabels.empty() && fileLabels != ledgerLabels {
			out[i].TaxonomyDrift = true
		}
		out[i].AssetLabels = ledgerLabels
		out[i].Environment = r.Taxonomy.Environment
		if len(r.Taxonomy.Projects) > 0 {
			out[i].Projects = append([]string(nil), r.Taxonomy.Projects...)
		} else {
			out[i].Projects = nil
		}
		out[i].TaxonomySource = "ledger"
	}
}

// applyTaxonomyChangeToReceipt computes the next receipt for a single
// taxonomy/privileged change without mutating the caller's map.
func applyTaxonomyChangeToReceipt(r deviceReceipt, change taxonomyChange, who, nowRFC string) (deviceReceipt, error) {
	if change.DeviceID != r.ID || change.Fingerprint != r.Fingerprint {
		return deviceReceipt{}, errors.New("taxonomy change does not match device receipt identity")
	}
	if change.Taxonomy == nil && change.PrivilegedApproved == nil {
		return deviceReceipt{}, errors.New("taxonomy change must specify taxonomy or privileged_approved")
	}
	next := r
	next.Taxonomy = cloneTaxonomy(r.Taxonomy)
	if change.Taxonomy != nil {
		norm := normalizeTaxonomy(*change.Taxonomy)
		if err := validateTaxonomyFields(&norm); err != nil {
			return deviceReceipt{}, err
		}
		if next.Workload {
			if norm.AssetType != "server" && norm.AssetType != "unknown" {
				return deviceReceipt{}, errors.New("workload device asset_type must be server or unknown")
			}
		} else {
			switch norm.AssetType {
			case "shared-device", "server":
				next.DeviceClass = "shared"
				next.ExcludeUserGrants = true
				next.PrivilegedApproved = false
			case "personal-device":
				if next.TransferApproval != "" {
					return deviceReceipt{}, errors.New("transferred shared device cannot be reclassified as personal-device")
				}
				next.DeviceClass = ""
				next.ExcludeUserGrants = false
			case "unknown":
				// Unknown classification never promotes a shared device to personal
				// and strips privileged opt-in until explicitly classified.
				next.PrivilegedApproved = false
			}
		}
		norm.VerifiedAt = nowRFC
		norm.VerifiedBy = who
		next.Taxonomy = &norm
	}
	if change.PrivilegedApproved != nil {
		want := *change.PrivilegedApproved
		if want {
			if next.Workload || next.excludesUserGrants() {
				return deviceReceipt{}, errors.New("only approved personal devices can be granted privileged access authorization")
			}
			if next.Taxonomy == nil || next.Taxonomy.AssetType != "personal-device" {
				return deviceReceipt{}, errors.New("classify device as personal-device before granting privileged access authorization")
			}
		}
		next.PrivilegedApproved = want
	}
	if err := validateReceiptTaxonomy(next); err != nil {
		return deviceReceipt{}, err
	}
	return next, nil
}

func validateTaxonomyChanges(changes []taxonomyChange, privilegedOnly bool) error {
	return validateTaxonomyChangesWithMode(changes, privilegedOnly, false)
}

func validateTaxonomyChangesWithMode(changes []taxonomyChange, privilegedOnly, isRollback bool) error {
	if len(changes) == 0 {
		return nil
	}
	maxChanges := 64
	if isRollback {
		maxChanges = 512
	}
	if len(changes) > maxChanges {
		return fmt.Errorf("at most %d taxonomy changes are supported per proposal", maxChanges)
	}
	seen := make(map[string]bool, len(changes))
	hasElevation := false
	for _, c := range changes {
		if !idPattern.MatchString(c.DeviceID) || !sha256Hex.MatchString(c.Fingerprint) || seen[c.DeviceID] {
			return errors.New("invalid or duplicate device taxonomy change")
		}
		seen[c.DeviceID] = true
		if c.Taxonomy == nil && c.PrivilegedApproved == nil {
			return errors.New("taxonomy change requires taxonomy or privileged_approved")
		}
		if c.Taxonomy != nil {
			norm := normalizeTaxonomy(*c.Taxonomy)
			if err := validateTaxonomyFields(&norm); err != nil {
				return err
			}
		}
		if c.PrivilegedApproved != nil && *c.PrivilegedApproved {
			hasElevation = true
		}
		if !isRollback && privilegedOnly && c.Taxonomy != nil {
			return errors.New("privileged access authorization must be reviewed separately from taxonomy changes")
		}
	}
	if !isRollback && hasElevation && !privilegedOnly {
		return errors.New("granting privileged access authorization must be reviewed in a separate privileged proposal")
	}
	if !isRollback && privilegedOnly && len(changes) > 16 {
		return errors.New("at most 16 devices may be changed in one privileged access proposal")
	}
	return nil
}

func (w *workflow) taxonomyProposalDiffs(changes []taxonomyChange) []taxonomyDiffEntry {
	if len(changes) == 0 {
		return nil
	}
	out := make([]taxonomyDiffEntry, 0, len(changes))
	for _, c := range changes {
		r, ok := w.state.Receipts[c.DeviceID]
		if !ok {
			continue
		}
		next, err := applyTaxonomyChangeToReceipt(r, c, "", "")
		if err != nil {
			continue
		}
		out = append(out, taxonomyDiffEntry{
			DeviceID:         c.DeviceID,
			Before:           cloneTaxonomy(r.Taxonomy),
			After:            cloneTaxonomy(next.Taxonomy),
			BeforeClass:      r.effectiveDeviceClass(),
			AfterClass:       next.effectiveDeviceClass(),
			BeforePrivileged: r.PrivilegedApproved,
			AfterPrivileged:  next.PrivilegedApproved,
		})
	}
	return out
}

func (w *workflow) simulateTaxonomyChanges(changes []taxonomyChange, basePlan accessPlan, nodes []approvalNode, who, nowRFC string) (accessPlan, map[string]deviceReceipt, error) {
	nextReceipts := maps.Clone(w.state.Receipts)
	changed := false
	for _, c := range changes {
		r, ok := nextReceipts[c.DeviceID]
		if !ok {
			return accessPlan{}, nil, fmt.Errorf("device %s has no approval receipt", c.DeviceID)
		}
		if r.Fingerprint != c.Fingerprint {
			return accessPlan{}, nil, fmt.Errorf("device %s receipt identity changed; refresh and retry", c.DeviceID)
		}
		// Active approved devices may be reclassified freely (subject to
		// workload/transfer invariants). Parked human receipts may only be
		// classified as unknown/shared/server (never promoted to personal or privileged).
		active := slices.Contains(w.state.Plan.Devices, c.DeviceID)
		if !active {
			if c.PrivilegedApproved != nil && *c.PrivilegedApproved {
				return accessPlan{}, nil, fmt.Errorf("device %s must be approved before granting privileged access", c.DeviceID)
			}
			if c.Taxonomy != nil && c.Taxonomy.AssetType == "personal-device" && r.excludesUserGrants() {
				return accessPlan{}, nil, fmt.Errorf("parked shared device %s cannot be promoted to personal-device", c.DeviceID)
			}
		}
		if _, quarantined := w.state.Quarantined[c.DeviceID]; quarantined {
			if c.Taxonomy != nil {
				return accessPlan{}, nil, fmt.Errorf("quarantined device %s cannot be reclassified until reconciled", c.DeviceID)
			}
			if c.PrivilegedApproved != nil && *c.PrivilegedApproved {
				return accessPlan{}, nil, fmt.Errorf("quarantined device %s cannot be granted privileged access", c.DeviceID)
			}
		}
		next, err := applyTaxonomyChangeToReceipt(r, c, who, nowRFC)
		if err != nil {
			return accessPlan{}, nil, fmt.Errorf("device %s: %w", c.DeviceID, err)
		}
		if !taxonomyCoreEqual(r.Taxonomy, next.Taxonomy) || r.effectiveDeviceClass() != next.effectiveDeviceClass() || r.PrivilegedApproved != next.PrivilegedApproved {
			changed = true
		}
		nextReceipts[c.DeviceID] = next
	}
	if !changed {
		return accessPlan{}, nil, errors.New("no classification or privileged access changes detected")
	}
	nextPlan := copyPlan(basePlan)
	if len(w.state.UserAccess) > 0 {
		sim := w.cloneWithReceipts(nextReceipts)
		nextPlan = compileUserServices(nextPlan, w.state.UserAccess, nodes, sim)
	}
	return nextPlan, nextReceipts, nil
}

type taxonomyProposalResult struct {
	ProposalID       string              `json:"proposal_id"`
	TaxonomyDiffs    []taxonomyDiffEntry `json:"taxonomy_diffs"`
	AddedEdges       []planEdge          `json:"added_edges"`
	RemovedEdges     []planEdge          `json:"removed_edges"`
	ProjectedSSH     []sshAccessStatus   `json:"projected_ssh"`
	PrivilegedOnly   bool                `json:"privileged_only,omitempty"`
	PrivilegedImpact bool                `json:"privileged_impact,omitempty"`
}

func (a *app) proposeTaxonomyChanges(ctx context.Context, rawChanges []taxonomyChange, privilegedOnly bool, revision uint64, inventory, comment, who string) (taxonomyProposalResult, error) {
	w := a.workflow
	if len(comment) > 512 {
		return taxonomyProposalResult{}, errors.New("comment exceeds 512 characters")
	}
	if len(rawChanges) == 0 {
		return taxonomyProposalResult{}, errors.New("at least one device change is required")
	}
	w.mu.RLock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		w.mu.RUnlock()
		return taxonomyProposalResult{}, errors.New("workflow is blocked; reconcile first")
	}
	if w.state.WritesPaused {
		w.mu.RUnlock()
		return taxonomyProposalResult{}, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	w.mu.RUnlock()

	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return taxonomyProposalResult{}, err
	}
	if err = a.policyGuard(ctx); err != nil {
		return taxonomyProposalResult{}, err
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		return taxonomyProposalResult{}, errors.New("workflow is blocked; reconcile first")
	}
	if w.state.WritesPaused {
		return taxonomyProposalResult{}, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	if revision != w.state.Revision || inventory != inventoryDigest(nodes) {
		return taxonomyProposalResult{}, errors.New("inventory or revision changed; refresh before proposing")
	}
	if err = checkTagIntegrity(nodes, w.state.Receipts); err != nil {
		return taxonomyProposalResult{}, err
	}

	resolved := make([]taxonomyChange, len(rawChanges))
	for i, c := range rawChanges {
		if !idPattern.MatchString(c.DeviceID) {
			return taxonomyProposalResult{}, errors.New("invalid device ID")
		}
		r, ok := w.state.Receipts[c.DeviceID]
		if !ok {
			return taxonomyProposalResult{}, fmt.Errorf("device %s has no approval receipt", c.DeviceID)
		}
		// Resolve receipt fingerprint on the server when omitted by browser UI;
		// reject explicit mismatch when provided by operator tooling.
		fp := c.Fingerprint
		if fp == "" {
			fp = r.Fingerprint
		} else if fp != r.Fingerprint {
			return taxonomyProposalResult{}, fmt.Errorf("device %s fingerprint does not match current receipt", c.DeviceID)
		}
		resolved[i] = taxonomyChange{
			DeviceID:    c.DeviceID,
			Fingerprint: fp,
		}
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
	if err = validateTaxonomyChanges(resolved, privilegedOnly); err != nil {
		return taxonomyProposalResult{}, err
	}
	nextPlan, nextReceipts, err := w.simulateTaxonomyChanges(resolved, w.state.Plan, nodes, who, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return taxonomyProposalResult{}, err
	}

	sim := w.cloneWithReceipts(nextReceipts)
	if len(w.state.Quarantined) > 0 {
		if err = canonicalizePlan(&nextPlan); err != nil {
			return taxonomyProposalResult{}, err
		}
		effectiveCandidate := copyPlan(nextPlan)
		for qid := range w.state.Quarantined {
			effectiveCandidate = withoutDevice(effectiveCandidate, qid)
		}
		if err = validatePlan(&effectiveCandidate, nodes, sim); err != nil {
			return taxonomyProposalResult{}, err
		}
	} else if err = validatePlan(&nextPlan, nodes, sim); err != nil {
		return taxonomyProposalResult{}, err
	}

	candidate, err := cloneWorkflowState(w.state)
	if err != nil {
		return taxonomyProposalResult{}, errors.New("taxonomy proposal unavailable")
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
		return taxonomyProposalResult{}, errors.New("pending proposal limit reached")
	}

	comment = strings.TrimSpace(comment)
	if comment == "" {
		if privilegedOnly {
			if len(resolved) == 1 && resolved[0].PrivilegedApproved != nil {
				if *resolved[0].PrivilegedApproved {
					comment = fmt.Sprintf("Grant privileged access authorization to device #%s", resolved[0].DeviceID)
				} else {
					comment = fmt.Sprintf("Revoke privileged access authorization from device #%s", resolved[0].DeviceID)
				}
			} else {
				comment = fmt.Sprintf("Update privileged access authorization (%d devices)", len(resolved))
			}
		} else if len(resolved) == 1 {
			comment = fmt.Sprintf("Update classification for device #%s", resolved[0].DeviceID)
		} else {
			comment = fmt.Sprintf("Update classification for %d devices", len(resolved))
		}
	}

	id := randomToken()
	dynPol := w.activeDynamicPolicy()
	beforeDyn := w.compileDynamicPolicy(w.effectiveBaselinePlan(), w.state.Receipts, dynPol)
	afterEffective := copyPlan(nextPlan)
	for qid := range w.state.Quarantined {
		afterEffective = withoutDevice(afterEffective, qid)
	}
	afterDyn := sim.compileDynamicPolicy(afterEffective, nextReceipts, dynPol)
	privImpact := privilegedEdgesExpanded(beforeDyn.PrivilegedEdges, afterDyn.PrivilegedEdges) ||
		sshStatusesExpanded(beforeDyn.SSHStatuses, afterDyn.SSHStatuses)
	if privImpact && !privilegedOnly && len(resolved) > 1 {
		return taxonomyProposalResult{}, errors.New("classification changes that expand privileged dynamic access or SSH must be reviewed one device at a time")
	}
	addedEdges, removedEdges := diffAllEdges(w.state.Plan, beforeDyn.Edges, nextPlan, afterDyn.Edges)
	projectedSSH := mergeSSHStatuses(sim.sshAccessProjected(nextPlan, nodes), afterDyn.SSHStatuses)
	taxDiffs := w.taxonomyProposalDiffs(resolved)

	candidate.Proposals = append(candidate.Proposals, accessProposal{
		ID:               id,
		Revision:         candidate.Revision,
		Inventory:        inventory,
		Plan:             nextPlan,
		TaxonomyChanges:  resolved,
		PrivilegedOnly:   privilegedOnly,
		PrivilegedImpact: privImpact,
		Comment:          comment,
		Status:           "pending",
		CreatedAt:        time.Now().UTC().Format(time.RFC3339),
		Actor:            who,
	})
	action := "taxonomy proposed"
	if privilegedOnly {
		action = "privileged access proposed"
	} else if privImpact {
		action = "privileged taxonomy proposed"
	}
	recordWorkflowAudit(&candidate, who, action, id)
	if err = pruneProposalsForLedgerBudget(&candidate, maxResponse-4096); err != nil {
		return taxonomyProposalResult{}, errors.New("taxonomy proposal exceeds approval ledger capacity")
	}
	if err = w.store.write(candidate); err != nil {
		return taxonomyProposalResult{}, err
	}
	w.state = candidate
	return taxonomyProposalResult{
		ProposalID:       id,
		TaxonomyDiffs:    taxDiffs,
		AddedEdges:       addedEdges,
		RemovedEdges:     removedEdges,
		ProjectedSSH:     projectedSSH,
		PrivilegedOnly:   privilegedOnly,
		PrivilegedImpact: privImpact,
	}, nil
}
