package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

func googleSubject(providerID string) string {
	for _, prefix := range []string{"https://accounts.google.com/", "accounts.google.com/"} {
		if subject, ok := strings.CutPrefix(providerID, prefix); ok && googleMemberSubject.MatchString(subject) {
			return subject
		}
	}
	return ""
}

// Company approval is tied to the signed Google subject used for the request,
// not an email selector that a different account could later claim.
func (w *workflow) approvedRequestForIdentity(email, providerID string) *companyRequest {
	subject := googleSubject(providerID)
	if subject == "" {
		return nil
	}
	var latest *companyRequest
	for i := range w.state.Requests {
		r := &w.state.Requests[i]
		if r.Subject != subject || (r.Status != "approved" && r.Status != "revoked" && r.Status != "rejected") {
			continue
		}
		reviewed, _ := time.Parse(time.RFC3339Nano, r.ReviewedAt)
		if latest != nil {
			prev, _ := time.Parse(time.RFC3339Nano, latest.ReviewedAt)
			if reviewed.Before(prev) || (reviewed.Equal(prev) && latest.Status != "approved") {
				continue
			}
		}
		latest = r
	}
	if latest != nil && latest.Status == "approved" && latest.Email == email {
		return latest
	}
	return nil
}

func copyPlan(p accessPlan) accessPlan {
	result := accessPlan{Devices: append([]string{}, p.Devices...), Teams: make([]accessTeam, len(p.Teams)), Grants: make([]accessGrant, len(p.Grants))}
	for i, team := range p.Teams {
		result.Teams[i] = accessTeam{Name: team.Name, Devices: append([]string{}, team.Devices...)}
	}
	for i, grant := range p.Grants {
		result.Grants[i] = accessGrant{Team: grant.Team, Destinations: append([]string{}, grant.Destinations...), Ports: append([]string{}, grant.Ports...)}
	}
	if len(p.DeviceGrants) > 0 {
		result.DeviceGrants = cloneDeviceGrants(p.DeviceGrants)
	}
	if len(p.Transport) > 0 {
		result.Transport = make([]transportGrant, len(p.Transport))
		for i, grant := range p.Transport {
			result.Transport[i] = transportGrant{Kind: grant.Kind, Sources: append([]string{}, grant.Sources...), Destination: grant.Destination}
		}
	}
	return result
}

func addCompanyService(plan *accessPlan, request companyRequest, deviceID string) error {
	if request.AutoAccess == nil {
		return nil
	}
	access := request.AutoAccess
	if !slices.Contains(plan.Devices, access.DestinationID) {
		return errors.New("approved service destination is unavailable")
	}
	team := "company-" + digest(request.ID)[:24]
	teamIndex := -1
	for i := range plan.Teams {
		if plan.Teams[i].Name == team {
			teamIndex = i
			break
		}
	}
	if teamIndex < 0 {
		plan.Teams = append(plan.Teams, accessTeam{Name: team, Devices: []string{deviceID}})
	} else if !slices.Contains(plan.Teams[teamIndex].Devices, deviceID) {
		plan.Teams[teamIndex].Devices = append(plan.Teams[teamIndex].Devices, deviceID)
	}
	for _, grant := range plan.Grants {
		if grant.Team != team {
			continue
		}
		if len(grant.Destinations) != 1 || grant.Destinations[0] != access.DestinationID || len(grant.Ports) != 1 || grant.Ports[0] != access.Port {
			return errors.New("automatic service grant differs from the approved company request")
		}
		return nil
	}
	plan.Grants = append(plan.Grants, accessGrant{Team: team, Destinations: []string{access.DestinationID}, Ports: []string{access.Port}})
	return nil
}

// Called under workflow.opMu only after normal policy/inventory reconciliation.
// Each addition uses the same exact-node proposal, receipt, tag and read-back
// transaction as an administrator's manual device approval.
func (a *app) admitApprovedCompanyDevices(ctx context.Context) error {
	w := a.workflow
	w.mu.RLock()
	if w.state.Blocked != "" || w.state.Pending != "" || w.state.WritesPaused {
		w.mu.RUnlock()
		return nil
	}
	w.mu.RUnlock()
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return err
	}
	slices.SortFunc(nodes, func(a, b approvalNode) int { return strings.Compare(a.ID, b.ID) })
	w.mu.RLock()
	plan := copyPlan(w.state.Plan)
	before := digest(plan)
	newDevices := 0
	for _, node := range nodes {
		if ok, _ := w.eligible(node); !ok {
			continue
		}
		if receipt, prior := w.state.Receipts[node.ID]; prior {
			if slices.Contains(plan.Devices, node.ID) {
				if !receipt.excludesUserGrants() {
					if request := w.approvedRequestForIdentity(receipt.Original.Email, receipt.ProviderID); request != nil {
						if request.AutoAccess == nil || !isPrivilegedService(w.state.Services, request.AutoAccess.DestinationID, request.AutoAccess.Port) {
							if err := addCompanyService(&plan, *request, node.ID); err != nil {
								w.mu.RUnlock()
								return err
							}
						}
					}
				}
				continue
			}
			if newDevices == 16 || receipt.Workload || receipt.excludesUserGrants() || receipt.Fingerprint != nodeFingerprint(node) {
				continue
			}
			if w.state.CompanyReapprovalEligible[node.ID] != nodeFingerprint(node) {
				continue
			}
			if fingerprint, excluded := w.state.AutoExcluded[node.ID]; excluded && fingerprint == nodeFingerprint(node) {
				continue
			}
			request := w.approvedRequestForIdentity(receipt.Original.Email, receipt.ProviderID)
			if request == nil {
				continue
			}
			plan.Devices = append(plan.Devices, node.ID)
			if request.AutoAccess == nil || !isPrivilegedService(w.state.Services, request.AutoAccess.DestinationID, request.AutoAccess.Port) {
				if err := addCompanyService(&plan, *request, node.ID); err != nil {
					w.mu.RUnlock()
					return err
				}
			}
			newDevices++
			continue
		}
		if newDevices == 16 || slices.Contains(plan.Devices, node.ID) {
			continue
		}
		if fingerprint, excluded := w.state.AutoExcluded[node.ID]; excluded && fingerprint == nodeFingerprint(node) {
			continue
		}
		request := w.approvedRequestForIdentity(node.UserIdentity.Email, node.UserIdentity.ProviderID)
		if request == nil && !w.canAdmitSSHIdentity(node) {
			continue
		}
		plan.Devices = append(plan.Devices, node.ID)
		if request != nil && (request.AutoAccess == nil || !isPrivilegedService(w.state.Services, request.AutoAccess.DestinationID, request.AutoAccess.Port)) {
			if err := addCompanyService(&plan, *request, node.ID); err != nil {
				w.mu.RUnlock()
				return err
			}
		}
		newDevices++
	}
	if len(w.state.UserAccess) > 0 {
		plan = compileUserServices(plan, w.state.UserAccess, nodes, w)
	}
	if digest(plan) == before {
		w.mu.RUnlock()
		return nil
	}
	hasQuarantined := len(w.state.Quarantined) > 0
	if !hasQuarantined {
		if err := validatePlan(&plan, nodes, w); err != nil {
			w.mu.RUnlock()
			return err
		}
	} else {
		if err := canonicalizePlan(&plan); err != nil {
			w.mu.RUnlock()
			return err
		}
		effectiveCandidate := copyPlan(plan)
		for qid := range w.state.Quarantined {
			effectiveCandidate = withoutDevice(effectiveCandidate, qid)
		}
		if err := validatePlan(&effectiveCandidate, nodes, w); err != nil {
			w.mu.RUnlock()
			return err
		}
	}
	w.mu.RUnlock()
	if hasQuarantined {
		return a.admitCompanyDevicesWithQuarantine(ctx, nodes, plan)
	}
	w.mu.Lock()
	if w.state.Blocked != "" || w.state.Pending != "" || w.state.WritesPaused {
		w.mu.Unlock()
		return nil
	}
	previous, err := json.Marshal(w.state)
	if err != nil {
		w.mu.Unlock()
		return err
	}
	if len(w.state.Proposals) >= 128 {
		pruned := []accessProposal{}
		for _, proposal := range w.state.Proposals {
			if proposal.Status == "pending" {
				pruned = append(pruned, proposal)
			}
		}
		if len(pruned) >= 128 {
			w.mu.Unlock()
			return errors.New("pending proposal limit reached")
		}
		w.state.Proposals = pruned
	}
	id := randomToken()
	w.state.Proposals = append(w.state.Proposals, accessProposal{ID: id, Revision: w.state.Revision, Inventory: inventoryDigest(nodes), Plan: plan, Comment: "Automatic device admission for authorized identities", Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339), Actor: "system:company-approval"})
	w.record("system:company-approval", "proposed", id)
	if err := w.store.write(w.state); err != nil {
		_ = json.Unmarshal(previous, &w.state)
		w.mu.Unlock()
		return err
	}
	w.mu.Unlock()
	if err := a.applyProposal(ctx, id, "system:company-approval"); err != nil {
		w.mu.Lock()
		if w.state.Blocked == "" && w.state.Pending == "" {
			for i := range w.state.Proposals {
				if w.state.Proposals[i].ID == id {
					w.state.Proposals[i].Status = "failed"
					break
				}
			}
			w.record("system:company-approval", "failed", id)
			if persistErr := w.store.write(w.state); persistErr != nil {
				w.mu.Unlock()
				return fmt.Errorf("automatic approval failed and its failure could not be saved: %w", persistErr)
			}
		}
		w.mu.Unlock()
		return err
	}
	return nil
}

// admitCompanyDevicesWithQuarantine updates desired state for newly admitted
// company devices when unrelated devices are currently quarantined, then
// delegates ACL convergence to the declarative reconciler.
func (a *app) admitCompanyDevicesWithQuarantine(ctx context.Context, nodes []approvalNode, desiredPlan accessPlan) error {
	w := a.workflow
	if err := canonicalizePlan(&desiredPlan); err != nil {
		return err
	}
	// Verify live Headscale policy and approval tag integrity before any state
	// or policy mutation so out-of-band tampering always fails closed.
	livePolicy, err := a.currentPolicy(ctx)
	if err != nil {
		a.setDegraded("Headscale policy unavailable: " + err.Error())
		return err
	}
	if _, integrityErr := a.checkLivePolicyIntegrity(livePolicy); integrityErr != nil {
		return a.blockWorkflowWithDetail("Policy changed outside the approval workflow", integrityErr.Error())
	}

	w.mu.Lock()
	if w.state.Blocked != "" || w.state.Pending != "" || w.state.WritesPaused {
		w.mu.Unlock()
		return nil
	}
	if tagErr := checkTagIntegrity(nodes, w.state.Receipts); tagErr != nil {
		w.mu.Unlock()
		return a.blockWorkflowWithDetail("Approval tag integrity violation; access withdrawn", tagErr.Error())
	}
	previous, err := json.Marshal(w.state)
	if err != nil {
		w.mu.Unlock()
		return err
	}
	type tagTarget struct {
		id  string
		tag string
	}
	var toTag []tagTarget
	for _, n := range nodes {
		if !slices.Contains(desiredPlan.Devices, n.ID) {
			continue
		}
		if _, quarantined := w.state.Quarantined[n.ID]; quarantined {
			continue
		}
		if _, ok := w.state.Receipts[n.ID]; !ok {
			if len(w.state.Receipts) >= 512 {
				_ = json.Unmarshal(previous, &w.state)
				w.mu.Unlock()
				return errors.New("approval ledger device limit reached; deliberate archival is required")
			}
			expiry := humanDeadline(n.Expiry)
			tag := "tag:tailgate-" + digest(randomToken())[:32]
			nowRFC := time.Now().UTC().Format(time.RFC3339)
			w.state.Receipts[n.ID] = deviceReceipt{
				ID:          n.ID,
				Fingerprint: nodeFingerprint(n),
				Tag:         tag,
				Original:    n.UserIdentity.user,
				ProviderID:  n.UserIdentity.ProviderID,
				Expiry:      expiry,
				ApprovedAt:  nowRFC,
				Taxonomy: &deviceTaxonomy{
					AssetType:  "personal-device",
					AssetRole:  "unknown",
					Hosting:    "unknown",
					Country:    "unknown",
					VerifiedAt: nowRFC,
					VerifiedBy: "system:company-approval",
				},
			}
		}
		r := w.state.Receipts[n.ID]
		if len(n.Tags) != 1 || n.Tags[0] != r.Tag {
			toTag = append(toTag, tagTarget{id: n.ID, tag: r.Tag})
		}
	}
	w.state.Plan = desiredPlan
	if len(w.state.CompanyRevokedExcluded) > 0 {
		for _, id := range desiredPlan.Devices {
			delete(w.state.CompanyRevokedExcluded, id)
		}
		if len(w.state.CompanyRevokedExcluded) == 0 {
			w.state.CompanyRevokedExcluded = nil
		}
	}
	if len(w.state.CompanyReapprovalEligible) > 0 {
		for _, id := range desiredPlan.Devices {
			delete(w.state.CompanyReapprovalEligible, id)
		}
		if len(w.state.CompanyReapprovalEligible) == 0 {
			w.state.CompanyReapprovalEligible = nil
		}
	}
	w.state.Revision++
	w.record("system:company-approval", "company devices admitted", "")
	_ = pruneProposalsForLedgerBudget(&w.state, maxResponse)
	if err := w.store.write(w.state); err != nil {
		_ = json.Unmarshal(previous, &w.state)
		w.mu.Unlock()
		a.setDegraded("Approval state persistence failed: " + err.Error())
		return err
	}
	w.recordCheckpoint(w.state, "system:company-approval", "company devices admitted", "", "Automatic company device admission")
	var stage string
	var stageErr error
	if len(toTag) > 0 {
		stage, stageErr = w.compileAccess(w.effectiveBaselinePlan())
	}
	w.mu.Unlock()

	if len(toTag) > 0 {
		if stageErr != nil {
			return stageErr
		}
		if err := a.putPolicy(ctx, stage); err != nil {
			a.setDegraded("Headscale staging policy update failed: " + err.Error())
			return err
		}
		w.mu.Lock()
		w.state.PolicyHash, _ = canonicalPolicy(stage)
		persistErr := w.store.write(w.state)
		w.mu.Unlock()
		if persistErr != nil {
			a.setDegraded("Approval state persistence failed: " + persistErr.Error())
			return persistErr
		}
		for _, target := range toTag {
			if err := a.upstreamContext(ctx, "POST", "/api/v1/node/"+target.id+"/tags", map[string][]string{"tags": {target.tag}}, nil); err != nil {
				// Leave the untagged device to be quarantined by reconcileWorkflow
				// rather than blocking the rest of the fleet.
				continue
			}
		}
	}
	return a.reconcileWorkflow(ctx, false, "system:company-approval")
}
