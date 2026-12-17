package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type serviceAutoAccessSync struct {
	OrigDestination string             `json:"original_destination_id"`
	OrigPort        string             `json:"original_port"`
	Target          *serviceDefinition `json:"target,omitempty"`
}

func truncateCompanyAccessName(name string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(name))
	if len(cleaned) <= 64 {
		if cleaned == "" {
			return "Service"
		}
		return cleaned
	}
	var b strings.Builder
	for _, r := range cleaned {
		if b.Len()+utf8.RuneLen(r) > 64 {
			break
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "Service"
	}
	return out
}

func cloneWorkflowState(state workflowState) (workflowState, error) {
	b, err := json.Marshal(state)
	if err != nil {
		return workflowState{}, err
	}
	var next workflowState
	if err := json.Unmarshal(b, &next); err != nil {
		return workflowState{}, err
	}
	return next, nil
}

func recordWorkflowAudit(state *workflowState, who, action, proposal string) {
	state.Audit = append(state.Audit, workflowAudit{
		At:       time.Now().UTC().Format(time.RFC3339),
		Actor:    who,
		Action:   action,
		Proposal: proposal,
		Revision: state.Revision,
	})
	if len(state.Audit) > 512 {
		state.Audit = state.Audit[len(state.Audit)-512:]
	}
}

func syncCompanyAutoAccessOnUpdate(requests []companyRequest, invites []companyInvite, origDst, origPort string, svc serviceDefinition) ([]companyRequest, []companyInvite) {
	var nextReqs []companyRequest
	if requests != nil {
		nextReqs = make([]companyRequest, len(requests))
		for i, req := range requests {
			if req.AutoAccess != nil && req.AutoAccess.DestinationID == origDst && req.AutoAccess.Port == origPort {
				if svc.Privileged {
					req.AutoAccess = nil
				} else {
					req.AutoAccess = &companyAccess{
						Service:       truncateCompanyAccessName(svc.Name),
						DestinationID: svc.Destination,
						Port:          svc.Port,
					}
				}
			} else if req.AutoAccess != nil {
				cp := *req.AutoAccess
				req.AutoAccess = &cp
			}
			nextReqs[i] = req
		}
	}
	var nextInvites []companyInvite
	if invites != nil {
		nextInvites = make([]companyInvite, len(invites))
		for i, inv := range invites {
			if inv.AutoAccess != nil && inv.AutoAccess.DestinationID == origDst && inv.AutoAccess.Port == origPort {
				if svc.Privileged {
					inv.AutoAccess = nil
				} else {
					inv.AutoAccess = &companyAccess{
						Service:       truncateCompanyAccessName(svc.Name),
						DestinationID: svc.Destination,
						Port:          svc.Port,
					}
				}
			} else if inv.AutoAccess != nil {
				cp := *inv.AutoAccess
				inv.AutoAccess = &cp
			}
			nextInvites[i] = inv
		}
	}
	return nextReqs, nextInvites
}

func clearCompanyAutoAccess(requests []companyRequest, invites []companyInvite, dst, port string) ([]companyRequest, []companyInvite) {
	var nextReqs []companyRequest
	if requests != nil {
		nextReqs = make([]companyRequest, len(requests))
		for i, req := range requests {
			if req.AutoAccess != nil && req.AutoAccess.DestinationID == dst && req.AutoAccess.Port == port {
				req.AutoAccess = nil
			} else if req.AutoAccess != nil {
				cp := *req.AutoAccess
				req.AutoAccess = &cp
			}
			nextReqs[i] = req
		}
	}
	var nextInvites []companyInvite
	if invites != nil {
		nextInvites = make([]companyInvite, len(invites))
		for i, inv := range invites {
			if inv.AutoAccess != nil && inv.AutoAccess.DestinationID == dst && inv.AutoAccess.Port == port {
				inv.AutoAccess = nil
			} else if inv.AutoAccess != nil {
				cp := *inv.AutoAccess
				inv.AutoAccess = &cp
			}
			nextInvites[i] = inv
		}
	}
	return nextReqs, nextInvites
}

type serviceMutationResult struct {
	ProposalID   string
	AddedEdges   []planEdge
	RemovedEdges []planEdge
}

type serviceDefinition struct {
	Name        string `json:"name"`
	Destination string `json:"destination_id"`
	Port        string `json:"port"`
	Privileged  bool   `json:"privileged,omitempty"`
}

func isPrivilegedService(services []serviceDefinition, destination, port string) bool {
	for _, s := range services {
		if s.Destination == destination && s.Port == port && s.Privileged {
			return true
		}
	}
	return false
}

func serviceKey(s serviceDefinition) string { return s.Destination + "/" + s.Port }
func validateServices(services []serviceDefinition) error {
	if len(services) > 128 {
		return errors.New("service catalog limit reached")
	}
	seen := map[string]bool{}
	for _, s := range services {
		m := exactPort.FindStringSubmatch(s.Port)
		port := 0
		if len(m) == 3 {
			_, _ = fmt.Sscanf(m[2], "%d", &port)
		}
		if !idPattern.MatchString(s.Destination) || len(m) != 3 || port < 1 || port > 65535 || len(s.Name) > 80 || strings.TrimSpace(s.Name) == "" || strings.ContainsAny(s.Name, "\x00\r\n") || seen[serviceKey(s)] {
			return errors.New("service requires a unique destination, name and concrete TCP/UDP port")
		}
		seen[serviceKey(s)] = true
	}
	return nil
}
func serviceInventory(state workflowState) []serviceDefinition {
	result := append([]serviceDefinition{}, state.Services...)
	seen := map[string]bool{}
	for _, s := range result {
		seen[serviceKey(s)] = true
	}
	for _, entry := range state.UserAccess {
		s := serviceDefinition{Name: strings.ToUpper(strings.ReplaceAll(entry.Port, ":", " ")), Destination: entry.Destination, Port: entry.Port}
		if !seen[serviceKey(s)] {
			result = append(result, s)
			seen[serviceKey(s)] = true
		}
	}
	for _, g := range state.Plan.Grants {
		for _, destination := range g.Destinations {
			for _, port := range g.Ports {
				s := serviceDefinition{Name: strings.ToUpper(strings.ReplaceAll(port, ":", " ")), Destination: destination, Port: port}
				if !seen[serviceKey(s)] {
					result = append(result, s)
					seen[serviceKey(s)] = true
				}
			}
		}
	}
	for _, dg := range state.Plan.DeviceGrants {
		s := serviceDefinition{Name: strings.ToUpper(strings.ReplaceAll(dg.Port, ":", " ")), Destination: dg.Destination, Port: dg.Port}
		if !seen[serviceKey(s)] {
			result = append(result, s)
			seen[serviceKey(s)] = true
		}
	}
	slices.SortFunc(result, func(a, b serviceDefinition) int { return strings.Compare(a.Name+serviceKey(a), b.Name+serviceKey(b)) })
	return result
}
func (w *workflow) hasSSHIdentityForDestination(dst string) bool {
	for _, rule := range w.allSSHIdentityAccess(nil) {
		if rule.Destination == dst {
			return true
		}
	}
	return false
}

func (a *app) saveService(ctx context.Context, service serviceDefinition, revision uint64, inventory, who string) error {
	w := a.workflow
	w.mu.RLock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		w.mu.RUnlock()
		return errors.New("restore network access before changing services")
	}
	if w.state.WritesPaused {
		w.mu.RUnlock()
		return errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	w.mu.RUnlock()
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return err
	}
	w.mu.RLock()
	if revision != w.state.Revision || inventory != inventoryDigest(nodes) {
		w.mu.RUnlock()
		return errors.New("inventory or revision changed; refresh before saving")
	}
	if !slices.Contains(w.state.Plan.Devices, service.Destination) {
		w.mu.RUnlock()
		return errors.New("choose an approved destination device")
	}
	checked := w.effectiveBaselinePlan()
	err = validatePlan(&checked, nodes, w)
	w.mu.RUnlock()
	if err != nil {
		return err
	}
	if err = a.policyGuard(ctx); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		return errors.New("restore network access before changing services")
	}
	if w.state.WritesPaused {
		return errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	if revision != w.state.Revision || inventory != inventoryDigest(nodes) {
		return errors.New("inventory or revision changed; refresh before saving")
	}
	if !slices.Contains(w.state.Plan.Devices, service.Destination) {
		return errors.New("choose an approved destination device")
	}
	services := append([]serviceDefinition{}, w.state.Services...)
	found := false
	var prevService serviceDefinition
	service.Name = strings.TrimSpace(service.Name)
	for i, s := range services {
		if serviceKey(s) == serviceKey(service) {
			prevService = s
			services[i] = service
			found = true
		}
	}
	if !found {
		services = append(services, service)
	}
	if err = validateServices(services); err != nil {
		return err
	}
	if found && prevService.Privileged != service.Privileged && ((service.Port == "tcp:22" && w.hasSSHIdentityForDestination(service.Destination)) || w.hasDynamicRuleOverlappingService(service.Destination, service.Port)) {
		return errors.New("use service update to change privileged status on a service with active SSH identity or dynamic rules")
	}
	if service.Privileged {
		for _, entry := range w.state.UserAccess {
			if entry.Destination == service.Destination && entry.Port == service.Port && len(entry.Users) > 0 {
				return errors.New("remove user-wide access before marking a service privileged")
			}
		}
		if planHasTeamGrant(w.state.Plan, service.Destination, service.Port) {
			return errors.New("remove user-wide or team access before marking a service privileged")
		}
		if service.Port == "tcp:22" && w.hasSSHIdentityForDestination(service.Destination) {
			return errors.New("remove SSH identity rules before marking a tcp:22 service privileged")
		}
		if w.hasDynamicRuleOverlappingService(service.Destination, service.Port) {
			return errors.New("use service update to mark a service privileged while overlapping dynamic rules are active")
		}
	}
	candidate, err := cloneWorkflowState(w.state)
	if err != nil {
		return errors.New("service update unavailable")
	}
	candidate.Services = services
	candidate.Requests, candidate.Invites = syncCompanyAutoAccessOnUpdate(candidate.Requests, candidate.Invites, service.Destination, service.Port, service)
	candidate.Revision++
	recordWorkflowAudit(&candidate, who, "saved service "+service.Name, "")
	if err = w.store.write(candidate); err != nil {
		return err
	}
	w.state = candidate
	return nil
}

func (a *app) updateService(ctx context.Context, origDst, origPort string, service serviceDefinition, revision uint64, inventory, comment, who string) (serviceMutationResult, error) {
	w := a.workflow
	if !idPattern.MatchString(origDst) || !exactPort.MatchString(origPort) {
		return serviceMutationResult{}, errors.New("choose an existing service to update")
	}
	if len(comment) > 512 {
		return serviceMutationResult{}, errors.New("comment exceeds 512 characters")
	}
	w.mu.RLock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		w.mu.RUnlock()
		return serviceMutationResult{}, errors.New("restore network access before changing services")
	}
	if w.state.WritesPaused {
		w.mu.RUnlock()
		return serviceMutationResult{}, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	w.mu.RUnlock()
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return serviceMutationResult{}, err
	}
	if err = a.policyGuard(ctx); err != nil {
		return serviceMutationResult{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		return serviceMutationResult{}, errors.New("restore network access before changing services")
	}
	if w.state.WritesPaused {
		return serviceMutationResult{}, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	if revision != w.state.Revision || inventory != inventoryDigest(nodes) {
		return serviceMutationResult{}, errors.New("inventory or revision changed; refresh before saving")
	}
	service.Name = strings.TrimSpace(service.Name)
	if err = validateServices([]serviceDefinition{service}); err != nil {
		return serviceMutationResult{}, err
	}
	if !slices.Contains(w.state.Plan.Devices, service.Destination) {
		return serviceMutationResult{}, errors.New("choose an approved destination device")
	}
	oldKey := origDst + "/" + origPort
	newKey := serviceKey(service)
	catalog := serviceInventory(w.state)
	var origService serviceDefinition
	origFound := false
	for _, existing := range catalog {
		key := serviceKey(existing)
		if key == oldKey {
			origService = existing
			origFound = true
		} else if oldKey != newKey && key == newKey {
			return serviceMutationResult{}, errors.New("a service already exists for that destination and port")
		}
	}
	if !origFound {
		return serviceMutationResult{}, errors.New("service not found")
	}
	nextServices := append([]serviceDefinition{}, w.state.Services...)
	replaced := false
	for i, s := range nextServices {
		if serviceKey(s) == oldKey {
			nextServices[i] = service
			replaced = true
			break
		}
	}
	if !replaced {
		nextServices = append(nextServices, service)
	}
	if err = validateServices(nextServices); err != nil {
		return serviceMutationResult{}, err
	}
	hasUserRecipients := false
	for _, entry := range w.state.UserAccess {
		if entry.Destination == origDst && entry.Port == origPort && len(entry.Users) > 0 {
			hasUserRecipients = true
			break
		}
	}
	hasTeamGrants := planHasTeamGrant(w.state.Plan, origDst, origPort)
	if service.Privileged && (hasUserRecipients || hasTeamGrants) {
		return serviceMutationResult{}, errors.New("remove user-wide or team access before marking a service privileged")
	}
	privilegedChanged := origService.Privileged != service.Privileged
	privilegedAffectsSSH := privilegedChanged && (origPort == "tcp:22" || service.Port == "tcp:22") && (w.hasSSHIdentityForDestination(origDst) || w.hasSSHIdentityForDestination(service.Destination))
	privilegedAffectsDynamic := privilegedChanged && (w.hasDynamicRuleOverlappingService(origDst, origPort) || w.hasDynamicRuleOverlappingService(service.Destination, service.Port))
	hasActiveGrants := hasUserRecipients || planHasServiceGrant(w.state.Plan, origDst, origPort)
	needsPolicyProposal := (oldKey != newKey && hasActiveGrants) || (privilegedChanged && (hasUserRecipients || hasTeamGrants)) || privilegedAffectsSSH || privilegedAffectsDynamic
	if !needsPolicyProposal {
		checked := w.effectiveBaselinePlan()
		if err = validatePlan(&checked, nodes, w); err != nil {
			return serviceMutationResult{}, err
		}
		candidate, err := cloneWorkflowState(w.state)
		if err != nil {
			return serviceMutationResult{}, errors.New("service update unavailable")
		}
		candidate.Services = nextServices
		if oldKey != newKey {
			candidate.UserAccess = removeUserAccessEntry(candidate.UserAccess, origDst, origPort)
		}
		candidate.Requests, candidate.Invites = syncCompanyAutoAccessOnUpdate(candidate.Requests, candidate.Invites, origDst, origPort, service)
		candidate.Revision++
		recordWorkflowAudit(&candidate, who, "updated service "+service.Name, "")
		if err = w.store.write(candidate); err != nil {
			return serviceMutationResult{}, err
		}
		w.state = candidate
		return serviceMutationResult{}, nil
	}
	nextAccess, err := migrateUserAccessEntry(w.state.UserAccess, origDst, origPort, service.Destination, service.Port)
	if err != nil {
		return serviceMutationResult{}, err
	}
	if err = validateUserAccessAgainstServices(nextAccess, nextServices); err != nil {
		return serviceMutationResult{}, err
	}
	migratedPlan := migratePlanServiceGrants(w.state.Plan, origDst, origPort, service.Destination, service.Port)
	nextPlan := migratedPlan
	if len(nextAccess) > 0 || len(w.state.UserAccess) > 0 {
		nextPlan = compileUserServicesWithServices(migratedPlan, nextAccess, nextServices, nodes, w)
	}
	if len(w.state.Quarantined) > 0 {
		if err = canonicalizePlan(&nextPlan); err != nil {
			return serviceMutationResult{}, err
		}
		effectiveCandidate := copyPlan(nextPlan)
		for qid := range w.state.Quarantined {
			effectiveCandidate = withoutDevice(effectiveCandidate, qid)
		}
		if err = validatePlan(&effectiveCandidate, nodes, w); err != nil {
			return serviceMutationResult{}, err
		}
	} else if err = validatePlan(&nextPlan, nodes, w); err != nil {
		return serviceMutationResult{}, err
	}
	if comment == "" {
		if oldKey != newKey {
			comment = fmt.Sprintf("Update service: %s (%s -> %s)", service.Name, origPort, service.Port)
		} else {
			comment = fmt.Sprintf("Update service: %s (%s)", service.Name, service.Port)
		}
	}
	var proposalAccess []userServiceAccess
	if len(nextAccess) > 0 {
		proposalAccess = nextAccess
	}
	clearUserAccess := len(proposalAccess) == 0 && len(w.state.UserAccess) > 0
	targetCopy := service
	migration := &serviceAutoAccessSync{
		OrigDestination: origDst,
		OrigPort:        origPort,
		Target:          &targetCopy,
	}
	return a.appendServiceProposalLocked(nextPlan, proposalAccess, clearUserAccess, nextServices, len(nextServices) == 0, migration, inventory, comment, who)
}

func (a *app) deleteService(ctx context.Context, dst, port string, revision uint64, inventory, comment, who string) (serviceMutationResult, error) {
	w := a.workflow
	if !idPattern.MatchString(dst) || !exactPort.MatchString(port) {
		return serviceMutationResult{}, errors.New("choose an existing service to delete")
	}
	if len(comment) > 512 {
		return serviceMutationResult{}, errors.New("comment exceeds 512 characters")
	}
	w.mu.RLock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		w.mu.RUnlock()
		return serviceMutationResult{}, errors.New("restore network access before changing services")
	}
	if w.state.WritesPaused {
		w.mu.RUnlock()
		return serviceMutationResult{}, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	w.mu.RUnlock()
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return serviceMutationResult{}, err
	}
	if err = a.policyGuard(ctx); err != nil {
		return serviceMutationResult{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		return serviceMutationResult{}, errors.New("restore network access before changing services")
	}
	if w.state.WritesPaused {
		return serviceMutationResult{}, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	if revision != w.state.Revision || inventory != inventoryDigest(nodes) {
		return serviceMutationResult{}, errors.New("inventory or revision changed; refresh before deleting")
	}
	targetKey := dst + "/" + port
	var target serviceDefinition
	found := false
	for _, existing := range serviceInventory(w.state) {
		if serviceKey(existing) == targetKey {
			target = existing
			found = true
			break
		}
	}
	if !found {
		return serviceMutationResult{}, errors.New("service not found")
	}
	nextServices := slices.DeleteFunc(append([]serviceDefinition{}, w.state.Services...), func(s serviceDefinition) bool {
		return serviceKey(s) == targetKey
	})
	nextAccess := removeUserAccessEntry(w.state.UserAccess, dst, port)
	dstApproved := slices.Contains(w.state.Plan.Devices, dst)
	hasUserRecipients := false
	for _, entry := range w.state.UserAccess {
		if entry.Destination == dst && entry.Port == port && len(entry.Users) > 0 {
			hasUserRecipients = true
			break
		}
	}
	hasActiveGrants := planHasServiceGrant(w.state.Plan, dst, port) || (dstApproved && hasUserRecipients) || (target.Privileged && w.hasDynamicRuleOverlappingService(dst, port))
	if !hasActiveGrants {
		candidate, err := cloneWorkflowState(w.state)
		if err != nil {
			return serviceMutationResult{}, errors.New("service update unavailable")
		}
		candidate.Services = nextServices
		candidate.UserAccess = nextAccess
		candidate.Requests, candidate.Invites = clearCompanyAutoAccess(candidate.Requests, candidate.Invites, dst, port)
		candidate.Revision++
		recordWorkflowAudit(&candidate, who, "deleted service "+target.Name, "")
		if err = w.store.write(candidate); err != nil {
			return serviceMutationResult{}, err
		}
		w.state = candidate
		return serviceMutationResult{}, nil
	}
	strippedPlan := stripPlanServiceGrants(w.state.Plan, dst, port)
	nextPlan := compileUserServicesWithServices(strippedPlan, nextAccess, nextServices, nodes, w)
	if len(w.state.Quarantined) > 0 {
		if err = canonicalizePlan(&nextPlan); err != nil {
			return serviceMutationResult{}, err
		}
		effectiveCandidate := copyPlan(nextPlan)
		for qid := range w.state.Quarantined {
			effectiveCandidate = withoutDevice(effectiveCandidate, qid)
		}
		if err = validatePlan(&effectiveCandidate, nodes, w); err != nil {
			return serviceMutationResult{}, err
		}
	} else if err = validatePlan(&nextPlan, nodes, w); err != nil {
		return serviceMutationResult{}, err
	}
	if comment == "" {
		comment = fmt.Sprintf("Delete service: %s (%s)", target.Name, port)
	}
	var proposalAccess []userServiceAccess
	if len(nextAccess) > 0 {
		proposalAccess = nextAccess
	}
	clearUserAccess := len(proposalAccess) == 0 && len(w.state.UserAccess) > 0
	migration := &serviceAutoAccessSync{
		OrigDestination: dst,
		OrigPort:        port,
	}
	return a.appendServiceProposalLocked(nextPlan, proposalAccess, clearUserAccess, nextServices, len(nextServices) == 0, migration, inventory, comment, who)
}

// Caller must hold a.workflow.mu.
func (a *app) appendServiceProposalLocked(plan accessPlan, userAccess []userServiceAccess, clearUserAccess bool, services []serviceDefinition, clearServices bool, migration *serviceAutoAccessSync, inventory, comment, who string) (serviceMutationResult, error) {
	w := a.workflow
	candidate, err := cloneWorkflowState(w.state)
	if err != nil {
		return serviceMutationResult{}, errors.New("service proposal unavailable")
	}
	if len(candidate.Proposals) >= 128 {
		pruned := []accessProposal{}
		for _, p := range candidate.Proposals {
			if p.Status == "pending" {
				pruned = append(pruned, p)
			}
		}
		candidate.Proposals = pruned
	}
	if len(candidate.Proposals) >= 128 {
		return serviceMutationResult{}, errors.New("pending proposal limit reached")
	}
	id := randomToken()
	addedEdges, removedEdges := diffPlanEdges(w.state.Plan, plan)
	var proposalServices []serviceDefinition
	if len(services) > 0 {
		proposalServices = services
	}
	candidate.Proposals = append(candidate.Proposals, accessProposal{
		ID:               id,
		Revision:         candidate.Revision,
		Inventory:        inventory,
		Plan:             plan,
		UserAccess:       userAccess,
		ClearUserAccess:  clearUserAccess,
		Services:         proposalServices,
		ClearServices:    clearServices,
		ServiceMigration: migration,
		Comment:          comment,
		Status:           "pending",
		CreatedAt:        time.Now().UTC().Format(time.RFC3339),
		Actor:            who,
	})
	recordWorkflowAudit(&candidate, who, "proposed", id)
	if err := pruneProposalsForLedgerBudget(&candidate, maxResponse-4096); err != nil {
		return serviceMutationResult{}, errors.New("proposal exceeds approval ledger capacity")
	}
	if err := w.store.write(candidate); err != nil {
		return serviceMutationResult{}, err
	}
	w.state = candidate
	return serviceMutationResult{
		ProposalID:   id,
		AddedEdges:   addedEdges,
		RemovedEdges: removedEdges,
	}, nil
}
