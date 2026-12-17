package main

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"
)

// SSH pins authorize a specific host account between approved device identities.
// They never create a network grant and disappear when that grant is withdrawn.
// Because a pin re-activates whenever a plan restores the matching tcp:22 grant,
// every view of a plan or proposal reports which pins that plan would activate.
type sshAccessPin struct {
	Source                 string `json:"source_id"`
	Destination            string `json:"destination_id"`
	SourceFingerprint      string `json:"source_fingerprint"`
	DestinationFingerprint string `json:"destination_fingerprint"`
	User                   string `json:"user"`
	// Action must be "accept" (the default). Headscale check mode needs a
	// user-owned source, and Tailgate-approved sources are tagged devices.
	Action      string `json:"action,omitempty"`
	CheckPeriod string `json:"check_period,omitempty"`
}
type compiledSSH struct {
	Action      string   `json:"action"`
	Src         []string `json:"src"`
	Dst         []string `json:"dst"`
	Users       []string `json:"users"`
	CheckPeriod string   `json:"checkPeriod,omitempty"`
}

// sshAccessStatus is the reviewer-facing description of one pin under a plan.
type sshAccessStatus struct {
	Source      string `json:"source_id"`
	Destination string `json:"destination_id"`
	User        string `json:"user"`
	Action      string `json:"action"`
	CheckPeriod string `json:"check_period,omitempty"`
	Active      bool   `json:"active"`
	Reason      string `json:"reason,omitempty"`
}

type sshAccessPinKey struct {
	Source                 string
	Destination            string
	SourceFingerprint      string
	DestinationFingerprint string
	User                   string
}

func (p sshAccessPin) key() sshAccessPinKey {
	return sshAccessPinKey{
		Source:                 p.Source,
		Destination:            p.Destination,
		SourceFingerprint:      p.SourceFingerprint,
		DestinationFingerprint: p.DestinationFingerprint,
		User:                   p.User,
	}
}

// sshRuleView is the rule-level representation returned in workflowView so the
// console can display origin ("ledger" vs "config"), activation status, and
// Edit/Revoke actions for ledger-managed rules.
type sshRuleView struct {
	Type          string `json:"type"`
	Origin        string `json:"origin"`
	SourceID      string `json:"source_id,omitempty"`
	SourceUserID  string `json:"source_user_id,omitempty"`
	SourceEmail   string `json:"source_email,omitempty"`
	DestinationID string `json:"destination_id"`
	User          string `json:"user"`
	Action        string `json:"action"`
	CheckPeriod   string `json:"check_period,omitempty"`
	Active        bool   `json:"active"`
	ActiveCount   int    `json:"active_count,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// sshRuleRequest is the browser-facing payload for /api/workflow/ssh-propose.
// Device fingerprints and Google subjects are always resolved on the server.
type sshRuleRequest struct {
	Type         string `json:"type"`
	SourceID     string `json:"source_id,omitempty"`
	SourceUserID string `json:"source_user_id,omitempty"`
	Destination  string `json:"destination_id"`
	User         string `json:"user"`
	Action       string `json:"action,omitempty"`
	CheckPeriod  string `json:"check_period,omitempty"`
}

var sshAccount = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

const defaultCheckPeriod = "12h"

func validateSSHAccess(pins []sshAccessPin) error {
	if len(pins) > 128 {
		return errors.New("too many SSH access pins")
	}
	seen := map[sshAccessPinKey]bool{}
	for _, p := range pins {
		if p.User == "root" {
			return errors.New("root host account is forbidden")
		}
		if !idPattern.MatchString(p.Source) || !idPattern.MatchString(p.Destination) || p.Source == p.Destination || !sha256Hex.MatchString(p.SourceFingerprint) || !sha256Hex.MatchString(p.DestinationFingerprint) || !sshAccount.MatchString(p.User) {
			return errors.New("invalid SSH access pin")
		}
		switch p.Action {
		case "", "accept":
			if p.CheckPeriod != "" {
				return errors.New("SSH check_period is not supported")
			}
		case "check":
			// Every Tailgate-approved source is a tagged device without a user
			// owner; Headscale refuses check mode for such sources at login time,
			// so a check pin would look active but never admit anyone.
			return errors.New("SSH action check is unsupported for Tailgate-approved (tagged) sources; use accept")
		default:
			return errors.New("SSH action must be accept")
		}
		k := p.key()
		if seen[k] {
			return errors.New("duplicate SSH access pin")
		}
		seen[k] = true
	}
	return nil
}

func (p sshAccessPin) action() (string, string) {
	if p.Action != "check" {
		return "accept", ""
	}
	if p.CheckPeriod == "" {
		return "check", defaultCheckPeriod
	}
	return "check", p.CheckPeriod
}

// sshAccessUnder reports, for every configured pin, whether plan activates it.
func (w *workflow) sshAccessUnder(plan accessPlan) []sshAccessStatus {
	return w.sshAccessWith(plan, w.state.Receipts)
}

// sshAccessProjected previews a pending plan using the receipts applyProposal
// would create for not-yet-approved devices, so the preview cannot under-report.
func (w *workflow) sshAccessProjected(plan accessPlan, nodes []approvalNode) []sshAccessStatus {
	return w.sshAccessProjectedFor(plan, nodes, nil, nil)
}

func (w *workflow) sshAccessProjectedFor(plan accessPlan, nodes []approvalNode, overrideDevice *[]sshAccessPin, overrideIdentity *[]sshIdentityAccess) []sshAccessStatus {
	return w.sshAccessProjectedWithServices(plan, nodes, overrideDevice, overrideIdentity, w.state.Services)
}

func (w *workflow) sshAccessProjectedWithServices(plan accessPlan, nodes []approvalNode, overrideDevice *[]sshAccessPin, overrideIdentity *[]sshIdentityAccess, services []serviceDefinition) []sshAccessStatus {
	receipts := make(map[string]deviceReceipt, len(w.state.Receipts))
	for id, r := range w.state.Receipts {
		receipts[id] = r
	}
	planDevices := make(map[string]bool, len(plan.Devices))
	for _, id := range plan.Devices {
		planDevices[id] = true
	}
	for _, n := range nodes {
		if _, ok := receipts[n.ID]; !ok && planDevices[n.ID] {
			receipts[n.ID] = deviceReceipt{
				ID: n.ID, Fingerprint: nodeFingerprint(n), Expiry: n.Expiry,
				Original: n.UserIdentity.user, ProviderID: n.UserIdentity.ProviderID,
			}
		}
	}
	pins := w.sshPinsForWithServices(plan, receipts, w.allSSHAccess(overrideDevice), w.allSSHIdentityAccess(overrideIdentity), services)
	return sshAccessStatusFor(plan, receipts, pins)
}

func (w *workflow) sshAccessWith(plan accessPlan, receipts map[string]deviceReceipt) []sshAccessStatus {
	return sshAccessStatusFor(plan, receipts, w.sshPins(plan, receipts))
}

func (w *workflow) sshRuleViews(plan accessPlan, receipts map[string]deviceReceipt) []sshRuleView {
	out := make([]sshRuleView, 0, len(w.state.SSHIdentityAccess)+len(w.state.SSHAccess)+len(w.sshIdentityAccess)+len(w.sshAccess))
	addIdentity := func(rules []sshIdentityAccess, origin string) {
		for _, rule := range rules {
			action, period := rule.action()
			view := sshRuleView{
				Type:          "identity",
				Origin:        origin,
				SourceUserID:  permissionIdentity("accounts.google.com/" + rule.Subject),
				SourceEmail:   rule.Email,
				DestinationID: rule.Destination,
				User:          rule.User,
				Action:        action,
				CheckPeriod:   period,
			}
			expanded := w.sshPinsFor(plan, receipts, nil, []sshIdentityAccess{rule})
			if len(expanded) == 0 {
				dst, dstOK := receipts[rule.Destination]
				switch {
				case !dstOK || dst.Fingerprint != rule.DestinationFingerprint:
					view.Reason = "destination device identity does not match rule"
				case expiredAt(dst.effectiveExpiry()):
					view.Reason = "destination device authorization has expired"
				case !slices.Contains(plan.Devices, rule.Destination):
					view.Reason = "destination device not approved in plan"
				case isPrivilegedService(w.state.Services, rule.Destination, "tcp:22"):
					view.Reason = "privileged tcp:22 service requires per-device SSH pins"
				case w.hasRevokedRequestLocked(rule.Subject):
					view.Reason = "user company access is revoked"
				default:
					view.Reason = "no approved personal devices for user"
				}
			} else {
				statuses := sshAccessStatusFor(plan, receipts, expanded)
				var firstReason string
				for _, s := range statuses {
					if s.Active {
						view.Active = true
						view.ActiveCount++
					} else if firstReason == "" {
						firstReason = s.Reason
					}
				}
				if !view.Active {
					view.Reason = firstReason
				}
			}
			out = append(out, view)
		}
	}
	addDevice := func(pins []sshAccessPin, origin string) {
		statuses := sshAccessStatusFor(plan, receipts, pins)
		for i, pin := range pins {
			s := statuses[i]
			out = append(out, sshRuleView{
				Type:          "device",
				Origin:        origin,
				SourceID:      pin.Source,
				DestinationID: pin.Destination,
				User:          pin.User,
				Action:        s.Action,
				CheckPeriod:   s.CheckPeriod,
				Active:        s.Active,
				Reason:        s.Reason,
			})
		}
	}
	addIdentity(w.state.SSHIdentityAccess, "ledger")
	addDevice(w.state.SSHAccess, "ledger")
	addIdentity(w.sshIdentityAccess, "config")
	addDevice(w.sshAccess, "config")
	return out
}

func (w *workflow) resolveVerifiedGoogleUser(nodes []approvalNode, userID string) (email, subject string, ok bool) {
	if !sha256Hex.MatchString(userID) {
		return "", "", false
	}
	var foundUser *permissionUser
	for _, u := range w.permissionUsers(nodes) {
		if u.ID == userID {
			if u.Status == "revoked" {
				return "", "", false
			}
			uCopy := u
			foundUser = &uCopy
			break
		}
	}
	if foundUser == nil {
		return "", "", false
	}
	var latestReq *companyRequest
	for i := range w.state.Requests {
		r := &w.state.Requests[i]
		if (r.Status != "approved" && r.Status != "revoked" && r.Status != "rejected") ||
			permissionIdentity("accounts.google.com/"+r.Subject) != userID {
			continue
		}
		reviewed, _ := time.Parse(time.RFC3339Nano, r.ReviewedAt)
		if latestReq != nil {
			prev, _ := time.Parse(time.RFC3339Nano, latestReq.ReviewedAt)
			if reviewed.Before(prev) || (reviewed.Equal(prev) && latestReq.Status != "approved") {
				continue
			}
		}
		latestReq = r
	}
	if latestReq != nil {
		if latestReq.Status == "approved" {
			return latestReq.Email, latestReq.Subject, true
		}
		return "", "", false
	}
	for _, receipt := range w.state.Receipts {
		if !receipt.Workload && permissionIdentity(receipt.ProviderID) == userID {
			if subj := googleSubject(receipt.ProviderID); subj != "" {
				return receipt.Original.Email, subj, true
			}
		}
	}
	for _, n := range nodes {
		if w.nodePermissionIdentity(n) == userID {
			if subj := googleSubject(n.UserIdentity.ProviderID); subj != "" {
				return n.UserIdentity.Email, subj, true
			}
		}
	}
	for _, rule := range w.allSSHIdentityAccess(nil) {
		if permissionIdentity("accounts.google.com/"+rule.Subject) == userID {
			return rule.Email, rule.Subject, true
		}
	}
	return "", "", false
}

func (w *workflow) resolveSSHRule(nodes []approvalNode, req sshRuleRequest) (devicePin *sshAccessPin, identityRule *sshIdentityAccess, err error) {
	if req.User == "root" {
		return nil, nil, errors.New("root host account is forbidden")
	}
	if !sshAccount.MatchString(req.User) {
		return nil, nil, errors.New("invalid host account name")
	}
	if !idPattern.MatchString(req.Destination) {
		return nil, nil, errors.New("choose an approved destination device")
	}
	dstReceipt, dstOK := w.state.Receipts[req.Destination]
	if !dstOK || !slices.Contains(w.state.Plan.Devices, req.Destination) {
		return nil, nil, errors.New("destination device must be approved")
	}
	if _, quarantined := w.state.Quarantined[req.Destination]; quarantined {
		return nil, nil, errors.New("destination device is quarantined")
	}
	if expiredAt(dstReceipt.effectiveExpiry()) {
		return nil, nil, errors.New("destination device authorization has expired")
	}
	switch req.Type {
	case "device":
		if !idPattern.MatchString(req.SourceID) {
			return nil, nil, errors.New("choose an approved source device")
		}
		if req.SourceID == req.Destination {
			return nil, nil, errors.New("source and destination devices must be different")
		}
		srcReceipt, srcOK := w.state.Receipts[req.SourceID]
		if !srcOK || !slices.Contains(w.state.Plan.Devices, req.SourceID) {
			return nil, nil, errors.New("source device must be approved")
		}
		if _, quarantined := w.state.Quarantined[req.SourceID]; quarantined {
			return nil, nil, errors.New("source device is quarantined")
		}
		if expiredAt(srcReceipt.effectiveExpiry()) {
			return nil, nil, errors.New("source device authorization has expired")
		}
		pin := sshAccessPin{
			Source:                 req.SourceID,
			Destination:            req.Destination,
			SourceFingerprint:      srcReceipt.Fingerprint,
			DestinationFingerprint: dstReceipt.Fingerprint,
			User:                   req.User,
			Action:                 req.Action,
			CheckPeriod:            req.CheckPeriod,
		}
		if err := validateSSHAccess([]sshAccessPin{pin}); err != nil {
			return nil, nil, err
		}
		if pin.Action == "" {
			pin.Action = "accept"
		}
		return &pin, nil, nil
	case "identity":
		if isPrivilegedService(w.state.Services, req.Destination, "tcp:22") {
			return nil, nil, errors.New("destination tcp:22 service is marked privileged; use an explicit per-device (device) SSH rule instead")
		}
		email, subject, ok := w.resolveVerifiedGoogleUser(nodes, req.SourceUserID)
		if !ok {
			return nil, nil, errors.New("choose a verified user")
		}
		rule := sshIdentityAccess{
			Subject:                subject,
			Email:                  email,
			Destination:            req.Destination,
			DestinationFingerprint: dstReceipt.Fingerprint,
			User:                   req.User,
			Action:                 req.Action,
			CheckPeriod:            req.CheckPeriod,
		}
		if err := w.validateSSHIdentityAccess([]sshIdentityAccess{rule}); err != nil {
			return nil, nil, err
		}
		if rule.Action == "" {
			rule.Action = "accept"
		}
		return nil, &rule, nil
	default:
		return nil, nil, errors.New("SSH rule type must be identity or device")
	}
}

func matchDeviceRuleIndex(pins []sshAccessPin, target sshRuleRequest) int {
	return slices.IndexFunc(pins, func(p sshAccessPin) bool {
		return p.Source == target.SourceID && p.Destination == target.Destination && p.User == target.User
	})
}

func matchIdentityRuleIndex(rules []sshIdentityAccess, target sshRuleRequest) int {
	return slices.IndexFunc(rules, func(r sshIdentityAccess) bool {
		return permissionIdentity("accounts.google.com/"+r.Subject) == target.SourceUserID && r.Destination == target.Destination && r.User == target.User
	})
}

// proposeSSHRule computes the next ledger SSH rule slices for an add, edit, or
// revoke operation. Caller must hold w.mu.
func (w *workflow) proposeSSHRule(nodes []approvalNode, op string, rule, target *sshRuleRequest) (*[]sshAccessPin, *[]sshIdentityAccess, error) {
	nextDevice := append([]sshAccessPin{}, w.state.SSHAccess...)
	nextIdentity := append([]sshIdentityAccess{}, w.state.SSHIdentityAccess...)
	deviceChanged := false
	identityChanged := false

	removeTarget := func(t sshRuleRequest) error {
		switch t.Type {
		case "device":
			idx := matchDeviceRuleIndex(nextDevice, t)
			if idx < 0 {
				if matchDeviceRuleIndex(w.sshAccess, t) >= 0 {
					return errors.New("config-pinned SSH rules in workflow.json are read-only")
				}
				return errors.New("SSH rule not found")
			}
			nextDevice = slices.Delete(nextDevice, idx, idx+1)
			deviceChanged = true
			return nil
		case "identity":
			idx := matchIdentityRuleIndex(nextIdentity, t)
			if idx < 0 {
				if matchIdentityRuleIndex(w.sshIdentityAccess, t) >= 0 {
					return errors.New("config-pinned SSH rules in workflow.json are read-only")
				}
				return errors.New("SSH rule not found")
			}
			nextIdentity = slices.Delete(nextIdentity, idx, idx+1)
			identityChanged = true
			return nil
		default:
			return errors.New("SSH rule type must be identity or device")
		}
	}

	addResolved := func(req sshRuleRequest) error {
		pin, idRule, err := w.resolveSSHRule(nodes, req)
		if err != nil {
			return err
		}
		if pin != nil {
			k := pin.key()
			for _, existing := range w.sshAccess {
				if existing.key() == k {
					return errors.New("SSH rule already exists in workflow.json")
				}
			}
			for _, existing := range nextDevice {
				if existing.key() == k {
					return errors.New("duplicate SSH access pin")
				}
			}
			nextDevice = append(nextDevice, *pin)
			deviceChanged = true
		}
		if idRule != nil {
			k := idRule.key()
			for _, existing := range w.sshIdentityAccess {
				if existing.key() == k {
					return errors.New("SSH rule already exists in workflow.json")
				}
			}
			for _, existing := range nextIdentity {
				if existing.key() == k {
					return errors.New("duplicate SSH identity rule")
				}
			}
			nextIdentity = append(nextIdentity, *idRule)
			identityChanged = true
		}
		return nil
	}

	switch op {
	case "add":
		if rule == nil {
			return nil, nil, errors.New("SSH rule is required")
		}
		if err := addResolved(*rule); err != nil {
			return nil, nil, err
		}
	case "edit":
		if target == nil || rule == nil {
			return nil, nil, errors.New("existing and updated SSH rules are required")
		}
		if err := removeTarget(*target); err != nil {
			return nil, nil, err
		}
		if err := addResolved(*rule); err != nil {
			return nil, nil, err
		}
	case "revoke":
		t := target
		if t == nil {
			t = rule
		}
		if t == nil {
			return nil, nil, errors.New("SSH rule to revoke is required")
		}
		if err := removeTarget(*t); err != nil {
			return nil, nil, err
		}
	default:
		return nil, nil, errors.New("SSH operation must be add, edit, or revoke")
	}

	if err := validateSSHAccess(nextDevice); err != nil {
		return nil, nil, err
	}
	if err := w.validateSSHIdentityAccess(nextIdentity); err != nil {
		return nil, nil, err
	}
	var outDevice *[]sshAccessPin
	var outIdentity *[]sshIdentityAccess
	if deviceChanged {
		if nextDevice == nil {
			nextDevice = []sshAccessPin{}
		}
		outDevice = &nextDevice
	}
	if identityChanged {
		if nextIdentity == nil {
			nextIdentity = []sshIdentityAccess{}
		}
		outIdentity = &nextIdentity
	}
	return outDevice, outIdentity, nil
}

func sshAccessStatusFor(plan accessPlan, receipts map[string]deviceReceipt, pins []sshAccessPin) []sshAccessStatus {
	out := make([]sshAccessStatus, 0, len(pins))
	if len(pins) == 0 {
		return out
	}
	planDevices := make(map[string]bool, len(plan.Devices))
	for _, id := range plan.Devices {
		planDevices[id] = true
	}
	teamDevices := make(map[string][]string, len(plan.Teams))
	for _, team := range plan.Teams {
		teamDevices[team.Name] = append(teamDevices[team.Name], team.Devices...)
	}
	tcp22SourcesByDst := make(map[string]map[string]bool)
	for _, grant := range plan.Grants {
		if !slices.Contains(grant.Ports, "tcp:22") {
			continue
		}
		devices := teamDevices[grant.Team]
		if len(devices) == 0 {
			continue
		}
		for _, dst := range grant.Destinations {
			sources := tcp22SourcesByDst[dst]
			if sources == nil {
				sources = make(map[string]bool, len(devices))
				tcp22SourcesByDst[dst] = sources
			}
			for _, src := range devices {
				sources[src] = true
			}
		}
	}
	for _, dg := range plan.DeviceGrants {
		if dg.Port != "tcp:22" || len(dg.Devices) == 0 {
			continue
		}
		sources := tcp22SourcesByDst[dg.Destination]
		if sources == nil {
			sources = make(map[string]bool, len(dg.Devices))
			tcp22SourcesByDst[dg.Destination] = sources
		}
		for _, src := range dg.Devices {
			sources[src] = true
		}
	}
	for _, pin := range pins {
		action, period := pin.action()
		s := sshAccessStatus{Source: pin.Source, Destination: pin.Destination, User: pin.User, Action: action, CheckPeriod: period}
		src, srcOK := receipts[pin.Source]
		dst, dstOK := receipts[pin.Destination]
		switch {
		case !srcOK || src.Fingerprint != pin.SourceFingerprint:
			s.Reason = "source device identity does not match pin"
		case !dstOK || dst.Fingerprint != pin.DestinationFingerprint:
			s.Reason = "destination device identity does not match pin"
		case !planDevices[pin.Source] || !planDevices[pin.Destination]:
			s.Reason = "device not approved in plan"
		case tcp22SourcesByDst[pin.Destination][pin.Source]:
			s.Active = true
		default:
			s.Reason = "no tcp:22 grant from a team containing the source"
		}
		out = append(out, s)
	}
	return out
}

func (w *workflow) compileAccess(plan accessPlan) (string, error) {
	return w.compileAccessWithSSH(plan, w.allSSHAccess(nil), w.allSSHIdentityAccess(nil))
}

func (w *workflow) compileAccessWithSSH(plan accessPlan, devicePins []sshAccessPin, identityRules []sshIdentityAccess) (string, error) {
	return w.compileAccessWithDynamicAndServices(plan, devicePins, identityRules, nil, w.state.Services)
}

func (w *workflow) compileAccessWithSSHAndServices(plan accessPlan, devicePins []sshAccessPin, identityRules []sshIdentityAccess, services []serviceDefinition) (string, error) {
	return w.compileAccessWithDynamicAndServices(plan, devicePins, identityRules, nil, services)
}

func (w *workflow) compileAccessWithDynamic(plan accessPlan, devicePins []sshAccessPin, identityRules []sshIdentityAccess, dynOverride *dynamicPolicy) (string, error) {
	return w.compileAccessWithDynamicAndServices(plan, devicePins, identityRules, dynOverride, w.state.Services)
}

func (w *workflow) compileAccessWithDynamicAndServices(plan accessPlan, devicePins []sshAccessPin, identityRules []sshIdentityAccess, dynOverride *dynamicPolicy, services []serviceDefinition) (string, error) {
	raw, err := compileAccess(plan, w.state.Receipts)
	if err != nil {
		return raw, err
	}
	pins := w.sshPinsForWithServices(plan, w.state.Receipts, devicePins, identityRules, services)
	dynPol := w.activeDynamicPolicy()
	if dynOverride != nil {
		dynPol = *dynOverride
	}
	dynCompiled := w.compileDynamicPolicyWithServices(plan, w.state.Receipts, dynPol, services)
	if len(pins) == 0 && len(w.state.InventoryGrants) == 0 && len(dynCompiled.Grants) == 0 && len(dynCompiled.SSH) == 0 {
		return raw, nil
	}
	var policy compiledPolicy
	if err = json.Unmarshal([]byte(raw), &policy); err != nil {
		return "", err
	}
	policy.Grants = append(policy.Grants, dynCompiled.Grants...)
	policy.Grants = append(policy.Grants, w.activeInventoryGrants(plan)...)
	for i, s := range sshAccessStatusFor(plan, w.state.Receipts, pins) {
		if !s.Active {
			continue
		}
		pin := pins[i]
		policy.SSH = append(policy.SSH, compiledSSH{Action: s.Action, CheckPeriod: s.CheckPeriod, Src: []string{w.state.Receipts[pin.Source].Tag}, Dst: []string{w.state.Receipts[pin.Destination].Tag}, Users: []string{pin.User}})
	}
	policy.SSH = append(policy.SSH, dynCompiled.SSH...)
	b, err := json.MarshalIndent(policy, "", "  ")
	return string(b), err
}

func policyWithoutSSH(raw string) (string, bool) {
	var v map[string]any
	if json.Unmarshal([]byte(raw), &v) != nil {
		return "", false
	}
	delete(v, "ssh")
	return digest(v), true
}
