package main

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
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

var sshAccount = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

const defaultCheckPeriod = "12h"

func validateSSHAccess(pins []sshAccessPin) error {
	if len(pins) > 128 {
		return errors.New("too many SSH access pins")
	}
	seen := map[sshAccessPin]bool{}
	for _, p := range pins {
		if !idPattern.MatchString(p.Source) || !idPattern.MatchString(p.Destination) || p.Source == p.Destination || !sha256Hex.MatchString(p.SourceFingerprint) || !sha256Hex.MatchString(p.DestinationFingerprint) || !sshAccount.MatchString(p.User) || p.User == "root" || seen[p] {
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
		seen[p] = true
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
	return w.sshAccessWith(plan, receipts)
}

func (w *workflow) sshAccessWith(plan accessPlan, receipts map[string]deviceReceipt) []sshAccessStatus {
	return sshAccessStatusFor(plan, receipts, w.sshPins(plan, receipts))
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
	raw, err := compileAccess(plan, w.state.Receipts)
	pins := w.sshPins(plan, w.state.Receipts)
	if err != nil || (len(pins) == 0 && len(w.state.InventoryGrants) == 0) {
		return raw, err
	}
	var policy compiledPolicy
	if err = json.Unmarshal([]byte(raw), &policy); err != nil {
		return "", err
	}
	policy.Grants = append(policy.Grants, w.activeInventoryGrants(plan)...)
	for i, s := range sshAccessStatusFor(plan, w.state.Receipts, pins) {
		if !s.Active {
			continue
		}
		pin := pins[i]
		policy.SSH = append(policy.SSH, compiledSSH{Action: s.Action, CheckPeriod: s.CheckPeriod, Src: []string{w.state.Receipts[pin.Source].Tag}, Dst: []string{w.state.Receipts[pin.Destination].Tag}, Users: []string{pin.User}})
	}
	b, err := json.MarshalIndent(policy, "", "  ")
	return string(b), err
}

// syncSSHAccess applies SSH pin configuration changes to the already-approved
// plan. Pins live in root-owned config, so removing one must revoke it without
// waiting for the next plan approval. Only the SSH section may differ; any
// other divergence is left to the existing guards.
func (a *app) syncSSHAccess(ctx context.Context) error {
	w := a.workflow
	w.mu.RLock()
	desired, err := w.compileAccess(w.state.Plan)
	policyHash := w.state.PolicyHash
	w.mu.RUnlock()
	if err != nil {
		return err
	}
	h, err := canonicalPolicy(desired)
	if err != nil || h == policyHash {
		return err
	}
	live, err := a.currentPolicy(ctx)
	if err != nil {
		return err
	}
	liveRest, ok1 := policyWithoutSSH(live)
	desiredRest, ok2 := policyWithoutSSH(desired)
	if !ok1 || !ok2 || liveRest != desiredRest {
		return nil
	}
	if err = a.putPolicy(ctx, desired); err != nil {
		return err
	}
	w.mu.Lock()
	w.state.PolicyHash = h
	w.state.Revision++
	w.record("system", "SSH access configuration applied", "")
	err = w.store.write(w.state)
	w.mu.Unlock()
	return err
}

func policyWithoutSSH(raw string) (string, bool) {
	var v map[string]any
	if json.Unmarshal([]byte(raw), &v) != nil {
		return "", false
	}
	delete(v, "ssh")
	return digest(v), true
}
