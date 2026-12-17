package main

import (
	"errors"
	"slices"
	"strings"
)

// An identity rule selects receipts for an exact Google account. The saved
// user service permission supplies the TCP grant, and the plan and receipts
// still decide whether an individual device may log in.
type sshIdentityAccess struct {
	Subject                string `json:"source_subject"`
	Email                  string `json:"source_email"`
	Destination            string `json:"destination_id"`
	DestinationFingerprint string `json:"destination_fingerprint"`
	User                   string `json:"user"`
	// Action must be "accept" (the default). Headscale 0.29.x check mode needs a
	// user-owned source, and Tailgate-approved sources are tagged devices.
	Action      string `json:"action,omitempty"`
	CheckPeriod string `json:"check_period,omitempty"`
}

type sshIdentityRuleKey struct {
	Subject                string
	Email                  string
	Destination            string
	DestinationFingerprint string
	User                   string
}

func (rule sshIdentityAccess) key() sshIdentityRuleKey {
	return sshIdentityRuleKey{
		Subject:                rule.Subject,
		Email:                  rule.Email,
		Destination:            rule.Destination,
		DestinationFingerprint: rule.DestinationFingerprint,
		User:                   rule.User,
	}
}

func (rule sshIdentityAccess) action() (string, string) {
	return "accept", ""
}

func (w *workflow) validateSSHIdentityAccess(rules []sshIdentityAccess) error {
	if len(rules) > 128 {
		return errors.New("too many SSH identity rules")
	}
	seen := map[sshIdentityRuleKey]bool{}
	for _, rule := range rules {
		local, domain, ok := strings.Cut(rule.Email, "@")
		if rule.User == "root" {
			return errors.New("root host account is forbidden")
		}
		if !ok || local == "" || !w.domains[domain] || strings.ToLower(rule.Email) != rule.Email ||
			strings.ContainsAny(rule.Email, " \t\r\n") || !googleMemberSubject.MatchString(rule.Subject) ||
			!idPattern.MatchString(rule.Destination) || !sha256Hex.MatchString(rule.DestinationFingerprint) ||
			!sshAccount.MatchString(rule.User) {
			return errors.New("invalid SSH identity rule")
		}
		switch rule.Action {
		case "", "accept":
			if rule.CheckPeriod != "" {
				return errors.New("SSH check_period is not supported")
			}
		case "check":
			// Every Tailgate-approved source is a tagged device without a user
			// owner; Headscale 0.29.x refuses check mode for such sources at
			// login time, so a check rule would look active but never admit anyone.
			return errors.New("SSH action check is unsupported for Tailgate-approved (tagged) sources; use accept")
		default:
			return errors.New("SSH action must be accept")
		}
		k := rule.key()
		if seen[k] {
			return errors.New("duplicate SSH identity rule")
		}
		seen[k] = true
	}
	return nil
}

func (rule sshIdentityAccess) matches(owner user, providerID string) bool {
	return owner.Provider == "oidc" && owner.Email == rule.Email && googleSubject(providerID) == rule.Subject
}

func (rule sshIdentityAccess) matchesDestination(receipt deviceReceipt) bool {
	return receipt.Fingerprint == rule.DestinationFingerprint && !expiredAt(receipt.effectiveExpiry())
}

func (w *workflow) allSSHAccess(override *[]sshAccessPin) []sshAccessPin {
	ledger := w.state.SSHAccess
	if override != nil {
		ledger = *override
	}
	if len(ledger) == 0 {
		return w.sshAccess
	}
	if len(w.sshAccess) == 0 {
		return ledger
	}
	merged := make([]sshAccessPin, 0, len(w.sshAccess)+len(ledger))
	seen := make(map[sshAccessPinKey]bool, len(w.sshAccess)+len(ledger))
	for _, pin := range w.sshAccess {
		k := pin.key()
		if !seen[k] {
			seen[k] = true
			merged = append(merged, pin)
		}
	}
	for _, pin := range ledger {
		k := pin.key()
		if !seen[k] {
			seen[k] = true
			merged = append(merged, pin)
		}
	}
	return merged
}

func (w *workflow) allSSHIdentityAccess(override *[]sshIdentityAccess) []sshIdentityAccess {
	ledger := w.state.SSHIdentityAccess
	if override != nil {
		ledger = *override
	}
	if len(ledger) == 0 {
		return w.sshIdentityAccess
	}
	if len(w.sshIdentityAccess) == 0 {
		return ledger
	}
	merged := make([]sshIdentityAccess, 0, len(w.sshIdentityAccess)+len(ledger))
	seen := make(map[sshIdentityRuleKey]bool, len(w.sshIdentityAccess)+len(ledger))
	for _, rule := range w.sshIdentityAccess {
		k := rule.key()
		if !seen[k] {
			seen[k] = true
			merged = append(merged, rule)
		}
	}
	for _, rule := range ledger {
		k := rule.key()
		if !seen[k] {
			seen[k] = true
			merged = append(merged, rule)
		}
	}
	return merged
}

func (w *workflow) sshPins(plan accessPlan, receipts map[string]deviceReceipt) []sshAccessPin {
	return w.sshPinsFor(plan, receipts, w.allSSHAccess(nil), w.allSSHIdentityAccess(nil))
}

func (w *workflow) sshPinsFor(plan accessPlan, receipts map[string]deviceReceipt, devicePins []sshAccessPin, identityRules []sshIdentityAccess) []sshAccessPin {
	return w.sshPinsForWithServices(plan, receipts, devicePins, identityRules, w.state.Services)
}

func (w *workflow) sshPinsForWithServices(plan accessPlan, receipts map[string]deviceReceipt, devicePins []sshAccessPin, identityRules []sshIdentityAccess, services []serviceDefinition) []sshAccessPin {
	if len(identityRules) == 0 {
		return devicePins
	}
	pins := slices.Clone(devicePins)
	seen := make(map[sshAccessPinKey]bool, len(pins))
	for _, pin := range pins {
		seen[pin.key()] = true
	}
	type sshIdentityKey struct {
		email   string
		subject string
	}
	rulesByIdentity := make(map[sshIdentityKey][]sshIdentityAccess, len(identityRules))
	for _, rule := range identityRules {
		if w.hasRevokedRequestLocked(rule.Subject) {
			continue
		}
		key := sshIdentityKey{email: rule.Email, subject: rule.Subject}
		rulesByIdentity[key] = append(rulesByIdentity[key], rule)
	}
	devices := slices.Sorted(slices.Values(plan.Devices))
	for _, source := range devices {
		receipt := receipts[source]
		if receipt.excludesUserGrants() || expiredAt(receipt.effectiveExpiry()) || receipt.Original.Provider != "oidc" {
			continue
		}
		rules := rulesByIdentity[sshIdentityKey{email: receipt.Original.Email, subject: googleSubject(receipt.ProviderID)}]
		for _, rule := range rules {
			if source == rule.Destination || !rule.matchesDestination(receipts[rule.Destination]) || isPrivilegedService(services, rule.Destination, "tcp:22") {
				continue
			}
			action, period := rule.action()
			pin := sshAccessPin{
				Source: source, SourceFingerprint: receipt.Fingerprint,
				Destination: rule.Destination, DestinationFingerprint: rule.DestinationFingerprint,
				User: rule.User, Action: action, CheckPeriod: period,
			}
			k := pin.key()
			if !seen[k] {
				seen[k] = true
				pins = append(pins, pin)
			}
		}
	}
	return pins
}

// A verified SSH identity can admit a device without a company approval only
// when it already has a saved TCP 22 grant to the pinned, approved destination.
// The caller enforces normal node eligibility and automatic admission exclusions.
func (w *workflow) canAdmitSSHIdentity(n approvalNode) bool {
	for _, rule := range w.allSSHIdentityAccess(nil) {
		if w.hasRevokedRequestLocked(rule.Subject) ||
			!rule.matches(n.UserIdentity.user, n.UserIdentity.ProviderID) ||
			!slices.Contains(w.state.Plan.Devices, rule.Destination) ||
			!rule.matchesDestination(w.state.Receipts[rule.Destination]) ||
			isPrivilegedService(w.state.Services, rule.Destination, "tcp:22") {
			continue
		}
		id := permissionIdentity(n.UserIdentity.ProviderID)
		for _, entry := range w.state.UserAccess {
			if entry.Destination == rule.Destination && entry.Port == "tcp:22" && slices.Contains(entry.Users, id) {
				return true
			}
		}
	}
	return false
}
