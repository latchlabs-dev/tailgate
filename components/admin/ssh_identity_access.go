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
}

func (w *workflow) validateSSHIdentityAccess(rules []sshIdentityAccess) error {
	if len(rules) > 128 {
		return errors.New("too many SSH identity rules")
	}
	seen := map[sshIdentityAccess]bool{}
	for _, rule := range rules {
		local, domain, ok := strings.Cut(rule.Email, "@")
		if !ok || local == "" || !w.domains[domain] || strings.ToLower(rule.Email) != rule.Email ||
			strings.ContainsAny(rule.Email, " \t\r\n") || !googleMemberSubject.MatchString(rule.Subject) ||
			!idPattern.MatchString(rule.Destination) || !sha256Hex.MatchString(rule.DestinationFingerprint) ||
			!sshAccount.MatchString(rule.User) || rule.User == "root" || seen[rule] {
			return errors.New("invalid SSH identity rule")
		}
		seen[rule] = true
	}
	return nil
}

func (rule sshIdentityAccess) matches(owner user, providerID string) bool {
	return owner.Provider == "oidc" && owner.Email == rule.Email && googleSubject(providerID) == rule.Subject
}

func (rule sshIdentityAccess) matchesDestination(receipt deviceReceipt) bool {
	return receipt.Fingerprint == rule.DestinationFingerprint && !expiredAt(receipt.effectiveExpiry())
}

func (w *workflow) sshPins(plan accessPlan, receipts map[string]deviceReceipt) []sshAccessPin {
	if len(w.sshIdentityAccess) == 0 {
		return w.sshAccess
	}
	pins := slices.Clone(w.sshAccess)
	seen := make(map[sshAccessPin]bool, len(pins))
	for _, pin := range pins {
		seen[pin] = true
	}
	type sshIdentityKey struct {
		email   string
		subject string
	}
	rulesByIdentity := make(map[sshIdentityKey][]sshIdentityAccess, len(w.sshIdentityAccess))
	for _, rule := range w.sshIdentityAccess {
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
			if source == rule.Destination || !rule.matchesDestination(receipts[rule.Destination]) || isPrivilegedService(w.state.Services, rule.Destination, "tcp:22") {
				continue
			}
			pin := sshAccessPin{
				Source: source, SourceFingerprint: receipt.Fingerprint,
				Destination: rule.Destination, DestinationFingerprint: rule.DestinationFingerprint,
				User: rule.User, Action: "accept",
			}
			if !seen[pin] {
				seen[pin] = true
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
	for _, rule := range w.sshIdentityAccess {
		if !rule.matches(n.UserIdentity.user, n.UserIdentity.ProviderID) ||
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
