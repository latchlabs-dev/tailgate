package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const staleOfflineThreshold = 30 * 24 * time.Hour

// deviceReadiness is a read-only 4-gate diagnostic summary explaining why a
// device can reach peers or has zero peers.
type deviceReadiness struct {
	Enrolled   bool   `json:"enrolled"`
	Approved   bool   `json:"approved"`
	ActiveTag  bool   `json:"active_tag"`
	GrantCount int    `json:"grant_count"`
	Summary    string `json:"summary"`
}

func normalizeHostname(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func duplicateHostnamesByNode(nodes []approvalNode) map[string][]string {
	byHost := make(map[string][]string, len(nodes))
	for _, n := range nodes {
		seen := make(map[string]bool, 2)
		for _, raw := range []string{n.GivenName, n.Name} {
			norm := normalizeHostname(raw)
			if norm == "" || seen[norm] {
				continue
			}
			seen[norm] = true
			byHost[norm] = append(byHost[norm], n.ID)
		}
	}
	out := make(map[string][]string)
	for _, n := range nodes {
		otherSet := make(map[string]bool)
		for _, raw := range []string{n.GivenName, n.Name} {
			norm := normalizeHostname(raw)
			if norm == "" {
				continue
			}
			for _, id := range byHost[norm] {
				if id != n.ID {
					otherSet[id] = true
				}
			}
		}
		if len(otherSet) == 0 {
			continue
		}
		others := make([]string, 0, len(otherSet))
		for id := range otherSet {
			others = append(others, id)
		}
		slices.Sort(others)
		out[n.ID] = others
	}
	return out
}

func computeStaleNode(n approvalNode, now time.Time) (bool, int) {
	if n.Online || n.LastSeen == "" || strings.HasPrefix(n.LastSeen, "0001-") {
		return false, 0
	}
	lastSeen, err := time.Parse(time.RFC3339Nano, n.LastSeen)
	if err != nil {
		return false, 0
	}
	age := now.Sub(lastSeen)
	if age <= staleOfflineThreshold {
		return false, 0
	}
	return true, int(age / (24 * time.Hour))
}

func activeGrantCounts(
	effective accessPlan,
	activeInv []compiledGrant,
	sshAccess []sshAccessStatus,
	receipts map[string]deviceReceipt,
) map[string]int {
	counts := make(map[string]int, len(effective.Devices))
	teamMembers := make(map[string][]string, len(effective.Teams))
	for _, t := range effective.Teams {
		teamMembers[t.Name] = t.Devices
	}
	for _, g := range effective.Grants {
		participants := make(map[string]bool, len(teamMembers[g.Team])+len(g.Destinations))
		for _, id := range teamMembers[g.Team] {
			participants[id] = true
		}
		for _, id := range g.Destinations {
			participants[id] = true
		}
		for id := range participants {
			counts[id]++
		}
	}
	for _, dg := range effective.DeviceGrants {
		participants := make(map[string]bool, len(dg.Devices)+1)
		for _, id := range dg.Devices {
			participants[id] = true
		}
		if dg.Destination != "" {
			participants[dg.Destination] = true
		}
		for id := range participants {
			counts[id]++
		}
	}
	for _, tg := range effective.Transport {
		participants := make(map[string]bool, len(tg.Sources)+1)
		for _, id := range tg.Sources {
			participants[id] = true
		}
		if tg.Destination != "" {
			participants[tg.Destination] = true
		}
		for id := range participants {
			counts[id]++
		}
	}
	if len(activeInv) > 0 {
		tagToID := make(map[string]string, len(receipts))
		for id, r := range receipts {
			if r.Tag != "" {
				tagToID[r.Tag] = id
			}
		}
		for _, ig := range activeInv {
			participants := make(map[string]bool)
			for _, tag := range ig.Src {
				if id, ok := tagToID[tag]; ok {
					participants[id] = true
				}
			}
			for _, tag := range ig.Dst {
				if id, ok := tagToID[tag]; ok {
					participants[id] = true
				}
			}
			for id := range participants {
				counts[id]++
			}
		}
	}
	for _, s := range sshAccess {
		if !s.Active {
			continue
		}
		counts[s.Source]++
		if s.Destination != s.Source {
			counts[s.Destination]++
		}
	}
	return counts
}

func computeDeviceReadiness(
	n approvalNode,
	ok bool,
	reason string,
	inPlan bool,
	receipt deviceReceipt,
	hasReceipt bool,
	q quarantinedDevice,
	isQ bool,
	companyApproved bool,
	grantCount int,
) *deviceReadiness {
	enrolled := true
	approved := (inPlan && hasReceipt) || companyApproved
	hasActiveReceiptTag := inPlan && hasReceipt && !isQ && ok &&
		approvalTag.MatchString(receipt.Tag) &&
		len(n.Tags) == 1 && n.Tags[0] == receipt.Tag

	effectiveGrants := 0
	if hasActiveReceiptTag {
		effectiveGrants = grantCount
	}

	var summary string
	switch {
	case isQ:
		qReason := q.Reason
		if qReason == "" {
			qReason = reason
		}
		if qReason != "" {
			summary = "Quarantined: " + qReason
		} else {
			summary = "Quarantined"
		}
	case !approved:
		if ok {
			summary = "Waiting for company/admin approval"
		} else if reason != "" {
			summary = reason
		} else {
			summary = "Not eligible for approval"
		}
	case !hasActiveReceiptTag:
		if !inPlan || !hasReceipt {
			summary = "Company request approved — automatic device admission pending"
		} else if receipt.PendingRenewal != "" || (receipt.Fingerprint == nodeFingerprint(n) && (len(n.Tags) != 1 || n.Tags[0] != receipt.Tag)) {
			summary = "Reauthentication tag pending"
		} else if reason != "" {
			summary = reason
		} else {
			summary = "Approval tag not active"
		}
	case effectiveGrants == 0:
		summary = "Approved but has 0 service grants — assign a service or group"
	case effectiveGrants == 1:
		summary = "Ready (1 grant)"
	default:
		summary = fmt.Sprintf("Ready (%d grants)", effectiveGrants)
	}

	return &deviceReadiness{
		Enrolled:   enrolled,
		Approved:   approved,
		ActiveTag:  hasActiveReceiptTag,
		GrantCount: effectiveGrants,
		Summary:    summary,
	}
}
