package main

import (
	"errors"
	"slices"
	"strings"
)

type transportGrant struct {
	Kind        string   `json:"kind"`
	Sources     []string `json:"source_ids"`
	Destination string   `json:"destination_id"`
}

func validateTransport(grants []transportGrant, approved map[string]bool, w *workflow) error {
	if len(grants) > 32 {
		return errors.New("too many transport grants")
	}
	seen := map[[2]string]bool{}
	for _, grant := range grants {
		if grant.Kind != "exit-node" && grant.Kind != "peer-relay" {
			return errors.New("transport grant kind requires exit-node or peer-relay")
		}
		if !approved[grant.Destination] || w.workloads[grant.Destination].ID == "" {
			return errors.New("transport destination must be an approved pinned workload")
		}
		if len(grant.Sources) == 0 || len(grant.Sources) > 64 {
			return errors.New("transport grant requires 1 to 64 source devices")
		}
		key := [2]string{grant.Kind, grant.Destination}
		if seen[key] {
			return errors.New("duplicate transport grant for this role and destination")
		}
		seen[key] = true
		slices.Sort(grant.Sources)
		for i, id := range grant.Sources {
			if !approved[id] || id == grant.Destination || (i > 0 && id == grant.Sources[i-1]) {
				return errors.New("transport sources must be distinct approved devices other than the destination")
			}
		}
	}
	slices.SortFunc(grants, func(a, b transportGrant) int {
		return strings.Compare(a.Kind+"/"+a.Destination, b.Kind+"/"+b.Destination)
	})
	return nil
}

func (grant transportGrant) compile(receipts map[string]deviceReceipt) (compiledGrant, error) {
	destination := receipts[grant.Destination]
	if len(grant.Sources) == 0 || !destination.Workload || !approvalTag.MatchString(destination.Tag) {
		return compiledGrant{}, errors.New("missing pinned transport destination receipt")
	}
	var rule compiledGrant
	for _, id := range grant.Sources {
		receipt := receipts[id]
		if !approvalTag.MatchString(receipt.Tag) {
			return compiledGrant{}, errors.New("missing transport source receipt")
		}
		rule.Src = append(rule.Src, receipt.Tag)
	}
	slices.Sort(rule.Src)
	switch grant.Kind {
	case "exit-node":
		rule.Dst = []string{"autogroup:internet"}
		rule.IP = []string{"*"}
		rule.Via = []string{destination.Tag}
	case "peer-relay":
		rule.Dst = []string{destination.Tag}
		rule.App = map[string][]any{"tailscale.com/cap/relay": {}}
	default:
		return compiledGrant{}, errors.New("unknown transport grant kind")
	}
	return rule, nil
}

func transportWithoutDevice(grants []transportGrant, id string) []transportGrant {
	var remaining []transportGrant
	for _, grant := range grants {
		if grant.Destination == id {
			continue
		}
		grant.Sources = slices.DeleteFunc(slices.Clone(grant.Sources), func(source string) bool { return source == id })
		if len(grant.Sources) > 0 {
			remaining = append(remaining, grant)
		}
	}
	return remaining
}
