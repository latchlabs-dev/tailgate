package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// The exporter controls membership labels only. Operators own identity groups,
// node fingerprints, selectors and allowed protocols in the trusted workflow config.
type inventoryAccessConfig struct {
	Snapshot      string              `json:"snapshot"`
	MaxAgeSeconds int                 `json:"max_age_seconds"`
	Groups        map[string][]string `json:"groups"`
	Bindings      map[string]struct {
		ExternalFingerprint string `json:"external_fingerprint"`
		Node                string `json:"node_id"`
		Fingerprint         string `json:"fingerprint"`
	} `json:"bindings"`
	Rules []inventoryAccessRule `json:"rules"`
}

type inventoryAccessRule struct {
	Group string   `json:"group"`
	Tag   string   `json:"tag"`
	Ports []string `json:"ports"`
}

func (c *inventoryAccessConfig) validate() error {
	if c == nil {
		return nil
	}
	invalid := errors.New("invalid inventory access configuration")
	if !filepath.IsAbs(c.Snapshot) || c.MaxAgeSeconds < 1 || c.MaxAgeSeconds > 86400 || len(c.Rules) > 128 || len(c.Bindings) > 512 || len(c.Groups) > 128 {
		return invalid
	}
	nodes := map[string]bool{}
	for id, b := range c.Bindings {
		if id == "" || !sha256Hex.MatchString(b.ExternalFingerprint) || !idPattern.MatchString(b.Node) || !sha256Hex.MatchString(b.Fingerprint) || nodes[b.Node] {
			return invalid
		}
		nodes[b.Node] = true
	}
	for group, subjects := range c.Groups {
		if !teamName.MatchString(group) || len(subjects) > 512 {
			return invalid
		}
		for _, s := range subjects {
			if !googleMemberSubject.MatchString(s) {
				return invalid
			}
		}
	}
	for _, r := range c.Rules {
		if _, ok := c.Groups[r.Group]; !ok || r.Tag == "" || len(r.Ports) == 0 {
			return invalid
		}
		for _, p := range r.Ports {
			if p == "*" && len(r.Ports) == 1 {
				continue
			}
			parts := exactPort.FindStringSubmatch(p)
			if len(parts) != 3 {
				return invalid
			}
			n, err := strconv.Atoi(parts[2])
			if err != nil || n > 65535 {
				return invalid
			}
		}
	}
	return nil
}

type inventorySnapshot struct {
	Version    int                 `json:"version"`
	Generated  time.Time           `json:"generated_at"`
	Labels     map[string]string   `json:"labels,omitempty"`
	Identities map[string]string   `json:"identities"`
	Devices    map[string][]string `json:"devices"`
}

func (c *inventoryAccessConfig) load(now time.Time) (inventorySnapshot, error) {
	var data inventorySnapshot
	f, err := os.OpenFile(c.Snapshot, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return data, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !trustedWorkloadConfig(info) {
		return data, errors.New("untrusted inventory snapshot")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxResponse+1))
	if err != nil || len(raw) > maxResponse || uniqueJSON(raw) != nil {
		return data, errors.New("invalid inventory snapshot")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&data); err != nil || data.Version != 1 || data.Devices == nil || data.Generated.After(now) || now.Sub(data.Generated) > time.Duration(c.MaxAgeSeconds)*time.Second {
		return data, errors.New("invalid or expired inventory snapshot")
	}
	return data, nil
}

func (w *workflow) inventoryGrants(data inventorySnapshot) []compiledGrant {
	c := w.inventoryAccess
	var grants []compiledGrant
	for _, rule := range c.Rules {
		var src, dst []string
		for _, id := range w.state.Plan.Devices {
			r := w.state.Receipts[id]
			if !r.Workload && r.Original.Provider == "oidc" && !expiredAt(r.Expiry) && slices.Contains(c.Groups[rule.Group], googleSubject(r.ProviderID)) {
				src = append(src, r.Tag)
			}
		}
		for external, b := range c.Bindings {
			r := w.state.Receipts[b.Node]
			if data.Identities[external] == b.ExternalFingerprint && r.Fingerprint == b.Fingerprint && slices.Contains(w.state.Plan.Devices, b.Node) && !expiredAt(r.Expiry) && slices.Contains(data.Devices[external], rule.Tag) {
				dst = append(dst, r.Tag)
			}
		}
		if len(src) > 0 && len(dst) > 0 {
			slices.Sort(src)
			slices.Sort(dst)
			grants = append(grants, compiledGrant{Src: src, Dst: dst, IP: rule.Ports})
		}
	}
	return grants
}

func (w *workflow) activeInventoryGrants(plan accessPlan) []compiledGrant {
	active := map[string]bool{}
	for _, id := range plan.Devices {
		r := w.state.Receipts[id]
		active[r.Tag] = !expiredAt(r.Expiry)
	}
	filter := func(tags []string) []string {
		var out []string
		for _, t := range tags {
			if active[t] {
				out = append(out, t)
			}
		}
		return out
	}
	var out []compiledGrant
	for _, g := range w.state.InventoryGrants {
		g.Src = filter(g.Src)
		g.Dst = filter(g.Dst)
		if len(g.Src) > 0 && len(g.Dst) > 0 {
			out = append(out, g)
		}
	}
	return out
}

// Called under the workflow lock after the live policy and receipts pass their guards.
func (a *app) syncInventoryAccess(ctx context.Context) error {
	w := a.workflow
	var next []compiledGrant
	if c := w.inventoryAccess; c != nil {
		data, err := c.load(time.Now())
		if err != nil {
			log.Printf("inventory access: %v", err)
		} else {
			next = w.inventoryGrants(data)
		}
	}
	if len(next) > 0 && digest(next) != digest(w.state.InventoryGrants) {
		candidate := w.state
		candidate.InventoryGrants = next
		encoded, err := json.MarshalIndent(candidate, "", "  ")
		// Leave room for the intent marker and the final audit entry. A
		// configuration which cannot fit withdraws only derived grants.
		if err != nil || len(encoded) > maxResponse-4096 {
			log.Print("inventory access exceeds ledger capacity; withdrawing derived grants")
			next = nil
		}
	}
	if digest(next) == digest(w.state.InventoryGrants) {
		return nil
	}
	w.state.InventoryGrants = next
	policy, err := w.compileAccess(w.state.Plan)
	if err != nil {
		return a.blockWorkflow("Inventory grant compilation failed")
	}
	w.state.Pending = "inventory-access"
	if err = w.store.write(w.state); err != nil {
		return a.blockWorkflow("Inventory intent persistence failed")
	}
	if err = a.putPolicy(ctx, policy); err != nil {
		return a.blockWorkflow("Inventory access policy could not be verified")
	}
	w.state.Pending = ""
	w.state.PolicyHash, _ = canonicalPolicy(policy)
	w.state.Revision++
	w.record("system", "inventory access updated", "")
	if err = w.store.write(w.state); err != nil {
		return a.blockWorkflow("Inventory approval persistence failed")
	}
	return nil
}
