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
	"strings"
	"syscall"
	"time"
)

// The exporter controls membership labels only. Operators own identity groups,
// node fingerprints, selectors and allowed protocols in the trusted workflow config.
type inventoryAccessConfig struct {
	PublisherUID  *uint32             `json:"publisher_uid,omitempty"`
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
	if err != nil {
		return data, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	publisher := ok && c.PublisherUID != nil && stat.Uid == *c.PublisherUID && info.Mode().IsRegular() && info.Mode().Perm()&0027 == 0
	if !publisher && !trustedWorkloadConfig(info) {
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

func (w *workflow) inventoryGrants(data inventorySnapshot) ([]compiledGrant, []inventoryAccessRule) {
	return w.inventoryGrantsFor(w.effectiveBaselinePlan(), data)
}

func (w *workflow) inventoryGrantsFor(plan accessPlan, data inventorySnapshot) ([]compiledGrant, []inventoryAccessRule) {
	c := w.inventoryAccess
	var grants []compiledGrant
	var origins []inventoryAccessRule
	for _, rule := range c.Rules {
		var src, dst []string
		for _, id := range plan.Devices {
			r := w.state.Receipts[id]
			if !r.Workload && r.Original.Provider == "oidc" && !expiredAt(r.Expiry) && w.approvedRequestForIdentity(r.Original.Email, r.ProviderID) != nil && slices.Contains(c.Groups[rule.Group], googleSubject(r.ProviderID)) {
				src = append(src, r.Tag)
			}
		}
		for external, b := range c.Bindings {
			r := w.state.Receipts[b.Node]
			if data.Identities[external] == b.ExternalFingerprint && r.Fingerprint == b.Fingerprint && slices.Contains(plan.Devices, b.Node) && !expiredAt(r.Expiry) && slices.Contains(data.Devices[external], rule.Tag) {
				dst = append(dst, r.Tag)
			}
		}
		if len(src) > 0 && len(dst) > 0 {
			slices.Sort(src)
			slices.Sort(dst)
			origins = append(origins, rule)
			grants = append(grants, compiledGrant{Src: src, Dst: dst, IP: rule.Ports})
		}
	}
	return grants, origins
}

func (w *workflow) activeInventoryGrants(plan accessPlan) []compiledGrant {
	now := time.Now()
	return w.activeInventoryGrantsFor(plan, w.state.InventoryGrants, w.state.InventoryExpires, w.guardReady(now), now)
}

func (w *workflow) activeInventoryGrantsFor(plan accessPlan, grants []compiledGrant, expires int64, guardOK bool, now time.Time) []compiledGrant {
	if len(grants) == 0 || w.inventoryAccess == nil || !guardOK || now.Unix() >= expires {
		return nil
	}
	active := map[string]bool{}
	sources := map[string]bool{}
	for _, id := range plan.Devices {
		r := w.state.Receipts[id]
		active[r.Tag] = !expiredAt(r.Expiry)
		sources[r.Tag] = active[r.Tag] && !r.Workload && w.approvedRequestForIdentity(r.Original.Email, r.ProviderID) != nil
	}
	filter := func(tags []string, allowed map[string]bool) []string {
		var out []string
		for _, t := range tags {
			if allowed[t] {
				out = append(out, t)
			}
		}
		return out
	}
	var out []compiledGrant
	for _, g := range grants {
		g.Src = filter(g.Src, sources)
		g.Dst = filter(g.Dst, active)
		if len(g.Src) > 0 && len(g.Dst) > 0 {
			out = append(out, g)
		}
	}
	return out
}

type inventoryComputedState struct {
	grants      []compiledGrant
	origins     []inventoryAccessRule
	generation  string
	digest      string
	expires     int64
	applyMeta   bool
	metaChanged bool
}

// computeInventoryState computes the next inventory grants and generation
// metadata purely from a pre-loaded snapshot and effectivePlan.
// Caller must hold w.mu (read or write).
func (w *workflow) computeInventoryState(effective accessPlan, guardOK, loaded bool, data inventorySnapshot, loadErr error, now time.Time) inventoryComputedState {
	out := inventoryComputedState{
		generation: w.state.InventoryGeneration,
		digest:     w.state.InventoryDigest,
		expires:    w.state.InventoryExpires,
	}
	c := w.inventoryAccess
	if c == nil || !guardOK || !loaded {
		return out
	}
	if loadErr == nil {
		prior, _ := time.Parse(time.RFC3339Nano, w.state.InventoryGeneration)
		hash := digest(data)
		if data.Generated.Before(prior) || (data.Generated.Equal(prior) && hash != w.state.InventoryDigest) {
			if data.Generated.Equal(prior) && w.state.InventoryDigest != "conflict" {
				out.digest = "conflict"
				out.applyMeta = true
				out.metaChanged = true
			}
			log.Printf("inventory access: inventory snapshot rolled back or conflicts with accepted generation")
		} else {
			deadline := data.Generated.Add(time.Duration(c.MaxAgeSeconds) * time.Second).Unix()
			next, origins := w.inventoryGrantsFor(effective, data)
			tags := map[string]bool{}
			for _, grant := range next {
				for _, t := range grant.Src {
					tags[t] = true
				}
				for _, t := range grant.Dst {
					tags[t] = true
				}
			}
			for _, r := range w.state.Receipts {
				if !tags[r.Tag] {
					continue
				}
				if until, err := time.Parse(time.RFC3339Nano, r.Expiry); err == nil && !until.IsZero() && until.Unix() < deadline {
					deadline = until.Unix()
				}
			}
			if now.Unix() >= deadline {
				next = nil
				origins = nil
			}
			out.applyMeta = true
			out.generation = data.Generated.UTC().Format(time.RFC3339Nano)
			out.digest = hash
			out.expires = deadline
			out.metaChanged = w.state.InventoryDigest != hash || deadline != w.state.InventoryExpires || w.state.InventoryGeneration != out.generation
			out.grants = next
			out.origins = origins
		}
	}
	if len(out.grants) > 0 && digest(out.grants) != digest(w.state.InventoryGrants) {
		candidate := w.state
		candidate.InventoryGrants = out.grants
		candidate.InventoryOrigins = out.origins
		encoded, err := json.MarshalIndent(candidate, "", "  ")
		if err != nil || len(encoded) > maxResponse-4096 {
			log.Print("inventory access exceeds ledger capacity; withdrawing derived grants")
			out.grants = nil
			out.origins = nil
		}
	}
	return out
}

// Called under the workflow lock after the live policy and receipts pass their guards.
func (a *app) syncInventoryAccess(ctx context.Context) error {
	w := a.workflow
	var next []compiledGrant
	var origins []inventoryAccessRule
	updated := false
	if c := w.inventoryAccess; c != nil && w.guardReady(time.Now()) {
		data, err := c.load(time.Now())
		if err == nil {
			prior, _ := time.Parse(time.RFC3339Nano, w.state.InventoryGeneration)
			hash := digest(data)
			if data.Generated.Before(prior) || (data.Generated.Equal(prior) && hash != w.state.InventoryDigest) {
				if data.Generated.Equal(prior) && w.state.InventoryDigest != "conflict" {
					// Neither version can reauthorize the device until a newer source read.
					w.state.InventoryDigest = "conflict"
					updated = true
				}
				err = errors.New("inventory snapshot rolled back or conflicts with accepted generation")
			} else {
				deadline := data.Generated.Add(time.Duration(c.MaxAgeSeconds) * time.Second).Unix()
				next, origins = w.inventoryGrants(data)
				tags := map[string]bool{}
				for _, grant := range next {
					for _, t := range grant.Src {
						tags[t] = true
					}
					for _, t := range grant.Dst {
						tags[t] = true
					}
				}
				for _, r := range w.state.Receipts {
					if !tags[r.Tag] {
						continue
					}
					if until, err := time.Parse(time.RFC3339Nano, r.Expiry); err == nil && !until.IsZero() && until.Unix() < deadline {
						deadline = until.Unix()
					}
				}
				if time.Now().Unix() >= deadline {
					next = nil
					origins = nil
				}
				updated = w.state.InventoryDigest != hash || deadline != w.state.InventoryExpires
				w.state.InventoryGeneration = data.Generated.UTC().Format(time.RFC3339Nano)
				w.state.InventoryDigest = hash
				w.state.InventoryExpires = deadline
			}
		}
		if err != nil {
			log.Printf("inventory access: %v", err)
		}
	}
	return a.setInventoryGrants(ctx, next, origins, updated)
}

func (w *workflow) guardReady(now time.Time) bool {
	// The independent watchdog identifies the exact ledger it is supervising.
	f, err := os.Open(w.guardHeartbeat)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	age := now.Sub(info.ModTime())
	return err == nil && age >= 0 && age < 45*time.Second && strings.TrimSpace(string(raw)) == w.store.path
}

func (a *app) setInventoryGrants(ctx context.Context, next []compiledGrant, origins []inventoryAccessRule, updated bool) error {
	w := a.workflow
	if len(next) > 0 && digest(next) != digest(w.state.InventoryGrants) {
		candidate := w.state
		candidate.InventoryGrants = next
		candidate.InventoryOrigins = origins
		encoded, err := json.MarshalIndent(candidate, "", "  ")
		// Leave room for the intent marker and the final audit entry. A
		// configuration which cannot fit withdraws only derived grants.
		if err != nil || len(encoded) > maxResponse-4096 {
			log.Print("inventory access exceeds ledger capacity; withdrawing derived grants")
			next = nil
			origins = nil
		}
	}
	same := digest(next) == digest(w.state.InventoryGrants)
	if same && len(next) > 0 {
		expected, err := w.compileAccess(w.state.Plan)
		if err != nil {
			return a.blockWorkflow("Cannot verify inventory policy")
		}
		expectedHash, _ := canonicalPolicy(expected)
		same = expectedHash == w.state.PolicyHash
	}
	if same {
		if updated || digest(origins) != digest(w.state.InventoryOrigins) {
			w.state.InventoryOrigins = origins
			if err := w.store.write(w.state); err != nil {
				return a.blockWorkflow("Inventory generation persistence failed")
			}
		}
		return nil
	}
	w.state.InventoryGrants = next
	w.state.InventoryOrigins = origins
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

// Project the same persisted grants that were installed. Keep inherited
// recipients out of editable direct permissions and future plan compilation.
type inventoryAudience struct {
	Rule         inventoryAccessRule `json:"rule"`
	Users        []string            `json:"users"`
	Destinations []string            `json:"destinations"`
}

func (a *app) inventoryAudience(ctx context.Context) ([]inventoryAudience, bool) {
	w := a.workflow
	if len(w.state.InventoryGrants) == 0 {
		return nil, w.state.Pending == "inventory-access" || w.state.Pending == "inventory-withdrawal"
	}
	raw, err := a.currentPolicy(ctx)
	hash, hashErr := canonicalPolicy(raw)
	var live compiledPolicy
	effective := w.effectiveBaselinePlan()
	base := len(effective.Grants) + len(effective.Transport)
	if err != nil || hashErr != nil || hash != w.state.PolicyHash || json.Unmarshal([]byte(raw), &live) != nil || base > len(live.Grants) {
		return nil, true
	}
	includes := func(all, subset []string) bool {
		for _, t := range subset {
			if !slices.Contains(all, t) {
				return false
			}
		}
		return true
	}
	var out []inventoryAudience
	for _, g := range live.Grants[base:] {
		row := inventoryAudience{Rule: inventoryAccessRule{Ports: g.IP}}
		for i, saved := range w.state.InventoryGrants {
			if i < len(w.state.InventoryOrigins) && slices.Equal(g.IP, saved.IP) && includes(saved.Src, g.Src) && includes(saved.Dst, g.Dst) {
				if row.Rule.Group != "" {
					row.Rule = inventoryAccessRule{Ports: g.IP}
					break
				}
				row.Rule = w.state.InventoryOrigins[i]
			}
		}
		for _, id := range effective.Devices {
			r := w.state.Receipts[id]
			if slices.Contains(g.Dst, r.Tag) {
				row.Destinations = append(row.Destinations, id)
			}
			if slices.Contains(g.Src, r.Tag) {
				user := permissionIdentity(r.ProviderID)
				if user != "" && !slices.Contains(row.Users, user) {
					row.Users = append(row.Users, user)
				}
			}
		}
		if len(row.Users) > 0 && len(row.Destinations) > 0 {
			out = append(out, row)
		}
	}
	return out, false
}

// Withdraw using the pinned ledger, even if a later workflow config cannot load.
// Keep only the verified base prefix of the installed packet policy, preserving
// its existing SSH rules. An interrupted transaction or corrupt ledger has no
// safe baseline and requires verified denial followed by operator recovery.
func (a *app) withdrawFromLedger(ctx context.Context, path string) error {
	store, err := openPrivateState(path)
	if err != nil {
		return err
	}
	defer store.close()
	w := &workflow{store: store}
	ok, err := store.read(&w.state)
	if err != nil || !ok || w.state.Version != 1 {
		if err := a.putPolicy(ctx, `{"grants":[],"tagOwners":{}}`); err != nil {
			return err
		}
		return errors.New("verified emergency denial; repair the pinned ledger")
	}
	a.workflow = w
	return a.withdrawInventory(ctx)
}
func (a *app) withdrawInventory(ctx context.Context) error {
	w := a.workflow
	store := w.store
	if w.state.Pending != "" || w.state.Blocked != "" && !w.state.DenialVerified {
		return a.blockWorkflow("Interrupted transition during independent withdrawal")
	}
	if len(w.state.InventoryGrants) == 0 {
		if err := a.checkInstalledBaseline(ctx); err != nil {
			return a.blockWorkflow("Installed policy differs from the pinned baseline")
		}
		return nil
	}
	raw, err := a.currentPolicy(ctx)
	if err != nil {
		return err
	}
	hash, err := canonicalPolicy(raw)
	if err != nil || hash != w.state.PolicyHash {
		return a.blockWorkflow("Policy drift during independent withdrawal")
	}
	var live, baseline compiledPolicy
	base, err := compileAccess(w.effectiveBaselinePlan(), w.state.Receipts)
	if err != nil || json.Unmarshal([]byte(base), &baseline) != nil || json.Unmarshal([]byte(raw), &live) != nil ||
		len(live.Grants) < len(baseline.Grants) || digest(live.Grants[:len(baseline.Grants)]) != digest(baseline.Grants) {
		return a.blockWorkflow("Unverified baseline during independent withdrawal")
	}
	live.Grants = baseline.Grants
	reduced, err := json.Marshal(live)
	if err != nil {
		return err
	}
	w.state.Pending = "inventory-withdrawal"
	if err = store.write(w.state); err != nil {
		return a.blockWorkflow("Inventory withdrawal intent failed")
	}
	if err = a.putPolicy(ctx, string(reduced)); err != nil {
		return a.blockWorkflow("Inventory withdrawal enforcement failed")
	}
	w.state.InventoryGrants = nil
	w.state.InventoryOrigins = nil
	w.state.InventoryExpires = 0
	w.state.Pending = ""
	w.state.PolicyHash, _ = canonicalPolicy(string(reduced))
	w.state.Revision++
	w.record("system", "independent inventory withdrawal", "")
	return store.write(w.state)
}

// Read-only checks can race an active writer. The watchdog re-reads the
// ledger before fencing, then withdrawal repeats the check under its lock.
func (a *app) verifyInventoryBaseline(ctx context.Context, path string) error {
	w := &workflow{store: &privateState{path: path}}
	ok, err := w.store.read(&w.state)
	if err != nil || !ok || w.state.Version != 1 || w.state.Pending != "" || len(w.state.InventoryGrants) > 0 {
		return errors.New("inventory baseline unavailable")
	}
	a.workflow = w
	return a.checkInstalledBaseline(ctx)
}
func (a *app) checkInstalledBaseline(ctx context.Context) error {
	w := a.workflow
	if w.state.PolicyHash == "" {
		return a.policyGuard(ctx)
	}
	raw, err := a.currentPolicy(ctx)
	if err != nil {
		return err
	}
	hash, err := canonicalPolicy(raw)
	var live, baseline compiledPolicy
	expected, compileErr := compileAccess(w.effectiveBaselinePlan(), w.state.Receipts)
	if err != nil || hash != w.state.PolicyHash || compileErr != nil || json.Unmarshal([]byte(expected), &baseline) != nil || json.Unmarshal([]byte(raw), &live) != nil || digest(baseline.Grants) != digest(live.Grants) {
		return errors.New("installed policy contains unverified permissions")
	}
	return nil
}
