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
// node fingerprints, selectors and allowed protocols in the trusted workflow config
// or reviewed approval ledger.
type inventoryBinding struct {
	ExternalFingerprint string `json:"external_fingerprint"`
	Node                string `json:"node_id"`
	Fingerprint         string `json:"fingerprint"`
}

type inventoryPolicy struct {
	Groups   map[string][]string         `json:"groups"`
	Bindings map[string]inventoryBinding `json:"bindings"`
	Rules    []inventoryAccessRule       `json:"rules"`
}

type inventoryAccessConfig struct {
	PublisherUID  *uint32                     `json:"publisher_uid,omitempty"`
	Snapshot      string                      `json:"snapshot"`
	MaxAgeSeconds int                         `json:"max_age_seconds"`
	Groups        map[string][]string         `json:"groups"`
	Bindings      map[string]inventoryBinding `json:"bindings"`
	Rules         []inventoryAccessRule       `json:"rules"`
}

type inventoryAccessRule struct {
	Group string   `json:"group"`
	Tag   string   `json:"tag"`
	Ports []string `json:"ports"`
}

type inventoryError struct {
	Category string `json:"category"`
	Message  string `json:"message"`
}

type inventoryBindingView struct {
	ExternalID          string   `json:"external_id"`
	NodeID              string   `json:"node_id"`
	NodeName            string   `json:"node_name,omitempty"`
	Fingerprint         string   `json:"fingerprint"`
	ExternalFingerprint string   `json:"external_fingerprint"`
	Status              string   `json:"status"`
	Detail              string   `json:"detail,omitempty"`
	Tags                []string `json:"tags,omitempty"`
}

type inventorySnapshotDevice struct {
	ExternalID          string   `json:"external_id"`
	ExternalFingerprint string   `json:"external_fingerprint"`
	Tags                []string `json:"tags,omitempty"`
}

type inventoryApprovedNode struct {
	NodeID      string `json:"node_id"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

type inventoryStatusView struct {
	Configured       bool                      `json:"configured"`
	Source           string                    `json:"source"`
	GeneratedAt      string                    `json:"generated_at,omitempty"`
	MaxAgeSeconds    int                       `json:"max_age_seconds"`
	ExpiresAt        string                    `json:"expires_at,omitempty"`
	GuardReady       bool                      `json:"guard_ready"`
	GuardHeartbeatAt string                    `json:"guard_heartbeat_at,omitempty"`
	LastError        *inventoryError           `json:"last_error,omitempty"`
	Bindings         []inventoryBindingView    `json:"bindings,omitempty"`
	SnapshotDevices  []inventorySnapshotDevice `json:"snapshot_devices,omitempty"`
	ApprovedNodes    []inventoryApprovedNode   `json:"approved_nodes,omitempty"`
}

func cloneInventoryPolicy(p inventoryPolicy) inventoryPolicy {
	out := inventoryPolicy{
		Groups:   make(map[string][]string, len(p.Groups)),
		Bindings: make(map[string]inventoryBinding, len(p.Bindings)),
		Rules:    make([]inventoryAccessRule, len(p.Rules)),
	}
	for k, subjects := range p.Groups {
		cp := append([]string{}, subjects...)
		if cp == nil {
			cp = []string{}
		}
		out.Groups[k] = cp
	}
	for k, b := range p.Bindings {
		out.Bindings[k] = b
	}
	for i, r := range p.Rules {
		ports := append([]string{}, r.Ports...)
		if ports == nil {
			ports = []string{}
		}
		out.Rules[i] = inventoryAccessRule{Group: r.Group, Tag: r.Tag, Ports: ports}
	}
	return out
}

func normalizeInventoryPolicy(p inventoryPolicy) inventoryPolicy {
	out := cloneInventoryPolicy(p)
	for k, subjects := range out.Groups {
		slices.Sort(subjects)
		out.Groups[k] = slices.Compact(subjects)
	}
	for i := range out.Rules {
		slices.Sort(out.Rules[i].Ports)
		out.Rules[i].Ports = slices.Compact(out.Rules[i].Ports)
	}
	return out
}

func (p *inventoryPolicy) validate() error {
	if p == nil {
		return nil
	}
	invalid := errors.New("invalid inventory access policy")
	if len(p.Rules) > 128 || len(p.Bindings) > 512 || len(p.Groups) > 128 {
		return invalid
	}
	nodes := map[string]bool{}
	for id, b := range p.Bindings {
		if id == "" || len(id) > 256 || !sha256Hex.MatchString(b.ExternalFingerprint) || !idPattern.MatchString(b.Node) || !sha256Hex.MatchString(b.Fingerprint) || nodes[b.Node] {
			return invalid
		}
		nodes[b.Node] = true
	}
	for group, subjects := range p.Groups {
		if !teamName.MatchString(group) || len(subjects) > 512 {
			return invalid
		}
		for _, s := range subjects {
			if !googleMemberSubject.MatchString(s) {
				return invalid
			}
		}
	}
	for _, r := range p.Rules {
		if _, ok := p.Groups[r.Group]; !ok || r.Tag == "" || len(r.Tag) > 256 || len(r.Ports) == 0 || len(r.Ports) > 32 {
			return invalid
		}
		seenPorts := map[string]bool{}
		for _, port := range r.Ports {
			if seenPorts[port] {
				return invalid
			}
			seenPorts[port] = true
			if port == "*" {
				if len(r.Ports) != 1 {
					return invalid
				}
				continue
			}
			parts := exactPort.FindStringSubmatch(port)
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

func (c *inventoryAccessConfig) validate() error {
	if c == nil {
		return nil
	}
	invalid := errors.New("invalid inventory access configuration")
	if !filepath.IsAbs(c.Snapshot) || c.MaxAgeSeconds < 1 || c.MaxAgeSeconds > 86400 {
		return invalid
	}
	p := inventoryPolicy{Groups: c.Groups, Bindings: c.Bindings, Rules: c.Rules}
	if p.validate() != nil {
		return invalid
	}
	return nil
}

func (w *workflow) activeInventoryPolicy() inventoryPolicy {
	if w.state.InventoryPolicy != nil {
		return cloneInventoryPolicy(*w.state.InventoryPolicy)
	}
	if w.inventoryAccess != nil {
		return cloneInventoryPolicy(inventoryPolicy{
			Groups:   w.inventoryAccess.Groups,
			Bindings: w.inventoryAccess.Bindings,
			Rules:    w.inventoryAccess.Rules,
		})
	}
	return inventoryPolicy{
		Groups:   map[string][]string{},
		Bindings: map[string]inventoryBinding{},
		Rules:    []inventoryAccessRule{},
	}
}

func (w *workflow) verifiedGoogleSubjects() map[string]string {
	latest := map[string]companyRequest{}
	for _, r := range w.state.Requests {
		if r.Subject == "" || (r.Status != "approved" && r.Status != "revoked" && r.Status != "rejected") {
			continue
		}
		prev, exists := latest[r.Subject]
		if exists {
			tCur, _ := time.Parse(time.RFC3339Nano, r.ReviewedAt)
			tPrev, _ := time.Parse(time.RFC3339Nano, prev.ReviewedAt)
			if tCur.Before(tPrev) || (tCur.Equal(tPrev) && prev.Status != "approved") {
				continue
			}
		}
		latest[r.Subject] = r
	}
	out := map[string]string{}
	for subject, r := range latest {
		if r.Status == "approved" {
			out[subject] = r.Email
		}
	}
	return out
}

func (w *workflow) validateInventoryPolicyContext(p *inventoryPolicy, snapshot *inventorySnapshot, snapErr *inventoryError) error {
	if p == nil {
		return errors.New("inventory policy is required")
	}
	if err := p.validate(); err != nil {
		return err
	}
	verified := w.verifiedGoogleSubjects()
	for group, subjects := range p.Groups {
		for _, subject := range subjects {
			if _, ok := verified[subject]; !ok {
				return errors.New("group " + group + " contains an unverified or revoked Google subject")
			}
		}
	}
	planDevices := make(map[string]bool, len(w.state.Plan.Devices))
	for _, id := range w.state.Plan.Devices {
		planDevices[id] = true
	}
	if len(p.Bindings) > 0 && snapshot == nil && snapErr != nil {
		return errors.New("live inventory snapshot is unavailable; cannot verify device bindings")
	}
	for external, b := range p.Bindings {
		if !planDevices[b.Node] {
			return errors.New("binding " + external + " references a node that is not currently approved")
		}
		r, ok := w.state.Receipts[b.Node]
		if !ok || r.Fingerprint != b.Fingerprint {
			return errors.New("binding " + external + " does not match the approved node receipt fingerprint")
		}
		if expiredAt(r.effectiveExpiry()) {
			return errors.New("binding " + external + " references an expired node approval")
		}
		if snapshot != nil {
			extFP, exists := snapshot.Identities[external]
			if !exists || extFP != b.ExternalFingerprint {
				return errors.New("binding " + external + " does not match the live inventory snapshot identity")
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

func (c *inventoryAccessConfig) loadDetailed(now time.Time) (inventorySnapshot, *inventoryError) {
	var data inventorySnapshot
	f, err := os.OpenFile(c.Snapshot, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return data, &inventoryError{Category: "missing", Message: "Inventory snapshot file is missing"}
		}
		return data, &inventoryError{Category: "missing", Message: "Inventory snapshot file cannot be opened"}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return data, &inventoryError{Category: "missing", Message: "Inventory snapshot metadata cannot be read"}
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	publisher := ok && c.PublisherUID != nil && stat.Uid == *c.PublisherUID && info.Mode().IsRegular() && info.Mode().Perm()&0027 == 0
	if !publisher && !trustedWorkloadConfig(info) {
		return data, &inventoryError{Category: "untrusted", Message: "Inventory snapshot ownership or permissions are untrusted"}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxResponse+1))
	if err != nil || len(raw) > maxResponse || uniqueJSON(raw) != nil {
		return data, &inventoryError{Category: "invalid", Message: "Inventory snapshot is malformed or exceeds size limit"}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&data); err != nil || data.Version != 1 || data.Devices == nil {
		return data, &inventoryError{Category: "invalid", Message: "Inventory snapshot format or version is invalid"}
	}
	if data.Generated.After(now) {
		return data, &inventoryError{Category: "expired", Message: "Inventory snapshot timestamp is in the future"}
	}
	if now.Sub(data.Generated) > time.Duration(c.MaxAgeSeconds)*time.Second {
		return data, &inventoryError{Category: "expired", Message: "Inventory snapshot has exceeded its maximum age"}
	}
	return data, nil
}

func (c *inventoryAccessConfig) load(now time.Time) (inventorySnapshot, error) {
	data, invErr := c.loadDetailed(now)
	if invErr != nil {
		return data, errors.New(invErr.Message)
	}
	return data, nil
}

func (w *workflow) inventoryGrants(data inventorySnapshot) ([]compiledGrant, []inventoryAccessRule) {
	return w.inventoryGrantsFor(w.effectiveBaselinePlan(), data)
}

func (w *workflow) inventoryGrantsFor(plan accessPlan, data inventorySnapshot) ([]compiledGrant, []inventoryAccessRule) {
	policy := w.activeInventoryPolicy()
	var grants []compiledGrant
	var origins []inventoryAccessRule
	for _, rule := range policy.Rules {
		var src, dst []string
		for _, id := range plan.Devices {
			r := w.state.Receipts[id]
			if !r.excludesUserGrants() && r.Original.Provider == "oidc" && !expiredAt(r.effectiveExpiry()) && w.approvedRequestForIdentity(r.Original.Email, r.ProviderID) != nil && slices.Contains(policy.Groups[rule.Group], googleSubject(r.ProviderID)) {
				src = append(src, r.Tag)
			}
		}
		for external, b := range policy.Bindings {
			r := w.state.Receipts[b.Node]
			if data.Identities[external] == b.ExternalFingerprint && r.Fingerprint == b.Fingerprint && slices.Contains(plan.Devices, b.Node) && !expiredAt(r.effectiveExpiry()) && slices.Contains(data.Devices[external], rule.Tag) {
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
		active[r.Tag] = !expiredAt(r.effectiveExpiry())
		sources[r.Tag] = active[r.Tag] && !r.excludesUserGrants() && w.approvedRequestForIdentity(r.Original.Email, r.ProviderID) != nil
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

// Called under w.opMu after the live policy and receipts pass their guards.
// Never holds w.mu during disk reads or Headscale HTTP calls.
func (a *app) syncInventoryAccess(ctx context.Context) error {
	w := a.workflow
	var next []compiledGrant
	var origins []inventoryAccessRule
	updated := false
	var lastErr *inventoryError
	if c := w.inventoryAccess; c != nil {
		now := time.Now()
		guardOK, _, guardErr := w.guardStatus(now)
		if !guardOK {
			lastErr = guardErr
			if lastErr != nil {
				log.Printf("inventory access: %s", lastErr.Message)
			}
		} else {
			data, snapErr := c.loadDetailed(now)
			if snapErr != nil {
				lastErr = snapErr
				log.Printf("inventory access: %s", snapErr.Message)
			} else {
				hash := digest(data)
				w.mu.Lock()
				prior, _ := time.Parse(time.RFC3339Nano, w.state.InventoryGeneration)
				if data.Generated.Before(prior) {
					lastErr = &inventoryError{Category: "rollback", Message: "Inventory snapshot timestamp rolled back before the accepted generation"}
					log.Printf("inventory access: %s", lastErr.Message)
				} else if data.Generated.Equal(prior) && hash != w.state.InventoryDigest {
					if w.state.InventoryDigest != "conflict" {
						// Neither version can reauthorize the device until a newer source read.
						w.state.InventoryDigest = "conflict"
						updated = true
					}
					lastErr = &inventoryError{Category: "conflict", Message: "Inventory snapshot conflicts with the accepted generation"}
					log.Printf("inventory access: %s", lastErr.Message)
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
						if until, err := time.Parse(time.RFC3339Nano, r.effectiveExpiry()); err == nil && !until.IsZero() && until.Unix() < deadline {
							deadline = until.Unix()
						}
					}
					if now.Unix() >= deadline {
						next = nil
						origins = nil
					}
					updated = w.state.InventoryDigest != hash || deadline != w.state.InventoryExpires
					w.state.InventoryGeneration = data.Generated.UTC().Format(time.RFC3339Nano)
					w.state.InventoryDigest = hash
					w.state.InventoryExpires = deadline
				}
				w.mu.Unlock()
			}
		}
	}
	w.mu.Lock()
	w.inventoryLastError = lastErr
	w.mu.Unlock()
	return a.setInventoryGrants(ctx, next, origins, updated)
}

type inventoryComputedState struct {
	grants      []compiledGrant
	origins     []inventoryAccessRule
	generation  string
	digest      string
	expires     int64
	applyMeta   bool
	metaChanged bool
	lastErr     *inventoryError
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
		if data.Generated.Before(prior) {
			out.lastErr = &inventoryError{Category: "rollback", Message: "Inventory snapshot timestamp rolled back before the accepted generation"}
			log.Printf("inventory access: %s", out.lastErr.Message)
		} else if data.Generated.Equal(prior) && hash != w.state.InventoryDigest {
			if w.state.InventoryDigest != "conflict" {
				out.digest = "conflict"
				out.applyMeta = true
				out.metaChanged = true
			}
			out.lastErr = &inventoryError{Category: "conflict", Message: "Inventory snapshot conflicts with the accepted generation"}
			log.Printf("inventory access: %s", out.lastErr.Message)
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
				if until, err := time.Parse(time.RFC3339Nano, r.effectiveExpiry()); err == nil && !until.IsZero() && until.Unix() < deadline {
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
			out.lastErr = &inventoryError{Category: "capacity", Message: "Inventory grants exceed approval ledger capacity; derived grants withdrawn"}
			out.grants = nil
			out.origins = nil
		}
	}
	return out
}

func (w *workflow) guardStatus(now time.Time) (bool, time.Time, *inventoryError) {
	// The independent watchdog identifies the exact ledger it is supervising.
	f, err := os.Open(w.guardHeartbeat)
	if err != nil {
		return false, time.Time{}, &inventoryError{Category: "guard_unready", Message: "Inventory guard heartbeat is missing"}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return false, time.Time{}, &inventoryError{Category: "guard_unready", Message: "Inventory guard heartbeat permissions are invalid"}
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil || strings.TrimSpace(string(raw)) != w.store.path {
		return false, info.ModTime(), &inventoryError{Category: "guard_unready", Message: "Inventory guard heartbeat does not match this approval ledger"}
	}
	age := now.Sub(info.ModTime())
	if age < 0 || age >= 45*time.Second {
		return false, info.ModTime(), &inventoryError{Category: "guard_unready", Message: "Inventory guard heartbeat is stale"}
	}
	return true, info.ModTime(), nil
}

func (w *workflow) guardReady(now time.Time) bool {
	ready, _, _ := w.guardStatus(now)
	return ready
}

func (a *app) setInventoryGrants(ctx context.Context, next []compiledGrant, origins []inventoryAccessRule, updated bool) error {
	w := a.workflow
	w.mu.Lock()
	if len(next) > 0 && digest(next) != digest(w.state.InventoryGrants) {
		candidate := w.state
		candidate.InventoryGrants = next
		candidate.InventoryOrigins = origins
		encoded, err := json.MarshalIndent(candidate, "", "  ")
		// Leave room for the intent marker and the final audit entry. A
		// configuration which cannot fit withdraws only derived grants.
		if err != nil || len(encoded) > maxResponse-4096 {
			log.Print("inventory access exceeds ledger capacity; withdrawing derived grants")
			w.inventoryLastError = &inventoryError{Category: "capacity", Message: "Inventory grants exceed approval ledger capacity; derived grants withdrawn"}
			next = nil
			origins = nil
		}
	}
	same := digest(next) == digest(w.state.InventoryGrants)
	if same && len(next) > 0 {
		expected, err := w.compileAccess(w.effectiveBaselinePlan())
		if err != nil {
			w.mu.Unlock()
			return a.blockWorkflow("Cannot verify inventory policy")
		}
		expectedHash, _ := canonicalPolicy(expected)
		same = expectedHash == w.state.PolicyHash
	}
	if same {
		if updated || digest(origins) != digest(w.state.InventoryOrigins) {
			w.state.InventoryOrigins = origins
			if err := w.store.write(w.state); err != nil {
				w.mu.Unlock()
				return a.blockWorkflow("Inventory generation persistence failed")
			}
		}
		w.mu.Unlock()
		return nil
	}
	w.state.InventoryGrants = next
	w.state.InventoryOrigins = origins
	policy, err := w.compileAccess(w.effectiveBaselinePlan())
	if err != nil {
		w.mu.Unlock()
		return a.blockWorkflow("Inventory grant compilation failed")
	}
	w.state.Pending = "inventory-access"
	if err = w.store.write(w.state); err != nil {
		w.mu.Unlock()
		return a.blockWorkflow("Inventory intent persistence failed")
	}
	w.mu.Unlock()
	if err = a.putPolicy(ctx, policy); err != nil {
		return a.blockWorkflow("Inventory access policy could not be verified")
	}
	w.mu.Lock()
	w.state.Pending = ""
	w.state.PolicyHash, _ = canonicalPolicy(policy)
	w.state.Revision++
	w.record("system", "inventory access updated", "")
	if err = w.store.write(w.state); err != nil {
		w.mu.Unlock()
		return a.blockWorkflow("Inventory approval persistence failed")
	}
	w.mu.Unlock()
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
	w.mu.RLock()
	hasGrants := len(w.state.InventoryGrants) > 0
	pending := w.state.Pending == "inventory-access" || w.state.Pending == "inventory-withdrawal"
	w.mu.RUnlock()
	if !hasGrants {
		return nil, pending
	}
	raw, err := a.currentPolicy(ctx)
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.inventoryAudienceFromPolicy(raw, err)
}

// Caller must hold w.mu (RLock or Lock); performs no network or disk I/O.
func (w *workflow) inventoryAudienceFromPolicy(raw string, err error) ([]inventoryAudience, bool) {
	if len(w.state.InventoryGrants) == 0 {
		return nil, w.state.Pending == "inventory-access" || w.state.Pending == "inventory-withdrawal"
	}
	hash, hashErr := canonicalPolicy(raw)
	var live compiledPolicy
	effective := w.effectiveBaselinePlan()
	base := len(effective.Grants) + len(effective.DeviceGrants) + len(effective.Transport)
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

func (w *workflow) buildInventoryView(nodes []approvalNode, snapshot inventorySnapshot, snapErr *inventoryError, guardOK bool, guardMod time.Time, guardErr *inventoryError) (
	rules []inventoryAccessRule,
	groups map[string][]string,
	bindings []inventoryBindingView,
	status *inventoryStatusView,
	unavailable bool,
	counts map[string]int,
	tags map[string][]string,
	labels map[string]string,
) {
	c := w.inventoryAccess
	if c == nil {
		return nil, nil, nil, nil, false, nil, nil, nil
	}
	policy := w.activeInventoryPolicy()
	rules = policy.Rules
	groups = policy.Groups

	effectiveErr := snapErr
	if effectiveErr == nil {
		prior, _ := time.Parse(time.RFC3339Nano, w.state.InventoryGeneration)
		hash := digest(snapshot)
		if snapshot.Generated.Before(prior) {
			effectiveErr = &inventoryError{Category: "rollback", Message: "Inventory snapshot timestamp rolled back before the accepted generation"}
		} else if snapshot.Generated.Equal(prior) && hash != w.state.InventoryDigest {
			effectiveErr = &inventoryError{Category: "conflict", Message: "Inventory snapshot conflicts with the accepted generation"}
		}
	}
	unavailable = effectiveErr != nil

	nodeNames := make(map[string]string, len(nodes))
	for _, n := range nodes {
		name := n.GivenName
		if name == "" {
			name = n.Name
		}
		nodeNames[n.ID] = name
	}
	planDevices := make(map[string]bool, len(w.state.Plan.Devices))
	for _, id := range w.state.Plan.Devices {
		planDevices[id] = true
	}

	effectiveDevices := make(map[string]bool)
	for _, id := range w.effectiveBaselinePlan().Devices {
		effectiveDevices[id] = true
	}

	if !unavailable {
		tags = make(map[string][]string)
		labels = snapshot.Labels
		counts = make(map[string]int)
		for _, devTags := range snapshot.Devices {
			for _, tag := range devTags {
				counts[tag]++
			}
		}
		for external, b := range policy.Bindings {
			if snapshot.Identities[external] == b.ExternalFingerprint && w.state.Receipts[b.Node].Fingerprint == b.Fingerprint && effectiveDevices[b.Node] {
				tags[b.Node] = snapshot.Devices[external]
			}
		}
	}

	bindings = make([]inventoryBindingView, 0, len(policy.Bindings))
	for external, b := range policy.Bindings {
		bv := inventoryBindingView{
			ExternalID:          external,
			NodeID:              b.Node,
			NodeName:            nodeNames[b.Node],
			Fingerprint:         b.Fingerprint,
			ExternalFingerprint: b.ExternalFingerprint,
			Status:              "matched",
		}
		r, hasReceipt := w.state.Receipts[b.Node]
		switch {
		case !hasReceipt:
			bv.Status = "missing_receipt"
			bv.Detail = "Node has no approval receipt"
		case r.Fingerprint != b.Fingerprint:
			bv.Status = "node_mismatch"
			bv.Detail = "Bound node fingerprint does not match the approved receipt"
		case !planDevices[b.Node]:
			bv.Status = "node_unapproved"
			bv.Detail = "Bound node is not currently in the approved plan"
		case expiredAt(r.effectiveExpiry()):
			bv.Status = "node_expired"
			bv.Detail = "Bound node approval has expired"
		case unavailable:
			bv.Status = "snapshot_unavailable"
			bv.Detail = effectiveErr.Message
		default:
			extFP, hasExt := snapshot.Identities[external]
			if !hasExt {
				bv.Status = "missing_external"
				bv.Detail = "External device is missing from the latest snapshot"
			} else if extFP != b.ExternalFingerprint {
				bv.Status = "external_mismatch"
				bv.Detail = "External fingerprint in snapshot does not match bound fingerprint"
			} else {
				bv.Tags = append([]string{}, snapshot.Devices[external]...)
			}
		}
		bindings = append(bindings, bv)
	}
	slices.SortFunc(bindings, func(a, b inventoryBindingView) int {
		return strings.Compare(a.ExternalID, b.ExternalID)
	})

	source := "config"
	if w.state.InventoryPolicy != nil {
		source = "ledger"
	}
	generatedAt := ""
	if !snapshot.Generated.IsZero() {
		generatedAt = snapshot.Generated.UTC().Format(time.RFC3339)
	} else if w.state.InventoryGeneration != "" {
		generatedAt = w.state.InventoryGeneration
	}
	expiresAt := ""
	if w.state.InventoryExpires > 0 {
		expiresAt = time.Unix(w.state.InventoryExpires, 0).UTC().Format(time.RFC3339)
	}
	guardHeartbeatAt := ""
	if !guardMod.IsZero() {
		guardHeartbeatAt = guardMod.UTC().Format(time.RFC3339)
	}
	var lastErr *inventoryError
	if !guardOK && guardErr != nil {
		lastErr = guardErr
	} else if effectiveErr != nil {
		lastErr = effectiveErr
	} else if w.inventoryLastError != nil {
		cp := *w.inventoryLastError
		lastErr = &cp
	}

	var snapDevices []inventorySnapshotDevice
	if !unavailable {
		snapDevices = make([]inventorySnapshotDevice, 0, len(snapshot.Identities))
		for extID, extFP := range snapshot.Identities {
			snapDevices = append(snapDevices, inventorySnapshotDevice{
				ExternalID:          extID,
				ExternalFingerprint: extFP,
				Tags:                append([]string{}, snapshot.Devices[extID]...),
			})
		}
		slices.SortFunc(snapDevices, func(a, b inventorySnapshotDevice) int {
			return strings.Compare(a.ExternalID, b.ExternalID)
		})
	}

	approvedNodes := make([]inventoryApprovedNode, 0, len(w.state.Plan.Devices))
	for _, id := range w.state.Plan.Devices {
		r, ok := w.state.Receipts[id]
		if !ok || expiredAt(r.effectiveExpiry()) {
			continue
		}
		name := nodeNames[id]
		if name == "" {
			name = "device #" + id
		}
		approvedNodes = append(approvedNodes, inventoryApprovedNode{
			NodeID:      id,
			Name:        name,
			Fingerprint: r.Fingerprint,
		})
	}
	slices.SortFunc(approvedNodes, func(a, b inventoryApprovedNode) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.NodeID, b.NodeID)
	})

	status = &inventoryStatusView{
		Configured:       true,
		Source:           source,
		GeneratedAt:      generatedAt,
		MaxAgeSeconds:    c.MaxAgeSeconds,
		ExpiresAt:        expiresAt,
		GuardReady:       guardOK,
		GuardHeartbeatAt: guardHeartbeatAt,
		LastError:        lastErr,
		Bindings:         bindings,
		SnapshotDevices:  snapDevices,
		ApprovedNodes:    approvedNodes,
	}
	return rules, groups, bindings, status, unavailable, counts, tags, labels
}
