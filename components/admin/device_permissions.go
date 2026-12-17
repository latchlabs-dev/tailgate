package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// deviceServiceGrant represents an explicit, device-scoped service grant that
// is independent of user-wide UserAccess expansion. compileUserServices never
// clobbers DeviceGrants; instead, compiled policy unions UserAccess (for
// eligible personal devices) with explicit DeviceGrants.
type deviceServiceGrant struct {
	Destination string   `json:"destination_id"`
	Port        string   `json:"port"`
	Devices     []string `json:"device_ids"`
}

// planEdge is a single concrete (source device -> destination device, port)
// connectivity edge derived from an accessPlan.
type planEdge struct {
	Source      string `json:"source_id"`
	Destination string `json:"destination_id"`
	Port        string `json:"port"`
}

// planEdgeDiff describes the exact per-device connectivity delta between two
// access plans.
type planEdgeDiff struct {
	Added   []planEdge `json:"added_edges"`
	Removed []planEdge `json:"removed_edges"`
}

func (r deviceReceipt) effectiveDeviceClass() string {
	if r.Workload {
		return "workload"
	}
	if r.DeviceClass == "shared" || r.ExcludeUserGrants {
		return "shared"
	}
	return "personal"
}

func (r deviceReceipt) excludesUserGrants() bool {
	return r.Workload || r.ExcludeUserGrants || r.DeviceClass == "shared"
}

func cloneDeviceGrants(grants []deviceServiceGrant) []deviceServiceGrant {
	if len(grants) == 0 {
		return nil
	}
	out := make([]deviceServiceGrant, len(grants))
	for i, g := range grants {
		out[i] = deviceServiceGrant{
			Destination: g.Destination,
			Port:        g.Port,
			Devices:     append([]string{}, g.Devices...),
		}
	}
	return out
}

func canonicalizeDeviceGrants(grants []deviceServiceGrant) {
	for i := range grants {
		slices.Sort(grants[i].Devices)
	}
	slices.SortFunc(grants, func(a, b deviceServiceGrant) int {
		return strings.Compare(a.Destination+"/"+a.Port, b.Destination+"/"+b.Port)
	})
}

func validateDeviceGrants(grants []deviceServiceGrant, approved map[string]bool) error {
	if len(grants) > 128 {
		return errors.New("too many explicit device grants")
	}
	seenKey := make(map[string]bool, len(grants))
	for i := range grants {
		g := &grants[i]
		if !approved[g.Destination] {
			return errors.New("device grant destination must be an approved device")
		}
		m := exactPort.FindStringSubmatch(g.Port)
		var number int
		if len(m) != 3 {
			return errors.New("device grant ports require tcp:443 or udp:53; ranges and wildcards are forbidden")
		}
		_, _ = fmt.Sscanf(m[2], "%d", &number)
		if number < 1 || number > 65535 {
			return errors.New("invalid device grant port")
		}
		key := g.Destination + "/" + g.Port
		if seenKey[key] {
			return errors.New("duplicate device grant for destination and port")
		}
		seenKey[key] = true
		if len(g.Devices) == 0 || len(g.Devices) > 512 {
			return errors.New("device grant requires at least one approved source device")
		}
		seenDev := make(map[string]bool, len(g.Devices))
		for _, id := range g.Devices {
			if !approved[id] || seenDev[id] {
				return errors.New("device grant sources must be distinct approved devices")
			}
			seenDev[id] = true
		}
		slices.Sort(g.Devices)
	}
	slices.SortFunc(grants, func(a, b deviceServiceGrant) int {
		return strings.Compare(a.Destination+"/"+a.Port, b.Destination+"/"+b.Port)
	})
	return nil
}

func deviceGrantsWithoutDevice(grants []deviceServiceGrant, id string) []deviceServiceGrant {
	if len(grants) == 0 {
		return nil
	}
	var remaining []deviceServiceGrant
	for _, g := range grants {
		if g.Destination == id {
			continue
		}
		devices := slices.DeleteFunc(slices.Clone(g.Devices), func(d string) bool { return d == id })
		if len(devices) > 0 {
			remaining = append(remaining, deviceServiceGrant{
				Destination: g.Destination,
				Port:        g.Port,
				Devices:     devices,
			})
		}
	}
	return remaining
}

func compileDeviceGrant(g deviceServiceGrant, receipts map[string]deviceReceipt) (compiledGrant, error) {
	dst, ok := receipts[g.Destination]
	if !ok {
		return compiledGrant{}, errors.New("missing destination approval receipt")
	}
	rule := compiledGrant{
		Src: make([]string, 0, len(g.Devices)),
		Dst: []string{dst.Tag},
		IP:  []string{g.Port},
	}
	for _, id := range g.Devices {
		src, ok := receipts[id]
		if !ok {
			return compiledGrant{}, errors.New("missing device approval receipt")
		}
		rule.Src = append(rule.Src, src.Tag)
	}
	slices.Sort(rule.Src)
	return rule, nil
}

func planEdges(plan accessPlan) map[planEdge]bool {
	teamDevices := make(map[string][]string, len(plan.Teams))
	for _, team := range plan.Teams {
		teamDevices[team.Name] = append(teamDevices[team.Name], team.Devices...)
	}
	edges := make(map[planEdge]bool)
	for _, g := range plan.Grants {
		sources := teamDevices[g.Team]
		for _, src := range sources {
			for _, dst := range g.Destinations {
				for _, port := range g.Ports {
					edges[planEdge{Source: src, Destination: dst, Port: port}] = true
				}
			}
		}
	}
	for _, dg := range plan.DeviceGrants {
		for _, src := range dg.Devices {
			edges[planEdge{Source: src, Destination: dg.Destination, Port: dg.Port}] = true
		}
	}
	return edges
}

func comparePlanEdge(a, b planEdge) int {
	if c := strings.Compare(a.Source, b.Source); c != 0 {
		return c
	}
	if c := strings.Compare(a.Destination, b.Destination); c != 0 {
		return c
	}
	return strings.Compare(a.Port, b.Port)
}

func diffPlanEdges(before, after accessPlan) ([]planEdge, []planEdge) {
	beforeEdges := planEdges(before)
	afterEdges := planEdges(after)
	added := []planEdge{}
	removed := []planEdge{}
	for edge := range afterEdges {
		if !beforeEdges[edge] {
			added = append(added, edge)
		}
	}
	for edge := range beforeEdges {
		if !afterEdges[edge] {
			removed = append(removed, edge)
		}
	}
	slices.SortFunc(added, comparePlanEdge)
	slices.SortFunc(removed, comparePlanEdge)
	return added, removed
}

func parseDeviceClassRequest(deviceClass string, excludeUserGrants *bool) (bool, error) {
	if deviceClass == "" && excludeUserGrants == nil {
		return false, errors.New("choose a device class or exclude_user_grants setting")
	}
	if deviceClass != "" && deviceClass != "personal" && deviceClass != "shared" {
		return false, errors.New("device_class must be personal or shared")
	}
	if deviceClass != "" && excludeUserGrants != nil {
		wantShared := deviceClass == "shared"
		if wantShared != *excludeUserGrants {
			return false, errors.New("device_class and exclude_user_grants disagree")
		}
	}
	if deviceClass != "" {
		return deviceClass == "shared", nil
	}
	return *excludeUserGrants, nil
}

func (a *app) setDeviceClass(ctx context.Context, id string, shared bool, revision uint64, inventory, who string) error {
	w := a.workflow
	if err := a.policyGuard(ctx); err != nil {
		return err
	}
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return err
	}
	w.mu.Lock()
	if w.state.Pending != "" || w.state.Blocked != "" || w.state.WritesPaused || w.state.Degraded != "" || revision != w.state.Revision || inventory != inventoryDigest(nodes) {
		w.mu.Unlock()
		return errors.New("workflow unavailable or changed; refresh and retry")
	}
	if err := checkTagIntegrity(nodes, w.state.Receipts); err != nil {
		w.mu.Unlock()
		return err
	}
	r, ok := w.state.Receipts[id]
	if !ok || r.Workload || !w.classChangeCandidate(id, shared, nodes) || shared == r.excludesUserGrants() {
		w.mu.Unlock()
		return errors.New("requires an active human device and a changed device class")
	}
	if !shared && r.Taxonomy != nil && r.Taxonomy.AssetType == "server" {
		w.mu.Unlock()
		return errors.New("server devices must be reclassified through a reviewed taxonomy proposal")
	}
	if !shared && r.Taxonomy != nil && r.Taxonomy.AssetType == "shared-device" && len(w.state.DynamicRules) > 0 {
		w.mu.Unlock()
		return errors.New("reclassifying a shared device to personal while dynamic rules exist requires a reviewed taxonomy proposal")
	}
	var eligible bool
	for _, n := range nodes {
		if n.ID != id {
			continue
		}
		if slices.Contains(w.effectiveBaselinePlan().Devices, id) {
			eligible, _ = w.eligible(n)
		} else {
			eligible = shared && len(n.Tags) == 0
		}
		break
	}
	if !eligible {
		w.mu.Unlock()
		return errors.New("device unavailable or expired")
	}
	before, err := json.Marshal(w.state)
	if err != nil {
		w.mu.Unlock()
		return err
	}
	prevClass := r.effectiveDeviceClass()
	r.ExcludeUserGrants = shared
	if shared {
		r.DeviceClass = "shared"
		r.PrivilegedApproved = false
		if r.Taxonomy != nil && r.Taxonomy.AssetType == "personal-device" {
			nextTax := cloneTaxonomy(r.Taxonomy)
			nextTax.AssetType = "shared-device"
			r.Taxonomy = nextTax
		}
	} else {
		r.DeviceClass = ""
		if r.Taxonomy != nil && r.Taxonomy.AssetType == "shared-device" {
			nextTax := cloneTaxonomy(r.Taxonomy)
			nextTax.AssetType = "personal-device"
			r.Taxonomy = nextTax
		}
	}
	if err := validateReceiptTaxonomy(r); err != nil {
		w.mu.Unlock()
		return err
	}
	w.state.Receipts[id] = r
	if len(w.state.UserAccess) > 0 {
		nextPlan := compileUserServices(w.state.Plan, w.state.UserAccess, nodes, w)
		if err := canonicalizePlan(&nextPlan); err != nil {
			_ = json.Unmarshal(before, &w.state)
			w.mu.Unlock()
			return err
		}
		w.state.Plan = nextPlan
	}
	w.state.Revision++
	w.recordDetail(who, "updated device class for device "+id, "", prevClass+" -> "+r.effectiveDeviceClass())
	if err := w.store.write(w.state); err != nil {
		_ = json.Unmarshal(before, &w.state)
		w.mu.Unlock()
		return err
	}
	w.recordCheckpoint(w.state, who, "updated device class for device "+id, "", prevClass+" -> "+r.effectiveDeviceClass())
	w.mu.Unlock()
	return a.reconcileWorkflow(ctx, false, who)
}

// A parked human receipt may only be restricted, never promoted. Verify
// the original login and machine without restoring its tag or admitting it.
// Call with the workflow lock held, both at preview and at commit.
func (w *workflow) classChangeCandidate(id string, shared bool, nodes []approvalNode) bool {
	if w.state.Receipts[id].TransferApproval != "" {
		return false
	}
	if slices.Contains(w.effectiveBaselinePlan().Devices, id) {
		return true
	}
	if !shared || slices.Contains(w.state.Plan.Devices, id) {
		return false
	}
	if _, held := w.state.Quarantined[id]; held {
		return false
	}
	r, ok := w.state.Receipts[id]
	if !ok || r.Workload || r.PendingRenewal != "" {
		return false
	}
	for _, n := range nodes {
		if n.ID == id && len(n.Tags) == 0 {
			_, safe := w.reauthProjection(accessPlan{Devices: []string{id}}, []approvalNode{n})
			_, verified := safe[id]
			return verified
		}
	}
	return false
}
