package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

type operatorDeviceClass struct {
	ID                string `json:"id"`
	DeviceClass       string `json:"device_class,omitempty"`
	ExcludeUserGrants *bool  `json:"exclude_user_grants,omitempty"`
}

// This mode has no HTTP listener. It requires existing private administrator
// credentials and exclusive state locks; the public administrator must be stopped.
type operatorRequest struct {
	MigrateUserServices    bool                 `json:"migrate_user_services"`
	UserService            *userServiceAccess   `json:"user_service,omitempty"`
	DeviceClass            *operatorDeviceClass `json:"device_class,omitempty"`
	Actor                  string               `json:"actor"`
	Revision               uint64               `json:"revision"`
	Inventory              string               `json:"inventory"`
	Plan                   accessPlan           `json:"plan"`
	Comment                string               `json:"comment"`
	Reconcile              bool                 `json:"reconcile"`
	RestoreReauthenticated bool                 `json:"restore_reauthenticated"`
}

func (a *app) operatorApproval(path string, apply bool, out io.Writer) error {
	if a.workflow == nil || !a.o.accessWrites || a.o.demo {
		return errors.New("operator approval requires the real enabled workflow")
	}
	info, err := os.Lstat(path)
	if err != nil || !ownedPrivate(info, false) {
		return errors.New("operator request must be private and owned by this process")
	}
	b, err := readBounded(path)
	if err != nil || uniqueJSON(b) != nil {
		return errors.New("invalid operator request")
	}
	var request operatorRequest
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if d.Decode(&request) != nil || !regexp.MustCompile(`^operator:[a-zA-Z0-9._-]{1,64}$`).MatchString(request.Actor) || len(request.Comment) > 512 {
		return errors.New("invalid operator request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	w := a.workflow
	w.opMu.Lock()
	defer w.opMu.Unlock()
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return err
	}
	var userAccess []userServiceAccess
	if request.DeviceClass != nil {
		if request.UserService != nil || request.MigrateUserServices || request.Reconcile || request.RestoreReauthenticated {
			return errors.New("a device class change must be reviewed separately")
		}
		shared, err := parseDeviceClassRequest(request.DeviceClass.DeviceClass, request.DeviceClass.ExcludeUserGrants)
		if err != nil {
			return err
		}
		w.mu.RLock()
		if w.state.Blocked != "" || w.state.Pending != "" {
			w.mu.RUnlock()
			return errors.New("restore workflow before changing device class")
		}
		if w.state.WritesPaused || w.state.Degraded != "" {
			w.mu.RUnlock()
			return errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
		}
		r, ok := w.state.Receipts[request.DeviceClass.ID]
		if !ok || r.Workload || !slices.Contains(w.effectiveBaselinePlan().Devices, request.DeviceClass.ID) || shared == r.excludesUserGrants() {
			w.mu.RUnlock()
			return errors.New("requires an active human device and a changed device class")
		}
		revision := w.state.Revision
		blocked := w.state.Blocked
		currentPlan := copyPlan(w.state.Plan)
		projectedPlan := copyPlan(w.state.Plan)
		if len(w.state.UserAccess) > 0 {
			sim := &workflow{state: w.state, domains: w.domains, workloads: w.workloads}
			sim.state.Receipts = maps.Clone(w.state.Receipts)
			r.ExcludeUserGrants = shared
			if shared {
				r.DeviceClass = "shared"
			} else {
				r.DeviceClass = ""
			}
			sim.state.Receipts[request.DeviceClass.ID] = r
			projectedPlan = compileUserServices(projectedPlan, w.state.UserAccess, nodes, sim)
		}
		w.mu.RUnlock()
		inventory := inventoryDigest(nodes)
		if !apply {
			addedEdges, removedEdges := diffPlanEdges(currentPlan, projectedPlan)
			nextClass := "personal"
			if shared {
				nextClass = "shared"
			}
			return json.NewEncoder(out).Encode(map[string]any{
				"revision":            revision,
				"inventory":           inventory,
				"device_id":           request.DeviceClass.ID,
				"device_class":        nextClass,
				"exclude_user_grants": shared,
				"plan":                projectedPlan,
				"added_edges":         addedEdges,
				"removed_edges":       removedEdges,
				"blocked":             blocked,
				"apply":               false,
			})
		}
		if request.Revision != revision || request.Inventory != inventory {
			return errors.New("operator request inventory or revision changed; review again")
		}
		if err := a.setDeviceClass(ctx, request.DeviceClass.ID, shared, request.Revision, request.Inventory, request.Actor); err != nil {
			return err
		}
		w.mu.RLock()
		finalRevision := w.state.Revision
		finalPlan := copyPlan(w.state.Plan)
		finalClass := w.state.Receipts[request.DeviceClass.ID].effectiveDeviceClass()
		finalExcluded := w.state.Receipts[request.DeviceClass.ID].excludesUserGrants()
		w.mu.RUnlock()
		return json.NewEncoder(out).Encode(map[string]any{
			"revision":            finalRevision,
			"status":              "updated",
			"device_id":           request.DeviceClass.ID,
			"device_class":        finalClass,
			"exclude_user_grants": finalExcluded,
			"plan":                finalPlan,
		})
	}
	w.mu.RLock()
	if request.UserService != nil {
		if request.MigrateUserServices || request.Reconcile || request.RestoreReauthenticated {
			w.mu.RUnlock()
			return errors.New("a user service change must be reviewed separately")
		}
		if w.state.Blocked != "" || w.state.Pending != "" {
			w.mu.RUnlock()
			return errors.New("restore workflow before changing user permissions")
		}
		if w.state.WritesPaused {
			w.mu.RUnlock()
			return errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
		}
		request.Plan, userAccess, err = w.withUserService(nodes, w.state.UserAccess, *request.UserService)
		if err != nil {
			w.mu.RUnlock()
			return err
		}
	}
	if request.MigrateUserServices {
		if w.state.Blocked != "" || w.state.Pending != "" {
			w.mu.RUnlock()
			return errors.New("restore workflow before migrating user permissions")
		}
		if w.state.WritesPaused {
			w.mu.RUnlock()
			return errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
		}
		userAccess = w.effectiveUserAccess(nodes)
		if err = validateUserAccessAgainstServices(userAccess, w.state.Services); err != nil {
			w.mu.RUnlock()
			return err
		}
		request.Plan = compileUserServices(w.state.Plan, userAccess, nodes, w)
	}
	if userAccess == nil && len(w.state.UserAccess) > 0 {
		request.Plan = compileUserServices(request.Plan, w.state.UserAccess, nodes, w)
	}
	validationNodes := nodes
	if request.RestoreReauthenticated {
		validationNodes, _ = w.reauthProjection(request.Plan, nodes)
	}
	if (request.UserService != nil || request.MigrateUserServices) && len(w.state.Quarantined) > 0 {
		if err = canonicalizePlan(&request.Plan); err != nil {
			w.mu.RUnlock()
			return err
		}
		effectiveCandidate := copyPlan(request.Plan)
		for qid := range w.state.Quarantined {
			effectiveCandidate = withoutDevice(effectiveCandidate, qid)
		}
		if err = validatePlan(&effectiveCandidate, validationNodes, w); err != nil {
			w.mu.RUnlock()
			return err
		}
	} else if err = validatePlan(&request.Plan, validationNodes, w); err != nil {
		w.mu.RUnlock()
		return err
	}
	revision := w.state.Revision
	blocked := w.state.Blocked
	currentPlan := copyPlan(w.state.Plan)
	w.mu.RUnlock()
	inventory := inventoryDigest(nodes)
	if !apply {
		addedEdges, removedEdges := diffPlanEdges(currentPlan, request.Plan)
		return json.NewEncoder(out).Encode(map[string]any{
			"revision":      revision,
			"inventory":     inventory,
			"plan":          request.Plan,
			"user_access":   userAccess,
			"added_edges":   addedEdges,
			"removed_edges": removedEdges,
			"blocked":       blocked,
			"apply":         false,
		})
	}
	if request.Revision != revision || request.Inventory != inventory {
		return errors.New("operator request inventory or revision changed; review again")
	}
	if request.RestoreReauthenticated {
		nodes, err = a.restoreReauthenticated(ctx, request.Plan, nodes, request.Actor)
		if err != nil {
			return err
		}
		inventory = inventoryDigest(nodes)
	}
	if request.Reconcile {
		w.mu.RLock()
		bootstrap := len(w.state.Receipts) == 0 && len(w.state.Plan.Devices) == 0 && len(w.state.Plan.Grants) == 0
		if !bootstrap {
			if w.state.Blocked == "" && w.state.Pending == "" {
				w.mu.RUnlock()
				return errors.New("operator reconciliation requires a blocked approval workflow")
			}
			if !w.state.DenialVerified || w.state.Pending != "" || len(w.state.Plan.Devices) != 0 || len(w.state.Plan.Grants) != 0 {
				w.mu.RUnlock()
				return errors.New("operator recovery requires verified deny-all and an empty current plan")
			}
		}
		w.mu.RUnlock()
		if err = a.reconcileWorkflow(ctx, true, request.Actor); err != nil {
			return err
		}
	}
	w.mu.Lock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		w.mu.Unlock()
		return errors.New("workflow is blocked; explicit reconciliation is required")
	}
	if w.state.WritesPaused {
		w.mu.Unlock()
		return errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	if len(w.state.Proposals) >= 128 {
		w.mu.Unlock()
		return errors.New("pending proposal limit reached")
	}
	id := randomToken()
	w.state.Proposals = append(w.state.Proposals, accessProposal{ID: id, Revision: w.state.Revision, Inventory: inventory, Plan: request.Plan, UserAccess: userAccess, Comment: request.Comment, Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339), Actor: request.Actor})
	w.record(request.Actor, "proposed", id)
	if err = w.store.write(w.state); err != nil {
		w.mu.Unlock()
		return err
	}
	w.mu.Unlock()
	if err = a.applyProposal(ctx, id, request.Actor); err != nil {
		return err
	}
	w.mu.RLock()
	finalRevision := w.state.Revision
	finalPlan := copyPlan(w.state.Plan)
	w.mu.RUnlock()
	return json.NewEncoder(out).Encode(map[string]any{"revision": finalRevision, "proposal": id, "status": "approved", "plan": finalPlan})
}
