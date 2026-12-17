package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxAuditRetention = 512
	defaultAuditLimit = 25
)

type deviceAudit struct {
	At            string   `json:"at"`
	Actor         string   `json:"actor"`
	Action        string   `json:"action"`
	DeviceID      string   `json:"device_id"`
	Device        string   `json:"device"`
	NewName       string   `json:"new_name,omitempty"`
	Detail        string   `json:"detail,omitempty"`
	AddedRoutes   []string `json:"added_routes,omitempty"`
	RemovedRoutes []string `json:"removed_routes,omitempty"`
}

type deviceAuditState struct {
	Version int           `json:"version"`
	Audit   []deviceAudit `json:"audit"`
}

type deviceAuditService struct {
	mu    sync.Mutex
	store *privateState
	state deviceAuditState
}

type auditEvent struct {
	ID              string   `json:"id"`
	At              string   `json:"at"`
	Category        string   `json:"category"`
	Action          string   `json:"action"`
	Actor           string   `json:"actor"`
	Target          string   `json:"target,omitempty"`
	Details         string   `json:"details"`
	Revision        uint64   `json:"revision,omitempty"`
	Proposal        string   `json:"proposal,omitempty"`
	Gateway         string   `json:"gateway,omitempty"`
	Enabled         *bool    `json:"enabled,omitempty"`
	AddedAccounts   []string `json:"added_accounts,omitempty"`
	RemovedAccounts []string `json:"removed_accounts,omitempty"`
	DeviceID        string   `json:"device_id,omitempty"`
	DeviceName      string   `json:"device_name,omitempty"`
	NewName         string   `json:"new_name,omitempty"`
	AddedRoutes     []string `json:"added_routes,omitempty"`
	RemovedRoutes   []string `json:"removed_routes,omitempty"`
}

type auditQuery struct {
	Query    string
	Category string
	Actor    string
	Action   string
	From     *time.Time
	To       *time.Time
	Limit    int
	Offset   int
}

type auditResponse struct {
	Events  []auditEvent `json:"events"`
	Total   int          `json:"total"`
	Limit   int          `json:"limit"`
	Offset  int          `json:"offset"`
	Actors  []string     `json:"actors"`
	Actions []string     `json:"actions"`
}

func emptyDeviceAuditState() deviceAuditState {
	return deviceAuditState{Version: 1, Audit: []deviceAudit{}}
}

func loadDeviceAuditService(path string) (*deviceAuditService, error) {
	if path == "" {
		return &deviceAuditService{state: emptyDeviceAuditState()}, nil
	}
	store, err := openPrivateState(path)
	if err != nil {
		return nil, err
	}
	svc := &deviceAuditService{store: store}
	ok, err := svc.store.read(&svc.state)
	if err == nil && !ok {
		svc.state = emptyDeviceAuditState()
		err = svc.store.write(svc.state)
	}
	if err == nil {
		if svc.state.Version != 1 || len(svc.state.Audit) > maxAuditRetention {
			err = errors.New("invalid device audit state")
		}
		if svc.state.Audit == nil {
			svc.state.Audit = []deviceAudit{}
		}
	}
	if err != nil {
		svc.store.close()
		return nil, err
	}
	return svc, nil
}

func (s *deviceAuditService) close() {
	if s != nil && s.store != nil {
		s.store.close()
	}
}

func (s *deviceAuditService) record(entry deviceAudit) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := deviceAuditState{
		Version: 1,
		Audit:   append(append([]deviceAudit{}, s.state.Audit...), entry),
	}
	if len(next.Audit) > maxAuditRetention {
		next.Audit = next.Audit[len(next.Audit)-maxAuditRetention:]
	}
	for {
		encoded, err := json.MarshalIndent(next, "", "  ")
		if err == nil && len(encoded) <= maxResponse {
			break
		}
		if len(next.Audit) <= 1 {
			return errors.New("device audit exceeds its storage limit")
		}
		next.Audit = next.Audit[len(next.Audit)/2:]
	}
	if s.store != nil {
		if err := s.store.write(next); err != nil {
			return err
		}
	}
	s.state = next
	return nil
}

func (s *deviceAuditService) entries() []deviceAudit {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]deviceAudit, len(s.state.Audit))
	copy(out, s.state.Audit)
	return out
}

func (a *app) auditActor(s session) string {
	if s.email != "" {
		return s.email
	}
	if a.o.demo {
		return "preview-administrator"
	}
	return "token-administrator"
}

func diffAccounts(prev, curr []string) (added, removed []string) {
	prevSet := make(map[string]bool, len(prev))
	for _, u := range prev {
		prevSet[u] = true
	}
	currSet := make(map[string]bool, len(curr))
	for _, u := range curr {
		currSet[u] = true
		if !prevSet[u] {
			added = append(added, u)
		}
	}
	for _, u := range prev {
		if !currSet[u] {
			removed = append(removed, u)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func annotateBridgeAudit(entries []bridgeAudit) []bridgeAudit {
	if len(entries) == 0 {
		return []bridgeAudit{}
	}
	out := make([]bridgeAudit, len(entries))
	prevByGateway := make(map[string][]string)
	for i, e := range entries {
		copyEntry := e
		copyEntry.Rule.AllowedUsers = append([]string{}, e.Rule.AllowedUsers...)
		added, removed := diffAccounts(prevByGateway[e.Gateway], e.Rule.AllowedUsers)
		copyEntry.AddedAccounts = added
		copyEntry.RemovedAccounts = removed
		prevByGateway[e.Gateway] = e.Rule.AllowedUsers
		out[i] = copyEntry
	}
	return out
}

func formatBridgeDetails(e bridgeAudit, prevKnown, prevEnabled bool) string {
	parts := []string{fmt.Sprintf("%s rev %d", e.Gateway, e.Revision)}
	stateChanged := !prevKnown || prevEnabled != e.Rule.Enabled
	if stateChanged {
		if e.Rule.Enabled {
			parts = append(parts, "Enabled")
		} else {
			parts = append(parts, "Disabled")
		}
	}
	var diffs []string
	for _, u := range e.AddedAccounts {
		diffs = append(diffs, "+"+u)
	}
	for _, u := range e.RemovedAccounts {
		diffs = append(diffs, "-"+u)
	}
	if len(diffs) > 0 {
		parts = append(parts, strings.Join(diffs, ", "))
	} else if !stateChanged {
		state := "Disabled"
		if e.Rule.Enabled {
			state = "Enabled"
		}
		parts = append(parts, fmt.Sprintf("%s · %d accounts", state, len(e.Rule.AllowedUsers)))
	}
	return strings.Join(parts, " · ")
}

func formatDeviceDetails(e deviceAudit) string {
	name := e.Device
	if name == "" {
		name = "device"
	}
	switch e.Action {
	case "device-renamed":
		return fmt.Sprintf("%s renamed to %s (#%s)", name, e.NewName, e.DeviceID)
	case "device-expired":
		return fmt.Sprintf("Expired key for %s (#%s)", name, e.DeviceID)
	case "device-expiry-disabled":
		return fmt.Sprintf("Disabled key expiry for %s (#%s)", name, e.DeviceID)
	case "device-expiry-enabled":
		return fmt.Sprintf("Enabled key expiry for %s (#%s)", name, e.DeviceID)
	case "device-deleted":
		return fmt.Sprintf("Deleted %s (#%s)", name, e.DeviceID)
	case "device-routes-updated":
		var diffs []string
		for _, r := range e.AddedRoutes {
			diffs = append(diffs, "+"+r)
		}
		for _, r := range e.RemovedRoutes {
			diffs = append(diffs, "-"+r)
		}
		if len(diffs) > 0 {
			return fmt.Sprintf("Updated routes for %s (#%s) · %s", name, e.DeviceID, strings.Join(diffs, ", "))
		}
		return fmt.Sprintf("Updated routes for %s (#%s) · no changes", name, e.DeviceID)
	case "preauth-key-created":
		base := fmt.Sprintf("Created pre-auth key %s (#%s)", name, e.DeviceID)
		if e.Device == "" {
			base = fmt.Sprintf("Created pre-auth key #%s", e.DeviceID)
		}
		if e.Detail != "" {
			return base + " · " + e.Detail
		}
		return base
	case "preauth-key-expired":
		if e.Device == "" {
			return fmt.Sprintf("Revoked pre-auth key #%s", e.DeviceID)
		}
		return fmt.Sprintf("Revoked pre-auth key %s (#%s)", name, e.DeviceID)
	default:
		return fmt.Sprintf("%s %s (#%s)", e.Action, name, e.DeviceID)
	}
}

func formatWorkflowDetails(e workflowAudit) string {
	if e.Detail != "" {
		e.Action += " · " + e.Detail
	}
	if e.Proposal != "" {
		if e.Action == "approved" {
			return fmt.Sprintf("Proposal %s applied · revision %d", e.Proposal, e.Revision)
		}
		return fmt.Sprintf("Proposal %s (%s) · revision %d", e.Proposal, e.Action, e.Revision)
	}
	return fmt.Sprintf("%s · revision %d", e.Action, e.Revision)
}

type sortableAuditEvent struct {
	event auditEvent
	ts    time.Time
	seq   int
}

func parseAuditTime(raw string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t
	}
	return time.Time{}
}

func (a *app) collectAuditEvents() []auditEvent {
	var items []sortableAuditEvent
	seq := 0

	if a.workflow != nil {
		a.workflow.mu.RLock()
		wfAudit := append([]workflowAudit{}, a.workflow.state.Audit...)
		wfMemberAudit := append([]workflowAudit{}, a.workflow.state.MemberAudit...)
		a.workflow.mu.RUnlock()
		for i, e := range wfAudit {
			seq++
			category := "access"
			details := formatWorkflowDetails(e)
			deviceID := ""
			if e.Action == "device-routes-updated" {
				category = "device"
				deviceID = e.Proposal
				if e.Detail != "" {
					details = e.Detail
				}
			}
			items = append(items, sortableAuditEvent{
				event: auditEvent{
					ID:       fmt.Sprintf("access-%d-%d", e.Revision, i),
					At:       e.At,
					Category: category,
					Action:   e.Action,
					Actor:    e.Actor,
					Target:   e.Proposal,
					Details:  details,
					Revision: e.Revision,
					Proposal: e.Proposal,
					DeviceID: deviceID,
				},
				ts:  parseAuditTime(e.At),
				seq: seq,
			})
		}
		for i, e := range wfMemberAudit {
			seq++
			items = append(items, sortableAuditEvent{
				event: auditEvent{
					ID:       fmt.Sprintf("member-access-%d-%d", e.Revision, i),
					At:       e.At,
					Category: "access",
					Action:   e.Action,
					Actor:    e.Actor,
					Target:   e.Proposal,
					Details:  formatWorkflowDetails(e),
					Revision: e.Revision,
					Proposal: e.Proposal,
				},
				ts:  parseAuditTime(e.At),
				seq: seq,
			})
		}
	}

	if a.bridge != nil {
		a.bridge.mu.RLock()
		brAuditRaw := a.bridge.state.Audit
		a.bridge.mu.RUnlock()
		brAudit := annotateBridgeAudit(brAuditRaw)
		prevEnabled := map[string]bool{}
		seenGateway := map[string]bool{}
		for i, e := range brAudit {
			seq++
			enabled := e.Rule.Enabled
			details := formatBridgeDetails(e, seenGateway[e.Gateway], prevEnabled[e.Gateway])
			seenGateway[e.Gateway] = true
			prevEnabled[e.Gateway] = e.Rule.Enabled
			items = append(items, sortableAuditEvent{
				event: auditEvent{
					ID:              fmt.Sprintf("bridge-%d-%d", e.Revision, i),
					At:              e.At,
					Category:        "bridge",
					Action:          "bridge-updated",
					Actor:           e.Actor,
					Target:          e.Gateway,
					Details:         details,
					Revision:        e.Revision,
					Gateway:         e.Gateway,
					Enabled:         &enabled,
					AddedAccounts:   e.AddedAccounts,
					RemovedAccounts: e.RemovedAccounts,
				},
				ts:  parseAuditTime(e.At),
				seq: seq,
			})
		}
	}

	for i, e := range a.deviceAudit.entries() {
		seq++
		items = append(items, sortableAuditEvent{
			event: auditEvent{
				ID:         fmt.Sprintf("device-%s-%d", e.DeviceID, i),
				At:         e.At,
				Category:   "device",
				Action:     e.Action,
				Actor:      e.Actor,
				Target:     e.Device,
				Details:    formatDeviceDetails(e),
				DeviceID:      e.DeviceID,
				DeviceName:    e.Device,
				NewName:       e.NewName,
				AddedRoutes:   e.AddedRoutes,
				RemovedRoutes: e.RemovedRoutes,
			},
			ts:  parseAuditTime(e.At),
			seq: seq,
		})
	}

	if a.o.demo && len(a.demoAccessAudit) > 0 {
		for i, e := range a.demoAccessAudit {
			seq++
			items = append(items, sortableAuditEvent{
				event: auditEvent{
					ID:       fmt.Sprintf("demo-access-%d-%d", e.Revision, i),
					At:       e.At,
					Category: "access",
					Action:   e.Action,
					Actor:    e.Actor,
					Target:   e.Proposal,
					Details:  formatWorkflowDetails(e),
					Revision: e.Revision,
					Proposal: e.Proposal,
				},
				ts:  parseAuditTime(e.At),
				seq: seq,
			})
		}
	}

	sort.SliceStable(items, func(i, j int) bool {
		if !items[i].ts.Equal(items[j].ts) {
			return items[i].ts.After(items[j].ts)
		}
		return items[i].seq > items[j].seq
	})

	events := make([]auditEvent, len(items))
	for i := range items {
		events[i] = items[i].event
	}
	return events
}

func parseDateBound(raw string, endOfDay bool) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		if endOfDay {
			return t.UTC().Add(24*time.Hour - time.Nanosecond), nil
		}
		return t.UTC(), nil
	}
	return time.Time{}, errors.New("invalid date format")
}

func parseAuditQuery(r *http.Request) (auditQuery, error) {
	q := r.URL.Query()
	res := auditQuery{
		Query:  strings.TrimSpace(q.Get("q")),
		Limit:  defaultAuditLimit,
		Offset: 0,
	}
	if cat := strings.ToLower(strings.TrimSpace(q.Get("category"))); cat != "" && cat != "all" {
		switch cat {
		case "access", "bridge", "device":
			res.Category = cat
		default:
			return res, errors.New("invalid category filter")
		}
	}
	if act := strings.TrimSpace(q.Get("actor")); act != "" && !strings.EqualFold(act, "all") {
		res.Actor = act
	}
	if action := strings.TrimSpace(q.Get("action")); action != "" && !strings.EqualFold(action, "all") {
		res.Action = action
	}
	if fromRaw := strings.TrimSpace(q.Get("from")); fromRaw != "" {
		t, err := parseDateBound(fromRaw, false)
		if err != nil {
			return res, errors.New("invalid from date")
		}
		res.From = &t
	} else if rng := strings.ToLower(strings.TrimSpace(q.Get("range"))); rng != "" && rng != "all" {
		now := time.Now().UTC()
		var d time.Duration
		switch rng {
		case "24h":
			d = 24 * time.Hour
		case "7d":
			d = 7 * 24 * time.Hour
		case "30d":
			d = 30 * 24 * time.Hour
		default:
			return res, errors.New("invalid time range")
		}
		t := now.Add(-d)
		res.From = &t
	}
	if toRaw := strings.TrimSpace(q.Get("to")); toRaw != "" {
		t, err := parseDateBound(toRaw, true)
		if err != nil {
			return res, errors.New("invalid to date")
		}
		res.To = &t
	}
	if res.From != nil && res.To != nil && res.From.After(*res.To) {
		return res, errors.New("from date must not be after to date")
	}
	if limitRaw := strings.TrimSpace(q.Get("limit")); limitRaw != "" {
		v, err := strconv.Atoi(limitRaw)
		if err != nil || v < 1 || v > maxAuditRetention {
			return res, errors.New("invalid limit")
		}
		res.Limit = v
	}
	if offsetRaw := strings.TrimSpace(q.Get("offset")); offsetRaw != "" {
		v, err := strconv.Atoi(offsetRaw)
		if err != nil || v < 0 {
			return res, errors.New("invalid offset")
		}
		res.Offset = v
	}
	return res, nil
}

func matchesAuditQuery(e auditEvent, f auditQuery) bool {
	if f.Category != "" && !strings.EqualFold(e.Category, f.Category) {
		return false
	}
	if f.Actor != "" && !strings.EqualFold(e.Actor, f.Actor) {
		return false
	}
	if f.Action != "" && !strings.EqualFold(e.Action, f.Action) {
		return false
	}
	if f.From != nil || f.To != nil {
		ts := parseAuditTime(e.At)
		if ts.IsZero() {
			return false
		}
		if f.From != nil && ts.Before(*f.From) {
			return false
		}
		if f.To != nil && ts.After(*f.To) {
			return false
		}
	}
	if f.Query != "" {
		needle := strings.ToLower(f.Query)
		haystack := strings.ToLower(strings.Join([]string{
			e.Actor,
			e.Action,
			e.Category,
			e.Target,
			e.Details,
			e.Gateway,
			e.Proposal,
			e.DeviceID,
			e.DeviceName,
			e.NewName,
			strings.Join(e.AddedAccounts, " "),
			strings.Join(e.RemovedAccounts, " "),
			strings.Join(e.AddedRoutes, " "),
			strings.Join(e.RemovedRoutes, " "),
		}, " "))
		if !strings.Contains(haystack, needle) {
			return false
		}
	}
	return true
}

func distinctAuditFacets(events []auditEvent) (actors, actions []string) {
	actorSet := map[string]bool{}
	actionSet := map[string]bool{}
	for _, e := range events {
		if e.Actor != "" {
			actorSet[e.Actor] = true
		}
		if e.Action != "" {
			actionSet[e.Action] = true
		}
	}
	actors = make([]string, 0, len(actorSet))
	for v := range actorSet {
		actors = append(actors, v)
	}
	sort.Strings(actors)
	actions = make([]string, 0, len(actionSet))
	for v := range actionSet {
		actions = append(actions, v)
	}
	sort.Strings(actions)
	return actors, actions
}

func (a *app) auditList(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		fail(w, 405, "Method not allowed")
		return
	}
	filter, err := parseAuditQuery(r)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	all := a.collectAuditEvents()
	actors, actions := distinctAuditFacets(all)
	matched := make([]auditEvent, 0, len(all))
	for _, e := range all {
		if matchesAuditQuery(e, filter) {
			matched = append(matched, e)
		}
	}
	total := len(matched)
	start := filter.Offset
	if start > total {
		start = total
	}
	end := start + filter.Limit
	if end > total {
		end = total
	}
	page := matched[start:end]
	respond(w, 200, auditResponse{
		Events:  page,
		Total:   total,
		Limit:   filter.Limit,
		Offset:  filter.Offset,
		Actors:  actors,
		Actions: actions,
	})
}

func csvSafeCell(value string) string {
	if value == "" {
		return ""
	}
	trimmed := strings.TrimLeft(value, " ")
	if strings.ContainsRune("=+-@\t\r", rune(value[0])) || (trimmed != "" && strings.ContainsRune("=+-@\t\r", rune(trimmed[0]))) {
		return "'" + value
	}
	return value
}

func (a *app) auditExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		fail(w, 405, "Method not allowed")
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format != "csv" && format != "json" {
		fail(w, 400, "Unsupported export format")
		return
	}
	filter, err := parseAuditQuery(r)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	all := a.collectAuditEvents()
	matched := make([]auditEvent, 0, len(all))
	for _, e := range all {
		if matchesAuditQuery(e, filter) {
			matched = append(matched, e)
		}
	}
	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="tailgate-audit-logs.json"`)
		w.WriteHeader(200)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"exported_at": time.Now().UTC().Format(time.RFC3339),
			"total":       len(matched),
			"events":      matched,
		})
		return
	}
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	_ = cw.Write([]string{"time", "category", "action", "actor", "target", "details", "added_accounts", "removed_accounts"})
	for _, e := range matched {
		_ = cw.Write([]string{
			csvSafeCell(e.At),
			csvSafeCell(e.Category),
			csvSafeCell(e.Action),
			csvSafeCell(e.Actor),
			csvSafeCell(e.Target),
			csvSafeCell(e.Details),
			csvSafeCell(strings.Join(e.AddedAccounts, "; ")),
			csvSafeCell(strings.Join(e.RemovedAccounts, "; ")),
		})
	}
	cw.Flush()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="tailgate-audit-logs.csv"`)
	w.WriteHeader(200)
	_, _ = w.Write(buf.Bytes())
}

func seedDemoAudit(a *app) {
	now := time.Now().UTC()
	a.deviceAudit = &deviceAuditService{
		state: deviceAuditState{
			Version: 1,
			Audit: []deviceAudit{
				{
					At:       now.Add(-26 * time.Hour).Format(time.RFC3339),
					Actor:    "bob@example.com",
					Action:   "device-expired",
					DeviceID: "3",
					Device:   "design-desktop",
				},
				{
					At:       now.Add(-45 * time.Minute).Format(time.RFC3339),
					Actor:    "alice@example.com",
					Action:   "device-renamed",
					DeviceID: "2",
					Device:   "build-01",
					NewName:  "build-prod-01",
				},
				{
					At:          now.Add(-20 * time.Minute).Format(time.RFC3339),
					Actor:       "alice@example.com",
					Action:      "device-routes-updated",
					DeviceID:    "4",
					Device:      "exit-london",
					AddedRoutes: []string{"10.30.0.0/16"},
				},
			},
		},
	}
	a.bridge = &bridgeService{
		state: bridgeState{
			Version:  1,
			Revision: 14,
			Gateways: map[string]bridgeRule{
				"example-gateway": {Enabled: true, AllowedUsers: []string{"alice@example.com", "bob@example.com"}},
			},
			Audit: []bridgeAudit{
				{
					At:       now.Add(-48 * time.Hour).Format(time.RFC3339),
					Actor:    "alice@example.com",
					Gateway:  "example-gateway",
					Revision: 12,
					Rule:     bridgeRule{Enabled: true, AllowedUsers: []string{"alice@example.com", "carol@example.com"}},
				},
				{
					At:       now.Add(-70 * time.Minute).Format(time.RFC3339),
					Actor:    "alice@example.com",
					Gateway:  "example-gateway",
					Revision: 14,
					Rule:     bridgeRule{Enabled: true, AllowedUsers: []string{"alice@example.com", "bob@example.com"}},
				},
			},
		},
		telemetry: map[string]gatewayTelemetryRecord{
			"example-gateway": {
				LastPollAt:          now.Add(-1 * time.Second),
				ServedRevision:      14,
				HasAppliedRevision:  true,
				AppliedRevision:     14,
				ClientState:         "Running",
				HasPermittedDevices: true,
				PermittedDevices:    3,
			},
		},
	}
	a.demoAccessAudit = []workflowAudit{
		{
			At:       now.Add(-24 * time.Hour).Format(time.RFC3339),
			Actor:    "bob@example.com",
			Action:   "company-approved",
			Proposal: "dev@example.com",
			Revision: 18,
		},
		{
			At:       now.Add(-95 * time.Minute).Format(time.RFC3339),
			Actor:    "alice@example.com",
			Action:   "approved",
			Proposal: "prop-42",
			Revision: 19,
		},
		{
			At:       now.Add(-30 * time.Minute).Format(time.RFC3339),
			Actor:    "carol@example.com",
			Action:   "company-requested",
			Proposal: "req-14",
			Revision: 19,
		},
	}
}
