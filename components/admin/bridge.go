package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	headerAppliedRevision     = "X-Tailgate-Applied-Revision"
	headerClientState         = "X-Tailgate-Client-State"
	headerPermittedDevices    = "X-Tailgate-Permitted-Devices"
	bridgeTelemetryStaleAfter = 5 * time.Second
)

// The console and gateway readers share this durable, revisioned config service.
// Reader credentials are scoped to one gateway and never authorize panel writes.
type bridgeRule struct {
	Enabled      bool     `json:"enabled"`
	AllowedUsers []string `json:"allowed_users"`
}
type bridgeAudit struct {
	At              string     `json:"at"`
	Actor           string     `json:"actor"`
	Gateway         string     `json:"gateway"`
	Revision        uint64     `json:"revision"`
	Rule            bridgeRule `json:"rule"`
	AddedAccounts   []string   `json:"added_accounts,omitempty"`
	RemovedAccounts []string   `json:"removed_accounts,omitempty"`
}
type bridgeState struct {
	Version  int                   `json:"version"`
	Revision uint64                `json:"revision"`
	Gateways map[string]bridgeRule `json:"gateways"`
	Audit    []bridgeAudit         `json:"audit"`
}
type gatewayTelemetryRecord struct {
	LastPollAt          time.Time
	ServedRevision      uint64
	HasAppliedRevision  bool
	AppliedRevision     uint64
	ClientState         string
	HasPermittedDevices bool
	PermittedDevices    int
}
type gatewayTelemetryView struct {
	Status           string  `json:"status"`
	LastPollAt       string  `json:"last_poll_at,omitempty"`
	ServedRevision   uint64  `json:"served_revision,omitempty"`
	AppliedRevision  *uint64 `json:"applied_revision,omitempty"`
	ClientState      string  `json:"client_state,omitempty"`
	PermittedDevices *int    `json:"permitted_devices,omitempty"`
}
type bridgeService struct {
	mu          sync.RWMutex
	writeMu     sync.Mutex
	telemetryMu sync.RWMutex
	store       *privateState
	persist     func(bridgeState) error
	now         func() time.Time
	tokens      map[string][32]byte
	state       bridgeState
	telemetry   map[string]gatewayTelemetryRecord
	blocked     bool
}

func (svc *bridgeService) clock() time.Time {
	if svc.now != nil {
		return svc.now()
	}
	return time.Now()
}

func (svc *bridgeService) persistState(next bridgeState) error {
	if svc.persist != nil {
		return svc.persist(next)
	}
	if svc.store != nil {
		return svc.store.write(next)
	}
	return nil
}

var bridgeID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var bridgeLocal = regexp.MustCompile(`^[a-z0-9._+-]{1,64}$`)
var bridgeLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var bridgeClientStateRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

func parseAppliedRevisionHeader(raw string) (uint64, bool) {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > 20 {
		return 0, false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func parseClientStateHeader(raw string) (string, bool) {
	v := strings.TrimSpace(raw)
	if !bridgeClientStateRe.MatchString(v) {
		return "", false
	}
	return v, true
}

func parsePermittedDevicesHeader(raw string) (int, bool) {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > 6 {
		return 0, false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 65535 {
		return 0, false
	}
	return n, true
}

func (svc *bridgeService) recordTelemetry(id string, servedRevision uint64, headers http.Header) {
	rec := gatewayTelemetryRecord{
		LastPollAt:     svc.clock().UTC(),
		ServedRevision: servedRevision,
	}
	if applied, ok := parseAppliedRevisionHeader(headers.Get(headerAppliedRevision)); ok {
		rec.HasAppliedRevision = true
		rec.AppliedRevision = applied
	}
	if state, ok := parseClientStateHeader(headers.Get(headerClientState)); ok {
		rec.ClientState = state
	}
	if devices, ok := parsePermittedDevicesHeader(headers.Get(headerPermittedDevices)); ok {
		rec.HasPermittedDevices = true
		rec.PermittedDevices = devices
	}
	svc.telemetryMu.Lock()
	if svc.telemetry == nil {
		svc.telemetry = map[string]gatewayTelemetryRecord{}
	}
	if prev, ok := svc.telemetry[id]; !ok || !rec.LastPollAt.Before(prev.LastPollAt) {
		svc.telemetry[id] = rec
	}
	svc.telemetryMu.Unlock()
}

func (svc *bridgeService) telemetryView(state bridgeState, demo bool) map[string]gatewayTelemetryView {
	now := svc.clock().UTC()
	svc.telemetryMu.RLock()
	out := make(map[string]gatewayTelemetryView, len(state.Gateways))
	for id := range state.Gateways {
		rec, ok := svc.telemetry[id]
		if !ok || rec.LastPollAt.IsZero() {
			out[id] = gatewayTelemetryView{Status: "never_seen"}
			continue
		}
		if demo {
			// Local preview simulates an actively polling gateway synced to the current revision.
			rec.LastPollAt = now.Add(-1 * time.Second)
			rec.ServedRevision = state.Revision
			if rec.HasAppliedRevision {
				rec.AppliedRevision = state.Revision
			}
		}
		view := gatewayTelemetryView{
			LastPollAt:     rec.LastPollAt.UTC().Format(time.RFC3339),
			ServedRevision: rec.ServedRevision,
			ClientState:    rec.ClientState,
		}
		if rec.HasAppliedRevision {
			v := rec.AppliedRevision
			view.AppliedRevision = &v
		}
		if rec.HasPermittedDevices {
			v := rec.PermittedDevices
			view.PermittedDevices = &v
		}
		switch {
		case now.Sub(rec.LastPollAt) > bridgeTelemetryStaleAfter:
			view.Status = "offline"
		case rec.ClientState != "" && rec.ClientState != "Running":
			view.Status = "client_not_ready"
		case !rec.HasAppliedRevision:
			view.Status = "polling"
		case rec.AppliedRevision == state.Revision:
			view.Status = "connected"
		default:
			view.Status = "syncing"
		}
		out[id] = view
	}
	svc.telemetryMu.RUnlock()
	return out
}

func validateBridgeRule(rule bridgeRule) error {
	if len(rule.AllowedUsers) > 256 {
		return errors.New("at most 256 accounts are supported")
	}
	seen := map[string]bool{}
	for _, u := range rule.AllowedUsers {
		if u == "" || strings.TrimSpace(u) != u {
			return fmt.Errorf("invalid account email %q: remove empty entries or surrounding whitespace", u)
		}
		if strings.ToLower(u) != u {
			return fmt.Errorf("uppercase characters are not allowed in %q; use %q", u, strings.ToLower(u))
		}
		if seen[u] {
			return fmt.Errorf("duplicate account email %q", u)
		}
		parts := strings.Split(u, "@")
		if len(u) > 254 || len(parts) != 2 || !bridgeLocal.MatchString(parts[0]) || !strings.Contains(parts[1], ".") {
			return fmt.Errorf("invalid account email %q: use a unique lowercase email without groups or wildcards", u)
		}
		for _, label := range strings.Split(parts[1], ".") {
			if !bridgeLabel.MatchString(label) {
				return fmt.Errorf("invalid account domain in %q", u)
			}
		}
		seen[u] = true
	}
	return nil
}
func emptyBridgeState(ids []string) bridgeState {
	s := bridgeState{Version: 1, Revision: 1, Gateways: map[string]bridgeRule{}, Audit: []bridgeAudit{}}
	for _, id := range ids {
		s.Gateways[id] = bridgeRule{AllowedUsers: []string{}}
	}
	return s
}
func loadBridgeService(path string) (*bridgeService, error) {
	var config struct {
		StatePath string `json:"state_path"`
		Gateways  []struct {
			ID        string `json:"id"`
			TokenFile string `json:"token_file"`
		} `json:"gateways"`
	}
	info, err := os.Lstat(path)
	if err != nil || !trustedWorkloadConfig(info) {
		return nil, errors.New("configuration registry must be private and trusted")
	}
	b, err := readBounded(path)
	if err != nil || uniqueJSON(b) != nil {
		return nil, errors.New("invalid configuration registry")
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if d.Decode(&config) != nil || d.Decode(&struct{}{}) != io.EOF || len(config.Gateways) == 0 || len(config.Gateways) > 64 {
		return nil, errors.New("invalid configuration registry")
	}
	svc := &bridgeService{tokens: map[string][32]byte{}}
	var ids []string
	for _, g := range config.Gateways {
		if !bridgeID.MatchString(g.ID) {
			return nil, errors.New("invalid gateway ID")
		}
		if _, ok := svc.tokens[g.ID]; ok {
			return nil, errors.New("duplicate gateway ID")
		}
		token, err := secret(g.TokenFile, 32)
		if err != nil {
			return nil, err
		}
		hash := sha256.Sum256([]byte(token))
		for _, existing := range svc.tokens {
			if hash == existing {
				return nil, errors.New("gateway reader credentials must be unique")
			}
		}
		svc.tokens[g.ID] = hash
		ids = append(ids, g.ID)
	}
	svc.store, err = openPrivateState(config.StatePath)
	if err != nil {
		return nil, err
	}
	ok, err := svc.store.read(&svc.state)
	if err == nil && !ok {
		svc.state = emptyBridgeState(ids)
		err = svc.store.write(svc.state)
	}
	if err == nil {
		if svc.state.Version != 1 || svc.state.Revision == 0 || len(svc.state.Gateways) != len(ids) || len(svc.state.Audit) > 512 {
			err = errors.New("invalid configuration state")
		}
		for _, id := range ids {
			rule, ok := svc.state.Gateways[id]
			if !ok || validateBridgeRule(rule) != nil {
				err = errors.New("gateway registry and state differ or contain invalid rules")
			}
		}
	}
	if err != nil {
		svc.store.close()
		return nil, err
	}
	return svc, nil
}
func (a *app) gatewayConfig(w http.ResponseWriter, r *http.Request) {
	svc := a.bridge
	if svc == nil || a.o.demo || r.Method != "GET" {
		fail(w, 404, "Configuration unavailable")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/gateway-config/v1/")
	expected, ok := svc.tokens[id]
	provided := sha256.Sum256([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
	if !ok || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || subtle.ConstantTimeCompare(expected[:], provided[:]) != 1 {
		fail(w, 401, "Invalid gateway credential")
		return
	}
	svc.mu.RLock()
	blocked := svc.blocked
	revision := svc.state.Revision
	rule := svc.state.Gateways[id]
	svc.mu.RUnlock()
	if blocked {
		fail(w, 503, "Configuration unavailable")
		return
	}
	svc.recordTelemetry(id, revision, r.Header)
	respond(w, 200, struct {
		Version  int    `json:"version"`
		Gateway  string `json:"gateway"`
		Revision uint64 `json:"revision"`
		bridgeRule
	}{1, id, revision, rule})
}
func (a *app) bridgeConfig(w http.ResponseWriter, r *http.Request, s session) {
	svc := a.bridge
	if svc == nil {
		fail(w, 503, "Configuration service has not been installed")
		return
	}
	writes := a.o.configWrites || a.o.demo
	if r.Method == "GET" {
		svc.mu.RLock()
		blocked := svc.blocked
		state := svc.state
		svc.mu.RUnlock()
		if blocked {
			fail(w, 503, "Configuration storage needs operator recovery; bridge reads are closed")
			return
		}
		view := state
		view.Audit = annotateBridgeAudit(state.Audit)
		respond(w, 200, struct {
			bridgeState
			Writes    bool                            `json:"writes"`
			Telemetry map[string]gatewayTelemetryView `json:"telemetry"`
		}{view, writes, svc.telemetryView(state, a.o.demo)})
		return
	}
	svc.mu.RLock()
	blocked := svc.blocked
	svc.mu.RUnlock()
	if blocked {
		fail(w, 503, "Configuration storage needs operator recovery; bridge reads are closed")
		return
	}
	if !writes {
		fail(w, 403, "Access changes are disabled")
		return
	}
	var req struct {
		ID       string `json:"id"`
		Revision uint64 `json:"revision"`
		bridgeRule
	}
	if !bodyLimit(w, r, &req, 131072) {
		return
	}
	status, errMsg, revision := func() (int, string, uint64) {
		svc.writeMu.Lock()
		defer svc.writeMu.Unlock()
		svc.mu.RLock()
		blocked := svc.blocked
		current := svc.state
		svc.mu.RUnlock()
		if blocked {
			return 503, "Configuration storage needs operator recovery; bridge reads are closed", 0
		}
		if _, ok := current.Gateways[req.ID]; !ok {
			return 400, "Unknown gateway", 0
		}
		if err := validateBridgeRule(req.bridgeRule); err != nil {
			return 400, err.Error(), 0
		}
		if req.Revision != current.Revision {
			return 409, "Configuration changed; reload before saving", 0
		}
		if req.Revision == ^uint64(0) {
			return 409, "Revision exhausted", 0
		}
		// Copy before writing: readers must never observe a non-durable approval.
		b, _ := json.Marshal(current)
		var next bridgeState
		_ = json.Unmarshal(b, &next)
		if req.AllowedUsers == nil {
			req.AllowedUsers = []string{}
		}
		sort.Strings(req.AllowedUsers)
		next.Revision++
		next.Gateways[req.ID] = req.bridgeRule
		actor := s.email
		if actor == "" {
			actor = "token-administrator"
			if a.o.demo {
				actor = "preview-administrator"
			}
		}
		next.Audit = append(next.Audit, bridgeAudit{
			At:       time.Now().UTC().Format(time.RFC3339),
			Actor:    actor,
			Gateway:  req.ID,
			Revision: next.Revision,
			Rule:     req.bridgeRule,
		})
		if len(next.Audit) > 512 {
			next.Audit = next.Audit[len(next.Audit)-512:]
		}
		// Retain recent audit entries within the same bounded durable-state budget.
		// Large valid rosters must not eventually close the service as audit grows.
		for {
			encoded, _ := json.MarshalIndent(next, "", "  ")
			if len(encoded) <= maxResponse {
				break
			}
			if len(next.Audit) <= 1 {
				return 400, "Configuration exceeds its storage limit", 0
			}
			next.Audit = next.Audit[len(next.Audit)/2:]
		}
		if err := svc.persistState(next); err != nil {
			svc.mu.Lock()
			svc.blocked = true
			svc.mu.Unlock()
			return 503, "Configuration storage failed; bridge reads are closed", 0
		}
		svc.mu.Lock()
		svc.state = next
		svc.mu.Unlock()
		return 200, "", next.Revision
	}()
	if status != 200 {
		fail(w, status, errMsg)
		return
	}
	respond(w, 200, map[string]any{"revision": revision, "saved": true})
}

func (a *app) bridgeSnapshot() json.RawMessage {
	if a.bridge == nil {
		return json.RawMessage(`{"error":"Configuration service has not been installed"}`)
	}
	a.bridge.mu.RLock()
	blocked := a.bridge.blocked
	state := a.bridge.state
	a.bridge.mu.RUnlock()
	if blocked {
		return json.RawMessage(`{"error":"Configuration storage needs operator recovery; bridge reads are closed"}`)
	}
	view := state
	view.Audit = annotateBridgeAudit(state.Audit)
	b, _ := json.Marshal(struct {
		bridgeState
		Writes    bool                            `json:"writes"`
		Telemetry map[string]gatewayTelemetryView `json:"telemetry"`
	}{view, a.o.configWrites || a.o.demo, a.bridge.telemetryView(state, a.o.demo)})
	return b
}
