package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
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
type bridgeService struct {
	mu      sync.RWMutex
	writeMu sync.Mutex
	store   *privateState
	persist func(bridgeState) error
	tokens  map[string][32]byte
	state   bridgeState
	blocked bool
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

func validateBridgeRule(rule bridgeRule) error {
	if len(rule.AllowedUsers) > 256 {
		return errors.New("at most 256 accounts are supported")
	}
	seen := map[string]bool{}
	for _, u := range rule.AllowedUsers {
		parts := strings.Split(u, "@")
		if len(u) > 254 || len(parts) != 2 || !bridgeLocal.MatchString(parts[0]) || !strings.Contains(parts[1], ".") || seen[u] {
			return errors.New("use unique lowercase account emails, without groups or wildcards")
		}
		for _, label := range strings.Split(parts[1], ".") {
			if !bridgeLabel.MatchString(label) {
				return errors.New("invalid account domain")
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
			Writes bool `json:"writes"`
		}{view, writes})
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
	if !body(w, r, &req) {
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
		Writes bool `json:"writes"`
	}{view, a.o.configWrites || a.o.demo})
	return b
}
