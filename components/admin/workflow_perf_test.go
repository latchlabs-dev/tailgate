package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type perfScenario struct {
	w      *workflow
	nodes  []approvalNode
	plan   accessPlan
	access []userServiceAccess
	app    *app
	close  func()
}

func newPerfScenario(tb testing.TB, n int) *perfScenario {
	tb.Helper()
	numTeams := max(1, n/8)
	numGrants := max(1, n/4)
	numServices := max(1, n/4)
	numSSHPins := max(1, n/4)
	numProposals := max(1, n/16)

	expiry := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	nodes := make([]approvalNode, n)
	devices := make([]string, n)
	receipts := make(map[string]deviceReceipt, n)
	requests := make([]companyRequest, 0, n/2)

	for i := range n {
		id := fmt.Sprintf("%d", i+1)
		email := fmt.Sprintf("user-%d@example.com", i+1)
		subject := fmt.Sprintf("subject-%d", i+1)
		providerID := "https://accounts.google.com/" + subject
		tag := "tag:tailgate-" + digest("node:"+id)[:32]
		nodeItem := approvalNode{
			node: node{
				ID:        id,
				Name:      fmt.Sprintf("device-%d", i+1),
				GivenName: fmt.Sprintf("device-%d", i+1),
				IPs:       []string{fmt.Sprintf("100.64.%d.%d", i/250, (i%250)+1)},
				Expiry:    expiry,
				Tags:      []string{tag},
			},
			MachineKey: fmt.Sprintf("mkey:perf-key-%d", i+1),
		}
		nodeItem.UserIdentity.user = user{
			ID:          id,
			Email:       email,
			DisplayName: fmt.Sprintf("User %d", i+1),
			Provider:    "oidc",
		}
		nodeItem.UserIdentity.ProviderID = providerID
		nodes[i] = nodeItem
		devices[i] = id
		fp := nodeFingerprint(nodeItem)
		receipts[id] = deviceReceipt{
			ID:          id,
			Fingerprint: fp,
			Tag:         tag,
			Original:    nodeItem.UserIdentity.user,
			ProviderID:  providerID,
			Expiry:      expiry,
			ApprovedAt:  expiry,
		}
		if i < n/2 {
			requests = append(requests, companyRequest{
				ID:         fmt.Sprintf("req-%d", i+1),
				Email:      email,
				Subject:    subject,
				Status:     "approved",
				ReviewedAt: "2026-01-01T00:00:00Z",
				Reviewer:   "admin@example.com",
			})
		}
	}

	teams := make([]accessTeam, numTeams)
	for i := range numTeams {
		teamDevices := make([]string, 0, 8)
		for j := i; j < n; j += numTeams {
			teamDevices = append(teamDevices, devices[j])
		}
		teams[i] = accessTeam{
			Name:    fmt.Sprintf("team-%d", i+1),
			Devices: teamDevices,
		}
	}

	grants := make([]accessGrant, numGrants)
	services := make([]serviceDefinition, numServices)
	userAccess := make([]userServiceAccess, 0, numServices/2)

	for i := range numGrants {
		dst := devices[i%n]
		port := "tcp:443"
		if i%2 == 0 {
			port = "tcp:22"
		}
		grants[i] = accessGrant{
			Team:         teams[i%numTeams].Name,
			Destinations: []string{dst},
			Ports:        []string{port},
		}
	}

	for i := range numServices {
		dst := devices[i%n]
		port := fmt.Sprintf("tcp:%d", 8000+i)
		if i%2 == 0 {
			port = "tcp:22"
		}
		services[i] = serviceDefinition{
			Name:        fmt.Sprintf("svc-%d", i+1),
			Destination: dst,
			Port:        port,
		}
		if i < numServices/2 {
			uids := make([]string, 0, 4)
			for k := range 4 {
				idx := (i + k) % n
				uids = append(uids, permissionIdentity(nodes[idx].UserIdentity.ProviderID))
			}
			userAccess = append(userAccess, userServiceAccess{
				Destination: dst,
				Port:        port,
				Users:       uids,
			})
		}
	}

	sshPins := make([]sshAccessPin, 0, numSSHPins)
	sshIdentities := make([]sshIdentityAccess, 0, max(1, numSSHPins/2))
	for i := range numSSHPins {
		srcIdx := i % n
		dstIdx := (i + 1) % n
		if srcIdx == dstIdx {
			dstIdx = (dstIdx + 1) % n
		}
		srcID := devices[srcIdx]
		dstID := devices[dstIdx]
		sshPins = append(sshPins, sshAccessPin{
			Source:                 srcID,
			Destination:            dstID,
			SourceFingerprint:      receipts[srcID].Fingerprint,
			DestinationFingerprint: receipts[dstID].Fingerprint,
			User:                   "deploy",
			Action:                 "accept",
		})
		if i < max(1, numSSHPins/2) {
			sshIdentities = append(sshIdentities, sshIdentityAccess{
				Subject:                fmt.Sprintf("subject-%d", srcIdx+1),
				Email:                  fmt.Sprintf("user-%d@example.com", srcIdx+1),
				Destination:            dstID,
				DestinationFingerprint: receipts[dstID].Fingerprint,
				User:                   "deploy",
			})
		}
	}

	plan := accessPlan{
		Devices: devices,
		Teams:   teams,
		Grants:  grants,
	}

	proposals := make([]accessProposal, numProposals)
	for i := range numProposals {
		proposals[i] = accessProposal{
			ID:        fmt.Sprintf("prop-%d", i+1),
			Revision:  1,
			Plan:      copyPlan(plan),
			Status:    "pending",
			CreatedAt: "2026-01-01T00:00:00Z",
			Actor:     "admin@example.com",
		}
	}

	w := &workflow{
		sshAccess:         sshPins,
		sshIdentityAccess: sshIdentities,
		domains:           map[string]bool{"example.com": true},
		workloads:         map[string]workloadPin{},
		state: workflowState{
			Version:    1,
			Revision:   1,
			Plan:       plan,
			Receipts:   receipts,
			Proposals:  proposals,
			Audit:      []workflowAudit{},
			Services:   services,
			UserAccess: userAccess,
			Requests:   requests,
		},
	}

	payload, err := json.Marshal(map[string]any{"nodes": nodes})
	if err != nil {
		tb.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write(payload)
	}))
	keyFile := filepath.Join(tb.TempDir(), "api.key")
	if err := os.WriteFile(keyFile, []byte(testKey), 0o600); err != nil {
		tb.Fatal(err)
	}
	a := &app{
		o:        options{upstream: server.URL, keyFile: keyFile, accessWrites: true},
		client:   server.Client(),
		workflow: w,
	}

	return &perfScenario{
		w:      w,
		nodes:  nodes,
		plan:   plan,
		access: userAccess,
		app:    a,
		close:  server.Close,
	}
}

func BenchmarkWorkflowScaling(b *testing.B) {
	sizes := []int{32, 128, 256, 512}
	for _, n := range sizes {
		b.Run(fmt.Sprintf("nodes=%d", n), func(b *testing.B) {
			s := newPerfScenario(b, n)
			defer s.close()

			b.Run("permissionUsers", func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					_ = s.w.permissionUsers(s.nodes)
				}
			})

			b.Run("effectiveUserAccess", func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					_ = s.w.effectiveUserAccess(s.nodes)
				}
			})

			b.Run("compileUserServices", func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					_ = compileUserServices(s.plan, s.access, s.nodes, s.w)
				}
			})

			b.Run("validatePlan", func(b *testing.B) {
				b.ReportAllocs()
				plans := make([]accessPlan, 0, b.N)
				for range b.N {
					plans = append(plans, copyPlan(s.plan))
				}
				b.ResetTimer()
				for i := range b.N {
					if err := validatePlan(&plans[i], s.nodes, s.w); err != nil {
						b.Fatal(err)
					}
				}
			})

			b.Run("sshAccessProjected", func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					_ = s.w.sshAccessProjected(s.plan, s.nodes)
				}
			})

			b.Run("sshPins", func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					_ = s.w.sshPins(s.plan, s.w.state.Receipts)
				}
			})

			b.Run("workflowSnapshot", func(b *testing.B) {
				b.ReportAllocs()
				ctx := context.Background()
				for range b.N {
					if _, err := s.app.workflowSnapshot(ctx); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}

// Reference implementations matching the original linear algorithms to verify
// byte-for-byte JSON equivalence across edge cases and scaled scenarios.
func refPermissionUsers(w *workflow, nodes []approvalNode) []permissionUser {
	users := map[string]*permissionUser{}
	for _, r := range w.state.Requests {
		if r.Status != "approved" && r.Status != "revoked" {
			continue
		}
		id := permissionIdentity("accounts.google.com/" + r.Subject)
		if id == "" {
			continue
		}
		if users[id] != nil && users[id].ReviewedAt > r.ReviewedAt {
			continue
		}
		users[id] = &permissionUser{
			ID:         id,
			Email:      r.Email,
			Name:       r.Email,
			Devices:    []string{},
			Services:   []serviceDefinition{},
			RequestID:  r.ID,
			Status:     r.Status,
			ReviewedAt: r.ReviewedAt,
			Reviewer:   r.Reviewer,
		}
	}
	for _, receipt := range w.state.Receipts {
		if receipt.Workload {
			continue
		}
		id := permissionIdentity(receipt.ProviderID)
		if id == "" {
			continue
		}
		if u := users[id]; u != nil && u.Name == u.Email && receipt.Original.DisplayName != "" {
			u.Name = receipt.Original.DisplayName
		}
		assigned := false
		for _, access := range w.state.UserAccess {
			if slices.Contains(access.Users, id) {
				assigned = true
				break
			}
		}
		if assigned && users[id] == nil {
			name := receipt.Original.DisplayName
			if name == "" {
				name = receipt.Original.Email
			}
			users[id] = &permissionUser{ID: id, Email: receipt.Original.Email, Name: name, Devices: []string{}, Services: []serviceDefinition{}, Status: "legacy"}
		}
	}
	for _, pin := range w.sshIdentityAccess {
		id := permissionIdentity("accounts.google.com/" + pin.Subject)
		if id != "" && users[id] == nil {
			users[id] = &permissionUser{ID: id, Email: pin.Email, Name: pin.Email, Devices: []string{}, Services: []serviceDefinition{}, Status: "legacy"}
		}
	}
	for _, n := range nodes {
		id := w.nodePermissionIdentity(n)
		if id == "" {
			continue
		}
		original := n.UserIdentity.user
		if r, ok := w.state.Receipts[n.ID]; ok {
			original = r.Original
		}
		if _, exists := users[id]; !exists {
			if ok, _ := w.eligible(n); !ok && !slices.Contains(w.state.Plan.Devices, n.ID) {
				continue
			}
			name := original.DisplayName
			if name == "" {
				name = original.Email
			}
			users[id] = &permissionUser{ID: id, Email: original.Email, Name: name, Devices: []string{}, Services: []serviceDefinition{}, Status: "legacy"}
		} else if users[id].Name == users[id].Email && original.DisplayName != "" {
			users[id].Name = original.DisplayName
		}
		if slices.Contains(w.state.Plan.Devices, n.ID) {
			users[id].Devices = append(users[id].Devices, n.ID)
		}
	}
	access := refEffectiveUserAccess(w, nodes)
	for _, s := range serviceInventory(w.state) {
		for _, grant := range access {
			if grant.Destination == s.Destination && grant.Port == s.Port {
				for _, id := range grant.Users {
					if u := users[id]; u != nil {
						u.Services = append(u.Services, s)
					}
				}
			}
		}
	}
	result := []permissionUser{}
	for _, u := range users {
		if u.Role == "" {
			u.Role = "member"
		}
		slices.Sort(u.Devices)
		result = append(result, *u)
	}
	slices.SortFunc(result, func(a, b permissionUser) int { return strings.Compare(a.Email+a.ID, b.Email+b.ID) })
	return result
}

func refEffectiveUserAccess(w *workflow, nodes []approvalNode) []userServiceAccess {
	result := []userServiceAccess{}
	ids := map[string]string{}
	for _, n := range nodes {
		ids[n.ID] = w.nodePermissionIdentity(n)
	}
	for _, s := range serviceInventory(w.state) {
		entry := userServiceAccess{Destination: s.Destination, Port: s.Port, Users: []string{}}
		managed := false
		for _, saved := range w.state.UserAccess {
			if saved.Destination == s.Destination && saved.Port == s.Port {
				entry.Users = append(entry.Users, saved.Users...)
				managed = true
				break
			}
		}
		if !managed {
			for _, g := range w.state.Plan.Grants {
				if slices.Contains(g.Destinations, s.Destination) && slices.Contains(g.Ports, s.Port) {
					for _, team := range w.state.Plan.Teams {
						if team.Name == g.Team {
							for _, device := range team.Devices {
								if id := ids[device]; id != "" && !slices.Contains(entry.Users, id) {
									entry.Users = append(entry.Users, id)
								}
							}
						}
					}
				}
			}
		}
		slices.Sort(entry.Users)
		result = append(result, entry)
	}
	return result
}

func refCompileUserServices(plan accessPlan, access []userServiceAccess, nodes []approvalNode, w *workflow) accessPlan {
	result := accessPlan{Devices: append([]string{}, plan.Devices...), Teams: []accessTeam{}, Grants: []accessGrant{}, Transport: plan.Transport}
	endpoints := map[string]map[string]bool{}
	definitions := map[string]userServiceAccess{}
	for _, g := range plan.Grants {
		for _, dst := range g.Destinations {
			for _, port := range g.Ports {
				key := dst + "/" + port
				if endpoints[key] == nil {
					endpoints[key] = map[string]bool{}
					definitions[key] = userServiceAccess{Destination: dst, Port: port}
				}
				for _, team := range plan.Teams {
					if team.Name == g.Team {
						for _, device := range team.Devices {
							endpoints[key][device] = true
						}
					}
				}
			}
		}
	}
	identities := map[string]string{}
	for _, n := range nodes {
		identities[n.ID] = w.nodePermissionIdentity(n)
	}
	for _, entry := range access {
		key := entry.Destination + "/" + entry.Port
		if !slices.Contains(plan.Devices, entry.Destination) {
			delete(endpoints, key)
			continue
		}
		if endpoints[key] == nil {
			endpoints[key] = map[string]bool{}
		}
		definitions[key] = entry
		for device := range endpoints[key] {
			if identities[device] != "" {
				delete(endpoints[key], device)
			}
		}
		for _, device := range plan.Devices {
			if id := identities[device]; id != "" && slices.Contains(entry.Users, id) {
				endpoints[key][device] = true
			}
		}
	}
	keys := []string{}
	for key := range endpoints {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	teams := map[string]bool{}
	for _, key := range keys {
		devices := []string{}
		for device := range endpoints[key] {
			devices = append(devices, device)
		}
		slices.Sort(devices)
		if len(devices) == 0 {
			continue
		}
		name := "users-" + digest(devices)[:24]
		if !teams[name] {
			result.Teams = append(result.Teams, accessTeam{Name: name, Devices: devices})
			teams[name] = true
		}
		entry := definitions[key]
		result.Grants = append(result.Grants, accessGrant{Team: name, Destinations: []string{entry.Destination}, Ports: []string{entry.Port}})
	}
	slices.Sort(result.Devices)
	slices.SortFunc(result.Teams, func(a, b accessTeam) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(result.Grants, func(a, b accessGrant) int { return strings.Compare(digest(a), digest(b)) })
	return result
}

func refSSHAccessProjected(w *workflow, plan accessPlan, nodes []approvalNode) []sshAccessStatus {
	receipts := make(map[string]deviceReceipt, len(w.state.Receipts))
	for id, r := range w.state.Receipts {
		receipts[id] = r
	}
	for _, n := range nodes {
		if _, ok := receipts[n.ID]; !ok && slices.Contains(plan.Devices, n.ID) {
			receipts[n.ID] = deviceReceipt{
				ID: n.ID, Fingerprint: nodeFingerprint(n), Expiry: n.Expiry,
				Original: n.UserIdentity.user, ProviderID: n.UserIdentity.ProviderID,
			}
		}
	}
	pins := w.sshAccess
	if len(w.sshIdentityAccess) > 0 {
		pins = slices.Clone(w.sshAccess)
		devices := slices.Sorted(slices.Values(plan.Devices))
		for _, source := range devices {
			receipt := receipts[source]
			if receipt.Workload || expiredAt(receipt.Expiry) {
				continue
			}
			for _, rule := range w.sshIdentityAccess {
				if source == rule.Destination || !rule.matches(receipt.Original, receipt.ProviderID) ||
					!rule.matchesDestination(receipts[rule.Destination]) {
					continue
				}
				pin := sshAccessPin{
					Source: source, SourceFingerprint: receipt.Fingerprint,
					Destination: rule.Destination, DestinationFingerprint: rule.DestinationFingerprint,
					User: rule.User, Action: "accept",
				}
				if !slices.Contains(pins, pin) {
					pins = append(pins, pin)
				}
			}
		}
	}
	out := make([]sshAccessStatus, 0, len(pins))
	for _, pin := range pins {
		action, period := pin.action()
		s := sshAccessStatus{Source: pin.Source, Destination: pin.Destination, User: pin.User, Action: action, CheckPeriod: period}
		src, srcOK := receipts[pin.Source]
		dst, dstOK := receipts[pin.Destination]
		switch {
		case !srcOK || src.Fingerprint != pin.SourceFingerprint:
			s.Reason = "source device identity does not match pin"
		case !dstOK || dst.Fingerprint != pin.DestinationFingerprint:
			s.Reason = "destination device identity does not match pin"
		case !slices.Contains(plan.Devices, pin.Source) || !slices.Contains(plan.Devices, pin.Destination):
			s.Reason = "device not approved in plan"
		default:
			s.Reason = "no tcp:22 grant from a team containing the source"
			for _, grant := range plan.Grants {
				if !slices.Contains(grant.Destinations, pin.Destination) || !slices.Contains(grant.Ports, "tcp:22") {
					continue
				}
				for _, team := range plan.Teams {
					if team.Name == grant.Team && slices.Contains(team.Devices, pin.Source) {
						s.Active, s.Reason = true, ""
					}
				}
			}
		}
		out = append(out, s)
	}
	return out
}

func assertJSONEqual(t *testing.T, label string, got, want any) {
	t.Helper()
	gotBytes, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("%s: marshal got: %v", label, err)
	}
	wantBytes, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("%s: marshal want: %v", label, err)
	}
	if string(gotBytes) != string(wantBytes) {
		t.Fatalf("%s: JSON mismatch\ngot:  %s\nwant: %s", label, gotBytes, wantBytes)
	}
}

func TestWorkflowOptimizationEquivalence(t *testing.T) {
	s := newPerfScenario(t, 32)
	defer s.close()

	assertJSONEqual(t, "permissionUsers", s.w.permissionUsers(s.nodes), refPermissionUsers(s.w, s.nodes))
	assertJSONEqual(t, "effectiveUserAccess", s.w.effectiveUserAccess(s.nodes), refEffectiveUserAccess(s.w, s.nodes))
	assertJSONEqual(t, "compileUserServices", compileUserServices(s.plan, s.access, s.nodes, s.w), refCompileUserServices(s.plan, s.access, s.nodes, s.w))
	assertJSONEqual(t, "sshAccessProjected", s.w.sshAccessProjected(s.plan, s.nodes), refSSHAccessProjected(s.w, s.plan, s.nodes))

	// validatePlan grant sorting equivalence
	gotPlan := copyPlan(s.plan)
	wantPlan := copyPlan(s.plan)
	if err := validatePlan(&gotPlan, s.nodes, s.w); err != nil {
		t.Fatalf("validatePlan: %v", err)
	}
	// Manually sort wantPlan identically to the original validatePlan logic.
	slices.Sort(wantPlan.Devices)
	for i := range wantPlan.Teams {
		slices.Sort(wantPlan.Teams[i].Devices)
	}
	slices.SortFunc(wantPlan.Teams, func(a, b accessTeam) int { return strings.Compare(a.Name, b.Name) })
	for i := range wantPlan.Grants {
		slices.Sort(wantPlan.Grants[i].Destinations)
		slices.Sort(wantPlan.Grants[i].Ports)
	}
	slices.SortFunc(wantPlan.Grants, func(a, b accessGrant) int { return strings.Compare(digest(a), digest(b)) })
	assertJSONEqual(t, "validatePlan", gotPlan, wantPlan)

	// workflowSnapshot equivalence
	snap, err := s.app.workflowSnapshot(context.Background())
	if err != nil {
		t.Fatalf("workflowSnapshot: %v", err)
	}
	assertJSONEqual(t, "workflowSnapshot.Users", snap.Users, refPermissionUsers(s.w, s.nodes))
	assertJSONEqual(t, "workflowSnapshot.ServiceAccess", snap.ServiceAccess, refEffectiveUserAccess(s.w, s.nodes))
	assertJSONEqual(t, "workflowSnapshot.SSHAccess", snap.SSHAccess, refSSHAccessProjected(s.w, s.w.state.Plan, s.nodes))
	for _, p := range s.w.state.Proposals {
		if p.Status == "pending" {
			assertJSONEqual(t, "workflowSnapshot.ProposalSSH["+p.ID+"]", snap.ProposalSSH[p.ID], refSSHAccessProjected(s.w, p.Plan, s.nodes))
		}
	}
}

func TestWorkflowOptimizationEdgeCases(t *testing.T) {
	expiry := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)

	t.Run("empty slices remain non-nil JSON arrays", func(t *testing.T) {
		w := &workflow{
			domains:   map[string]bool{"example.com": true},
			workloads: map[string]workloadPin{},
			state: workflowState{
				Plan:     accessPlan{Devices: []string{}, Teams: []accessTeam{}, Grants: []accessGrant{}},
				Receipts: map[string]deviceReceipt{},
			},
		}
		assertJSONEqual(t, "empty permissionUsers", w.permissionUsers(nil), []permissionUser{})
		assertJSONEqual(t, "empty effectiveUserAccess", w.effectiveUserAccess(nil), []userServiceAccess{})
		compiled := compileUserServices(w.state.Plan, nil, nil, w)
		assertJSONEqual(t, "empty compileUserServices", compiled, accessPlan{Devices: []string{}, Teams: []accessTeam{}, Grants: []accessGrant{}})
		assertJSONEqual(t, "empty sshAccessProjected", w.sshAccessProjected(w.state.Plan, nil), []sshAccessStatus{})
	})

	t.Run("duplicate UserAccess keeps first-match semantics", func(t *testing.T) {
		n1 := approvalNode{
			node:       node{ID: "1", Name: "d1", GivenName: "d1", Expiry: expiry},
			MachineKey: "mkey:1",
		}
		n1.UserIdentity.user = user{ID: "1", Email: "alice@example.com", Provider: "oidc"}
		n1.UserIdentity.ProviderID = "https://accounts.google.com/sub-1"

		id1 := permissionIdentity("https://accounts.google.com/sub-1")
		id2 := permissionIdentity("https://accounts.google.com/sub-2")

		w := &workflow{
			domains:   map[string]bool{"example.com": true},
			workloads: map[string]workloadPin{},
			state: workflowState{
				Plan:     accessPlan{Devices: []string{"1"}, Teams: []accessTeam{}, Grants: []accessGrant{}},
				Receipts: map[string]deviceReceipt{},
				Services: []serviceDefinition{{Name: "Web", Destination: "1", Port: "tcp:443"}},
				UserAccess: []userServiceAccess{
					{Destination: "1", Port: "tcp:443", Users: []string{id1}},
					{Destination: "1", Port: "tcp:443", Users: []string{id2}},
				},
			},
		}
		got := w.effectiveUserAccess([]approvalNode{n1})
		want := refEffectiveUserAccess(w, []approvalNode{n1})
		assertJSONEqual(t, "duplicate UserAccess", got, want)
		if len(got) != 1 || len(got[0].Users) != 1 || got[0].Users[0] != id1 {
			t.Fatalf("expected first-match user %s, got %+v", id1, got)
		}
	})

	t.Run("sshAccessStatusFor preserves Reason priority order", func(t *testing.T) {
		fp1 := digest("fp1")
		fp2 := digest("fp2")
		fp3 := digest("fp3")
		fp4 := digest("fp4")
		receipts := map[string]deviceReceipt{
			"1": {ID: "1", Fingerprint: fp1, Expiry: expiry},
			"2": {ID: "2", Fingerprint: fp2, Expiry: expiry},
			"3": {ID: "3", Fingerprint: fp3, Expiry: expiry},
			"4": {ID: "4", Fingerprint: fp4, Expiry: expiry},
		}
		plan := accessPlan{
			Devices: []string{"1", "2", "4"},
			Teams: []accessTeam{
				{Name: "ops", Devices: []string{"1"}},
			},
			Grants: []accessGrant{
				{Team: "ops", Destinations: []string{"2"}, Ports: []string{"tcp:22"}},
				{Team: "ops", Destinations: []string{"4"}, Ports: []string{"tcp:443"}},
			},
		}
		pins := []sshAccessPin{
			// 1. Source mismatch takes priority even if destination also mismatches and neither is approved.
			{Source: "9", Destination: "8", SourceFingerprint: fp1, DestinationFingerprint: fp2, User: "deploy"},
			// 2. Destination mismatch takes priority over unapproved plan membership.
			{Source: "3", Destination: "8", SourceFingerprint: fp3, DestinationFingerprint: fp2, User: "deploy"},
			// 3. Unapproved device takes priority over missing tcp:22 grant.
			{Source: "3", Destination: "2", SourceFingerprint: fp3, DestinationFingerprint: fp2, User: "deploy"},
			// 4. Approved with matching tcp:22 grant -> Active.
			{Source: "1", Destination: "2", SourceFingerprint: fp1, DestinationFingerprint: fp2, User: "deploy"},
			// 5. Approved without tcp:22 grant (only tcp:443) -> no tcp:22 grant.
			{Source: "1", Destination: "4", SourceFingerprint: fp1, DestinationFingerprint: fp4, User: "deploy"},
		}
		got := sshAccessStatusFor(plan, receipts, pins)
		wantReasons := []string{
			"source device identity does not match pin",
			"destination device identity does not match pin",
			"device not approved in plan",
			"",
			"no tcp:22 grant from a team containing the source",
		}
		wantActive := []bool{false, false, false, true, false}
		if len(got) != len(pins) {
			t.Fatalf("expected %d statuses, got %d", len(pins), len(got))
		}
		for i := range pins {
			if got[i].Reason != wantReasons[i] || got[i].Active != wantActive[i] {
				t.Fatalf("pin[%d]: got active=%v reason=%q, want active=%v reason=%q", i, got[i].Active, got[i].Reason, wantActive[i], wantReasons[i])
			}
		}
	})

	t.Run("compileUserServices preserves workload devices and handles unapproved destinations", func(t *testing.T) {
		nUser := approvalNode{
			node:       node{ID: "1", Name: "laptop", GivenName: "laptop", Expiry: expiry},
			MachineKey: "mkey:user-1",
		}
		nUser.UserIdentity.user = user{ID: "1", Email: "alice@example.com", Provider: "oidc"}
		nUser.UserIdentity.ProviderID = "https://accounts.google.com/sub-1"

		nWorkload := approvalNode{
			node:       node{ID: "2", Name: "worker", GivenName: "worker", Expiry: expiry},
			MachineKey: "mkey:work-2",
		}
		nDst := approvalNode{
			node:       node{ID: "3", Name: "db", GivenName: "db", Expiry: expiry},
			MachineKey: "mkey:db-3",
		}

		w := &workflow{
			domains:   map[string]bool{"example.com": true},
			workloads: map[string]workloadPin{},
			state: workflowState{
				Receipts: map[string]deviceReceipt{
					"2": {ID: "2", Fingerprint: nodeFingerprint(nWorkload), Workload: true, Expiry: expiry},
				},
			},
		}
		plan := accessPlan{
			Devices: []string{"1", "2", "3"},
			Teams:   []accessTeam{{Name: "mixed", Devices: []string{"1", "2"}}},
			Grants:  []accessGrant{{Team: "mixed", Destinations: []string{"3"}, Ports: []string{"tcp:5432"}}},
		}
		access := []userServiceAccess{
			{Destination: "3", Port: "tcp:5432", Users: []string{}},
			{Destination: "99", Port: "tcp:443", Users: []string{permissionIdentity(nUser.UserIdentity.ProviderID)}},
		}
		nodes := []approvalNode{nUser, nWorkload, nDst}
		got := compileUserServices(plan, access, nodes, w)
		want := refCompileUserServices(plan, access, nodes, w)
		assertJSONEqual(t, "compileUserServices workload+unapproved", got, want)
	})
}

func BenchmarkWorkflowSnapshotInventoryAccess(b *testing.B) {
	s := newPerfScenario(b, 64)
	defer s.close()

	invPath := filepath.Join(b.TempDir(), "inventory-512.json")
	devices := make(map[string][]string, 512)
	identities := make(map[string]string, 512)
	labels := make(map[string]string, 16)
	bindings := make(map[string]struct {
		ExternalFingerprint string `json:"external_fingerprint"`
		Node                string `json:"node_id"`
		Fingerprint         string `json:"fingerprint"`
	}, 64)
	for i := range 16 {
		tag := fmt.Sprintf("zone-%d", i)
		labels[tag] = fmt.Sprintf("Zone %d", i)
	}
	for i := range 512 {
		extID := fmt.Sprintf("ext-device-%03d", i)
		fp := digest(extID)
		identities[extID] = fp
		devices[extID] = []string{fmt.Sprintf("zone-%d", i%16), "managed"}
		if i < len(s.nodes) {
			nodeID := s.nodes[i].ID
			bindings[extID] = struct {
				ExternalFingerprint string `json:"external_fingerprint"`
				Node                string `json:"node_id"`
				Fingerprint         string `json:"fingerprint"`
			}{
				ExternalFingerprint: fp,
				Node:                nodeID,
				Fingerprint:         s.w.state.Receipts[nodeID].Fingerprint,
			}
		}
	}
	now := time.Now().UTC()
	invSnap := inventorySnapshot{
		Version:    1,
		Generated:  now,
		Labels:     labels,
		Identities: identities,
		Devices:    devices,
	}
	rawSnap, err := json.Marshal(invSnap)
	if err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(invPath, rawSnap, 0o600); err != nil {
		b.Fatal(err)
	}
	s.w.inventoryAccess = &inventoryAccessConfig{
		Snapshot:      invPath,
		MaxAgeSeconds: 3600,
		Groups:        map[string][]string{"ops": {"subject-1"}},
		Bindings:      bindings,
		Rules:         []inventoryAccessRule{{Group: "ops", Tag: "zone-0", Ports: []string{"tcp:443"}}},
	}
	s.w.state.InventoryGeneration = now.Format(time.RFC3339Nano)
	s.w.state.InventoryDigest = digest(invSnap)
	invGrant := compiledGrant{
		Src: []string{s.w.state.Receipts["1"].Tag},
		Dst: []string{s.w.state.Receipts["2"].Tag},
		IP:  []string{"tcp:443"},
	}
	s.w.state.InventoryGrants = []compiledGrant{invGrant}
	s.w.state.InventoryOrigins = []inventoryAccessRule{{Group: "ops", Tag: "zone-0", Ports: []string{"tcp:443"}}}
	baseGrants := make([]compiledGrant, len(s.w.state.Plan.Grants))
	for i := range baseGrants {
		baseGrants[i] = compiledGrant{Src: []string{"tag:src"}, Dst: []string{"tag:dst"}, IP: []string{"tcp:443"}}
	}
	livePolicyRaw, err := json.Marshal(compiledPolicy{
		TagOwners: map[string][]string{},
		Grants:    append(baseGrants, invGrant),
	})
	if err != nil {
		b.Fatal(err)
	}
	s.w.state.PolicyHash, _ = canonicalPolicy(string(livePolicyRaw))
	prefetched := &prefetchedPolicy{raw: string(livePolicyRaw)}
	ctx := context.Background()

	// Warm the inventory file cache once before measuring steady-state polling.
	if _, err := s.app.workflowSnapshotFromNodes(ctx, s.nodes, prefetched); err != nil {
		b.Fatal(err)
	}

	b.Run("loadCached_512devices", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, _, err := s.w.inventoryAccess.loadCached(time.Now()); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("workflowSnapshotFromNodes_prefetched_512devices", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := s.app.workflowSnapshotFromNodes(ctx, s.nodes, prefetched); err != nil {
				b.Fatal(err)
			}
		}
	})
}

