package main

import (
	"errors"
	"slices"
	"strings"
)

// IDs bind permissions to the verified Google subject, never a reusable email.
type userServiceAccess struct {
	Destination string   `json:"destination_id"`
	Port        string   `json:"port"`
	Users       []string `json:"user_ids"`
}
type permissionUser struct {
	ID         string              `json:"id"`
	Email      string              `json:"email"`
	Name       string              `json:"name"`
	Role       string              `json:"role,omitempty"`
	Devices    []string            `json:"device_ids"`
	Services   []serviceDefinition `json:"services"`
	RequestID  string              `json:"request_id,omitempty"`
	InviteID   string              `json:"invite_id,omitempty"`
	Status     string              `json:"status,omitempty"`
	ReviewedAt string              `json:"reviewed_at,omitempty"`
	Reviewer   string              `json:"reviewer,omitempty"`
	InvitedAt  string              `json:"invited_at,omitempty"`
	InvitedBy  string              `json:"invited_by,omitempty"`
	ExpiresAt  string              `json:"expires_at,omitempty"`
}

func roleForEmail(admins map[string]bool, email string) string {
	normalized := strings.ToLower(strings.TrimSpace(email))
	if normalized != "" && admins != nil && admins[normalized] {
		return "admin"
	}
	return "member"
}

func permissionIdentity(provider string) string {
	subject := googleSubject(provider)
	if subject == "" {
		return ""
	}
	return digest("google-subject:" + subject)
}
func (w *workflow) nodePermissionIdentity(n approvalNode) string {
	if r, ok := w.state.Receipts[n.ID]; ok {
		if r.Workload || r.Fingerprint != nodeFingerprint(n) {
			return ""
		}
		return permissionIdentity(r.ProviderID)
	}
	if n.UserIdentity.Provider != "oidc" {
		return ""
	}
	return permissionIdentity(n.UserIdentity.ProviderID)
}
func (w *workflow) permissionUsers(nodes []approvalNode) []permissionUser {
	services := serviceInventory(w.state)
	return w.permissionUsersWithAccess(nodes, services, w.effectiveUserAccessWithServices(nodes, services))
}

func (w *workflow) permissionUsersWithAccess(nodes []approvalNode, services []serviceDefinition, access []userServiceAccess) []permissionUser {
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
	assignedUsers := make(map[string]bool)
	for _, entry := range w.state.UserAccess {
		for _, id := range entry.Users {
			assignedUsers[id] = true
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
		if assignedUsers[id] && users[id] == nil {
			name := receipt.Original.DisplayName
			if name == "" {
				name = receipt.Original.Email
			}
			users[id] = &permissionUser{ID: id, Email: receipt.Original.Email, Name: name, Devices: []string{}, Services: []serviceDefinition{}, Status: "legacy"}
		}
	}
	for _, pin := range w.allSSHIdentityAccess(nil) {
		id := permissionIdentity("accounts.google.com/" + pin.Subject)
		if id != "" && users[id] == nil {
			users[id] = &permissionUser{ID: id, Email: pin.Email, Name: pin.Email, Devices: []string{}, Services: []serviceDefinition{}, Status: "legacy"}
		}
	}
	planDevices := make(map[string]bool, len(w.state.Plan.Devices))
	for _, id := range w.state.Plan.Devices {
		planDevices[id] = true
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
		approved := planDevices[n.ID]
		if _, exists := users[id]; !exists {
			if ok, _ := w.eligible(n); !ok && !approved {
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
		if approved {
			users[id].Devices = append(users[id].Devices, n.ID)
		}
	}
	accessByService := make(map[string][]string, len(access))
	for _, grant := range access {
		key := grant.Destination + "/" + grant.Port
		accessByService[key] = append(accessByService[key], grant.Users...)
	}
	for _, s := range services {
		for _, id := range accessByService[serviceKey(s)] {
			if u := users[id]; u != nil {
				u.Services = append(u.Services, s)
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
	serviceByKey := make(map[string]serviceDefinition, len(services))
	for _, s := range services {
		serviceByKey[serviceKey(s)] = s
	}
	for _, inv := range activeCompanyInvites(w.state.Invites, nowUTC()) {
		invServices := []serviceDefinition{}
		if inv.AutoAccess != nil {
			if svc, ok := serviceByKey[inv.AutoAccess.DestinationID+"/"+inv.AutoAccess.Port]; ok {
				invServices = append(invServices, svc)
			}
		}
		result = append(result, permissionUser{
			ID:        "invite:" + inv.ID,
			Email:     inv.Email,
			Name:      inv.Email,
			Role:      "member",
			Devices:   []string{},
			Services:  invServices,
			InviteID:  inv.ID,
			Status:    "invited",
			InvitedAt: inv.CreatedAt,
			InvitedBy: inv.InvitedBy,
			ExpiresAt: inv.ExpiresAt,
		})
	}
	slices.SortFunc(result, func(a, b permissionUser) int { return strings.Compare(a.Email+a.ID, b.Email+b.ID) })
	return result
}

// Legacy edges are projected as user intent until an explicit migration/review.
func (w *workflow) effectiveUserAccess(nodes []approvalNode) []userServiceAccess {
	return w.effectiveUserAccessWithServices(nodes, serviceInventory(w.state))
}

func (w *workflow) effectiveUserAccessWithServices(nodes []approvalNode, services []serviceDefinition) []userServiceAccess {
	ids := make(map[string]string, len(nodes))
	for _, n := range nodes {
		ids[n.ID] = w.nodePermissionIdentity(n)
	}
	savedByService := make(map[string]userServiceAccess, len(w.state.UserAccess))
	for _, saved := range w.state.UserAccess {
		key := saved.Destination + "/" + saved.Port
		if _, exists := savedByService[key]; !exists {
			savedByService[key] = saved
		}
	}
	teamUsers := make(map[string][]string, len(w.state.Plan.Teams))
	teamSeen := make(map[string]map[string]bool, len(w.state.Plan.Teams))
	for _, team := range w.state.Plan.Teams {
		seen := teamSeen[team.Name]
		if seen == nil {
			seen = map[string]bool{}
			teamSeen[team.Name] = seen
		}
		for _, device := range team.Devices {
			if id := ids[device]; id != "" && !seen[id] {
				seen[id] = true
				teamUsers[team.Name] = append(teamUsers[team.Name], id)
			}
		}
	}
	grantUsersByService := make(map[string]map[string]bool)
	for _, g := range w.state.Plan.Grants {
		users := teamUsers[g.Team]
		if len(users) == 0 {
			continue
		}
		for _, dst := range g.Destinations {
			for _, port := range g.Ports {
				key := dst + "/" + port
				if _, managed := savedByService[key]; managed {
					continue
				}
				set := grantUsersByService[key]
				if set == nil {
					set = make(map[string]bool, len(users))
					grantUsersByService[key] = set
				}
				for _, id := range users {
					set[id] = true
				}
			}
		}
	}
	result := make([]userServiceAccess, 0, len(services))
	for _, s := range services {
		key := serviceKey(s)
		entry := userServiceAccess{Destination: s.Destination, Port: s.Port, Users: []string{}}
		if saved, managed := savedByService[key]; managed {
			if !s.Privileged {
				entry.Users = append(entry.Users, saved.Users...)
			}
		} else if !s.Privileged {
			if set := grantUsersByService[key]; len(set) > 0 {
				entry.Users = make([]string, 0, len(set))
				for id := range set {
					entry.Users = append(entry.Users, id)
				}
			}
		}
		slices.Sort(entry.Users)
		result = append(result, entry)
	}
	return result
}
func compileUserServices(plan accessPlan, access []userServiceAccess, nodes []approvalNode, w *workflow) accessPlan {
	return compileUserServicesWithServices(plan, access, w.state.Services, nodes, w)
}

func compileUserServicesWithServices(plan accessPlan, access []userServiceAccess, services []serviceDefinition, nodes []approvalNode, w *workflow) accessPlan {
	result := accessPlan{Devices: append([]string{}, plan.Devices...), Teams: []accessTeam{}, Grants: []accessGrant{}, Transport: plan.Transport}
	teamDevices := make(map[string][]string, len(plan.Teams))
	for _, team := range plan.Teams {
		teamDevices[team.Name] = append(teamDevices[team.Name], team.Devices...)
	}
	endpoints := map[string]map[string]bool{}
	definitions := map[string]userServiceAccess{}
	for _, g := range plan.Grants {
		devices := teamDevices[g.Team]
		for _, dst := range g.Destinations {
			for _, port := range g.Ports {
				key := dst + "/" + port
				if endpoints[key] == nil {
					endpoints[key] = map[string]bool{}
					definitions[key] = userServiceAccess{Destination: dst, Port: port}
				}
				for _, device := range devices {
					endpoints[key][device] = true
				}
			}
		}
	}
	identities := make(map[string]string, len(nodes))
	for _, n := range nodes {
		identities[n.ID] = w.nodePermissionIdentity(n)
	}
	planDevices := make(map[string]bool, len(plan.Devices))
	devicesByIdentity := make(map[string][]string)
	for _, device := range plan.Devices {
		planDevices[device] = true
		if id := identities[device]; id != "" {
			if r, ok := w.state.Receipts[device]; ok && r.excludesUserGrants() {
				continue
			}
			devicesByIdentity[id] = append(devicesByIdentity[id], device)
		}
	}
	if len(plan.DeviceGrants) > 0 {
		for _, dg := range plan.DeviceGrants {
			if !planDevices[dg.Destination] {
				continue
			}
			var devices []string
			for _, d := range dg.Devices {
				if planDevices[d] {
					devices = append(devices, d)
				}
			}
			if len(devices) > 0 {
				slices.Sort(devices)
				result.DeviceGrants = append(result.DeviceGrants, deviceServiceGrant{
					Destination: dg.Destination,
					Port:        dg.Port,
					Devices:     devices,
				})
			}
		}
		canonicalizeDeviceGrants(result.DeviceGrants)
	}
	for _, entry := range access {
		key := entry.Destination + "/" + entry.Port
		if !planDevices[entry.Destination] {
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
		if isPrivilegedService(services, entry.Destination, entry.Port) {
			continue
		}
		for _, id := range entry.Users {
			for _, device := range devicesByIdentity[id] {
				endpoints[key][device] = true
			}
		}
	}
	keys := make([]string, 0, len(endpoints))
	for key := range endpoints {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	teams := map[string]bool{}
	for _, key := range keys {
		devices := make([]string, 0, len(endpoints[key]))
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
	sortGrantsByDigest(result.Grants)
	return result
}

func planHasTeamGrant(plan accessPlan, destination, port string) bool {
	for _, g := range plan.Grants {
		if slices.Contains(g.Destinations, destination) && slices.Contains(g.Ports, port) {
			return true
		}
	}
	return false
}

func planHasServiceGrant(plan accessPlan, destination, port string) bool {
	if planHasTeamGrant(plan, destination, port) {
		return true
	}
	for _, dg := range plan.DeviceGrants {
		if dg.Destination == destination && dg.Port == port && len(dg.Devices) > 0 {
			return true
		}
	}
	return false
}

func migratePlanServiceGrants(plan accessPlan, oldDst, oldPort, newDst, newPort string) accessPlan {
	out := clonePlan(plan)
	if oldDst == newDst && oldPort == newPort {
		return out
	}
	var nextGrants []accessGrant
	for _, g := range out.Grants {
		hasDst := slices.Contains(g.Destinations, oldDst)
		hasPort := slices.Contains(g.Ports, oldPort)
		if !hasDst || !hasPort {
			nextGrants = append(nextGrants, g)
			continue
		}
		otherDsts := slices.DeleteFunc(append([]string{}, g.Destinations...), func(d string) bool { return d == oldDst })
		otherPorts := slices.DeleteFunc(append([]string{}, g.Ports...), func(p string) bool { return p == oldPort })
		if len(otherDsts) > 0 {
			nextGrants = append(nextGrants, accessGrant{
				Team:         g.Team,
				Destinations: otherDsts,
				Ports:        append([]string{}, g.Ports...),
			})
		}
		if len(otherPorts) > 0 {
			nextGrants = append(nextGrants, accessGrant{
				Team:         g.Team,
				Destinations: []string{oldDst},
				Ports:        otherPorts,
			})
		}
		nextGrants = append(nextGrants, accessGrant{
			Team:         g.Team,
			Destinations: []string{newDst},
			Ports:        []string{newPort},
		})
	}
	if nextGrants == nil {
		nextGrants = []accessGrant{}
	}
	out.Grants = nextGrants
	for i := range out.DeviceGrants {
		if out.DeviceGrants[i].Destination == oldDst && out.DeviceGrants[i].Port == oldPort {
			out.DeviceGrants[i].Destination = newDst
			out.DeviceGrants[i].Port = newPort
		}
	}
	canonicalizeDeviceGrants(out.DeviceGrants)
	return out
}

func stripPlanServiceGrants(plan accessPlan, destination, port string) accessPlan {
	out := clonePlan(plan)
	var nextGrants []accessGrant
	usedTeams := map[string]bool{}
	for _, g := range out.Grants {
		hasDst := slices.Contains(g.Destinations, destination)
		hasPort := slices.Contains(g.Ports, port)
		if !hasDst || !hasPort {
			nextGrants = append(nextGrants, g)
			usedTeams[g.Team] = true
			continue
		}
		otherDsts := slices.DeleteFunc(append([]string{}, g.Destinations...), func(d string) bool { return d == destination })
		otherPorts := slices.DeleteFunc(append([]string{}, g.Ports...), func(p string) bool { return p == port })
		if len(otherDsts) > 0 {
			nextGrants = append(nextGrants, accessGrant{
				Team:         g.Team,
				Destinations: otherDsts,
				Ports:        append([]string{}, g.Ports...),
			})
			usedTeams[g.Team] = true
		}
		if len(otherPorts) > 0 {
			nextGrants = append(nextGrants, accessGrant{
				Team:         g.Team,
				Destinations: []string{destination},
				Ports:        otherPorts,
			})
			usedTeams[g.Team] = true
		}
	}
	if nextGrants == nil {
		nextGrants = []accessGrant{}
	}
	out.Grants = nextGrants
	var nextTeams []accessTeam
	for _, t := range out.Teams {
		if usedTeams[t.Name] {
			nextTeams = append(nextTeams, t)
		}
	}
	if nextTeams == nil {
		nextTeams = []accessTeam{}
	}
	out.Teams = nextTeams
	out.DeviceGrants = slices.DeleteFunc(cloneDeviceGrants(out.DeviceGrants), func(dg deviceServiceGrant) bool {
		return dg.Destination == destination && dg.Port == port
	})
	if len(out.DeviceGrants) == 0 {
		out.DeviceGrants = nil
	}
	return out
}

func migrateUserAccessEntry(access []userServiceAccess, oldDst, oldPort, newDst, newPort string) ([]userServiceAccess, error) {
	oldKey := oldDst + "/" + oldPort
	newKey := newDst + "/" + newPort
	if oldKey == newKey {
		return append([]userServiceAccess{}, access...), nil
	}
	out := make([]userServiceAccess, 0, len(access))
	for _, entry := range access {
		key := entry.Destination + "/" + entry.Port
		if key == newKey {
			return nil, errors.New("a service already exists for that destination and port")
		}
		if key == oldKey {
			out = append(out, userServiceAccess{
				Destination: newDst,
				Port:        newPort,
				Users:       append([]string{}, entry.Users...),
			})
		} else {
			out = append(out, userServiceAccess{
				Destination: entry.Destination,
				Port:        entry.Port,
				Users:       append([]string{}, entry.Users...),
			})
		}
	}
	return out, nil
}

func removeUserAccessEntry(access []userServiceAccess, destination, port string) []userServiceAccess {
	out := make([]userServiceAccess, 0, len(access))
	for _, entry := range access {
		if entry.Destination == destination && entry.Port == port {
			continue
		}
		out = append(out, userServiceAccess{
			Destination: entry.Destination,
			Port:        entry.Port,
			Users:       append([]string{}, entry.Users...),
		})
	}
	return out
}
func validateUserAccess(access []userServiceAccess) error {
	if len(access) > 128 {
		return errors.New("user service limit reached")
	}
	seen := map[string]bool{}
	for _, entry := range access {
		s := serviceDefinition{Name: "service", Destination: entry.Destination, Port: entry.Port}
		if validateServices([]serviceDefinition{s}) != nil || seen[serviceKey(s)] || len(entry.Users) > 512 {
			return errors.New("invalid user service permissions")
		}
		seen[serviceKey(s)] = true
		ids := map[string]bool{}
		for _, id := range entry.Users {
			if !sha256Hex.MatchString(id) || ids[id] {
				return errors.New("invalid permission identity")
			}
			ids[id] = true
		}
	}
	return nil
}
func validateUserAccessAgainstServices(access []userServiceAccess, services []serviceDefinition) error {
	if err := validateUserAccess(access); err != nil {
		return err
	}
	for _, entry := range access {
		if len(entry.Users) > 0 && isPrivilegedService(services, entry.Destination, entry.Port) {
			return errors.New("privileged services cannot use user-wide access; assign explicit per-device grants instead")
		}
	}
	return nil
}

// Caller must hold a.workflow.mu.
func (a *app) servicePermissionPlan(nodes []approvalNode, destination, port string, ids []string) (accessPlan, []userServiceAccess, error) {
	w := a.workflow
	return w.withUserService(nodes, w.effectiveUserAccess(nodes), userServiceAccess{
		Destination: destination, Port: port, Users: ids,
	})
}

func (w *workflow) withUserService(nodes []approvalNode, prior []userServiceAccess, entry userServiceAccess) (accessPlan, []userServiceAccess, error) {
	key := serviceKey(serviceDefinition{Destination: entry.Destination, Port: entry.Port})
	if !slices.ContainsFunc(serviceInventory(w.state), func(service serviceDefinition) bool {
		return serviceKey(service) == key
	}) {
		return accessPlan{}, nil, errors.New("choose a saved service")
	}
	if len(entry.Users) > 0 && isPrivilegedService(w.state.Services, entry.Destination, entry.Port) {
		return accessPlan{}, nil, errors.New("privileged services cannot use user-wide access; assign explicit per-device grants instead")
	}
	known := map[string]bool{}
	for _, u := range w.permissionUsers(nodes) {
		if u.Status != "revoked" && u.Status != "invited" {
			known[u.ID] = true
		}
	}
	for _, id := range entry.Users {
		if !known[id] {
			return accessPlan{}, nil, errors.New("choose a verified user")
		}
	}
	entry.Users = append([]string{}, entry.Users...)
	access := append([]userServiceAccess{}, prior...)
	index := slices.IndexFunc(access, func(assigned userServiceAccess) bool {
		return assigned.Destination == entry.Destination && assigned.Port == entry.Port
	})
	if index < 0 {
		access = append(access, entry)
	} else {
		access[index] = entry
	}
	if err := validateUserAccessAgainstServices(access, w.state.Services); err != nil {
		return accessPlan{}, nil, err
	}
	return compileUserServices(w.state.Plan, access, nodes, w), access, nil
}
