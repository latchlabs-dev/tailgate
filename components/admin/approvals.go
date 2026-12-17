package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const maxTagConcurrency = 4

// Every selector is an administrator-owned, unclaimable node tag. Never compile
// email/IP selectors: Headscale can reuse addresses after a node is deleted.
type accessTeam struct {
	Name    string   `json:"name"`
	Devices []string `json:"device_ids"`
}
type accessGrant struct {
	Team         string   `json:"team"`
	Destinations []string `json:"destination_ids"`
	Ports        []string `json:"ports"`
}
type accessPlan struct {
	Devices      []string             `json:"device_ids"`
	Teams        []accessTeam         `json:"teams"`
	Grants       []accessGrant        `json:"grants"`
	DeviceGrants []deviceServiceGrant `json:"device_grants,omitempty"`
	Transport    []transportGrant     `json:"transport_grants,omitempty"`
}
type approvalNode struct {
	projectedDeadline string // internal only, never decoded from inventory
	node
	MachineKey   string `json:"machineKey"`
	UserIdentity struct {
		user
		ProviderID string `json:"providerId"`
	} `json:"user"`
}
type deviceReceipt struct {
	TransferApproval string `json:"transfer_approval,omitempty"`
	// The containing receipt binds this pre-tag deadline to the original
	// identity, exact machine, node ID and unique approval tag.
	PendingRenewal    string `json:"pending_renewal,omitempty"`
	ExpiryDisabled    bool   `json:"expiry_disabled,omitempty"`
	ID                string `json:"id"`
	Fingerprint       string `json:"fingerprint"`
	Tag               string `json:"tag"`
	Original          user   `json:"original"`
	ProviderID        string `json:"provider_id"`
	Expiry            string `json:"expiry"`
	ApprovedAt        string `json:"approved_at"`
	Workload          bool   `json:"workload,omitempty"`
	EnrollmentTag     string `json:"enrollment_tag,omitempty"`
	DeviceClass        string          `json:"device_class,omitempty"`
	ExcludeUserGrants  bool            `json:"exclude_user_grants,omitempty"`
	Taxonomy           *deviceTaxonomy `json:"taxonomy,omitempty"`
	PrivilegedApproved bool            `json:"privileged_approved,omitempty"`
}

// Workload admission is an operator-installed, exact-key pin, never a tag-wide grant.
type workloadPin struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Tag         string `json:"tag"`
	Expiry      string `json:"expiry"`
}
type accessProposal struct {
	UserAccess        []userServiceAccess    `json:"user_access,omitempty"`
	ClearUserAccess   bool                   `json:"clear_user_access,omitempty"`
	Services          []serviceDefinition    `json:"services,omitempty"`
	ClearServices     bool                   `json:"clear_services,omitempty"`
	ServiceMigration  *serviceAutoAccessSync `json:"service_migration,omitempty"`
	InventoryPolicy   *inventoryPolicy       `json:"inventory_policy,omitempty"`
	SSHAccess         *[]sshAccessPin        `json:"ssh_access,omitempty"`
	SSHIdentityAccess *[]sshIdentityAccess   `json:"ssh_identity_access,omitempty"`
	TaxonomyChanges        []taxonomyChange        `json:"taxonomy_changes,omitempty"`
	PrivilegedOnly         bool                    `json:"privileged_only,omitempty"`
	PrivilegedImpact       bool                    `json:"privileged_impact,omitempty"`
	DynamicPolicy          *dynamicPolicy          `json:"dynamic_policy,omitempty"`
	RollbackFromRevision   uint64                  `json:"rollback_from_revision,omitempty"`
	RollbackSkippedDevices []rollbackSkippedDevice `json:"rollback_skipped_devices,omitempty"`
	RollbackSkippedUsers   int                     `json:"rollback_skipped_users,omitempty"`
	ID                     string                  `json:"id"`
	Revision          uint64                 `json:"revision"`
	Inventory         string                 `json:"inventory"`
	Plan              accessPlan             `json:"plan"`
	Comment           string                 `json:"comment"`
	Status            string                 `json:"status"`
	CreatedAt         string                 `json:"created_at"`
	Actor             string                 `json:"actor"`
}
type workflowAudit struct {
	At       string `json:"at"`
	Actor    string `json:"actor"`
	Action   string `json:"action"`
	Proposal string `json:"proposal,omitempty"`
	Revision uint64 `json:"revision"`
	Detail   string `json:"detail,omitempty"`
}
type workflowState struct {
	InventoryGeneration    string                       `json:"inventory_generation,omitempty"`
	InventoryDigest        string                       `json:"inventory_digest,omitempty"`
	InventoryExpires       int64                        `json:"inventory_expires,omitempty"`
	InventoryOrigins       []inventoryAccessRule        `json:"inventory_origins,omitempty"`
	InventoryGrants        []compiledGrant              `json:"inventory_grants,omitempty"`
	InventoryPolicy        *inventoryPolicy             `json:"inventory_policy,omitempty"`
	UserAccess             []userServiceAccess          `json:"user_access,omitempty"`
	Services               []serviceDefinition          `json:"services,omitempty"`
	SSHAccess              []sshAccessPin               `json:"ssh_access,omitempty"`
	SSHIdentityAccess      []sshIdentityAccess          `json:"ssh_identity_access,omitempty"`
	IdentityGroups         []identityGroup              `json:"identity_groups,omitempty"`
	DynamicGroups          []dynamicGroup               `json:"dynamic_groups,omitempty"`
	PortProfiles           []portProfile                `json:"port_profiles,omitempty"`
	DynamicRules           []dynamicAccessRule          `json:"dynamic_rules,omitempty"`
	Version                int                          `json:"version"`
	Revision               uint64                       `json:"revision"`
	Plan                   accessPlan                   `json:"plan"`
	Receipts               map[string]deviceReceipt     `json:"receipts"`
	Proposals              []accessProposal             `json:"proposals"`
	Audit                  []workflowAudit              `json:"audit"`
	MemberAudit            []workflowAudit              `json:"member_audit,omitempty"`
	PolicyHash             string                       `json:"policy_hash"`
	Pending                string                       `json:"pending"`
	Blocked                string                       `json:"blocked"`
	BlockedDetail          string                       `json:"blocked_detail,omitempty"`
	DenialVerified         bool                         `json:"denial_verified"`
	LastPlan               *accessPlan                  `json:"last_plan,omitempty"`
	EffectivePlan          *accessPlan                  `json:"effective_plan,omitempty"`
	Quarantined            map[string]quarantinedDevice `json:"quarantined,omitempty"`
	Degraded               string                       `json:"degraded,omitempty"`
	WritesPaused           bool                         `json:"writes_paused,omitempty"`
	Requests               []companyRequest             `json:"requests,omitempty"`
	Invites                   []companyInvite              `json:"invites,omitempty"`
	AutoExcluded              map[string]string            `json:"auto_excluded,omitempty"`
	CompanyRevokedExcluded    map[string]string            `json:"company_revoked_excluded,omitempty"`
	CompanyReapprovalEligible map[string]string            `json:"company_reapproval_eligible,omitempty"`
}
type workflow struct {
	guardHeartbeat     string
	inventoryAccess    *inventoryAccessConfig
	inventoryLastError *inventoryError
	sshAccess          []sshAccessPin
	sshIdentityAccess  []sshIdentityAccess
	// Lock hierarchy: opMu serializes multi-step Headscale transactions and
	// must always be acquired before mu. Never acquire opMu while holding mu,
	// and never hold mu across outbound Headscale HTTP calls or disk config reads.
	opMu      sync.Mutex
	mu        sync.RWMutex
	store     *privateState
	domains   map[string]bool
	workloads map[string]workloadPin
	state     workflowState
}
type pendingDevice struct {
	TransferTo           string           `json:"transfer_to,omitempty"`
	ApprovalExpiry       string           `json:"approval_expiry,omitempty"`
	ExpiryDisabled       bool             `json:"expiry_disabled,omitempty"`
	CanToggleExpiry      bool             `json:"can_toggle_expiry,omitempty"`
	DeviceClass          string           `json:"device_class,omitempty"`
	ExcludeUserGrants    bool             `json:"exclude_user_grants,omitempty"`
	CanSetDeviceClass    bool             `json:"can_set_device_class,omitempty"`
	Taxonomy             *deviceTaxonomy  `json:"taxonomy,omitempty"`
	PrivilegedApproved   bool             `json:"privileged_approved,omitempty"`
	CanEditTaxonomy      bool             `json:"can_edit_taxonomy,omitempty"`
	CanSetPrivileged     bool             `json:"can_set_privileged,omitempty"`
	DynamicGroups        []string         `json:"dynamic_groups,omitempty"`
	ID                   string           `json:"id"`
	Name                 string           `json:"name"`
	Email                string           `json:"email"`
	Eligible             bool             `json:"eligible"`
	Reason               string           `json:"reason"`
	Approved             bool             `json:"approved"`
	Quarantined          bool             `json:"quarantined,omitempty"`
	QuarantineReason     string           `json:"quarantine_reason,omitempty"`
	Readiness            *deviceReadiness `json:"readiness,omitempty"`
	DuplicateHostnameIDs []string         `json:"duplicate_hostname_ids,omitempty"`
	Stale                bool             `json:"stale,omitempty"`
	StaleDays            int              `json:"stale_days,omitempty"`
}
type workflowView struct {
	InheritedUnverified  bool                         `json:"inherited_unverified,omitempty"`
	Inherited            []inventoryAudience          `json:"inherited_access,omitempty"`
	InventoryRules       []inventoryAccessRule        `json:"inventory_rules,omitempty"`
	InventoryGroups      map[string][]string          `json:"inventory_groups,omitempty"`
	InventoryBindings    []inventoryBindingView       `json:"inventory_bindings,omitempty"`
	InventoryStatus      *inventoryStatusView         `json:"inventory_status,omitempty"`
	InventoryUnavailable bool                         `json:"inventory_unavailable,omitempty"`
	InventoryCounts      map[string]int               `json:"inventory_counts,omitempty"`
	InventoryTags        map[string][]string          `json:"inventory_tags,omitempty"`
	InventoryLabels      map[string]string            `json:"inventory_labels,omitempty"`
	Users                []permissionUser             `json:"users"`
	ServiceAccess        []userServiceAccess          `json:"service_access"`
	Services             []serviceDefinition          `json:"services"`
	Revision             uint64                       `json:"revision"`
	Inventory            string                       `json:"inventory"`
	Writes               bool                         `json:"writes"`
	Blocked              string                       `json:"blocked"`
	BlockedDetail        string                       `json:"blocked_detail,omitempty"`
	DenialVerified       bool                         `json:"denial_verified"`
	Plan                 accessPlan                   `json:"plan"`
	LastPlan             *accessPlan                  `json:"last_plan,omitempty"`
	EffectivePlan        *accessPlan                  `json:"effective_plan,omitempty"`
	Quarantined          map[string]quarantinedDevice `json:"quarantined,omitempty"`
	Degraded             string                       `json:"degraded,omitempty"`
	WritesPaused         bool                         `json:"writes_paused,omitempty"`
	Devices              []pendingDevice              `json:"devices"`
	Proposals            []accessProposal             `json:"proposals"`
	Audit                []workflowAudit              `json:"audit"`
	Owners               map[string]user              `json:"original_owners"`
	Requests             []companyRequest             `json:"requests"`
	Invites              []companyInvite              `json:"invites,omitempty"`
	// SSH logins the applied plan activates, and those each pending proposal
	// would activate, so reviewers see host-account access before approving.
	SSHAccess     []sshAccessStatus            `json:"ssh_access"`
	SSHRules      []sshRuleView                `json:"ssh_rules,omitempty"`
	ProposalSSH          map[string][]sshAccessStatus   `json:"proposal_ssh_access"`
	ProposalEdges        map[string]planEdgeDiff        `json:"proposal_edges,omitempty"`
	ProposalDiffs        map[string]planDiff            `json:"proposal_diffs,omitempty"`
	ProposalTaxonomy     map[string][]taxonomyDiffEntry `json:"proposal_taxonomy,omitempty"`
	DynamicPolicy        dynamicPolicy                  `json:"dynamic_policy"`
	IdentityGroupMembers []identityGroupMembershipView  `json:"identity_group_members,omitempty"`
	DynamicGroupMembers  []dynamicGroupMembershipView   `json:"dynamic_group_members,omitempty"`
	DynamicRuleMatches   []dynamicRuleMatchView         `json:"dynamic_rule_matches,omitempty"`
	ProposalDynamicDiffs map[string]dynamicPolicyDiff   `json:"proposal_dynamic_diffs,omitempty"`
	Checkpoints          []policyCheckpointView         `json:"checkpoints,omitempty"`
}

type teamDiff struct {
	Name           string   `json:"name"`
	AddedDevices   []string `json:"added_devices"`
	RemovedDevices []string `json:"removed_devices"`
}

type transportDiff struct {
	Kind           string   `json:"kind"`
	Destination    string   `json:"destination_id"`
	AddedSources   []string `json:"added_sources"`
	RemovedSources []string `json:"removed_sources"`
}

type deviceGrantDiff struct {
	Destination    string   `json:"destination_id"`
	Port           string   `json:"port"`
	AddedDevices   []string `json:"added_devices"`
	RemovedDevices []string `json:"removed_devices"`
}

type planDiff struct {
	AddedDevices        []string             `json:"added_devices"`
	RemovedDevices      []string             `json:"removed_devices"`
	AddedTeams          []accessTeam         `json:"added_teams"`
	RemovedTeams        []accessTeam         `json:"removed_teams"`
	UpdatedTeams        []teamDiff           `json:"updated_teams"`
	AddedGrants         []accessGrant        `json:"added_grants"`
	RemovedGrants       []accessGrant        `json:"removed_grants"`
	AddedDeviceGrants   []deviceServiceGrant `json:"added_device_grants"`
	RemovedDeviceGrants []deviceServiceGrant `json:"removed_device_grants"`
	UpdatedDeviceGrants []deviceGrantDiff    `json:"updated_device_grants"`
	AddedTransport      []transportGrant     `json:"added_transport"`
	RemovedTransport    []transportGrant     `json:"removed_transport"`
	UpdatedTransport    []transportDiff      `json:"updated_transport"`
}
type compiledGrant struct {
	Src []string         `json:"src"`
	Dst []string         `json:"dst"`
	IP  []string         `json:"ip,omitempty"`
	Via []string         `json:"via,omitempty"`
	App map[string][]any `json:"app,omitempty"`
}
type compiledPolicy struct {
	TagOwners map[string][]string `json:"tagOwners"`
	Grants    []compiledGrant     `json:"grants"`
	SSH       []compiledSSH       `json:"ssh,omitempty"`
}

var teamName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
var exactPort = regexp.MustCompile(`^(tcp|udp):([1-9][0-9]{0,4})$`)
var googleMemberSubject = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)
var approvalTag = regexp.MustCompile(`^tag:tailgate-[0-9a-f]{32}$`)
var workloadTag = regexp.MustCompile(`^tag:[a-z][a-z0-9-]{0,63}$`)
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func googleMemberIdentity(id string) bool {
	for _, prefix := range []string{"https://accounts.google.com/", "accounts.google.com/"} {
		if strings.HasPrefix(id, prefix) {
			return googleMemberSubject.MatchString(strings.TrimPrefix(id, prefix))
		}
	}
	return false
}

func loadWorkflow(path string) (*workflow, error) {
	b, err := readBounded(path)
	var c struct {
		InventoryAccess *inventoryAccessConfig `json:"inventory_access,omitempty"`
		StatePath       string                 `json:"state_path"`
		Domains         []string               `json:"allowed_domains"`
		Workloads       []workloadPin          `json:"workloads,omitempty"`
		SSH             []sshAccessPin         `json:"ssh_access,omitempty"`
		SSHIdentities   []sshIdentityAccess    `json:"ssh_identity_access,omitempty"`
	}
	if err != nil || uniqueJSON(b) != nil {
		return nil, errors.New("invalid workflow configuration")
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || len(c.Domains) == 0 || len(c.Domains) > 16 {
		return nil, errors.New("invalid workflow configuration")
	}
	w := &workflow{guardHeartbeat: "/run/tailgate-inventory-guard/heartbeat", domains: map[string]bool{}, workloads: map[string]workloadPin{}}
	if len(c.Workloads) > 512 {
		return nil, errors.New("too many workload pins")
	}
	if c.InventoryAccess != nil || len(c.Workloads) > 0 || len(c.SSH) > 0 || len(c.SSHIdentities) > 0 {
		info, e := os.Lstat(path)
		if e != nil || !trustedWorkloadConfig(info) {
			return nil, errors.New("workload configuration must be private or root-owned and service-readable without group write access")
		}
	}
	if err := validateSSHAccess(c.SSH); err != nil {
		return nil, err
	}
	if err := c.InventoryAccess.validate(); err != nil {
		return nil, err
	}
	w.inventoryAccess = c.InventoryAccess
	w.sshAccess = c.SSH
	for _, pin := range c.Workloads {
		_, expiryError := time.Parse(time.RFC3339Nano, pin.Expiry)
		// Expired pins must still load so the monitor can withdraw existing grants.
		if !idPattern.MatchString(pin.ID) || !sha256Hex.MatchString(pin.Fingerprint) || !workloadTag.MatchString(pin.Tag) || strings.HasPrefix(pin.Tag, "tag:tailgate-") || expiryError != nil || strings.HasPrefix(pin.Expiry, "0001-") {
			return nil, errors.New("invalid workload pin")
		}
		if _, exists := w.workloads[pin.ID]; exists {
			return nil, errors.New("duplicate workload pin")
		}
		w.workloads[pin.ID] = pin
	}
	for _, domain := range c.Domains {
		if domain != strings.ToLower(domain) || !strings.Contains(domain, ".") || strings.ContainsAny(domain, " /:@\r\n") {
			return nil, errors.New("invalid workflow domain")
		}
		w.domains[domain] = true
	}
	if err := w.validateSSHIdentityAccess(c.SSHIdentities); err != nil {
		return nil, err
	}
	w.sshIdentityAccess = c.SSHIdentities
	w.store, err = openPrivateState(c.StatePath)
	if err != nil {
		return nil, err
	}
	ok, err := w.store.read(&w.state)
	if err != nil {
		w.store.close()
		return nil, err
	}
	if !ok {
		w.state = workflowState{Version: 1, Receipts: map[string]deviceReceipt{}, Plan: emptyPlan()}
		if err = w.store.write(w.state); err != nil {
			w.store.close()
			return nil, err
		}
	}
	if w.state.Version != 1 || w.state.Receipts == nil || len(w.state.Receipts) > 512 || len(w.state.Proposals) > 128 || len(w.state.Audit) > 512 || len(w.state.MemberAudit) > 512 || len(w.state.Requests) > 512 || len(w.state.Invites) > 512 || len(w.state.AutoExcluded) > 512 || len(w.state.CompanyRevokedExcluded) > 512 || len(w.state.CompanyReapprovalEligible) > 512 {
		w.store.close()
		return nil, errors.New("invalid approval ledger")
	}
	if err := validateServices(w.state.Services); err != nil {
		w.store.close()
		return nil, err
	}
	if err := validateUserAccessAgainstServices(w.state.UserAccess, w.state.Services); err != nil {
		w.store.close()
		return nil, err
	}
	if err := validateSSHAccess(w.state.SSHAccess); err != nil {
		w.store.close()
		return nil, err
	}
	if err := w.validateSSHIdentityAccess(w.state.SSHIdentityAccess); err != nil {
		w.store.close()
		return nil, err
	}
	if err := validateCompanyRequests(w.state.Requests); err != nil {
		w.store.close()
		return nil, err
	}
	if err := validateCompanyInvites(w.state.Invites); err != nil {
		w.store.close()
		return nil, err
	}
	if err := w.state.InventoryPolicy.validate(); err != nil {
		w.store.close()
		return nil, err
	}
	for id, fingerprint := range w.state.AutoExcluded {
		if !idPattern.MatchString(id) || !sha256Hex.MatchString(fingerprint) {
			w.store.close()
			return nil, errors.New("invalid automatic admission exclusion")
		}
	}
	for id, fingerprint := range w.state.CompanyRevokedExcluded {
		if !idPattern.MatchString(id) || !sha256Hex.MatchString(fingerprint) {
			w.store.close()
			return nil, errors.New("invalid company revocation exclusion")
		}
	}
	for id, fingerprint := range w.state.CompanyReapprovalEligible {
		if !idPattern.MatchString(id) || !sha256Hex.MatchString(fingerprint) {
			w.store.close()
			return nil, errors.New("invalid company re-approval eligibility")
		}
	}
	for id, receipt := range w.state.Receipts {
		identityValid := googleMemberIdentity(receipt.ProviderID) && receipt.Original.Provider == "oidc" && receipt.Original.Email != "" && receipt.EnrollmentTag == ""
		if receipt.Workload {
			identityValid = receipt.ProviderID == "" && receipt.Original.Provider == "" && receipt.Original.Email == "" && workloadTag.MatchString(receipt.EnrollmentTag) && !strings.HasPrefix(receipt.EnrollmentTag, "tag:tailgate-")
		}
		if receipt.PendingRenewal != "" {
			deadline, err := time.Parse(time.RFC3339Nano, receipt.PendingRenewal)
			if receipt.Workload || err != nil || deadline.IsZero() {
				w.store.close()
				return nil, errors.New("invalid pending human renewal")
			}
		}
		if receipt.DeviceClass != "" && receipt.DeviceClass != "personal" && receipt.DeviceClass != "shared" {
			w.store.close()
			return nil, errors.New("invalid device class in approval receipt")
		}
		if receipt.Workload && (receipt.DeviceClass != "" || receipt.ExcludeUserGrants) {
			w.store.close()
			return nil, errors.New("workload receipt cannot set human device class")
		}
		if !idPattern.MatchString(id) || receipt.ID != id || !approvalTag.MatchString(receipt.Tag) || !sha256Hex.MatchString(receipt.Fingerprint) || !identityValid {
			w.store.close()
			return nil, errors.New("invalid original identity approval receipt")
		}
		if err := validateReceiptTaxonomy(receipt); err != nil {
			w.store.close()
			return nil, err
		}
	}
	for _, prop := range w.state.Proposals {
		if err := validateTaxonomyChangesWithMode(prop.TaxonomyChanges, prop.PrivilegedOnly, prop.RollbackFromRevision > 0); err != nil {
			w.store.close()
			return nil, err
		}
		if prop.DynamicPolicy != nil {
			if err := prop.DynamicPolicy.validateStructure(); err != nil {
				w.store.close()
				return nil, err
			}
		}
	}
	if err := w.activeDynamicPolicy().validateStructure(); err != nil {
		w.store.close()
		return nil, err
	}
	if w.state.PolicyHash != "" && !sha256Hex.MatchString(w.state.PolicyHash) {
		w.store.close()
		return nil, errors.New("invalid approval policy fingerprint")
	}
	if len(w.state.Quarantined) > 512 {
		w.store.close()
		return nil, errors.New("invalid approval quarantine ledger")
	}
	for id, q := range w.state.Quarantined {
		if !idPattern.MatchString(id) || q.ID != id {
			w.store.close()
			return nil, errors.New("invalid approval quarantine entry")
		}
	}
	if err := validateStoredEffectivePlan(w); err != nil {
		w.store.close()
		return nil, err
	}
	if w.state.Pending != "" {
		if w.state.Blocked == "" {
			w.state.Blocked = "An interrupted policy transition requires reconciliation"
		}
		w.state.DenialVerified = false
		w.state.Pending = ""
	}
	if w.state.Revision > 0 && w.checkpointPath() != "" {
		if _, statErr := os.Lstat(w.checkpointPath()); os.IsNotExist(statErr) {
			w.recordCheckpoint(w.state, "system:startup", "baseline checkpoint", "", "Baseline checkpoint captured on startup")
		}
	}
	return w, nil
}

// pruneProposalsForLedgerBudget evicts oldest non-pending historical proposals
// when approaching the 2 MiB privateState ceiling so approval/rejection/new
// proposals cannot deadlock on accumulated completed proposal payloads.
func pruneProposalsForLedgerBudget(state *workflowState, limit int) error {
	for {
		encoded, err := json.MarshalIndent(state, "", "  ")
		if err != nil {
			return err
		}
		if len(encoded)+1 <= limit {
			return nil
		}
		dropIdx := -1
		for i, p := range state.Proposals {
			if p.Status != "pending" {
				dropIdx = i
				break
			}
		}
		if dropIdx < 0 {
			return errors.New("approval ledger exceeds capacity")
		}
		pruned := make([]accessProposal, 0, len(state.Proposals)-1)
		pruned = append(pruned, state.Proposals[:dropIdx]...)
		pruned = append(pruned, state.Proposals[dropIdx+1:]...)
		state.Proposals = pruned
	}
}

func validateStoredEffectivePlan(w *workflow) error {
	if w.state.EffectivePlan == nil {
		return nil
	}
	ep := w.state.EffectivePlan
	if len(ep.Devices) > 512 || len(ep.Teams) > 64 || len(ep.Grants) > 128 {
		return errors.New("invalid effective approval plan")
	}
	planDevices := make(map[string]bool, len(w.state.Plan.Devices))
	for _, id := range w.state.Plan.Devices {
		planDevices[id] = true
	}
	effDevices := make(map[string]bool, len(ep.Devices))
	for _, id := range ep.Devices {
		if !idPattern.MatchString(id) || effDevices[id] || !planDevices[id] {
			return errors.New("invalid effective approval plan")
		}
		if _, quarantined := w.state.Quarantined[id]; quarantined {
			return errors.New("invalid effective approval plan")
		}
		if _, hasReceipt := w.state.Receipts[id]; !hasReceipt {
			return errors.New("invalid effective approval plan")
		}
		effDevices[id] = true
	}
	teams := make(map[string]bool, len(ep.Teams))
	for _, t := range ep.Teams {
		if !teamName.MatchString(t.Name) || teams[t.Name] || len(t.Devices) == 0 {
			return errors.New("invalid effective approval plan")
		}
		teams[t.Name] = true
		seen := make(map[string]bool, len(t.Devices))
		for _, id := range t.Devices {
			if !effDevices[id] || seen[id] {
				return errors.New("invalid effective approval plan")
			}
			seen[id] = true
		}
	}
	for _, g := range ep.Grants {
		if !teams[g.Team] || len(g.Destinations) == 0 || len(g.Ports) == 0 || len(g.Ports) > 32 {
			return errors.New("invalid effective approval plan")
		}
		seen := make(map[string]bool, len(g.Destinations))
		for _, id := range g.Destinations {
			if !effDevices[id] || seen[id] {
				return errors.New("invalid effective approval plan")
			}
			seen[id] = true
		}
		seenPorts := make(map[string]bool, len(g.Ports))
		for _, port := range g.Ports {
			m := exactPort.FindStringSubmatch(port)
			var number int
			if len(m) != 3 {
				return errors.New("invalid effective approval plan")
			}
			_, _ = fmt.Sscanf(m[2], "%d", &number)
			if number > 65535 || seenPorts[port] {
				return errors.New("invalid effective approval plan")
			}
			seenPorts[port] = true
		}
	}
	if err := validateDeviceGrants(ep.DeviceGrants, effDevices); err != nil {
		return errors.New("invalid effective approval plan")
	}
	if err := validateTransport(ep.Transport, effDevices, w); err != nil {
		return errors.New("invalid effective approval plan")
	}
	return nil
}

func canonicalizePlan(p *accessPlan) error {
	if len(p.Devices) > 512 || len(p.Teams) > 64 || len(p.Grants) > 128 {
		return errors.New("plan exceeds workflow limits")
	}
	if p.Devices == nil {
		p.Devices = []string{}
	}
	if p.Teams == nil {
		p.Teams = []accessTeam{}
	}
	if p.Grants == nil {
		p.Grants = []accessGrant{}
	}
	slices.Sort(p.Devices)
	for i := range p.Teams {
		slices.Sort(p.Teams[i].Devices)
	}
	slices.SortFunc(p.Teams, func(a, b accessTeam) int { return strings.Compare(a.Name, b.Name) })
	for i := range p.Grants {
		slices.Sort(p.Grants[i].Destinations)
		slices.Sort(p.Grants[i].Ports)
	}
	sortGrantsByDigest(p.Grants)
	canonicalizeDeviceGrants(p.DeviceGrants)
	return nil
}
func emptyPlan() accessPlan {
	return accessPlan{Devices: []string{}, Teams: []accessTeam{}, Grants: []accessGrant{}}
}
func planHasAccess(p accessPlan) bool {
	return len(p.Devices) > 0 || len(p.Teams) > 0 || len(p.Grants) > 0 || len(p.DeviceGrants) > 0 || len(p.Transport) > 0
}
func clonePlan(p accessPlan) accessPlan {
	out := accessPlan{
		Devices:      append([]string{}, p.Devices...),
		Teams:        make([]accessTeam, len(p.Teams)),
		Grants:       make([]accessGrant, len(p.Grants)),
		DeviceGrants: cloneDeviceGrants(p.DeviceGrants),
	}
	if out.Devices == nil {
		out.Devices = []string{}
	}
	for i, t := range p.Teams {
		out.Teams[i] = accessTeam{Name: t.Name, Devices: append([]string{}, t.Devices...)}
	}
	for i, g := range p.Grants {
		out.Grants[i] = accessGrant{Team: g.Team, Destinations: append([]string{}, g.Destinations...), Ports: append([]string{}, g.Ports...)}
	}
	if len(p.Transport) > 0 {
		out.Transport = make([]transportGrant, len(p.Transport))
		for i, tg := range p.Transport {
			tgCopy := tg
			tgCopy.Sources = append([]string{}, tg.Sources...)
			out.Transport[i] = tgCopy
		}
	}
	return out
}
func digest(v any) string {
	b, _ := json.Marshal(v)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
func canonicalPolicy(raw string) (string, error) {
	var v any
	if uniqueJSON([]byte(raw)) != nil || json.Unmarshal([]byte(raw), &v) != nil {
		return "", errors.New("policy must be valid JSON")
	}
	return digest(v), nil
}
func nodeFingerprint(n approvalNode) string {
	return digest(struct{ ID, Key string }{n.ID, n.MachineKey})
}
func inventoryDigest(nodes []approvalNode) string {
	sorted := append([]approvalNode(nil), nodes...)
	slices.SortFunc(sorted, func(a, b approvalNode) int { return strings.Compare(a.ID, b.ID) })
	for i := range sorted {
		sorted[i].Online = false
		sorted[i].LastSeen = ""
		sorted[i].AvailableRoutes = nil
	}
	return digest(sorted)
}
func validateApprovalInventory(nodes []approvalNode) error {
	if len(nodes) > 512 {
		return errors.New("approval inventory exceeds 512 devices")
	}
	seen := map[string]bool{}
	for _, n := range nodes {
		if !idPattern.MatchString(n.ID) || n.MachineKey == "" || seen[n.ID] {
			return errors.New("authoritative device inventory is incomplete")
		}
		seen[n.ID] = true
	}
	return nil
}
func projectApprovalNodes(approvalNodes []approvalNode) []node {
	nodes := make([]node, len(approvalNodes))
	for i, an := range approvalNodes {
		projected := an.node
		projected.User = an.UserIdentity.user
		nodes[i] = projected
	}
	return nodes
}
func (a *app) approvalInventory(ctx context.Context) ([]approvalNode, error) {
	var v struct {
		Nodes []approvalNode `json:"nodes"`
	}
	if err := a.upstreamContext(ctx, "GET", "/api/v1/node", nil, &v); err != nil {
		return nil, err
	}
	if err := validateApprovalInventory(v.Nodes); err != nil {
		return nil, err
	}
	return v.Nodes, nil
}
func expiredAt(value string) bool {
	if value == "" || strings.HasPrefix(value, "0001-") {
		return false
	}
	t, e := time.Parse(time.RFC3339Nano, value)
	return e != nil || !time.Now().Before(t)
}
func (w *workflow) eligible(n approvalNode) (bool, string) {
	if r, ok := w.state.Receipts[n.ID]; ok {
		if r.TransferApproval != "" && w.renewalDenied(r) {
			return false, "Shared login approval is no longer current"
		}
		if r.Workload {
			pin, exists := w.workloads[n.ID]
			if expiry, ok := w.extendedPin(n, r); ok {
				r.Expiry = expiry
			}
			if !exists || pin.Fingerprint != r.Fingerprint || pin.Tag != r.EnrollmentTag || pin.Expiry != r.Expiry || expiredAt(pin.Expiry) {
				return false, "Workload admission changed or expired"
			}
		}
		if r.Fingerprint != nodeFingerprint(n) || len(n.Tags) != 1 || n.Tags[0] != r.Tag {
			return false, "Device key or approval tag changed"
		}
		if r.PendingRenewal != "" && n.projectedDeadline == "" {
			return false, "Reauthentication verification pending"
		}
		if !r.Workload && n.projectedDeadline != "" {
			if expiredAt(n.projectedDeadline) {
				return false, "Reauthentication deadline expired"
			}
			r.Expiry = n.projectedDeadline
		}
		if expiredAt(r.effectiveExpiry()) || expiredAt(n.Expiry) {
			return false, "Approval or device has expired; reauthenticate or renew the workload pin"
		}
		return true, ""
	}
	if len(n.Tags) > 0 {
		if pin, exists := w.workloads[n.ID]; exists && pin.Fingerprint == nodeFingerprint(n) && len(n.Tags) == 1 && n.Tags[0] == pin.Tag && !expiredAt(pin.Expiry) && !expiredAt(n.Expiry) && n.UserIdentity.Provider == "" && n.UserIdentity.Email == "" && n.UserIdentity.ProviderID == "" {
			return true, ""
		}
		return false, "Existing tagged devices require a separate administrator enrollment process"
	}
	if expiredAt(n.Expiry) {
		return false, "Device has expired"
	}
	u := n.UserIdentity
	parts := strings.Split(u.Email, "@")
	if len(parts) != 2 || u.Email != strings.ToLower(u.Email) || !w.domains[parts[1]] || u.Provider != "oidc" || !googleMemberIdentity(u.ProviderID) {
		return false, "Requires an allowed company Google identity"
	}
	return true, ""
}
func validatePlan(p *accessPlan, nodes []approvalNode, w *workflow) error {
	if len(p.Devices) > 512 || len(p.Teams) > 64 || len(p.Grants) > 128 {
		return errors.New("plan exceeds workflow limits")
	}
	if p.Devices == nil {
		p.Devices = []string{}
	}
	if p.Teams == nil {
		p.Teams = []accessTeam{}
	}
	if p.Grants == nil {
		p.Grants = []accessGrant{}
	}
	index := map[string]approvalNode{}
	tagNodes := map[string]string{}
	for _, n := range nodes {
		index[n.ID] = n
		for _, tag := range n.Tags {
			if strings.HasPrefix(tag, "tag:tailgate-") {
				if previous, exists := tagNodes[tag]; exists && previous != n.ID {
					return errors.New("an approval tag exists on multiple devices")
				}
				tagNodes[tag] = n.ID
			}
		}
	}
	for id, receipt := range w.state.Receipts {
		if holder, exists := tagNodes[receipt.Tag]; exists && holder != id {
			return errors.New("an approval tag was reassigned outside the workflow")
		}
	}
	approved := map[string]bool{}
	newDevices := 0
	for _, id := range p.Devices {
		n, ok := index[id]
		if !ok || approved[id] {
			return errors.New("device selection is missing or duplicated")
		}
		if ok, reason := w.eligible(n); !ok {
			return fmt.Errorf("device %s: %s", id, reason)
		}
		approved[id] = true
		if _, exists := w.state.Receipts[id]; !exists {
			newDevices++
		}
	}
	if newDevices > 16 {
		return errors.New("approve at most 16 new devices per proposal; retain existing selections and add the next batch")
	}
	if len(w.state.Receipts)+newDevices > 512 {
		return errors.New("historical approval ledger limit reached; deliberate archival is required")
	}
	slices.Sort(p.Devices)
	teams := map[string]bool{}
	for i, t := range p.Teams {
		if !teamName.MatchString(t.Name) || teams[t.Name] || len(t.Devices) == 0 {
			return errors.New("team names must be unique lowercase names with selected devices")
		}
		teams[t.Name] = true
		seen := map[string]bool{}
		for _, id := range t.Devices {
			if !approved[id] || seen[id] {
				return errors.New("team members must be distinct approved devices")
			}
			seen[id] = true
		}
		slices.Sort(p.Teams[i].Devices)
	}
	slices.SortFunc(p.Teams, func(a, b accessTeam) int { return strings.Compare(a.Name, b.Name) })
	for i, g := range p.Grants {
		if !teams[g.Team] || len(g.Destinations) == 0 || len(g.Ports) == 0 || len(g.Ports) > 32 {
			return errors.New("each grant requires a team, selected destinations and concrete ports")
		}
		seen := map[string]bool{}
		for _, id := range g.Destinations {
			if !approved[id] || seen[id] {
				return errors.New("destinations must be distinct approved devices")
			}
			seen[id] = true
		}
		seen = map[string]bool{}
		for _, port := range g.Ports {
			m := exactPort.FindStringSubmatch(port)
			var number int
			if len(m) != 3 {
				return errors.New("ports require tcp:443 or udp:53; ranges and wildcards are forbidden")
			}
			_, _ = fmt.Sscanf(m[2], "%d", &number)
			if number > 65535 || seen[port] {
				return errors.New("invalid or duplicated port")
			}
			seen[port] = true
		}
		slices.Sort(p.Grants[i].Destinations)
		slices.Sort(p.Grants[i].Ports)
	}
	sortGrantsByDigest(p.Grants)
	if err := validateDeviceGrants(p.DeviceGrants, approved); err != nil {
		return err
	}
	return validateTransport(p.Transport, approved, w)
}

func sortGrantsByDigest(grants []accessGrant) {
	if len(grants) < 2 {
		return
	}
	type keyedGrant struct {
		key   string
		grant accessGrant
	}
	keyed := make([]keyedGrant, len(grants))
	for i, g := range grants {
		keyed[i] = keyedGrant{key: digest(g), grant: g}
	}
	slices.SortFunc(keyed, func(a, b keyedGrant) int {
		return strings.Compare(a.key, b.key)
	})
	for i, item := range keyed {
		grants[i] = item.grant
	}
}

func diffStringSets(before, after []string) (added, removed []string) {
	bSet := make(map[string]bool, len(before))
	for _, s := range before {
		bSet[s] = true
	}
	aSet := make(map[string]bool, len(after))
	for _, s := range after {
		aSet[s] = true
	}
	added = []string{}
	removed = []string{}
	for s := range aSet {
		if !bSet[s] {
			added = append(added, s)
		}
	}
	for s := range bSet {
		if !aSet[s] {
			removed = append(removed, s)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return added, removed
}

func canonicalGrantKey(g accessGrant) (accessGrant, string) {
	cg := accessGrant{
		Team:         g.Team,
		Destinations: append([]string{}, g.Destinations...),
		Ports:        append([]string{}, g.Ports...),
	}
	slices.Sort(cg.Destinations)
	slices.Sort(cg.Ports)
	return cg, cg.Team + "\x00" + strings.Join(cg.Destinations, ",") + "\x00" + strings.Join(cg.Ports, ",")
}

func compareGrants(a, b accessGrant) int {
	if c := strings.Compare(a.Team, b.Team); c != 0 {
		return c
	}
	if c := strings.Compare(strings.Join(a.Destinations, ","), strings.Join(b.Destinations, ",")); c != 0 {
		return c
	}
	return strings.Compare(strings.Join(a.Ports, ","), strings.Join(b.Ports, ","))
}

func diffPlans(before, after accessPlan) planDiff {
	addedDevices, removedDevices := diffStringSets(before.Devices, after.Devices)
	out := planDiff{
		AddedDevices:        addedDevices,
		RemovedDevices:      removedDevices,
		AddedTeams:          []accessTeam{},
		RemovedTeams:        []accessTeam{},
		UpdatedTeams:        []teamDiff{},
		AddedGrants:         []accessGrant{},
		RemovedGrants:       []accessGrant{},
		AddedDeviceGrants:   []deviceServiceGrant{},
		RemovedDeviceGrants: []deviceServiceGrant{},
		UpdatedDeviceGrants: []deviceGrantDiff{},
		AddedTransport:      []transportGrant{},
		RemovedTransport:    []transportGrant{},
		UpdatedTransport:    []transportDiff{},
	}

	beforeTeams := make(map[string][]string, len(before.Teams))
	for _, t := range before.Teams {
		devs := append([]string{}, t.Devices...)
		slices.Sort(devs)
		beforeTeams[t.Name] = devs
	}
	afterTeams := make(map[string][]string, len(after.Teams))
	for _, t := range after.Teams {
		devs := append([]string{}, t.Devices...)
		slices.Sort(devs)
		afterTeams[t.Name] = devs
	}
	for name, aDevs := range afterTeams {
		bDevs, exists := beforeTeams[name]
		if !exists {
			out.AddedTeams = append(out.AddedTeams, accessTeam{Name: name, Devices: aDevs})
			continue
		}
		added, removed := diffStringSets(bDevs, aDevs)
		if len(added) > 0 || len(removed) > 0 {
			out.UpdatedTeams = append(out.UpdatedTeams, teamDiff{
				Name:           name,
				AddedDevices:   added,
				RemovedDevices: removed,
			})
		}
	}
	for name, bDevs := range beforeTeams {
		if _, exists := afterTeams[name]; !exists {
			out.RemovedTeams = append(out.RemovedTeams, accessTeam{Name: name, Devices: bDevs})
		}
	}
	slices.SortFunc(out.AddedTeams, func(a, b accessTeam) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(out.RemovedTeams, func(a, b accessTeam) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(out.UpdatedTeams, func(a, b teamDiff) int { return strings.Compare(a.Name, b.Name) })

	beforeGrants := make(map[string]accessGrant, len(before.Grants))
	for _, g := range before.Grants {
		cg, key := canonicalGrantKey(g)
		beforeGrants[key] = cg
	}
	afterGrants := make(map[string]accessGrant, len(after.Grants))
	for _, g := range after.Grants {
		cg, key := canonicalGrantKey(g)
		afterGrants[key] = cg
	}
	for key, g := range afterGrants {
		if _, exists := beforeGrants[key]; !exists {
			out.AddedGrants = append(out.AddedGrants, g)
		}
	}
	for key, g := range beforeGrants {
		if _, exists := afterGrants[key]; !exists {
			out.RemovedGrants = append(out.RemovedGrants, g)
		}
	}
	slices.SortFunc(out.AddedGrants, compareGrants)
	slices.SortFunc(out.RemovedGrants, compareGrants)

	type deviceGrantKey struct {
		dst  string
		port string
	}
	beforeDeviceGrants := make(map[deviceGrantKey]deviceServiceGrant, len(before.DeviceGrants))
	for _, dg := range before.DeviceGrants {
		devs := append([]string{}, dg.Devices...)
		slices.Sort(devs)
		beforeDeviceGrants[deviceGrantKey{dst: dg.Destination, port: dg.Port}] = deviceServiceGrant{
			Destination: dg.Destination,
			Port:        dg.Port,
			Devices:     devs,
		}
	}
	afterDeviceGrants := make(map[deviceGrantKey]deviceServiceGrant, len(after.DeviceGrants))
	for _, dg := range after.DeviceGrants {
		devs := append([]string{}, dg.Devices...)
		slices.Sort(devs)
		afterDeviceGrants[deviceGrantKey{dst: dg.Destination, port: dg.Port}] = deviceServiceGrant{
			Destination: dg.Destination,
			Port:        dg.Port,
			Devices:     devs,
		}
	}
	for key, aDg := range afterDeviceGrants {
		bDg, exists := beforeDeviceGrants[key]
		if !exists {
			out.AddedDeviceGrants = append(out.AddedDeviceGrants, aDg)
			continue
		}
		added, removed := diffStringSets(bDg.Devices, aDg.Devices)
		if len(added) > 0 || len(removed) > 0 {
			out.UpdatedDeviceGrants = append(out.UpdatedDeviceGrants, deviceGrantDiff{
				Destination:    key.dst,
				Port:           key.port,
				AddedDevices:   added,
				RemovedDevices: removed,
			})
		}
	}
	for key, bDg := range beforeDeviceGrants {
		if _, exists := afterDeviceGrants[key]; !exists {
			out.RemovedDeviceGrants = append(out.RemovedDeviceGrants, bDg)
		}
	}
	slices.SortFunc(out.AddedDeviceGrants, func(a, b deviceServiceGrant) int {
		return strings.Compare(a.Destination+"/"+a.Port, b.Destination+"/"+b.Port)
	})
	slices.SortFunc(out.RemovedDeviceGrants, func(a, b deviceServiceGrant) int {
		return strings.Compare(a.Destination+"/"+a.Port, b.Destination+"/"+b.Port)
	})
	slices.SortFunc(out.UpdatedDeviceGrants, func(a, b deviceGrantDiff) int {
		return strings.Compare(a.Destination+"/"+a.Port, b.Destination+"/"+b.Port)
	})

	type transportKey struct {
		kind string
		dst  string
	}
	beforeTransport := make(map[transportKey]transportGrant, len(before.Transport))
	for _, tg := range before.Transport {
		sources := append([]string{}, tg.Sources...)
		slices.Sort(sources)
		beforeTransport[transportKey{kind: tg.Kind, dst: tg.Destination}] = transportGrant{
			Kind:        tg.Kind,
			Sources:     sources,
			Destination: tg.Destination,
		}
	}
	afterTransport := make(map[transportKey]transportGrant, len(after.Transport))
	for _, tg := range after.Transport {
		sources := append([]string{}, tg.Sources...)
		slices.Sort(sources)
		afterTransport[transportKey{kind: tg.Kind, dst: tg.Destination}] = transportGrant{
			Kind:        tg.Kind,
			Sources:     sources,
			Destination: tg.Destination,
		}
	}
	for key, aTg := range afterTransport {
		bTg, exists := beforeTransport[key]
		if !exists {
			out.AddedTransport = append(out.AddedTransport, aTg)
			continue
		}
		added, removed := diffStringSets(bTg.Sources, aTg.Sources)
		if len(added) > 0 || len(removed) > 0 {
			out.UpdatedTransport = append(out.UpdatedTransport, transportDiff{
				Kind:           key.kind,
				Destination:    key.dst,
				AddedSources:   added,
				RemovedSources: removed,
			})
		}
	}
	for key, bTg := range beforeTransport {
		if _, exists := afterTransport[key]; !exists {
			out.RemovedTransport = append(out.RemovedTransport, bTg)
		}
	}
	slices.SortFunc(out.AddedTransport, func(a, b transportGrant) int {
		return strings.Compare(a.Kind+"/"+a.Destination, b.Kind+"/"+b.Destination)
	})
	slices.SortFunc(out.RemovedTransport, func(a, b transportGrant) int {
		return strings.Compare(a.Kind+"/"+a.Destination, b.Kind+"/"+b.Destination)
	})
	slices.SortFunc(out.UpdatedTransport, func(a, b transportDiff) int {
		return strings.Compare(a.Kind+"/"+a.Destination, b.Kind+"/"+b.Destination)
	})
	return out
}
func compileAccess(p accessPlan, receipts map[string]deviceReceipt) (string, error) {
	v := compiledPolicy{TagOwners: map[string][]string{}, Grants: []compiledGrant{}}
	for _, r := range receipts {
		v.TagOwners[r.Tag] = []string{}
	}
	teams := map[string][]string{}
	for _, t := range p.Teams {
		for _, id := range t.Devices {
			r, ok := receipts[id]
			if !ok {
				return "", errors.New("missing device approval receipt")
			}
			teams[t.Name] = append(teams[t.Name], r.Tag)
		}
	}
	for _, g := range p.Grants {
		rule := compiledGrant{Src: teams[g.Team], Dst: []string{}, IP: g.Ports}
		for _, id := range g.Destinations {
			r, ok := receipts[id]
			if !ok {
				return "", errors.New("missing destination approval receipt")
			}
			rule.Dst = append(rule.Dst, r.Tag)
		}
		slices.Sort(rule.Src)
		slices.Sort(rule.Dst)
		v.Grants = append(v.Grants, rule)
	}
	for _, dg := range p.DeviceGrants {
		rule, err := compileDeviceGrant(dg, receipts)
		if err != nil {
			return "", err
		}
		v.Grants = append(v.Grants, rule)
	}
	for _, grant := range p.Transport {
		rule, err := grant.compile(receipts)
		if err != nil {
			return "", err
		}
		v.Grants = append(v.Grants, rule)
	}
	b, err := json.MarshalIndent(v, "", "  ")
	return string(b), err
}
func (w *workflow) record(actor, action, proposal string) {
	w.state.Audit = append(w.state.Audit, workflowAudit{At: time.Now().UTC().Format(time.RFC3339), Actor: actor, Action: action, Proposal: proposal, Revision: w.state.Revision})
	if len(w.state.Audit) > 512 {
		w.state.Audit = w.state.Audit[len(w.state.Audit)-512:]
	}
}
func actor(s session) string {
	if s.email != "" {
		return s.email + " [" + s.subject + "]"
	}
	return "private operator"
}
type prefetchedPolicy struct {
	raw string
	err error
}

func (w *workflow) cloneWithReceipts(receipts map[string]deviceReceipt) *workflow {
	sim := &workflow{
		guardHeartbeat:    w.guardHeartbeat,
		inventoryAccess:   w.inventoryAccess,
		sshAccess:         w.sshAccess,
		sshIdentityAccess: w.sshIdentityAccess,
		store:             w.store,
		domains:           w.domains,
		workloads:         w.workloads,
		state:             w.state,
	}
	sim.state.Receipts = receipts
	return sim
}

func (a *app) workflowSnapshot(ctx context.Context) (*workflowView, error) {
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return nil, err
	}
	return a.workflowSnapshotFromNodes(ctx, nodes, nil)
}
func (a *app) workflowSnapshotFromNodes(ctx context.Context, nodes []approvalNode, prefetched *prefetchedPolicy) (*workflowView, error) {
	w := a.workflow
	// Perform outbound Headscale HTTP, policy parsing, and inventory snapshot
	// disk reads before taking w.mu.RLock so slow I/O can never stall workflow
	// state writers.
	w.mu.RLock()
	needPolicy := len(w.state.InventoryGrants) > 0
	invConfig := w.inventoryAccess
	w.mu.RUnlock()

	var parsedPolicy parsedLivePolicy
	if needPolicy {
		var raw string
		var err error
		if prefetched != nil {
			raw, err = prefetched.raw, prefetched.err
		} else {
			raw, err = a.currentPolicy(ctx)
		}
		if err == nil {
			parsedPolicy = parseLivePolicy(raw)
		}
	}

	now := time.Now()
	var (
		invSnap   inventorySnapshot
		invDigest string
		snapErr   *inventoryError
		guardOK   bool
		guardMod  time.Time
		guardErr  *inventoryError
	)
	if invConfig != nil {
		invSnap, invDigest, snapErr = invConfig.loadDetailedCached(now)
		guardOK, guardMod, guardErr = w.guardStatus(time.Now())
	}
	checkpointViews := w.listCheckpointViews()
	inventory := inventoryDigest(nodes)

	w.mu.RLock()
	services := serviceInventory(w.state)
	access := w.effectiveUserAccessWithServices(nodes, services)
	planDevices := make(map[string]bool, len(w.state.Plan.Devices))
	for _, id := range w.state.Plan.Devices {
		planDevices[id] = true
	}
	v := &workflowView{Users: w.permissionUsersWithAccess(nodes, services, access), ServiceAccess: access, Services: services, Revision: w.state.Revision, Inventory: inventory, Writes: a.o.accessWrites, Blocked: w.state.Blocked, BlockedDetail: w.state.BlockedDetail, DenialVerified: w.state.DenialVerified, Plan: w.state.Plan, LastPlan: w.state.LastPlan, EffectivePlan: w.state.EffectivePlan, Quarantined: w.state.Quarantined, Degraded: w.state.Degraded, WritesPaused: w.state.WritesPaused, Devices: []pendingDevice{}, Proposals: projectProposalsForView(w.state.Proposals), Audit: append([]workflowAudit{}, w.state.Audit...), Owners: map[string]user{}, Requests: append([]companyRequest{}, w.state.Requests...), Invites: activeCompanyInvites(w.state.Invites, now), Checkpoints: checkpointViews}
	for i := range v.Users {
		v.Users[i].Role = a.userRole(v.Users[i].Email)
	}
	v.Inherited, v.InheritedUnverified = w.inventoryAudience(parsedPolicy)
	usersByID := map[string]*permissionUser{}
	for i := range v.Users {
		usersByID[v.Users[i].ID] = &v.Users[i]
	}
	for _, g := range v.Inherited {
		for _, s := range v.Services {
			if !slices.Contains(g.Destinations, s.Destination) || !(slices.Contains(g.Rule.Ports, "*") || slices.Contains(g.Rule.Ports, s.Port)) {
				continue
			}
			for _, id := range g.Users {
				if u := usersByID[id]; u != nil && !slices.Contains(u.Services, s) {
					u.Services = append(u.Services, s)
				}
			}
		}
	}
	if invConfig != nil {
		v.InventoryRules, v.InventoryGroups, v.InventoryBindings, v.InventoryStatus, v.InventoryUnavailable, v.InventoryCounts, v.InventoryTags, v.InventoryLabels = w.buildInventoryView(nodes, invSnap, invDigest, snapErr, guardOK, guardMod, guardErr)
	}
	effectivePlan := w.effectiveBaselinePlan()
	v.SSHRules = w.sshRuleViews(effectivePlan, w.state.Receipts)
	activeInvGrants := w.activeInventoryGrantsFor(effectivePlan, w.state.InventoryGrants, w.state.InventoryExpires, guardOK, now)
	dynPolicy := w.activeDynamicPolicy()
	v.DynamicPolicy = cloneDynamicPolicy(dynPolicy)
	var deviceDynGroups map[string][]string
	v.IdentityGroupMembers, v.DynamicGroupMembers, v.DynamicRuleMatches, deviceDynGroups = w.buildDynamicViews(effectivePlan)
	activeDyn := w.compileDynamicPolicy(effectivePlan, w.state.Receipts, dynPolicy)
	v.SSHAccess = mergeSSHStatuses(w.sshAccessUnder(effectivePlan), activeDyn.SSHStatuses)
	combinedExtraGrants := make([]compiledGrant, 0, len(activeInvGrants)+len(activeDyn.Grants))
	combinedExtraGrants = append(combinedExtraGrants, activeInvGrants...)
	combinedExtraGrants = append(combinedExtraGrants, activeDyn.Grants...)
	grantCounts := activeGrantCounts(effectivePlan, combinedExtraGrants, v.SSHAccess, w.state.Receipts)
	dupHostnames := duplicateHostnamesByNode(nodes)
	for _, n := range nodes {
		ok, reason := w.eligible(n)
		email := n.UserIdentity.Email
		receipt, hasReceipt := w.state.Receipts[n.ID]
		if hasReceipt {
			email = receipt.Original.Email
			v.Owners[n.ID] = receipt.Original
		}
		name := n.GivenName
		if name == "" {
			name = n.Name
		}
		pd := pendingDevice{ID: n.ID, Name: name, Email: email, Eligible: ok, Reason: reason, Approved: planDevices[n.ID]}
		if hasReceipt {
			pd.Taxonomy = cloneTaxonomy(receipt.Taxonomy)
			pd.PrivilegedApproved = receipt.PrivilegedApproved
		}
		if hasReceipt && pd.Approved {
			pd.ApprovalExpiry = receipt.Expiry
			pd.ExpiryDisabled = receipt.ExpiryDisabled
			pd.CanToggleExpiry = ok && !receipt.Workload && (receipt.ExpiryDisabled || !w.renewalDenied(receipt)) && w.state.Pending == "" && w.state.Blocked == "" && !w.state.WritesPaused && w.state.Degraded == ""
			pd.DeviceClass = receipt.effectiveDeviceClass()
			pd.ExcludeUserGrants = receipt.excludesUserGrants()
			pd.CanSetDeviceClass = ok && receipt.TransferApproval == "" && !receipt.Workload && w.state.Pending == "" && w.state.Blocked == "" && !w.state.WritesPaused && w.state.Degraded == ""
			pd.CanEditTaxonomy = ok && w.state.Pending == "" && w.state.Blocked == "" && !w.state.WritesPaused && w.state.Degraded == ""
			pd.CanSetPrivileged = ok && !receipt.Workload && !receipt.excludesUserGrants() && receipt.Taxonomy != nil && receipt.Taxonomy.AssetType == "personal-device" && w.state.Pending == "" && w.state.Blocked == "" && !w.state.WritesPaused && w.state.Degraded == ""
			if groups := deviceDynGroups[n.ID]; len(groups) > 0 {
				pd.DynamicGroups = groups
			}
		}
		q, isQ := w.state.Quarantined[n.ID]
		if isQ {
			pd.CanToggleExpiry = false
			pd.CanSetDeviceClass = false
			pd.CanEditTaxonomy = false
			pd.CanSetPrivileged = false
			pd.Quarantined = true
			pd.QuarantineReason = q.Reason
		}
		if next, yes := w.transferCandidate(n); yes && w.state.Pending == "" && w.state.Blocked == "" && !w.state.WritesPaused && w.state.Degraded == "" {
			pd.TransferTo = next.Original.Email
		}
		companyApproved := !pd.Approved && !hasReceipt && ok &&
			w.state.AutoExcluded[n.ID] != nodeFingerprint(n) &&
			w.approvedRequestForIdentity(n.UserIdentity.Email, n.UserIdentity.ProviderID) != nil
		pd.Readiness = computeDeviceReadiness(n, ok, reason, pd.Approved, receipt, hasReceipt, q, isQ, companyApproved, grantCounts[n.ID])
		if dups := dupHostnames[n.ID]; len(dups) > 0 {
			pd.DuplicateHostnameIDs = dups
		}
		if stale, days := computeStaleNode(n, now); stale {
			pd.Stale = true
			pd.StaleDays = days
		}
		v.Devices = append(v.Devices, pd)
	}
	v.ProposalSSH = map[string][]sshAccessStatus{}
	v.ProposalEdges = map[string]planEdgeDiff{}
	v.ProposalDiffs = map[string]planDiff{}
	v.ProposalTaxonomy = map[string][]taxonomyDiffEntry{}
	v.ProposalDynamicDiffs = map[string]dynamicPolicyDiff{}
	for _, p := range w.state.Proposals {
		if p.Status == "pending" {
			pServices := w.state.Services
			if p.Services != nil || p.ClearServices {
				pServices = p.Services
			}
			sshProjW := w
			evalReceipts := w.state.Receipts
			if len(p.TaxonomyChanges) > 0 {
				v.ProposalTaxonomy[p.ID] = w.taxonomyProposalDiffs(p.TaxonomyChanges)
				if _, nextReceipts, simErr := w.simulateTaxonomyChanges(p.TaxonomyChanges, p.Plan, nodes, "", ""); simErr == nil {
					sshProjW = w.cloneWithReceipts(nextReceipts)
					evalReceipts = nextReceipts
				}
			}
			afterDynPol := dynPolicy
			if p.DynamicPolicy != nil {
				afterDynPol = *p.DynamicPolicy
				v.ProposalDynamicDiffs[p.ID] = diffDynamicPolicies(normalizeDynamicPolicy(dynPolicy), normalizeDynamicPolicy(*p.DynamicPolicy))
			}
			afterEff := copyPlan(p.Plan)
			for qid := range w.state.Quarantined {
				afterEff = withoutDevice(afterEff, qid)
			}
			afterDyn := sshProjW.compileDynamicPolicyWithServices(afterEff, evalReceipts, afterDynPol, pServices)
			v.ProposalSSH[p.ID] = mergeSSHStatuses(sshProjW.sshAccessProjectedWithServices(p.Plan, nodes, p.SSHAccess, p.SSHIdentityAccess, pServices), afterDyn.SSHStatuses)
			added, removed := diffAllEdges(w.state.Plan, activeDyn.Edges, p.Plan, afterDyn.Edges)
			v.ProposalEdges[p.ID] = planEdgeDiff{Added: added, Removed: removed}
			v.ProposalDiffs[p.ID] = diffPlans(w.state.Plan, p.Plan)
		}
	}
	// HTTP encoding happens after this lock is released. Never expose mutable
	// ledger slices/maps to another request's concurrent state updates.
	b, err := json.Marshal(v)
	w.mu.RUnlock()
	if err != nil {
		return nil, errors.New("workflow projection failed")
	}
	var detached workflowView
	if json.Unmarshal(b, &detached) != nil {
		return nil, errors.New("workflow projection failed")
	}
	return &detached, nil
}
func (a *app) currentPolicy(ctx context.Context) (string, error) {
	var v struct {
		Policy string `json:"policy"`
	}
	if err := a.upstreamContext(ctx, "GET", "/api/v1/policy", nil, &v); err != nil {
		return "", err
	}
	return v.Policy, nil
}
func (a *app) putPolicy(ctx context.Context, p string) error {
	if err := a.upstreamContext(ctx, "POST", "/api/v1/policy/check", map[string]string{"policy": p}, nil); err != nil {
		return err
	}
	if err := a.upstreamContext(ctx, "PUT", "/api/v1/policy", map[string]string{"policy": p}, nil); err != nil {
		return err
	}
	got, err := a.currentPolicy(ctx)
	if err != nil {
		return err
	}
	wantHash, _ := canonicalPolicy(p)
	gotHash, err := canonicalPolicy(got)
	if err != nil || wantHash != gotHash {
		return errors.New("policy readback did not match the approved policy")
	}
	return nil
}
func (a *app) policyGuard(ctx context.Context) error {
	w := a.workflow
	p, err := a.currentPolicy(ctx)
	if err != nil {
		return err
	}
	h, err := canonicalPolicy(p)
	if err != nil {
		return err
	}
	w.mu.RLock()
	policyHash := w.state.PolicyHash
	w.mu.RUnlock()
	if policyHash != "" {
		if h != policyHash {
			return errors.New("policy changed outside the approval workflow")
		}
		return nil
	}
	var v compiledPolicy
	if json.Unmarshal([]byte(p), &v) != nil || v.Grants == nil || len(v.Grants) != 0 {
		return errors.New("workflow bootstrap requires an explicit deny-all policy")
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal([]byte(p), &fields)
	for k := range fields {
		if k != "grants" && k != "tagOwners" {
			return errors.New("workflow bootstrap rejects unmanaged policy features")
		}
	}
	if _, ok := fields["grants"]; !ok {
		return errors.New("workflow bootstrap requires an explicit empty grants list")
	}
	for _, owners := range v.TagOwners {
		if len(owners) != 0 {
			return errors.New("workflow bootstrap rejects assignable tags")
		}
	}
	return nil
}
func (a *app) blockWorkflow(reason string) error {
	return a.blockWorkflowWithDetail(reason, "")
}
func (a *app) blockWorkflowWithDetail(reason, detail string) error {
	w := a.workflow
	w.mu.Lock()
	newFailure := w.state.Blocked != reason || w.state.DenialVerified || w.state.Pending != ""
	if detail != "" {
		w.state.BlockedDetail = detail
	} else if w.state.Blocked != reason {
		w.state.BlockedDetail = ""
	}
	if planHasAccess(w.state.Plan) {
		saved := clonePlan(w.state.Plan)
		w.state.LastPlan = &saved
	}
	w.state.Blocked = reason
	w.state.DenialVerified = false
	w.state.Pending = ""
	if newFailure {
		w.record("system", "blocked", "")
	}
	persistErr := w.store.write(w.state)
	p, _ := w.compileAccess(emptyPlan())
	w.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.putPolicy(ctx, p); err != nil {
		return errors.New(reason + "; deny-all enforcement is unverified")
	}
	w.mu.Lock()
	w.state.Plan = emptyPlan()
	w.state.EffectivePlan = nil
	w.state.Quarantined = nil
	w.state.Degraded = ""
	w.state.WritesPaused = false
	w.state.DenialVerified = true
	w.state.PolicyHash, _ = canonicalPolicy(p)
	w.state.Revision++
	w.record("system", "deny-all verified", "")
	if err := w.store.write(w.state); err != nil || persistErr != nil {
		w.state.DenialVerified = false
		w.mu.Unlock()
		return errors.New(reason + "; deny-all verified but approval persistence requires repair")
	}
	w.mu.Unlock()
	return errors.New(reason + "; deny-all verified; reconcile before further access changes")
}
func (a *app) applyProposal(ctx context.Context, id, who string) error {
	w := a.workflow
	w.mu.RLock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		w.mu.RUnlock()
		return errors.New("workflow is blocked; reconcile first")
	}
	if w.state.WritesPaused {
		w.mu.RUnlock()
		return errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	index := -1
	for i, p := range w.state.Proposals {
		if p.ID == id && p.Status == "pending" {
			index = i
			break
		}
	}
	if index < 0 {
		w.mu.RUnlock()
		return errors.New("pending proposal not found")
	}
	p := w.state.Proposals[index]
	p.Plan = copyPlan(p.Plan)
	if p.InventoryPolicy != nil {
		cp := cloneInventoryPolicy(*p.InventoryPolicy)
		p.InventoryPolicy = &cp
	}
	if len(p.TaxonomyChanges) > 0 {
		p.TaxonomyChanges = cloneTaxonomyChanges(p.TaxonomyChanges)
	}
	if p.DynamicPolicy != nil {
		cp := cloneDynamicPolicy(*p.DynamicPolicy)
		p.DynamicPolicy = &cp
	}
	revision := w.state.Revision
	services := append([]serviceDefinition{}, w.state.Services...)
	if p.Services != nil || p.ClearServices {
		services = append([]serviceDefinition{}, p.Services...)
	}
	w.mu.RUnlock()
	if p.Services != nil || p.ClearServices {
		if err := validateServices(services); err != nil {
			return err
		}
	}
	if err := validateUserAccessAgainstServices(p.UserAccess, services); err != nil {
		return err
	}
	if p.SSHAccess != nil {
		if err := validateSSHAccess(*p.SSHAccess); err != nil {
			return err
		}
	}
	if p.SSHIdentityAccess != nil {
		if err := w.validateSSHIdentityAccess(*p.SSHIdentityAccess); err != nil {
			return err
		}
	}
	if err := validateTaxonomyChangesWithMode(p.TaxonomyChanges, p.PrivilegedOnly, p.RollbackFromRevision > 0); err != nil {
		return err
	}
	if p.DynamicPolicy != nil {
		normalized := normalizeDynamicPolicy(*p.DynamicPolicy)
		if err := normalized.validateStructure(); err != nil {
			return err
		}
		p.DynamicPolicy = &normalized
	}
	if p.Revision != revision {
		return errors.New("proposal revision is stale")
	}
	var (
		nodes    []approvalNode
		invErr   error
		guardErr error
		preWg    sync.WaitGroup
	)
	preWg.Add(2)
	go func() {
		defer preWg.Done()
		nodes, invErr = a.approvalInventory(ctx)
	}()
	go func() {
		defer preWg.Done()
		guardErr = a.policyGuard(ctx)
	}()
	preWg.Wait()
	if invErr != nil {
		return invErr
	}
	if inventoryDigest(nodes) != p.Inventory {
		return errors.New("device inventory changed; create and review a fresh proposal")
	}
	if p.InventoryPolicy != nil {
		if w.inventoryAccess == nil {
			return errors.New("inventory access is not configured")
		}
		if guardErr != nil {
			return guardErr
		}
		snap, snapErr := w.inventoryAccess.loadDetailed(time.Now())
		var snapPtr *inventorySnapshot
		if snapErr == nil {
			snapPtr = &snap
		}
		w.mu.Lock()
		if w.state.Blocked != "" || w.state.Pending != "" {
			w.mu.Unlock()
			return errors.New("workflow is blocked; reconcile first")
		}
		if w.state.WritesPaused {
			w.mu.Unlock()
			return errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
		}
		if p.Revision != w.state.Revision || index >= len(w.state.Proposals) || w.state.Proposals[index].ID != p.ID || w.state.Proposals[index].Status != "pending" {
			w.mu.Unlock()
			return errors.New("proposal revision is stale")
		}
		snapPtr, snapErr = w.checkSnapshotFreshness(snapPtr, snapErr)
		if err := w.validateInventoryPolicyContext(p.InventoryPolicy, snapPtr, snapErr); err != nil {
			w.mu.Unlock()
			return err
		}
		normalized := normalizeInventoryPolicy(*p.InventoryPolicy)
		candidate := w.state
		candidate.InventoryPolicy = &normalized
		candidate.Proposals = append([]accessProposal(nil), w.state.Proposals...)
		candidate.Proposals[index].Status = "approved"
		candidate.Revision++
		candidate.Audit = append([]workflowAudit(nil), w.state.Audit...)
		candidate.Audit = append(candidate.Audit, workflowAudit{
			At:       time.Now().UTC().Format(time.RFC3339),
			Actor:    who,
			Action:   "inventory policy approved",
			Proposal: p.ID,
			Revision: candidate.Revision,
		})
		if len(candidate.Audit) > 512 {
			candidate.Audit = candidate.Audit[len(candidate.Audit)-512:]
		}
		if err := pruneProposalsForLedgerBudget(&candidate, maxResponse-4096); err != nil {
			w.mu.Unlock()
			return errors.New("inventory policy exceeds approval ledger capacity")
		}
		err := w.store.write(candidate)
		if err == nil {
			w.state = candidate
		}
		w.mu.Unlock()
		if err != nil {
			return errors.New("inventory policy persistence could not be confirmed")
		}
		return a.reconcileWorkflow(ctx, false, who)
	}
	applyNowRFC := time.Now().UTC().Format(time.RFC3339)
	w.mu.RLock()
	evalW := w
	var nextTaxonomyReceipts map[string]deviceReceipt
	if len(p.TaxonomyChanges) > 0 {
		var taxErr error
		_, nextTaxonomyReceipts, taxErr = w.simulateTaxonomyChanges(p.TaxonomyChanges, p.Plan, nodes, who, applyNowRFC)
		if taxErr != nil {
			w.mu.RUnlock()
			return taxErr
		}
		evalW = w.cloneWithReceipts(nextTaxonomyReceipts)
	}
	if p.DynamicPolicy != nil {
		if p.RollbackFromRevision > 0 {
			evalW.canonicalizeDynamicRulePrivilege(p.DynamicPolicy)
			if err := evalW.validateDynamicPolicyVerifiedUsers(*p.DynamicPolicy); err != nil {
				w.mu.RUnlock()
				return err
			}
		} else {
			if p.PrivilegedOnly {
				evalW.canonicalizeDynamicRulePrivilege(p.DynamicPolicy)
			}
			if err := evalW.validateDynamicPolicyContext(*p.DynamicPolicy, nodes, p.PrivilegedOnly); err != nil {
				w.mu.RUnlock()
				return err
			}
		}
	}
	if p.UserAccess == nil && !p.ClearUserAccess && len(w.state.UserAccess) > 0 {
		p.Plan = compileUserServicesWithServices(p.Plan, w.state.UserAccess, services, nodes, evalW)
	}
	effectivePlan := copyPlan(p.Plan)
	hasQuarantined := false
	if len(w.state.Quarantined) > 0 {
		for qid := range w.state.Quarantined {
			if slices.Contains(effectivePlan.Devices, qid) {
				if _, hasReceipt := w.state.Receipts[qid]; hasReceipt {
					effectivePlan = withoutDevice(effectivePlan, qid)
					hasQuarantined = true
				}
			}
		}
	}
	var err error
	if hasQuarantined {
		err = canonicalizePlan(&p.Plan)
		if err == nil {
			err = validatePlan(&effectivePlan, nodes, evalW)
		}
	} else {
		err = validatePlan(&p.Plan, nodes, evalW)
		effectivePlan = copyPlan(p.Plan)
	}
	w.mu.RUnlock()
	if err != nil {
		return err
	}
	if guardErr != nil {
		return guardErr
	}
	w.mu.Lock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		w.mu.Unlock()
		return errors.New("workflow is blocked; reconcile first")
	}
	if w.state.WritesPaused {
		w.mu.Unlock()
		return errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	if p.Revision != w.state.Revision || index >= len(w.state.Proposals) || w.state.Proposals[index].ID != p.ID || w.state.Proposals[index].Status != "pending" {
		w.mu.Unlock()
		return errors.New("proposal revision is stale")
	}
	if p.UserAccess != nil {
		for _, entry := range p.UserAccess {
			for _, uid := range entry.Users {
				if w.isRevokedUserIDLocked(uid) {
					w.mu.Unlock()
					return errors.New("cannot grant service access to a revoked user")
				}
			}
		}
	}
	if p.SSHIdentityAccess != nil {
		for _, rule := range *p.SSHIdentityAccess {
			if w.hasRevokedRequestLocked(rule.Subject) {
				w.mu.Unlock()
				return errors.New("cannot grant SSH access to a revoked user")
			}
		}
	}
	if p.DynamicPolicy != nil {
		if err := w.validateDynamicPolicyVerifiedUsers(*p.DynamicPolicy); err != nil {
			w.mu.Unlock()
			return err
		}
	}
	staged, err := cloneWorkflowState(w.state)
	if err != nil {
		w.mu.Unlock()
		return errors.New("approval state staging unavailable")
	}
	for _, n := range nodes {
		if !slices.Contains(effectivePlan.Devices, n.ID) {
			continue
		}
		if _, ok := staged.Receipts[n.ID]; !ok {
			if len(staged.Receipts) >= 512 {
				w.mu.Unlock()
				return errors.New("approval ledger device limit reached; deliberate archival is required")
			}
			b := make([]byte, 16)
			if _, err = rand.Read(b); err != nil {
				w.mu.Unlock()
				return err
			}
			expiry := humanDeadline(n.Expiry)
			rec := deviceReceipt{ID: n.ID, Fingerprint: nodeFingerprint(n), Tag: "tag:tailgate-" + hex.EncodeToString(b), Original: n.UserIdentity.user, ProviderID: n.UserIdentity.ProviderID, Expiry: expiry, ApprovedAt: applyNowRFC}
			if pin, ok := w.workloads[n.ID]; ok && len(n.Tags) == 1 {
				rec.Workload = true
				rec.EnrollmentTag = pin.Tag
				rec.Expiry = pin.Expiry
			} else if p.Actor == "system:company-approval" {
				// Auto-admitted personal devices default to AssetType personal-device
				// with unknown role/hosting/country and PrivilegedApproved=false.
				rec.Taxonomy = &deviceTaxonomy{
					AssetType:  "personal-device",
					AssetRole:  "unknown",
					Hosting:    "unknown",
					Country:    "unknown",
					VerifiedAt: applyNowRFC,
					VerifiedBy: "system:company-approval",
				}
			}
			staged.Receipts[n.ID] = rec
		}
	}
	staged.Pending = p.ID
	recordWorkflowAudit(&staged, who, "application started", p.ID)
	_ = pruneProposalsForLedgerBudget(&staged, maxResponse)
	if err = w.store.write(staged); err != nil {
		w.mu.Unlock()
		return err
	}
	w.state = staged
	type tagTarget struct {
		id  string
		tag string
	}
	var toTag []tagTarget
	for _, n := range nodes {
		if !slices.Contains(effectivePlan.Devices, n.ID) {
			continue
		}
		r := w.state.Receipts[n.ID]
		if len(n.Tags) == 1 && n.Tags[0] == r.Tag {
			continue
		}
		toTag = append(toTag, tagTarget{id: n.ID, tag: r.Tag})
	}
	var stage string
	if len(toTag) > 0 {
		stage, err = w.compileAccess(w.effectiveBaselinePlan())
	}
	w.mu.Unlock()
	if len(toTag) > 0 {
		if err == nil {
			err = a.putPolicy(ctx, stage)
		}
		if err == nil {
			// Do not cancel already-dispatched tag requests on a sibling error:
			// stop scheduling new targets and wait for every in-flight tag
			// request to complete on Headscale before re-reading inventory and
			// enforcing deny-all in blockWorkflow.
			sem := make(chan struct{}, maxTagConcurrency)
			var tagWg sync.WaitGroup
			var errMu sync.Mutex
			hasErr := func() bool {
				errMu.Lock()
				defer errMu.Unlock()
				return err != nil
			}
			for _, target := range toTag {
				if hasErr() || ctx.Err() != nil {
					break
				}
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					continue
				}
				if hasErr() || ctx.Err() != nil {
					<-sem
					break
				}
				tagWg.Add(1)
				go func(target tagTarget) {
					defer tagWg.Done()
					defer func() { <-sem }()
					if tagErr := a.upstreamContext(ctx, "POST", "/api/v1/node/"+target.id+"/tags", map[string][]string{"tags": {target.tag}}, nil); tagErr != nil {
						errMu.Lock()
						if err == nil {
							err = tagErr
						}
						errMu.Unlock()
					}
				}(target)
			}
			tagWg.Wait()
			if err == nil && ctx.Err() != nil {
				err = ctx.Err()
			}
			if err != nil {
				// Re-read inventory after all in-flight tag requests settle
				// before enforcing deny-all; never assume a failed or timed-out
				// tag call had no effect on Headscale.
				invCtx, cancelInv := context.WithTimeout(context.Background(), 2*time.Second)
				_, _ = a.approvalInventory(invCtx)
				cancelInv()
			}
		}
		if err == nil {
			nodes, err = a.approvalInventory(ctx)
		}
	}
	final := ""
	if err == nil {
		w.mu.RLock()
		compileW := w
		if len(p.TaxonomyChanges) > 0 {
			nextRecs := maps.Clone(w.state.Receipts)
			for _, tc := range p.TaxonomyChanges {
				if updated, ok := nextTaxonomyReceipts[tc.DeviceID]; ok {
					nextRecs[tc.DeviceID] = updated
				}
			}
			compileW = w.cloneWithReceipts(nextRecs)
		}
		if len(toTag) > 0 {
			err = validatePlan(&effectivePlan, nodes, compileW)
		}
		if err == nil {
			final, err = compileW.compileAccessWithDynamicAndServices(effectivePlan, w.allSSHAccess(p.SSHAccess), w.allSSHIdentityAccess(p.SSHIdentityAccess), p.DynamicPolicy, services)
		}
		w.mu.RUnlock()
	}
	if err == nil {
		err = a.putPolicy(ctx, final)
	}
	if err != nil {
		w.mu.Lock()
		w.state.Proposals[index].Status = "failed"
		w.mu.Unlock()
		return a.blockWorkflowWithDetail("Policy application failed; review reconciliation and re-enrollment requirements", err.Error())
	}
	w.mu.Lock()
	prevPlanDevices := slices.Clone(w.state.Plan.Devices)
	w.state.Plan = p.Plan
	for _, prevID := range prevPlanDevices {
		if !slices.Contains(p.Plan.Devices, prevID) {
			if rec, ok := w.state.Receipts[prevID]; ok && rec.PrivilegedApproved {
				rec.PrivilegedApproved = false
				w.state.Receipts[prevID] = rec
			}
		}
	}
	if len(w.state.CompanyRevokedExcluded) > 0 {
		for _, id := range p.Plan.Devices {
			delete(w.state.CompanyRevokedExcluded, id)
		}
		if len(w.state.CompanyRevokedExcluded) == 0 {
			w.state.CompanyRevokedExcluded = nil
		}
	}
	if len(w.state.CompanyReapprovalEligible) > 0 {
		for _, id := range p.Plan.Devices {
			delete(w.state.CompanyReapprovalEligible, id)
		}
		if len(w.state.CompanyReapprovalEligible) == 0 {
			w.state.CompanyReapprovalEligible = nil
		}
	}
	if hasQuarantined {
		nextQ := map[string]quarantinedDevice{}
		for qid, q := range w.state.Quarantined {
			if slices.Contains(p.Plan.Devices, qid) {
				nextQ[qid] = q
			}
		}
		if len(nextQ) > 0 {
			ep := clonePlan(effectivePlan)
			w.state.EffectivePlan = &ep
			w.state.Quarantined = nextQ
		} else {
			w.state.EffectivePlan = nil
			w.state.Quarantined = nil
		}
	} else {
		w.state.EffectivePlan = nil
		w.state.Quarantined = nil
	}
	if planHasAccess(p.Plan) {
		w.state.LastPlan = nil
	}
	w.state.BlockedDetail = ""
	if p.Services != nil || p.ClearServices {
		w.state.Services = p.Services
	}
	if p.UserAccess != nil || p.ClearUserAccess {
		w.state.UserAccess = p.UserAccess
	}
	if p.ServiceMigration != nil {
		if p.ServiceMigration.Target == nil {
			w.state.Requests, w.state.Invites = clearCompanyAutoAccess(w.state.Requests, w.state.Invites, p.ServiceMigration.OrigDestination, p.ServiceMigration.OrigPort)
		} else {
			w.state.Requests, w.state.Invites = syncCompanyAutoAccessOnUpdate(w.state.Requests, w.state.Invites, p.ServiceMigration.OrigDestination, p.ServiceMigration.OrigPort, *p.ServiceMigration.Target)
		}
	}
	if p.SSHAccess != nil {
		w.state.SSHAccess = slices.Clone(*p.SSHAccess)
	}
	if p.SSHIdentityAccess != nil {
		w.state.SSHIdentityAccess = slices.Clone(*p.SSHIdentityAccess)
	}
	if len(p.TaxonomyChanges) > 0 {
		for _, tc := range p.TaxonomyChanges {
			if updated, ok := nextTaxonomyReceipts[tc.DeviceID]; ok {
				w.state.Receipts[tc.DeviceID] = updated
			}
		}
	}
	if p.DynamicPolicy != nil {
		w.state.IdentityGroups = p.DynamicPolicy.IdentityGroups
		w.state.DynamicGroups = p.DynamicPolicy.DynamicGroups
		w.state.PortProfiles = p.DynamicPolicy.PortProfiles
		w.state.DynamicRules = p.DynamicPolicy.Rules
	}
	w.state.PolicyHash, _ = canonicalPolicy(final)
	w.state.Pending = ""
	w.state.DenialVerified = false
	w.state.Proposals[index].Status = "approved"
	w.state.Revision++
	auditAction := "approved"
	if p.RollbackFromRevision > 0 {
		auditAction = fmt.Sprintf("rollback approved (to revision %d)", p.RollbackFromRevision)
	} else if p.DynamicPolicy != nil {
		if p.PrivilegedOnly {
			auditAction = "privileged dynamic policy approved"
		} else {
			auditAction = "dynamic policy approved"
		}
	} else if len(p.TaxonomyChanges) > 0 {
		auditAction = "taxonomy approved"
		if p.PrivilegedOnly {
			auditAction = "privileged access approved"
		} else if p.PrivilegedImpact {
			auditAction = "privileged taxonomy approved"
		}
	}
	w.record(who, auditAction, p.ID)
	_ = pruneProposalsForLedgerBudget(&w.state, maxResponse)
	err = w.store.write(w.state)
	if err == nil {
		w.recordCheckpoint(w.state, who, auditAction, p.ID, p.Comment)
	}
	w.mu.Unlock()
	if err != nil {
		return a.blockWorkflow("Policy applied but durable approval receipt could not be confirmed")
	}
	return nil
}
func (a *app) workflowRequest(out http.ResponseWriter, r *http.Request, s session) {
	if a.workflow == nil {
		fail(out, 404, "Approval workflow is not configured")
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/workflow" {
		v, err := a.workflowSnapshot(r.Context())
		if err != nil {
			fail(out, 502, err.Error())
		} else {
			respond(out, 200, v)
		}
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/workflow/checkpoints" {
		respond(out, 200, map[string]any{"checkpoints": a.workflow.listCheckpointViews()})
		return
	}
	if r.Method != "POST" || !a.o.accessWrites {
		fail(out, 403, "Access changes are disabled")
		return
	}
	var in struct {
		Transfer            *sharedTransfer   `json:"transfer"`
		Disabled            *bool             `json:"disabled"`
		DeviceClass         string            `json:"device_class"`
		ExcludeUserGrants   *bool             `json:"exclude_user_grants"`
		Destination         string            `json:"destination_id"`
		Port                string            `json:"port"`
		OriginalDestination string            `json:"original_destination_id"`
		OriginalPort        string            `json:"original_port"`
		UserIDs             []string          `json:"user_ids"`
		Service             serviceDefinition `json:"service"`
		SSHOperation        string            `json:"ssh_operation"`
		SSHRule             *sshRuleRequest   `json:"ssh_rule"`
		SSHTarget           *sshRuleRequest   `json:"ssh_target"`
		InventoryPolicy     *inventoryPolicy  `json:"inventory_policy"`
		TaxonomyChanges     []taxonomyChange  `json:"taxonomy_changes"`
		DynamicPolicy       *dynamicPolicy    `json:"dynamic_policy"`
		RollbackRevision    uint64            `json:"rollback_revision"`
		Revision            uint64            `json:"revision"`
		Inventory           string            `json:"inventory"`
		Plan                accessPlan        `json:"plan"`
		Comment             string            `json:"comment"`
		ID                  string            `json:"id"`
	}
	if !bodyLimit(out, r, &in, 131072) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	w := a.workflow
	w.opMu.Lock()
	defer w.opMu.Unlock()
	var err error
	response := map[string]any{"ok": true}
	switch r.URL.Path {
	case "/api/workflow/expiry":
		if in.Disabled == nil {
			err = errors.New("choose an expiry setting")
		} else {
			err = a.setReceiptExpiry(ctx, in.ID, *in.Disabled, in.Revision, in.Inventory, actor(s))
		}
	case "/api/workflow/transfer-shared":
		if in.Transfer == nil {
			err = errors.New("confirm both logins")
		} else {
			_, err = a.transferShared(ctx, *in.Transfer, in.Revision, in.Inventory, actor(s), true)
			if err == nil {
				err = a.reconcileWorkflow(ctx, false, actor(s))
			}
		}
	case "/api/workflow/rollback-propose":
		var res rollbackProposalResult
		res, err = a.proposeRollback(ctx, in.RollbackRevision, in.Revision, in.Inventory, in.Comment, actor(s))
		if err == nil {
			response["proposal_id"] = res.ProposalID
			response["rollback_revision"] = res.RollbackRevision
			response["dynamic_diff"] = res.DynamicDiff
			response["taxonomy_diffs"] = res.TaxonomyDiffs
			response["added_edges"] = res.AddedEdges
			response["removed_edges"] = res.RemovedEdges
			response["projected_ssh"] = res.ProjectedSSH
			response["skipped_devices"] = res.SkippedDevices
			response["skipped_users"] = res.SkippedUsers
			if res.PrivilegedImpact {
				response["privileged_impact"] = true
			}
		}
	case "/api/workflow/dynamic-propose":
		var res dynamicProposalResult
		res, err = a.proposeDynamicPolicy(ctx, in.DynamicPolicy, false, in.Revision, in.Inventory, in.Comment, actor(s))
		if err == nil {
			response["proposal_id"] = res.ProposalID
			response["dynamic_diff"] = res.DynamicDiff
			response["added_edges"] = res.AddedEdges
			response["removed_edges"] = res.RemovedEdges
			response["projected_ssh"] = res.ProjectedSSH
		}
	case "/api/workflow/privileged-dynamic-propose":
		var res dynamicProposalResult
		res, err = a.proposeDynamicPolicy(ctx, in.DynamicPolicy, true, in.Revision, in.Inventory, in.Comment, actor(s))
		if err == nil {
			response["proposal_id"] = res.ProposalID
			response["dynamic_diff"] = res.DynamicDiff
			response["added_edges"] = res.AddedEdges
			response["removed_edges"] = res.RemovedEdges
			response["projected_ssh"] = res.ProjectedSSH
			response["privileged_only"] = true
		}
	case "/api/workflow/taxonomy-propose":
		var res taxonomyProposalResult
		res, err = a.proposeTaxonomyChanges(ctx, in.TaxonomyChanges, false, in.Revision, in.Inventory, in.Comment, actor(s))
		if err == nil {
			response["proposal_id"] = res.ProposalID
			response["taxonomy_diffs"] = res.TaxonomyDiffs
			response["added_edges"] = res.AddedEdges
			response["removed_edges"] = res.RemovedEdges
			response["projected_ssh"] = res.ProjectedSSH
			if res.PrivilegedImpact {
				response["privileged_impact"] = true
			}
		}
	case "/api/workflow/privileged-propose":
		var res taxonomyProposalResult
		res, err = a.proposeTaxonomyChanges(ctx, in.TaxonomyChanges, true, in.Revision, in.Inventory, in.Comment, actor(s))
		if err == nil {
			response["proposal_id"] = res.ProposalID
			response["taxonomy_diffs"] = res.TaxonomyDiffs
			response["added_edges"] = res.AddedEdges
			response["removed_edges"] = res.RemovedEdges
			response["projected_ssh"] = res.ProjectedSSH
			response["privileged_only"] = true
		}
	case "/api/workflow/device-class":
		var shared bool
		shared, err = parseDeviceClassRequest(in.DeviceClass, in.ExcludeUserGrants)
		if err == nil {
			err = a.setDeviceClass(ctx, in.ID, shared, in.Revision, in.Inventory, actor(s))
		}
	case "/api/workflow/service-save":
		err = a.saveService(ctx, in.Service, in.Revision, in.Inventory, actor(s))
	case "/api/workflow/service-update":
		var res serviceMutationResult
		res, err = a.updateService(ctx, in.OriginalDestination, in.OriginalPort, in.Service, in.Revision, in.Inventory, in.Comment, actor(s))
		if err == nil && res.ProposalID != "" {
			response["proposal_id"] = res.ProposalID
			response["added_edges"] = res.AddedEdges
			response["removed_edges"] = res.RemovedEdges
		}
	case "/api/workflow/service-delete":
		var res serviceMutationResult
		res, err = a.deleteService(ctx, in.Destination, in.Port, in.Revision, in.Inventory, in.Comment, actor(s))
		if err == nil && res.ProposalID != "" {
			response["proposal_id"] = res.ProposalID
			response["added_edges"] = res.AddedEdges
			response["removed_edges"] = res.RemovedEdges
		}
	case "/api/workflow/propose", "/api/workflow/service-propose", "/api/workflow/ssh-propose":
		w.mu.RLock()
		blocked := w.state.Blocked != "" || w.state.Pending != ""
		paused := w.state.WritesPaused
		w.mu.RUnlock()
		if blocked {
			err = errors.New("workflow is blocked; reconcile first")
			break
		}
		if paused {
			err = errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
			break
		}
		var nodes []approvalNode
		nodes, err = a.approvalInventory(ctx)
		if err != nil {
			break
		}
		w.mu.Lock()
		if w.state.Blocked != "" || w.state.Pending != "" {
			err = errors.New("workflow is blocked; reconcile first")
			w.mu.Unlock()
			break
		}
		if w.state.WritesPaused {
			err = errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
			w.mu.Unlock()
			break
		}
		if in.Revision != w.state.Revision || in.Inventory != inventoryDigest(nodes) {
			err = errors.New("inventory or revision changed; refresh before proposing")
			w.mu.Unlock()
			break
		}
		var (
			userAccess        []userServiceAccess
			sshAccess         *[]sshAccessPin
			sshIdentityAccess *[]sshIdentityAccess
		)
		if r.URL.Path == "/api/workflow/service-propose" {
			in.Plan, userAccess, err = a.servicePermissionPlan(nodes, in.Destination, in.Port, in.UserIDs)
			if err != nil {
				w.mu.Unlock()
				break
			}
		} else if r.URL.Path == "/api/workflow/ssh-propose" {
			in.Plan = copyPlan(w.state.Plan)
			sshAccess, sshIdentityAccess, err = w.proposeSSHRule(nodes, in.SSHOperation, in.SSHRule, in.SSHTarget)
			if err != nil {
				w.mu.Unlock()
				break
			}
		}
		if len(in.Comment) > 512 {
			err = errors.New("comment exceeds 512 characters")
			w.mu.Unlock()
			break
		}
		if userAccess == nil && len(w.state.UserAccess) > 0 {
			in.Plan = compileUserServices(in.Plan, w.state.UserAccess, nodes, w)
		}
		if (r.URL.Path == "/api/workflow/service-propose" || r.URL.Path == "/api/workflow/ssh-propose") && len(w.state.Quarantined) > 0 {
			if err = canonicalizePlan(&in.Plan); err != nil {
				w.mu.Unlock()
				break
			}
			effectiveCandidate := copyPlan(in.Plan)
			for qid := range w.state.Quarantined {
				effectiveCandidate = withoutDevice(effectiveCandidate, qid)
			}
			if err = validatePlan(&effectiveCandidate, nodes, w); err != nil {
				w.mu.Unlock()
				break
			}
		} else if err = validatePlan(&in.Plan, nodes, w); err != nil {
			w.mu.Unlock()
			break
		}
		candidate := w.state
		proposals := make([]accessProposal, 0, len(w.state.Proposals)+1)
		if len(w.state.Proposals) >= 128 {
			for _, p := range w.state.Proposals {
				if p.Status == "pending" {
					proposals = append(proposals, p)
				}
			}
		} else {
			proposals = append(proposals, w.state.Proposals...)
		}
		if len(proposals) >= 128 {
			err = errors.New("pending proposal limit reached")
			w.mu.Unlock()
			break
		}
		id := randomToken()
		planDiffResult := diffPlans(w.state.Plan, in.Plan)
		addedEdges, removedEdges := diffPlanEdges(w.state.Plan, in.Plan)
		projectedSSH := w.sshAccessProjectedFor(in.Plan, nodes, sshAccess, sshIdentityAccess)
		candidate.Proposals = append(proposals, accessProposal{ID: id, Revision: w.state.Revision, Inventory: in.Inventory, Plan: in.Plan, UserAccess: userAccess, SSHAccess: sshAccess, SSHIdentityAccess: sshIdentityAccess, Comment: in.Comment, Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339), Actor: actor(s)})
		audit := make([]workflowAudit, 0, len(w.state.Audit)+1)
		audit = append(audit, w.state.Audit...)
		audit = append(audit, workflowAudit{At: time.Now().UTC().Format(time.RFC3339), Actor: actor(s), Action: "proposed", Proposal: id, Revision: candidate.Revision})
		if len(audit) > 512 {
			audit = audit[len(audit)-512:]
		}
		candidate.Audit = audit
		if budgetErr := pruneProposalsForLedgerBudget(&candidate, maxResponse-4096); budgetErr != nil {
			err = errors.New("workflow ledger capacity exceeded")
			w.mu.Unlock()
			break
		}
		if err = w.store.write(candidate); err == nil {
			w.state = candidate
		}
		w.mu.Unlock()
		response["proposal_id"] = id
		response["diff"] = planDiffResult
		response["added_edges"] = addedEdges
		response["removed_edges"] = removedEdges
		response["projected_ssh"] = projectedSSH
	case "/api/workflow/device-approve":
		if !idPattern.MatchString(in.ID) {
			err = errors.New("invalid device")
			break
		}
		if len(in.Comment) > 512 {
			err = errors.New("comment exceeds 512 characters")
			break
		}
		w.mu.RLock()
		blocked := w.state.Blocked != "" || w.state.Pending != ""
		paused := w.state.WritesPaused
		w.mu.RUnlock()
		if blocked {
			err = errors.New("workflow is blocked; reconcile first")
			break
		}
		if paused {
			err = errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
			break
		}
		var nodes []approvalNode
		nodes, err = a.approvalInventory(ctx)
		if err != nil {
			break
		}
		w.mu.Lock()
		if w.state.Blocked != "" || w.state.Pending != "" {
			err = errors.New("workflow is blocked; reconcile first")
			w.mu.Unlock()
			break
		}
		if w.state.WritesPaused {
			err = errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
			w.mu.Unlock()
			break
		}
		if in.Revision != w.state.Revision || in.Inventory != inventoryDigest(nodes) {
			err = errors.New("inventory or revision changed; refresh before proposing")
			w.mu.Unlock()
			break
		}
		var target approvalNode
		foundNode := false
		for _, n := range nodes {
			if n.ID == in.ID {
				target = n
				foundNode = true
				break
			}
		}
		if !foundNode {
			err = errors.New("device not found")
			w.mu.Unlock()
			break
		}
		if slices.Contains(w.state.Plan.Devices, in.ID) {
			err = errors.New("device is already approved")
			w.mu.Unlock()
			break
		}
		if ok, reason := w.eligible(target); !ok {
			err = fmt.Errorf("device %s: %s", target.ID, reason)
			w.mu.Unlock()
			break
		}
		candidatePlan := clonePlan(w.state.Plan)
		candidatePlan.Devices = append(candidatePlan.Devices, in.ID)
		if len(w.state.UserAccess) > 0 {
			candidatePlan = compileUserServices(candidatePlan, w.state.UserAccess, nodes, w)
		}
		if len(w.state.Quarantined) > 0 {
			if err = canonicalizePlan(&candidatePlan); err != nil {
				w.mu.Unlock()
				break
			}
			effectiveCandidate := copyPlan(candidatePlan)
			for qid := range w.state.Quarantined {
				effectiveCandidate = withoutDevice(effectiveCandidate, qid)
			}
			if err = validatePlan(&effectiveCandidate, nodes, w); err != nil {
				w.mu.Unlock()
				break
			}
		} else if err = validatePlan(&candidatePlan, nodes, w); err != nil {
			w.mu.Unlock()
			break
		}
		proposals := slices.Clone(w.state.Proposals)
		if len(proposals) >= 128 {
			pruned := make([]accessProposal, 0, len(proposals))
			for _, p := range proposals {
				if p.Status == "pending" {
					pruned = append(pruned, p)
				}
			}
			proposals = pruned
		}
		if len(proposals) >= 128 {
			err = errors.New("pending proposal limit reached")
			w.mu.Unlock()
			break
		}
		displayName := target.GivenName
		if displayName == "" {
			displayName = target.Name
		}
		comment := strings.TrimSpace(in.Comment)
		if comment == "" {
			comment = fmt.Sprintf("Approve device %s (#%s)", displayName, target.ID)
		}
		id := randomToken()
		planDiffResult := diffPlans(w.state.Plan, candidatePlan)
		addedEdges, removedEdges := diffPlanEdges(w.state.Plan, candidatePlan)
		sshProjected := w.sshAccessProjected(candidatePlan, nodes)
		proposals = append(proposals, accessProposal{ID: id, Revision: w.state.Revision, Inventory: in.Inventory, Plan: candidatePlan, Comment: comment, Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339), Actor: actor(s)})
		audit := append(slices.Clone(w.state.Audit), workflowAudit{At: time.Now().UTC().Format(time.RFC3339), Actor: actor(s), Action: "proposed", Proposal: id, Revision: w.state.Revision})
		if len(audit) > 512 {
			audit = audit[len(audit)-512:]
		}
		candidate := w.state
		candidate.Proposals = proposals
		candidate.Audit = audit
		if budgetErr := pruneProposalsForLedgerBudget(&candidate, maxResponse-4096); budgetErr != nil {
			err = errors.New("workflow ledger capacity exceeded")
			w.mu.Unlock()
			break
		}
		err = w.store.write(candidate)
		if err == nil {
			w.state = candidate
		}
		w.mu.Unlock()
		response["proposal_id"] = id
		response["diff"] = planDiffResult
		response["added_edges"] = addedEdges
		response["removed_edges"] = removedEdges
		response["ssh_access"] = sshProjected
	case "/api/workflow/inventory-propose":
		if w.inventoryAccess == nil {
			err = errors.New("inventory access is not configured")
			break
		}
		w.mu.RLock()
		blocked := w.state.Blocked != "" || w.state.Pending != ""
		paused := w.state.WritesPaused
		w.mu.RUnlock()
		if blocked {
			err = errors.New("workflow is blocked; reconcile first")
			break
		}
		if paused {
			err = errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
			break
		}
		var nodes []approvalNode
		nodes, err = a.approvalInventory(ctx)
		if err != nil {
			break
		}
		snap, snapErr := w.inventoryAccess.loadDetailed(time.Now())
		var snapPtr *inventorySnapshot
		if snapErr == nil {
			snapPtr = &snap
		}
		w.mu.Lock()
		if w.state.Blocked != "" || w.state.Pending != "" {
			err = errors.New("workflow is blocked; reconcile first")
			w.mu.Unlock()
			break
		}
		if w.state.WritesPaused {
			err = errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
			w.mu.Unlock()
			break
		}
		if in.Revision != w.state.Revision || in.Inventory != inventoryDigest(nodes) {
			err = errors.New("inventory or revision changed; refresh before proposing")
			w.mu.Unlock()
			break
		}
		if len(in.Comment) > 512 {
			err = errors.New("comment exceeds 512 characters")
			w.mu.Unlock()
			break
		}
		snapPtr, snapErr = w.checkSnapshotFreshness(snapPtr, snapErr)
		if err = w.validateInventoryPolicyContext(in.InventoryPolicy, snapPtr, snapErr); err != nil {
			w.mu.Unlock()
			break
		}
		normalized := normalizeInventoryPolicy(*in.InventoryPolicy)
		candidate := w.state
		if len(w.state.Proposals) >= 128 {
			pruned := make([]accessProposal, 0, len(w.state.Proposals)+1)
			for _, p := range w.state.Proposals {
				if p.Status == "pending" {
					pruned = append(pruned, p)
				}
			}
			candidate.Proposals = pruned
		} else {
			candidate.Proposals = append([]accessProposal(nil), w.state.Proposals...)
		}
		if len(candidate.Proposals) >= 128 {
			err = errors.New("pending proposal limit reached")
			w.mu.Unlock()
			break
		}
		id := randomToken()
		proposal := accessProposal{
			ID:              id,
			Revision:        w.state.Revision,
			Inventory:       in.Inventory,
			Plan:            copyPlan(w.state.Plan),
			InventoryPolicy: &normalized,
			Comment:         in.Comment,
			Status:          "pending",
			CreatedAt:       time.Now().UTC().Format(time.RFC3339),
			Actor:           actor(s),
		}
		candidate.Proposals = append(candidate.Proposals, proposal)
		candidate.Audit = append([]workflowAudit(nil), w.state.Audit...)
		candidate.Audit = append(candidate.Audit, workflowAudit{
			At:       time.Now().UTC().Format(time.RFC3339),
			Actor:    actor(s),
			Action:   "inventory policy proposed",
			Proposal: id,
			Revision: candidate.Revision,
		})
		if len(candidate.Audit) > 512 {
			candidate.Audit = candidate.Audit[len(candidate.Audit)-512:]
		}
		if budgetErr := pruneProposalsForLedgerBudget(&candidate, maxResponse-4096); budgetErr != nil {
			err = errors.New("inventory policy proposal exceeds approval ledger capacity")
			w.mu.Unlock()
			break
		}
		err = w.store.write(candidate)
		if err == nil {
			w.state = candidate
			response["proposal_id"] = id
		}
		w.mu.Unlock()
	case "/api/workflow/inventory-sync":
		if w.inventoryAccess == nil {
			err = errors.New("inventory access is not configured")
			break
		}
		w.mu.RLock()
		blocked := w.state.Blocked != "" || w.state.Pending != ""
		paused := w.state.WritesPaused
		w.mu.RUnlock()
		if blocked {
			err = errors.New("workflow is blocked; reconcile first")
			break
		}
		if paused {
			err = errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
			break
		}
		err = a.reconcileWorkflow(ctx, false, actor(s))
	case "/api/workflow/approve":
		err = a.applyProposal(ctx, in.ID, actor(s))
	case "/api/workflow/reject":
		w.mu.Lock()
		if w.state.WritesPaused {
			err = errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
			w.mu.Unlock()
			break
		}
		found := false
		for i, p := range w.state.Proposals {
			if p.ID == in.ID && p.Status == "pending" {
				w.state.Proposals[i].Status = "rejected"
				w.record(actor(s), "rejected", in.ID)
				found = true
				break
			}
		}
		if !found {
			err = errors.New("pending proposal not found")
		} else {
			_ = pruneProposalsForLedgerBudget(&w.state, maxResponse)
			err = w.store.write(w.state)
		}
		w.mu.Unlock()
	case "/api/workflow/reconcile":
		err = a.reconcileWorkflow(ctx, true, actor(s))
	case "/api/workflow/revoke":
		err = a.withdrawDeviceLocked(ctx, in.ID, actor(s))
	default:
		fail(out, 404, "Unknown approval action")
		return
	}
	if err != nil {
		fail(out, 409, err.Error())
		return
	}
	respond(out, 200, response)
}
func withoutDevice(p accessPlan, id string) accessPlan {
	p.Devices = slices.DeleteFunc(append([]string{}, p.Devices...), func(x string) bool { return x == id })
	teams := []accessTeam{}
	for _, t := range p.Teams {
		t.Devices = slices.DeleteFunc(append([]string{}, t.Devices...), func(x string) bool { return x == id })
		if len(t.Devices) > 0 {
			teams = append(teams, t)
		}
	}
	p.Teams = teams
	grants := []accessGrant{}
	for _, g := range p.Grants {
		g.Destinations = slices.DeleteFunc(append([]string{}, g.Destinations...), func(x string) bool { return x == id })
		if len(g.Destinations) > 0 && slices.ContainsFunc(teams, func(t accessTeam) bool { return t.Name == g.Team }) {
			grants = append(grants, g)
		}
	}
	p.Grants = grants
	p.DeviceGrants = deviceGrantsWithoutDevice(p.DeviceGrants, id)
	p.Transport = transportWithoutDevice(p.Transport, id)
	return p
}
func (a *app) withdrawDevice(ctx context.Context, id string) error {
	return a.withdrawDevices(ctx, []string{id})
}
func (a *app) withdrawDevices(ctx context.Context, ids []string) error {
	w := a.workflow
	w.opMu.Lock()
	defer w.opMu.Unlock()
	bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return a.withdrawDevicesLocked(bounded, ids, "private administrator")
}
func (a *app) withdrawDeviceLocked(ctx context.Context, id, who string) error {
	return a.withdrawDevicesLockedWithScope(ctx, []string{id}, who, false)
}
func (a *app) withdrawCompanyRevokedDeviceLocked(ctx context.Context, id, who string) error {
	return a.withdrawDevicesLockedWithScope(ctx, []string{id}, who, true)
}
func (a *app) withdrawDevicesLocked(ctx context.Context, ids []string, who string) error {
	return a.withdrawDevicesLockedWithScope(ctx, ids, who, false)
}
func (a *app) withdrawDevicesLockedWithScope(ctx context.Context, ids []string, who string, companyRevoked bool) error {
	w := a.workflow
	var unique []string
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if !idPattern.MatchString(id) {
			return errors.New("invalid device")
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	w.mu.RLock()
	if w.state.WritesPaused {
		w.mu.RUnlock()
		return errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	var targets []string
	for _, id := range unique {
		if slices.Contains(w.state.Plan.Devices, id) {
			targets = append(targets, id)
		}
	}
	if len(targets) == 0 {
		w.mu.RUnlock()
		return nil
	}
	if w.state.Blocked != "" {
		w.mu.RUnlock()
		return errors.New("reconcile the blocked workflow before revoking")
	}
	w.mu.RUnlock()
	if err := a.policyGuard(ctx); err != nil {
		return err
	}
	w.mu.Lock()
	plan := clonePlan(w.state.Plan)
	effective := w.effectiveBaselinePlan()
	for _, id := range targets {
		plan = withoutDevice(plan, id)
		effective = withoutDevice(effective, id)
	}
	p, err := w.compileAccess(effective)
	if err != nil {
		w.mu.Unlock()
		return err
	}
	joined := strings.Join(targets, ",")
	staged, stageErr := cloneWorkflowState(w.state)
	if stageErr != nil {
		w.mu.Unlock()
		return errors.New("revocation staging unavailable")
	}
	staged.Pending = "revoke:" + joined
	recordWorkflowAudit(&staged, who, "revocation started", joined)
	if err = w.store.write(staged); err != nil {
		w.mu.Unlock()
		return err
	}
	w.state = staged
	w.mu.Unlock()
	if err = a.putPolicy(ctx, p); err != nil {
		return a.blockWorkflow("Device revocation was uncertain")
	}
	w.mu.Lock()
	w.state.Plan = plan
	for _, id := range targets {
		delete(w.state.Quarantined, id)
	}
	if len(w.state.Quarantined) == 0 {
		w.state.Quarantined = nil
		w.state.EffectivePlan = nil
	} else {
		ep := clonePlan(effective)
		w.state.EffectivePlan = &ep
	}
	w.state.PolicyHash, _ = canonicalPolicy(p)
	w.state.Pending = ""
	for _, id := range targets {
		if receipt, ok := w.state.Receipts[id]; ok {
			if w.state.AutoExcluded == nil {
				w.state.AutoExcluded = map[string]string{}
			}
			w.state.AutoExcluded[id] = receipt.Fingerprint
			if companyRevoked && !receipt.Workload && !receipt.excludesUserGrants() {
				if w.state.CompanyRevokedExcluded == nil {
					w.state.CompanyRevokedExcluded = map[string]string{}
				}
				w.state.CompanyRevokedExcluded[id] = receipt.Fingerprint
			} else if len(w.state.CompanyRevokedExcluded) > 0 {
				delete(w.state.CompanyRevokedExcluded, id)
				if len(w.state.CompanyRevokedExcluded) == 0 {
					w.state.CompanyRevokedExcluded = nil
				}
			}
			if len(w.state.CompanyReapprovalEligible) > 0 {
				delete(w.state.CompanyReapprovalEligible, id)
				if len(w.state.CompanyReapprovalEligible) == 0 {
					w.state.CompanyReapprovalEligible = nil
				}
			}
			// An exception belongs only to the approval that was withdrawn.
			receipt.ExpiryDisabled = false
			receipt.PrivilegedApproved = false
			if receipt.PendingRenewal != "" {
				// Never let reapproval fall back to a pre-reauthentication deadline.
				receipt.Expiry = time.Now().UTC().Format(time.RFC3339Nano)
				receipt.PendingRenewal = ""
			}
			w.state.Receipts[id] = receipt
		}
	}
	w.state.Revision++
	w.record(who, "revoked", joined)
	err = w.store.write(w.state)
	if err == nil {
		w.recordCheckpoint(w.state, who, "revoked", joined, "Revoked devices "+joined)
	}
	w.mu.Unlock()
	if err != nil {
		return a.blockWorkflow("Revocation persistence was uncertain")
	}
	return nil
}
func (a *app) workflowMonitor() {
	if !a.o.accessWrites {
		return
	}
	for {
		w := a.workflow
		w.opMu.Lock()
		// Time spent waiting for an administrator transaction is not evidence
		// that Headscale is unavailable. Start the budget after owning the lock.
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		if a.reconcileWorkflow(ctx, false, "system") == nil {
			cancel()
			ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
			if err := a.admitApprovedCompanyDevices(ctx); err != nil {
				log.Printf("automatic company device admission: %v", err)
			}
		}
		w.opMu.Unlock()
		cancel()
		time.Sleep(30 * time.Second)
	}
}

type operationsCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message"`
}
type operationsStatus struct {
	GeneratedAt string            `json:"generated_at"`
	Checks      []operationsCheck `json:"checks"`
}

func readOperations(path string) *operationsStatus {
	if path == "" {
		return nil
	}
	bad := &operationsStatus{Checks: []operationsCheck{{Name: "Operations projection", Status: "warning", Message: "Operational status is unavailable or invalid"}}}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return bad
	}
	b, err := readBounded(path)
	var status operationsStatus
	if err != nil || len(b) > 32768 || uniqueJSON(b) != nil || json.Unmarshal(b, &status) != nil || len(status.Checks) > 64 {
		return bad
	}
	t, err := time.Parse(time.RFC3339, status.GeneratedAt)
	if err != nil || t.After(time.Now().Add(time.Minute)) {
		return bad
	}
	for _, c := range status.Checks {
		if len(c.Name) == 0 || len(c.Name) > 100 || len(c.Message) > 512 || !slices.Contains([]string{"pass", "warning", "fail", "disabled"}, c.Status) || strings.ContainsAny(c.Name+c.Message, "\x00\r\n") {
			return bad
		}
	}
	if time.Since(t) > 5*time.Minute {
		status.Checks = append(status.Checks, operationsCheck{Name: "Status freshness", Status: "warning", Message: "Operational projection is older than five minutes"})
	}
	return &status
}
