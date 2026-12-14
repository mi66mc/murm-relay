package protocol

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	KindProfile           int64 = 0
	KindComment           int64 = 2
	KindRelayAnnouncement int64 = 4
	KindRelayList         int64 = 5
	KindDelegation        int64 = 6
	KindRevocation        int64 = 7
)

// EntityMeta holds common revisioned-entity metadata across kinds 0, 1, 2, 4, and 5
// so relays can apply a unified MIP-04 view:current + 3-state anti-rollback engine.
type EntityMeta struct {
	Slot         string // "" for singleton kinds (0, 4, 5); publication for kind 1; comment for kind 2
	Revision     int64
	Status       string // "published" | "withdrawn"
	ExpiresAt    *int64 // non-nil for kind 4 relay_announcement
	DelegationID string // optional validated header.delegation 64-hex ID
}

// DelegationMeta holds validated MIP-10 kind 6 fields.
type DelegationMeta struct {
	Delegate     string
	AllowedKinds []int64
	CanWithdraw  bool
	NotBefore    *int64
	NotAfter     *int64
}

// RevocationMeta holds validated MIP-10 kind 7 fields.
type RevocationMeta struct {
	RevokedDelegation string
	RevokedDelegate   string
}

// KindValidation is the typed output of ValidateEventKind.
type KindValidation struct {
	Entity       *EntityMeta
	Delegation   *DelegationMeta
	Revocation   *RevocationMeta
	DelegationID string
}

// IsValidatedKind reports whether Murm defines public semantic validation for kind.
func IsValidatedKind(kind int64) bool {
	switch kind {
	case KindProfile, KindPublication, KindComment,
		KindRelayAnnouncement, KindRelayList,
		KindDelegation, KindRevocation:
		return true
	default:
		return false
	}
}

// IsCurrentViewKind reports whether kind supports MIP-03 view:current revision selection.
func IsCurrentViewKind(kind int64) bool {
	switch kind {
	case KindProfile, KindPublication, KindComment, KindRelayAnnouncement, KindRelayList:
		return true
	default:
		return false
	}
}

// ValidateEventKind validates known event kinds (0, 1, 2, 4, 5, 6, 7) and any
// optional header.delegation reference. Unknown kinds return an empty validation.
func ValidateEventKind(ev *Event) (*KindValidation, error) {
	var delID string
	if rawDel, exists := ev.Header["delegation"]; exists {
		ds, ok := rawDel.(string)
		if !ok || !IsLowerHex(ds, 64) {
			return nil, fmt.Errorf("%w: header.delegation must be 64 lowercase hex chars", ErrInvalidEvent)
		}
		if ev.Kind == KindDelegation || ev.Kind == KindRevocation || ev.Kind == KindRelayAnnouncement {
			return nil, fmt.Errorf("%w: kind %d does not allow header.delegation", ErrInvalidEvent, ev.Kind)
		}
		delID = ds
	}

	out := &KindValidation{DelegationID: delID}

	switch ev.Kind {
	case KindProfile:
		em, err := ValidateProfile(ev)
		if err != nil {
			return nil, err
		}
		em.DelegationID = delID
		out.Entity = em
	case KindPublication:
		pm, err := ValidatePublication(ev)
		if err != nil {
			return nil, err
		}
		out.Entity = &EntityMeta{
			Slot:         pm.Publication,
			Revision:     pm.Revision,
			Status:       pm.Status,
			DelegationID: delID,
		}
	case KindComment:
		em, err := ValidateComment(ev)
		if err != nil {
			return nil, err
		}
		em.DelegationID = delID
		out.Entity = em
	case KindRelayAnnouncement:
		em, err := ValidateRelayAnnouncement(ev)
		if err != nil {
			return nil, err
		}
		out.Entity = em
	case KindRelayList:
		em, err := ValidateRelayList(ev)
		if err != nil {
			return nil, err
		}
		em.DelegationID = delID
		out.Entity = em
	case KindDelegation:
		dm, err := ValidateDelegation(ev)
		if err != nil {
			return nil, err
		}
		out.Delegation = dm
	case KindRevocation:
		rm, err := ValidateRevocation(ev)
		if err != nil {
			return nil, err
		}
		out.Revocation = rm
	}

	return out, nil
}

// ValidateProfile validates a MIP-11 kind 0 profile event.
func ValidateProfile(ev *Event) (*EntityMeta, error) {
	if ev.Kind != KindProfile {
		return nil, fmt.Errorf("%w: expected kind %d", ErrInvalidEvent, KindProfile)
	}
	rev, status, err := parseRevisionStatus(ev.Header)
	if err != nil {
		return nil, err
	}

	if status == "withdrawn" {
		if ev.Content != nil {
			return nil, fmt.Errorf("%w: withdrawn profile content must be null", ErrInvalidEvent)
		}
		return &EntityMeta{Slot: "", Revision: rev, Status: status}, nil
	}

	obj, ok := ev.Content.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: published profile content must be a JSON object", ErrInvalidEvent)
	}

	if err := checkOptionalRuneBounds(obj, "name", 1, 64); err != nil {
		return nil, err
	}
	if err := checkOptionalRuneBounds(obj, "display_name", 1, 100); err != nil {
		return nil, err
	}
	if err := checkOptionalRuneBounds(obj, "about", 0, 1000); err != nil {
		return nil, err
	}
	if err := checkOptionalRuneBounds(obj, "website", 1, 512); err != nil {
		return nil, err
	}
	if err := checkOptionalRuneBounds(obj, "avatar", 1, 512); err != nil {
		return nil, err
	}
	if linksRaw, exists := obj["links"]; exists {
		arr, ok := linksRaw.([]any)
		if !ok || len(arr) > 20 {
			return nil, fmt.Errorf("%w: profile links must be an array of 0-20 objects", ErrInvalidEvent)
		}
		for _, item := range arr {
			lobj, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%w: profile link entry must be an object", ErrInvalidEvent)
			}
			label, ok := lobj["label"].(string)
			ln := utf8.RuneCountInString(label)
			if !ok || ln < 1 || ln > 64 {
				return nil, fmt.Errorf("%w: profile link label must be 1-64 chars", ErrInvalidEvent)
			}
			u, ok := lobj["url"].(string)
			un := utf8.RuneCountInString(u)
			if !ok || un < 1 || un > 512 {
				return nil, fmt.Errorf("%w: profile link url must be 1-512 chars", ErrInvalidEvent)
			}
		}
	}

	return &EntityMeta{Slot: "", Revision: rev, Status: status}, nil
}

// ValidateComment validates a MIP-11 kind 2 threaded comment event.
func ValidateComment(ev *Event) (*EntityMeta, error) {
	if ev.Kind != KindComment {
		return nil, fmt.Errorf("%w: expected kind %d", ErrInvalidEvent, KindComment)
	}
	h := ev.Header

	cid, ok := h["comment"].(string)
	if !ok || !isValidPublicationID(cid) {
		return nil, fmt.Errorf("%w: header.comment invalid", ErrInvalidEvent)
	}
	rev, status, err := parseRevisionStatus(h)
	if err != nil {
		return nil, err
	}

	replyTo, ok := h["reply_to"].(string)
	if !ok || !IsLowerHex(replyTo, 64) {
		return nil, fmt.Errorf("%w: header.reply_to must be 64 lowercase hex chars", ErrInvalidEvent)
	}
	if rootRaw, exists := h["root"]; exists {
		root, ok := rootRaw.(string)
		if !ok || !IsLowerHex(root, 64) {
			return nil, fmt.Errorf("%w: header.root must be 64 lowercase hex chars", ErrInvalidEvent)
		}
	}
	if err := checkOptionalRuneBounds(h, "language", 1, 64); err != nil {
		return nil, err
	}

	switch status {
	case "published":
		if _, ok := ev.Content.(string); !ok {
			return nil, fmt.Errorf("%w: published comment content must be a JSON string", ErrInvalidEvent)
		}
	case "withdrawn":
		if ev.Content != nil {
			return nil, fmt.Errorf("%w: withdrawn comment content must be null", ErrInvalidEvent)
		}
	}

	return &EntityMeta{Slot: cid, Revision: rev, Status: status}, nil
}

// ValidateRelayAnnouncement validates a MIP-06 kind 4 signed relay announcement.
func ValidateRelayAnnouncement(ev *Event) (*EntityMeta, error) {
	if ev.Kind != KindRelayAnnouncement {
		return nil, fmt.Errorf("%w: expected kind %d", ErrInvalidEvent, KindRelayAnnouncement)
	}
	h := ev.Header
	rev, status, err := parseRevisionStatus(h)
	if err != nil {
		return nil, err
	}

	exp, ok := h["expires_at"].(int64)
	if !ok || exp < 0 {
		return nil, fmt.Errorf("%w: header.expires_at must be a non-negative safe integer", ErrInvalidEvent)
	}

	if status == "withdrawn" {
		if ev.Content != nil {
			return nil, fmt.Errorf("%w: withdrawn relay_announcement content must be null", ErrInvalidEvent)
		}
		if trRaw, exists := h["transports"]; exists {
			if err := validateRelayTransports(trRaw, true); err != nil {
				return nil, err
			}
		}
		return &EntityMeta{Slot: "", Revision: rev, Status: status, ExpiresAt: &exp}, nil
	}

	trRaw, exists := h["transports"]
	if !exists {
		return nil, fmt.Errorf("%w: published relay_announcement requires header.transports", ErrInvalidEvent)
	}
	if err := validateRelayTransports(trRaw, false); err != nil {
		return nil, err
	}

	if ev.Content != nil {
		obj, ok := ev.Content.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: relay_announcement content must be an object or null", ErrInvalidEvent)
		}
		if err := checkOptionalRuneBounds(obj, "name", 1, 100); err != nil {
			return nil, err
		}
		if err := checkOptionalRuneBounds(obj, "description", 0, 1000); err != nil {
			return nil, err
		}
	}

	return &EntityMeta{Slot: "", Revision: rev, Status: status, ExpiresAt: &exp}, nil
}

// ValidateRelayList validates a MIP-06 kind 5 signed user relay list.
func ValidateRelayList(ev *Event) (*EntityMeta, error) {
	if ev.Kind != KindRelayList {
		return nil, fmt.Errorf("%w: expected kind %d", ErrInvalidEvent, KindRelayList)
	}
	rev, status, err := parseRevisionStatus(ev.Header)
	if err != nil {
		return nil, err
	}

	if status == "withdrawn" {
		if ev.Content != nil {
			return nil, fmt.Errorf("%w: withdrawn relay_list content must be null", ErrInvalidEvent)
		}
		return &EntityMeta{Slot: "", Revision: rev, Status: status}, nil
	}

	obj, ok := ev.Content.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: published relay_list content must be a JSON object", ErrInvalidEvent)
	}
	arr, ok := obj["relays"].([]any)
	if !ok || len(arr) > 50 {
		return nil, fmt.Errorf("%w: relay_list content.relays must be an array of 0-50 objects", ErrInvalidEvent)
	}
	for _, item := range arr {
		entry, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: relay_list entry must be an object", ErrInvalidEvent)
		}
		u, ok := entry["url"].(string)
		if !ok {
			return nil, fmt.Errorf("%w: relay_list entry missing url", ErrInvalidEvent)
		}
		trType, ok := entry["transport"].(string)
		if !ok {
			return nil, fmt.Errorf("%w: relay_list entry missing transport", ErrInvalidEvent)
		}
		if err := ValidateRelayTransportURL(trType, u); err != nil {
			return nil, err
		}
		role, ok := entry["role"].(string)
		if !ok || (role != "both" && role != "read" && role != "write") {
			return nil, fmt.Errorf("%w: relay_list entry role must be both, read, or write", ErrInvalidEvent)
		}
	}

	return &EntityMeta{Slot: "", Revision: rev, Status: status}, nil
}

// ValidateDelegation validates a MIP-10 kind 6 delegation grant event.
func ValidateDelegation(ev *Event) (*DelegationMeta, error) {
	if ev.Kind != KindDelegation {
		return nil, fmt.Errorf("%w: expected kind %d", ErrInvalidEvent, KindDelegation)
	}
	if ev.Content != nil {
		return nil, fmt.Errorf("%w: delegation content must be null", ErrInvalidEvent)
	}
	h := ev.Header

	delegate, ok := h["delegate"].(string)
	if !ok || !IsLowerHex(delegate, 64) {
		return nil, fmt.Errorf("%w: header.delegate must be 64 lowercase hex chars", ErrInvalidEvent)
	}
	if delegate == ev.Signer {
		return nil, fmt.Errorf("%w: header.delegate must not equal signer", ErrInvalidEvent)
	}

	kindsRaw, ok := h["allowed_kinds"].([]any)
	if !ok || len(kindsRaw) == 0 || len(kindsRaw) > 32 {
		return nil, fmt.Errorf("%w: header.allowed_kinds must be a non-empty array of 1-32 kinds", ErrInvalidEvent)
	}
	seen := make(map[int64]struct{}, len(kindsRaw))
	allowed := make([]int64, 0, len(kindsRaw))
	for _, item := range kindsRaw {
		k, ok := item.(int64)
		if !ok || k < 0 {
			return nil, fmt.Errorf("%w: allowed_kinds entries must be non-negative safe integers", ErrInvalidEvent)
		}
		if k == KindRelayAnnouncement || k == KindDelegation || k == KindRevocation {
			return nil, fmt.Errorf("%w: delegation of kind %d is forbidden", ErrInvalidEvent, k)
		}
		if _, dup := seen[k]; dup {
			return nil, fmt.Errorf("%w: duplicate kind %d in allowed_kinds", ErrInvalidEvent, k)
		}
		seen[k] = struct{}{}
		allowed = append(allowed, k)
	}

	canWithdraw := true
	if cwRaw, exists := h["can_withdraw"]; exists {
		cw, ok := cwRaw.(bool)
		if !ok {
			return nil, fmt.Errorf("%w: header.can_withdraw must be a boolean", ErrInvalidEvent)
		}
		canWithdraw = cw
	}

	var notBefore, notAfter *int64
	if nbRaw, exists := h["not_before"]; exists {
		nb, ok := nbRaw.(int64)
		if !ok || nb < 0 {
			return nil, fmt.Errorf("%w: header.not_before must be a non-negative safe integer", ErrInvalidEvent)
		}
		notBefore = &nb
	}
	if naRaw, exists := h["not_after"]; exists {
		na, ok := naRaw.(int64)
		if !ok || na < 0 {
			return nil, fmt.Errorf("%w: header.not_after must be a non-negative safe integer", ErrInvalidEvent)
		}
		notAfter = &na
	}
	if notBefore != nil && notAfter != nil && *notBefore > *notAfter {
		return nil, fmt.Errorf("%w: header.not_before must be <= header.not_after", ErrInvalidEvent)
	}

	return &DelegationMeta{
		Delegate:     delegate,
		AllowedKinds: allowed,
		CanWithdraw:  canWithdraw,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}, nil
}

// ValidateRevocation validates a MIP-10 kind 7 revocation event.
func ValidateRevocation(ev *Event) (*RevocationMeta, error) {
	if ev.Kind != KindRevocation {
		return nil, fmt.Errorf("%w: expected kind %d", ErrInvalidEvent, KindRevocation)
	}
	if ev.Content != nil {
		return nil, fmt.Errorf("%w: revocation content must be null", ErrInvalidEvent)
	}
	h := ev.Header

	var revDelID, revDelKey string
	if v, exists := h["revoked_delegation"]; exists {
		s, ok := v.(string)
		if !ok || !IsLowerHex(s, 64) {
			return nil, fmt.Errorf("%w: header.revoked_delegation must be 64 lowercase hex chars", ErrInvalidEvent)
		}
		revDelID = s
	}
	if v, exists := h["revoked_delegate"]; exists {
		s, ok := v.(string)
		if !ok || !IsLowerHex(s, 64) {
			return nil, fmt.Errorf("%w: header.revoked_delegate must be 64 lowercase hex chars", ErrInvalidEvent)
		}
		revDelKey = s
	}
	if revDelID == "" && revDelKey == "" {
		return nil, fmt.Errorf("%w: revocation requires revoked_delegation and/or revoked_delegate", ErrInvalidEvent)
	}

	return &RevocationMeta{
		RevokedDelegation: revDelID,
		RevokedDelegate:   revDelKey,
	}, nil
}

func parseRevisionStatus(h map[string]any) (int64, string, error) {
	rev, ok := h["revision"].(int64)
	if !ok || rev < 1 || rev > MaxSafeInt {
		return 0, "", fmt.Errorf("%w: header.revision must be a positive safe integer", ErrInvalidEvent)
	}
	status, ok := h["status"].(string)
	if !ok || (status != "published" && status != "withdrawn") {
		return 0, "", fmt.Errorf("%w: header.status must be published or withdrawn", ErrInvalidEvent)
	}
	return rev, status, nil
}

func checkOptionalRuneBounds(obj map[string]any, key string, minRunes, maxRunes int) error {
	raw, exists := obj[key]
	if !exists {
		return nil
	}
	s, ok := raw.(string)
	if !ok {
		return fmt.Errorf("%w: %s must be a string", ErrInvalidEvent, key)
	}
	n := utf8.RuneCountInString(s)
	if n < minRunes || n > maxRunes {
		return fmt.Errorf("%w: %s length must be %d-%d chars", ErrInvalidEvent, key, minRunes, maxRunes)
	}
	return nil
}

func validateRelayTransports(raw any, allowEmpty bool) error {
	arr, ok := raw.([]any)
	if !ok || len(arr) > 10 || (!allowEmpty && len(arr) == 0) {
		return fmt.Errorf("%w: header.transports must be an array of 1-10 transport objects", ErrInvalidEvent)
	}
	for _, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: transport entry must be an object", ErrInvalidEvent)
		}
		trType, ok := obj["type"].(string)
		if !ok {
			return fmt.Errorf("%w: transport entry missing type", ErrInvalidEvent)
		}
		u, ok := obj["url"].(string)
		if !ok {
			return fmt.Errorf("%w: transport entry missing url", ErrInvalidEvent)
		}
		if err := ValidateRelayTransportURL(trType, u); err != nil {
			return err
		}
	}
	return nil
}

// ValidateRelayTransportURL validates public relay transport entries for MIP-06
// kinds 4 and 5, strictly forbidding stealth-https secrets and credential URLs.
func ValidateRelayTransportURL(trType, rawURL string) error {
	if len(rawURL) < 1 || len(rawURL) > 512 {
		return fmt.Errorf("%w: transport url length must be 1-512", ErrInvalidEvent)
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: invalid transport url %q", ErrInvalidEvent, rawURL)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: transport url must not contain credentials, query, or fragment", ErrInvalidEvent)
	}
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("%w: transport url must not target private or link-local IP %q", ErrInvalidEvent, host)
		}
	}
	switch trType {
	case "https":
		isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
		if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback) {
			return fmt.Errorf("%w: https transport must use https:// scheme", ErrInvalidEvent)
		}
		if strings.HasSuffix(host, ".onion") {
			return fmt.Errorf("%w: .onion host must use transport type onion", ErrInvalidEvent)
		}
	case "onion":
		if u.Scheme != "http" || !isValidV3OnionHost(host) {
			return fmt.Errorf("%w: onion transport must use http://<56-char-v3>.onion", ErrInvalidEvent)
		}
	default:
		return fmt.Errorf("%w: unsupported public transport type %q (stealth-https forbidden in public lists)", ErrInvalidEvent, trType)
	}
	return nil
}

func isValidV3OnionHost(host string) bool {
	if !strings.HasSuffix(host, ".onion") {
		return false
	}
	label := strings.TrimSuffix(host, ".onion")
	if len(label) != 56 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) {
			return false
		}
	}
	return true
}
