package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrInvalidRequest = errors.New("invalid request")
)

// InfoResponse matches MIP-03 GET /info.
type InfoResponse struct {
	Protocol           string                   `json:"protocol"`
	Versions           []int64                  `json:"versions"`
	Profiles           []string                 `json:"profiles"`
	RelayPubkey        string                   `json:"relay_pubkey,omitempty"`
	AcceptedKinds      []int64                  `json:"accepted_kinds"`
	ValidatedKinds     []int64                  `json:"validated_kinds"`
	AcceptUnknownKinds bool                     `json:"accept_unknown_kinds"`
	Features           Features                 `json:"features"`
	Limits             Limits                   `json:"limits"`
	KindPolicies       KindPolicies             `json:"kind_policies"`
	RateLimits         []RateLimitRule          `json:"rate_limits"`
	Pow                PowPolicy                `json:"pow"`
	Policies           Policies                 `json:"policies"`
	Propagation        PropagationPolicy        `json:"propagation"`
	HeaderFilters      []HeaderFilterCapability `json:"header_filters"`
}

type Features struct {
	Sync               bool    `json:"sync"`
	CurrentKinds       []int64 `json:"current_kinds"`
	RelayAnnouncements bool    `json:"relay_announcements"`
	Delegation         bool    `json:"delegation,omitempty"`
	Lookup             bool    `json:"lookup"`
}

// RelaysResponse matches MIP-06 GET /relays.
type RelaysResponse struct {
	Relays []json.RawMessage `json:"relays"`
}

type Limits struct {
	EventBytes                  int64 `json:"event_bytes"`
	RequestBytes                int64 `json:"request_bytes"`
	JSONDepth                   int64 `json:"json_depth"`
	QueryBytes                  int64 `json:"query_bytes"`
	QueryResults                int64 `json:"query_results"`
	ResponseBytes               int64 `json:"response_bytes"`
	Filters                     int64 `json:"filters"`
	HeaderConditions            int64 `json:"header_conditions"`
	FilterValues                int64 `json:"filter_values"`
	CursorBytes                 int64 `json:"cursor_bytes"`
	QueryCursorSeconds          int64 `json:"query_cursor_seconds"`
	SyncCursorSeconds           int64 `json:"sync_cursor_seconds"`
	PublicationStates           int64 `json:"publication_states"`
	PublicationTombstoneSeconds int64 `json:"publication_tombstone_seconds"`
	FutureSkewSeconds           int64 `json:"future_skew_seconds"`
}

type KindPolicies struct {
	Default   KindPolicy           `json:"default"`
	Overrides []KindPolicyOverride `json:"overrides"`
}

type KindPolicy struct {
	EventBytes          int64  `json:"event_bytes"`
	RetentionSeconds    *int64 `json:"retention_seconds"`
	MaxRetentionSeconds *int64 `json:"max_retention_seconds"`
}

type KindPolicyOverride struct {
	Kind                int64  `json:"kind"`
	EventBytes          *int64 `json:"event_bytes,omitempty"`
	RetentionSeconds    *int64 `json:"retention_seconds,omitempty"`
	MaxRetentionSeconds *int64 `json:"max_retention_seconds,omitempty"`
	HasRetention        bool   `json:"-"`
	HasMaxRetention     bool   `json:"-"`
}

// UnmarshalJSON tracks explicit presence of retention_seconds and max_retention_seconds
// so an explicit JSON null correctly overrides a non-null default with infinite retention.
func (o *KindPolicyOverride) UnmarshalJSON(data []byte) error {
	type alias KindPolicyOverride
	var dec alias
	if err := json.Unmarshal(data, &dec); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*o = KindPolicyOverride(dec)
	_, o.HasRetention = raw["retention_seconds"]
	_, o.HasMaxRetention = raw["max_retention_seconds"]
	return nil
}

type RateLimitRule struct {
	Operation     string `json:"operation"`
	Scope         string `json:"scope"`
	Requests      int64  `json:"requests"`
	WindowSeconds int64  `json:"window_seconds"`
}

type PowPolicy struct {
	DefaultMinBits  int64 `json:"default_min_bits"`
	MaxRequiredBits int64 `json:"max_required_bits"`
}

type Policies struct {
	EarlyRemoval []string `json:"early_removal"`
	Description  string   `json:"description"`
}

type PropagationPolicy struct {
	Enabled       bool  `json:"enabled"`
	MaxPeers      int64 `json:"max_peers"`
	MaxAttempts   int64 `json:"max_attempts"`
	MaxAgeSeconds int64 `json:"max_age_seconds"`
	QueueEvents   int64 `json:"queue_events"`
	SeenSeconds   int64 `json:"seen_seconds"`
}

type HeaderFilterCapability struct {
	Kind int64    `json:"kind"`
	Path string   `json:"path"`
	Ops  []string `json:"ops"`
}

type PublishResponse struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	RetainUntil *int64 `json:"retain_until"`
}

type HeaderCondition struct {
	Path  string `json:"path"`
	Op    string `json:"op"`
	Value any    `json:"value"`
}

type Filter struct {
	Kinds   []int64           `json:"kinds,omitempty"`
	Signers []string          `json:"signers,omitempty"`
	Since   *int64            `json:"since,omitempty"`
	Until   *int64            `json:"until,omitempty"`
	Header  []HeaderCondition `json:"header,omitempty"`
}

type QueryRequest struct {
	Filters []Filter
	Limit   int64
	Cursor  *string
	View    string // "" (raw) or "current"
}

type QueryResponse struct {
	Events     []json.RawMessage `json:"events"`
	NextCursor *string           `json:"next_cursor"`
}

type SyncRequest struct {
	Filters []Filter
	Cursor  *string
	Limit   int64
}

type SyncResponse struct {
	Events  []json.RawMessage `json:"events"`
	Cursor  string            `json:"cursor"`
	HasMore bool              `json:"has_more"`
}

// ProblemDetails follows RFC 9457 and MIP-03.
type ProblemDetails struct {
	Type               string `json:"type"`
	Title              string `json:"title"`
	Status             int    `json:"status"`
	Code               string `json:"code"`
	Detail             string `json:"detail,omitempty"`
	Pointer            string `json:"pointer,omitempty"`
	RequiredBits       *int   `json:"required_bits,omitempty"`
	Challenge          string `json:"challenge,omitempty"`
	ChallengeExpiresAt *int64 `json:"challenge_expires_at,omitempty"`
}

// ParseQueryRequest strictly parses a closed MIP-03 POST /events/query body.
func ParseQueryRequest(raw []byte, maxDepth int) (*QueryRequest, string, error) {
	val, err := ParseStrictJSON(raw, maxDepth)
	if err != nil {
		return nil, "", err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, "", fmt.Errorf("%w: body must be an object", ErrInvalidRequest)
	}
	for k := range obj {
		switch k {
		case "filters", "limit", "cursor", "view":
		default:
			return nil, "/" + escapeJSONPointer(k), fmt.Errorf("%w: unknown field %q", ErrInvalidRequest, k)
		}
	}

	filtersRaw, exists := obj["filters"]
	if !exists {
		return nil, "/filters", fmt.Errorf("%w: missing filters", ErrInvalidRequest)
	}
	filters, ptr, err := parseFilters(filtersRaw)
	if err != nil {
		return nil, ptr, err
	}

	limitRaw, exists := obj["limit"]
	if !exists {
		return nil, "/limit", fmt.Errorf("%w: missing limit", ErrInvalidRequest)
	}
	limit, ok := limitRaw.(int64)
	if !ok || limit < 1 {
		return nil, "/limit", fmt.Errorf("%w: limit must be a positive integer", ErrInvalidRequest)
	}

	var cursor *string
	if cRaw, exists := obj["cursor"]; exists && cRaw != nil {
		cs, ok := cRaw.(string)
		if !ok || cs == "" {
			return nil, "/cursor", fmt.Errorf("%w: cursor must be a non-empty string or null", ErrInvalidRequest)
		}
		cursor = &cs
	}

	view := ""
	if vRaw, exists := obj["view"]; exists {
		vs, ok := vRaw.(string)
		if !ok || vs != "current" {
			return nil, "/view", fmt.Errorf("%w: view must be \"current\" when present", ErrInvalidRequest)
		}
		view = vs
	}

	return &QueryRequest{
		Filters: filters,
		Limit:   limit,
		Cursor:  cursor,
		View:    view,
	}, "", nil
}

// ParseSyncRequest strictly parses a closed MIP-03 POST /events/sync body.
func ParseSyncRequest(raw []byte, maxDepth int) (*SyncRequest, string, error) {
	val, err := ParseStrictJSON(raw, maxDepth)
	if err != nil {
		return nil, "", err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, "", fmt.Errorf("%w: body must be an object", ErrInvalidRequest)
	}
	for k := range obj {
		switch k {
		case "filters", "cursor", "limit":
		default:
			return nil, "/" + escapeJSONPointer(k), fmt.Errorf("%w: unknown field %q", ErrInvalidRequest, k)
		}
	}

	filtersRaw, exists := obj["filters"]
	if !exists {
		return nil, "/filters", fmt.Errorf("%w: missing filters", ErrInvalidRequest)
	}
	filters, ptr, err := parseFilters(filtersRaw)
	if err != nil {
		return nil, ptr, err
	}

	cRaw, exists := obj["cursor"]
	if !exists {
		return nil, "/cursor", fmt.Errorf("%w: missing cursor (use null to start)", ErrInvalidRequest)
	}
	var cursor *string
	if cRaw != nil {
		cs, ok := cRaw.(string)
		if !ok || cs == "" {
			return nil, "/cursor", fmt.Errorf("%w: cursor must be a non-empty string or null", ErrInvalidRequest)
		}
		cursor = &cs
	}

	limitRaw, exists := obj["limit"]
	if !exists {
		return nil, "/limit", fmt.Errorf("%w: missing limit", ErrInvalidRequest)
	}
	limit, ok := limitRaw.(int64)
	if !ok || limit < 1 {
		return nil, "/limit", fmt.Errorf("%w: limit must be a positive integer", ErrInvalidRequest)
	}

	return &SyncRequest{
		Filters: filters,
		Cursor:  cursor,
		Limit:   limit,
	}, "", nil
}

func parseFilters(raw any) ([]Filter, string, error) {
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return nil, "/filters", fmt.Errorf("%w: filters must be a non-empty array", ErrInvalidRequest)
	}
	out := make([]Filter, 0, len(arr))
	for i, item := range arr {
		base := fmt.Sprintf("/filters/%d", i)
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, base, fmt.Errorf("%w: filter must be an object", ErrInvalidRequest)
		}
		for k := range obj {
			switch k {
			case "kinds", "signers", "since", "until", "header":
			default:
				return nil, base + "/" + escapeJSONPointer(k), fmt.Errorf("%w: unknown filter member %q", ErrInvalidRequest, k)
			}
		}

		var f Filter
		if kr, exists := obj["kinds"]; exists {
			karr, ok := kr.([]any)
			if !ok || len(karr) == 0 {
				return nil, base + "/kinds", fmt.Errorf("%w: kinds must be a non-empty array", ErrInvalidRequest)
			}
			f.Kinds = make([]int64, 0, len(karr))
			for j, v := range karr {
				n, ok := v.(int64)
				if !ok || n < 0 {
					return nil, fmt.Sprintf("%s/kinds/%d", base, j), fmt.Errorf("%w: kind must be a non-negative safe integer", ErrInvalidRequest)
				}
				f.Kinds = append(f.Kinds, n)
			}
		}
		if sr, exists := obj["signers"]; exists {
			sarr, ok := sr.([]any)
			if !ok || len(sarr) == 0 {
				return nil, base + "/signers", fmt.Errorf("%w: signers must be a non-empty array", ErrInvalidRequest)
			}
			f.Signers = make([]string, 0, len(sarr))
			for j, v := range sarr {
				s, ok := v.(string)
				if !ok || !IsLowerHex(s, 64) {
					return nil, fmt.Sprintf("%s/signers/%d", base, j), fmt.Errorf("%w: signer must be 64 lowercase hex chars", ErrInvalidRequest)
				}
				f.Signers = append(f.Signers, s)
			}
		}
		if sr, exists := obj["since"]; exists {
			n, ok := sr.(int64)
			if !ok || n < 0 {
				return nil, base + "/since", fmt.Errorf("%w: since must be a non-negative integer", ErrInvalidRequest)
			}
			f.Since = &n
		}
		if ur, exists := obj["until"]; exists {
			n, ok := ur.(int64)
			if !ok || n < 0 {
				return nil, base + "/until", fmt.Errorf("%w: until must be a non-negative integer", ErrInvalidRequest)
			}
			f.Until = &n
		}
		if f.Since != nil && f.Until != nil && *f.Since >= *f.Until {
			return nil, base + "/since", fmt.Errorf("%w: since must be strictly less than until", ErrInvalidRequest)
		}
		if hr, exists := obj["header"]; exists {
			harr, ok := hr.([]any)
			if !ok || len(harr) == 0 {
				return nil, base + "/header", fmt.Errorf("%w: header must be a non-empty array", ErrInvalidRequest)
			}
			f.Header = make([]HeaderCondition, 0, len(harr))
			for j, condRaw := range harr {
				cBase := fmt.Sprintf("%s/header/%d", base, j)
				cObj, ok := condRaw.(map[string]any)
				if !ok {
					return nil, cBase, fmt.Errorf("%w: header condition must be an object", ErrInvalidRequest)
				}
				for k := range cObj {
					switch k {
					case "path", "op", "value":
					default:
						return nil, cBase + "/" + escapeJSONPointer(k), fmt.Errorf("%w: unknown condition member %q", ErrInvalidRequest, k)
					}
				}
				pathStr, ok := cObj["path"].(string)
				if !ok || !strings.HasPrefix(pathStr, "/") {
					return nil, cBase + "/path", fmt.Errorf("%w: path must be a non-empty JSON Pointer starting with '/'", ErrInvalidRequest)
				}
				opStr, ok := cObj["op"].(string)
				if !ok || (opStr != "eq" && opStr != "contains") {
					return nil, cBase + "/op", fmt.Errorf("%w: op must be \"eq\" or \"contains\"", ErrInvalidRequest)
				}
				val, hasVal := cObj["value"]
				if !hasVal {
					return nil, cBase + "/value", fmt.Errorf("%w: missing condition value", ErrInvalidRequest)
				}
				f.Header = append(f.Header, HeaderCondition{
					Path:  pathStr,
					Op:    opStr,
					Value: val,
				})
			}
		}

		out = append(out, f)
	}
	return out, "", nil
}

// CanonicalFiltersJSON produces a deterministic JCS string for cursor binding.
func CanonicalFiltersJSON(filters []Filter, view string) ([]byte, error) {
	fSlice := make([]any, 0, len(filters))
	for _, f := range filters {
		m := map[string]any{}
		if len(f.Kinds) > 0 {
			ks := make([]any, len(f.Kinds))
			for i, k := range f.Kinds {
				ks[i] = k
			}
			m["kinds"] = ks
		}
		if len(f.Signers) > 0 {
			ss := make([]any, len(f.Signers))
			for i, s := range f.Signers {
				ss[i] = s
			}
			m["signers"] = ss
		}
		if f.Since != nil {
			m["since"] = *f.Since
		}
		if f.Until != nil {
			m["until"] = *f.Until
		}
		if len(f.Header) > 0 {
			hs := make([]any, len(f.Header))
			for i, c := range f.Header {
				hs[i] = map[string]any{
					"path":  c.Path,
					"op":    c.Op,
					"value": c.Value,
				}
			}
			m["header"] = hs
		}
		fSlice = append(fSlice, m)
	}
	root := map[string]any{
		"filters": fSlice,
	}
	if view != "" {
		root["view"] = view
	}
	return MarshalJCS(root)
}

// EvalHeaderPointer resolves an RFC 6901 JSON Pointer relative to header.
func EvalHeaderPointer(header map[string]any, pointer string) (any, bool) {
	if pointer == "" {
		return header, true
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil, false
	}
	tokens := strings.Split(pointer[1:], "/")
	var cur any = header
	for _, tok := range tokens {
		tok = strings.ReplaceAll(tok, "~1", "/")
		tok = strings.ReplaceAll(tok, "~0", "~")
		switch node := cur.(type) {
		case map[string]any:
			v, exists := node[tok]
			if !exists {
				return nil, false
			}
			cur = v
		case []any:
			idx, err := parseArrayIndex(tok)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			cur = node[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

// MatchFilters checks if a verified Event satisfies any filter in filters (OR of ANDs).
func MatchFilters(ev *Event, filters []Filter) bool {
	for _, f := range filters {
		if matchSingleFilter(ev, f) {
			return true
		}
	}
	return false
}

func matchSingleFilter(ev *Event, f Filter) bool {
	if len(f.Kinds) > 0 {
		found := false
		for _, k := range f.Kinds {
			if ev.Kind == k {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(f.Signers) > 0 {
		found := false
		for _, s := range f.Signers {
			if ev.Signer == s {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.Since != nil && ev.CreatedAt < *f.Since {
		return false
	}
	if f.Until != nil && ev.CreatedAt >= *f.Until {
		return false
	}
	for _, cond := range f.Header {
		val, exists := EvalHeaderPointer(ev.Header, cond.Path)
		if !exists {
			return false
		}
		switch cond.Op {
		case "eq":
			if !jsonEqual(val, cond.Value) {
				return false
			}
		case "contains":
			arr, ok := val.([]any)
			if !ok {
				return false
			}
			matched := false
			for _, elem := range arr {
				if jsonEqual(elem, cond.Value) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func jsonEqual(a, b any) bool {
	ja, errA := MarshalJCS(a)
	jb, errB := MarshalJCS(b)
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(ja, jb)
}

func escapeJSONPointer(s string) string {
	s = strings.ReplaceAll(s, "~", "~0")
	return strings.ReplaceAll(s, "/", "~1")
}

func parseArrayIndex(tok string) (int, error) {
	if tok == "0" {
		return 0, nil
	}
	if len(tok) == 0 || tok[0] < '1' || tok[0] > '9' {
		return -1, errors.New("invalid array index")
	}
	idx := 0
	for i := 0; i < len(tok); i++ {
		if tok[i] < '0' || tok[i] > '9' {
			return -1, errors.New("invalid array index")
		}
		idx = idx*10 + int(tok[i]-'0')
	}
	return idx, nil
}
