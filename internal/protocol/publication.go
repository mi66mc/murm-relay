package protocol

import (
	"fmt"
	"unicode/utf8"
)

const KindPublication int64 = 1

// PublicationMeta holds validated MIP-04 fields extracted from a kind 1 event.
type PublicationMeta struct {
	Publication string
	Revision    int64
	Status      string
}

// ValidatePublication validates a kind 1 event according to MIP-04.
func ValidatePublication(ev *Event) (*PublicationMeta, error) {
	if ev.Kind != KindPublication {
		return nil, fmt.Errorf("%w: expected kind %d", ErrInvalidEvent, KindPublication)
	}
	h := ev.Header

	pub, ok := h["publication"].(string)
	if !ok || !isValidPublicationID(pub) {
		return nil, fmt.Errorf("%w: header.publication invalid", ErrInvalidEvent)
	}

	rev, ok := h["revision"].(int64)
	if !ok || rev < 1 || rev > MaxSafeInt {
		return nil, fmt.Errorf("%w: header.revision must be a positive safe integer", ErrInvalidEvent)
	}

	status, ok := h["status"].(string)
	if !ok || (status != "published" && status != "withdrawn") {
		return nil, fmt.Errorf("%w: header.status must be published or withdrawn", ErrInvalidEvent)
	}

	switch status {
	case "published":
		if _, ok := ev.Content.(string); !ok {
			return nil, fmt.Errorf("%w: published content must be a JSON string", ErrInvalidEvent)
		}
	case "withdrawn":
		if ev.Content != nil {
			return nil, fmt.Errorf("%w: withdrawn content must be null", ErrInvalidEvent)
		}
	}

	if titleRaw, exists := h["title"]; exists {
		s, ok := titleRaw.(string)
		if !ok || utf8.RuneCountInString(s) > 200 {
			return nil, fmt.Errorf("%w: header.title must be a string of at most 200 chars", ErrInvalidEvent)
		}
	}
	if summaryRaw, exists := h["summary"]; exists {
		s, ok := summaryRaw.(string)
		if !ok || utf8.RuneCountInString(s) > 1000 {
			return nil, fmt.Errorf("%w: header.summary must be a string of at most 1000 chars", ErrInvalidEvent)
		}
	}
	if topicsRaw, exists := h["topics"]; exists {
		arr, ok := topicsRaw.([]any)
		if !ok || len(arr) > 20 {
			return nil, fmt.Errorf("%w: header.topics must be an array of 0-20 strings", ErrInvalidEvent)
		}
		seen := make(map[string]struct{}, len(arr))
		for _, item := range arr {
			s, ok := item.(string)
			n := utf8.RuneCountInString(s)
			if !ok || n < 1 || n > 64 {
				return nil, fmt.Errorf("%w: topic must be a string of 1-64 chars", ErrInvalidEvent)
			}
			if _, dup := seen[s]; dup {
				return nil, fmt.Errorf("%w: duplicate topic %q", ErrInvalidEvent, s)
			}
			seen[s] = struct{}{}
		}
	}
	if langRaw, exists := h["language"]; exists {
		s, ok := langRaw.(string)
		n := utf8.RuneCountInString(s)
		if !ok || n < 1 || n > 64 {
			return nil, fmt.Errorf("%w: header.language must be a non-empty string of at most 64 chars", ErrInvalidEvent)
		}
	}
	if refsRaw, exists := h["references"]; exists {
		if err := validateReferences(refsRaw); err != nil {
			return nil, err
		}
	}

	return &PublicationMeta{
		Publication: pub,
		Revision:    rev,
		Status:      status,
	}, nil
}

func validateReferences(raw any) error {
	arr, ok := raw.([]any)
	if !ok || len(arr) > 200 {
		return fmt.Errorf("%w: header.references must be an array of 0-200 objects", ErrInvalidEvent)
	}
	seenIDs := make(map[string]struct{}, len(arr))
	for _, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: reference entry must be an object", ErrInvalidEvent)
		}
		id, ok := obj["id"].(string)
		if !ok || !isValidReferenceID(id) {
			return fmt.Errorf("%w: reference id invalid", ErrInvalidEvent)
		}
		if _, dup := seenIDs[id]; dup {
			return fmt.Errorf("%w: duplicate reference id %q", ErrInvalidEvent, id)
		}
		seenIDs[id] = struct{}{}

		title, ok := obj["title"].(string)
		tn := utf8.RuneCountInString(title)
		if !ok || tn < 1 || tn > 300 {
			return fmt.Errorf("%w: reference title must be 1-300 chars", ErrInvalidEvent)
		}

		if authorsRaw, exists := obj["authors"]; exists {
			authors, ok := authorsRaw.([]any)
			if !ok || len(authors) > 50 {
				return fmt.Errorf("%w: reference authors must be 0-50 strings", ErrInvalidEvent)
			}
			for _, a := range authors {
				as, ok := a.(string)
				an := utf8.RuneCountInString(as)
				if !ok || an < 1 || an > 128 {
					return fmt.Errorf("%w: reference author must be 1-128 chars", ErrInvalidEvent)
				}
			}
		}
		if pubRaw, exists := obj["published"]; exists {
			ps, ok := pubRaw.(string)
			pn := utf8.RuneCountInString(ps)
			if !ok || pn < 1 || pn > 64 {
				return fmt.Errorf("%w: reference published must be 1-64 chars", ErrInvalidEvent)
			}
		}
		if urlRaw, exists := obj["url"]; exists {
			us, ok := urlRaw.(string)
			un := utf8.RuneCountInString(us)
			if !ok || un < 1 || un > 2048 {
				return fmt.Errorf("%w: reference url must be 1-2048 chars", ErrInvalidEvent)
			}
		}
		if noteRaw, exists := obj["note"]; exists {
			ns, ok := noteRaw.(string)
			nn := utf8.RuneCountInString(ns)
			if !ok || nn < 1 || nn > 500 {
				return fmt.Errorf("%w: reference note must be 1-500 chars", ErrInvalidEvent)
			}
		}
		// Unknown optional members inside PublicationReference are explicitly allowed by MIP-04.
	}
	return nil
}

// ComparePublicationPreference compares two revisions of the same logical
// publication per MIP-04: greatest revision wins, then greatest lowercase hex ID.
// Returns > 0 if A is preferred over B, < 0 if B is preferred over A, 0 if identical.
func ComparePublicationPreference(revA int64, idA string, revB int64, idB string) int {
	if revA > revB {
		return 1
	}
	if revA < revB {
		return -1
	}
	if idA > idB {
		return 1
	}
	if idA < idB {
		return -1
	}
	return 0
}

func isValidPublicationID(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	if !isASCIIAlphaNum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(isASCIIAlphaNum(c) || c == '.' || c == '_' || c == '~' || c == '-') {
			return false
		}
	}
	return true
}

func isValidReferenceID(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	if !isASCIIAlphaNum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(isASCIIAlphaNum(c) || c == '.' || c == '_' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}
