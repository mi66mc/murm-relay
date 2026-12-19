package storage

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/mi66mc/murm-relay/internal/cursor"
	"github.com/mi66mc/murm-relay/internal/protocol"
)

func mustPubEvent(t *testing.T, priv *mldsa65.PrivateKey, pub string, rev int64, status string, createdAt int64, body any) (*protocol.Event, *protocol.PublicationMeta) {
	t.Helper()
	ev, err := protocol.SignEvent(priv, protocol.UnsignedEvent{
		Version:   1,
		CreatedAt: createdAt,
		Kind:      1,
		Header: map[string]any{
			"publication": pub,
			"revision":    rev,
			"status":      status,
		},
		Content: body,
	})
	if err != nil {
		t.Fatal(err)
	}
	pm, err := protocol.ValidatePublication(ev)
	if err != nil {
		t.Fatal(err)
	}
	return ev, pm
}

func TestThreeStateTombstonesAndOrphanReclamation(t *testing.T) {
	now := time.Unix(1710000000, 0)
	st, err := Open(Options{
		Path:                        ":memory:",
		MaxStorageBytes:             10 * 1024 * 1024,
		MaxPublicationStates:        2, // tight budget to test active/protected/orphan rules
		PublicationTombstoneSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	st.SetClock(func() time.Time { return now })

	_, priv, _ := protocol.GenerateKey()
	codec := cursor.NewCodec(st.CursorSecret(), "relay-test")

	retLong := int64(100)
	retShort := int64(30)
	longPol := protocol.KindPolicy{EventBytes: 65536, RetentionSeconds: &retLong, MaxRetentionSeconds: &retLong}
	shortPol := protocol.KindPolicy{EventBytes: 65536, RetentionSeconds: &retShort, MaxRetentionSeconds: &retShort}

	// Admit pub-1 rev 1 (long retention) and rev 2 (short retention).
	ev1, pm1 := mustPubEvent(t, priv, "pub-1", 1, "published", 1710000000, "v1")
	if _, err := st.AdmitEvent(ev1, pm1, longPol); err != nil {
		t.Fatal(err)
	}
	ev2, pm2 := mustPubEvent(t, priv, "pub-1", 2, "published", 1710000001, "v2")
	if _, err := st.AdmitEvent(ev2, pm2, shortPol); err != nil {
		t.Fatal(err)
	}

	// Admit pub-2 (fills slot 2 as Active).
	evP2, pmP2 := mustPubEvent(t, priv, "pub-2", 1, "published", 1710000002, "p2")
	if _, err := st.AdmitEvent(evP2, pmP2, longPol); err != nil {
		t.Fatal(err)
	}

	// Advance to t+40s: pub-1 rev 2 expired, rev 1 still retained -> pub-1 is a PROTECTED tombstone!
	now = now.Add(40 * time.Second)
	if err := st.SweepExpired(); err != nil {
		t.Fatal(err)
	}

	total, active, protected, orphan, err := st.PublicationStateCounts()
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || active != 1 || protected != 1 || orphan != 0 {
		t.Fatalf("expected (2,1,1,0), got (%d,%d,%d,%d)", total, active, protected, orphan)
	}

	// view: current MUST NOT resurrect rev 1 of pub-1!
	qReq := &protocol.QueryRequest{
		Filters: []protocol.Filter{{Kinds: []int64{1}}},
		Limit:   10,
		View:    "current",
	}
	qRes, err := st.QueryEvents(qReq, QueryOptions{
		MaxResponseBytes: 1024 * 1024,
		MaxJSONDepth:     32,
		CursorTTLSeconds: 600,
		FilterHash:       "fh",
	}, codec)
	if err != nil {
		t.Fatal(err)
	}
	if len(qRes.Events) != 1 {
		t.Fatalf("expected only pub-2 in view: current (rev 1 of pub-1 must not resurrect), got %d", len(qRes.Events))
	}

	// Budget is full of 1 Active + 1 Protected -> admitting pub-3 MUST fail with ErrPublicationStateBudgetFull.
	evP3, pmP3 := mustPubEvent(t, priv, "pub-3", 1, "published", 1710000003, "p3")
	if _, err := st.AdmitEvent(evP3, pmP3, longPol); !errors.Is(err, ErrPublicationStateBudgetFull) {
		t.Fatalf("expected ErrPublicationStateBudgetFull, got %v", err)
	}

	// Advance to t+110s: rev 1 of pub-1 AND pub-2 expire -> both become ORPHAN tombstones!
	now = now.Add(70 * time.Second)
	if err := st.SweepExpired(); err != nil {
		t.Fatal(err)
	}
	_, active, protected, orphan, _ = st.PublicationStateCounts()
	if active != 0 || protected != 0 || orphan != 2 {
		t.Fatalf("expected 2 orphan tombstones, got active=%d protected=%d orphan=%d", active, protected, orphan)
	}

	// Admitting pub-3 now MUST succeed by reclaiming an orphan tombstone!
	if _, err := st.AdmitEvent(evP3, pmP3, longPol); err != nil {
		t.Fatalf("expected pub-3 admission after orphan reclamation, got %v", err)
	}
}

func TestWithdrawalSelectionBeforeFilterAndKeysetPagination(t *testing.T) {
	st, err := Open(Options{
		Path:                        ":memory:",
		MaxStorageBytes:             10 * 1024 * 1024,
		MaxPublicationStates:        100,
		PublicationTombstoneSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	_, priv, _ := protocol.GenerateKey()
	codec := cursor.NewCodec(st.CursorSecret(), "relay-test")
	pol := protocol.KindPolicy{EventBytes: 65536}

	// Withdraw pub-w (rev 1 published, rev 2 withdrawn) -> filtering status=published must NOT return rev 1!
	w1, pmW1 := mustPubEvent(t, priv, "pub-w", 1, "published", 1710000000, "old")
	w2, pmW2 := mustPubEvent(t, priv, "pub-w", 2, "withdrawn", 1710000005, nil)
	_, _ = st.AdmitEvent(w1, pmW1, pol)
	_, _ = st.AdmitEvent(w2, pmW2, pol)

	pubOnlyFilter := []protocol.Filter{{
		Kinds:  []int64{1},
		Header: []protocol.HeaderCondition{{Path: "/status", Op: "eq", Value: "published"}},
	}}
	res, err := st.QueryEvents(&protocol.QueryRequest{
		Filters: pubOnlyFilter,
		Limit:   10,
		View:    "current",
	}, QueryOptions{MaxResponseBytes: 1024 * 1024, MaxJSONDepth: 32, CursorTTLSeconds: 600, FilterHash: "pub"}, codec)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("withdrawn publication resurrected under published-only filter: got %d", len(res.Events))
	}

	// Add 25 published works and paginate with varying limits (7 -> 10 -> 20).
	for i := 0; i < 25; i++ {
		ev, pm := mustPubEvent(t, priv, fmt.Sprintf("art-%02d", i), 1, "published", 1710000100+int64(i), "body")
		if _, err := st.AdmitEvent(ev, pm, pol); err != nil {
			t.Fatal(err)
		}
	}

	seen := make(map[string]struct{})
	limits := []int64{7, 10, 20}
	var curPayload *cursor.QueryPayload
	canonF, _ := protocol.CanonicalFiltersJSON(pubOnlyFilter, "current")
	fHash := cursor.FilterHash(canonF)

	for page, lim := range limits {
		resp, err := st.QueryEvents(&protocol.QueryRequest{
			Filters: pubOnlyFilter,
			Limit:   lim,
			View:    "current",
		}, QueryOptions{
			MaxResponseBytes: 1024 * 1024,
			MaxJSONDepth:     32,
			CursorTTLSeconds: 600,
			FilterHash:       fHash,
			CursorPayload:    curPayload,
		}, codec)
		if err != nil {
			t.Fatalf("page %d failed: %v", page, err)
		}
		for _, raw := range resp.Events {
			var obj map[string]any
			_ = json.Unmarshal(raw, &obj)
			id := obj["id"].(string)
			if _, dup := seen[id]; dup {
				t.Fatalf("duplicate event ID across pages: %s", id)
			}
			seen[id] = struct{}{}
		}
		if page < len(limits)-1 {
			if resp.NextCursor == nil {
				t.Fatalf("expected next_cursor on page %d", page)
			}
			curPayload, err = codec.DecodeQuery(*resp.NextCursor, fHash)
			if err != nil {
				t.Fatalf("DecodeQuery failed: %v", err)
			}
		} else if resp.NextCursor != nil {
			t.Fatalf("expected nil next_cursor on final page")
		}
	}
	if len(seen) != 25 {
		t.Fatalf("expected 25 unique events across pages, got %d", len(seen))
	}
}

func TestSyncAdmissionOrderFindsLateOldEvent(t *testing.T) {
	st, err := Open(Options{
		Path:                        ":memory:",
		MaxStorageBytes:             10 * 1024 * 1024,
		MaxPublicationStates:        100,
		PublicationTombstoneSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	_, priv, _ := protocol.GenerateKey()
	codec := cursor.NewCodec(st.CursorSecret(), "relay-test")
	pol := protocol.KindPolicy{EventBytes: 65536}

	newer, pmNew := mustPubEvent(t, priv, "newer", 1, "published", 1720000000, "new")
	_, _ = st.AdmitEvent(newer, pmNew, pol)

	filters := []protocol.Filter{{Kinds: []int64{1}}}
	canonF, _ := protocol.CanonicalFiltersJSON(filters, "")
	fHash := cursor.FilterHash(canonF)

	s1, err := st.SyncEvents(&protocol.SyncRequest{Filters: filters, Limit: 10}, SyncOptions{
		MaxResponseBytes: 1024 * 1024, MaxJSONDepth: 32, CursorTTLSeconds: 600, FilterHash: fHash, StartAfterSeq: 0,
	}, codec)
	if err != nil || len(s1.Events) != 1 || s1.HasMore {
		t.Fatalf("unexpected initial sync: %+v err=%v", s1, err)
	}

	// Now admit an OLDER event (created_at much earlier) AFTER the sync cursor!
	olderLate, pmOld := mustPubEvent(t, priv, "older-late", 1, "published", 1700000000, "old-late")
	_, _ = st.AdmitEvent(olderLate, pmOld, pol)

	cp, err := codec.DecodeSync(s1.Cursor, fHash, st.StoreEpoch())
	if err != nil {
		t.Fatal(err)
	}
	s2, err := st.SyncEvents(&protocol.SyncRequest{Filters: filters, Limit: 10}, SyncOptions{
		MaxResponseBytes: 1024 * 1024, MaxJSONDepth: 32, CursorTTLSeconds: 600, FilterHash: fHash, StartAfterSeq: cp.AdmissionSeq,
	}, codec)
	if err != nil || len(s2.Events) != 1 {
		t.Fatalf("sync missed late old event: %+v err=%v", s2, err)
	}
}

func TestPeerSyncCursorsAndExportBundle(t *testing.T) {
	now := time.Unix(1720000000, 0)
	st, err := Open(Options{
		Path:                        ":memory:",
		MaxStorageBytes:             10 * 1024 * 1024,
		MaxPublicationStates:        100,
		PublicationTombstoneSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	st.SetClock(func() time.Time { return now })

	peer := "http://examplepeer.onion"
	if cur, ok, err := st.GetPeerSyncCursor(peer); err != nil || ok || cur != "" {
		t.Fatalf("expected missing cursor, got cur=%q ok=%v err=%v", cur, ok, err)
	}
	if err := st.UpsertPeerSyncCursor(peer, "tok-1"); err != nil {
		t.Fatalf("upsert 1: %v", err)
	}
	if cur, ok, err := st.GetPeerSyncCursor(peer); err != nil || !ok || cur != "tok-1" {
		t.Fatalf("expected tok-1, got cur=%q ok=%v err=%v", cur, ok, err)
	}
	if err := st.UpsertPeerSyncCursor(peer, "tok-2"); err != nil {
		t.Fatalf("upsert 2: %v", err)
	}
	if cur, ok, err := st.GetPeerSyncCursor(peer); err != nil || !ok || cur != "tok-2" {
		t.Fatalf("expected tok-2, got cur=%q ok=%v err=%v", cur, ok, err)
	}
	if err := st.DeletePeerSyncCursor(peer); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok, err := st.GetPeerSyncCursor(peer); err != nil || ok {
		t.Fatalf("expected deleted cursor, got ok=%v err=%v", ok, err)
	}

	// Test ExportBundle skips expired events and emits valid .murm NDJSON lines.
	_, priv, _ := protocol.GenerateKey()
	retShort := int64(30)
	retLong := int64(600)
	ev1, pm1 := mustPubEvent(t, priv, "expiring", 1, "published", 1720000000, "short")
	ev2, pm2 := mustPubEvent(t, priv, "active", 1, "published", 1720000001, "long")
	_, _ = st.AdmitEvent(ev1, pm1, protocol.KindPolicy{EventBytes: 65536, RetentionSeconds: &retShort, MaxRetentionSeconds: &retShort})
	_, _ = st.AdmitEvent(ev2, pm2, protocol.KindPolicy{EventBytes: 65536, RetentionSeconds: &retLong, MaxRetentionSeconds: &retLong})

	now = now.Add(40 * time.Second)
	var buf bytes.Buffer
	n, err := st.ExportBundle(&buf, 32)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 exported servable event, got %d", n)
	}

	var parsed []*protocol.Event
	res, err := protocol.ReadBundle(&buf, protocol.BundleOptions{MaxJSONDepth: 32}, func(ev *protocol.Event) error {
		parsed = append(parsed, ev)
		return nil
	})
	if err != nil || res.Valid != 1 || len(res.Errors) != 0 || len(parsed) != 1 || parsed[0].ID != ev2.ID {
		t.Fatalf("exported bundle verification failed: res=%+v parsed=%d err=%v", res, len(parsed), err)
	}
}

func TestMultiKindCurrentViewAndRelayAnnouncements(t *testing.T) {
	now := time.Unix(1720000000, 0)
	st, err := Open(Options{
		Path:                        ":memory:",
		MaxStorageBytes:             10 * 1024 * 1024,
		MaxPublicationStates:        100,
		PublicationTombstoneSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	st.SetClock(func() time.Time { return now })

	_, priv, _ := protocol.GenerateKey()
	codec := cursor.NewCodec(st.CursorSecret(), "relay-test")
	pol := protocol.KindPolicy{EventBytes: 65536}

	admitKind := func(u protocol.UnsignedEvent) *protocol.Event {
		t.Helper()
		ev, err := protocol.SignEvent(priv, u)
		if err != nil {
			t.Fatal(err)
		}
		kv, err := protocol.ValidateEventKind(ev)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.AdmitEventValidated(ev, kv, pol); err != nil {
			t.Fatal(err)
		}
		return ev
	}

	// Kind 0: profile rev 1 -> rev 2 update.
	admitKind(protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000000, Kind: protocol.KindProfile,
		Header:  map[string]any{"revision": int64(1), "status": "published"},
		Content: map[string]any{"name": "old-name"},
	})
	p2 := admitKind(protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000001, Kind: protocol.KindProfile,
		Header:  map[string]any{"revision": int64(2), "status": "published"},
		Content: map[string]any{"name": "new-name"},
	})

	qProf, err := st.QueryEvents(&protocol.QueryRequest{
		Filters: []protocol.Filter{{Kinds: []int64{protocol.KindProfile}}},
		Limit:   10,
		View:    "current",
	}, QueryOptions{MaxResponseBytes: 1024 * 1024, MaxJSONDepth: 32, CursorTTLSeconds: 600, FilterHash: "k0"}, codec)
	if err != nil || len(qProf.Events) != 1 || !strings.Contains(string(qProf.Events[0]), p2.ID) {
		t.Fatalf("expected profile rev 2 as current, got %+v err=%v", qProf, err)
	}

	// Kind 2: comment rev 1 -> rev 2 withdrawn, must not resurrect under status=published.
	target := strings.Repeat("b", 64)
	admitKind(protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000002, Kind: protocol.KindComment,
		Header:  map[string]any{"comment": "c-1", "revision": int64(1), "status": "published", "reply_to": target},
		Content: "first draft",
	})
	admitKind(protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000003, Kind: protocol.KindComment,
		Header:  map[string]any{"comment": "c-1", "revision": int64(2), "status": "withdrawn", "reply_to": target},
		Content: nil,
	})
	qCom, err := st.QueryEvents(&protocol.QueryRequest{
		Filters: []protocol.Filter{{
			Kinds:  []int64{protocol.KindComment},
			Header: []protocol.HeaderCondition{{Path: "/reply_to", Op: "eq", Value: target}, {Path: "/status", Op: "eq", Value: "published"}},
		}},
		Limit: 10,
		View:  "current",
	}, QueryOptions{MaxResponseBytes: 1024 * 1024, MaxJSONDepth: 32, CursorTTLSeconds: 600, FilterHash: "k2"}, codec)
	if err != nil || len(qCom.Events) != 0 {
		t.Fatalf("expected withdrawn comment suppressed, got %d err=%v", len(qCom.Events), err)
	}

	// Kind 4: active relay announcement returned by ListActiveRelayAnnouncements until expiry.
	ev4 := admitKind(protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000004, Kind: protocol.KindRelayAnnouncement,
		Header: map[string]any{
			"revision":   int64(1),
			"status":     "published",
			"expires_at": int64(1720000100),
			"transports": []any{map[string]any{"type": "https", "url": "https://relay.example"}},
		},
		Content: map[string]any{"name": "Relay Alpha"},
	})
	relays, err := st.ListActiveRelayAnnouncements(10)
	if err != nil || len(relays) != 1 || !strings.Contains(string(relays[0]), ev4.ID) {
		t.Fatalf("expected 1 active relay announcement, got %d err=%v", len(relays), err)
	}
	// Advance past expires_at -> must disappear from GET /relays.
	now = time.Unix(1720000105, 0)
	relaysAfter, err := st.ListActiveRelayAnnouncements(10)
	if err != nil || len(relaysAfter) != 0 {
		t.Fatalf("expected expired announcement hidden, got %d err=%v", len(relaysAfter), err)
	}
}

func TestMIP10DelegationAndRevocationRecoveryFromMaxSafeInt(t *testing.T) {
	now := time.Unix(1720000000, 0)
	st, err := Open(Options{
		Path:                        ":memory:",
		MaxStorageBytes:             10 * 1024 * 1024,
		MaxPublicationStates:        100,
		PublicationTombstoneSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	st.SetClock(func() time.Time { return now })

	_, masterPriv, _ := protocol.GenerateKey()
	dev1Pub, dev1Priv, _ := protocol.GenerateKey()
	dev2Pub, dev2Priv, _ := protocol.GenerateKey()
	dev3Pub, dev3Priv, _ := protocol.GenerateKey()
	dev1Hex := protocol.SignerFromPublicKey(dev1Pub)
	dev2Hex := protocol.SignerFromPublicKey(dev2Pub)
	dev3Hex := protocol.SignerFromPublicKey(dev3Pub)

	codec := cursor.NewCodec(st.CursorSecret(), "relay-test")
	pol := protocol.KindPolicy{EventBytes: 65536}

	admit := func(priv *mldsa65.PrivateKey, u protocol.UnsignedEvent) *protocol.Event {
		t.Helper()
		ev, err := protocol.SignEvent(priv, u)
		if err != nil {
			t.Fatal(err)
		}
		kv, err := protocol.ValidateEventKind(ev)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.AdmitEventValidated(ev, kv, pol); err != nil {
			t.Fatal(err)
		}
		return ev
	}

	// 1. Master publishes rev 1 of "report-1".
	r1 := admit(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000000, Kind: protocol.KindPublication,
		Header:  map[string]any{"publication": "report-1", "revision": int64(1), "status": "published"},
		Content: "original master text",
	})

	// 2. Master delegates kind 1 to device1 with can_withdraw: false.
	del1 := admit(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000001, Kind: protocol.KindDelegation,
		Header: map[string]any{
			"delegate":      dev1Hex,
			"allowed_kinds": []any{int64(1)},
			"can_withdraw":  false,
		},
		Content: nil,
	})

	// 3. device1 attempts withdrawal despite can_withdraw: false -> explicitly rejected!
	evBadW, _ := protocol.SignEvent(dev1Priv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000002, Kind: protocol.KindPublication,
		Header:  map[string]any{"delegation": del1.ID, "publication": "report-1", "revision": int64(99), "status": "withdrawn"},
		Content: nil,
	})
	kvBadW, _ := protocol.ValidateEventKind(evBadW)
	if _, err := st.AdmitEventValidated(evBadW, kvBadW, pol); !errors.Is(err, ErrUnauthorizedDelegation) {
		t.Fatalf("expected ErrUnauthorizedDelegation for can_withdraw:false, got %v", err)
	}

	// 4. device1 publishes legitimate rev 2 -> wins under master's slot.
	r2 := admit(dev1Priv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000003, Kind: protocol.KindPublication,
		Header:  map[string]any{"delegation": del1.ID, "publication": "report-1", "revision": int64(2), "status": "published"},
		Content: "device1 update",
	})

	// 5. device1 is confiscated and forges MAX_SAFE_INTEGER revision!
	forgedMax := admit(dev1Priv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000004, Kind: protocol.KindPublication,
		Header:  map[string]any{"delegation": del1.ID, "publication": "report-1", "revision": protocol.MaxSafeInt, "status": "published"},
		Content: "forged takeover",
	})
	_ = r2

	// Confirm forgedMax was winning before revocation.
	qBefore, _ := st.QueryEvents(&protocol.QueryRequest{
		Filters: []protocol.Filter{{Kinds: []int64{1}, Header: []protocol.HeaderCondition{{Path: "/publication", Op: "eq", Value: "report-1"}}}},
		Limit:   10,
		View:    "current",
	}, QueryOptions{MaxResponseBytes: 1024 * 1024, MaxJSONDepth: 32, CursorTTLSeconds: 600, FilterHash: "r1"}, codec)
	foundForged := false
	for _, raw := range qBefore.Events {
		if strings.Contains(string(raw), forgedMax.ID) {
			foundForged = true
		}
	}
	if !foundForged {
		t.Fatalf("expected forgedMax active before revocation")
	}

	// 6. Master publishes kind 7 revocation for device1 -> forgedMax AND r2 MUST be stripped immediately,
	// restoring master's r1 as current winner!
	admit(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000005, Kind: protocol.KindRevocation,
		Header:  map[string]any{"revoked_delegation": del1.ID, "revoked_delegate": dev1Hex},
		Content: nil,
	})

	qAfterRev, _ := st.QueryEvents(&protocol.QueryRequest{
		Filters: []protocol.Filter{{Kinds: []int64{1}, Header: []protocol.HeaderCondition{{Path: "/publication", Op: "eq", Value: "report-1"}}}},
		Limit:   10,
		View:    "current",
	}, QueryOptions{MaxResponseBytes: 1024 * 1024, MaxJSONDepth: 32, CursorTTLSeconds: 600, FilterHash: "r1"}, codec)
	foundMasterR1 := false
	for _, raw := range qAfterRev.Events {
		if strings.Contains(string(raw), forgedMax.ID) {
			t.Fatal("revoked device MAX_SAFE_INTEGER revision remained in view: current")
		}
		if strings.Contains(string(raw), r1.ID) {
			foundMasterR1 = true
		}
	}
	if !foundMasterR1 {
		t.Fatalf("expected master's r1 restored after revoking device1")
	}

	// 7. Master delegates to device2, who publishes rev 3 (far below MAX_SAFE_INTEGER) -> cleanly wins!
	del2 := admit(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000006, Kind: protocol.KindDelegation,
		Header:  map[string]any{"delegate": dev2Hex, "allowed_kinds": []any{int64(1)}},
		Content: nil,
	})
	r3 := admit(dev2Priv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000007, Kind: protocol.KindPublication,
		Header:  map[string]any{"delegation": del2.ID, "publication": "report-1", "revision": int64(3), "status": "published"},
		Content: "recovered via device2",
	})
	qRec, _ := st.QueryEvents(&protocol.QueryRequest{
		Filters: []protocol.Filter{{Kinds: []int64{1}, Header: []protocol.HeaderCondition{{Path: "/publication", Op: "eq", Value: "report-1"}}}},
		Limit:   10,
		View:    "current",
	}, QueryOptions{MaxResponseBytes: 1024 * 1024, MaxJSONDepth: 32, CursorTTLSeconds: 600, FilterHash: "r1"}, codec)
	foundR3 := false
	for _, raw := range qRec.Events {
		if strings.Contains(string(raw), r3.ID) {
			foundR3 = true
		}
	}
	if !foundR3 {
		t.Fatalf("expected device2 rev 3 to win after revoking MAX_SAFE_INTEGER device1")
	}

	// 8. Out-of-order revocation: master revokes device3 BEFORE kind 6 arrives -> late kind 6 MUST NOT authorize device3!
	admit(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000008, Kind: protocol.KindRevocation,
		Header:  map[string]any{"revoked_delegate": dev3Hex},
		Content: nil,
	})
	del3 := admit(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000009, Kind: protocol.KindDelegation,
		Header:  map[string]any{"delegate": dev3Hex, "allowed_kinds": []any{int64(1)}},
		Content: nil,
	})
	evDev3, _ := protocol.SignEvent(dev3Priv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000010, Kind: protocol.KindPublication,
		Header:  map[string]any{"delegation": del3.ID, "publication": "report-1", "revision": int64(500), "status": "published"},
		Content: "should not hijack master",
	})
	kvDev3, _ := protocol.ValidateEventKind(evDev3)
	if _, err := st.AdmitEventValidated(evDev3, kvDev3, pol); !errors.Is(err, ErrUnauthorizedDelegation) {
		t.Fatalf("expected ErrUnauthorizedDelegation for out-of-order revoked device3, got %v", err)
	}
}

func TestMIP10RevocationSurvivesOver512FloodedRevisions(t *testing.T) {
	now := time.Unix(1720000000, 0)
	st, err := Open(Options{
		Path:                        ":memory:",
		MaxStorageBytes:             50 * 1024 * 1024,
		MaxPublicationStates:        100,
		PublicationTombstoneSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	st.SetClock(func() time.Time { return now })

	_, masterPriv, _ := protocol.GenerateKey()
	devPub, devPriv, _ := protocol.GenerateKey()
	devHex := protocol.SignerFromPublicKey(devPub)
	codec := cursor.NewCodec(st.CursorSecret(), "relay-test")
	pol := protocol.KindPolicy{EventBytes: 65536}

	admit := func(priv *mldsa65.PrivateKey, u protocol.UnsignedEvent) *protocol.Event {
		ev, err := protocol.SignEvent(priv, u)
		if err != nil {
			t.Fatal(err)
		}
		kv, err := protocol.ValidateEventKind(ev)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.AdmitEventValidated(ev, kv, pol); err != nil {
			t.Fatal(err)
		}
		return ev
	}

	masterRev1 := admit(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000000, Kind: protocol.KindPublication,
		Header:  map[string]any{"publication": "flood-target", "revision": int64(1), "status": "published"},
		Content: "master original",
	})
	del := admit(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720000001, Kind: protocol.KindDelegation,
		Header:  map[string]any{"delegate": devHex, "allowed_kinds": []any{int64(1)}},
		Content: nil,
	})

	// Compromised device floods 520 revisions (> old LIMIT 512) before revocation!
	for r := int64(2); r <= 521; r++ {
		admit(devPriv, protocol.UnsignedEvent{
			Version: 1, CreatedAt: 1720000001 + r, Kind: protocol.KindPublication,
			Header:  map[string]any{"delegation": del.ID, "publication": "flood-target", "revision": r, "status": "published"},
			Content: fmt.Sprintf("spam %d", r),
		})
	}

	// Revoke device -> SQL NOT EXISTS must skip all 520 revoked rows and restore masterRev1!
	admit(masterPriv, protocol.UnsignedEvent{
		Version: 1, CreatedAt: 1720001000, Kind: protocol.KindRevocation,
		Header:  map[string]any{"revoked_delegate": devHex},
		Content: nil,
	})

	qRes, err := st.QueryEvents(&protocol.QueryRequest{
		Filters: []protocol.Filter{{Kinds: []int64{1}, Header: []protocol.HeaderCondition{{Path: "/publication", Op: "eq", Value: "flood-target"}}}},
		Limit:   10,
		View:    "current",
	}, QueryOptions{MaxResponseBytes: 1024 * 1024, MaxJSONDepth: 32, CursorTTLSeconds: 600, FilterHash: "flood"}, codec)
	if err != nil {
		t.Fatal(err)
	}
	if len(qRes.Events) != 1 || !strings.Contains(string(qRes.Events[0]), masterRev1.ID) {
		t.Fatalf("expected masterRev1 restored after revoking 520 flooded revisions, got %d events", len(qRes.Events))
	}
}

func TestOpenRejectsLegacyPreMLDSA65Database(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Simulate an existing pre-ML-DSA-65 SQLite database with stored events and no protocol_crypto meta row.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(schemaSQL); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`
		INSERT INTO events (id, signer, logical_author, kind, created_at, admitted_at, raw_json, size_bytes)
		VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
		        'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
		        'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
		        1, 1710000000, 1710000000, '{"version":1}', 13)
	`); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	_ = rawDB.Close()

	if _, err := Open(Options{
		Path:                        dbPath,
		MaxStorageBytes:             10 * 1024 * 1024,
		MaxPublicationStates:        100,
		PublicationTombstoneSeconds: 300,
	}); !errors.Is(err, ErrLegacyDatabase) {
		t.Fatalf("expected ErrLegacyDatabase when opening pre-ML-DSA-65 DB, got %v", err)
	}

	// Fresh DB must initialize protocol_crypto="ml-dsa-65" and reopen cleanly with events.
	freshPath := filepath.Join(t.TempDir(), "fresh.db")
	st, err := Open(Options{
		Path:                        freshPath,
		MaxStorageBytes:             10 * 1024 * 1024,
		MaxPublicationStates:        100,
		PublicationTombstoneSeconds: 300,
	})
	if err != nil {
		t.Fatalf("fresh Open failed: %v", err)
	}
	_, priv, _ := protocol.GenerateKey()
	ev, pm := mustPubEvent(t, priv, "pq-doc", 1, "published", 1710000000, "hello pq")
	if _, err := st.AdmitEvent(ev, pm, protocol.KindPolicy{EventBytes: 65536}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	reopened, err := Open(Options{
		Path:                        freshPath,
		MaxStorageBytes:             10 * 1024 * 1024,
		MaxPublicationStates:        100,
		PublicationTombstoneSeconds: 300,
	})
	if err != nil {
		t.Fatalf("reopen ML-DSA-65 DB failed: %v", err)
	}
	_ = reopened.Close()
}
