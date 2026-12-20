#include "api_internal.h"
#include "../proto/capsule.h"

#include <string.h>

/*
 * The public session/stream API: a thin adapter over the engine.
 *
 * Two allocations per session, both at create: this struct (embedding
 * the stream-handle pool) and the engine's wtq_conn. Data paths
 * allocate nothing.
 *
 * Handle lifetime is refcounted. The session starts at 1 (creator's
 * ref); every live stream slot holds one session ref so a retained
 * stream can never dangle. Stream slots start at 1 (the library's ref,
 * dropped after on_stream_closed returns); slots recycle at refcount
 * 0. Frees are deferred while any callback (or public entry point) is
 * on the stack, so releasing from inside callbacks is always legal.
 *
 * The adapter mirrors each stream's per-direction state (send/recv
 * open) from the same events the engine acts on, and NEVER touches the
 * engine estream after the handle's terminal — the engine may have
 * released or re-used its slot by then.
 */

#define WTQ_API_LEGACY_STREAMS 16
#define WTQ_API_MAX_PATHS 4

_Static_assert(offsetof(wtq_stream_budget_t, capacity_bytes) == 32,
               "stream budget v1 capacity offset");
_Static_assert(offsetof(wtq_stream_budget_t, peer_uni_resident) == 40,
               "stream budget v1 gauges offset");
_Static_assert(offsetof(wtq_stream_budget_t, local_open_blocked) == 88,
               "stream budget v1 counters offset");
_Static_assert(offsetof(wtq_stream_budget_t, admission_resume_failures) +
               sizeof(uint64_t) == WTQ_STREAM_BUDGET_V1_SIZE,
               "stream budget v1 floor");
_Static_assert(sizeof(wtq_stream_budget_t) == WTQ_STREAM_BUDGET_V1_SIZE,
               "stream budget v1 layout");

struct wtq_stream {
    uint32_t refs;      /* total slot occupancy; 0 = slot free. Sum of
                           the library baseline, transient internal
                           holds, and app_refs. */
    uint32_t app_refs;  /* app-owned refs (wtq_stream_add_ref); each
                           also pins the session. Only these gate public
                           release — the baseline and internal holds are
                           not the app's to drop. */
    bool alive;         /* pre-terminal: engine linkage valid */
    bool send_open;
    bool send_commit;
    bool fin_pending;
    bool recv_open;
    bool bidi;
    bool local;
    uint64_t id;
    wtq_estream_t *es;  /* NULL once terminal */
    wtq_session_t *session;
    wtq_dstream_t *credit_stream;
    void *user;
};

struct wtq_session {
    uint32_t refs;
    uint32_t stream_capacity;
    size_t allocation_size;
    bool budgeted;
    bool budget_frozen;
    wtq_stream_budget_t budget;
    const wtq_stream_budget_t *native_budget;
    wtq_alloc_t alloc;
    wtq_conn_t *conn;
    wtq_perspective_t perspective;
    size_t receive_quantum;
    wtq_receive_pause_mode_t receive_mode;
    wtq_driver_t *admission_driver;
    wtq_api_admission_ops_t admission_ops;
    bool admission_running;
    wtq_session_events_t ev; /* normalized (size-checked) copy */
    void *user;

    int cb_depth;            /* public entries + event adapters */
    bool terminal_fired;     /* exactly-one terminal event guard */
    bool established_seen;
    bool failed;             /* terminal without establishment */
    wtq_local_flush_mode_t local_flush_mode;
    wtq_result_t (*local_flush_probe)(const void *ctx);
    const void *local_flush_ctx;
    bool local_flush_failed;
    wtq_send_commit_mode_t send_commit_mode;
    uint32_t abort_observability; /* fixed at creation from the driver */
    unsigned commit_depth;
    bool closed_deferred;
    uint32_t deferred_close_code;
    bool deferred_close_clean;
    size_t deferred_reason_len;
    uint8_t deferred_reason[WTQ_CAPSULE_MAX_REASON];
    /* The negotiated wire profile, published by adapt_established BEFORE
     * the application's on_established runs, so the public query is already
     * answerable inside that callback. profile_available is the only
     * authority: the selected value is never inferred from the enum,
     * because the current profile is numeric zero. Immutable once set, and
     * still readable on a retained terminal handle. */
    bool profile_available;
    wtq_webtransport_profile_t profile;

    struct wtq_stream streams[];
};

static void stream_budget_snapshot(const wtq_session_t *s, wtq_stream_budget_t *out)
{
    *out = s->budget;
    if (s->budget_frozen) return;
    if (s->native_budget) {
        *out = *s->native_budget;
        out->local_open_blocked = s->budget.local_open_blocked;
    }
    wtq_conn_stream_budget_v2(s->conn, out);
    out->api_retained_terminal = 0;
    for (uint32_t i = 0; i < s->stream_capacity; ++i)
        if (s->streams[i].refs && !s->streams[i].alive)
            ++out->api_retained_terminal;
}

static void stream_budget_freeze(wtq_session_t *s)
{
    if (!s->budgeted || s->budget_frozen) return;
    wtq_stream_budget_t snapshot;
    stream_budget_snapshot(s, &snapshot);
    s->budget = snapshot;
    s->budget_frozen = true;
    s->native_budget = NULL;
}

/* --- config helpers ------------------------------------------------------ */

typedef struct wtq_session_events_v1 {
    uint32_t struct_size;
    void (*on_established)(wtq_session_t *, wtq_str_t, void *);
    void (*on_refused)(wtq_session_t *, uint16_t, void *);
    void (*on_failed)(wtq_session_t *, wtq_connect_failure_t, void *);
    void (*on_draining)(wtq_session_t *, void *);
    void (*on_closed)(wtq_session_t *, uint32_t, const uint8_t *, size_t, bool, void *);
    void (*on_stream_opened)(wtq_session_t *, wtq_stream_t *, bool, void *);
    void (*on_stream_data)(wtq_session_t *, wtq_stream_t *, const uint8_t *, size_t, bool, void *);
    void (*on_stream_reset)(wtq_session_t *, wtq_stream_t *, uint32_t, void *);
    void (*on_stream_stop)(wtq_session_t *, wtq_stream_t *, uint32_t, void *);
    void (*on_stream_closed)(wtq_session_t *, wtq_stream_t *, void *);
    void (*on_send_complete)(wtq_session_t *, void *, bool, void *);
    void (*on_datagram)(wtq_session_t *, const uint8_t *, size_t, void *);
    void (*on_stream_writable)(wtq_session_t *, wtq_stream_t *, void *);
} wtq_session_events_v1_t;

#define EV_V1_OFFSET(member) \
    _Static_assert(offsetof(wtq_session_events_v1_t, member) == \
                   offsetof(wtq_session_events_t, member), "v1 event offset changed")
EV_V1_OFFSET(struct_size);
EV_V1_OFFSET(on_established);
EV_V1_OFFSET(on_refused);
EV_V1_OFFSET(on_failed);
EV_V1_OFFSET(on_draining);
EV_V1_OFFSET(on_closed);
EV_V1_OFFSET(on_stream_opened);
EV_V1_OFFSET(on_stream_data);
EV_V1_OFFSET(on_stream_reset);
EV_V1_OFFSET(on_stream_stop);
EV_V1_OFFSET(on_stream_closed);
EV_V1_OFFSET(on_send_complete);
EV_V1_OFFSET(on_datagram);
EV_V1_OFFSET(on_stream_writable);
#undef EV_V1_OFFSET
_Static_assert(offsetof(wtq_session_events_t, on_stream_send_committed) >=
               sizeof(wtq_session_events_v1_t), "new callback overlaps frozen v1");
/* The second published extent ends at on_stream_send_committed; the abort
 * event starts at or after its end, so no caller of either earlier layout
 * can cover part of it. */
_Static_assert(offsetof(wtq_session_events_t, on_stream_abort) >=
                   offsetof(wtq_session_events_t, on_stream_send_committed) +
                       sizeof(((wtq_session_events_t *)0)->on_stream_send_committed),
               "abort callback overlaps an earlier published extent");

/* The abort record's frozen first layout, field by field. */
_Static_assert(offsetof(wtq_stream_abort_t, struct_size) == 0,
               "abort struct_size offset frozen");
_Static_assert(offsetof(wtq_stream_abort_t, direction) == 4,
               "abort direction offset frozen");
_Static_assert(offsetof(wtq_stream_abort_t, origin) == 8,
               "abort origin offset frozen");
_Static_assert(offsetof(wtq_stream_abort_t, app_code) == 12,
               "abort app_code offset frozen");
_Static_assert(offsetof(wtq_stream_abort_t, wire_code) == 16,
               "abort wire_code offset frozen");
_Static_assert(WTQ_STREAM_ABORT_V0_SIZE == 24, "abort v0 extent frozen");
_Static_assert(sizeof(wtq_stream_abort_t) == 24,
               "abort record has no padding in any supported data model");
/* A uint64_t's alignment as a struct member: 8 on most models, 4 where the
 * data model packs it so (i686). _Alignof(uint64_t) alone can report the
 * type's preferred alignment instead. */
typedef struct wtq_u64_member { char c; uint64_t v; } wtq_u64_member_t;
_Static_assert(_Alignof(wtq_stream_abort_t) ==
                   offsetof(wtq_u64_member_t, v),
               "abort record aligns as a uint64_t member");

void wtq_session_events_init_ex(wtq_session_events_t *events, size_t caller_size)
{
    if (events != NULL) {
        const wtq_session_events_t def = WTQ_SESSION_EVENTS_INIT;
        size_t n = caller_size < sizeof(def) ? caller_size : sizeof(def);
        memcpy(events, &def, n);
        if (n >= sizeof(events->struct_size)) events->struct_size = (uint32_t)n;
    }
}

#undef wtq_session_events_init
void wtq_session_events_init(wtq_session_events_t *events)
{
    wtq_session_events_init_ex(events, sizeof(wtq_session_events_v1_t));
}

/* Frozen v1 shadow of wtq_connect_config_t (through require_subprotocol),
 * INTERNAL to this TU. The bare wtq_connect_config_init writes exactly
 * sizeof this struct; the static-asserts below pin that every v1 field
 * keeps its offset and that the v2 tail (webtransport_profile) begins at
 * or after the end of frozen v1. Never exposed publicly. */
typedef struct wtq_connect_config_v1 {
    uint32_t struct_size;
    const char *authority;
    const char *path;
    const char *origin;
    const char *const *subprotocols;
    size_t subprotocol_count;
    bool require_subprotocol;
} wtq_connect_config_v1_t;

void wtq_connect_config_init_ex(wtq_connect_config_t *cfg, size_t struct_size)
{
    static const wtq_connect_config_t def = WTQ_CONNECT_CONFIG_INIT;
    /* Never write beyond the smaller of the caller's object and the
     * current type — an oversized struct_size (a future larger struct)
     * is accepted but only the current fields are written; the tail is
     * the caller's. def is fully zero-initialised, so the copied prefix
     * is zeroed. (Exactly the MsQuic cfg_init_ex pattern.) */
    size_t n = struct_size < sizeof(def) ? struct_size : sizeof(def);

    if (cfg == NULL)
        return;
    memcpy(cfg, &def, n);
    /* Record what was actually initialised, so a smaller (older) object
     * never claims to carry the profile tail it has no room for. */
    if (n >= sizeof(cfg->struct_size))
        cfg->struct_size = (uint32_t)n;
}

/* ABI-frozen entry: initialises ONLY the v1 prefix (through
 * require_subprotocol), so an old binary that linked this symbol against
 * the smaller struct is never written past its object. New source reaches
 * the current-size path through the header macro (-> _ex with sizeof *cfg). */
#undef wtq_connect_config_init
void wtq_connect_config_init(wtq_connect_config_t *cfg)
{
    wtq_connect_config_init_ex(cfg, sizeof(wtq_connect_config_v1_t));
}

/* Pin the ABI: every frozen v1 field keeps its offset, and the v2 tail
 * begins AT OR AFTER the end of frozen v1 (>=, not ==: alignment padding
 * before the tail is legal) — never inside v1's tail padding, so an old
 * caller's struct_size can never expose uninitialised padding as the
 * profile field. */
_Static_assert(offsetof(wtq_connect_config_t, struct_size) ==
                   offsetof(wtq_connect_config_v1_t, struct_size),
               "connect struct_size offset frozen");
_Static_assert(offsetof(wtq_connect_config_t, authority) ==
                   offsetof(wtq_connect_config_v1_t, authority),
               "connect authority offset frozen");
_Static_assert(offsetof(wtq_connect_config_t, path) ==
                   offsetof(wtq_connect_config_v1_t, path),
               "connect path offset frozen");
_Static_assert(offsetof(wtq_connect_config_t, origin) ==
                   offsetof(wtq_connect_config_v1_t, origin),
               "connect origin offset frozen");
_Static_assert(offsetof(wtq_connect_config_t, subprotocols) ==
                   offsetof(wtq_connect_config_v1_t, subprotocols),
               "connect subprotocols offset frozen");
_Static_assert(offsetof(wtq_connect_config_t, subprotocol_count) ==
                   offsetof(wtq_connect_config_v1_t, subprotocol_count),
               "connect subprotocol_count offset frozen");
_Static_assert(offsetof(wtq_connect_config_t, require_subprotocol) ==
                   offsetof(wtq_connect_config_v1_t, require_subprotocol),
               "connect require_subprotocol offset frozen");
_Static_assert(offsetof(wtq_connect_config_t, webtransport_profile) >=
                   sizeof(wtq_connect_config_v1_t),
               "connect v2 tail must not begin before the end of frozen v1");

void wtq_serve_config_init_ex(wtq_serve_config_t *cfg, size_t struct_size)
{
    static const wtq_serve_config_t def = WTQ_SERVE_CONFIG_INIT;
    size_t n = struct_size < sizeof(def) ? struct_size : sizeof(def);

    if (cfg == NULL)
        return;
    memcpy(cfg, &def, n);
    if (n >= sizeof(cfg->struct_size))
        cfg->struct_size = (uint32_t)n;
}

#undef wtq_serve_config_init
void wtq_serve_config_init(wtq_serve_config_t *cfg)
{
    wtq_serve_config_init_ex(cfg, sizeof(wtq_serve_config_v1_t));
}

_Static_assert(offsetof(wtq_serve_config_t, struct_size) ==
                   offsetof(wtq_serve_config_v1_t, struct_size),
               "serve struct_size offset frozen");
_Static_assert(offsetof(wtq_serve_config_t, path) ==
                   offsetof(wtq_serve_config_v1_t, path),
               "serve path offset frozen");
_Static_assert(offsetof(wtq_serve_config_t, subprotocols) ==
                   offsetof(wtq_serve_config_v1_t, subprotocols),
               "serve subprotocols offset frozen");
_Static_assert(offsetof(wtq_serve_config_t, subprotocol_count) ==
                   offsetof(wtq_serve_config_v1_t, subprotocol_count),
               "serve subprotocol_count offset frozen");
_Static_assert(offsetof(wtq_serve_config_t, require_subprotocol) ==
                   offsetof(wtq_serve_config_v1_t, require_subprotocol),
               "serve require_subprotocol offset frozen");
_Static_assert(offsetof(wtq_serve_config_t, origin_policy) >=
                   sizeof(wtq_serve_config_v1_t),
               "serve v2 tail must follow frozen v1");
_Static_assert(offsetof(wtq_serve_config_t, allowed_origin_count) ==
                   offsetof(wtq_serve_config_v2_t, allowed_origin_count),
               "serve allowed_origin_count offset frozen");
_Static_assert(offsetof(wtq_serve_config_t, accept_without_offer) ==
                   sizeof(wtq_serve_config_v2_t),
               "serve v3 tail begins at the v2 sizeof");

/* Copy a struct_size-prefixed struct into a full-size zeroed local:
 * fields past the caller's (older) size read as zero/NULL. */
static void cfg_copy(void *dst, size_t dst_size, const void *src,
                     uint32_t src_size)
{
    size_t n = src_size < dst_size ? src_size : dst_size;

    memset(dst, 0, dst_size);
    memcpy(dst, src, n);
}

void wtq_session_events_copy(wtq_session_events_t *dst,
                             const wtq_session_events_t *src)
{
    const uint32_t ss = src->struct_size;
    const size_t full = sizeof(*dst);

    memset(dst, 0, full);
    memcpy(dst, src, ss < full ? ss : full);
    /*
     * Drop any callback the caller's struct_size does not cover WHOLE — a
     * member the size only straddles was byte-copied to a truncated, non-NULL
     * pointer. Each member is gated INDEPENDENTLY on its own offset and size:
     * no assumption that callback pointer types share a size or that members
     * are unpadded. A cleanly shorter (older-ABI) table keeps its complete
     * prefix; every straddled or absent member ends up NULL.
     */
#define WTQ_EV_GATE(m)                                                     \
    do {                                                                   \
        if (!wtq_cfg_has(ss, offsetof(wtq_session_events_t, m),            \
                         sizeof(dst->m)))                                  \
            dst->m = NULL;                                                 \
    } while (0)
    WTQ_EV_GATE(on_established);
    WTQ_EV_GATE(on_refused);
    WTQ_EV_GATE(on_failed);
    WTQ_EV_GATE(on_draining);
    WTQ_EV_GATE(on_closed);
    WTQ_EV_GATE(on_stream_opened);
    WTQ_EV_GATE(on_stream_data);
    WTQ_EV_GATE(on_stream_reset);
    WTQ_EV_GATE(on_stream_stop);
    WTQ_EV_GATE(on_stream_closed);
    WTQ_EV_GATE(on_send_complete);
    WTQ_EV_GATE(on_datagram);
    WTQ_EV_GATE(on_stream_writable);
    WTQ_EV_GATE(on_stream_send_committed);
    WTQ_EV_GATE(on_stream_abort);
#undef WTQ_EV_GATE
    dst->struct_size = (uint32_t)full;
}

/* The public observation bits from the driver's capability word. A STOP
 * code without the STOP event is not a coherent driver statement: it is
 * dropped rather than advertised. */
static uint32_t abort_observability_of(uint32_t caps)
{
    uint32_t bits = 0;

    if (caps & WTQ_DCAP_ABORT_RESET_CODE)
        bits |= WTQ_ABORT_OBSERVES_RESET_CODE;
    if (caps & WTQ_DCAP_ABORT_STOP_EVENT) {
        bits |= WTQ_ABORT_OBSERVES_STOP_EVENT;
        if (caps & WTQ_DCAP_ABORT_STOP_CODE)
            bits |= WTQ_ABORT_OBSERVES_STOP_CODE;
    }
    return bits;
}

/* --- deferred destroy ----------------------------------------------------- */

static void session_destroy(wtq_session_t *s)
{
    wtq_alloc_t alloc = s->alloc;

    if (s->conn != NULL)
        wtq_conn_destroy(s->conn);
    alloc.free(s, s->allocation_size, alloc.ctx);
}

static void session_enter(wtq_session_t *s)
{
    s->cb_depth++;
}

/* Destruction is canonical on refs == 0 AND no bracket held: a release
 * to zero inside a callback defers to the outermost exit, and ANY
 * re-reference before that exit (wtq_session_add_ref, or the session
 * pin wtq_stream_add_ref takes) cancels the pending destruction — the
 * live count is re-checked at the exit, never latched. */
static void session_exit(wtq_session_t *s)
{
    s->cb_depth--;
    if (s->cb_depth == 0 && s->refs == 0)
        session_destroy(s);
}

static void session_ref(wtq_session_t *s)
{
    s->refs++;
}

static void session_unref(wtq_session_t *s)
{
    if (s->refs == 0)
        return; /* over-release: refuse to double-free */
    s->refs--;
    if (s->refs == 0 && s->cb_depth == 0)
        session_destroy(s);
}

/* --- stream slot pool ----------------------------------------------------- */

static struct wtq_stream *stream_acquire(wtq_session_t *s,
                                         wtq_estream_t *es, bool bidi,
                                         bool local, uint64_t id)
{
    uint32_t first = 0, end = s->stream_capacity;
    if (s->budgeted) {
        first = local ? s->budget.peer_unidi_stream_count +
            s->budget.peer_bidi_stream_count : wtq_conn_stream_index_v2(s->conn, es);
        if (first >= end) return NULL;
        if (!local) end = first + 1;
    }
    for (uint32_t i = first; i < end; i++) {
        struct wtq_stream *st = &s->streams[i];
        if (st->refs == 0 && (!s->budgeted || !local || es ||
            wtq_conn_stream_available_v2(s->conn, i))) {
            memset(st, 0, sizeof(*st));
            st->refs = 1; /* the library's ref */
            st->alive = true;
            st->bidi = bidi;
            st->local = local;
            st->send_open = local || bidi;
            st->recv_open = !local || bidi;
            st->id = id;
            st->es = es;
            st->session = s;
            if (es != NULL && s->admission_driver != NULL) {
                st->credit_stream = wtq_estream_driver_stream(es);
                s->admission_ops.lease(s->admission_driver, st->credit_stream, true);
            }
            /* NOTE: the library's baseline ref does not pin the
             * session — only app-held refs do (wtq_stream_add_ref).
             * Slot memory lives inside the session allocation, and a
             * destroyed session destroys the engine first, so no
             * callback can reach an unpinned slot afterwards. */
            return st;
        }
    }
    return NULL;
}

/* Drop the LIBRARY's baseline ref (no session pin attached). */
static void stream_credit_release(struct wtq_stream *st)
{
    wtq_session_t *s = st->session;
    if (st->refs == 0 && st->credit_stream != NULL) {
        wtq_dstream_t *ds = st->credit_stream;
        st->credit_stream = NULL;
        if (s->admission_driver != NULL)
            s->admission_ops.lease(s->admission_driver, ds, false);
    }
}

static void stream_slot_release(struct wtq_stream *st)
{
    if (st->refs > 0)
        st->refs--;
    stream_credit_release(st);
}

/* A transient internal ref (no session pin) held across a callback so
 * a reentrant terminal cannot free the slot and let a fresh stream
 * reuse it before the adapter finishes its post-callback bookkeeping. */
static void stream_hold(struct wtq_stream *st)
{
    st->refs++;
}

static void stream_drop(struct wtq_stream *st)
{
    if (st->refs > 0)
        st->refs--;
    stream_credit_release(st);
}

/* Latch the terminal identity before any application callback. */
static void stream_unlink(struct wtq_stream *st)
{
    st->alive = false;
    if (st->es != NULL) {
        /* freeze the final native id first: retained handles keep
         * querying it after the backlink is severed (possibly the
         * final value WTQ_STREAM_ID_UNKNOWN, if it never arrived) */
        st->id = wtq_estream_id(st->es);
        /* sever engine->adapter too: the estream may survive as a
         * drain tombstone, and a late engine event on it must not
         * dispatch onto this slot's next occupant */
        wtq_estream_set_user(st->es, NULL);
        st->es = NULL;
    }
}

static void stream_terminal(wtq_session_t *s, struct wtq_stream *st)
{
    if (!st->alive)
        return;
    stream_unlink(st);
    if (s->ev.on_stream_closed != NULL)
        s->ev.on_stream_closed(s, st, s->user);
    stream_slot_release(st);
}

static void stream_maybe_terminal(wtq_session_t *s, struct wtq_stream *st)
{
    if (st->alive && !st->send_open && !st->fin_pending && !st->recv_open)
        stream_terminal(s, st);
}

/* Every live stream ends when the session does (the engine has already
 * reset/stopped the wire side). */
static void streams_teardown(wtq_session_t *s)
{
    for (size_t i = 0; i < s->stream_capacity; i++) {
        struct wtq_stream *st = &s->streams[i];
        if (st->refs > 0 && st->alive) {
            st->send_open = false;
            st->fin_pending = false;
            st->recv_open = false;
            stream_terminal(s, st);
        }
    }
}

/* --- engine event adapters ------------------------------------------------ */

static struct wtq_stream *handle_of(wtq_estream_t *es)
{
    return (struct wtq_stream *)wtq_estream_get_user(es);
}

/*
 * Explicit, exhaustive internal -> public profile conversion. A switch, not
 * a cast: an internally added profile with no public counterpart becomes a
 * compile diagnostic here instead of a silent numeric reinterpretation. The
 * asserts below pin the values these cases rely on, and unlike the backend's
 * mask assertions they are compiled in EVERY build — including a core-only
 * one with no backend enabled, which is exactly where the exported query
 * would otherwise depend on an unchecked numeric equivalence.
 */
_Static_assert((int)WTQ_WEBTRANSPORT_PROFILE_H3_CURRENT ==
                   (int)WTQ_H3_WT_PROFILE_CURRENT,
               "public/internal CURRENT profile value must agree");
_Static_assert((int)WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_13_14_COMPAT ==
                   (int)WTQ_H3_WT_PROFILE_D13_14_COMPAT,
               "public/internal D13/14 profile value must agree");
_Static_assert((int)WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_02_RFC9297_COMPAT ==
                   (int)WTQ_H3_WT_PROFILE_D02_RFC9297_COMPAT,
               "public/internal D02/RFC9297 profile value must agree");

static wtq_webtransport_profile_t api_public_profile(wtq_h3_wt_profile_t p)
{
    switch (p) {
    case WTQ_H3_WT_PROFILE_CURRENT:
        return WTQ_WEBTRANSPORT_PROFILE_H3_CURRENT;
    case WTQ_H3_WT_PROFILE_D13_14_COMPAT:
        return WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_13_14_COMPAT;
    case WTQ_H3_WT_PROFILE_D02_RFC9297_COMPAT:
        return WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_02_RFC9297_COMPAT;
    }
    return WTQ_WEBTRANSPORT_PROFILE_H3_CURRENT;
}

static void adapt_established(wtq_conn_t *conn, const char *sel,
                              size_t sel_len, wtq_h3_wt_profile_t profile,
                              void *ctx)
{
    wtq_session_t *s = ctx;

    (void)conn;
    session_enter(s);
    s->established_seen = true;
    /* Publish BEFORE the application callback: a query from inside
     * on_established must already see the selected profile. */
    s->profile = api_public_profile(profile);
    s->profile_available = true;
    if (s->ev.on_established != NULL) {
        wtq_str_t sub = { sel, sel_len };
        s->ev.on_established(s, sub, s->user);
    }
    session_exit(s);
}

static void adapt_rejected(wtq_conn_t *conn, uint16_t status, void *ctx)
{
    wtq_session_t *s = ctx;

    session_enter(s);
    if (!s->terminal_fired) {
        stream_budget_freeze(s);
        s->terminal_fired = true;
        s->failed = true;
        wtq_conn_seal_transport_error(conn);
        if (s->ev.on_refused != NULL)
            s->ev.on_refused(s, status, s->user);
    }
    session_exit(s);
}

static void adapt_failed(wtq_conn_t *conn, wtq_session_fail_reason_t why,
                         void *ctx)
{
    wtq_session_t *s = ctx;

    session_enter(s);
    if (!s->terminal_fired) {
        stream_budget_freeze(s);
        s->terminal_fired = true;
        s->failed = true;
        wtq_conn_seal_transport_error(conn);
        if (s->ev.on_failed != NULL) {
            wtq_connect_failure_t f;
            switch (why) {
            case WTQ_SESSION_FAIL_NO_WT_SUPPORT:
                f = WTQ_CONNECT_FAILURE_NO_WT_SUPPORT;
                break;
            case WTQ_SESSION_FAIL_NO_PROTOCOL:
                f = WTQ_CONNECT_FAILURE_NO_SUBPROTOCOL;
                break;
            case WTQ_SESSION_FAIL_CONNECTION:
                f = WTQ_CONNECT_FAILURE_CONNECTION;
                break;
            default:
                f = WTQ_CONNECT_FAILURE_BAD_RESPONSE;
                break;
            }
            s->ev.on_failed(s, f, s->user);
        }
    }
    session_exit(s);
}

static void adapt_draining(wtq_conn_t *conn, void *ctx)
{
    wtq_session_t *s = ctx;

    (void)conn;
    session_enter(s);
    if (s->ev.on_draining != NULL)
        s->ev.on_draining(s, s->user);
    session_exit(s);
}

static void adapt_session_closed(wtq_conn_t *conn, uint32_t code,
                                 const uint8_t *reason, size_t reason_len,
                                 bool clean, void *ctx)
{
    wtq_session_t *s = ctx;

    session_enter(s);
    if (!s->terminal_fired) {
        stream_budget_freeze(s);
        s->terminal_fired = true;
        wtq_conn_seal_transport_error(conn);
        streams_teardown(s);
        if (s->commit_depth != 0) {
            s->closed_deferred = true;
            s->deferred_close_code = code;
            s->deferred_close_clean = clean;
            s->deferred_reason_len = reason_len;
            /* All engine close reasons obey the capsule's fixed limit. The
             * caller's reason may be stack storage in the commit callback. */
            if (reason_len != 0) memcpy(s->deferred_reason, reason, reason_len);
        } else if (s->ev.on_closed != NULL)
            s->ev.on_closed(s, code, reason, reason_len, clean, s->user);
    }
    session_exit(s);
}

static void adapt_conn_error(wtq_conn_t *conn, uint64_t h3_err, void *ctx)
{
    wtq_session_t *s = ctx;

    (void)h3_err;
    session_enter(s);
    /* Defensive fallback. Every engine path now fires a session outcome
     * before on_conn_error — adapt_session_closed for an established
     * session, adapt_failed(CONNECTION) before that — so terminal_fired
     * is normally already set by the time we get here. This covers a
     * driver that reports a connection error without one. */
    if (!s->terminal_fired) {
        stream_budget_freeze(s);
        s->terminal_fired = true;
        s->failed = true;
        wtq_conn_seal_transport_error(conn);
        streams_teardown(s);
        if (s->ev.on_failed != NULL)
            s->ev.on_failed(s, WTQ_CONNECT_FAILURE_CONNECTION, s->user);
    }
    session_exit(s);
}

static void adapt_stream_opened(wtq_conn_t *conn, wtq_estream_t *es,
                                bool bidi, uint64_t id, void *ctx)
{
    wtq_session_t *s = ctx;

    (void)conn;
    session_enter(s);
    struct wtq_stream *st = stream_acquire(s, es, bidi, false, id);
    if (st == NULL) {
        /* Handle pool exhausted: refuse the stream at the engine with
         * the protocol's rejection codepoint. The estream becomes a
         * drain tombstone, so bytes riding this same receive event
         * cannot reach an application callback. */
        wtq_conn_wt_reject(s->conn, es);
        session_exit(s);
        return;
    }
    wtq_estream_set_user(es, st);
    if (s->ev.on_stream_opened != NULL)
        s->ev.on_stream_opened(s, st, bidi, s->user);
    session_exit(s);
}

static void adapt_stream_data(wtq_conn_t *conn, wtq_estream_t *es,
                              const uint8_t *data, size_t len, bool fin,
                              void *ctx)
{
    wtq_session_t *s = ctx;
    struct wtq_stream *st = handle_of(es);

    (void)conn;
    if (st == NULL)
        return;
    session_enter(s);
    stream_hold(st);
    if (s->ev.on_stream_data != NULL)
        s->ev.on_stream_data(s, st, data, len, fin, s->user);
    /* the app may have terminaled this stream from inside the callback
     * (st->alive == false); the slot is pinned by our hold, so st is
     * still the SAME stream — just skip the now-moot recv update */
    if (fin && st->alive) {
        st->recv_open = false;
        stream_maybe_terminal(s, st);
    }
    stream_drop(st);
    session_exit(s);
}

/*
 * One classified abort goes to on_stream_abort when the application set it
 * (and its table covers it: the copy gated it), otherwise to the legacy
 * event, never to both. After the session's terminal event no abort is
 * delivered: the terminal has been decided, and the streams were closed
 * before it. The legacy events keep their earlier behaviour unchanged.
 */
static bool abort_delivered(wtq_session_t *s, struct wtq_stream *st,
                            const wtq_stream_abort_t *rec)
{
    if (s->ev.on_stream_abort == NULL)
        return false;
    if (!s->terminal_fired)
        s->ev.on_stream_abort(s, st, rec, s->user);
    return true;
}

static void adapt_stream_reset(wtq_conn_t *conn, wtq_estream_t *es,
                               uint32_t app_code,
                               const wtq_stream_abort_t *rec, void *ctx)
{
    wtq_session_t *s = ctx;
    struct wtq_stream *st = handle_of(es);

    (void)conn;
    if (st == NULL)
        return;
    session_enter(s);
    stream_hold(st);
    if (!abort_delivered(s, st, rec) && s->ev.on_stream_reset != NULL)
        s->ev.on_stream_reset(s, st, app_code, s->user);
    if (st->alive) {
        st->recv_open = false;
        stream_maybe_terminal(s, st);
    }
    stream_drop(st);
    session_exit(s);
}

static void adapt_stream_stop(wtq_conn_t *conn, wtq_estream_t *es,
                              uint32_t app_code,
                              const wtq_stream_abort_t *rec, void *ctx)
{
    wtq_session_t *s = ctx;
    struct wtq_stream *st = handle_of(es);

    (void)conn;
    if (st == NULL)
        return;
    session_enter(s);
    stream_hold(st);
    if (st->send_commit) {
        st->send_open = false;
        st->fin_pending = false;
    }
    if (!abort_delivered(s, st, rec) && s->ev.on_stream_stop != NULL)
        s->ev.on_stream_stop(s, st, app_code, s->user);
    if (st->send_commit) stream_maybe_terminal(s, st);
    stream_drop(st);
    session_exit(s);
}

/*
 * Whole-stream transport terminal against a still-live public handle:
 * both public halves close and the ONE existing on_stream_closed fires
 * (stream_terminal also freezes the native-id snapshot for retained
 * handles and severs the backlink). No reset/stop event is fabricated.
 * A handle the app already drove terminal was severed from the estream
 * (handle_of == NULL) and can never see a duplicate.
 */
static void adapt_stream_terminal(wtq_conn_t *conn, wtq_estream_t *es,
                                  void *ctx)
{
    wtq_session_t *s = ctx;
    struct wtq_stream *st = handle_of(es);

    (void)conn;
    if (st == NULL)
        return;
    session_enter(s);
    stream_hold(st);
    if (st->alive) {
        st->send_open = false;
        st->fin_pending = false;
        st->recv_open = false;
        stream_maybe_terminal(s, st); /* exactly one closed event */
    }
    stream_drop(st);
    session_exit(s);
}

static void adapt_send_committed(wtq_conn_t *conn, wtq_estream_t *es, void *ctx)
{
    wtq_session_t *s = ctx;
    struct wtq_stream *st = handle_of(es);
    (void)conn;
    if (st == NULL || !st->alive || !st->send_commit || !st->fin_pending)
        return;
    session_enter(s);
    stream_hold(st);
    st->fin_pending = false;
    st->send_open = false;
    stream_unlink(st); /* final outcome; reentrant reset cannot win now */
    s->commit_depth++;
    s->ev.on_stream_send_committed(s, st, s->user);
    s->commit_depth--;
    if (s->ev.on_stream_closed != NULL)
        s->ev.on_stream_closed(s, st, s->user);
    stream_slot_release(st);
    stream_drop(st);
    if (s->commit_depth == 0 && s->closed_deferred) {
        s->closed_deferred = false;
        if (s->ev.on_closed != NULL)
            s->ev.on_closed(s, s->deferred_close_code, s->deferred_reason,
                s->deferred_reason_len, s->deferred_close_clean, s->user);
    }
    session_exit(s);
}

static void adapt_send_complete(wtq_conn_t *conn, void *cookie,
                                bool canceled, void *ctx)
{
    wtq_session_t *s = ctx;

    (void)conn;
    session_enter(s);
    if (s->ev.on_send_complete != NULL)
        s->ev.on_send_complete(s, cookie, canceled, s->user);
    session_exit(s);
}

static void adapt_stream_writable(wtq_conn_t *conn, wtq_estream_t *es,
                                  void *ctx)
{
    wtq_session_t *s = ctx;
    struct wtq_stream *st = handle_of(es);

    (void)conn;
    if (st == NULL)
        return;
    session_enter(s);
    stream_hold(st);
    if (s->ev.on_stream_writable != NULL)
        s->ev.on_stream_writable(s, st, s->user);
    stream_drop(st);
    session_exit(s);
}

static void adapt_datagram(wtq_conn_t *conn, const uint8_t *data,
                           size_t len, void *ctx)
{
    wtq_session_t *s = ctx;

    (void)conn;
    session_enter(s);
    if (s->ev.on_datagram != NULL)
        s->ev.on_datagram(s, data, len, s->user);
    session_exit(s);
}

/* --- constructor seam ----------------------------------------------------- */

static wtq_result_t session_create(const wtq_api_session_cfg_t *cfg,
    const wtq_stream_plan_v1_t *plan, wtq_session_t **out)
{
    if (out == NULL)
        return WTQ_ERR_INVALID_ARG;
    *out = NULL;
    if (cfg == NULL || cfg->alloc == NULL || cfg->alloc->alloc == NULL ||
        cfg->alloc->free == NULL || cfg->events == NULL ||
        cfg->events->struct_size == 0 || cfg->drv == NULL ||
        cfg->ops == NULL)
        return WTQ_ERR_INVALID_ARG;

    uint32_t capacity = plan ? plan->budget.api_capacity : WTQ_API_LEGACY_STREAMS;
    size_t tail, allocation_size;
    if (!wtq_capacity_mul(capacity, sizeof(struct wtq_stream), &tail) ||
        !wtq_capacity_add(sizeof(wtq_session_t), tail, &allocation_size))
        return WTQ_ERR_INVALID_ARG;
    wtq_session_t *s = cfg->alloc->alloc(allocation_size, cfg->alloc->ctx);
    if (s == NULL)
        return WTQ_ERR_NOMEM;
    memset(s, 0, allocation_size);
    s->refs = 1;
    s->stream_capacity = capacity;
    s->allocation_size = allocation_size;
    s->budgeted = plan != NULL;
    if (plan) s->budget = plan->budget;
    s->alloc = *cfg->alloc;
    s->perspective = cfg->perspective;
    s->send_commit_mode = (cfg->ops->caps & WTQ_DCAP_SEND_COMMIT_ACK_FIN)
        ? WTQ_SEND_COMMIT_LOCAL_UNI_ACK_FIN_RESETTABLE : WTQ_SEND_COMMIT_UNSUPPORTED;
    s->abort_observability = abort_observability_of(cfg->ops->caps);
    s->user = cfg->user;
    wtq_session_events_copy(&s->ev, cfg->events);

    wtq_conn_cfg_t ccfg = {
        .alloc = &s->alloc,
        .perspective = cfg->perspective,
        .enable_connect_protocol = true,
        .webtransport_profile = cfg->webtransport_profile,
        .webtransport_profiles = cfg->webtransport_profiles,
        .callbacks = { .on_conn_error = adapt_conn_error,
                       .on_session_established = adapt_established,
                       .on_session_rejected = adapt_rejected,
                       .on_session_failed = adapt_failed,
                       .on_session_closed = adapt_session_closed,
                       .on_session_draining = adapt_draining,
                       .on_wt_stream_opened = adapt_stream_opened,
                       .on_wt_stream_data = adapt_stream_data,
                       .on_wt_stream_reset = adapt_stream_reset,
                       .on_wt_stream_stop = adapt_stream_stop,
                       .on_wt_send_complete = adapt_send_complete,
                       .on_wt_datagram = adapt_datagram,
                       .on_wt_stream_writable = adapt_stream_writable,
                       .on_wt_stream_terminal = adapt_stream_terminal,
                       .on_wt_stream_send_committed = adapt_send_committed,
                       .ctx = s },
    };
    wtq_result_t rc = wtq_conn_create_budget_v2(&ccfg, cfg->drv, cfg->ops, plan, &s->conn);
    if (rc != WTQ_OK) {
        s->alloc.free(s, allocation_size, s->alloc.ctx);
        return rc;
    }
    *out = s;
    return WTQ_OK;
}

wtq_result_t wtq_api_session_create(const wtq_api_session_cfg_t *cfg,
    wtq_session_t **out)
{
    return session_create(cfg, NULL, out);
}

wtq_result_t wtq_api_stream_plan_v1(uint32_t uni, uint32_t bidi,
    uint32_t local, bool client, size_t native_record_size,
    size_t scratch_record_size, wtq_stream_plan_v1_t *out)
{
    if (!out || out->struct_size < sizeof(*out) || !native_record_size ||
        !scratch_record_size) return WTQ_ERR_INVALID_ARG;
    if (!local) local = 16;
    if (!wtq_stream_counts_valid(uni, bidi, local)) return WTQ_ERR_INVALID_ARG;
    wtq_stream_plan_v1_t p = { .struct_size = sizeof(p), .client = client,
        .budget = WTQ_STREAM_BUDGET_INIT };
    p.budget.peer_unidi_stream_count = uni;
    p.budget.peer_bidi_stream_count = bidi;
    p.budget.max_local_streams = local;
    p.budget.api_capacity = uni + bidi + local;
    p.budget.engine_capacity = p.budget.api_capacity + (client ? 1u : 0u);
    p.budget.native_capacity = p.budget.engine_capacity + 3;
    size_t total = 0;
    if (!wtq_conn_stream_storage_v2(p.budget.engine_capacity, uni + bidi, &p.engine_bytes) ||
        !wtq_capacity_mul(p.budget.api_capacity, sizeof(struct wtq_stream), &p.api_bytes) ||
        !wtq_capacity_mul(p.budget.native_capacity, native_record_size, &p.native_bytes) ||
        !wtq_capacity_mul(uni + bidi, scratch_record_size, &p.scratch_bytes) ||
        !wtq_capacity_add(total, p.engine_bytes, &total) ||
        !wtq_capacity_add(total, p.api_bytes, &total) ||
        !wtq_capacity_add(total, p.native_bytes, &total) ||
        !wtq_capacity_add(total, p.scratch_bytes, &total)) return WTQ_ERR_INVALID_ARG;
    p.budget.capacity_bytes = total;
    *out = p;
    return WTQ_OK;
}

wtq_result_t wtq_api_session_create_admission_v2(const wtq_api_session_cfg_t *cfg,
    const wtq_api_admission_v2_t *ops, wtq_session_t **out)
{
    if (out) *out = NULL;
    if (!cfg || !out || !ops || ops->struct_size < sizeof(*ops) ||
        !ops->plan || ops->plan->struct_size < sizeof(*ops->plan) ||
        !ops->native_budget) return WTQ_ERR_INVALID_ARG;
    const wtq_stream_plan_v1_t *p = ops->plan;
    const wtq_stream_budget_t *b = &p->budget;
    uint32_t peers = b->peer_unidi_stream_count + b->peer_bidi_stream_count;
    size_t engine_bytes, api_bytes, total = 0;
    if (!wtq_stream_counts_valid(b->peer_unidi_stream_count, b->peer_bidi_stream_count,
            b->max_local_streams) ||
        p->client != (uint32_t)(cfg->perspective == WTQ_PERSPECTIVE_CLIENT) ||
        b->api_capacity != peers + b->max_local_streams ||
        b->engine_capacity != b->api_capacity + p->client ||
        b->native_capacity != b->engine_capacity + 3 ||
        !wtq_conn_stream_storage_v2(b->engine_capacity, peers, &engine_bytes) ||
        engine_bytes != p->engine_bytes ||
        !wtq_capacity_mul(b->api_capacity, sizeof(struct wtq_stream), &api_bytes) ||
        api_bytes != p->api_bytes ||
        !wtq_capacity_add(engine_bytes, api_bytes, &total) ||
        !wtq_capacity_add(total, p->native_bytes, &total) ||
        !wtq_capacity_add(total, p->scratch_bytes, &total) ||
        b->capacity_bytes != total) return WTQ_ERR_INVALID_ARG;
    if (!ops->service || !ops->lease || !cfg->ops || !cfg->ops->recv_enable ||
        !(cfg->ops->caps & WTQ_DCAP_RECV_FLOW_CONTROLLED)) return WTQ_ERR_UNSUPPORTED;
    wtq_result_t rc = session_create(cfg, p, out);
    if (rc != WTQ_OK) return rc;
    wtq_session_t *s = *out;
    s->admission_driver = cfg->drv;
    s->admission_ops = (wtq_api_admission_ops_t){
        .peer_uni = b->peer_unidi_stream_count, .peer_bidi = b->peer_bidi_stream_count,
        .service = ops->service, .lease = ops->lease };
    s->native_budget = ops->native_budget;
    s->receive_quantum = 65535;
    s->receive_mode = WTQ_RECEIVE_PAUSE_FLOW_CONTROLLED;
    return WTQ_OK;
}

wtq_result_t wtq_api_session_create_accounted(const wtq_api_session_cfg_t *cfg,
                                             wtq_session_t **out)
{
    return wtq_api_session_create(cfg, out);
}

wtq_result_t wtq_api_session_create_admission(const wtq_api_session_cfg_t *cfg,
    const wtq_api_admission_ops_t *ops, wtq_session_t **out)
{
    if (out) *out = NULL;
    if (!cfg || !cfg->drv || !ops || !out) return WTQ_ERR_INVALID_ARG;
    if (ops->peer_uni != 8 || ops->peer_bidi != 7 || !ops->service || !ops->lease ||
        !cfg->ops || !cfg->ops->recv_enable ||
        !(cfg->ops->caps & WTQ_DCAP_RECV_FLOW_CONTROLLED))
        return WTQ_ERR_UNSUPPORTED;
    wtq_result_t rc = wtq_api_session_create(cfg, out);
    if (rc != WTQ_OK) return rc;
    wtq_session_t *s = *out;
    s->admission_driver = cfg->drv;
    s->admission_ops = *ops;
    s->receive_mode = WTQ_RECEIVE_PAUSE_FLOW_CONTROLLED;
    s->receive_quantum = 65535;
    wtq_conn_enable_admission(s->conn);
    return rc;
}

bool wtq_api_session_admission_root(const wtq_session_t *s)
{
    return s && s->cb_depth == 0 && !s->admission_running &&
        !s->terminal_fired && s->admission_driver != NULL;
}

void wtq_api_session_admission_detach(wtq_session_t *s)
{
    if (!s) return;
    stream_budget_freeze(s);
    s->admission_driver = NULL;
    for (size_t i = 0; i < s->stream_capacity; ++i)
        s->streams[i].credit_stream = NULL;
}

wtq_result_t wtq_api_session_admit(wtq_session_t *s, wtq_peer_admission_t *peer)
{
    if (!s || !peer) return WTQ_ERR_INVALID_ARG;
    if (!s->admission_running) return WTQ_ERR_STATE;
    if (s->budgeted) return WTQ_ERR_INVALID_ARG;
    for (size_t i = 0; i < s->stream_capacity; ++i) {
        if (s->streams[i].refs == 0)
            return wtq_conn_peer_admit(s->conn, peer);
    }
    return WTQ_ERR_WOULD_BLOCK;
}

wtq_result_t wtq_api_session_admit_v2(wtq_session_t *s, wtq_peer_admission_v2_t *peer)
{
    if (!s || !s->budgeted || !peer || peer->struct_size < sizeof(*peer) ||
        peer->reservation >= s->budget.peer_unidi_stream_count +
            s->budget.peer_bidi_stream_count) return WTQ_ERR_INVALID_ARG;
    if (!s->admission_running) return WTQ_ERR_STATE;
    if (s->streams[peer->reservation].refs) return WTQ_ERR_STATE;
    return wtq_conn_peer_admit(s->conn, &peer->prefix);
}

wtq_result_t wtq_session_stream_budget(const wtq_session_t *s, wtq_stream_budget_t *out)
{
    if (!s || !out || out->struct_size < WTQ_STREAM_BUDGET_V1_SIZE)
        return WTQ_ERR_INVALID_ARG;
    if (!s->budgeted) return WTQ_ERR_UNSUPPORTED;
    wtq_stream_budget_t value;
    stream_budget_snapshot(s, &value);
    uint32_t caller_size = out->struct_size;
    value.struct_size = caller_size;
    size_t n = caller_size < sizeof(value) ? caller_size : sizeof(value);
    memcpy(out, &value, n);
    return WTQ_OK;
}

wtq_result_t wtq_session_service_stream_admission(wtq_session_t *s)
{
    if (!s) return WTQ_ERR_INVALID_ARG;
    if (!s->receive_quantum) return WTQ_ERR_UNSUPPORTED;
    if (s->terminal_fired || !s->admission_driver) return WTQ_ERR_CLOSED;
    if (s->cb_depth || s->admission_running) return WTQ_OK;
    session_ref(s);
    session_enter(s);
    s->admission_running = true;
    wtq_result_t rc = s->admission_ops.service(s->admission_driver);
    s->admission_running = false;
    session_exit(s);
    session_unref(s);
    return rc;
}

wtq_result_t wtq_session_receive_contract(const wtq_session_t *s,
    size_t *max_callback_bytes, wtq_receive_pause_mode_t *pause_mode)
{
    if (max_callback_bytes) *max_callback_bytes = 0;
    if (pause_mode) *pause_mode = WTQ_RECEIVE_PAUSE_UNSUPPORTED;
    if (!s || !max_callback_bytes || !pause_mode) return WTQ_ERR_INVALID_ARG;
    if (!s->receive_quantum) return WTQ_ERR_UNSUPPORTED;
    *max_callback_bytes = s->receive_quantum;
    *pause_mode = s->receive_mode;
    return WTQ_OK;
}

wtq_result_t wtq_api_session_start(wtq_session_t *s, uint64_t now_us)
{
    if (s == NULL)
        return WTQ_ERR_INVALID_ARG;
    session_enter(s);
    wtq_result_t rc = wtq_conn_start(s->conn, now_us);
    session_exit(s);
    return rc;
}

wtq_result_t wtq_api_session_connect(wtq_session_t *s,
                                     const wtq_connect_config_t *cfg)
{
    if (s == NULL || cfg == NULL)
        return WTQ_ERR_INVALID_ARG;
    /* authority and path are required and dereferenced downstream; a
     * struct_size that does not cover them WHOLE cannot be trusted. */
    if (!wtq_cfg_has(cfg->struct_size, offsetof(wtq_connect_config_t, path),
                     sizeof(((wtq_connect_config_t *)0)->path)))
        return WTQ_ERR_INVALID_ARG;

    wtq_connect_config_t c;
    cfg_copy(&c, sizeof(c), cfg, cfg->struct_size);
    /* Optional fields honoured only when wholly present: a truncated origin
     * pointer, or a subprotocols/count pair the size only straddles, is
     * dropped rather than used as a partial value. */
    if (!wtq_cfg_has(cfg->struct_size, offsetof(wtq_connect_config_t, origin),
                     sizeof(c.origin)))
        c.origin = NULL;
    if (!wtq_cfg_has(cfg->struct_size,
                     offsetof(wtq_connect_config_t, subprotocol_count),
                     sizeof(c.subprotocol_count))) {
        c.subprotocols = NULL;
        c.subprotocol_count = 0;
    }
    if (c.authority == NULL || c.path == NULL)
        return WTQ_ERR_INVALID_ARG;

    /* The profile tail is honoured only when WHOLLY present; a partial or
     * absent tail defaults to current (0). An out-of-range complete value
     * is rejected before any effect (the engine re-validates too). */
    uint32_t profile = 0;
    if (wtq_cfg_has(cfg->struct_size,
                    offsetof(wtq_connect_config_t, webtransport_profile),
                    sizeof(c.webtransport_profile))) {
        profile = c.webtransport_profile;
        if (profile != WTQ_WEBTRANSPORT_PROFILE_H3_CURRENT &&
            profile != WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_13_14_COMPAT &&
            profile != WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_02_RFC9297_COMPAT)
            return WTQ_ERR_INVALID_ARG;
    }

    wtq_client_connect_cfg_t ecfg = {
        .authority = c.authority,
        .path = c.path,
        .origin = c.origin,
        .protocols = c.subprotocols,
        .protocol_count = c.subprotocol_count,
        .require_protocol = c.require_subprotocol,
        .webtransport_profile = (int)profile,
    };
    session_enter(s);
    wtq_result_t rc = wtq_conn_client_connect(s->conn, &ecfg);
    session_exit(s);
    return rc;
}

static wtq_result_t session_serve_sized(wtq_session_t *s,
                                        const wtq_serve_config_t *paths,
                                        size_t count, size_t path_stride)
{
    if (s == NULL || (paths == NULL && count > 0) ||
        count > WTQ_API_MAX_PATHS)
        return WTQ_ERR_INVALID_ARG;
    if (count > 0 &&
        (path_stride < sizeof(wtq_serve_config_v1_t) ||
         path_stride > UINT32_MAX ||
         (count > 1 && path_stride > SIZE_MAX / (count - 1))))
        return WTQ_ERR_INVALID_ARG;

    wtq_server_path_cfg_t ecfg[WTQ_API_MAX_PATHS];
    for (size_t i = 0; i < count; i++) {
        const unsigned char *raw =
            (const unsigned char *)(const void *)paths + i * path_stride;
        uint32_t declared_size = 0;
        memcpy(&declared_size, raw, sizeof(declared_size));
        if (declared_size == 0 ||
            (count > 1 && declared_size > path_stride))
            return WTQ_ERR_INVALID_ARG;
        /* path is required and dereferenced; reject a size that does not
         * cover it whole. */
        if (!wtq_cfg_has(declared_size,
                         offsetof(wtq_serve_config_t, path),
                         sizeof(((wtq_serve_config_t *)0)->path)))
            return WTQ_ERR_INVALID_ARG;
        wtq_serve_config_t p;
        cfg_copy(&p, sizeof(p), raw, declared_size);
        /* Drop the subprotocols/count pair unless BOTH are wholly present, so
         * a size straddling the pointer or the count never yields a partial. */
        if (!wtq_cfg_has(declared_size,
                         offsetof(wtq_serve_config_t, subprotocol_count),
                         sizeof(p.subprotocol_count))) {
            p.subprotocols = NULL;
            p.subprotocol_count = 0;
        }
        if (!wtq_cfg_has(declared_size,
                         offsetof(wtq_serve_config_t, origin_policy),
                         sizeof(p.origin_policy)))
            p.origin_policy = WTQ_ORIGIN_POLICY_UNSET;
        if (!wtq_cfg_has(declared_size,
                         offsetof(wtq_serve_config_t, allowed_origin_count),
                         sizeof(p.allowed_origin_count))) {
            p.allowed_origins = NULL;
            p.allowed_origin_count = 0;
        }
        if (!wtq_cfg_has(declared_size,
                         offsetof(wtq_serve_config_t, accept_without_offer),
                         sizeof(p.accept_without_offer)))
            p.accept_without_offer = false;
        ecfg[i].path = p.path;
        ecfg[i].protocols = p.subprotocols;
        ecfg[i].protocol_count = p.subprotocol_count;
        ecfg[i].require_protocol = p.require_subprotocol;
        ecfg[i].origin_policy = p.origin_policy;
        ecfg[i].allowed_origins = p.allowed_origins;
        ecfg[i].allowed_origin_count = p.allowed_origin_count;
        ecfg[i].accept_without_offer = p.accept_without_offer;
    }
    session_enter(s);
    wtq_result_t rc = wtq_conn_server_set_paths(s->conn, ecfg, count);
    session_exit(s);
    return rc;
}

wtq_result_t wtq_api_session_serve_ex(wtq_session_t *s,
                                      const wtq_serve_config_t *paths,
                                      size_t count, size_t path_stride)
{
    return session_serve_sized(s, paths, count, path_stride);
}

#undef wtq_api_session_serve
wtq_result_t wtq_api_session_serve(wtq_session_t *s,
                                   const wtq_serve_config_t *paths,
                                   size_t count)
{
    return session_serve_sized(s, paths, count,
                               sizeof(wtq_serve_config_v1_t));
}

wtq_conn_t *wtq_api_session_conn(wtq_session_t *s)
{
    return s != NULL ? s->conn : NULL;
}

void wtq_api_session_enter(wtq_session_t *s)
{
    if (s != NULL)
        session_enter(s);
}

bool wtq_api_session_leave(wtq_session_t *s)
{
    if (s == NULL)
        return false;
    /* true only when THIS leave is the destroying one: last bracket
     * out with no refs left */
    bool doomed = s->refs == 0 && s->cb_depth == 1;
    session_exit(s);
    return doomed;
}

/* --- public session surface ------------------------------------------------ */

void wtq_session_add_ref(wtq_session_t *s)
{
    if (s != NULL)
        session_ref(s);
}

void wtq_session_release(wtq_session_t *s)
{
    if (s != NULL)
        session_unref(s);
}

wtq_result_t wtq_session_close(wtq_session_t *s, uint32_t code,
                               const uint8_t *reason, size_t reason_len)
{
    if (s == NULL)
        return WTQ_ERR_INVALID_ARG;
    if (s->terminal_fired)
        return WTQ_ERR_CLOSED;
    session_enter(s);
    wtq_result_t rc = wtq_conn_session_close(s->conn, code, reason,
                                             reason_len);
    session_exit(s);
    return rc;
}

wtq_result_t wtq_session_drain(wtq_session_t *s)
{
    if (s == NULL)
        return WTQ_ERR_INVALID_ARG;
    if (s->terminal_fired)
        return WTQ_ERR_CLOSED;
    session_enter(s);
    wtq_result_t rc = wtq_conn_session_drain(s->conn);
    session_exit(s);
    return rc;
}

static wtq_result_t session_open(wtq_session_t *s, bool bidi,
                                 wtq_stream_t **out)
{
    if (s == NULL || out == NULL)
        return WTQ_ERR_INVALID_ARG;
    *out = NULL;
    if (s->terminal_fired)
        return WTQ_ERR_CLOSED;

    session_enter(s);
    struct wtq_stream *reserved = NULL;
    if (s->admission_driver != NULL) {
        reserved = stream_acquire(s, NULL, bidi, true, WTQ_STREAM_ID_UNKNOWN);
        if (!reserved) {
            if (s->budgeted) wtq_counter_increment(&s->budget.local_open_blocked);
            session_exit(s);
            return WTQ_ERR_WOULD_BLOCK;
        }
    }
    wtq_estream_t *es = NULL;
    wtq_result_t rc = bidi ? wtq_conn_wt_open_bidi(s->conn, &es)
                           : wtq_conn_wt_open_uni(s->conn, &es);
    if (rc != WTQ_OK) {
        if (reserved) stream_slot_release(reserved);
        if (s->budgeted && rc == WTQ_ERR_WOULD_BLOCK)
            wtq_counter_increment(&s->budget.local_open_blocked);
        bool terminal = s->terminal_fired;
        session_exit(s);
        return rc == WTQ_ERR_STATE && terminal ? WTQ_ERR_CLOSED
                                                        : rc;
    }
    struct wtq_stream *st =
        reserved ? reserved : stream_acquire(s, es, bidi, true, wtq_estream_id(es));
    if (reserved) {
        st->es = es;
        st->id = wtq_estream_id(es);
        st->credit_stream = wtq_estream_driver_stream(es);
        s->admission_ops.lease(s->admission_driver, st->credit_stream, true);
    }
    if (st == NULL) {
        /* the engine opened both directions; with no public handle,
         * tear DOWN both — reset the send side and stop the receive
         * side (a bidi's receive side would otherwise stay open in the
         * engine, same as the peer-rejection path). */
        (void)wtq_conn_wt_abort(s->conn, es, 0);
        session_exit(s);
        return WTQ_ERR_STREAM_LIMIT;
    }
    wtq_estream_set_user(es, st);
    *out = st;
    session_exit(s);
    return WTQ_OK;
}

wtq_result_t wtq_session_open_uni(wtq_session_t *s, wtq_stream_t **out)
{
    return session_open(s, false, out);
}

wtq_result_t wtq_session_open_bidi(wtq_session_t *s, wtq_stream_t **out)
{
    return session_open(s, true, out);
}

wtq_result_t wtq_session_send_datagram(wtq_session_t *s,
                                       const wtq_span_t *spans,
                                       size_t count)
{
    if (s == NULL)
        return WTQ_ERR_INVALID_ARG;
    if (s->terminal_fired)
        return WTQ_ERR_CLOSED;
    session_enter(s);
    wtq_result_t rc = wtq_conn_dgram_send(s->conn, spans, count);
    session_exit(s);
    return rc;
}

size_t wtq_session_datagram_max_size(const wtq_session_t *s)
{
    if (s == NULL)
        return 0;
    return wtq_conn_dgram_max_size(s->conn);
}

wtq_result_t wtq_session_transport_error(const wtq_session_t *s,
                                         wtq_transport_error_t *out)
{
    if (s == NULL || out == NULL ||
        out->struct_size < offsetof(wtq_transport_error_t, kind) +
                               sizeof(out->kind))
        return WTQ_ERR_INVALID_ARG;

    wtq_transport_error_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.kind = WTQ_ERR_KIND_NONE;
    const wtq_transport_error_t *latched =
        s->conn != NULL ? wtq_conn_transport_error(s->conn) : NULL;
    if (latched != NULL)
        rec = *latched;

    /* Caller-sized copy-out: fill only the bytes that fit, preserving
     * the caller's struct_size and leaving trailing fields untouched. */
    uint32_t caller_size = out->struct_size;
    size_t n = caller_size < sizeof(rec) ? caller_size : sizeof(rec);
    memcpy(out, &rec, n);
    out->struct_size = caller_size;
    return WTQ_OK;
}

wtq_result_t wtq_api_session_set_local_flush(wtq_session_t *s,
    wtq_local_flush_mode_t mode, wtq_result_t (*probe)(const void *ctx),
    const void *ctx)
{
    if (s == NULL || probe == NULL || ctx == NULL ||
        (mode != WTQ_LOCAL_FLUSH_TRANSPORT &&
         mode != WTQ_LOCAL_FLUSH_ACKNOWLEDGED))
        return WTQ_ERR_INVALID_ARG;
    if (s->established_seen || s->terminal_fired || s->local_flush_probe != NULL)
        return WTQ_ERR_STATE;
    s->local_flush_mode = mode;
    s->local_flush_probe = probe;
    s->local_flush_ctx = ctx;
    return WTQ_OK;
}

wtq_local_flush_mode_t wtq_session_local_flush_mode(const wtq_session_t *s)
{
    return s != NULL ? s->local_flush_mode : WTQ_LOCAL_FLUSH_UNSUPPORTED;
}

void wtq_api_session_local_flush_failed(wtq_session_t *s)
{
    if (s != NULL && s->local_flush_mode != WTQ_LOCAL_FLUSH_UNSUPPORTED)
        s->local_flush_failed = true;
}

wtq_result_t wtq_session_local_flush(const wtq_session_t *s)
{
    if (s == NULL)
        return WTQ_ERR_INVALID_ARG;
    if (s->local_flush_failed)
        return WTQ_ERR_BACKEND;
    /* Never dereference a provider after terminal: its context may already
     * have been freed while the application retains the session handle. */
    wtq_session_status_t status = wtq_session_status(s);
    if (s->terminal_fired || status == WTQ_SESSION_STATUS_CLOSED ||
        status == WTQ_SESSION_STATUS_FAILED)
        return WTQ_ERR_CLOSED;
    if (!s->established_seen)
        return WTQ_ERR_STATE;
    if (s->local_flush_probe == NULL)
        return WTQ_ERR_UNSUPPORTED;
    return s->local_flush_probe(s->local_flush_ctx);
}

wtq_session_status_t wtq_session_status(const wtq_session_t *s)
{
    if (s == NULL)
        return WTQ_SESSION_STATUS_FAILED;
    if (s->failed)
        return WTQ_SESSION_STATUS_FAILED;
    switch (wtq_conn_session_state(s->conn)) {
    case WTQ_SESSION_ESTABLISHED:
        return WTQ_SESSION_STATUS_ESTABLISHED;
    case WTQ_SESSION_DRAINING:
        return WTQ_SESSION_STATUS_DRAINING;
    case WTQ_SESSION_CLOSED:
        return WTQ_SESSION_STATUS_CLOSED;
    case WTQ_SESSION_REJECTED:
    case WTQ_SESSION_FAILED:
        return WTQ_SESSION_STATUS_FAILED;
    default:
        return WTQ_SESSION_STATUS_CONNECTING;
    }
}

wtq_result_t wtq_session_connect_request_metadata(
    const wtq_session_t *s, wtq_connect_request_metadata_t *out)
{
    const size_t v1_size = offsetof(wtq_connect_request_metadata_t, path) +
                           sizeof(out->path);
    if (s == NULL || out == NULL || out->struct_size < v1_size)
        return WTQ_ERR_INVALID_ARG;
    if (s->perspective != WTQ_PERSPECTIVE_SERVER || !s->established_seen)
        return WTQ_ERR_STATE;

    wtq_connect_request_metadata_t value = WTQ_CONNECT_REQUEST_METADATA_INIT;
    value.struct_size = out->struct_size;
    value.authority.data = wtq_conn_request_authority(s->conn,
                                                     &value.authority.len);
    value.path.data = wtq_conn_request_path(s->conn, &value.path.len);
    memcpy(out, &value, v1_size);
    return WTQ_OK;
}

/*
 * The negotiated wire profile. Like the other read-only queries here it
 * reports stored state and takes no session_enter/session_exit
 * destruction-deferral bracket and mutates no callback depth — which is NOT
 * an exemption from the session-domain rule: the caller is required to be
 * on the domain exactly as for every other session query. On any failure
 * *profile_out is untouched, so "not selected yet" can never be mistaken
 * for the zero-valued current profile.
 */
wtq_result_t wtq_session_webtransport_profile(
    const wtq_session_t *s, wtq_webtransport_profile_t *profile_out)
{
    if (s == NULL || profile_out == NULL)
        return WTQ_ERR_INVALID_ARG;
    if (!s->profile_available)
        return WTQ_ERR_STATE;
    *profile_out = s->profile;
    return WTQ_OK;
}

wtq_str_t wtq_session_subprotocol(const wtq_session_t *s)
{
    wtq_str_t sub = { "", 0 };

    if (s != NULL)
        sub.data = wtq_conn_selected_protocol(s->conn, &sub.len);
    return sub;
}

void wtq_session_set_user(wtq_session_t *s, void *user)
{
    if (s != NULL)
        s->user = user;
}

void *wtq_session_get_user(const wtq_session_t *s)
{
    return s != NULL ? s->user : NULL;
}

/* --- public stream surface -------------------------------------------------- */

void wtq_stream_add_ref(wtq_stream_t *st)
{
    if (st != NULL && st->refs > 0) { /* a live/dead-but-valid slot */
        st->refs++;
        st->app_refs++;
        session_ref(st->session); /* app refs pin the session */
    }
}

void wtq_stream_release(wtq_stream_t *st)
{
    if (st == NULL || st->app_refs == 0)
        return; /* only app-owned refs are the app's to drop */
    wtq_session_t *s = st->session;
    st->app_refs--;
    st->refs--;
    stream_credit_release(st);
    session_unref(s); /* may free the session (and this slot) */
}

uint32_t wtq_session_abort_observability(const wtq_session_t *s)
{
    return s != NULL ? s->abort_observability : 0;
}

wtq_send_commit_mode_t wtq_session_send_commit_mode(const wtq_session_t *s)
{
    return s != NULL ? s->send_commit_mode : WTQ_SEND_COMMIT_UNSUPPORTED;
}

wtq_result_t wtq_stream_enable_send_commit(wtq_stream_t *st)
{
    if (st == NULL) return WTQ_ERR_INVALID_ARG;
    if (!st->alive || !st->local || st->bidi) return WTQ_ERR_STATE;
    wtq_session_t *s = st->session;
    if (s->send_commit_mode == WTQ_SEND_COMMIT_UNSUPPORTED ||
        s->ev.on_stream_send_committed == NULL) return WTQ_ERR_UNSUPPORTED;
    wtq_result_t rc = wtq_conn_wt_enable_send_commit(s->conn, st->es);
    if (rc == WTQ_OK) st->send_commit = true;
    return rc;
}

wtq_result_t wtq_stream_send(wtq_stream_t *st, const wtq_span_t *spans,
                             size_t count, uint32_t flags, void *send_ctx)
{
    if (st == NULL || (spans == NULL && count > 0))
        return WTQ_ERR_INVALID_ARG;
    if (!st->alive)
        return WTQ_ERR_CLOSED;
    if (!st->send_open)
        return WTQ_ERR_STATE;

    wtq_session_t *s = st->session;
    bool fin = (flags & WTQ_SEND_FIN) != 0;
    session_enter(s);
    stream_hold(st);
    wtq_result_t rc =
        wtq_conn_wt_send(s->conn, st->es, spans, count, fin, send_ctx);
    if (rc == WTQ_OK && fin) {
        st->send_open = false;
        st->fin_pending = st->send_commit;
        stream_maybe_terminal(s, st);
    }
    stream_drop(st);
    session_exit(s);
    return rc;
}

wtq_result_t wtq_stream_reset(wtq_stream_t *st, uint32_t app_code)
{
    if (st == NULL)
        return WTQ_ERR_INVALID_ARG;
    if (!st->alive)
        return WTQ_ERR_CLOSED;
    if (!st->send_open && !st->fin_pending)
        return WTQ_ERR_STATE;

    wtq_session_t *s = st->session;
    session_enter(s);
    stream_hold(st);
    wtq_result_t rc = wtq_conn_wt_reset(s->conn, st->es, app_code);
    if (rc == WTQ_OK) {
        st->send_open = false;
        st->fin_pending = false;
        stream_maybe_terminal(s, st);
    }
    stream_drop(st);
    session_exit(s);
    return rc;
}

wtq_result_t wtq_stream_stop_sending(wtq_stream_t *st, uint32_t app_code)
{
    if (st == NULL)
        return WTQ_ERR_INVALID_ARG;
    if (!st->alive)
        return WTQ_ERR_CLOSED;
    if (!st->recv_open)
        return WTQ_ERR_STATE;

    wtq_session_t *s = st->session;
    session_enter(s);
    stream_hold(st);
    wtq_result_t rc = wtq_conn_wt_stop(s->conn, st->es, app_code);
    if (rc == WTQ_OK) {
        st->recv_open = false;
        stream_maybe_terminal(s, st);
    }
    stream_drop(st);
    session_exit(s);
    return rc;
}

wtq_result_t wtq_stream_abort(wtq_stream_t *st, uint32_t app_code)
{
    if (st == NULL)
        return WTQ_ERR_INVALID_ARG;
    if (!st->alive)
        return WTQ_ERR_CLOSED;
    if (!st->send_open && !st->fin_pending && !st->recv_open)
        return WTQ_ERR_STATE;

    wtq_session_t *s = st->session;
    session_enter(s);
    stream_hold(st);
    wtq_result_t rc = wtq_conn_wt_abort(s->conn, st->es, app_code);
    if (rc == WTQ_OK) {
        st->send_open = false;
        st->fin_pending = false;
        st->recv_open = false;
        stream_maybe_terminal(s, st);
    }
    stream_drop(st);
    session_exit(s);
    return rc;
}

static wtq_result_t stream_recv_enable(wtq_stream_t *st, bool enabled)
{
    if (st == NULL)
        return WTQ_ERR_INVALID_ARG;
    if (!st->alive)
        return WTQ_ERR_CLOSED;
    if (!st->recv_open)
        return WTQ_ERR_STATE;

    wtq_session_t *s = st->session;
    session_enter(s);
    wtq_result_t rc = wtq_conn_wt_recv_enable(s->conn, st->es, enabled);
    session_exit(s);
    return rc;
}

wtq_result_t wtq_stream_pause_receive(wtq_stream_t *st)
{
    return stream_recv_enable(st, false);
}

wtq_result_t wtq_stream_resume_receive(wtq_stream_t *st)
{
    return stream_recv_enable(st, true);
}

wtq_receive_pause_mode_t wtq_stream_receive_pause_mode(const wtq_stream_t *st)
{
    /* A static property of the transport backend (recv_enable presence +
     * capability bit), stable for the connection's life, so no lock and no
     * liveness requirement — but a NULL stream or one with no session has no
     * backend to report. */
    if (st == NULL || st->session == NULL)
        return WTQ_RECEIVE_PAUSE_UNSUPPORTED;
    return (wtq_receive_pause_mode_t)wtq_conn_recv_pause_mode(
        st->session->conn);
}

uint64_t wtq_stream_id(const wtq_stream_t *st)
{
    if (st == NULL)
        return WTQ_STREAM_ID_UNKNOWN;
    /* Read through while attached: an id assigned after open becomes
     * visible; stream_terminal froze st->id for the detached case. */
    return st->es != NULL ? wtq_estream_id(st->es) : st->id;
}

bool wtq_stream_is_bidi(const wtq_stream_t *st)
{
    return st != NULL && st->bidi;
}

bool wtq_stream_is_local(const wtq_stream_t *st)
{
    return st != NULL && st->local;
}

wtq_session_t *wtq_stream_session(const wtq_stream_t *st)
{
    return st != NULL ? st->session : NULL;
}

void wtq_stream_set_user(wtq_stream_t *st, void *user)
{
    if (st != NULL)
        st->user = user;
}

void *wtq_stream_get_user(const wtq_stream_t *st)
{
    return st != NULL ? st->user : NULL;
}
