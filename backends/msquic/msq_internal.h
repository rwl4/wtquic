#ifndef WTQ_BACKENDS_MSQUIC_INTERNAL_H
#define WTQ_BACKENDS_MSQUIC_INTERNAL_H

/*
 * MsQuic backend internals — shared between the backend's translation
 * units, never installed.
 *
 * THREADING MODEL
 *   MsQuic serializes all callbacks for one connection and never makes
 *   recursive callbacks, so per-connection state needs no locking. The
 *   entry points that run on application threads (env/listener open and
 *   close, client_connect) only touch state before the connection
 *   starts or after MsQuic guarantees quiescence (the Close calls
 *   block).
 *
 * CONNECTION TEARDOWN ORDER (the load-bearing sequence)
 *   MsQuic guarantees: every stream gets its SHUTDOWN_COMPLETE (and a
 *   SEND_COMPLETE for every accepted send, canceled if need be) BEFORE
 *   the connection's SHUTDOWN_COMPLETE, which is the last event ever
 *   delivered. The backend leans on that:
 *
 *   1. On SHUTDOWN_INITIATED_BY_{TRANSPORT,PEER} the engine is told the
 *      transport is gone (wtq_conn_on_conn_closed). From then on the
 *      engine calls NO driver ops (every engine input checks its closed
 *      flag first), so backend stream state may die safely afterwards.
 *   2. Stream SHUTDOWN_COMPLETE closes the HQUIC stream (StreamClose)
 *      and marks the backend stream transport-dead. A later top-level
 *      callback collects its record only after engine detachment and zero
 *      send references. Nested callback/driver frames prohibit collection.
 *   3. Connection SHUTDOWN_COMPLETE: feed wtq_conn_on_conn_closed once
 *      more (idempotent — covers locally-initiated shutdowns that get
 *      no INITIATED event), drop the backend's session reference inside
 *      the enter/leave bracket, then free remaining backend stream structs,
 *      ConnectionClose exactly once, and free the backend connection.
 *
 * SESSION LINKAGE (two owners, resolved by ordering)
 *   The backend holds one session reference from creation to step 3, so
 *   an app release can never destroy the session while MsQuic can still
 *   deliver an event. Because that reference is dropped inside the
 *   final enter/leave bracket, the deferred destroy runs on the worker
 *   thread with nothing else in flight; wtq_api_session_leave() returns
 *   true at most there, never in an intermediate batch.
 *
 * STREAM IDS
 *   The frozen driver SPI wants the QUIC stream id synchronously from
 *   open_uni/open_bidi, but MsQuic's StreamStart is always queued (it
 *   returns PENDING; GetParam(STREAM_ID) is INVALID_STATE until the op
 *   drains). The backend therefore computes the id itself — MsQuic
 *   assigns type + (count << 2) in StreamStart order, the backend is
 *   the only opener of local streams, and per-connection serialization
 *   fixes the order — and verifies every id against the stream's
 *   START_COMPLETE event, killing the connection on a mismatch.
 */

#include <pthread.h>
#include <stdatomic.h>

#include <wtquic/wtquic_msquic.h>

#include "api/api_internal.h"

#ifdef __cplusplus
extern "C" {
#endif

/* wtq_cfg_has() (struct_size-gated field presence) is shared with the core;
 * it lives in api/api_internal.h, included above. */

/*
 * MsQuic registers callbacks through a void * slot, so the handler has to
 * reach it without a direct function-to-object pointer conversion, which ISO
 * C forbids. Each helper stores its typed handler in a union and reads the
 * object member back: that read is a target-dependent reinterpretation of the
 * representation, not portable semantics guaranteed by the standard.
 *
 * It is valid for the MsQuic ABIs this backend supports because the void *
 * passed to SetCallbackHandler is the storage slot the API later dispatches
 * as that same handler, so the handler representation must fit that slot and
 * round-trip through it. The size assertions below pin that fit, turning an
 * unsupported representation into a compile error rather than a silent
 * truncation.
 *
 * The parameter types keep each conversion call checked: passing a stream
 * handler to the connection helper, or the reverse, does not compile. The
 * void * registration boundary itself cannot encode which HQUIC handle kind
 * the slot belongs to, so it cannot enforce that pairing.
 */
static inline void *wtq_msq_conn_cb_ptr(QUIC_CONNECTION_CALLBACK_HANDLER fn)
{
    union {
        QUIC_CONNECTION_CALLBACK_HANDLER fn;
        void *obj;
    } u = { .fn = fn };

    return u.obj;
}

static inline void *wtq_msq_stream_cb_ptr(QUIC_STREAM_CALLBACK_HANDLER fn)
{
    union {
        QUIC_STREAM_CALLBACK_HANDLER fn;
        void *obj;
    } u = { .fn = fn };

    return u.obj;
}

/* Each helper keeps its exact signature, the two handler types stay distinct,
 * and each handler representation fits the void * slot it is registered in. */
_Static_assert(_Generic(&wtq_msq_conn_cb_ptr,
                        void *(*)(QUIC_CONNECTION_CALLBACK_HANDLER): 1,
                        default: 0),
               "wtq_msq_conn_cb_ptr takes QUIC_CONNECTION_CALLBACK_HANDLER");
_Static_assert(_Generic(&wtq_msq_stream_cb_ptr,
                        void *(*)(QUIC_STREAM_CALLBACK_HANDLER): 1,
                        default: 0),
               "wtq_msq_stream_cb_ptr takes QUIC_STREAM_CALLBACK_HANDLER");
_Static_assert(_Generic((QUIC_CONNECTION_CALLBACK_HANDLER)0,
                        QUIC_STREAM_CALLBACK_HANDLER: 0,
                        default: 1),
               "connection and stream handler types must stay distinct");
_Static_assert(sizeof(QUIC_CONNECTION_CALLBACK_HANDLER) == sizeof(void *),
               "connection handler must fit the void * callback slot");
_Static_assert(sizeof(QUIC_STREAM_CALLBACK_HANDLER) == sizeof(void *),
               "stream handler must fit the void * callback slot");

/*
 * FROZEN v1 (07570ae) config layouts. These mirror EXACTLY the fields the
 * client/listener configs had before the managed-domain tail was added. The
 * bare *_cfg_init symbols write sizeof(one of these); the connect /
 * listener_start prefix checks require at least this size; and the ABI tests
 * allocate exactly this size. Deriving the v1 size from the CURRENT struct
 * (offsetof of the first v2 field) would instead let a future prefix change
 * enlarge the legacy write AND its test buffer together — hiding an overflow —
 * and could drift from the old struct's sizeof when a new tail field carries
 * stronger alignment. The static asserts below pin every current v1 field to
 * its frozen offset and require the v2 tail to begin at or after sizeof(v1)
 * (>=, not ==: alignment padding before the tail is legal).
 */
typedef struct wtq_msquic_client_cfg_v1 {
    uint32_t struct_size;
    const char *server_name;
    uint16_t port;
    bool insecure_skip_verify;
    const wtq_connect_config_t *connect;
    const wtq_session_events_t *events;
    void *user;
} wtq_msquic_client_cfg_v1_t;

typedef struct wtq_msquic_listener_cfg_v1 {
    uint32_t struct_size;
    const char *bind_address;
    uint16_t port;
    const char *cert_file;
    const char *key_file;
    const wtq_serve_config_t *paths;
    size_t path_count;
    const wtq_session_events_t *events;
    void *user;
} wtq_msquic_listener_cfg_v1_t;

/*
 * FROZEN v3 listener layout: the struct exactly as it stood when
 * webtransport_profile was its last field, i.e. what a caller compiled
 * against that release passes. Separate from the v1 shadow above and
 * derived the same way — spelled out rather than computed from the current
 * struct, so a future prefix change cannot silently move both together and
 * hide an overread.
 */
typedef struct wtq_msquic_listener_cfg_v3 {
    uint32_t struct_size;
    const char *bind_address;
    uint16_t port;
    const char *cert_file;
    const char *key_file;
    const wtq_serve_config_t *paths;
    size_t path_count;
    const wtq_session_events_t *events;
    void *user;
    wtq_msquic_accept_prepare_fn accept_prepare;
    wtq_msquic_accept_abandon_fn accept_abandon;
    wtq_msquic_transport_quiesced_fn on_transport_quiesced;
    uint32_t webtransport_profile;
} wtq_msquic_listener_cfg_v3_t;

/* Frozen v4 layout, immediately before path_stride was added to preserve
 * arrays of the now-extended wtq_serve_config_t. */
typedef struct wtq_msquic_listener_cfg_v4 {
    uint32_t struct_size;
    const char *bind_address;
    uint16_t port;
    const char *cert_file;
    const char *key_file;
    const wtq_serve_config_t *paths;
    size_t path_count;
    const wtq_session_events_t *events;
    void *user;
    wtq_msquic_accept_prepare_fn accept_prepare;
    wtq_msquic_accept_abandon_fn accept_abandon;
    wtq_msquic_transport_quiesced_fn on_transport_quiesced;
    uint32_t webtransport_profile;
    wtq_webtransport_profile_set_t webtransport_profiles;
} wtq_msquic_listener_cfg_v4_t;

/* FROZEN v1 environment config: the struct as it stood when tuning was its
 * last field, i.e. what a caller compiled before keep_alive_interval_ms
 * passes (including the old LP64 tail padding). The bare env_cfg_init symbol
 * writes sizeof(this), and the ABI tests allocate exactly this size. */
typedef struct wtq_msquic_env_cfg_v1 {
    uint32_t struct_size;
    const wtq_alloc_t *alloc;
    const QUIC_API_TABLE *existing_api;
    HQUIC existing_registration;
    const char *app_name;
    wtq_msquic_tuning_t tuning;
} wtq_msquic_env_cfg_v1_t;

_Static_assert(offsetof(wtq_msquic_env_cfg_t, _reserved_keep_alive) ==
                   offsetof(wtq_msquic_env_cfg_v1_t, tuning) +
                       sizeof(wtq_msquic_tuning_t),
               "the reserved slot follows tuning directly");
_Static_assert(offsetof(wtq_msquic_env_cfg_t, keep_alive_interval_ms) >=
                   sizeof(wtq_msquic_env_cfg_v1_t),
               "keep_alive_interval_ms overlaps the old env cfg's padding");

/* Complete layouts immediately before stream-budget configuration. */
typedef struct wtq_msquic_client_cfg_v2 {
    uint32_t struct_size;
    const char *server_name;
    uint16_t port;
    bool insecure_skip_verify;
    const wtq_connect_config_t *connect;
    const wtq_session_events_t *events;
    void *user;
    wtq_guard_t guard;
    wtq_msquic_transport_quiesced_fn on_transport_quiesced;
} wtq_msquic_client_cfg_v2_t;

typedef struct wtq_msquic_listener_cfg_v5 {
    uint32_t struct_size;
    const char *bind_address;
    uint16_t port;
    const char *cert_file;
    const char *key_file;
    const wtq_serve_config_t *paths;
    size_t path_count;
    const wtq_session_events_t *events;
    void *user;
    wtq_msquic_accept_prepare_fn accept_prepare;
    wtq_msquic_accept_abandon_fn accept_abandon;
    wtq_msquic_transport_quiesced_fn on_transport_quiesced;
    uint32_t webtransport_profile;
    wtq_webtransport_profile_set_t webtransport_profiles;
    size_t path_stride;
} wtq_msquic_listener_cfg_v5_t;

_Static_assert(offsetof(wtq_msquic_client_cfg_t, max_local_streams) >=
    sizeof(wtq_msquic_client_cfg_v2_t), "client budget overlaps old padding");
_Static_assert(offsetof(wtq_msquic_listener_cfg_t, max_local_streams) >=
    sizeof(wtq_msquic_listener_cfg_v5_t), "listener budget overlaps old padding");

/* Pin a field to the offset a FROZEN layout shadow records for it. Used for
 * every frozen generation, so the diagnostic names the field and both types
 * rather than one particular version. */
#define WTQ_MSQ_FROZEN_OFF(cur, frozen, f)                                   \
    _Static_assert(offsetof(cur, f) == offsetof(frozen, f),                 \
                   "field " #f " moved from its frozen offset in " #frozen)

WTQ_MSQ_FROZEN_OFF(wtq_msquic_client_cfg_t, wtq_msquic_client_cfg_v2_t, guard);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_client_cfg_t, wtq_msquic_client_cfg_v2_t, on_transport_quiesced);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v5_t, path_stride);

WTQ_MSQ_FROZEN_OFF(wtq_msquic_client_cfg_t, wtq_msquic_client_cfg_v1_t,
                   struct_size);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_client_cfg_t, wtq_msquic_client_cfg_v1_t,
                   server_name);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_client_cfg_t, wtq_msquic_client_cfg_v1_t, port);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_client_cfg_t, wtq_msquic_client_cfg_v1_t,
                   insecure_skip_verify);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_client_cfg_t, wtq_msquic_client_cfg_v1_t,
                   connect);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_client_cfg_t, wtq_msquic_client_cfg_v1_t, events);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_client_cfg_t, wtq_msquic_client_cfg_v1_t, user);
/* The v2 tail begins at or after the end of frozen v1 — >=, not ==, because an
 * ABI with stronger-aligned function pointers may pad before the tail. v1
 * remains fully contained in sizeof(v1); the tail is read at its own current
 * offset. (Equality would wrongly reject such a platform.) */
_Static_assert(offsetof(wtq_msquic_client_cfg_t, guard) >=
                   sizeof(wtq_msquic_client_cfg_v1_t),
               "client v2 tail must not begin before the end of frozen v1");

WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v1_t,
                   struct_size);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v1_t,
                   bind_address);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v1_t,
                   port);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v1_t,
                   cert_file);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v1_t,
                   key_file);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v1_t,
                   paths);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v1_t,
                   path_count);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v1_t,
                   events);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v1_t,
                   user);
/* >=, not ==: padding before the v2 tail is legal (see the client note). */
_Static_assert(offsetof(wtq_msquic_listener_cfg_t, accept_prepare) >=
                   sizeof(wtq_msquic_listener_cfg_v1_t),
               "listener v2 tail must not begin before the end of frozen v1");
/* The v3 profile field must sit AFTER the whole v2 managed-domain tail (past
 * frozen v1 too), so an old v2 caller's struct_size can never reach it and it
 * always gates to current — and immediately after on_transport_quiesced with
 * no gap, so no v2-caller padding is ever read as a profile. */
_Static_assert(offsetof(wtq_msquic_listener_cfg_t, webtransport_profile) ==
                   offsetof(wtq_msquic_listener_cfg_t, on_transport_quiesced) +
                       sizeof(wtq_msquic_transport_quiesced_fn),
               "listener v3 profile must directly follow the v2 tail");
_Static_assert(offsetof(wtq_msquic_listener_cfg_t, webtransport_profile) >=
                   sizeof(wtq_msquic_listener_cfg_v1_t),
               "listener v3 profile must begin at or after frozen v1");

/* Every v3 field sits where a v3 caller expects it. */
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   struct_size);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   bind_address);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   port);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   cert_file);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   key_file);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   paths);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   path_count);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   events);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   user);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   accept_prepare);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   accept_abandon);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   on_transport_quiesced);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v3_t,
                   webtransport_profile);

/*
 * The v4 set must begin at or after the END of a complete frozen v3 object.
 * This is the load-bearing pin: webtransport_profile is a uint32_t and v3
 * carries tail padding after it, so a uint32_t v4 field would have landed
 * INSIDE that padding and a v3 caller's struct_size would have exposed
 * uninitialised bytes as a capability set. The 8-byte alignment of the set
 * pushes it past the padding; this assert proves that on every ABI rather
 * than trusting it.
 */
_Static_assert(offsetof(wtq_msquic_listener_cfg_t, webtransport_profiles) >=
                   sizeof(wtq_msquic_listener_cfg_v3_t),
               "listener v4 set must begin at or after the end of frozen v3 "
               "- otherwise a v3 caller's tail padding reads as a set");

/* Every v4 field remains at the offset used by a v4 caller. */
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v4_t,
                   struct_size);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v4_t,
                   paths);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v4_t,
                   path_count);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v4_t,
                   webtransport_profile);
WTQ_MSQ_FROZEN_OFF(wtq_msquic_listener_cfg_t, wtq_msquic_listener_cfg_v4_t,
                   webtransport_profiles);
_Static_assert(offsetof(wtq_msquic_listener_cfg_t, path_stride) >=
                   sizeof(wtq_msquic_listener_cfg_v4_t),
               "listener v5 stride must follow the complete frozen v4");

/*
 * The public capability masks and the engine's internal masks are separate
 * types by design (the proto header never includes a public header), so the
 * conversion at this boundary is only safe while the bit values agree. Pin
 * every one of them, and pin the profile enum values they are derived from.
 */
_Static_assert((uint64_t)WTQ_WEBTRANSPORT_PROFILES_H3_CURRENT ==
                   (uint64_t)WTQ_H3_WT_PROFILES_CURRENT,
               "public/internal CURRENT profile mask must agree");
_Static_assert((uint64_t)WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_13_14_COMPAT ==
                   (uint64_t)WTQ_H3_WT_PROFILES_D13_14_COMPAT,
               "public/internal D13/14 profile mask must agree");
_Static_assert((uint64_t)WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_02_RFC9297_COMPAT ==
                   (uint64_t)WTQ_H3_WT_PROFILES_D02_RFC9297_COMPAT,
               "public/internal D02/RFC9297 profile mask must agree");
_Static_assert((uint64_t)WTQ_WEBTRANSPORT_PROFILES_ALL ==
                   (uint64_t)WTQ_H3_WT_PROFILES_ALL,
               "public/internal ALL profile mask must agree");
_Static_assert((int)WTQ_WEBTRANSPORT_PROFILE_H3_CURRENT ==
                   (int)WTQ_H3_WT_PROFILE_CURRENT,
               "public/internal CURRENT profile value must agree");
_Static_assert((int)WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_13_14_COMPAT ==
                   (int)WTQ_H3_WT_PROFILE_D13_14_COMPAT,
               "public/internal D13/14 profile value must agree");
_Static_assert((int)WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_02_RFC9297_COMPAT ==
                   (int)WTQ_H3_WT_PROFILE_D02_RFC9297_COMPAT,
               "public/internal D02/RFC9297 profile value must agree");
/* Member identity, not just the ALL aggregate. `ALL == a|b|c` alone does
 * NOT prove the three are distinct, so assert pairwise non-overlap and
 * non-zero explicitly, then the union. */
_Static_assert(WTQ_WEBTRANSPORT_PROFILES_H3_CURRENT != 0 &&
                   WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_13_14_COMPAT != 0 &&
                   WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_02_RFC9297_COMPAT != 0,
               "every profile mask member must be non-zero");
_Static_assert((WTQ_WEBTRANSPORT_PROFILES_H3_CURRENT &
                WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_13_14_COMPAT) == 0,
               "CURRENT and D13/14 masks must not overlap");
_Static_assert((WTQ_WEBTRANSPORT_PROFILES_H3_CURRENT &
                WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_02_RFC9297_COMPAT) == 0,
               "CURRENT and D02 masks must not overlap");
_Static_assert((WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_13_14_COMPAT &
                WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_02_RFC9297_COMPAT) == 0,
               "D13/14 and D02 masks must not overlap");
_Static_assert((int)WTQ_WEBTRANSPORT_PROFILE_H3_CURRENT !=
                       (int)WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_13_14_COMPAT &&
                   (int)WTQ_WEBTRANSPORT_PROFILE_H3_CURRENT !=
                       (int)WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_02_RFC9297_COMPAT &&
                   (int)WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_13_14_COMPAT !=
                       (int)WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_02_RFC9297_COMPAT,
               "profile enum values must be pairwise distinct");
_Static_assert((uint64_t)WTQ_WEBTRANSPORT_PROFILES_ALL ==
                   ((uint64_t)WTQ_WEBTRANSPORT_PROFILES_H3_CURRENT |
                    (uint64_t)WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_13_14_COMPAT |
                    (uint64_t)
                        WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_02_RFC9297_COMPAT),
               "public ALL must be exactly the union of its members");

/* Mirrors of the engine's accept-policy limits (wtq_conn copies the
 * table with these bounds at serve time). */
#define WTQ_MSQ_MAX_PATHS 4
#define WTQ_MSQ_MAX_PROTOS 8
#define WTQ_MSQ_PATH_CAP 128
#define WTQ_MSQ_PROTO_CAP 256

struct wtq_msquic_env {
    wtq_alloc_t alloc;
    const QUIC_API_TABLE *api;
    HQUIC registration;
    bool owns_api;
    bool owns_registration;
    char *app_name;          /* owned copy passed to RegistrationOpen */
    size_t app_name_size;    /* allocation size, for sized free */
    wtq_msquic_tuning_t tuning;
    /* The config's keep_alive_interval_ms, and whether its struct_size
     * covered the field: an absent one leaves the setting to MsQuic. */
    bool keep_alive_set;
    uint32_t keep_alive_interval_ms;

    /* Child tracking for the blocking close contract. mu guards the
     * lists, counts and the closing latch — held only for O(1)-ish
     * bookkeeping and the queue-only ConnectionShutdown calls, NEVER
     * across a blocking MsQuic close or an application callback. cv
     * signals conn_count reaching zero. */
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool closing;            /* refuse new listeners/clients/accepts */
    size_t conn_count;
    struct wtq_driver *conns;               /* intrusive, via env_* */
    struct wtq_msquic_listener *listeners;  /* intrusive, via env_next */
};

/* Pooled gather-record capacity; sends with more spans fall back to a
 * one-off allocation sized for the count. */
#define WTQ_MSQ_GATHER_SPANS 8
#define WTQ_MSQ_GATHER_CHUNK 16
/* Per-stream in-flight send floor: MsQuic queues unboundedly, so the
 * backend refuses (WOULD_BLOCK) beyond max(this, IDEAL_SEND_BUFFER_SIZE).
 * With SendBufferingEnabled=FALSE a SEND_COMPLETE is a FULL
 * acknowledgment, so the floor must cover bandwidth times the peer's
 * delayed-ACK window or a caller that fills it serializes at one
 * ACK-timer cycle per refused send; 64 KiB measurably did exactly
 * that for 64 KiB writes over loopback. */
#define WTQ_MSQ_SEND_BUDGET_MIN (1024u * 1024u)
/* Unfinalized datagram sends allowed in flight (same rationale). */
#define WTQ_MSQ_DGRAM_INFLIGHT_MAX 64

/* Discriminates the two SEND_COMPLETE contexts; first member of both
 * record types. */
struct wtq_msq_send_hdr {
    bool gather;
    bool flush_bytes;       /* nonempty reliable submission, not a FIN proof */
    bool flush_fin;
    uint64_t flush_epoch;
};

/* Transient shutdown transaction, owned by the active API stack frame. */
struct wtq_msq_flush_decision {
    struct wtq_msq_flush_decision *previous;
    bool loss;
    bool shutdown_complete;
};

/* One in-flight borrow-during-call send: the QUIC_BUFFER and a copy of
 * the bytes, alive until the stream's SEND_COMPLETE. */
struct wtq_msq_send_rec {
    struct wtq_msq_send_hdr h;   /* .gather = false */
    QUIC_BUFFER buf;
    size_t alloc_size;
    /* copied payload follows the struct */
};

/*
 * One in-flight gather send: the QUIC_BUFFER array MsQuic borrows until
 * SEND_COMPLETE. The span DATA is the application's, borrowed until the
 * engine's completion for the cookie — nothing here is copied. Pooled
 * (chunk-grown freelist) for the steady state; span counts above the
 * pooled capacity use a one-off allocation with the array in the tail.
 */
struct wtq_msq_gather_rec {
    struct wtq_msq_send_hdr h;   /* .gather = true */
    void *cookie;
    struct wtq_dstream *ds;      /* in-flight byte accounting */
    uint64_t bytes;
    size_t alloc_size;           /* 0 = pooled; else sized free */
    struct wtq_msq_gather_rec *next; /* pool freelist */
    QUIC_BUFFER *bufs;           /* inline_bufs, or the heap tail */
    QUIC_BUFFER inline_bufs[WTQ_MSQ_GATHER_SPANS];
};

struct wtq_msq_gather_chunk {
    struct wtq_msq_gather_chunk *next;
    struct wtq_msq_gather_rec recs[WTQ_MSQ_GATHER_CHUNK];
};

/* One in-flight datagram: the datagram-send contract is borrow-during-
 * call (the engine's association prefix lives on its stack), so the
 * bytes are copied here and the record lives until MsQuic reports a
 * FINAL send state for it — every accepted datagram gets exactly one,
 * canceled ones at connection shutdown included. */
struct wtq_msq_dgram_rec {
    QUIC_BUFFER buf;
    size_t alloc_size;
    /* copied prefix + payload bytes follow */
};

/* A retired record is collected at a later top-level callback boundary,
 * after transport shutdown, engine detach and all send completions. */
struct wtq_dstream {
    struct wtq_driver *drv;
    HQUIC stream;            /* NULL once the stream shut down */
    wtq_estream_t *ectx;     /* engine ctx; NULL = engine refused it */
    uint64_t ectx_generation;
    struct wtq_dstream *next;
    size_t send_refs;        /* cold and gather records, including empty sends */
    size_t flush_sends;      /* nonempty sends awaiting ACK/return */
    bool flush_fin;          /* accepted FIN awaiting graceful send shutdown */
    size_t flush_required_sends;
    uint64_t flush_epoch;    /* accepted supersession boundary, reset with ds */
    bool flush_wt_data;      /* classification retained across engine detach */
    bool flush_settling;
    bool flush_abort_complete;
    bool flush_shutdown_pending;
    bool flush_shutdown_graceful;
    bool flush_output_canceled; /* same-stream reliable output cannot commit */
    struct wtq_msq_flush_decision *flush_decision;
    bool shutdown_complete;
    bool terminal_pending;  /* whole-terminal input awaits a safe engine boundary */
    bool local_critical;    /* latched at open, never inferred after detach */
    bool pooled;
    bool occupied;
    bool credit_held;
    uint64_t generation;
    uint32_t slot;
    wtq_peer_admission_v2_t admission;
    struct wtq_dstream *admission_next;
    bool admission_resume_pending;
    uint64_t admission_reset_error, admission_stop_error;
    bool admission_reset_pending, admission_stop_pending, admission_stop_first;
    uint64_t id;
    uint64_t inflight_bytes; /* accepted gather bytes awaiting completion */
    uint64_t ideal_send;     /* last IDEAL_SEND_BUFFER_SIZE (0 = none) */
    bool send_blocked;       /* a gather was refused WOULD_BLOCK; armed
                                until the writable edge is delivered */
    bool is_local;
    bool is_bidi;
    bool fin_delivered;      /* engine got this stream's FIN already */
    /* Logical receive-pause state. StreamReceiveSetEnabled(FALSE) is
       asynchronous — MsQuic queues it, so a RECEIVE already behind it
       still fires — so the backend keeps this flag to arrest such a
       receive synchronously: while set, a data-bearing RECEIVE is
       rejected (TotalBufferLength = 0) instead of fed to the engine, and
       MsQuic holds the bytes for redelivery on resume. Published only
       after a successful StreamReceiveSetEnabled submission. */
    bool recv_disabled;
    bool recv_held_data;     /* while paused, a data-bearing RECEIVE was
                                arrested and left with MsQuic to redeliver
                                on resume; its FIN (if any) rides those
                                bytes, so a graceful shutdown seen while
                                this is set owes no separate FIN */
    bool fin_pending;        /* while paused, a FIN with nothing held to
                                redeliver (a pure zero-byte FIN, or a
                                PEER_SEND_SHUTDOWN with no held data) was
                                deferred; the backend replays it to the
                                engine exactly once on resume */
};

struct wtq_msq_admission_snapshot {
    struct wtq_dstream *ds;
    uint64_t generation;
};

static inline bool wtq_msq_peer_record(const struct wtq_dstream *ds)
{
    return ds->pooled && !ds->is_local;
}

/* Backend connection context (the driver SPI's wtq_driver_t). */
struct wtq_driver {
    wtq_alloc_t alloc;
    const QUIC_API_TABLE *api;
    HQUIC conn;
    wtq_session_t *session;  /* backend-held reference; NULL once dropped */
    struct wtq_dstream *streams;
    /* Peer range first, independent WT local range, CONNECT, then criticals. */
    struct wtq_dstream *peers;
    struct wtq_msq_admission_snapshot *admission_snapshot;
    wtq_stream_plan_v1_t stream_plan;
    wtq_stream_budget_t budget;
    uint32_t max_local_streams;
    struct wtq_dstream *admission_head, *admission_tail;
    uint64_t peer_generation;
    bool bounded_admission;
    struct wtq_dstream *admission_borrowed;
    unsigned callback_depth;
    unsigned api_depth;
    atomic_bool sweeping;
    struct wtq_msq_gather_rec *gather_free;
    struct wtq_msq_gather_chunk *gather_chunks;
    int pending_sends;       /* send records awaiting SEND_COMPLETE
                                (cold and gather both — the close flush
                                gate waits for all of them) */
    /* One session per connection: includes all cold protocol output and
     * application gathers. Counts obligations, not historical sends/bytes. */
    size_t flush_sends, flush_fins;
    size_t flush_settlements, flush_decisions;
    bool flush_failed;       /* sticky accepted-output loss, never reset */
    int dgram_inflight;      /* datagram records awaiting a final state */
    uint64_t dgram_max;      /* transport datagram limit (0 = disabled) */
    uint64_t local_uni_count;  /* local streams opened, by type — the */
    uint64_t local_bidi_count; /* id-computation counters */
    /* The FIRST-CAUSAL tuple staged for the error record. Once
     * close_kind is assigned the whole tuple is immutable — later
     * transport events must never rewrite the cause. */
    uint16_t close_kind;     /* wtq_error_kind_t (NONE = nothing staged) */
    uint64_t close_err;      /* causal wire/app code */
    int64_t close_status;    /* causal native MsQuic status */
    bool close_cleanup;      /* the local shutdown was post-terminal
                                CLEANUP (session already over), not a
                                causal error: stage no record for it */
    /* The LATEST transport-event code, kept separately for the legacy
     * terminal input (engine close_code). event_err_set records whether
     * any transport event delivered one: at completion the latest event
     * code wins when present, else the staged local causal code. */
    uint64_t event_err;
    bool event_err_set;
    bool close_remote;
    /* Environment-close intent, handed from the env-closing thread to
     * the MsQuic worker. One of two cross-thread members (the other is
     * `abandon`): the worker consumes it (atomic exchange) before
     * classifying any shutdown event, so the causal tuple itself is
     * mutated exclusively on the connection's serialization domain. */
    atomic_bool env_close_req;
    bool is_client;
    bool shutdown_started;   /* worker-side ConnectionShutdown issued
                                (env_close may add its own idempotent
                                one without setting this) */
    bool shutdown_when_flushed; /* shut down at pending_sends == 0 */
    atomic_bool abandon;     /* opened-but-never-started/published cleanup:
                                the close-time SHUTDOWN_COMPLETE is ignored
                                WITHOUT entering the guard (no session is
                                attached, no events fire), and the
                                wtq_msq_conn_abandon() caller is the single
                                owner of the driver free. Set by that caller
                                before ConnectionClose; consumed by the terminal
                                callback, which MsQuic may deliver on a worker
                                thread — hence atomic (release store / acquire
                                load), like env_close_req. */

    /* Managed-domain contract (all zero = legacy callback-only). Copied
     * from the client/listener cfg at connect/accept. The guard brackets
     * every callback dispatch (guard.ctx is the caller's lane, outliving
     * this driver); the quiescence hook fires once at SHUTDOWN_COMPLETE
     * before the backend session-ref drop. */
    wtq_guard_t guard;
    wtq_msquic_transport_quiesced_fn on_transport_quiesced;
    void *quiesced_user;

    /* environment tracking (guarded by env->mu; env NULL = untracked,
     * e.g. backend-internal unit rigs) */
    wtq_msquic_env_t *env;
    struct wtq_driver *env_next;
    struct wtq_driver *env_prev;
};

/* Publish before provider submission: synchronous completions may reenter.
 * A refused submission has no callback and rolls back exactly its additions. */
static inline bool wtq_msq_flush_begin(struct wtq_dstream *ds, bool bytes, bool fin)
{
    if (bytes) {
        ds->flush_sends++; ds->drv->flush_sends++;
        ds->flush_required_sends++;
    }
    bool new_fin = fin && !ds->flush_fin;
    if (new_fin) { ds->flush_fin = true; ds->drv->flush_fins++; }
    return new_fin;
}

static inline void wtq_msq_flush_rollback(struct wtq_dstream *ds,
    bool bytes, bool new_fin)
{
    if (bytes) {
        ds->flush_sends--; ds->drv->flush_sends--;
        ds->flush_required_sends--;
    }
    if (new_fin) { ds->flush_fin = false; ds->drv->flush_fins--; }
}

static inline void wtq_msq_flush_fail(struct wtq_driver *drv)
{
    drv->flush_failed = true;
    /* Session-owned history survives this driver's free, including a loss
     * discovered after the session's terminal callback has already run. */
    if (drv->session) wtq_api_session_local_flush_failed(drv->session);
}

static inline bool wtq_msq_flush_pending(const struct wtq_driver *drv)
{
    return drv->flush_sends || drv->flush_fins || drv->flush_settlements ||
        drv->flush_decisions;
}

static inline void wtq_msq_flush_discard(struct wtq_dstream *ds)
{
    if (ds->flush_required_sends || ds->flush_fin || ds->flush_settling ||
        ds->flush_decision) wtq_msq_flush_fail(ds->drv);
    if (ds->flush_fin) { ds->flush_fin = false; ds->drv->flush_fins--; }
    /* Byte obligations retire with their records, even after engine detach. */
}

static inline bool wtq_msq_flush_is_wt(struct wtq_dstream *ds)
{
    return !ds->local_critical && (ds->is_local || ds->is_bidi) &&
        (ds->flush_wt_data ||
        wtq_estream_is_wt_data_v1(ds->ectx, ds));
}

static inline void wtq_msq_flush_settle(struct wtq_dstream *ds)
{
    if (ds->flush_settling && ds->flush_abort_complete &&
        !ds->send_refs && !ds->flush_decision) {
        ds->flush_settling = false;
        ds->drv->flush_settlements--;
    }
}

static inline void wtq_msq_flush_withdraw(struct wtq_dstream *ds)
{
    /* Never clear loss history. A new epoch supersedes only older records. */
    if (ds->flush_epoch == UINT64_MAX) { wtq_msq_flush_fail(ds->drv); return; }
    ds->flush_epoch++;
    ds->flush_required_sends = 0;
    if (ds->flush_fin) { ds->flush_fin = false; ds->drv->flush_fins--; }
    if (!ds->flush_settling) {
        ds->flush_settling = true;
        ds->drv->flush_settlements++;
    }
    wtq_msq_flush_settle(ds);
}

static inline void wtq_msq_flush_cancel_loss(struct wtq_dstream *ds)
{
    if (ds->flush_decision) ds->flush_decision->loss = true;
    else wtq_msq_flush_fail(ds->drv);
}

static inline void wtq_msq_flush_complete(struct wtq_dstream *ds,
    const struct wtq_msq_send_hdr *h, bool canceled)
{
    if (canceled && (h->flush_bytes || h->flush_fin))
        ds->flush_output_canceled = true;
    bool required = h->flush_epoch == ds->flush_epoch;
    if (canceled && required && (h->flush_bytes || h->flush_fin)) {
        wtq_msq_flush_cancel_loss(ds);
        if (h->flush_fin && ds->flush_fin) {
            ds->flush_fin = false;
            ds->drv->flush_fins--;
        }
    }
    if (h->flush_bytes) {
        ds->flush_sends--; ds->drv->flush_sends--;
        if (required) ds->flush_required_sends--;
    }
}

struct wtq_msquic_listener {
    wtq_alloc_t alloc;
    wtq_msquic_env_t *env;
    struct wtq_msquic_listener *env_next; /* env tracking (env->mu) */
    struct wtq_msquic_listener *env_prev;
    bool tracked;            /* still on the env list (env->mu) */
    HQUIC listener;
    HQUIC configuration;     /* server config, credentials loaded */
    wtq_session_events_t events; /* applied to every accepted session */
    void *user;
    /* Managed-domain admission + quiescence (copied from the cfg; all
     * NULL = legacy). accept_abandon is required iff accept_prepare set. */
    wtq_msquic_accept_prepare_fn accept_prepare;
    wtq_msquic_accept_abandon_fn accept_abandon;
    wtq_msquic_transport_quiesced_fn on_transport_quiesced;
    /* Legacy singleton source, kept only so a caller that set just this
     * field still derives a one-member set. */
    int webtransport_profile;
    /* The NORMALISED capability set every accepted connection advertises.
     * Authoritative; selection from the peer's settings happens per
     * connection in the engine. */
    wtq_h3_wt_profile_set_t webtransport_profiles;
    wtq_stream_plan_v1_t stream_plan;
    size_t path_count;
    struct {
        char path[WTQ_MSQ_PATH_CAP + 1];
        char protos[WTQ_MSQ_PROTO_CAP + WTQ_MSQ_MAX_PROTOS]; /* NUL-joined */
        const char *proto_ptr[WTQ_MSQ_MAX_PROTOS];
        size_t proto_count;
        bool require;
        bool accept_without_offer;
        uint32_t origin_policy;
        const char *origin_ptr[WTQ_CONN_MAX_ORIGINS];
        size_t origin_count;
    } paths[WTQ_MSQ_MAX_PATHS];
    char origin_storage[WTQ_CONN_ORIGIN_STORAGE_TOTAL];
};

/* msq_settings.c — tuning to QUIC_SETTINGS (values + IsSet bits). */
void wtq_msq_settings_init(QUIC_SETTINGS *qs,
                           const wtq_msquic_tuning_t *tuning);
/* The settings every ConfigurationOpen under env passes: the tuning
 * translation plus the environment's keepalive, when it has one. */
void wtq_msq_env_settings_init(QUIC_SETTINGS *qs,
                               const struct wtq_msquic_env *env);

/* msq_env.c — child tracking (all take env->mu internally).
 * conn_register returns false when the environment is closing (the
 * caller must refuse the connection); unregister is exactly-once per
 * registered child and clears the child's env backlink. */
/* Accept-registration for inbound connections: refuse when closing,
 * else publish session + connection handle + list membership in one
 * critical section. The tracked list never contains a driver without
 * a shutdown-capable handle. */
bool wtq_msq_env_conn_accept(wtq_msquic_env_t *env,
                             struct wtq_driver *drv,
                             wtq_session_t *session, HQUIC conn);
bool wtq_msq_env_conn_register(wtq_msquic_env_t *env,
                               struct wtq_driver *drv);
void wtq_msq_env_conn_unregister(struct wtq_driver *drv);
bool wtq_msq_env_listener_register(wtq_msquic_env_t *env,
                                   struct wtq_msquic_listener *l);
void wtq_msq_env_listener_unregister(struct wtq_msquic_listener *l);

/* msq_listener.c — stop + free WITHOUT env-list bookkeeping (the
 * caller already detached it); blocks for in-flight accepts. */
void wtq_msq_listener_free(struct wtq_msquic_listener *l);

/* msq_conn.c */
uint64_t wtq_msq_now_us(void);
const wtq_driver_ops_t *wtq_msq_driver_ops(void);
struct wtq_driver *wtq_msq_conn_new(const wtq_alloc_t *alloc,
                                    const QUIC_API_TABLE *api,
                                    bool is_client);
/* Free the backend connection: sweep stream structs, ConnectionClose
 * (when drv->conn is still set), free. The session linkage must already
 * be dropped. */
void wtq_msq_conn_free(struct wtq_driver *drv);

/* Discard a connection that was opened but never successfully started or
 * published (no session attached): mark it abandoned so the synchronous
 * SHUTDOWN_COMPLETE that ConnectionClose delivers is ignored without entering
 * the guard, then free it here as the single owner. Use this instead of
 * wtq_msq_conn_free() on the client-connect failure paths, where a caller may
 * hold the guard across the connect and the re-entrant callback would
 * otherwise deadlock (guard held) or double-free (guard absent). */
void wtq_msq_conn_abandon(struct wtq_driver *drv);

/*
 * Stage a CAUSAL local error {LOCAL, code, MSQUIC, status} for the
 * transport-error record — the one entry point for every direct local
 * shutdown cause (environment close, backend invariant failure, engine
 * conn_close). First cause wins: a no-op once a cause is staged or the
 * shutdown was classified as post-terminal cleanup.
 */
void wtq_msq_conn_stage_local_cause(struct wtq_driver *drv, uint64_t code,
                                    int64_t status);
/* Consume the env-thread request on-domain before classifying a terminal. */
void wtq_msq_conn_consume_env_close(struct wtq_driver *drv);

/*
 * Deliver the staged causal tuple to the engine (write-once there),
 * immediately before a terminal input. Shared by every delivery path —
 * initiated events, SHUTDOWN_COMPLETE, and direct causal shutdown sites
 * (stream-ID divergence) — so they cannot drift apart. An un-attributed
 * non-cleanup completion is classified {LOCAL, latest event code}.
 */
void wtq_msq_conn_put_error_detail(struct wtq_driver *drv);
/* The connection event handler (client: via ConnectionOpen; server: via
 * SetCallbackHandler at accept). Context is the struct wtq_driver. */
QUIC_STATUS QUIC_API wtq_msq_conn_callback(HQUIC conn, void *ctx,
                                           QUIC_CONNECTION_EVENT *ev);
/* Leave the session bracket; on deferred destroy drop the linkage.
 * Otherwise apply the shutdown policy (terminal session -> shut the
 * connection down once pending sends flush). */
void wtq_msq_conn_leave_and_poll(struct wtq_driver *drv);
/* Return a gather record (from the pool or a one-off allocation). */
void wtq_msq_gather_put(struct wtq_driver *drv,
                        struct wtq_msq_gather_rec *rec);

/* msq_stream.c */
/* Called only at callback entry under the serialization guard. Never frees
 * the entering callback's borrowed record, or anything in nested frames. */
void wtq_msq_stream_collect(struct wtq_driver *drv,
                            const struct wtq_dstream *borrowed);
/* Deliver the writable edge for a budget-blocked stream: called where
 * budget frees (SEND_COMPLETE) or the ceiling grows (ideal-size
 * advice). No-op unless armed and the stream still has engine + session
 * linkage. */
void wtq_msq_stream_writable_check(struct wtq_driver *drv,
                                   struct wtq_dstream *ds);

QUIC_STATUS QUIC_API wtq_msq_stream_callback(HQUIC stream, void *ctx,
                                             QUIC_STREAM_EVENT *ev);
struct wtq_dstream *wtq_msq_stream_new(struct wtq_driver *drv,
                                       bool is_local, bool is_bidi,
                                       uint64_t id);
struct wtq_dstream *wtq_msq_stream_reserve(struct wtq_driver *drv,
    uint32_t slot, bool local, bool bidi, uint64_t id);
void wtq_msq_stream_unreserve(struct wtq_driver *drv, struct wtq_dstream *ds);
wtq_result_t wtq_msq_stream_plan(const wtq_msquic_tuning_t *tuning,
    uint32_t local, bool client, wtq_stream_plan_v1_t *out);
wtq_result_t wtq_msq_session_create_bounded(struct wtq_driver *drv,
    const wtq_api_session_cfg_t *cfg, const wtq_msquic_tuning_t *tuning,
    wtq_session_t **out);
wtq_result_t wtq_msq_stream_input(struct wtq_dstream *ds,
    const uint8_t *data, size_t len, bool fin, size_t *consumed);

#ifdef __cplusplus
}
#endif

#ifdef WTQ_MSQ_TESTING
/* Test-only (white-box builds compile the backend sources with this
 * define; no shipped library carries it): fail the next N accept-path
 * ConnectionSetConfiguration calls to drive the unwind. */
#include <stdatomic.h>
extern _Atomic int wtq_msq_test_fail_set_configuration;
/* Force a post-admission failure at a chosen stage so accept_abandon can be
 * exercised on every documented path: 1=driver alloc, 2=session create,
 * 3=serve, 4=env-closing refusal. Consumed once per accept. */
extern _Atomic int wtq_msq_test_fail_admit_stage;
#endif

#endif /* WTQ_BACKENDS_MSQUIC_INTERNAL_H */
