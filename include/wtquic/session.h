#ifndef WTQ_SESSION_H
#define WTQ_SESSION_H

/*
 * WebTransport session.
 *
 * A session is created by a backend entry point (or, in tests, over a
 * fake transport) and delivers everything through the typed callbacks
 * in wtq_session_events_t. The API is callback-first: events fire from
 * transport context; there is no event queue to poll.
 *
 * HANDLE LIFETIME
 *   The creator owns one reference; wtq_session_release() drops it and
 *   the last release destroys the session (releasing from inside any
 *   callback is legal — the free is deferred until the callback stack
 *   unwinds). After the terminal event (on_closed / on_refused /
 *   on_failed) a still-referenced handle is dead-but-valid: operations
 *   return WTQ_ERR_CLOSED; queries stay usable; the final release
 *   frees. Every wtq_stream_add_ref also pins the session, so a
 *   RETAINED stream can never outlive its session's memory; a stream
 *   handle the app never retained needs no such pin (it is unusable by
 *   definition once the session is gone).
 *
 * THREADING (the minimum contract every backend guarantees)
 *   Events for one session never fire concurrently — the backend
 *   serializes them, and that serialization is the session's ONE
 *   domain. Every wtq_session_* / wtq_stream_* operation on a session
 *   or its streams — including add_ref/release and the queries — must
 *   run inside that domain: nothing here is internally locked or
 *   atomic. Calls from inside the session's own callbacks are always
 *   legal (full reentrancy); an operation from anywhere else must not
 *   run concurrently with callback dispatch or with any other
 *   operation on the same session.
 *
 *   How an application enters the domain from OUTSIDE a callback is
 *   backend-defined; consult the backend's header for what it
 *   provides. On the MsQuic backend (<wtquic/wtquic_msquic.h>) an
 *   UNGUARDED session is callback-only: operations run solely inside
 *   that session's callbacks, with one documented exception after
 *   wtq_msquic_env_close() returns. A session created with a
 *   wtq_guard_t (below) widens this — while the caller holds the guard
 *   it may run that session's operations from ANY thread, because the
 *   guard IS the domain the backend brackets its callbacks with.
 */

#include "error.h"
#include "types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct wtq_session wtq_session_t;
typedef struct wtq_stream wtq_stream_t;

/* Why establishment failed (on_failed). */
typedef enum wtq_connect_failure {
    WTQ_CONNECT_FAILURE_NO_WT_SUPPORT = 1, /* peer lacks WebTransport */
    WTQ_CONNECT_FAILURE_NO_SUBPROTOCOL = 2, /* required subprotocol not
                                               negotiable */
    WTQ_CONNECT_FAILURE_BAD_RESPONSE = 3,  /* malformed peer response */
    WTQ_CONNECT_FAILURE_CONNECTION = 4,    /* the connection failed
                                              before establishment */
} wtq_connect_failure_t;

typedef enum wtq_session_status {
    WTQ_SESSION_STATUS_CONNECTING = 0,
    WTQ_SESSION_STATUS_ESTABLISHED,
    WTQ_SESSION_STATUS_DRAINING, /* peer asked for graceful shutdown;
                                    traffic still flows */
    WTQ_SESSION_STATUS_CLOSED,   /* terminal (was established) */
    WTQ_SESSION_STATUS_FAILED,   /* terminal (never established) */
} wtq_session_status_t;

/* Evidence supporting the passive reliable-output observation below. */
typedef enum wtq_local_flush_mode {
    WTQ_LOCAL_FLUSH_UNSUPPORTED = 0,
    WTQ_LOCAL_FLUSH_TRANSPORT = 1,
    WTQ_LOCAL_FLUSH_ACKNOWLEDGED = 2
} wtq_local_flush_mode_t;

/* Both queries require this session's serialization domain. A managed caller
 * must TRY its own guard without waiting; lane contention is its own result,
 * and no WT state may be read until entry succeeds. Inside callbacks the
 * domain is already held: do not relock a nonrecursive guard.
 *
 * local_flush observes presently required accepted reliable bytes and FIN,
 * including stream prefaces, session setup/capsules and generated protocol-control
 * output. Datagrams are excluded. This implementation has one WT session per
 * connection. There is no protocol pump, transport call, allocation, callback
 * or wait. Later submissions may immediately invalidate an OK observation.
 * Upper-layer retained output must be composed under the same domain.
 *
 * Explicitly accepted application send cancellation, or lawful peer STOP of
 * an ordinary WT data stream, may supersede that generation's remaining
 * payload/FIN intent. Its borrows, deferred submissions and abort ownership
 * must settle before OK; an in-flight cancellation decision remains pending.
 * This is cancellation settlement, NOT delivery of withdrawn bytes, FIN or
 * RESET. ACKNOWLEDGED evidence applies only to non-superseded output. Refused
 * cancellation withdraws nothing; partial failure is not successful settlement.
 * Receive-only abort cannot settle outgoing output. Internal/control loss and
 * unexplained cancellation are never authorized by an abort flag alone.
 *
 * Results: INVALID_ARG for NULL; BACKEND after unexpected accepted-output loss
 * (sticky even on retained terminal handles); CLOSED on a
 * terminal handle without recorded output loss; STATE before establishment;
 * UNSUPPORTED without capability;
 * WOULD_BLOCK while bytes/FIN remain; OK otherwise. Refused submissions create
 * no obligation. Intentional cancellation cannot clear an earlier loss.
 * ACKNOWLEDGED evidence is conservative: peer ACK latency can delay OK beyond
 * local transmission. Neither mode promises peer application consumption.
 * This is local API policy, not session drain or a new wire guarantee (QUIC
 * stream/FIN/reset semantics: RFC 9000 ss3.1,4.4,4.5). The capability query is
 * also usable on a retained terminal handle; NULL reports UNSUPPORTED. */
WTQ_API wtq_local_flush_mode_t wtq_session_local_flush_mode(
    const wtq_session_t *session);
WTQ_API wtq_result_t wtq_session_local_flush(const wtq_session_t *session);

/*
 * Caller-owned serialization-domain guard (optional; whether a backend
 * honors it is backend-defined — see the backend header). When a session
 * is created with a guard, the backend calls enter(ctx) BEFORE dispatching
 * any of that session's events and leave(ctx) AFTER the dispatch unwinds,
 * so the caller's own lock becomes the session's ONE domain (see THREADING
 * above). The guarded EXTENSION to the callback-only confinement contract:
 * while that lock is held, the caller may additionally run this session's
 * wtq_session_* / wtq_stream_* operations from any thread.
 *
 * CONTRACT
 *   - enter and leave are BOTH NULL (no guard) or BOTH non-NULL.
 *   - ctx must OUTLIVE the backend object bound to the session — it is the
 *     caller's lock/lane, never a per-connection object: the backend may
 *     call leave(ctx) after a callback has freed the per-connection state,
 *     so it copies {leave, ctx} before dispatch. The last dispatch the
 *     backend brackets is the session's terminal callback (and, on MsQuic,
 *     the transport-quiescence hook that fires under the guard right after
 *     it); ctx must stay valid through that final leave.
 *   - Legal lock order is guard -> any backend-internal lock. The caller
 *     must NEVER hold the guard across a blocking teardown call (e.g.
 *     wtq_msquic_env_close / wtq_msquic_listener_stop), which waits on the
 *     backend workers that must themselves take the guard.
 */
typedef struct wtq_guard {
    void (*enter)(void *ctx);
    void (*leave)(void *ctx);
    void *ctx;
} wtq_guard_t;

/*
 * A peer's abort of one direction of a WebTransport stream: RESET_STREAM on
 * the direction the peer sends, or STOP_SENDING on the one we send.
 *
 * The library classifies the received QUIC error code and nothing else; it
 * never infers why the peer chose it. Classification (draft-ietf-webtrans-
 * http3-16 section 4.4, "Resetting Data Streams", and section 6, "Session
 * Termination"; the same code points in drafts -13 to -15):
 *
 *   WTQ_STREAM_ABORT_ORIGIN_APPLICATION  the code lies in the range reserved
 *       for WT_APPLICATION_ERROR and is not one of its skipped codepoints;
 *       app_code is the 32-bit application error code, 0 included.
 *   WTQ_STREAM_ABORT_ORIGIN_SESSION_GONE the code is exactly WT_SESSION_GONE
 *       (0x170d7b68): a protocol-level code saying the reset was caused by
 *       session termination. The library does not end the session on it and
 *       does not promise that a session terminal follows.
 *   WTQ_STREAM_ABORT_ORIGIN_PROTOCOL     any other code the transport
 *       reported. The stream is still reset, with no application error code.
 *   WTQ_STREAM_ABORT_ORIGIN_UNKNOWN      the transport did not report a code
 *       for this abort. Nothing about its cause is known.
 *
 * Every field the library stamps is written: app_code is 0 unless origin is
 * APPLICATION, and wire_code is 0 when origin is UNKNOWN. Values outside the
 * listed sets may be added; a consumer that does not know a value treats it
 * as UNKNOWN.
 *
 * BORROWED: the record is valid only for the duration of the callback.
 * Read a field only when struct_size covers it whole; later fields are
 * appended. The size and alignment follow the platform's uint64_t: 24
 * bytes in every supported data model, aligned to 8 or, where uint64_t is
 * 4-aligned inside a struct (i686), to 4.
 */
#define WTQ_STREAM_ABORT_RESET 1u /* peer ended its sending direction */
#define WTQ_STREAM_ABORT_STOP  2u /* peer refused our sending direction */

#define WTQ_STREAM_ABORT_ORIGIN_UNKNOWN      0u
#define WTQ_STREAM_ABORT_ORIGIN_APPLICATION  1u
#define WTQ_STREAM_ABORT_ORIGIN_SESSION_GONE 2u
#define WTQ_STREAM_ABORT_ORIGIN_PROTOCOL     3u

typedef struct wtq_stream_abort {
    uint32_t struct_size; /* bytes the library filled */
    uint32_t direction;   /* WTQ_STREAM_ABORT_RESET or _STOP */
    uint32_t origin;      /* WTQ_STREAM_ABORT_ORIGIN_* */
    uint32_t app_code;    /* the application code when origin is APPLICATION */
    uint64_t wire_code;   /* the code as received; 0 when origin is UNKNOWN */
} wtq_stream_abort_t;

/* The frozen first layout, through wire_code. */
#define WTQ_STREAM_ABORT_V0_SIZE \
    (offsetof(wtq_stream_abort_t, wire_code) + sizeof(uint64_t))

/*
 * Typed event callbacks. Set struct_size (use WTQ_SESSION_EVENTS_INIT)
 * so the struct can grow without breaking old callers; NULL members are
 * skipped. `user` is the pointer given at session creation.
 *
 * Exactly one terminal event fires per session: on_closed when an
 * established session ends (however it ends — a close from either side,
 * clean stream end, abrupt reset, or connection failure), on_refused /
 * on_failed when establishment never completed. By the time on_closed
 * fires, every live stream has already received its on_stream_closed.
 *
 * BORROWED DATA: subprotocol/reason/data pointers are valid only for
 * the duration of the callback — copy what must outlive it.
 */
typedef struct wtq_session_events {
    uint32_t struct_size;

    /* The session is up. subprotocol is the negotiated value ("" when
     * none was negotiated). */
    void (*on_established)(wtq_session_t *session, wtq_str_t subprotocol,
                           void *user);
    /* Client only: the server answered with a non-success status. */
    void (*on_refused)(wtq_session_t *session, uint16_t http_status,
                       void *user);
    /* Establishment failed for a non-HTTP reason. */
    void (*on_failed)(wtq_session_t *session, wtq_connect_failure_t why,
                      void *user);
    /* The peer requested graceful shutdown. Advisory: streams and
     * datagrams keep working; finish up and close soon. */
    void (*on_draining)(wtq_session_t *session, void *user);
    /* THE terminal event for an established session. clean is true for
     * an orderly close (a close message or clean end from either side),
     * false for abrupt termination. code/reason are the application
     * close data (0/"" when none was carried). */
    void (*on_closed)(wtq_session_t *session, uint32_t code,
                      const uint8_t *reason, size_t reason_len,
                      bool clean, void *user);

    /* The peer opened a stream. The handle is valid until its
     * on_stream_closed returns; call wtq_stream_add_ref to retain it
     * beyond that. */
    void (*on_stream_opened)(wtq_session_t *session, wtq_stream_t *stream,
                             bool bidi, void *user);
    /* Incoming stream payload, delivered as the transport's own buffer
     * (zero copy) and consumed when the callback returns. len may be 0
     * (bare end-of-stream). fin means the peer finished this stream's
     * data. */
    void (*on_stream_data)(wtq_session_t *session, wtq_stream_t *stream,
                           const uint8_t *data, size_t len, bool fin,
                           void *user);
    /* The peer abruptly ended the stream's incoming direction.
     * app_code is the peer's application error code (0 when it did not
     * carry one, so 0 alone does not tell those apart; on_stream_abort
     * does). A bidirectional stream's outgoing direction remains usable.
     * Not called for an abort delivered through on_stream_abort. */
    void (*on_stream_reset)(wtq_session_t *session, wtq_stream_t *stream,
                            uint32_t app_code, void *user);
    /* The peer asked us to stop sending on this stream. The stream
     * remains usable until reset or finished; typically respond with
     * wtq_stream_reset() — or wtq_stream_abort() on transports where an
     * exact single-half reset of a fully-open bidi is unsupported
     * (wtq_stream_reset returns WTQ_ERR_UNSUPPORTED there). An opted-in send
     * commit stream instead closes without commit after this notification.
     * app_code is as for on_stream_reset. Not called for an abort delivered
     * through on_stream_abort. */
    void (*on_stream_stop)(wtq_session_t *session, wtq_stream_t *stream,
                           uint32_t app_code, void *user);
    /* THE terminal event for a stream: both directions are done (or
     * the session/connection ended). Fires exactly once per stream;
     * afterwards an un-retained handle is gone. */
    void (*on_stream_closed)(wtq_session_t *session, wtq_stream_t *stream,
                             void *user);

    /* A wtq_stream_send() completed: the send's data buffers belong to
     * the application again. Fires exactly once per accepted send —
     * canceled=true when the stream/session/connection ended first. */
    void (*on_send_complete)(wtq_session_t *session, void *send_ctx,
                             bool canceled, void *user);
    /* A datagram arrived. data points into the received buffer —
     * borrowed for the duration of the callback, never copied. */
    void (*on_datagram)(wtq_session_t *session, const uint8_t *data,
                        size_t len, void *user);

    /* A send this stream refused with WTQ_ERR_WOULD_BLOCK can be
     * retried: the transport released in-flight budget or raised its
     * buffering advice. Edge-triggered — fires once per
     * blocked-to-writable transition and re-arms on the next
     * WTQ_ERR_WOULD_BLOCK. Backends without send budgeting never fire
     * it; a NULL member is skipped like any other. */
    void (*on_stream_writable)(wtq_session_t *session,
                               wtq_stream_t *stream, void *user);

    /* Opted-in local UNI only: the peer ACKed every native stream byte
     * (including transport framing) AND FIN. Success-only, exactly once before
     * on_stream_closed; buffer return is independent. Reset/abort, peer STOP
     * or teardown winning first suppresses this event. The outcome is final
     * before entry. Reentrant release/close is legal; this stream's terminal
     * callback and the session terminal callback wait until it returns. */
    void (*on_stream_send_committed)(wtq_session_t *session,
                                     wtq_stream_t *stream, void *user);

    /* The peer aborted one direction of a stream, classified (see
     * wtq_stream_abort_t). When this member is set and the table's
     * struct_size covers it, it is called INSTEAD of on_stream_reset or
     * on_stream_stop for that abort: never both, never in addition. The
     * stream-state effects are those of the replaced event: a RESET closes
     * the receive direction, a STOP on an opted-in send commit stream
     * closes it without commit, and the stream otherwise stays usable.
     * Reentrant reset, close, release and session close are legal.
     *
     * Never delivered after the session's terminal event, and never for the
     * CONNECT stream: its end is the session terminal.
     *
     * Detecting support: initialize the table with
     * wtq_session_events_init_ex(), then test
     * WTQ_SESSION_EVENTS_COVERS(&events, on_stream_abort) before setting
     * this member. A library without it stamps a smaller struct_size; do
     * not raise it. WTQ_SESSION_EVENTS_INIT stamps this header's size and so
     * cannot detect an older library. */
    void (*on_stream_abort)(wtq_session_t *session, wtq_stream_t *stream,
                            const wtq_stream_abort_t *rec, void *user);
} wtq_session_events_t;

#define WTQ_SESSION_EVENTS_INIT \
    { (uint32_t)sizeof(wtq_session_events_t), 0, 0, 0, 0, 0, \
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }

/* True when a table initialized by wtq_session_events_init_ex() covers
 * `member` whole, so the library reads it. */
#define WTQ_SESSION_EVENTS_COVERS(events, member)                         \
    ((size_t)(events)->struct_size >=                                     \
     offsetof(wtq_session_events_t, member) +                             \
         sizeof(((const wtq_session_events_t *)0)->member))

/* Bare symbol preserves the frozen v1 extent through on_stream_writable.
 * The sized entry initializes min(caller_size, current_size), stamps bytes
 * written if the size field fits, and leaves future caller tails untouched. */
WTQ_API void wtq_session_events_init(wtq_session_events_t *events);
WTQ_API void wtq_session_events_init_ex(wtq_session_events_t *events,
                                       size_t caller_size);
#define wtq_session_events_init(events) \
    wtq_session_events_init_ex((events), sizeof(wtq_session_events_t))

/*
 * What this session's transport backend guarantees to observe of a peer's
 * stream aborts. Each bit is a guarantee for EVERY attributable WebTransport
 * stream abort on this session, not a peer feature, a negotiated result, a
 * stream's state or a past success:
 *
 *   WTQ_ABORT_OBSERVES_RESET_CODE  every peer RESET_STREAM is reported with
 *       the peer's code (an abort record's origin is never UNKNOWN for a
 *       reset).
 *   WTQ_ABORT_OBSERVES_STOP_EVENT  every peer STOP_SENDING is reported.
 *   WTQ_ABORT_OBSERVES_STOP_CODE   ... with the peer's code. Implies
 *       WTQ_ABORT_OBSERVES_STOP_EVENT.
 *
 * Without a bit, that fact may be missing for some or all aborts: an abort
 * that is reported without its code says WTQ_STREAM_ABORT_ORIGIN_UNKNOWN,
 * never a fabricated 0. Fixed when the session is created; readable on a
 * retained handle after the session ended; no allocation, callback, I/O or
 * locking. NULL, and a backend that states nothing, return 0. Consumers
 * ignore bits they do not know.
 *
 * Two different compatibility boundaries:
 *   - on_stream_abort is detected at run time through the extent
 *     wtq_session_events_init_ex() stamps, so a consumer built against this
 *     header still works on an older library (it gets the legacy events);
 *   - this function is a new exported symbol. A consumer that calls it
 *     needs this library or newer at build, link and load time; there is no
 *     weak or looked-up fallback. WTQ_HAVE_SESSION_ABORT_OBSERVABILITY marks
 *     a header that declares it.
 */
#define WTQ_HAVE_SESSION_ABORT_OBSERVABILITY 1

#define WTQ_ABORT_OBSERVES_RESET_CODE 1u
#define WTQ_ABORT_OBSERVES_STOP_EVENT 2u
#define WTQ_ABORT_OBSERVES_STOP_CODE  4u

WTQ_API uint32_t wtq_session_abort_observability(const wtq_session_t *session);

typedef enum wtq_send_commit_mode {
    WTQ_SEND_COMMIT_UNSUPPORTED = 0,
    WTQ_SEND_COMMIT_LOCAL_UNI_ACK_FIN_RESETTABLE = 1
} wtq_send_commit_mode_t;

/* Immutable backend contract, not stream status. NULL is unsupported.
 * Ordinary reset before ACK+FIN is not reliable-prefix RESET_STREAM_AT. */
WTQ_API wtq_send_commit_mode_t wtq_session_send_commit_mode(
    const wtq_session_t *session);

/*
 * The WebTransport-over-HTTP/3 wire profile a connection speaks. Two
 * notions are kept strictly apart:
 *
 *   CONFIGURED CAPABILITY SET — what an endpoint may advertise and may
 *     accept. A server configures a set (see
 *     wtq_webtransport_profile_set_t and the MsQuic listener config) and
 *     advertises every member of it at once. A client configures a single
 *     requested profile; its connect request stays a singleton.
 *
 *   SELECTED PROFILE — the one profile actually in force. It is chosen
 *     ONCE, from the profiles both peers advertised in their control-stream
 *     settings, by an explicit newest-first precedence. Selection happens
 *     before the extended CONNECT is processed, and never changes
 *     afterwards. Query the outcome with
 *     wtq_session_webtransport_profile().
 *
 * The extended-CONNECT :protocol token and any draft headers VALIDATE the
 * selected profile; they never choose it. Several draft generations share
 * the bare "webtransport" token, so a token cannot identify a generation on
 * its own.
 *
 * There is NO automatic fallback and NO retry: if the peers share no
 * profile, the session simply does not establish. Zero-initialised and
 * older callers get WTQ_WEBTRANSPORT_PROFILE_H3_CURRENT, exactly as before.
 *
 * wtquic implements THREE profiles. H3_CURRENT and H3_DRAFT_13_14_COMPAT do
 * not provide stock-browser compatibility (see COMPATIBILITY.md).
 */
typedef enum wtq_webtransport_profile {
    /*
     * The active draft-16 profile (the default; zero-initialised
     * connects get this):
     *   - extended CONNECT :protocol = "webtransport-h3"
     *   - the draft-16 WebTransport-enabled control signal
     */
    WTQ_WEBTRANSPORT_PROFILE_H3_CURRENT = 0,

    /*
     * Opt-in native-H3 compatibility profile (drafts 13/14 WebTransport
     * SETTINGS dialect), for peers such as proxygen/moxygen and the
     * picoquic h3zero family:
     *   - extended CONNECT :protocol = "webtransport"
     *   - the drafts 13/14 WebTransport max-sessions control signal
     *   - no WT flow-control settings, so WT flow control stays disabled.
     * Note: in the current architecture bare "webtransport" also names
     * capsule-based WebTransport; this profile is safe only because it is
     * EXPLICIT and paired with the historical H3 SETTINGS dialect above.
     */
    WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_13_14_COMPAT = 1,
    /*
     * draft-02 WebTransport signaling and the 8-bit outbound stream-error
     * contract, carried over RFC 9297 datagrams. Live interoperability is
     * proven against exact Google Chrome 152.0.7977.66; Firefox 155 is
     * source-coherent only, with no live exact-binary row yet, and no
     * Safari claim is made. Deliberately NOT byte-faithful draft-02/-05:
     * the legacy datagram codepoint 0xffd277 is never EMITTED, and an
     * incoming 0xffd277 may be observed as an unknown/ignored setting but
     * never counts as D02 support. No datagram context/registration is
     * used, and D07 0xc671706a is never emitted. Selection comes from peer
     * SETTINGS only, an Origin is required, and there is no heuristic
     * fallback.
     */
    WTQ_WEBTRANSPORT_PROFILE_H3_DRAFT_02_RFC9297_COMPAT = 2
} wtq_webtransport_profile_t;

/*
 * A SET of the profiles above — an endpoint's configured capabilities.
 *
 * Membership is spelled with explicit constants rather than a shift macro:
 * a generic 1u << p would be undefined behaviour for an out-of-range
 * profile value. There is deliberately no "none" member: an empty set is
 * expressed as 0, and the absence of a selection is reported through the
 * result of wtq_session_webtransport_profile(), never through a sentinel
 * profile value (WTQ_WEBTRANSPORT_PROFILE_H3_CURRENT is numeric zero and
 * could not be told apart from one).
 */
typedef uint64_t wtq_webtransport_profile_set_t;

#define WTQ_WEBTRANSPORT_PROFILES_H3_CURRENT \
    UINT64_C(0x1)
#define WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_13_14_COMPAT \
    UINT64_C(0x2)
#define WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_02_RFC9297_COMPAT \
    UINT64_C(0x4)
/* Every profile this build knows. */
#define WTQ_WEBTRANSPORT_PROFILES_ALL                                     \
    (WTQ_WEBTRANSPORT_PROFILES_H3_CURRENT |                               \
     WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_13_14_COMPAT |                    \
     WTQ_WEBTRANSPORT_PROFILES_H3_DRAFT_02_RFC9297_COMPAT)

/*
 * The profile this session actually selected.
 *
 *   WTQ_OK               *profile_out holds the selected profile. Valid
 *                        from inside on_established onwards, including on
 *                        a retained handle after the session has ended.
 *   WTQ_ERR_STATE        no selection yet (before start, while connecting,
 *                        or after a failure that never established).
 *   WTQ_ERR_INVALID_ARG  session or profile_out is NULL.
 *
 * On any failure *profile_out is left untouched, so a caller can never
 * mistake "not selected yet" for the zero-valued current profile.
 *
 * THREADING: this is a session query and obeys the normal session-domain
 * rule stated at the top of this header exactly like the other queries
 * below — for a guarded session, an outside thread still enters the domain
 * by holding the caller guard. "Read-only" here means only that it reports
 * stored state: it mutates nothing and changes no callback accounting.
 */
WTQ_API wtq_result_t wtq_session_webtransport_profile(
    const wtq_session_t *session, wtq_webtransport_profile_t *profile_out);

/*
 * Client connect parameters (what to CONNECT to and which application
 * subprotocols to offer). Strings are copied during the call.
 *
 * ABI: struct_size versions this. The frozen v1 prefix ends at
 * `require_subprotocol`; `webtransport_profile` is a v2 tail field that
 * begins AT the frozen v1 sizeof (never inside v1's tail padding, so an
 * old caller's struct_size can never expose uninitialised padding as the
 * profile). Zero (a partial or absent tail) means H3_CURRENT.
 *
 * WTQ_CONNECT_CONFIG_INIT and the wtq_connect_config_init(cfg) header
 * macro initialize the caller's compiled size. The bare initializer symbol
 * stays frozen to v1; wtq_connect_config_init_ex accepts an explicit size.
 */
typedef struct wtq_connect_config {
    uint32_t struct_size;
    const char *authority;            /* required, e.g. "example.com" */
    const char *path;                 /* required, e.g. "/app" */
    const char *origin;               /* required by D02; otherwise optional */
    const char *const *subprotocols;  /* offered, in preference order */
    size_t subprotocol_count;
    bool require_subprotocol;         /* fail unless one is selected */
    /* Filler that pushes the v2 tail past v1's natural tail padding: a
     * bare uint32_t would align into that padding (offset 52 on LP64),
     * which an old caller's struct_size=sizeof(v1) would then expose as
     * uninitialised. With this filler `webtransport_profile` begins at
     * sizeof(v1) — asserted in session.c. Reserved; must stay zero. */
    uint32_t _reserved_v1_tail;
    /* ---- v2 tail (begins at sizeof(v1)) ---- */
    uint32_t webtransport_profile;    /* wtq_webtransport_profile_t;
                                         0 = H3_CURRENT */
} wtq_connect_config_t;

/* The frozen v1 shadow struct is INTERNAL (with layout static-asserts in
 * session.c); the bare wtq_connect_config_init writes
 * exactly sizeof(v1), so an old binary that linked it is never written
 * past its smaller object. It is deliberately NOT part of the public
 * surface. */

#define WTQ_CONNECT_CONFIG_INIT \
    { (uint32_t)sizeof(wtq_connect_config_t), 0, 0, 0, 0, 0, 0, 0, 0 }

/*
 * Initialise a connect config. Same ABI rule as the MsQuic cfgs:
 *   - wtq_connect_config_init(cfg): the header macro forwards the CONCRETE
 *     type size (sizeof(wtq_connect_config_t)) so new source gets a config
 *     initialised for its compiled version (profile field included), and
 *     cfg_init(NULL) stays a compiling no-op.
 *   - wtq_connect_config_init_ex(cfg, struct_size): initialises exactly
 *     struct_size bytes (clamped) and records that size.
 * The bare symbol is FROZEN to the v1 prefix; &wtq_connect_config_init is
 * the frozen v1 initialiser, &wtq_connect_config_init_ex the sized one.
 */
WTQ_API void wtq_connect_config_init(wtq_connect_config_t *cfg);
WTQ_API void wtq_connect_config_init_ex(wtq_connect_config_t *cfg,
                                        size_t struct_size);
/* Concrete type size so cfg_init(NULL) still compiles and stays a no-op. */
#define wtq_connect_config_init(cfg) \
    wtq_connect_config_init_ex((cfg), sizeof(wtq_connect_config_t))

typedef enum wtq_origin_policy_mode {
    /* Preserve legacy CURRENT/D13 behavior: do not inspect Origin. This is
     * invalid for a listener that advertises the D02 compatibility profile. */
    WTQ_ORIGIN_POLICY_UNSET = 0,
    /* Accept one valid tuple origin; reject the opaque serialized origin
     * "null". */
    WTQ_ORIGIN_POLICY_ALLOW_ANY_NON_OPAQUE = 1,
    /* Accept one valid serialized origin only when its bytes exactly match an
     * entry in allowed_origins. No canonicalization or wildcard matching. */
    WTQ_ORIGIN_POLICY_ALLOWLIST = 2,
    /* Accept one valid tuple origin or the opaque serialized origin "null". */
    WTQ_ORIGIN_POLICY_ALLOW_ANY_INCLUDING_NULL = 3
} wtq_origin_policy_mode_t;

/*
 * One server path registration: which request path to accept, which
 * subprotocols it supports, and its Origin authorization policy.
 *
 * Any non-UNSET policy requires a present, syntactically valid, single
 * RFC 6454 serialized origin on every request, regardless of the selected
 * WebTransport profile. A listener advertising the D02/RFC9297 profile must
 * configure a non-UNSET policy for every path; otherwise listener/serve
 * configuration fails with WTQ_ERR_INVALID_ARG.
 *
 * ALLOWLIST entries are copied before the configuration call returns. They
 * are compared byte-for-byte, case-sensitively, with no URI normalization,
 * wildcard, suffix, or same-site matching. Each entry must be one serialized
 * origin or "null". Limits are 8 entries and 512 copied bytes per path,
 * 320 bytes per entry, and 1024 copied bytes across the connection.
 *
 * A request whose CONNECT carries no WT-Available-Protocols offers nothing to
 * select from. With require_subprotocol it is refused (400) like an offer
 * with no overlap, unless accept_without_offer is set: then it is accepted
 * with no subprotocol selected (the 2xx carries no WT-Protocol, and the
 * session's subprotocol is empty). An offer with no overlap is refused either
 * way. Without require_subprotocol every request is accepted, selected or not.
 *
 * ABI: the frozen v1 prefix ends at require_subprotocol. The reserved field
 * occupies v1 tail padding so origin_policy begins at or after sizeof(v1).
 * Older and zero-initialized callers therefore behave as UNSET. The v3 tail,
 * accept_without_offer, begins at the v2 sizeof (the end of
 * allowed_origin_count); an older or zero-initialized caller leaves it
 * false.
 */
typedef struct wtq_serve_config {
    uint32_t struct_size;
    const char *path;                 /* exact match */
    const char *const *subprotocols;  /* supported (server order) */
    size_t subprotocol_count;
    bool require_subprotocol;         /* refuse when no overlap */
    uint32_t _reserved_v1_tail;       /* frozen v1 padding; ignored */
    /* ---- v2 tail (begins at or after sizeof frozen v1) ---- */
    uint32_t origin_policy;           /* wtq_origin_policy_mode_t */
    const char *const *allowed_origins;
    size_t allowed_origin_count;
    /* ---- v3 tail (begins at the v2 sizeof) ---- */
    bool accept_without_offer;        /* with require_subprotocol: accept a
                                         request that offers nothing */
} wtq_serve_config_t;

#define WTQ_SERVE_CONFIG_INIT \
    { (uint32_t)sizeof(wtq_serve_config_t), 0, 0, 0, 0, 0, 0, 0, 0, 0 }

WTQ_API void wtq_serve_config_init(wtq_serve_config_t *cfg);
WTQ_API void wtq_serve_config_init_ex(wtq_serve_config_t *cfg,
                                      size_t struct_size);
/* Concrete type size keeps wtq_serve_config_init(NULL) a compiling no-op.
 * The bare symbol selected by &wtq_serve_config_init remains the frozen v1
 * initializer; use &_ex for a current-size function pointer. */
#define wtq_serve_config_init(cfg) \
    wtq_serve_config_init_ex((cfg), sizeof(wtq_serve_config_t))

/* --- lifetime ----------------------------------------------------------- */

WTQ_API void wtq_session_add_ref(wtq_session_t *session);
WTQ_API void wtq_session_release(wtq_session_t *session);

/* Immutable receive contract of the actual provider, queried in the session's
 * serialized domain. Requires both outputs; valid outputs are reset to
 * zero/UNSUPPORTED on failure. NULL arguments return INVALID_ARG. Legacy or
 * unknown or accounted-only providers return UNSUPPORTED even if they pause.
 * OK certifies bounded admission as well as 65535-byte callback quantum,
 * FLOW_CONTROLLED pause and exact bytes/FIN continuation. MsQuic qualifies
 * every accepted stream-budget configuration: every permitted resident peer
 * stream has independent backing, separate from bounded local WT streams.
 * Native peer stream credit remains charged through retained terminal handles.
 * Network.framework remains unqualified (delivery-only stream pause).
 * No allocation, callbacks or I/O. Facts remain available on a retained terminal
 * session. The quantum is not a total provider-memory bound. */
WTQ_API wtq_result_t wtq_session_receive_contract(const wtq_session_t *session,
    size_t *max_callback_bytes, wtq_receive_pause_mode_t *pause_mode);

/* Service bounded stream admission in the session's serialization domain,
 * after enclosing application/bridge work has returned. Nested calls defer.
 * OK means processed or deferred, not that all waiting streams were admitted.
 * A native resume failure returns BACKEND and retains a retry obligation for
 * a later safe pass, without repeating stream-opened. Automatic dispatch also
 * retains that obligation; it does not spin or override an application pause.
 * NULL is INVALID_ARG, unqualified providers UNSUPPORTED, terminal CLOSED. */
WTQ_API wtq_result_t wtq_session_service_stream_admission(wtq_session_t *session);

/* Resident reservation limits, not cumulative stream IDs or native grants.
 * WT live gauges count engine owners; residency also includes pending starts
 * and retained terminal handles. HTTP requests include CONNECT (including the
 * client's local CONNECT). HTTP critical counts only inbound critical owners.
 * api_retained_terminal counts both initiators. peer_wt_waiting counts
 * classified, established peer WT streams awaiting engine/API admission,
 * including publication deferred by an enclosing callback. Application
 * receive pause is not waiting. Counters saturate at UINT64_MAX. Reserved
 * fields are always zero. */
typedef struct wtq_stream_budget {
    uint32_t struct_size;
    uint32_t peer_unidi_stream_count;
    uint32_t peer_bidi_stream_count;
    uint32_t max_local_streams;
    uint32_t engine_capacity;
    uint32_t api_capacity;
    uint32_t native_capacity;
    uint32_t reserved0;
    uint64_t capacity_bytes;
    uint32_t peer_uni_resident;
    uint32_t peer_bidi_resident;
    uint32_t local_resident;
    uint32_t api_retained_terminal;
    uint32_t peer_wt_live;
    uint32_t local_wt_live;
    uint32_t http_critical_live;
    uint32_t http_request_live;
    uint32_t peer_wt_waiting;
    uint32_t local_high_water;
    uint32_t peer_high_water;
    uint32_t reserved1;
    uint64_t local_open_blocked;
    uint64_t admission_resume_failures;
} wtq_stream_budget_t;

/* Frozen complete v1 prefix, through admission_resume_failures. */
#define WTQ_STREAM_BUDGET_V1_SIZE 104u
#define WTQ_STREAM_BUDGET_INIT \
    { (uint32_t)sizeof(wtq_stream_budget_t), 0, 0, 0, 0, 0, 0, 0, \
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }

/* Serialized, non-advancing snapshot: no allocation, callbacks or I/O.
 * Caller sets struct_size, at least WTQ_STREAM_BUDGET_V1_SIZE. Copies only
 * min(caller size, library size), preserving struct_size and unknown tails.
 * NULL/undersized arguments return INVALID_ARG; an unqualified provider
 * (including Network.framework) returns UNSUPPORTED. Errors leave every
 * output byte untouched. Terminal gauges and counters freeze after the initial
 * engine close processing, before API stream teardown and the session's
 * terminal callback. Receive-drain engine owners can still count as WT live;
 * handles made terminal by that API teardown are not yet counted as retained
 * terminal. This is not a post-quiescence occupancy report. The frozen values
 * remain queryable on a retained terminal session; later releases do not
 * update them.
 *
 * capacity_bytes is the actual fixed stream-capacity allocation request size,
 * including library alignment and admission scratch, limited to 64 MiB. It
 * excludes base session storage, send payload/descriptors, native buffering
 * and opaque allocator overhead; it is not a total connection-memory bound. */
WTQ_API wtq_result_t wtq_session_stream_budget(
    const wtq_session_t *session, wtq_stream_budget_t *out);

/* --- session lifecycle --------------------------------------------------- */

/*
 * Close the session with an application code and optional reason
 * (reason_len <= 1024 -> WTQ_ERR_TOO_LARGE). Delivers on_closed
 * (clean=true) before returning; every open stream gets its
 * on_stream_closed first. WTQ_ERR_STATE unless established/draining.
 */
WTQ_API wtq_result_t wtq_session_close(wtq_session_t *session,
                                       uint32_t code,
                                       const uint8_t *reason,
                                       size_t reason_len);

/* Ask the peer to wind down gracefully. Local state does not change;
 * traffic continues. */
WTQ_API wtq_result_t wtq_session_drain(wtq_session_t *session);

/* --- streams -------------------------------------------------------------- */

/*
 * Open a stream on the established session. The returned handle is
 * valid until its on_stream_closed returns (retain with
 * wtq_stream_add_ref). Qualified MsQuic sessions return WTQ_ERR_WOULD_BLOCK
 * with NULL output and no native open when max_local_streams is exhausted.
 * Pending starts and retained terminal handles remain charged. After terminal,
 * send-completion or final handle-release activity, service stream admission
 * at a safe serialized root, then retry once; do not spin. Native peer credit
 * can still delay transmission after a successful local open. Unqualified
 * providers may return WTQ_ERR_STREAM_LIMIT for their own pool/credit limits.
 * WTQ_ERR_CLOSED after the session ended.
 */
WTQ_API wtq_result_t wtq_session_open_uni(wtq_session_t *session,
                                          wtq_stream_t **stream_out);
WTQ_API wtq_result_t wtq_session_open_bidi(wtq_session_t *session,
                                           wtq_stream_t **stream_out);

/* --- datagrams ------------------------------------------------------------ */

/*
 * Send a datagram (the spans concatenated; count <= 8). Borrow-during-
 * call: buffers are the caller's again when this returns. Returns
 * WTQ_ERR_TOO_LARGE over wtq_session_datagram_max_size(),
 * WTQ_ERR_DGRAM_DISABLED when datagrams are unavailable,
 * WTQ_ERR_WOULD_BLOCK when the transport's queue is momentarily full,
 * WTQ_ERR_CLOSED after the session ended.
 */
WTQ_API wtq_result_t wtq_session_send_datagram(wtq_session_t *session,
                                               const wtq_span_t *spans,
                                               size_t count);

/*
 * Largest datagram payload currently sendable (the transport's limit
 * minus wtquic's per-datagram association overhead; it can change with
 * path MTU). 0 usually means datagrams are unavailable — but on an
 * active session it can also mean "only an empty datagram fits", and
 * an empty send still succeeds. wtq_session_send_datagram's
 * WTQ_ERR_DGRAM_DISABLED is the availability signal.
 */
WTQ_API size_t wtq_session_datagram_max_size(const wtq_session_t *session);

/* --- queries -------------------------------------------------------------- */

WTQ_API wtq_session_status_t wtq_session_status(const wtq_session_t *session);

/*
 * The FIRST CAUSAL transport-level terminal error, dual-fidelity.
 *
 * The caller sets out->struct_size; the library copies the record's
 * leading bytes up to that size (fields beyond it are left untouched).
 * The record is SEALED at the session's first terminal transition:
 * immediately before on_failed / on_refused / on_closed fires, either
 * the causal error latched earlier or an explicit NONE is locked in,
 * and no later transport event can change it. The value read inside
 * those callbacks or any time after (same serialization domain) is
 * therefore final; kind == WTQ_ERR_KIND_NONE means the session ended
 * without a transport-level cause. Before any terminal event it also
 * reports kind == WTQ_ERR_KIND_NONE.
 *
 * Returns WTQ_ERR_INVALID_ARG when session/out is NULL or
 * out->struct_size cannot hold the `kind` field (the minimum is
 * offsetof(kind) + sizeof(kind) bytes).
 */
WTQ_API wtq_result_t wtq_session_transport_error(
    const wtq_session_t *session, wtq_transport_error_t *out);
/* Negotiated subprotocol ("" when none); borrowed until the session is
 * destroyed. */
WTQ_API wtq_str_t wtq_session_subprotocol(const wtq_session_t *session);

typedef struct wtq_connect_request_metadata {
    uint32_t struct_size;
    uint32_t reserved0;       /* library writes zero */
    wtq_str_t authority;
    wtq_str_t path;
} wtq_connect_request_metadata_t;

#define WTQ_CONNECT_REQUEST_METADATA_INIT \
    { (uint32_t)sizeof(wtq_connect_request_metadata_t), 0u, \
      { NULL, 0 }, { NULL, 0 } }

/* Exact, counted accepted CONNECT :authority and :path, without normalization
 * or URI validation. Both spans are nonempty on success; neither is promised
 * NUL termination. Peer-asserted metadata is not authenticated routing policy.
 * The immutable connection-owned bytes remain valid until session destruction,
 * including on a retained terminal server handle. Callable in on_established
 * under the ordinary session serialization-domain/guard rules.
 *
 * Initialize struct_size before calling. The v1 floor ends after the complete
 * path field: smaller or straddled outputs are WTQ_ERR_INVALID_ARG, as are NULL
 * arguments. Future-larger outputs preserve struct_size and their unknown tail.
 * Client, pre-establishment, refused and failed sessions return WTQ_ERR_STATE.
 * Every error leaves all output bytes untouched. No path matching policy is
 * changed: configured paths still match the entire accepted :path exactly. */
WTQ_API wtq_result_t wtq_session_connect_request_metadata(
    const wtq_session_t *session, wtq_connect_request_metadata_t *out);

WTQ_API void wtq_session_set_user(wtq_session_t *session, void *user);
WTQ_API void *wtq_session_get_user(const wtq_session_t *session);

#ifdef __cplusplus
}
#endif

#endif /* WTQ_SESSION_H */
