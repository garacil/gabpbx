/*
 * GABPBX -- Germán Aracil Boned PBX.
 *
 * Copyright (C) 2008 - present, Germán Luis Aracil Boned <garacilb@gmail.com>
 *
 * GABPBX was first created in 2008 by
 * Germán Luis Aracil Boned <garacilb@gmail.com>.
 *
 * Copyleft: GABPBX is free software, distributed under the terms of
 * the GNU General Public License Version 2.
 */

/*! \file
 * \brief chan_sofia shared internal definitions.
 *
 * Internal header for the chan_sofia driver and the modules split out under
 * channels/sofia/. Holds types/globals/prototypes shared across those translation
 * units. NOT a public API — private to the chan_sofia build.
 */

#ifndef CHAN_SOFIA_INTERNAL_H
#define CHAN_SOFIA_INTERNAL_H

#include "gabpbx/channel.h"	/* AST_MAX_CONTEXT / AST_MAX_EXTENSION */
#include "gabpbx/pbx.h"		/* enum ast_extension_states */
#include "gabpbx/acl.h"		/* struct ast_ha */
#include "gabpbx/frame.h"	/* struct ast_codec_pref */
#include "gabpbx/netsock2.h"	/* struct ast_sockaddr */

#include "gabpbx/stringfields.h"	/* AST_STRING_FIELD / AST_DECLARE_STRING_FIELDS */
#include "gabpbx/linkedlists.h"	/* AST_LIST_HEAD_NOLOCK */
#include "gabpbx/lock.h"		/* ast_mutex_t */
#include "gabpbx/dnsmgr.h"	/* struct ast_dnsmgr_entry */
#include "gabpbx/config.h"	/* struct ast_variable */

#include <sofia-sip/sip.h>	/* sip_t */
#include <sofia-sip/su.h>	/* su_root_t */
#include <sofia-sip/nua.h>	/* nua_handle_t, nua_t */

struct sofia_pvt;  /* full definition below */
struct sofia_contact;  /* full definition below */
struct sofia_peer;  /* full definition below */

/* Cross-module helpers defined in chan_sofia.c, used by the split-out modules. */
void sofia_get_source_addr(sip_t const *sip, struct ast_sockaddr *addr);
int sofia_subscription_contact(const char *target_uri, const struct ast_sockaddr *hint, const char *user,
	char *buf, size_t len);
int sofia_peer_subscription_contact(struct sofia_peer *peer, const char *target, const char *route,
	char *buf, size_t len);
int sofia_dispatch_to_root_thread(void (*callback)(void *), void *data);
/* Post the outbound INVITE for a single-contact call (extracted from sofia_call; the push
 * wake-up resume sends its deferred INVITE through it). Caller holds the CHANNEL lock,
 * pvt->nh is set, no pvt/peer lock held. preset_callid (optional) forces the SIP Call-ID. */
int sofia_post_invite(struct sofia_pvt *pvt, struct ast_channel *ast, const char *preset_callid);
/* Fork one INVITE per live contact of pvt->peer (the sofia_call live>1 engine, extracted).
 * Caller holds the channel lock (ast_call / the push multi-ring resume). When
 * pvt->sip_callid is set (push resume) every branch carries it as its Call-ID so the
 * phones dedup against the announced push uuid; empty (every normal call) = stack default
 * per branch, byte-identical to the pre-extraction behavior. push_hold: a push assist will
 * wake more devices, so an empty fork waits for them. Returns 0 with >=1 INVITE posted,
 * -1 when none could be. */
int sofia_fork_dial(struct sofia_pvt *pvt, int push_hold);
/* End a push assist's hold on the fork; ends the call if every branch already failed. */
void sofia_fork_push_hold_release(struct sofia_pvt *pvt);
void sofia_fork_push_hold_live_only(struct sofia_pvt *pvt, char inst[][128], int n);
/* Push multi-ring late append: add ONE branch to the still-unanswered fork for a device
 * whose wake REGISTER arrived after the fork was posted (channel lock held; refuses after
 * winner pick / answer / the decided end of the call / a 6xx). 0 = branch INVITE posted. */
int sofia_fork_append_contact(struct sofia_pvt *pvt, struct sofia_contact *c);
/* Requested Contact/Expires expiry of a REGISTER (Contact ;expires= wins; malformed -> 3600). */
int sofia_contact_requested_expiry(sip_contact_t const *m, int fallback);

/* Mobile push wake-up (sofia_push.c). */
struct sofia_peer;		/* full definition below */
struct sofia_register_update;	/* full definition below */
int sofia_push_init(void);
/* Arm the re-register schedule on sofia_sched (after sofia_sched exists; idempotent). */
void sofia_push_rereg_start(void);
void sofia_push_on_register(struct sofia_peer *peer, sip_t const *sip, const struct sofia_register_update *update);
int sofia_push_peer_enabled(const struct sofia_peer *peer);
int sofia_push_peer_pushable(struct sofia_peer *peer);
#ifndef SOFIA_PUSH_MAX_DEVICES
#define SOFIA_PUSH_MAX_DEVICES 10	/* hard array bound for a peer's push devices; the knob clamps to this */
#endif
/* Hybrid push-assist (mixed live + asleep devices): count the peer's asleep push devices
 * (usable token, instance not the caller's nor any already-ringing live binding), and wake
 * them alongside the fork to the live ones. */
int sofia_push_count_asleep(struct sofia_peer *peer, const char *exclude_instance, char live_inst[][128], int n_live);
/* push_fcm_live=hold / push_voip_live=hold: 1 when the live binding of this +sip.instance is a device (FCM / APNs VoIP)
 * that is pushed first and gets its INVITE only on the binding of the REGISTER the push makes (usable token of that
 * type, outside push_min_interval of its last push). */
int sofia_push_live_held(struct sofia_peer *peer, const char *instance);
/* Returns 1 while the assist waits for a woken device (entry kept, push_wait armed), 0 otherwise. */
int sofia_push_assist_wake(struct sofia_pvt *pvt, struct ast_channel *ast, struct ast_sockaddr *live_srcs, char live_inst[][128], int n_live);
/* Park a push_parked pvt (called from sofia_call under the CHANNEL lock): registry entry +
 * push_wait timer (+ sender jobs in a later stage). 0 = call parked (in progress); -1 =
 * fail-closed to today's failure (never park without an armed timer). */
int sofia_push_park_and_notify(struct sofia_pvt *pvt, struct ast_channel *ast);
/* Hangup notification for a pvt whose push_parked, push_appending, push_inflight or push_single flag was set
 * (called from sofia_hangup AFTER pvt->lock is released, before the final unref): terminal-CAS + timer cancel, and the
 * call_cancel push to the pushed devices that never got the INVITE (answered_elsewhere = the
 * leg ended because another destination of the Dial answered). */
void sofia_push_on_pvt_hangup(struct sofia_pvt *pvt, int answered_elsewhere);
/* A fork branch of a push-resumed (or push-assisted) master answered (sofia_thread, no locks
 * held): call_cancel to the pushed devices that never joined the fork. */
void sofia_push_on_fork_answered(struct sofia_pvt *master);
/* Tell one binding that the call a push announced to its device was answered elsewhere: an INVITE with
 * the announced Call-ID and, at once, its CANCEL with Reason: SIP;cause=200 (RFC 3261 section 9.1,
 * RFC 3326 section 3.1). For a device that woke up after the call was answered and that no push can
 * tell (chan_sofia.c; sofia_thread only). */
void sofia_push_tell_answered_elsewhere(struct sofia_peer *peer, struct sofia_contact *c,
	const char *exten, const char *callid, const char *cid_num, const char *cid_name);
/* P2 no-provisional guard (sofia_push.c). Arm after the single-contact nua_invite (PBX
 * thread, channel lock held, no pvt/peer lock); progress on ANY >=100 response (sofia_thread)
 * disarms it and unparks a pending inflight entry; cancel from hangup/destructor. */
void sofia_push_guard_arm(struct sofia_pvt *pvt);
void sofia_push_guard_progress(struct sofia_pvt *pvt, int status);
void sofia_push_guard_cancel(struct sofia_pvt *pvt);
/* Async nua handle destroy on sofia_thread (the pvt-destructor idiom, exported for the
 * P2 leg swap: unbind FIRST - synchronous - then hand the handle here). */
void sofia_nh_destroy_async(nua_handle_t *nh);
const char *sofia_push_redact(const char *token, char *buf, size_t buflen);
void sofia_push_log_event(const char *peer, const char *device_id, const char *callid, const char *event, const char *detail);
/* Native in-process push sender (sofia_push_sender.c): ONE bounded queue + ONE event-driven
 * thread multiplexing several in-flight transfers over persistent HTTP/2 connections
 * (curl_multi + curl_multi_wakeup) to APNs prod/sandbox and FCM, with the APNs ES256 JWT and
 * the Google OAuth token cached in-thread. Payloads and result strings are byte-identical to
 * the .py scripts, so the dead-token matcher / last_result / push_log consumers in
 * sofia_push.c never notice which transport ran. Selected by [general] push_sender=native
 * (default); per-job auto-fallback to the script lane when the native lane is unavailable. */
enum sofia_push_purpose {
	SOFIA_PUSH_PURPOSE_CALL = 0,	/* incoming-call wake: APNs VoIP (voip) / FCM type=call (fcm) */
	SOFIA_PUSH_PURPOSE_REREGISTER,	/* P3 silent re-register: ALWAYS FCM-shaped, NEVER APNs VoIP (phantom CallKit); no caller today */
	SOFIA_PUSH_PURPOSE_CANCEL,	/* FCM type=call_cancel to an Android device whose call push will get no INVITE; NEVER APNs (a VoIP push must report a call) */
};
int sofia_push_sender_init(void);		/* create queue + thread (idempotent); 0 = native lane came up */
void sofia_push_sender_stop(void);		/* load-failure unwind ONLY (err_cleanup ladder; module refuses runtime unload) */
int sofia_push_sender_available(void);		/* 1 = lane usable right now (thread up, curl ready) */
int sofia_push_sender_natq_depth(void);		/* queued + in-flight jobs, for `sip show push` */
/* Queue one push on the native lane. purpose=REREGISTER reuses cid_num as the username and
 * ignores cid_name; reason is read only by purpose=CANCEL (cancelled | answered_elsewhere |
 * timeout). Returns 0 = queued; 1 = lane cannot serve this job right now (down, or
 * that push type's credentials are sick) -> caller falls back to the SCRIPT sender;
 * -1 = native queue full -> caller DROPS the device (bounded; a burst must never degrade
 * into fork/exec). */
int sofia_push_sender_submit(enum sofia_push_purpose purpose, const char *push_type,
	const char *token, const char *cid_num, const char *cid_name, const char *callid,
	const char *peername, const char *device_id, const char *reason);
/* Completion contract (implemented in sofia_push.c beside its static consumers): replicates the
 * script-sender record path verbatim — first-line truncate, redacted verb line, push_log 'sent',
 * last_result cache+DB update, dead-token purge; for purpose=CANCEL only the verb line and a
 * push_log 'cancel' row. sender_label is the verb-line name (e.g. "native/apns-voip"). Runs on
 * the native sender thread (same safety class as the script lane). */
void sofia_push_sender_complete(enum sofia_push_purpose purpose, const char *peername,
	const char *device_id, const char *callid, const char *reason, const char *sender_label,
	const char *token_redacted, const char *out, long ms);
int sofia_format_auth_creds(msg_auth_t const *challenge, const char *user, const char *secret, char *buf, size_t len);
void sofia_split_hostport_from_uri(const char *hostport, char *host, size_t hostlen, int *port);
void sofia_presence_state_map(int state, const char **statestring, const char **pidfstate, const char **pidfnote, int *local_state);

/* Globals defined in chan_sofia.c, shared with the split modules. */
#define SOFIA_CHANNEL_TYPE "SIP"
extern struct ao2_container *peers;
extern nua_t *sofia_nua;
extern su_root_t *sofia_root;
extern int sofia_debug;
extern int sofia_forkdebug;	/* B1: fork/flow lifecycle debug ("sip set debug fork on"); pure logging, default OFF */
extern int sofia_dtmflog;	/* "sip set debug dtmf on": NOTICE per received DTMF digit (all modes); pure logging, default OFF */

/* The Sofia channel tech (chan_sofia.c). The WebRTC DataChannel relay (sofia_datachannel.c)
 * compares a bridged channel's ->tech against this to confirm the far leg is a Sofia channel. */
extern struct ast_channel_tech sofia_tech;

/*! \brief Resolve the bridged far leg of \a op, returning a +1-reffed ast_channel (or NULL).
 * Defined in chan_sofia.c; three UAF-safe methods (_bridge / BRIDGEPEER / linkedid walk). Reused
 * by the DataChannel relay's far-leg pairing (sofia_dc_get_bridged_dc). Caller must ast_channel_unref. */
struct ast_channel *sofia_find_bridged_channel(struct sofia_pvt *op);

/*! \brief DataChannel far-leg pairing (the load-bearing cross-leg primitive). Resolve the bridged
 * sofia leg of \a self_pvt and return its DataChannel object (\a struct sofia_datachannel *) +1-reffed
 * (an opaque void* — sofia_datachannel.c knows the type), with NO channel/pvt lock held on return.
 *
 * Returns NULL when there is no bridged sofia leg, the far leg has no DataChannel, on contention (trylock
 * failed — NEVER blocks, the ABBA defense), or on a self-loop. Defined in chan_sofia.c so the whole
 * channel-walk + far-pvt resolution runs where sofia_pvt internals, sofia_tech, and the canonical
 * lock order (channel -> pvt -> peer) are all in scope.
 *
 * Locking contract (channel.h:2318-2327): the far channel is resolved with the
 * SELF channel LOCKED (as ast_bridged_channel() requires outside the owning thread), the far channel is
 * +1-reffed, then self is unlocked; the far channel is ast_channel_trylock'd (never blocked) before its
 * ->tech / ->tech_pvt are read; far_pvt->lock is taken before reading + ao2_ref'ing far_pvt->dc; then
 * all locks/refs are released. The returned dc carries a +1 ref the caller must ao2_ref(-1).
 *
 * \param self_dc the caller's own DataChannel object (for the self != far identity check), or NULL. */
void *sofia_dc_pair_bridged(struct sofia_pvt *self_pvt, void *self_dc);

/* ===== Peer/config model constants, enums, display helpers (shared with split modules) ===== */

#define SOFIA_PROG_INBAND_NEVER 0
#define SOFIA_PROG_INBAND_NO    1
#define SOFIA_PROG_INBAND_YES   2
#define SOFIA_FAX_DETECT_NONE   0
#define SOFIA_FAX_DETECT_CNG    1
#define SOFIA_FAX_DETECT_T38    2
#define SOFIA_FAX_DETECT_BOTH   3
#define SOFIA_T38_DISABLED          0
#define SOFIA_T38_LOCAL_REINVITE    1
#define SOFIA_T38_PEER_REINVITE     2
#define SOFIA_T38_ENABLED           3
#define SOFIA_T38_EC_NONE           0
#define SOFIA_T38_EC_FEC            1
#define SOFIA_T38_EC_REDUNDANCY     2
#define SOFIA_OVERLAP_NO        0
#define SOFIA_OVERLAP_YES       1
#define SOFIA_OVERLAP_DTMF      2
#define SOFIA_TYPE_PEER    (1 << 0)
#define SOFIA_TYPE_USER    (1 << 1)
#define SOFIA_TYPE_FRIEND  (SOFIA_TYPE_PEER | SOFIA_TYPE_USER)
#define SOFIA_DTMF_RFC2833 0
#define SOFIA_DTMF_INBAND  1
#define SOFIA_DTMF_INFO    2
#define SOFIA_DTMF_AUTO    3
#define SOFIA_DTMF_SHORTINFO 4	/* chan_sip "shortinfo": SIP INFO, Content-Type application/dtmf, numeric body */
#define SOFIA_INSECURE_PORT    (1 << 0)
#define SOFIA_INSECURE_INVITE  (1 << 1)

/* Counters of `sip show settings`. */
unsigned int sofia_auth_replay_count(void);	/* requests challenged again for a nonce already used */
unsigned int sofia_source_check_count(void);	/* requests the source check refused or gave to another account */
#define SOFIA_TRANSPORT_UDP 1
#define SOFIA_TRANSPORT_TCP 2
#define SOFIA_TRANSPORT_TLS 4
#define SOFIA_TRANSPORT_WS  8
#define SOFIA_TRANSPORT_WSS 16
#define SOFIA_NAT_FORCE_RPORT (1 << 0)
#define SOFIA_NAT_COMEDIA     (1 << 1)
#define SOFIA_AUTH_ALG_BOTH   0   /* offer MD5 + SHA-256 */
#define SOFIA_AUTH_ALG_MD5    1   /* offer MD5 only (default) */
#define SOFIA_AUTH_ALG_SHA256 2   /* offer SHA-256 only */

enum sofia_session_timer_mode {
	SESSION_TIMERS_OFF       = 0, /* unset / inherit from [general] */
	SESSION_TIMERS_ACCEPT    = 1, /* honor inbound peer Session-Expires; no initiate */
	SESSION_TIMERS_ORIGINATE = 2, /* originate outbound Session-Expires + honor inbound */
	SESSION_TIMERS_REFUSE    = 3, /* disables OUR origination only —
	                               * NUTAG_SESSION_TIMER(0) tells sofia-sip not to run a
	                               * refresher, it does NOT 422-refuse a peer-offered
	                               * Session-Expires (sofia-sip still accepts inbound
	                               * timers). Effectively equivalent-to-ACCEPT inbound. */
};

enum sofia_session_refresher {
	SESSION_REFRESHER_AUTO = 0, /* sofia-sip nua_any_refresher; negotiation decides */
	SESSION_REFRESHER_UAC  = 1, /* we refresh; chan_sip stimer.st_ref UAC parity */
	SESSION_REFRESHER_UAS  = 2, /* peer refreshes; chan_sip stimer.st_ref UAS parity */
};

enum sofia_transfer_mode {
	TRANSFER_OPENFORALL = 0, /* allow all SIP REFER transfers; chan_sip parity */
	TRANSFER_CLOSED     = 1, /* reject all SIP REFER with 603 Declined (policy) */
};

static inline const char *sofia_transfer_mode_str(int mode)
{
	return (mode == TRANSFER_CLOSED) ? "closed" : "open";
}

static inline const char *sofia_allowoverlap_str(int mode)
{
	switch (mode) {
	case SOFIA_OVERLAP_YES:  return "Yes";
	case SOFIA_OVERLAP_DTMF: return "DTMF";
	default:                 return "No";
	}
}

/* Per-registration contact (one peer can hold several). */
struct sofia_contact {
	char contact_uri[256];
	char contact_params[256];  /* URI parameters of the registered Contact as the device sent them, without the leading ';' (RFC 3261 §16.6 step 2: a request to this binding carries them). Refreshed on every REGISTER. "" = none. contact_uri stays the parameter-free binding key. */
	char host[64];
	int port;
	char transport[8];
	char user_agent[64];
	time_t expires;
	int expiry_notified;       /* 1 = the expiry sweep already reported this binding as lapsed (RegisterExpired / Unregistered); cleared on every (re)bind */
	struct ast_sockaddr src_addr;
	int active_calls;          /* count of active calls on this contact */
	char path[1024];           /* Path (RFC 3327) the device registered through, as a ready "<uri;lr>,..." Route value pre-loaded on requests we send to this contact. Empty = none. */
	/* Device/flow identity for rebind-on-renewal (a NAT UA rotates its source port + Contact URI every
	 * refresh; matching only contact_uri would accumulate duplicates). Filled at REGISTER; "" / 0 = absent. */
	char instance_id[128];     /* RFC 5626 +sip.instance (normalized urn:..., quotes + <> stripped). Stable across reboots. */
	int  reg_id;               /* RFC 5626 reg-id (1..INT_MAX, 0 = absent/invalid). Distinct flows of one instance. */
	char call_id[128];         /* REGISTER Call-ID (RFC 3261 10.2: stable per UA boot). Universal rotation key. */
	time_t last_register;      /* wall-clock of the last REGISTER (re)bind for THIS contact; distinct from expires. "Last-REGISTER Ns ago" in sip show peer, and sofia_qualify_refuses: a REGISTER after an unanswered qualify lifts the refusal. 0 = never stamped. */
	nua_handle_t *reg_nh;      /* RFC 5626 flow-close: retained REGISTER handle whose sofia built-in registrar watch fires nua_i_media_error when this connection-oriented binding's flow closes. NULL = unwatched (udp / multi-Contact / link-failed). Contact is the SOLE dropper (sofia_contact_destructor); r/w under peer->lock while linked. */
};

extern char sofia_sipnotify_sentinel;

#define SOFIA_T38_ABORT_TIMEOUT_MS  5000

struct ast_sched_thread;
extern struct ast_sched_thread *sofia_sched;
int sofia_should_use_externaddr(const struct ast_sockaddr *peer_addr);
void sofia_change_t38_state(struct sofia_pvt *pvt, int new_state);
void sofia_rtcp_t38_end(struct sofia_pvt *pvt, struct ast_channel *chan);
void sofia_rtcp_pause(struct sofia_pvt *pvt, struct ast_channel *chan, int pause);
int sofia_t38_abort(const void *data);
int sofia_interpret_t38_parameters(struct sofia_pvt *pvt, const struct ast_control_t38_parameters *parameters);
#define SOFIA_T38_SEND_REINVITE 1	/* sofia_interpret_t38_parameters: the caller sends a T.38 re-INVITE */
#define SOFIA_T38_PARMS_SENT    2	/* ... the far end's parameters were queued (answer AST_T38_REQUEST_PARMS) */
void sofia_t38_answer_root(void *data);	/* sofia_thread: answer the held T.38 re-INVITE 200 (+1 pvt ref consumed) */
void sofia_t38_saved_free_root(void *data);	/* sofia_thread: free a saved nua event (the pointer itself) */
void sofia_reinvite_followup_root_locked(struct sofia_pvt *pvt);	/* sofia_thread, pvt->lock held: offer what waited */
int sofia_parse_sdp(struct sofia_pvt *pvt, sip_t const *sip, int current_offer);
int sofia_dtmf_wants_rfc2833(const struct sofia_pvt *pvt);	/* g1/g3: effective mode carries DTMF as RFC2833/telephone-event (rfc2833 || unresolved-auto || is_webrtc) */
void sofia_dtmf_reconfigure(struct sofia_pvt *pvt);		/* g2: re-apply RTP property + dtmf mode + fax-safe DSP from pvt->dtmf_effective (call after an AUTO resolution / SIPDtmfMode / DIGIT_DETECT toggle) */

/*!
 * \brief Provision the local DTLS-SRTP + ICE-lite state for an OUTBOUND WebRTC
 *        OFFER on pvt->rtp, BEFORE sofia_generate_sdp builds the first SDP.
 *
 * Clones the WebRTC answerer provisioning (sofia_sdp.c WebRTC commit) but with NO
 * received-offer inputs: dtls_cfg.default_setup = ACTPASS (offerer advertises
 * actpass, RFC 5763 §5), ICE role CONTROLLED (lite), ice_lite advertised. The
 * local fingerprint + ufrag/pwd are self-generated by set_configuration / the ICE
 * engine and read back by sofia_generate_sdp via get_fingerprint/get_ufrag/
 * get_password. On success sets pvt->is_webrtc + pvt->webrtc_offerer + seeds
 * webrtc_mid="0"/webrtc_bundle/webrtc_tls_id so the emitter produces a complete
 * WebRTC offer. Does NOT call set_setup() (no remote role yet — keeps get_setup()
 * == ACTPASS so a=setup:actpass is emitted). DOES call ice->start() to arm the STUN
 * responder BEFORE the offer leaves the wire (early-STUN fix; safe with no remote creds,
 * authenticated by our local ufrag/pwd set at ast_rtp_new). The WebRTC video offerer also provisions pvt->vrtp
 * (the video offer transport) when the capability has VP8/H264.
 *
 * \retval 0 success (pvt is now a provisioned WebRTC offerer)
 * \retval -1 failure (no dtls/ice/sched, or set_configuration failed) — caller
 *         must fail the call closed (never downgrade a webrtc=yes leg to RTP/AVP).
 */
int sofia_webrtc_provision_offer(struct sofia_pvt *pvt);
/* is_answer=1 => we are building the SDP ANSWER to a received offer, so the media
 * direction MIRRORS the offered per-media mode (RFC 3264 §6.1: sendonly->recvonly,
 * recvonly->sendonly, inactive->inactive, else sendrecv) using pvt->offered_*_mode.
 * is_answer=0 => we are building an OFFER; direction reflects pvt->local_hold_mode
 * (0 sendrecv / 1 sendonly / 2 inactive), driven by the hold_reinvite knob. */
char *sofia_generate_sdp(struct sofia_pvt *pvt, char *buf, size_t len, int is_answer);
void sofia_sdp_offer_answered(struct sofia_pvt *pvt);
int sofia_sdp_extract_hold(sip_t const *sip, su_home_t *home);

struct sofia_peer *sofia_find_peer(const char *name);
int sofia_peer_lookup_failed(void);	/* this thread's last peer lookup found nothing because the realtime backend failed */
void sofia_reject_backend_unavailable(nua_t *nua, nua_handle_t *nh, const char *method, const char *who);
struct sofia_peer *sofia_find_peer_cached(const char *name);	/* cache-only: no realtime fallback */
/* Out-of-dialog MESSAGE digest gate (RFC 3428): challenge/verify a credentialed peer with the
 * SAME path as INVITE before dialplan. peer NULL or creds-less -> 0 (proceed; caller's allowguest
 * applies for guests). Returns 0 = proceed, nonzero = 401/4xx already sent, STOP + reap the handle. */
int sofia_message_authenticate(struct sofia_peer *peer, nua_t *nua, nua_handle_t *nh, sip_t const *sip);
/* Identify + authenticate the sender of an out-of-dialog MESSAGE by the digest Authorization username
 * (challenges an unknown/unauthenticated sender, alwaysauthreject parity). Returns the authenticated peer
 * (ao2 +1, caller releases) with *challenged=0; NULL + *challenged=1 when a 401/4xx was sent (handle
 * reaped); NULL + *challenged=0 for an un-challenged guest. Used by the native MESSAGE relay. */
struct sofia_peer *sofia_message_authenticate_sender(nua_t *nua, nua_handle_t *nh, sip_t const *sip,
		int *challenged);
/* Per-registered-contact routing (shared with the fork/INVITE path): build this contact's outbound RURI
 * (ws/wss target the learned src, else host:port; transport appended) and, when path_support, its RFC 3327
 * Path as a ready Route; and its NAT NUTAG_PROXY override (returns 1 if a proxy override is needed). */
void sofia_build_contact_ruri(struct sofia_contact *c, const char *user, char *out, size_t outlen,
		int path_support, char *path_out, size_t path_outlen);
int sofia_build_contact_proxy_url(const struct sofia_peer *peer, struct sofia_contact *c,
		char *buf, size_t len);
/* Normalize peer/[general] outboundproxy into a "sip:HOST[:PORT];lr" Route; buf empty if none.
 * Caller MUST hold peer->lock. Shared by REGISTER + the outbound MWI SUBSCRIBE (sofia_subscribe.c). */
void sofia_format_outboundproxy(struct sofia_peer *peer, char *buf, size_t len);
/* Exported for the push wake-up resume (sofia_push.c). */
void sofia_pvt_set_active_contact(struct sofia_pvt *pvt, struct sofia_contact *contact);
struct sofia_contact *sofia_peer_select_single_live_contact(struct sofia_peer *peer, int *n_unexpired, int *n_total, const struct ast_sockaddr *exclude_src, const char *exclude_instance);
/* Self-call exclusion match: a binding belongs to the CALLING device when its REGISTER
 * source equals the caller's INVITE source (same socket / NAT mapping) OR its normalized
 * +sip.instance equals the caller's (survives a mid-call socket rebuild: the phone
 * re-registers from a new source but keeps its instance). Either signal suffices. */
static inline int sofia_selfcall_contact_excluded(const struct ast_sockaddr *c_src, const char *c_inst,
	const struct ast_sockaddr *ex_src, const char *ex_inst)
{
	if (ex_src && c_src && !ast_sockaddr_isnull(ex_src) && !ast_sockaddr_cmp(c_src, ex_src)) {
		return 1;
	}
	if (ex_inst && ex_inst[0] && c_inst && c_inst[0] && !strcasecmp(c_inst, ex_inst)) {
		return 1;
	}
	return 0;
}
struct sofia_contact *sofia_peer_find_contact_by_addr(struct sofia_peer *peer, const struct ast_sockaddr *src);
void sofia_resolve_ourip(struct sofia_pvt *pvt, const struct ast_sockaddr *target);
/* Remove the per-token PRIORITY_HINT extensions for a regexten spec (ext1[@ctx]&ext2...). Splits like
 * the hint creator so multi-token hints are fully reclaimed; registrar matches the creator. */
void sofia_remove_peer_hints(const char *regexten, const char *subscribecontext, const char *registrar);
/* GRUU (RFC 5627/5626), sofia_gruu.c: advertise +sip.instance + consume the registrar's pub/temp-gruu. */
void sofia_build_instance_feature(const struct sofia_peer *peer, char *buf, size_t len, int with_reg_id);
void sofia_contact_parse_instance(sip_contact_t const *m, char *inst, size_t instlen, int *reg_id);	/* RFC 5626 +sip.instance/reg-id from an inbound REGISTER or SUBSCRIBE Contact */
void sofia_outbound_consume(struct sofia_peer *peer, sip_t const *sip, int keepalive_ms);	/* RFC 5626 REGISTER-2xx inspect */
void sofia_gruu_consume(struct sofia_peer *peer, sip_t const *sip);
void sofia_service_route_store(struct sofia_peer *peer, sip_t const *sip);	/* Service-Route RFC 3608, sofia_route.c */
int sofia_route_serialize(sip_route_t const *list, char *buf, size_t len);	/* Path/Service-Route hop list -> Route value; 0 ok, -1 overflow */
void sofia_peer_clear_contact_paths(struct sofia_peer *peer);	/* blank RFC 3327 Path on all contacts (path=no) */
int sofia_reason_build(int hangupcause, char *buf, size_t len);	/* Q.850 Reason RFC 3326, sofia_reason.c */
int sofia_reason_status2cause(int status);	/* SIP reject status -> Q.850 cause (chan_sip parity) */
int sofia_reason_build_for_status(int status, char *buf, size_t len);	/* Reason value for a reject status */
int sofia_reason_parse_cause(sip_reason_t const *reason);
/* RFC 3326 section 3.1 Reason value for a branch torn down because the call was answered on
 * another branch or device (multi-destination Dial, or a multi-binding fork). Phones read this
 * to suppress the missed-call entry, so it is emitted unconditionally, independently of
 * [general] use_q850_reason (chan_sip parity: chan_sip has no knob for it either). The Q.850
 * value is a separate header and stays behind that option. */
#define SOFIA_REASON_ANSWERED_ELSEWHERE "SIP;cause=200;text=\"Call completed elsewhere\""
int sofia_gruu_dialog_contact(const struct sofia_peer *peer, char *buf, size_t len);	/* GRUU as the dialog Contact */
void sofia_resolve_peer_target(struct sofia_peer *peer, const char *user,
		char *out_url, size_t out_len);
struct sofia_contact *sofia_peer_first_contact(struct sofia_peer *peer);
const char *sofia_uri_format_host(const char *host, char *out_buf, size_t out_len);
void sofia_uri_append_transport(char *url, size_t len, const char *transport);
const char *sofia_transport_name(int transport);
void sofia_qualify_peer(struct sofia_peer *peer);
#define SOFIA_SIPNOTIFY_HMAGIC ((nua_hmagic_t *)&sofia_sipnotify_sentinel)
/* The handle of an INVITE + CANCEL sent by sofia_push_tell_answered_elsewhere: no pvt, no channel. */
extern char sofia_push_ae_sentinel;
#define SOFIA_PUSH_AE_HMAGIC ((nua_hmagic_t *)&sofia_push_ae_sentinel)

/*! \brief Outbound MWI SUBSCRIBE (a watcher), in sofia_subscribe.c. The sofia_mwisub object +
 * the SOFIA_MWISUB_HMAGIC sentinel are private to that .c. ALL nua_* run on sofia_thread. */
int sofia_subscribe_init(void);			/* alloc the container (load_module) */
void sofia_subscribe_stop(void);		/* tear down every watcher's handle (Sofia thread, before nua_destroy) */
void sofia_subscribe_destroy(void);		/* drop the container only (after the Sofia thread has stopped) */
void sofia_subscribe_start(void);		/* startup sweep: start a watcher per mwi_subscribe= static-host peer (Sofia thread) */
void sofia_subscribe_reconcile(void);		/* sip reload: add/remove watchers to match the new config (Sofia thread) */
void sofia_subscribe_on_registered(struct sofia_peer *peer);	/* outbound REGISTER 200 -> start the peer's watcher */
int sofia_subscribe_on_subscribe_response(nua_handle_t *nh, sip_t const *sip, int status);	/* nua_r_subscribe; 1 = consumed */
int sofia_subscribe_on_notify(nua_handle_t *nh, nua_t *nua, sip_t const *sip);	/* nua_i_notify; 1 = consumed (200-OK'd) */
void sofia_subscribe_on_peer_gone(const char *peername);	/* peer removed/pruned -> tear down its watcher (Sofia thread) */
/* Generic outbound SUBSCRIBE (RFC 6665) watcher — sofia_eventsub.c (parallel to the MWI watcher above). */
int sofia_eventsub_init(void);
void sofia_eventsub_stop(void);
void sofia_eventsub_destroy(void);
void sofia_eventsub_start(void);
void sofia_eventsub_reconcile(void);
void sofia_eventsub_on_registered(struct sofia_peer *peer);
int sofia_eventsub_on_subscribe_response(nua_handle_t *nh, sip_t const *sip, int status);	/* 1 = consumed */
int sofia_eventsub_on_notify(nua_handle_t *nh, nua_t *nua, sip_t const *sip);	/* 1 = consumed (200-OK'd) */
void sofia_eventsub_on_peer_gone(const char *peername);

struct sipqualifypeer_data {
	struct sofia_peer *peer;	/* +1 ref TRANSFERRED to callback (caller doesn't drop) */
	int clear_pending;		/* 1 = timer dispatch owns peer->qualify_pending (callback clears it); 0 = AMI manual qualify (leaves the timer gate alone) */
};
void sipqualifypeer_callback(void *data);
int sofia_qualify_peer_async(struct sofia_peer *peer);	/* manual qualify: consumes the peer ref; 0 ok, -1 fail */
struct ao2_container *sofia_dialogs_container(void);	/* accessor for the live-dialogs container (split modules) */

struct sofia_register_update {
	int was_registered;
	int now_registered;
	int new_expires;                /*!< negotiated registration Expires (seconds); emitted as PeerStatus Registered "Expire" so the connector/presence can TTL-expire the peer (chan_sip parity) */
	int contacts_before;
	int contacts_after;
	int contacts_added;
	int contacts_refreshed;
	int contacts_removed;
	int contacts_moved;
	int wildcard_removed;
	/* Accumulated under peer->lock; consumed by sofia_emit_register_side_effects
	 * AFTER unlock (moves the AMI / devstate emissions out from under peer->lock).
	 * emit_unregister is mutually exclusive with the registered tail. */
	int emit_unregister;
	const char *unregister_cause;	/* string literal: "Wildcard" / "Expired" / "CLI" (sip unregister) */
	char changed_uri[256];
	char changed_instance[128];	/* +sip.instance of the contact in changed_uri, "" when the phone sent none */
	struct ast_sockaddr old_src;
	struct ast_sockaddr new_src;
	struct ast_sockaddr changed_old_src;
};

extern char sofia_debug_filter[64];
int sofia_debug_match(const char *peer_name, const char *src_ip);
int sofia_reload_request_sync(char *errmsg, size_t errmsglen, int timeout_ms);

/* Push the live SIP-capture state (sip_capture_address/file in sofia_cfg) onto the sofia-sip tport layer
 * (TPTAG_CAPT HEP stream + TPTAG_DUMP file). sofia_thread-ONLY (mutates the shared tport FILE and socket):
 * called from the startup su_timer + the (dispatched) reload. NEVER call it from the CLI thread. */
void sofia_apply_capture(void);
/* CLI-thread-safe entry: marshals a capture change (is_hep=1 -> HEP address, 0 -> file dump; value ""
 * disables) onto sofia_thread. Returns 0 on dispatch, -1 on failure (caller reports the CLI error). */
int sofia_apply_capture_from_cli(int is_hep, const char *value);
int sofia_apply_log_from_cli(int on);	/* marshal the tport TPTAG_LOG toggle onto sofia_thread (CLI-thread safe) */

struct ast_rtp_instance;	/* fwd (also declared below near the pvt fields) — keep the prototype below
				 * from declaring the type inside its own parameter list. */
/* Fully release a (WebRTC) RTP instance and NULL *inst: stop RTCP + the DTLS retransmit timer (which each
 * hold their own ao2 ref) BEFORE ast_rtp_instance_destroy, so the engine destructor actually runs and the
 * UDP socket is closed. Use everywhere chan_sofia/sofia_sdp tears down pvt->rtp/vrtp. */
void sofia_rtp_stop_destroy(struct ast_rtp_instance **inst);
void sofia_peer_drain_mwi(struct sofia_peer *peer);
/* Atomically detach + release peer->dnsmgr (fixes the unlocked check/release/NULL TOCTOU). Detaches
 * under peer->lock, releases outside it; drop_ref=1 drops the dnsmgr +1 peer ref (0 = destructor).
 * Callers must NOT hold peer->lock. */
void sofia_peer_release_dnsmgr(struct sofia_peer *peer, int drop_ref);
/* B perf index (peers_by_ipport): keep the O(1) by-IP+port index in sync. reindex at every peer-address
 * stabilization point (link/REGISTER/dnsmgr/reload); unindex BEFORE every ao2_unlink(peers,peer)/destroy
 * (the index pins a peer ref, so a missed unindex leaks the peer). Both serialized + lock-safe. */
void sofia_peer_ipport_reindex(struct sofia_peer *peer);
void sofia_peer_ipport_unindex(struct sofia_peer *peer);
void sofia_emit_register_side_effects(struct sofia_peer *peer, sip_t const *sip, const struct sofia_register_update *update);

#define SOFIA_PRESENCE_DEFAULT_EXPIRY 3600	/* used when the SUBSCRIBE omits Expires */
#define SOFIA_PRESENCE_MAX_WATCHERS 32	/* subscriptions of one account to one resource and event (one per device);
					 * the oldest (least recently refreshed) is ended when another one subscribes */

enum sofia_sub_format {
	SOFIA_SUB_DIALOG_INFO = 0,	/* application/dialog-info+xml (BLF) */
	SOFIA_SUB_PIDF,			/* application/pidf+xml */
	SOFIA_SUB_XPIDF,		/* application/xpidf+xml (Polycom/MSN) */
	SOFIA_SUB_CPIM_PIDF,		/* application/cpim-pidf+xml */
};

struct sofia_presence_sub {
	char subkey[512];			/* "peername|exten|context|event|device" — container key (hashed on
						 * peername|exten|context|); device is "i:<+sip.instance>" or
						 * "s:<transport>:<source address>:<Contact user@host:port>" */
	char keyevent[16];			/* the key's event: "dialog" or "presence" (the SUBSCRIBE's Event) */
	char callid[256];			/* the SUBSCRIBE dialog: Call-ID and the watcher's From tag (as stored:
						 * a longer value is compared truncated the same way) */
	char fromtag[128];
	unsigned int seq;			/* creation order: the oldest is ended at SOFIA_PRESENCE_MAX_WATCHERS */
	nua_handle_t *nh;			/* subscription dialog handle (NOT bound as hmagic;
						 * correlated via sofia_presence_find_by_nh) */
	char exten[AST_MAX_EXTENSION];		/* watched extension (To user) */
	char context[AST_MAX_CONTEXT];		/* hint lookup context */
	char entity[256];			/* watched resource URI: sip:exten@domain */
	char peername[80];			/* subscriber peer name (From user) for AMI */
	char watcher_addr[64];			/* subscriber source addr for AMI */
	char nat_proxy[128];			/* NUTAG_PROXY target for NAT watchers — routes NOTIFY to
						 * the public source not the private Contact (else 408s).
						 * Empty for non-NAT peers. */
	char contact[300];			/* Contact of our NOTIFYs: <sip:exten@our address as the
						 * watcher's source sees it>; "" = none known */
	char event[16];				/* "dialog" or "presence" (NOTIFY Event hdr) */
	enum sofia_sub_format format;		/* negotiated body type */
	int stateid;				/* ast_extension_state_add_destroy id (-1 = none) */
	int laststate;				/* last AST_EXTENSION_* pushed */
	uint32_t version;			/* monotonic dialog-info version= counter */
	int expires;				/* granted subscription lifetime (seconds) */
	time_t expires_at;			/* absolute expiry, for Subscription-State expires= */
	int terminated;				/* set on sofia_thread at teardown (idempotency) */
};

extern struct ao2_container *presence_subs;
void presence_sub_destructor(void *obj);
void sofia_presence_emit_notify(struct sofia_presence_sub *sub, int state, int terminate);
void sofia_presence_teardown(struct sofia_presence_sub *sub, int send_terminated);
int sofia_presence_state_cb(char *context, char *exten, enum ast_extension_states state, void *data);
void sofia_presence_sub_destroy_cb(int id, void *data);
struct sofia_presence_sub *sofia_presence_find_by_nh(nua_handle_t *nh);
struct sofia_presence_sub *sofia_presence_find_dialog(const char *peername, const char *exten, const char *context,
	const char *event, const char *callid, const char *fromtag);
void sofia_presence_cap(const char *peername, const char *exten, const char *context, const char *event, int keep);
const char *sofia_presence_mime(enum sofia_sub_format f);
/* Shared presence/dialog-info body builder (one source of truth) used by the presence NOTIFY and the
 * outbound PUBLISH (sofia_publish.c). exten + entity are XML-escaped inside. */
void sofia_presence_build_body_ex(struct ast_str **buf, const char *exten, const char *context,
		const char *entity, uint32_t version, enum sofia_sub_format format, int state);
int sofia_substate_terminated(tagi_t tags[]);
int sofia_presence_init(void);
void sofia_presence_destroy(void);
void sofia_presence_start(void);
void sofia_presence_stop(void);

/* Per-peer reachability state (qualify). */
enum sofia_peer_status {
	PEER_UNREACHABLE = -1,
	PEER_UNKNOWN     = 0,
	PEER_REACHABLE   = 1,
	PEER_LAGGED      = 2,
};

/* Per-peer MWI mailbox node + list head (sip show peer walks the list). */
struct ast_event_sub;
struct sofia_mailbox {
	char mailbox[80];
	char context[80];
	struct ast_event_sub *event_sub;	/* AST_EVENT_MWI subscription per mailbox */
	AST_LIST_ENTRY(sofia_mailbox) list;
};
AST_LIST_HEAD_NOLOCK(sofia_mailbox_list, sofia_mailbox);

/* The peer/trunk object — the central chan_sofia data structure, shared with split modules. */
#define SOFIA_FORK_ID_LEN 40

/* Heavy call/dialog-media types embedded as pointers in struct sofia_pvt — forward-declared
 * (their full definitions live in chan_sofia.c / their owning subsystems). */
struct ast_dsp;
struct ast_rtp_instance;
struct ast_udptl;
struct sofia_fork;
struct sofia_srtp;

enum sofia_dialog_state {
	SOFIA_DIALOG_STATE_DOWN,
	SOFIA_DIALOG_STATE_TRYING,
	SOFIA_DIALOG_STATE_RINGING,
	SOFIA_DIALOG_STATE_UP,
};

/* Why an in-dialog re-INVITE we sent is outstanding — the 2xx/reject handler branches on this so each
 * purpose only runs its own rollback (directmedia clears redirip + reverts to relay; T.38 drops a stuck
 * LOCAL_REINVITE; local hold only reverts the offered direction). */
enum sofia_reinvite_purpose {
	SOFIA_REINVITE_NONE = 0,
	SOFIA_REINVITE_DIRECTMEDIA,
	SOFIA_REINVITE_T38,
	SOFIA_REINVITE_LOCAL_HOLD,
	SOFIA_REINVITE_CONNECTED_LINE,
	SOFIA_REINVITE_SESSION_REFRESH,	/* RFC 4028 session refresh sent by chan_sofia with the current SDP */
	SOFIA_REINVITE_CODEC,		/* offers the caller the audio codec of the called leg (audio_fmt_want) */
};

/* One m= line of the offer being answered (plain SIP): the answer has one m= line per offered one, in the same order
 * (RFC 3264 section 6). role says which of our sections answers it; every other line is declined at port 0 with
 * the offered media type, transport and first format. */
#define SOFIA_OFFER_MLINES_MAX	16
#define SOFIA_ML_DECLINE	0
#define SOFIA_ML_AUDIO		1
#define SOFIA_ML_VIDEO		2
#define SOFIA_ML_IMAGE		3
struct sofia_offer_mline {
	char type_name[32];
	char proto[40];
	char fmt[32];
	int role;
};

/* sofia_pvt.t38_offer_out: what our re-INVITE on the wire carries for T.38 */
#define SOFIA_T38_OUT_NONE	0
#define SOFIA_T38_OUT_OFFER	1	/* a live m=image offer (LOCAL_REINVITE) */
#define SOFIA_T38_OUT_ENDING	2	/* the audio offer at the end of a fax (t38_ending) */
/* sofia_pvt.audio_line_last */
#define SOFIA_AUDIO_LINE_LIVE	0
#define SOFIA_AUDIO_LINE_PORT0	1
#define SOFIA_AUDIO_LINE_NONE	2

/* The per-call/dialog object — the central media/signaling state. Shared so the SDP, T.38, register
 * and CLI(show channels) modules can reference it. */
struct sofia_pvt {
	AST_DECLARE_STRING_FIELDS(
		AST_STRING_FIELD(callid);
		AST_STRING_FIELD(exten);
		AST_STRING_FIELD(context);
		AST_STRING_FIELD(subscribecontext);	/* per-call cache of peer->subscribecontext for in-dialog SUBSCRIBE routing */
		AST_STRING_FIELD(accountcode);	/* per-call cache of peer->accountcode for CDR billing-tag — NOT pvt->username (auth-identity, wrong semantic) */
		AST_STRING_FIELD(username);
		AST_STRING_FIELD(peername);
		AST_STRING_FIELD(peersecret);
		AST_STRING_FIELD(fromdomain);
		AST_STRING_FIELD(fromuser);
		AST_STRING_FIELD(uri);
		AST_STRING_FIELD(ruri);
		AST_STRING_FIELD(sipdomain);	/* inbound: host of the Request-URI without its port (chan_sip p->domain, get_destination); sofia_new sets it as ${SIPDOMAIN}. Empty on outbound dialogs. */
		AST_STRING_FIELD(outbound_proxy);	/* NAT next-hop (NUTAG_PROXY) = the contact's learned PUBLIC source; applied at the nua_invite OPERATION level for the initial INVITE + re-INVITE so the packet steers to the public src while the RURI keeps the (private) Contact. On an inbound dialog from a NAT/WebSocket caller whose INVITE came straight from the device: the source it came from (sofia_process_invite), also set as the handle's proxy. Empty = non-NAT (no override). */
		AST_STRING_FIELD(cid_num);   /* inbound caller-id num; from sip_from, overwritten by PAI/RPID when peer->trustrpid */
		AST_STRING_FIELD(cid_name);  /* inbound caller-id name; same chain as cid_num */
		AST_STRING_FIELD(uniqueid_hdr);	/* outgoing leg: "<uniqueidheader>: <uniqueid>\r\n" for the INVITE that starts the call (senduniqueid=yes), taken once by sofia_request_call; empty = no such header */
	);
	enum sofia_dialog_state state;
	int dtmfmode;			/* CONFIGURED/admin DTMF mode (SOFIA_DTMF_*): from the peer, or SIPDtmfMode(). Stays put across re-INVITE so AUTO keeps re-resolving. */
	int dtmf_effective;		/* RUNTIME/negotiated DTMF mode (SOFIA_DTMF_*): equals dtmfmode until an AUTO offer is resolved at SDP-parse (RFC2833 if the remote offered telephone-event, else INBAND). The send/DSP/property paths consult THIS. */
	int dtmf_detect_off;		/* runtime AST_OPTION_DIGIT_DETECT override (0 = detect; 1 = core suspended inband digit detection, e.g. native-bridge DTMF features). Honored by sofia_dtmf_reconfigure; fax-CNG DSP is kept regardless. */
	int alreadygone;
	int uas_final_sent;		/* 1 = a PRE-ANSWER final reject was already sent to the inbound UAS INVITE (sofia_indicate 486/484/404/503, or the PBX-start-failure 500). NOT set by the normal 200 OK answer path (that reaches SOFIA_DIALOG_STATE_UP, which sofia_hangup handles via BYE). sofia_hangup checks it before sending a hangupcause-mapped final so a pre-answer inbound hangup never double-responds (chan_sip parity). Touched under pvt->lock. */
	int owner_busy;
	struct ast_channel *owner;
	struct sofia_peer *peer;
	nua_handle_t *nh;
	su_home_t *home;
	int refer_pending;            /* 1 = an outbound REFER is in flight on this dialog (Transfer() is blocked waiting for AST_CONTROL_TRANSFER) */
	su_timer_t *refer_timer;      /* outbound-REFER timeout; fires AST_TRANSFER_FAILED so Transfer() never blocks forever (sofia_thread-only) */
	int cseq;
	struct ast_rtp_instance *rtp;
	struct ast_rtp_instance *vrtp;
	format_t capability;
	/* The audio codec of an inbound leg that is not WebRTC: one format bit, 0 until the first offer is
	 * answered. An outbound leg and a WebRTC leg never set it and keep every negotiated codec, as before.
	 * A channel reads one format at a time, so such a leg is "one of N" (RFC 3264 section 10.2): the codec is
	 * the first one of the offer that the account allows (section 6.1), every SDP sent on the leg names only
	 * that codec (section 6.1: the answerer must be prepared to receive every format it lists), and a later
	 * offer that still lists it keeps it. Full words, not bits: the channel thread (sofia_setoption) and
	 * sofia_thread (the SDP parse, the re-INVITE answers) both write them, always under pvt->lock.
	 *   audio_fmt          the codec in use;
	 *   audio_fmt_want     the codec of the called leg this caller is to be moved to with a re-INVITE (0 = none):
	 *                      due while it differs from audio_fmt, like local_hold_want;
	 *   audio_fmt_offered  the codec the re-INVITE in flight carries, like offered_redirip;
	 *   audio_fmt_refused  the codecs the far end refused in a re-INVITE: not offered again in this call;
	 *   audio_fmt_recompat 1 = the codec changed on a live channel (sofia_thread) and the thread that bridges it
	 *                      has not made the two legs compatible since. Until it does (sofia_follow_called_codec),
	 *                      the leg reports no codec the core's RTP bridge can match (sofia_get_codec): that bridge
	 *                      is tried before the formats are recomputed, and would otherwise keep the translators
	 *                      of the previous codec on both channels for the rest of the call. */
	format_t audio_fmt;
	format_t audio_fmt_want;
	format_t audio_fmt_offered;
	format_t audio_fmt_refused;
	int audio_fmt_recompat;
	/* MicroSIP(SIP-video)<->WebRTC bridge: effective video-answer filter for THIS (inbound caller) leg.
	 * 0 = unset (no constraint). When non-zero, the answer SDP video is emitted as
	 * (capability & VIDEO_MASK & video_answer_mask) so the caller is only offered the codec(s) the far
	 * (bridged/fork-winner) leg actually accepted — chan_sofia does not transcode video. It is a PRIVATE
	 * SDP-only knob: it must NOT be written into capability/nativeformats (those are core/glue-watched and
	 * a mid-call change triggers re-INVITEs -> the hold-500 storm -> call drop). Set at the caller's answer
	 * from the answered leg's video; kept until hangup; overwritten on a new far-leg answer. */
	format_t video_answer_mask;
	/* SIP-video<->WebRTC H264 fmtp relay (RFC 6184 §8.2.2). H264 media-format config = profile-level-id +
	 * packetization-mode and MUST be symmetric (only the level byte may differ) or the PT removed —
	 * mode0<->mode1 cannot be relayed without repacketization. We select ONE H264 config for this leg and
	 * carry it so both bridged legs use the SAME config: h264_fmtp = the a=fmtp params WITHOUT the leading
	 * "<pt> " (e.g. "profile-level-id=42e01f;packetization-mode=1"); h264_pmode = parsed packetization-mode
	 * (0 = absent, §6.2). h264_fmtp_valid gates emit/propagate. Propagated cross-leg (request_call offer,
	 * fork steal, caller-answer mask) and emitted as a=fmtp wherever H264 is emitted. */
	int h264_fmtp_valid;
	int h264_pmode;
	char h264_fmtp[160];
	/* Remote SDP origin (o=) for RFC 3264 §8 version stickiness (chan_sip process_sdp_o parity). A re-offer
	 * with the SAME origin identity (username + sess-id) and an UNCHANGED (<=) version is a no-op and MUST
	 * NOT re-apply the media/RTP remote — else an UPDATE that re-sends the private/proxy c= clobbers the
	 * symmetric-RTP-latched public source and kills audio (esp. one-way announcements: no inbound RTP to
	 * re-latch). Gated by the per-peer ignoresdpversion knob (yes = force reprocess for RFC-violating UAs).
	 * o_id/o_version are sofia-sip uint64_t (sdp.h). Recorded only on the offers we actually process. */
	int remote_o_valid;
	uint64_t remote_o_id;
	uint64_t remote_o_version;
	char remote_o_user[64];
	struct ast_codec_pref prefs;
	int lastinvite;
	ast_mutex_t lock;
	/* Fork fields — NULL/single for the normal (non-forked) call path */
	struct sofia_fork *fork;         /* shared fork object, NULL = no forking */
	int is_fork_master;              /* 1 = this pvt owns the ast_channel in a fork */
	int is_fork_child;               /* 1 = this pvt is a fork child leg */
	char fork_branch_id[SOFIA_FORK_ID_LEN];
	struct sofia_contact *active_contact;  /* contact this call is on (holds ao2 ref) */
	/* Identity of the device this call is on, copied from active_contact when it is set so the AMI emits can read
	 * it without touching the contact: full Contact URI and RFC 5626 +sip.instance. "" = no single device (a
	 * multi-device ring before anyone answers). Written and read under ao2_lock(pvt), used as a LEAF lock. */
	char dev_contact[256];
	char dev_instance[128];
	char fork_instance[128];         /* fork child: the +sip.instance of the contact this branch was sent to ("" =
	                                  * none); set once when the branch is built (sofia_fork_dial_one), read on
	                                  * sofia_thread for its final response (the push assist's live-only hold) */
	struct ast_sockaddr redirip;     /* directmedia: peer's RTP target; zero = relay through PBX */
	struct ast_sockaddr offered_redirip;	/* the media target our last re-INVITE offered (redirip when sent); its 2xx moves the RTCP */
	/* A media target the bridge asked for while a re-INVITE was in flight (chan_sip SIP_NEEDREINVITE): offered by
	 * sofia_reinvite_followup_locked when that re-INVITE completes (or by the 491 retry timer). Under pvt->lock. */
	struct ast_sockaddr redirip_next;
	int need_reinvite;
	int need_t38_reinvite;           /* a T.38 offer (LOCAL_REINVITE, or the audio one at the end of a fax) waits for the
	                                  * slot or a 491 retry; sent by sofia_reinvite_followup_locked */
	int local_hold_want;             /* the hold direction last asked for (hold_reinvite): a hold re-INVITE is due while
	                                  * it differs from local_hold_mode and none is in flight */
	int need_cl_reinvite;            /* a connected-line update waits for the slot or a 491 retry (cl_rpid) */
	char cl_rpid[512];               /* RPID/PAI of the latest connected-line update, built when it was asked, with the
	                                  * channel locked (sofia_update_connectedline); the re-INVITE carries it */
	int need_session_refresh;        /* our RFC 4028 refresh waits for the slot or a 491 retry */
	time_t session_refresh_base;     /* when the last negotiation (re)armed the refresh (sofia_session_refresh_arm) */
	int session_refresh_last_chance; /* the one retry after a refused refresh was used in this interval */
	int reinvite_force;              /* a directmedia offer was refused: redirip no longer says where the peer sends, so
	                                  * the next target is offered without comparing (cleared when an offer goes out) */
	int t38_offer_out;               /* what our re-INVITE on the wire carries for T.38 (SOFIA_T38_OUT_*), set by
	                                  * sofia_send_reinvite; of the answers, only its own moves a LOCAL_REINVITE */
	int reinvite_carries_dm;         /* our re-INVITE on the wire offers a directmedia target (a directmedia one, or
	                                  * one retagged T38 that took it): its response moves redirip and the RTCP */
	int reinvite_retry_id;           /* RFC 3261 §14.1 491 retry timer (sofia_sched; -1 = none; holds a pvt ref) */
	int reinvite_491_count;          /* consecutive 491s to our directmedia or T.38 re-INVITE (gives up after 3) */
	int rtcp_direct_off;             /* directmedia: this leg's RTCP is off while the media go direct (chan_sip sip_set_rtp_peer); under the channel lock */
	int rtcp_t38_off;                /* T.38 without audio: this leg's RTCP is off while the fax runs (chan_sip process_sdp); under the channel lock */
	int rtcp_paused;                 /* sofia_rtcp_pause closed this leg's RTCP and will reopen it (never one it did not close) */
	int reinvite_pending;            /* an in-dialog re-INVITE we sent is in flight; gates the response handler + glare */
	int reinvite_purpose;            /* why reinvite_pending is set (sofia_reinvite_purpose): NONE/DIRECTMEDIA/T38/LOCAL_HOLD — the 2xx/reject handler branches on this so a hold re-INVITE does NOT run the directmedia redirip/T.38 rollback */
	int local_hold_mode_prev;        /* local_hold_mode before the in-flight hold re-INVITE — restored if the peer rejects it */
	int outbound_invite_auth_attempts; /* 401/407 answered on this outbound INVITE; bounded vs bad-creds loop */
	unsigned long sess_id;           /* SDP o= session-id, set ONCE per dialog (RFC 4566 §5.2 / RFC 3264 §8: constant across offers/answers) */
	unsigned long sess_version;      /* SDP o= session-version, bumped per generated SDP */
	char *last_sdp_body;             /* the last SDP we sent, after its o= line (RFC 3264 §8: an unchanged body keeps its version) */
	unsigned long last_sdp_version;  /* the o= version that body went out with */
	int hold_state;                  /* 1 = peer holding us (a=sendonly/inactive) */
	/* Self-call device exclusion: when a device dials its OWN extension, the calling
	 * binding is excluded from ring/fork/park (its INVITE transport source, captured
	 * from the requestor pvt's last_src_addr, matched against contact src_addr by full
	 * addr+port - two devices behind one NAT differ by port) and its push device
	 * (matched by normalized +sip.instance) is excluded from the wake push. */
	struct ast_sockaddr fork_exclude_src;
	int fork_exclude_valid;
	char push_exclude_instance[128];
	/* push_fcm_live=hold / push_voip_live=hold: the +sip.instance of each live binding the first fork of this call leaves
	 * out (a device pushed first, which gets its INVITE on the binding of the REGISTER the push makes, RFC 8599 §5.6.2):
	 * set by sofia_call for its first fork (channel lock), or by sofia_request_call for a call parked for them and then
	 * narrowed by the collect window (sofia_push_collect_cb) to the devices not woken yet; read by sofia_fork_dial. */
	char push_held_inst[SOFIA_PUSH_MAX_DEVICES][128];
	int push_held_n;
	int push_park_held;	/* parked because every live binding is a device pushed first (sofia_request_call, pre-channel) */
	time_t lastrtprx;                /* last inbound audio RTP read (sofia_read fdno 0). 0 = nothing received yet -> the RTP-inactivity teardown stays UNARMED (chan_sip parity: a call whose media never started is not killed by rtptimeout). */
	time_t lastrtptx;                /* last outbound write (sofia_write) - rtpkeepalive CNG reference (chan_sip parity) */
	int local_hold_mode;             /* WE are holding the peer (hold_reinvite): 0 = not held (offers a=sendrecv); 1 = sendonly; 2 = inactive. Drives the OFFER direction in sofia_generate_sdp; guarded by pvt->lock. */
	/* RFC 3264 §6.1 answer-direction mirror: the LAST accepted inbound SDP's per-media mode
	 * (sofia sdp_mode_t: sdp_inactive/sendonly/recvonly/sendrecv). sofia_parse_sdp stages this
	 * for any accepted inbound SDP (offer OR answer), past every reject gate, but it is ONLY
	 * consulted by sofia_generate_sdp(is_answer=1) — our own offers (is_answer=0) ignore it and
	 * always emit sendrecv. Sentinel -1 = "nothing staged" => sendrecv (NOT inactive; sdp_inactive==0 trap). */
	int offered_audio_mode;
	int offered_video_mode;
	unsigned int offer_had_audio:1;  /* the last parsed offer carried an m=audio line (ANY port). RFC 3264 §6:
	                                  * an image-only T.38 re-INVITE (m=image, no m=audio) must be answered
	                                  * m=image-only — sofia_generate_sdp suppresses the m=audio then, when the
	                                  * answer is not built from the recorded offer lines (offer_mline). */
	unsigned int progress_sent:1;    /* a 183 Session Progress was emitted on this call (chan_sip SIP_PROGRESS_SENT
	                                  * parity): lets progressinband=no degrade RINGING to in-band ringback once
	                                  * early media exists, instead of collapsing onto NEVER. */
	struct sofia_srtp *srtp;         /* audio SDES-SRTP context (NULL = plain RTP); freed in destructor */
	struct sofia_srtp *vsrtp;        /* video SDES-SRTP context; freed in destructor */
	struct ast_variable *initreq_headers; /* inbound INVITE headers for ${SIP_HEADER()}; freed in destructor */
	struct ast_sockaddr last_src_addr; /* INVITE transport-source for ${SIPCHANINFO(peerip|recvip)} */
	char sig_transport[8];		/* inbound call: the transport its INVITE came over (udp/tcp/tls/ws/wss, sofia_request_transport);
					 * "" on an outbound call. ${CHANNEL(secure_signaling)} reads it. Set once in sofia_process_invite. */
	struct ast_sockaddr ourip; /* kernel-routed source IP for outbound From/Contact + SDP c= (sofia_resolve_ourip) */
	int callingpres; /* AST_PRES_* of our channel's caller: inbound from PAI/RPID or the peer's callingpres=; never hides the From (connected line) */
	int answer_identity;	/* outbound call: a trusted Remote-Party-ID/P-Asserted-Identity of a response to our INVITE set
				 * cid_num/cid_name/callingpres (sofia_response_identity); until then the 200 gives the
				 * caller the account's callerid=. Under pvt->lock. */
	int outgoing; /* 1=outbound dial, 0=inbound INVITE; drives RPID ;party=calling/called */
	/* A connected-line update arrived before the call was up, so it had no request of its own to ride on; the next
	 * 180/183 we emit carries the RPID/PAI and clears this (chan_sip SIP_PAGE2_CONNECTLINEUPDATE_PEND parity).
	 * Deliberately a plain int, not a :1 bitfield: the bitfield group above is written from both the channel thread
	 * (progress_sent) and the stack thread (offer_had_audio), so adding a bit there would widen that read-modify-write
	 * window. A word-sized store does not disturb its neighbours. */
	int connectedline_pending;
	struct sofia_history *history;	/* SIP history ring (sofia_history.c); lazily allocated, freed in destructor */
	int do_history;			/* per-dialog snapshot of sofia_record_history at creation (chan_sip parity) */
	int history_retained;		/* idempotency net: history already snapshotted into the retained ring */
	int call_inc_done; /* this pvt incremented peer->inUse — idempotency guard for DEC sites */
	int ring_inc_done; /* this pvt incremented peer->inRinging — idempotency guard */
	int hold_inc_done; /* this pvt has an OUTSTANDING peer->onHold +1 (set at the hold INC, cleared on
			    * resume/teardown). Tracks the +1 independent of the CURRENT notifyhold so a
			    * hangup-in-hold after a notifyhold=false reload still DECs -> no onHold leak. */
	struct ast_dsp *dsp; /* set by sofia_enable_dsp_detect for inband/auto DTMF or fax-CNG; freed in destructor */

	/* T.38 fax UDPTL state. udptl: per-dialog session, lazily allocated on first
	 * T.38 reINVITE, destroyed in the destructor. t38_state: 4-state machine.
	 * t38id: sofia_t38_abort sched ID (-1 = none); without it a peer that never
	 * acks the 200 OK leaves us stuck in PEER_REINVITE. t38_max_ifp: far-end
	 * advertised — LOAD-BEARING (peer max_ifp==0 forces T38_DISABLED). t38_our/
	 * their_parms: zero-init, filled during negotiation. */
	struct ast_udptl *udptl;
	int t38_state;
	int t38id;
	/* A peer's T.38 offer is answered only when someone takes the fax (chan_sip parity): the re-INVITE that moved
	 * T.38 to PEER_REINVITE is kept (nua_save_event) and answered 200 by sofia_t38_answer_root on
	 * AST_T38_NEGOTIATED, or 488 on a refusal or the 5 s timeout (sofia_t38_respond_488_root). Under pvt->lock;
	 * the event is freed on sofia_thread. */
	int t38_answer_pending;
	nua_saved_event_t t38_saved[1];
	/* The fax is over (AST_T38_REQUEST_TERMINATE while ENABLED): our re-INVITE offers the audio back (the image
	 * stream at port 0 when the session also had audio); T.38 stays ENABLED until its answer drops the image
	 * (then DISABLED). Cleared when the re-INVITE that carried it gets its final response (kept for a 491 retry),
	 * when a T.38 re-INVITE cannot be built, and on any change away from ENABLED (sofia_change_t38_state). Under
	 * pvt->lock. */
	int t38_ending;
	/* RFC 3264 §8: the last SDP we sent (offer or answer, non-WebRTC) had an m=image after its m=audio: the next offer
	 * keeps that stream, at port 0 once T.38 is over (the number of m= lines never decreases). Written by
	 * sofia_generate_sdp for an answer (under the channel lock for the answer and a 183, as sess_version, or
	 * pvt->lock); an offer's values wait in *_offer and count once its 2xx comes (RFC 3261 §14.1: a refused
	 * offer changes nothing), under pvt->lock. */
	int image_mline;
	int image_mline_offer;
	int audio_line_last_offer;
	/* The offer being answered had an m=image line (any port): an answer without live T.38 declines it at port 0,
	 * after the audio (RFC 3264 §6: one m= line per offered one). Under pvt->lock. */
	int offer_image_line;
	/* The offer being answered had its m=audio at port 0 (a T.38 offer without audio): the answer marks it with port
	 * 0 too (RFC 3264 §8.2), with the offer's transport and first format. Under pvt->lock. */
	int offer_audio_port0;
	char offer_audio0_proto[24];
	char offer_audio0_fmt[16];
	/* The m= lines of the last plain-SIP offer parsed (sofia_parse_sdp, current offers only; role = the line each
	 * of our sections answers): the answer to it mirrors them in order (RFC 3264 §6). offer_mline_fresh: that
	 * offer still waits for its answer (cleared by the answer's build, or when it is refused unanswered: a held
	 * T.38 offer's 488, its CANCEL). offer_mline_valid is 0 for a WebRTC offer (its own mirror, webrtc_reject_m).
	 * Under pvt->lock. */
	int offer_mline_valid;
	int offer_mline_fresh;
	int offer_mline_count;
	struct sofia_offer_mline offer_mline[SOFIA_OFFER_MLINES_MAX];
	/* The session's m= lines (RFC 3264 §8): those of the last answer we built, or of our last offer once its 2xx
	 * came (sofia_sdp_offer_answered, from offer_mline_pending); role = which of our sections is on each line. Our
	 * offers keep them in place and add new streams at the end; a 200 to an INVITE without an offer mirrors them.
	 * 0 until a peer offer has been answered (our offers then use the fixed layout). Under pvt->lock. */
	int session_mline_valid;
	int session_mline_count;
	struct sofia_offer_mline session_mline[SOFIA_OFFER_MLINES_MAX];
	/* The lines of the last offer we built from session_mline, committed on its 2xx. */
	int offer_mline_pending_valid;
	int offer_mline_pending_count;
	struct sofia_offer_mline offer_mline_pending[SOFIA_OFFER_MLINES_MAX];
	/* The audio m= line of the last SDP we sent (SOFIA_AUDIO_LINE_*): a re-offer while a fax runs keeps it as it was
	 * (RFC 3264 §8: absent in an image-only session, at port 0 when declined). Same writer as image_mline. */
	int audio_line_last;
	unsigned int t38_max_ifp;
	int t38_maxdatagram;
	int t38_ec_mode;
	int t38pt_usertpsource;
	struct ast_control_t38_parameters t38_our_parms;
	struct ast_control_t38_parameters t38_their_parms;
	/* RFC 4028 session-timer refresh tracking (sip show channels + AMI
	 * SessionTimerRefresh); populated at refresh-fire. zero = none yet. */
	int session_negotiated_expires; /* negotiated Session-Expires (s); 0 = no timer */
	time_t session_last_refresh_at; /* most recent refresh; 0 = never */
	/* RFC 4028 refresh, mirrored from the stack's negotiation (sofia_session_timer_plan): what the peer's last
	 * request/response said, and the result. The stack refreshes with its last INVITE or with no offer at all
	 * (see sofia_session_refresh_arm), so chan_sofia refreshes with a re-INVITE carrying the current SDP, or
	 * has the stack use UPDATE when the peer allows it. All under pvt->lock. */
	int st_remote_supported;        /* the peer's Supported had "timer" (sticky, as in the stack) */
	int st_remote_expires;          /* the peer's Session-Expires delta, 0 = none */
	int st_remote_refresher;        /* 0 any / 1 us / 2 the peer, from its refresher parameter (or Require: timer) */
	int st_remote_min_se;           /* the peer's Min-SE, 0 = none */
	int st_min_se_given;           /* the Min-SE last handed to the stack on this leg's handle (NUTAG_MIN_SE, kept by the handle), 0 = none: the stack's own ([general] session-minse) */
	int st_remote_update;           /* the peer's Allow lists UPDATE (set once an Allow was seen) */
	int session_we_refresh;         /* the stack made us the refresher */
	int session_interval;           /* the negotiated session interval (s), 0 = no timer */
	int session_update_refresh;     /* NUTAG_UPDATE_REFRESH(1) applied on the handle: the stack refreshes with UPDATE */
	int session_update_refused;     /* the peer refused an UPDATE refresh: re-INVITE for the rest of the call */
	int session_refresh_sched_id;   /* -1 = none; our re-INVITE refresh timer (del-or-fire idiom) */
	int session_refresh_cancelled;  /* refresh timers cancelled while their callback was already running */
	int allowtransfer; /* per-call REFER policy; inherits peer->allowtransfer; gated at sofia_process_refer */
	/* Blind/attended-transfer BYE deferral (RFC 5589 §6.1): we must not race the
	 * transferer's UA BYE with our own nua_bye, or sofia-sip drops the pending
	 * terminal NOTIFY and the transfer never completes. When set, sofia_hangup
	 * skips its nua_bye; a sched timer (defer_bye_sched_id) BYEs after
	 * SOFIA_DEFER_BYE_TIMEOUT_MS for UAs that don't auto-BYE. Incoming BYE cancels it. */
	int defer_bye;
	int defer_bye_sched_id;
	/* Mobile push wake-up (sofia_push.c): push_parked is set pre-channel on the dialing
	 * thread (sofia_request_call) and cleared under pvt->lock (resume commit / hangup /
	 * timeout). sip_callid = the PRE-GENERATED SIP Call-ID of the deferred INVITE — the
	 * uuid the push announces to the phone; distinct from pvt->callid (debug pointer hex). */
	int push_parked;
	int route_defaddr;		/* pre-channel: a host=dynamic peer whose kept bindings all expired and that is
					 * unregistered routes to its defaultip= (chan_sip create_addr_from_peer -> defaddr) */
	int push_appending;		/* multi-ring fork resume posted; the parked-registry entry stays live for LATE APPENDS until answer/hangup - the hangup hook must run even though push_parked already dropped to 0 */
	int push_inflight;		/* P2: the no-provisional guard parked this pvt with its INVITE on the wire; the hangup hook reaps that entry too */
	int push_single;		/* the pushed call went to ONE binding outside a fork and its entry waits for the outcome (answer or hangup) to tell the other pushed devices: the hangup hook reaps that entry too */
	char sip_callid[64];
	char dialog_callid[256];	/* the SIP Call-ID of this call's dialog, once seen (sofia_thread): a SUBSCRIBE reusing it is refused */
	/* P2 no-provisional guard: armed after the single-contact INVITE to a tokened peer on a
	 * connection-oriented transport; a suspended phone's socket looks alive but swallows the
	 * INVITE, so with no 1xx in push_noresponse seconds the driver pushes with the SAME
	 * Call-ID and, on the wake REGISTER, swaps the leg (unbind old handle FIRST, then async
	 * destroy - a late response on the old leg must never validate against this pvt). */
	int push_guard_sched_id;	/* -1 = none; defer-BYE del-or-fire idiom */
	int got_provisional;		/* any >=100 on the in-flight INVITE (under pvt->lock) */
	time_t push_swapped_at;		/* when the inflight swap posted the new leg (486-after-swap field counter) */
	/* This leg negotiated WebRTC (DTLS-SRTP + ICE-lite + rtcp-mux). Set
	 * by sofia_parse_sdp ONLY after the DTLS/ICE commit fully succeeds; read by
	 * sofia_generate_sdp to emit the UDP/TLS/RTP/SAVPF profile + the a= block. */
	unsigned int is_webrtc:1;
	/* This leg is the WebRTC OFFERER (gabpbx dialed a webrtc=yes peer and
	 * built the FIRST SDP as a DTLS-SRTP/ICE-lite OFFER). Provisioned at outbound
	 * call setup (sofia_call) with default_setup=ACTPASS + ICE-lite BEFORE the offer
	 * is generated, then is_webrtc is set so sofia_generate_sdp emits a WebRTC OFFER.
	 * Distinguishes the offerer from the WebRTC answerer at the answer-parse commit:
	 * when set, the browser's ANSWER applies remote fingerprint/setup/ufrag/pwd/
	 * candidates but DOES NOT re-run set_configuration (our cert + DTLS ctx were
	 * built for the offer and must not be rebuilt). 0 for the WebRTC answerer path and
	 * for every plain-SIP leg. */
	unsigned int webrtc_offerer:1;
	/* WebRTC video offerer: gabpbx OFFERED video over WebRTC. DISTINCT from webrtc_video_accepted (the
	 * answerer path) — they are mutually exclusive per call. sofia_generate_sdp emits a real m=video when
	 * webrtc_video_accepted OR (on an offer build: webrtc_video_offerer && the live video capability,
	 * pvt->capability & AST_FORMAT_VIDEO_MASK), NEVER both. The offerer emit is gated on the DURABLE video
	 * capability, not webrtc_video_answer_applied — that flag ONLY guards one-time answer application (see
	 * below), so gating the emit on it would drop video on a later offerer re-INVITE. Set in
	 * sofia_webrtc_provision_offer when the effective capability has VP8/H264 and pvt->vrtp already exists
	 * (sofia_rtp_init created it at chan_sofia.c:1421). */
	unsigned int webrtc_video_offerer:1;
	/* Remote DTLS/ICE from the browser ANSWER has been applied to the live
	 * engine (set-once; guards a re-INVITE/2nd 18x+200 from re-applying). */
	unsigned int webrtc_answer_applied:1;
	/* Peer advertised a=ice-options with the ice2 token (RFC 8839 §5.6 / RFC 8445 §10), so it is an
	 * RFC 8445 agent and uses regular nomination. STICKY for the life of the dialog: a peer can lose
	 * the attribute on a later offer — some clients truncate a multi-token
	 * ice-options when it re-serialises SDP, and its hold re-offer therefore arrives without ice2 —
	 * and re-reading it per body would silently downgrade a live call to the RFC 5245 rules mid-way.
	 * Absence NEVER rejects or downgrades the media: RFC 8829 §3.5.5 requires accepting descriptions
	 * without it. It only selects which nomination policy applies (RFC 8445 §8.1.1). */
	unsigned int peer_ice2:1;
	/* WebRTC answerer interop (RFC 8829 §5.3.1): values echoed into the WebRTC answer SDP.
	 * webrtc_mid: offered audio a=mid token (default "0" if the offer omitted it),
	 *   emitted as m=audio a=mid + the mid inside session a=group:BUNDLE.
	 * webrtc_bundle: offer carried a session-level a=group:BUNDLE (RFC 8843) — gate
	 *   for emitting the answer's session-level a=group:BUNDLE.
	 * webrtc_tls_id: per-DTLS-association stable id, 16 random bytes as 32 hex chars
	 *   (RFC 8842 §5.2); generated ONCE at the WebRTC commit, reused on re-INVITE. */
	char webrtc_mid[256];	/* RFC 5888/8843 mid token; 256B so a standards-legal long offered mid is not truncated */
	unsigned int webrtc_bundle:1;
	char webrtc_tls_id[40];
	char webrtc_cname[24];               /* RFC 3550 CNAME for our a=ssrc lines; generated once/dialog, audio+video shared */
	char webrtc_msid[40];                /* our MediaStream id (a=msid / a=ssrc msid), audio+video shared */
	unsigned int webrtc_video_bundled:1; /* offered m=video mid is in a=group:BUNDLE -> video rides pvt->rtp (no separate vrtp) */
	/* multi-m-line WebRTC / video over WebRTC (RFC 3264 §6 + RFC 8843): the WebRTC answer MUST carry one m=
	 * line per offered m= line (unaccepted ones reflected at port 0). Recorded at parse, emitted by
	 * sofia_generate_sdp. The audio-only path accepts audio and port-0 reflects ALL non-audio sections (incl. video) so a
	 * browser audio+video+datachannel offer is not rejected for an m-line mismatch; the non-BUNDLE video path ACCEPTS video on a
	 * separate non-BUNDLE pvt->vrtp transport (its own DTLS/ICE), datachannel stays port-0. */
	char webrtc_video_mid[256];          /* offered m=video a=mid ("" = no video offered); 256B — see webrtc_mid */
	int webrtc_mid_ext_id;               /* RFC 8285/8843 §9: negotiated a=extmap id for sdes:mid (0 = none/non-WebRTC) */
	unsigned int webrtc_video_offered:1;
	unsigned int webrtc_video_accepted:1;    /* VP8/H264 intersect + own DTLS/ICE attrs + rtcp-mux + NOT bundle-only */
	/* non-BUNDLE video transport: the m=video runs on pvt->vrtp with its OWN
	 * DTLS association + ICE, NOT bundled with the audio transport (RFC 8843 §7 separate-transport). */
	char webrtc_video_tls_id[40];                /* RFC 8842 a=tls-id for the VIDEO association (distinct from webrtc_tls_id) */
	unsigned int webrtc_video_answer_applied:1;  /* one-shot: vrtp DTLS/ICE already armed — do NOT re-arm on a re-INVITE */
	unsigned int webrtc_video_bundle_only:1;     /* offer's m=video carried a=bundle-only (RFC 8843 §7.3.2) → MUST keep video port-0 reflected, cannot move out */
	int webrtc_reject_m_count;
	int webrtc_accepted_video_idx;           /* reject_m index of the accepted video — the accepted-video emit path emits it real, the emit skips ONLY this entry; every OTHER m=video is port-0 reflected (exactly one accepted video, RFC 3264 §6 count). -1 = none */
	int webrtc_audio_offer_idx;              /* ABSOLUTE position of the m=audio in the offer's m= list (0-based). The answer MUST mirror offer m-line ORDER (RFC 3264 §6 / RFC 8829 §5.3): the emit walks offer slots 0..N and places audio at THIS index, every non-audio section at its webrtc_reject_m[].offer_idx. -1 = no audio offered */
	unsigned int webrtc_reject_overflow:1;   /* >ARRAY_LEN(webrtc_reject_m) non-audio m= offered → emit fails closed (RFC 3264 §6: cannot drop m-lines) */
	struct sofia_webrtc_reject_m {
		char type_name[16];  /* offered m= media-type STRING (sofia m_type_name), echoed verbatim (RFC 3264 §6) */
		char proto[40];      /* m= transport proto-name (a port-0 reflect keeps it; RFC 3264) */
		char fmt[24];        /* first m= format token */
		char mid[256];       /* its a=mid (RFC 8843 — must appear in the answer too); 256B — see webrtc_mid */
		int offer_idx;       /* ABSOLUTE position of THIS section in the offer's m= list (0-based), so the answer mirrors offer order (RFC 3264 §6 / RFC 8829 §5.3) */
	} webrtc_reject_m[6];
	/* WebRTC DataChannel (RFC 8831/8832) transport handle, NULL when this leg has no
	 * negotiated m=application. An opaque ao2 object owned by sofia_datachannel.c (the usrsctp
	 * AF_CONN association bundled on pvt->rtp's DTLS). A plain pointer — no #ifdef needed for the
	 * pointer itself; sofia_dc_attach/detach are no-ops without usrsctp. Implemented at the SDP layer. */
	struct sofia_datachannel *dc;
	/* WebRTC DataChannel SDP negotiation (RFC 8841 m=application). Mirrors the webrtc_video_*
	 * fields: parsed at sofia_parse_sdp, emitted by sofia_generate_sdp. The m=application shares the
	 * AUDIO BUNDLE ICE+DTLS transport (NO new transport) — only the SCTP layer is per-m=application.
	 *   dc_offered:  the browser offered an m=application UDP/DTLS/SCTP webrtc-datachannel section.
	 *   dc_accepted: gabpbx accepted it (datachannel=yes AND webrtc AND HAVE_USRSCTP AND in BUNDLE AND
	 *                the audio WebRTC leg committed) → sofia_dc_attach ran, emit a REAL m=application;
	 *                0 → port-0 reflect it via webrtc_reject_m (exactly like a declined m-line).
	 *   dc_sctp_port: the offer's a=sctp-port (RFC 8841; browser default 5000). Passed to sofia_dc_attach.
	 *   dc_max_message_size: the offer's a=max-message-size (RFC 8841; browser default 262144). 0 = unset.
	 *   dc_mid: the offer's m=application a=mid, echoed in the answer + added to a=group:BUNDLE. */
	unsigned int dc_offered:1;
	unsigned int dc_accepted:1;
	uint16_t dc_sctp_port;
	unsigned int dc_max_message_size;
	char dc_mid[256];	/* m=application a=mid; 256B — see webrtc_mid */
	/* OFFER-side WebRTC DataChannel (we ORIGINATE the m=application to the far leg, e.g. the bridged
	 * callee). DISTINCT from dc_offered/dc_accepted, which are INBOUND-answer-only (a peer offered US a
	 * DataChannel and we accepted). These two own the OUTBOUND offer:
	 *   dc_offerer:       sofia_webrtc_provision_offer emitted an m=application in OUR outbound offer
	 *                     (datachannel=yes peer + usrsctp); sofia_dc_attach already ran (usrsctp starts
	 *                     before the offer leaves). Gates the m=application EMIT + the BUNDLE token +
	 *                     the reject-loop skip alongside dc_accepted. Cleared if the far leg declines.
	 *   dc_answer_applied: the far leg's ANSWER accepted our offered DataChannel (its m=application has a nonzero
	 *                     a=sctp-port AND our dc_mid is a token in its a=group:BUNDLE) → keep pvt->dc.
	 *                     One-shot guard so a re-INVITE/duplicate 2xx does not re-apply. */
	unsigned int dc_offerer:1;
	unsigned int dc_answer_applied:1;
};

/* A leg that uses one audio codec at a time (pvt->audio_fmt): an inbound leg, of which we are the UAS, that is not
 * WebRTC. A fork child is an outbound leg whose `outgoing` stays 0. WebRTC legs are left as they were, with every
 * negotiated codec (their endpoints take any of them); is_webrtc is set by the parse of the first offer, so that
 * parse also passes what the offer says. */
static inline int sofia_leg_one_codec(const struct sofia_pvt *pvt, int webrtc_offered)
{
	return !pvt->outgoing && !pvt->is_fork_child && !pvt->is_webrtc && !webrtc_offered;
}

/* The codec a re-INVITE is due for on a one-codec leg, 0 when none: the called leg's codec this caller was asked
 * to move to (audio_fmt_want), while it is not the one in use, the far end still has it among the negotiated
 * codecs, and it did not refuse it earlier in the call. */
static inline format_t sofia_leg_codec_due(const struct sofia_pvt *pvt)
{
	format_t want = pvt->audio_fmt_want;

	if (!want || want == pvt->audio_fmt || !(want & pvt->capability) || (want & pvt->audio_fmt_refused)) {
		return 0;
	}
	return want;
}

struct sofia_peer {
	AST_DECLARE_STRING_FIELDS(
		AST_STRING_FIELD(name);
		AST_STRING_FIELD(secret);
		AST_STRING_FIELD(md5secret);    /* pre-hashed digest secret = MD5(user:realm:secret) as 32-hex string; used directly as a1_hash so config holds no cleartext password (chan_sip parity). Takes PRECEDENCE over peer->secret when both set; LOG_WARNING on dual-set. */
		AST_STRING_FIELD(context);
		AST_STRING_FIELD(host);
		AST_STRING_FIELD(defaultuser);
		AST_STRING_FIELD(fromuser);
		AST_STRING_FIELD(fromdomain);
		AST_STRING_FIELD(regexten);
		AST_STRING_FIELD(publish_exten);	/* outbound PUBLISH: explicit exten(s) to publish (ext1&ext2@ctx&...); overrides regexten/name as the publish source. Empty = use regexten/name. */
		AST_STRING_FIELD(pub_gruu);	/* GRUU: public GRUU minted by the registrar for this peer's +sip.instance (RFC 5627 §5.2), learned from the REGISTER 200 Contact. Opaque URI. Empty = none/not-registered. */
		AST_STRING_FIELD(temp_gruu);	/* GRUU: temporary GRUU (rotates per refresh). Opaque URI. Empty = none. */
		AST_STRING_FIELD(service_route);	/* Service-Route (RFC 3608) learned from the REGISTER 200 (service_route=yes), as a ready "<uri;lr>,..." Route value pre-loaded on outbound INVITEs to the registrar domain. Empty = none. */
		AST_STRING_FIELD(callbackextension);	/* when registering AS a client to an upstream provider, user-portion of our Contact URI telling upstream which local extension to call back; implemented via NUTAG_M_USERNAME on the outbound REGISTER (a challenge answer resends that same request); the /extension of a register => line sets it too. Empty = "s" on a register => line (sofia_register_contact_user, chan_sip default); incoming calls on that trunk use it as the extension (Request-URI user). */
		AST_STRING_FIELD(regdomain);	/* register => user@DOMAIN: the registration domain - host of the To/From address of record and of the Request-URI (RFC 3261 §10.2) - when it is not the host the REGISTER is sent to (chan_sip regdomain). Empty = the host. Set only by the register => line. */
		AST_STRING_FIELD(authuser);	/* register => ...:secret:AUTHUSER@host: digest username of the outbound REGISTER when it differs from the user (chan_sip authuser). Empty = defaultuser. Set only by the register => line. */
		AST_STRING_FIELD(subscribecontext);	/* SUBSCRIBE-method dispatch context override (chan_sip parity); inherits default_subscribecontext when empty. LIMITATION: per-peer dialplan dispatch not yet implemented (MWI uses peer->mailboxes; unknown events auto-202). */
		AST_STRING_FIELD(accountcode);	/* CDR billing-tag propagated to channel->accountcode at sofia_new (chan_sip parity); truncated to AST_MAX_ACCOUNT_CODE=20 at CDR-write. Per-peer only (no [general] default). */
		AST_STRING_FIELD(disallowed_methods);	/* comma-separated SIP methods blocked from outbound Allow header (chan_sip parity); inherits sofia_cfg.disallowed_methods when empty. Parse-compatibility only: dynamic NUTAG_ALLOW generation deferred. */
		AST_STRING_FIELD(callerid);
		AST_STRING_FIELD(cid_name);   /* per-peer CID name (chan_sip parity); fallback at sofia_resolve_identity when channel connected.id.name is empty. */
		AST_STRING_FIELD(cid_num);    /* per-peer CID number (chan_sip parity); fallback at sofia_resolve_identity when channel connected.id.number is empty (dialplan CALLERID() overrides). */
		AST_STRING_FIELD(cid_tag);    /* per-peer CID tag (chan_sip parity); overrides sofia-sip auto-generated From-tag at sofia_build_from when set. */
		AST_STRING_FIELD(forceddiversion);  /* per-trunk DID forced into the outbound Diversion header (RFC 5806) on a forwarded call, so the carrier gets a trunk-owned number it can validate. Empty = disabled (legacy data-driven Diversion preserved). Read by sofia_add_diversion under peer->lock. */
		AST_STRING_FIELD(message_context);  /* per-peer override of [general] message_context for inbound out-of-dialog MESSAGE; empty inherits */
		AST_STRING_FIELD(mwi_subscribe);    /* outbound MWI watcher: <localmailbox>[@context]; chan_sofia SUBSCRIBEs this peer (trunk) for Event: message-summary and injects the received MWI into the LOCAL ast_event MWI cache. Empty = off. DISTINCT from the subscribemwi inbound bool. */
		AST_STRING_FIELD(subscribe_event);  /* generic outbound SUBSCRIBE (RFC 6665): <event>[;<accept-mime>][;<expires>]; chan_sofia SUBSCRIBEs this peer (trunk) for an arbitrary event package and surfaces each NOTIFY as the AMI event SofiaEventNotify. Empty = off. Separate from mwi_subscribe (sofia_eventsub.c). */
		AST_STRING_FIELD(nonce);
		AST_STRING_FIELD(outboundproxy);	/* per-peer outbound proxy override; empty = inherit sofia_cfg.outboundproxy or no Route */
		AST_STRING_FIELD(srtpcipher);		/* comma-separated SRTP suite preference; empty = inherit sofia_cfg.default_srtpcipher or sdp_crypto.c default AES_CM_128_HMAC_SHA1_80 */
		AST_STRING_FIELD(mohinterpret);		/* MOH class played when remote puts us on hold; empty = inherit default_mohinterpret or system default */
		AST_STRING_FIELD(mohsuggest);		/* MOH class suggested to the bridged channel when this peer puts us on hold (inbound dir implemented; outbound Alert-Info deferred) */
		AST_STRING_FIELD(language);		/* audio language locale propagated to ast_channel.language at sofia_new (chan_sip parity); empty = inherit default_language or core default */
		AST_STRING_FIELD(parkinglot);	/* parking-lot routing propagated to ast_channel.parkinglot at sofia_new (chan_sip parity); empty = inherit default_parkinglot (chan_sip default is "default") */
		AST_STRING_FIELD(lockuseragent_prefixes);	/* comma-separated User-Agent prefix allowlist: with lockuseragent=yes and this non-empty, REGISTER passes if its User-Agent starts (case-insensitive) with ANY listed prefix, bypassing first-REGISTER auto-capture. Empty = strict capture-on-first-REGISTER. For multi-device-per-peer + vendor-family allowlists. */
	);
	int type;
	int port;
	int expire;
	int lastms;
	int expiresecs;
	format_t capability;
	struct ast_codec_pref prefs;
	int nat;
	int dtmfmode;
	int directmedia;
	int busy_on_busy;
	int max_contacts;
	int encryption;                 /* SDES-SRTP per-peer toggle (0/1); default off; encryption=yes enables */
	int webrtc;                     /* WebRTC per-peer toggle (0/1): the ENABLE/permission for DTLS-SRTP + ICE-lite + rtcp-mux; default off; webrtc=yes enables. The actual media profile is decided by the target's physical transport (sofia_offer_effective_webrtc), so webrtc=yes never forces DTLS onto a non-ws/wss target. */
	int push;                       /* mobile push wake-up per-peer override: -1 = inherit [general] push, 0 = never push/capture this peer, 1 = allowed (still requires stored tokens to act) */
	int datachannel;                /* WebRTC DataChannel per-peer toggle (0/1): accept the offered m=application (RFC 8841 SCTP) on the BUNDLE'd audio DTLS; default off; requires webrtc=yes + a usrsctp build. With it off the m=application is port-0 reflected exactly as today. */
	int webrtc_video_bundle;        /* WebRTC video BUNDLE per-peer toggle (0/1): ride video on the audio ICE/DTLS transport (RFC 8843 max-bundle) instead of a separate vrtp; default off; requires webrtc=yes. Off = today's separate-transport video. Consumed during BUNDLE video staging. */
	int flowclose_emit_unregister;  /* RFC 5626 flow-close policy (0/1; default 0): a connection-oriented binding is ALWAYS removed when its flow closes. 0 = remove silently (no external unregister side-effects: no AMI PeerStatus, BLF/devstate, regexten) — avoids a BLF flap on browser F5. 1 = also emit the full unregister side-effects. Per-peer overrides [general]. */
	int callingpres;                /* AST_PRES_* mask; per-peer default presentation (chan_sip parity); default AST_PRES_ALLOWED_USER_NUMBER_NOT_SCREENED (=0) */
	int sendrpid;                   /* 0=none / 1=PAI / 2=RPID (chan_sip SIP_SENDRPID parity) */
	int trustrpid;                  /* 0/1; trust inbound PAI/RPID (chan_sip SIP_TRUSTRPID parity) */
	int call_limit;                 /* max simultaneous calls; 0=unlimited (chan_sip parity) */
	int inUse;                      /* runtime cached count of active calls; NOT realtime-persisted (chan_sip parity) */
	int inRinging;                  /* runtime cached count of ringing/proceeding calls */
	int onHold;                     /* runtime cached count of on-hold calls; ast_atomic_fetchadd_int at hold transition */
	int busy_level;                 /* soft-cap; outbound returns BUSY (486) when inUse >= busy_level (chan_sip parity) */
	/* session timers (RFC 4028): 4-key per-peer config (chan_sip parity); sofia-sip handles wire mechanics via NUTAG_*. Inherits sofia_cfg.default_session_* at sofia_peer_alloc. */
	int session_timers;             /* SESSION_TIMERS_* mode enum (OFF/ACCEPT/ORIGINATE/REFUSE) (chan_sip parity) */
	int session_expires;            /* Session-Expires seconds (chan_sip parity); default sofia_cfg.default_session_expires=1800 */
	int session_minse;              /* Min-SE seconds (chan_sip parity); default 90 (RFC 4028 §3 floor) */
	int session_refresher;          /* SESSION_REFRESHER_AUTO/UAC/UAS preference (chan_sip parity); mapped to sofia-sip nua_*_refresher at NUTAG emit */
	int allowtransfer;              /* TRANSFER_OPENFORALL/CLOSED REFER gate (chan_sip parity); inherits default_allowtransfer; gated at sofia_process_refer entry */
	int allowsubscribe;             /* 0=block / 1=allow SUBSCRIBE (chan_sip parity); gated at sofia_process_mwi_subscribe (per-peer) + sofia_process_subscribe entry (global). Default inherited from default_allowsubscribe (1). */
	int publish;                    /* outbound PUBLISH (RFC 3903): when 1 and [general] publish_server is set, chan_sofia PUBLISHes this peer's hint (regexten/subscribecontext) dialog-info state to the central server. Default 0. */
	int gruu;                       /* GRUU/RFC 5626: when 1, the outbound REGISTER advertises a stable +sip.instance (urn:uuid from EID+name) so a GRUU-capable registrar can mint a pub-gruu. Default 0 (opt-in). */
	int use_gruu_contact;           /* GRUU (RFC 5627 §4.4): when 1 (default) AND gruu=yes AND a pub-gruu was learned, use it as the outbound dialog Contact. Interop kill-switch: set no to keep advertising/learning but not use it as Contact. Default 1. */
	int use_service_route;          /* Service-Route (RFC 3608): when 1, ingest the registrar's Service-Route from the REGISTER 200 and pre-load it on outbound INVITEs to that domain. Default 0 (opt-in; applying it diverts outbound routing). */
	int path_support;               /* Path (RFC 3327): when 1, as the registrar for this dynamic peer, accept + store the Path from its REGISTER and pre-load it as a Route on requests to its contacts. Default 0 (opt-in; accepting Path is a trust decision, RFC 3327 §7). */
	int rel100;                     /* 100rel/PRACK (RFC 3262): when 1, send NON-183 provisionals (180 Ringing etc.) to this peer RELIABLY (Require: 100rel + RSeq, await PRACK) via NUTAG_EARLY_MEDIA on the inbound handle. The 183 early-media is already reliable when the caller advertises 100rel. Default 0 (opt-in; some UACs mishandle a reliable 180). */
	int sip_outbound;               /* RFC 5626 SIP Outbound (register=> trunks): when 1, the outbound REGISTER advertises Supported: outbound,path + carries a stable +sip.instance and reg-id=1 on the Contact, so the registrar/edge proxy maintains the client-initiated flow. Manual signals (no native outbound engine). Default 0 (opt-in). */
	int sip_outbound_active;        /* RFC 5626 runtime: set when the REGISTER 2xx confirmed outbound (Require: outbound). Informational (shown in sip show peer); not config. */
	int flow_timer;                 /* RFC 5626 Flow-Timer (seconds) learned from the REGISTER 2xx (§4.4); 0 = none advertised. Informational. */
	int reg_handle_dirty;           /* peer->nh must be rebuilt before the next REGISTER, done on the next refresh: a reload toggled gruu/sip_outbound (the surviving handle carries merged Supported/M_FEATURES prefs that can only be dropped that way), or a registration attempt was given up while its challenged request still waits for credentials in the handle queue (sofia_register_attempt_failed). */
	/* Buggy-CISCO MWI fix (chan_sip parity): when set, the Voice-Message: NOTIFY
	 * body line OMITS the trailing " (0/0)" suffix (some Cisco stacks reject it).
	 * Per-peer only (no [general] default); default 0 = standard RFC 3842. */
	int buggymwi;
	/* security: locks peer registration to the single User-Agent captured at first
	 * successful REGISTER; later REGISTERs with a different UA are 401-rejected +
	 * an AMI LockUserAgentReject event fires (anti UA-spoofing). chan_sip parity
	 * (extended to config-file too). Default 0 (FALSE). */
	int lockuseragent;
		int usereqphone;                /* add RFC 3966 ;user=phone to outbound URIs when the username is digit-only (chan_sip parity); inherits default_usereqphone; used in Request-URI + From-URI builders. */
	int maxforwards;                /* RFC 3261 §20.22 Max-Forwards initial value (1-255; chan_sip parity); inherits default_max_forwards; emitted via SIPTAG_MAX_FORWARDS_STR at outbound nua_* sites. */
	ast_group_t callgroup;          /* call group bitmask (groups 0-63) */
	ast_group_t pickupgroup;        /* pickup group bitmask — call groups this peer can pick up */
	struct ast_variable *chanvars;  /* linked list of per-peer setvar= and header= entries. setvar applied to the channel via pbx_builtin_setvar_helper at sofia_new; header= stored as __SIPADDHEADERpreNN channel-vars that sofia_build_addheader_str injects as SIPTAG_HEADER_STR (chan_sip parity). Iterated directly off the peer (pvt holds an ao2-ref for the channel's lifetime). Freed in sofia_peer_destructor via ast_variables_destroy. */
	struct ast_ha *ha;              /* per-peer permit/deny ACL chain (NULL = no ACL) */
	struct ast_ha *contactha;       /* SEPARATE ACL applied to the Contact-header IP at REGISTER (distinct from peer->ha source-IP ACL): blocks an allowed source registering a disallowed Contact-IP (chan_sip parity). Inherits sofia_cfg.contact_ha. */
	struct ast_dnsmgr_entry *dnsmgr; /* async DNS-tracking handle for peers with host=hostname; NULL when host is an IP-literal or dnsmgr disabled. Callback updates peer->src_addr on DNS change. Lifecycle (UAF-safe): ao2_bump(peer) at registration for a callback-safe ref; release-then-unref BEFORE refcount hits 0 at reload-sweep; defensive ast_dnsmgr_release in the destructor. */
	struct ast_ha *directmediaha;   /* cross-leg direct-media ACL (chan_sip parity): at sofia_get_rtp_peer, the BRIDGE PARTNER's directmediaha is tested against THIS leg's RTP remote addr — "peer X directmediadeny=Y/24" refuses direct media when the other leg's endpoint is in Y/24. Per-peer only. */
	unsigned int last_nc;
	char last_cnonce[128];          /* RESERVED. The nc-replay check is now strict per-nonce monotonic and cnonce-INDEPENDENT (RFC 2617 §3.2.2; a valid-but-replayed nc rotates the nonce verify-first, see sofia_verify_digest_auth), so this field is no longer consulted by the auth path; retained to avoid a struct-layout change. Cleared on nonce regen. */
	time_t nonce_issued_at;
	int insecure;
	time_t nosecret_noted;		/* when its REGISTER refused for having no secret was last reported (once an hour) */
	int transport;
	nua_handle_t *nh;
	struct ast_sockaddr addr;
	int registered;
	time_t lastmsgsent;
	time_t reg_expiry;
	int reg_attempts;
	int regdomainport;	/* register => user@domain:PORT: port of the registration domain in the Request-URI (chan_sip regdomainport); 0 = none. Set only by the register => line. */
	char reg_signature[33];	/* register => trunk: MD5 hex of everything its REGISTER carries (sofia_register_signature), stored when its handle is built; a reload that changes it rebuilds the handle. Under peer->lock. */
	int reg_requested_expiry;	/* register => ...~EXPIRY: Expires asked for in every outbound REGISTER (chan_sip configured_expiry); 0 = [general] defaultexpiry. Set only by the register => line. */
	int reg_auth_tries;	/* register => trunk: 401/407 answered in the current registration attempt; capped at SOFIA_REG_MAX_AUTHTRIES (chan_sip MAX_AUTHTRIES), reset when a new attempt starts and on 200. Under peer->lock. */
	ast_mutex_t lock;
	/* Qualify/NAT fields */
	int qualify;
	int qualifyfreq;
	int qualify_pending;             /* 1 = a qualify dispatch onto sofia_thread is in flight; gates the aux-thread timer from piling up duplicates */
	int qualifytimeout;
	enum sofia_peer_status peer_status;
	struct timeval last_response;
	struct timeval qualify_sent;
	struct timeval last_qualify;
	nua_handle_t *qualify_nh;
	struct ast_sockaddr qualify_addr;	/* where the qualify in flight was sent (peer->src_addr then) */
	struct ast_sockaddr qualify_failed_addr;	/* where the last unanswered qualify went */
	time_t qualify_failed_at;	/* when that unanswered qualify was sent (0 = none) */
	int is_realtime;
		int is_register_line;
	/* Transient flag used only by sofia_reload_worker for mark-and-sweep
	 * (chan_sofia.c sofia_peer_mark_cb / sofia_peer_sweep_cb). Set/cleared
	 * exclusively on sofia_thread inside the reload critical section, so it
	 * never needs a lock. Outside reload, always 0. */
	int _reload_marked;
	struct ast_sockaddr src_addr;
	/* Registration-log de-duplication. The human-readable "Sofia REGISTER OK" NOTICE is
	 * emitted once per peer and afterwards only when something an operator would act on
	 * changed: the source IP (the ADDRESS, never the port) or the User-Agent. A phone
	 * behind NAT picks a new source port on every refresh, and a browser client whose
	 * flow closes and comes straight back really does add and remove bindings, so both
	 * pass sofia_register_changed() on every single REGISTER and used to flood the log
	 * with lines that said nothing new. Only the log is gated: the AMI events and the
	 * device-state updates still fire on every transition, so no consumer loses anything.
	 * Written under peer->lock. */
	char reg_log_ip[64];		/* address only (no port) of the last announced REGISTER OK */
	char reg_log_ua[128];		/* User-Agent of the last announced REGISTER OK */
	int reg_log_seen;		/* 1 once a REGISTER OK has been announced for this peer */
	/* registration-route transport snapshot (paired with src_addr). Set under
	 * peer->lock from the registering Contact's ;transport= so requests to a
	 * TCP/TLS-registered phone don't silently default to UDP. "udp"/empty -> no
	 * param emitted (UDP fleet byte-identical); ws/wss stored but not yet in RURIs. */
	char reg_transport[8];
	/* B perf index (peers_by_ipport): the last IP+port key under which this peer is currently indexed,
	 * and whether it is. Maintained ONLY by the serialized sofia_peer_ipport_reindex/_unindex, so a peer
	 * address change is unindex(old key) + index(new key). */
	struct ast_sockaddr ipport_key;
	int ipport_indexed;
	/* SDP video bandwidth ceiling emitted as media-level b=CT:%d (RFC 4566 §5.8),
	 * video media only (chan_sip parity). Default 384 kbps from default_maxcallbitrate;
	 * set maxcallbitrate=0 to suppress the b=CT line. */
	int maxcallbitrate;
	/* CDR AMA-flags (DOCUMENTATION/BILLING/OMIT) propagated to ast_channel.amaflags
	 * at sofia_new, only when non-zero (else channel-core default; chan_sip parity).
	 * Default 0. Per-peer only. */
	int amaflags;
	/* MWI subscription-model gate (chan_sip parity). 0 = no (default) = UNSOLICITED MWI: push a
	 * message-summary NOTIFY to the registered contact on REGISTER + on mailbox change, no SUBSCRIBE
	 * needed. 1 = yes = SUBSCRIBE-only (MWI only on an active inbound MWI subscription). Default 0. */
	int subscribemwi;
	/* Treat every inbound SDP as new, ignoring the o= session-version (chan_sip parity). Implemented:
	 * =no (default) honors RFC 3264 §8 — an inbound re-offer with the same origin + an
	 * unchanged (<=) o= version is a no-op and the media/RTP remote is NOT re-applied (sofia_parse_sdp),
	 * which stops an UPDATE/re-INVITE re-sending the private c= from clobbering the symmetric-RTP-latched
	 * public source (no audio). =yes = the old always-reprocess behavior (escape hatch for RFC-violating
	 * UAs that change media without bumping the version). Default 0 (=no). */
	int ignoresdpversion;
	/* promiscredir= (chan_sip: call the Contact of a 3xx at the host it names). Read and
	 * unused: a 300/301/302 is always followed through the dialplan with the user part of
	 * its Contact (sofia_redirect_parse), never at its host. Kept so that a chan_sip
	 * configuration loads unchanged. Default 0; inherits default_promiscredir. */
	int promiscredir;
	/* flag for SDP codec-ptime auto-detection (chan_sip parity). Parse-compatibility only:
	 * the sofia_parse_sdp autoframing gate is not implemented yet, so this has no behavioral
	 * effect today (LIMITATION in sample.conf). Default 0; inherits default_autoframing. */
	int autoframing;
	/* fax CNG-tone detection + T.38 reINVITE trigger mode (none/cng/t38/cng+t38;
	 * chan_sip two-bit encoding). Implemented: CNG enables DSP fax-tone detect; T38
	 * redirects to the fax extension on a peer T.38 reINVITE. */
	int faxdetect_mode;
	/* T.38 fax UDPTL config (chan_sip parity; opt-in via
	 * t38pt_udptl=yes|fec|redundancy|none[,maxdatagram=N]):
	 *   t38pt_udptl: 0=disabled / 1=enabled (t38_ec_mode selects EC mode)
	 *   t38_ec_mode: SOFIA_T38_EC_NONE/_FEC/_REDUNDANCY (parsed from t38pt_udptl=)
	 *   t38_maxdatagram: per-peer FaxMaxDatagram (-1 = inherit default; 0+ = override)
	 *   t38pt_usertpsource: 1 = symmetric-RTP UDPTL destination override.
	 * Inherited at sofia_pvt allocation by sofia_initialize_udptl. */
	int t38pt_udptl;
	int t38_ec_mode;
	int t38_maxdatagram;
	int t38pt_usertpsource;
	/* RFC 3261 §17.1.1.2 INVITE transaction timeout, Timer B = 64*T1 (caps INVITE
	 * retry, then 408). Implemented globally via NTATAG_SIP_T1X64 at nua_create; per-peer
	 * dynamic override deferred. NOTE: chan_sip's [general] parser has a bug that
	 * silently ignores valid timerb values — chan_sofia's parser assigns them
	 * correctly. Default 32000ms; inherits default_timer_b. */
	int timer_b;
	/* RFC 3261 §17.1.1.1 T1 retransmission interval (ms) — initial duration for
	 * retransmit timers A/E (UDP) and G (chan_sip parity). Implemented globally via
	 * NTATAG_SIP_T1 at nua_create (per-peer dynamic override deferred). NOTE: this
	 * fixed a latent bug where t1min (100ms) was passed as T1, causing 5x
	 * over-aggressive retransmits; T1 must be default_timer_t1, not t1min.
	 * Default 500ms; inherits default_timer_t1. */
	int timer_t1;
	/* tri-state overlap-dial mode (RFC 3261 digit-by-digit dialing; chan_sip parity).
	 * SOFIA_OVERLAP_*: 0=NO (404 on partial match) / 1=YES (default; 484 Address
	 * Incomplete on partial match) / 2=DTMF (stored but falls through to standard
	 * handling — overlap better done via the Incomplete dialplan app). Gated at
	 * sofia_process_invite, sofia_indicate INCOMPLETE, and nua_r_invite 484.
	 * Default YES; inherits default_allowoverlap_mode. */
	int allowoverlap_mode;
	/* tri-state SDP early-media in-band audio control (chan_sip parity).
	 * SOFIA_PROG_INBAND_*: 0=NEVER (default; 180 only) / 1=NO (degrades to NEVER —
	 * no progress_sent tracking) / 2=YES (180 + force in-band audio). Use case:
	 * early-media IVR/announcement before 200 OK. Inherits default_progressinband. */
	int progressinband;
	/* narrow the SDP offer to the single most-preferred joint codec (bandwidth-
	 * constrained / codec-locked trunks; chan_sip parity). chan_sofia applies this
	 * to BOTH offer and response paths (chan_sip narrows response only). Default 0;
	 * inherits default_preferred_codec_only. */
	int preferred_codec_only;
	/* RTP no-traffic detection / dead-call cleanup / keepalive (3-key bundle;
	 * chan_sip parity). Applied via ast_rtp_instance_set_timeout/_hold_timeout/
	 * _keepalive at SDP-process. Default 0 (disabled); inherits default_*. */
	int rtptimeout;
	int rtpholdtimeout;
	int rtpkeepalive;
	/* fallback IP for host=dynamic peers before they register (chan_sip parity):
	 * outbound calls route here until src_addr is learned from a REGISTER. Default
	 * null; used at sofia_resolve_peer_target. */
	struct ast_sockaddr defaddr;
	struct ao2_container *contacts;
	/* Earliest instant at which one of this peer's bindings becomes LAPSED (its expiry + the grace) and has not
	 * been reported yet; 0 = nothing pending. Lets the expiry sweep skip a peer with ONE unlocked compare, so the
	 * sweep costs nothing per idle peer however many peers there are. Written under peer->lock; read without it
	 * (a stale read only delays or repeats one scan - the scan itself recomputes it under the lock). */
	time_t next_expiry_check;
	/* A registration seeded from the realtime row (its ipaddr/port, no binding in memory): the instant it can no longer
	 * be current (regseconds + maxexpiry + the grace); 0 = none. The expiry sweep unregisters it then (it has no
	 * binding to lapse); any REGISTER clears it. Written under peer->lock, or before the peer is linked. */
	time_t seed_until;
	int seed_restart;	/* that registration was made before this run of the module began (a restart) */
	/* MWI per-peer mailbox list (NOLOCK; peer->lock guards). */
	struct sofia_mailbox_list mailboxes;
	nua_handle_t *mwi_subscription_handle; /* NULL until first SUBSCRIBE */
	time_t mwi_subscription_expires;       /* absolute expiry granted to that subscription; 0 = none. Past = stale: treated as no subscription and dropped on the next MWI event */
	struct ast_sockaddr mwi_subscription_src; /* transport source of the subscribing device: its own contact is skipped by the unsolicited fan-out (it gets the solicited NOTIFY in its dialog) */
	char mwi_subscription_proxy[128];      /* "sip:<src ip>:<port>;transport=<t>" of that source: next hop of the in-dialog NOTIFY (a NAT device or a WebSocket client is only reachable there, not at its Contact) */
};


/* True when the loaded sofia-sip can restrict a listener to named interfaces (2.1.0 and later). */
int sofia_stack_has_interfaces(void);
/* The host of a listener's bind URL: "*" (IPv4 and IPv6) for bindaddr "::", "[::]", "*" or empty, as chan_sip
 * listens on both families with bindaddr=::; any other value as written. */
const char *sofia_bind_host(const char *bindaddr);
/* True when bindaddr asks for IPv4 and IPv6 together. */
int sofia_bind_is_dual(const char *bindaddr);
/* The address the media sockets (RTP, video, UDPTL) of a call are bound to. Always sets addr. */
void sofia_media_bindaddr(struct ast_sockaddr *addr);
/* The interfaces a listener is restricted to: its own key (may be NULL), else bindinterface=. NULL = any. */
const char *sofia_listener_interfaces(const char *own);

/* senduniqueid / uniqueidheader: the room for the header name (63 characters at most) and the name used when
 * uniqueidheader is unset, empty or not a name chan_sofia may send. */
#define SOFIA_UNIQUEID_HEADER_LEN	64
#define SOFIA_UNIQUEID_HEADER_DEFAULT	"Uniqueid"

/* The [general] configuration block. Defined once in chan_sofia.c (static sofia_cfg);
 * the named type lets split modules reference it. */
struct sofia_config {
	char bindaddr[128];
	int bindport;
	/* The network interfaces, by name and separated by commas, the listeners take traffic from ("" = any).
	 * bindinterface= is for the SIP listener (UDP and TCP) and the default of the other three;
	 * tlsbindinterface= / wsbindinterface= / wssbindinterface= are for their listener only, and "any" lifts
	 * the restriction. The stack matches the interfaces by name each time (sofia-sip 2.1.0, bind URL parameter
	 * "interface"): one that does not exist yet, or is destroyed and created again, is served when it is there. */
	char bindinterface[128];
	char tlsbindinterface[128];
	char wsbindinterface[128];
	char wssbindinterface[128];
	char context[AST_MAX_CONTEXT];
	char default_user[80];
	char default_secret[80];
	char realm[80];
	int tcp_keepalive_ms;     /* tcp_keepalive (cfg seconds, stored ms); 0=OFF. App-level CRLF keepalive (TPTAG_KEEPALIVE) holds NAT binding on idle connection-oriented transports. TCP-only (TLS/WS vtables ignore it). */
	int tcp_pingpong_ms;      /* tcp_pingpong (cfg seconds, stored ms); 0=OFF. TPTAG_PINGPONG — connection treated dead if no pong after a keepalive ping. Opt-in (aggressive value can tear down a slow-but-alive link). */
	int allowguest;
	int busy_on_busy;
	/* [general] nat= default inherited by peers that have no explicit nat= line (SOFIA_NAT_* bitmask).
	 * chan_sip parity: default force_rport. Previously peers hard-defaulted to force_rport ignoring
	 * [general] nat, so [general] nat=no never took effect. */
	int default_nat;
	int max_contacts;
	int encryption;                   /* SDES-SRTP general default (0=off, 1=on); soft-zeroed at load if res_srtp absent */
	int webrtc;                       /* WebRTC general default (0=off,1=on); per-peer webrtc= overrides */
	int datachannel;                  /* WebRTC DataChannel general default (0=off,1=on); per-peer datachannel= overrides. Requires webrtc=yes + a usrsctp build to take effect. */
	int webrtc_video_bundle;          /* WebRTC video BUNDLE general default (0=off,1=on); per-peer webrtc_video_bundle= overrides; requires webrtc=yes. Consumed during BUNDLE video staging. */
	int flowclose_emit_unregister;    /* RFC 5626 flow-close general default (0=off,1=on); per-peer flowclose_emit_unregister= overrides. 0 = remove a connection-oriented binding silently on flow close (no external unregister side-effects); 1 = emit them (PeerStatus/BLF/devstate/regexten). */
	char default_srtpcipher[256];     /* srtpcipher: comma-separated cipher preference inherited by peers; empty = sdp_crypto.c default AES_CM_128_HMAC_SHA1_80 */
	int srtp_per_suite_keys;          /* 0 = shared-key (one master_key across all suites in a multi-cipher offer) / 1 = per-suite-fresh-key (independent random key per suite — forensic key separation). [general]-only; no chan_sip equivalent. */
	int force_invite_auth;            /* 0 = chan_sip parity (per-peer insecure=invite bypass active) / 1 = global lockdown: ALL inbound INVITEs require digest auth regardless of insecure=invite. [general]-only security override; logs NOTICE when overriding a peer. */
	int nonce_ttl_seconds;            /* Digest auth nonce TTL override; 0 = SOFIA_NONCE_TTL_SEC_DEFAULT (3600s) */
	int auth_algorithms;              /* SOFIA_AUTH_ALG_BOTH/MD5/SHA256: which digest algo(s) to OFFER in WWW-Authenticate. GLOBAL, no per-peer override. Verification accepts only what was offered (anti-downgrade). Default MD5 (chan_sip parity; with both an md5secret account answers a SHA-256 digest differently). */
	int auth_qop;                     /* 1 = emit qop="auth" in the digest challenge (RFC 2617/7616, replay-protected via nc/cnonce); 0 = chan_sip legacy no-qop MD5 challenge (RFC 2069, NO replay protection). [general]-only. Default 0 (chan_sip compatibility). Affects the MD5 challenge form only; SHA-256 always keeps qop="auth". */
	/* session timers (RFC 4028): chan_sip-parity defaults inherited by peers; sofia-sip handles wire mechanics via NUTAG_SESSION_TIMER/MIN_SE/SESSION_REFRESHER. */
	int default_session_timers;       /* SESSION_TIMERS_OFF/ACCEPT/ORIGINATE/REFUSE; default=ACCEPT (honor inbound, no initiate) */
	int default_session_expires;      /* default Session-Expires seconds; chan_sip parity 1800s (RFC 4028 §4) */
	int default_session_minse;        /* default Min-SE seconds; chan_sip parity 90s (RFC 4028 §3 floor) */
	int default_session_refresher;    /* SESSION_REFRESHER_AUTO/UAC/UAS; default=AUTO (negotiation-decided) */
	/* RPID/PAI/Diversion identity-header defaults inherited by peers. */
	int default_callingpres;          /* AST_PRES_* mask; static-zero == AST_PRES_ALLOWED_USER_NUMBER_NOT_SCREENED */
	int default_sendrpid;             /* 0=none / 1=PAI / 2=RPID */
	int default_trustrpid;            /* 0/1 */
	/* call-limit defaults inherited by peers. */
	int default_call_limit;           /* default cap for peers without explicit call-limit */
	int default_busy_level;           /* default busy_level for peers without explicit busylevel */
	int default_allowtransfer;        /* default REFER policy: TRANSFER_OPENFORALL/CLOSED; default OPENFORALL via static-zero */
	/* allowsubscribe: gates inbound SUBSCRIBE per-peer + global; both sites 403 "Forbidden (policy)". */
	int default_allowsubscribe;       /* [general] inheritance default; default 1 (TRUE) */
	int allowsubscribe;               /* DERIVED global ban-all flag; FALSE only when no peer allows */
	/* regexten: registration-coupled dialplan auto-extension mechanism. */
	char regcontext[AST_MAX_CONTEXT];  /* context for auto-added register extensions (MASTER SWITCH); empty = mechanism disabled */
	int regextenonqualify;             /* couple regexten add/remove to qualify state transitions; default 0 (FALSE) */
	/* default routing context for SUBSCRIBE dispatch, inherited by peers. EFFECT-PENDING: MWI handler uses peer->mailboxes, unknown events auto-202 (no dialplan dispatch yet). */
	char default_subscribecontext[AST_MAX_CONTEXT];
	char message_context[AST_MAX_CONTEXT];  /* [general] default context for out-of-dialog inbound MESSAGE -> dialplan; empty = SIP SIMPLE messaging OFF */
	int message_autorelay;  /* native peer-to-peer MESSAGE relay: an authenticated sender's inbound MESSAGE whose To-user resolves (via the sender's subscribecontext hint, exten -> SIP/<peer>) to a registered local peer is re-originated to that peer's live contact(s). Default 1 (on). 0 = only the message_context dialplan path. */
	int fork_early_media;   /* when a parallel-forked call has narrowed to a single live non-WebRTC branch that sends a 18x with SDP, let the master owner hear that branch's early media (receive-only, no pre-winner steal). Default 0 (off) — conservative; forked early media otherwise stays muted until the winner answers. */
	int hold_reinvite;      /* local-hold offer direction: 0 = MOH-only (default, no re-INVITE); 1 = re-INVITE a=sendonly on AST_CONTROL_HOLD (far end hears our MOH, RFC 6337 §5.3); 2 = a=inactive. Restores a=sendrecv on UNHOLD. */
	/* registration TTL bounds ([general]-only); typo-tolerant Xexpiry/Xexpirey parse for chan_sip migration. */
	int min_expiry;     /* default 60s — under this rejects 423 Interval Too Brief + Min-Expires (RFC 3261 §10.2.8) */
	int max_expiry;     /* default 3600s — over this silently caps */
	int default_expiry; /* default 120s — fallback when peer omits expires + for peer->expiresecs */
	int default_usereqphone;    /* RFC 3966 telephone-uri ;user=phone for E.164 via PSTN gateways; default 0 */
	int default_max_forwards;   /* RFC 3261 §20.22 Max-Forwards initial value (0 → 483 Too Many Hops); emitted via SIPTAG_MAX_FORWARDS_STR */
	/* The call's uniqueid in a header of every INVITE that starts an outgoing call. [general]-only. Written only at
	 * the end of sofia_parse_general_config and read only by sofia_request_call, both under sofia_uniqueid_lock. */
	int send_uniqueid;          /* senduniqueid=yes|no; default no */
	char uniqueid_header[SOFIA_UNIQUEID_HEADER_LEN];	/* uniqueidheader=; always a valid name: SOFIA_UNIQUEID_HEADER_DEFAULT when unset or not valid */
	int t1min;                  /* RFC 3261 §17.1.1.2 minimum allowed Timer T1 (ms); default 100; floor used to validate default_timer_t1 (default_timer_t1 is what is emitted via NTATAG_SIP_T1) */
	/* [general] media-layer policy flags. */
	int relaxdtmf;              /* ast_dsp DSP_DIGITMODE_RELAXDTMF flag; default FALSE */
	int prematuremediafilter;   /* 183 Session Progress gate; default TRUE = filter ON = 183 SUPPRESSED. INVERTED chan_sip quirk: "prematuremedia=yes" → TRUE → suppressed. */
	/* outbound REGISTER application-level scheduled-retry (NOT sofia-sip NUTAG_RETRY_COUNT; via sofia_reg_thread sleep). */
	int register_timeout;  /* seconds between retry attempts; default 20s */
	int register_attempts; /* max scheduled-retry count; 0 = unlimited */
	int directrtpsetup;        /* parse-compatibility only (early-RTP-bridge not implemented); chan_sip itself defaults DISABLED */
	int alwaysauthreject;      /* always 1 (a configured "no" is ignored): every request that cannot authenticate (unknown name, ACL-denied address, non-dynamic REGISTER) gets the answers of a wrong password via sofia_reject_as_unknown (RFC 3261 §22.1/§22.2). */
	int compactheaders;        /* parse-compatibility only: sofia-sip has no native compact-emit gate. Default 0 (chan_sip). */
	char disallowed_methods[128]; /* parse-compatibility only string-storage; default empty (sofia-sip NUTAG_APPL_METHOD gates unknown methods natively) */
	struct ast_ha *contact_ha; /* contactpermit/contactdeny; inherited by peers via ast_duplicate_ha_list when peer omits the key */
	int srvlookup;
	char externaddr[128];
	/* NAT external-address parity fill. */
	char externhost[256];     /* DDNS hostname; resolved into externaddr at load + lazy-refreshed at sofia_resolve_ourip; empty = no DDNS, externaddr used as-is */
	time_t externexpire;      /* Lazy-refresh deadline; 0 = no DDNS / no refresh */
	int externrefresh;        /* DNS-refresh interval (seconds); default 10 */
	int externtcpport;        /* External TCP port for outbound headers; default 5060 (int for atoi simplicity) */
	int externtlsport;        /* External TLS port; default 5061 */
	char localnet[128];
	char media_address[128];  /* media_address (chan_sip parity): a global media-interface address advertised in the SDP c=/o= INSTEAD of the kernel-routed source. Advertise-only (RTP still binds bindaddr); wins over externaddr, but directmedia redirip still overrides. Empty = off. */
		struct ast_ha *localha;
	int udpport;
	/* T36: optional TLS / WS / WSS listeners */
	char tlsbindaddr[64];
	int  tlsbindport;        /* 0 = disabled; common: 5061 */
	int  tls_enable;         /* tlsenable= (default 1): explicit opt-out. The TLS listener is built only
	                          * when (tls_enable && tlsbindport>0). chan_sip parity (chan_sip.c:120,30106). */
	char tlscertfile[256];   /* cert DIR, OR the real cert+key FILE. When it names a regular file,
	                          * chan_sofia derives the dir (dirname) and soft-links the sofia-expected
	                          * name agent.pem -> that file, so the operator can point at the host cert
	                          * (e.g. .../gabpbx.pem, CN=<host>) without renaming cert-server files. */
	char tlscafile[256];     /* optional real CA file. When set, chan_sofia soft-links cafile.pem -> it
	                          * inside the cert dir (sofia-sip opens <dir>/cafile.pem). Empty = rely on a
	                          * cafile.pem already present in the dir. */
	int  tlsverify;          /* verify the peer (server) cert chain on the TLS transport (default 0
	                          * = OFF, sofia-sip default; opt-in, requires a CA bundle). WSS builds
	                          * its own SSL_CTX and is NOT governed by this. */
	int  tlsverifyclient;    /* mutual TLS: verify the CLIENT cert on the INBOUND TLS listener
	                          * (TPTLS_VERIFY_SUBJECTS_IN, ORed with tlsverify's OUT into one policy).
	                          * Default 0 (opt-in; a client without a CA-trusted cert then fails the
	                          * handshake before SIP). WSS excluded (own SSL_CTX). */
	/* feature #6: TLS hardening knobs for the TLS listener (opt-in; empty/0 = sofia-sip default, no
	 * behavior change). These map to TPTAG_TLS_* at nua_create. They affect the TLS listener ONLY —
	 * the WSS listener builds its own SSL_CTX (tport_type_ws.c tport_wss_create_ssl_ctx) and ignores
	 * TPTAG_TLS_*. */
	char tls_ciphers[256];   /* OpenSSL cipher list -> TPTAG_TLS_CIPHERS (empty = sofia default
	                          * "!eNULL:!aNULL:!EXP:!LOW:!MD5:ALL:@STRENGTH"). */
	char tls_min_version[8]; /* "1.0"|"1.1"|"1.2"|"1.3" -> a TPTAG_TLS_VERSION enable-bitmask of that
	                          * protocol and every higher one (TLS1.3 is always on). Stored as the
	                          * STRING (not the computed mask) because "1.3" maps to bitmask 0 which is
	                          * indistinguishable from "unset"; the reload detector compares the string. */
	int  tls_verify_depth;   /* max cert-chain depth -> TPTAG_TLS_VERIFY_DEPTH (0 = sofia default 2). */
	/* outbound PUBLISH (RFC 3903): chan_sofia as an Event Publication Agent, publishing each
	 * `publish=yes` peer's local hint (dialog-info) state OUT to a central state/presence server.
	 * publish_server empty = feature OFF (no impact). */
	char publish_server[256];  /* central ESC Request-URI (e.g. sip:presence@central.example); empty = OFF */
	int  publish_expires;      /* PUBLISH Expires in seconds (0 -> default 3600) */
	char publish_domain[128];  /* entity-URI domain for the published PIDF/dialog-info; empty -> derived from publish_server host */
	char publish_username[80]; /* digest credentials for the central server (401/407) */
	char publish_password[80];
	enum sofia_sub_format publish_format; /* outbound PUBLISH body: SOFIA_SUB_DIALOG_INFO (default) or SOFIA_SUB_PIDF; [general] publish_format=dialog-info|pidf */
	char publish_transport[8]; /* [general] publish_transport=udp|tcp|tls|ws|wss: ;transport= appended to the PUBLISH R-URI so a tls/tcp/ws/wss ESC is reached over that transport (sofia-sip otherwise defaults bare R-URIs to UDP). Empty/udp = no-op (byte-identical). */
	char wsbindaddr[64];
	int  wsbindport;         /* 0 = disabled; common: 5066 */
	int  ws_enable;          /* wsenable= (default 1): explicit opt-out for the plaintext WebSocket
	                          * listener; built only when (ws_enable && wsbindport>0). No cert needed. */
	char wssbindaddr[64];
	int  wssbindport;        /* 0 = disabled; common: 7443 */
	int  wss_enable;         /* wssenable= (default 1): explicit opt-out for the secure WebSocket
	                          * listener; built only when (wss_enable && wssbindport>0). Needs a cert. */
	/* Live SIP tracing (sofia-sip built-in tport capture). Off by default; captures EVERY SIP message
	 * DECRYPTED on recv+sent for udp/tcp/tls/ws/wss — including the SDP (WebRTC signalling). */
	char sip_capture_address[128]; /* sip_capture_address=HOST:PORT: stream HEP to a Homer/sipcapture server (UDP). Empty=OFF. Builds "udp:HOST:PORT;hep=N;capture_id=ID" -> TPTAG_CAPT. */
	int  sip_capture_hep;          /* sip_capture_hep=1|2|3: HEP protocol version (default 3). */
	int  sip_capture_id;           /* sip_capture_id=<uint32>: HEP capture-agent id (default 200). */
	char sip_capture_file[256];    /* sip_capture_file=<path>: append every decrypted SIP message to this file -> TPTAG_DUMP. Empty=OFF. */
	/* MWI message-summary defaults (RFC 3842). */
	char mwi_from[80];        /* parsed for sip.conf compatibility; not used (the unsolicited NOTIFY From user is "*") */
	char notifymime[80];      /* Content-Type for MWI NOTIFY body; default "application/simple-message-summary" */
	char vmexten[80];         /* Voicemail user-part for Message-Account URI; default "gabpbx" (chan_sip DEFAULT_VMEXTEN) */
	int  mwi_expiry;          /* MWI subscription default expiry seconds; default 3600 (RFC 3842/6665). Dual-key parse: mwi_expiry / mwiexpiry / mwiexpirey. Used SERVER-side for outbound NOTIFY Expires. */
	/* outbound proxy default for outbound INVITE + REGISTER. Per-peer outboundproxy= overrides; empty = no Route header injection. */
	char outboundproxy[80];
	/* default MOH classes inherited by peers; char[MAX_MUSICCLASS=80]. */
	char default_mohinterpret[80];
	char default_mohsuggest[80];
	char default_language[MAX_LANGUAGE]; /* default language inherited by peers; empty = gabpbx-core default. MAX_LANGUAGE=40 (matches ast_channel.language). */
	char default_parkinglot[AST_MAX_CONTEXT]; /* default parkinglot inherited by peers; default "default" (chan_sip). Set empty to restore silent baseline. */
	char default_callerid[80]; /* [general] callerid: outbound From identity when no channel/peer/fromuser caller-ID resolves (chan_sip default_callerid parity, DEFAULT_CALLERID "gabpbx"); NEVER the peer section name. */
	int ignore_regexpire;      /* 1 = keep expired registrations in peer->contacts (preserve last-known contact across short trunk outages). Implemented at sofia_expire_contacts_cb. Default 0. */
	int default_maxcallbitrate; /* video bandwidth ceiling inherited by peers; default 384 (negatives clamp back). Emits b=CT line (RFC 4566 §5.8) in video SDP only. */
	int match_auth_username;   /* 1 = match peer by Authorization digest username instead of From (anti-spoofing / multi-identity); default 0 */
	int legacy_useroption_parsing; /* parse-compatibility only (sofia-sip has no post-parse URI semicolon-strip hook); default 0. chan_sofia URI parsing already RFC 3261-compliant. */
	int shrinkcallerid;        /* 1 = strip leading '+'/parens from CID phone numbers (ast_is_shrinkable_phonenumber); default 1 (chan_sip). Non-phone CIDs unaffected. */
	int apply_peer_callerid;   /* 1 = on an inbound INVITE from a matched peer, force the peer's configured callerid (cid_num/cid_name/callingpres) onto the call when no trusted RPID/PAI was accepted (chan_sip.c:17113-17124 parity); 0 = keep the inbound From user as caller-ID. Default 1 (chan_sip). */
	int storesipcause;          /* [general] storesipcause (chan_sip parity, default no): every response a channel's dialog gets is kept in MASTER_CHANNEL(HASH(SIP_CAUSE|<channel>)) as "SIP <code> <phrase>" (sofia_event_callback). */
	int notifyhold;            /* 1 = gate peer->onHold counter tracking on this flag; default 0 (chan_sip). AMI Hold remains unconditional. */
	int use_q850_reason;       /* Q.850 Reason header (RFC 3326): when 1, stamp Reason: Q.850;cause=N on the BYE/CANCEL and on INVITE-rejection responses, and parse an inbound BYE/CANCEL Reason. Default 0 (chan_sip parity, opt-in). */
	int notifyringing;         /* parse-compatibility only (early-vs-confirmed presence gate; dialog-info NOTIFY infra deferred); default 1 (chan_sip) */
	int dynamic_exclude_static; /* 1 = append static-peer addrs to contact_ha as DENY so dynamic peers can't claim static names by Contact-IP spoofing. Default 0. */
	int autocreatepeer;        /* parse-compatibility only: chan_sofia refuses to auto-create unknown peers (stronger via alwaysauthreject default). Default 0 (chan_sip). */
	int default_preferred_codec_only; /* codec-offer-list narrowing inherited by peers; default 0 (full list) */
	int default_ignoresdpversion; /* [general] default for peer ignoresdpversion (implemented: o= version stickiness, RFC 3264 §8); default 0 (=honor version) */
	int default_promiscredir;  /* read and unused: a 3xx is followed through the dialplan (promiscredir); default 0 */
	int default_autoframing;   /* parse-compatibility only (ptime auto-detect not implemented); default 0 */
	int default_faxdetect_mode; /* fax CNG/T.38 detection mode inherited by peers; default NONE(0). Handles DSP CNG + T.38 reINVITE detect when set. */
	int default_t38_maxdatagram; /* T38FaxMaxDatagram override inherited by peers; sentinel -1 = use SOFIA_T38_MAXDATAGRAM_BUILTIN (200) */
	int default_t38pt_udptl;   /* [general] t38pt_udptl: T.38 enabled for every peer that does not set its own (chan_sip global_flags SIP_PAGE2_T38SUPPORT); default 0 */
	int default_t38_ec_mode;   /* [general] t38pt_udptl EC mode inherited with it (SOFIA_T38_EC_*); default FEC */
	int default_t38pt_usertpsource; /* [general] t38pt_usertpsource inherited by peers (chan_sip SIP_PAGE2_UDPTL_DESTINATION); default 0 */
	int realtime_retry_after;  /* [general] realtime_retry_after: seconds in the Retry-After of the 503 answered when the realtime
	                            * backend could not be read (RFC 3261 §21.5.4); each 503 picks N/2..N; 0 = no Retry-After; default 20 */
	int default_timer_b;       /* RFC 3261 Timer B inherited by peers; default 32000ms (64*T1); via NTATAG_SIP_T1X64 at nua_create */
	int default_timer_t1;      /* RFC 3261 T1 retransmission interval (ms) inherited by peers; default 500ms; via NTATAG_SIP_T1 at nua_create */
	int default_allowoverlap_mode; /* tri-state overlap-dial mode inherited by peers; default YES (SOFIA_OVERLAP_YES=1). DTMF mode is fall-through (chan_sip design). */
	int default_progressinband; /* tri-state early-media in-band audio (SOFIA_PROG_INBAND_*) inherited by peers; default NEVER. NO degrades to NEVER (no SIP_PROGRESS_SENT tracking). */
	int subscribe_network_change_event; /* parse-compatibility only (sofia-sip sres_resolver + dnsmgr absorb network-change rebinding); default 1 (chan_sip) */
	int rtsave_sysname;        /* 1 = include regserver=AST_SYSTEM_NAME in realtime writes (multi-server deployments). Restores canonical Asterisk behavior (active chan_sip fork dropped it). Default 0. */
	int peer_rtupdate;         /* 1 = propagate registration changes to realtime DB (ast_update_realtime); default 1. rtupdate=no skips ALL realtime writes (cached-realtime, avoids churn). */
	/* --- Mobile push wake-up ([general] push*; sofia_push.c). All sip-reload-safe. --- */
	int push_enabled;          /* push=yes master enable; default 0 = feature fully off (no capture, no park) */
	char push_scripts[256];    /* sender scripts dir (send_push.py / send_push_voip.py), default /etc/gabpbx/push */
	int push_wait;             /* seconds a parked call waits for the wake REGISTER, and the longest a push assist holds an empty fork open (clamp 5..28; must stay under the 30 s common Dial ringtimer) */
	int push_token_ttl_days;   /* days a token survives without a REGISTER (stale devices are skipped + lazily purged); default 30 */
	int push_max_devices;      /* devices pushed per peer per call (clamp 1..10, Kamailio devlist parity) */
	int push_min_interval;     /* seconds per-device push floor (the phone itself cancels a push <5 s after the previous); 0 = off */
	int push_noresponse;       /* P2: seconds without ANY 1xx/2xx on a connection-oriented single-contact INVITE to a tokened peer before pushing with the same Call-ID (0 = off; clamp 2..10, must stay < push_wait); default 4 */
	int push_voip_live;        /* push_voip_live=no|yes|hold (1 = yes, 2 = hold, as push_fcm_live): an APNs VoIP (iOS) device is pushed even when it has a live binding (the
	                            * INVITE also goes to that binding, with the push's Call-ID): an open socket does not tell that the iOS
	                            * app is awake (RFC 8599 §5.6.2: skipping the push needs "knowledge that the UA is awake"). Default no:
	                            * the app must take a push whose CallKit entry the INVITE already made, and never answer the INVITE of
	                            * its old socket with a final response on a reconnect. */
	int push_fcm_live;         /* push_fcm_live=no|yes|hold, an FCM (Android) device with a live binding: no = the INVITE only (no
	                            * push); yes = pushed too, the INVITE also goes to that binding with the push's Call-ID (as
	                            * push_voip_live); hold = pushed and the INVITE is held until the REGISTER the push makes, then sent to
	                            * that REGISTER's binding (RFC 8599 §5.6.2, the push bucket): nothing goes to the old binding, unless no
	                            * push can go out (then the binding gets it after all). A device without a usable token or within
	                            * push_min_interval of its last push gets the INVITE on its binding. Default no. */
	int push_resume_window;    /* multi-ring: seconds the resume holds a parked call open after the FIRST wake REGISTER so every pushed device can bind; then ONE fork INVITE per live binding, all carrying the announced Call-ID (0 = legacy first-registrant-wins; clamp 0..5); default 2 */
	int push_reregister;       /* push_reregister=yes|no: silent re-register push to every FCM-token device push_reregister_lead seconds before its registration ends, scheduled from the stored rows (survives a restart); native sender only. Default yes. */
	int push_reregister_lead;  /* seconds before reg_expires the re-register push goes (clamp 30..600); default 120 */
	int push_log_retention;    /* days push_log keeps its rows (one per push step), purged on the database lane; 0 = keep them all (clamp 0..3650); default 7 */
	int push_log_purge_minute; /* push_log_purge_time=HH:MM: local time of the nightly purge, as minutes after midnight; default 04:00 (240) */
	int push_sender_native;    /* push_sender=native|script: 1 = in-process libcurl HTTP/2 sender (sofia_push_sender.c, persistent connections + cached JWT/OAuth), 0 = fork/exec the .py scripts. Default 1 (native); auto-falls back to script per-job when the native lane is unavailable. */
	/* Bounded REGISTER realtime-DB-write offload pool (kill-switch, default OFF). */
	int register_pool;          /* offload the realtime REGISTER DB writes to a bounded pool */
	int register_pool_workers;  /* lane count; 0 = auto = clamp(ncpu/2+1, 2, 16) */
	int rtcachefriends;        /* parse-compatibility only: chan_sofia ao2 registry always caches all peers (matches rtcachefriends=YES); default 0. No destroy-after-lookup path. */
	/* rtautoclear: parse-compatibility only two-piece (no peer-level auto-clear infra; peers persist until reload). Defaults: rtautoclear=120s, _enabled=0. */
	int rtautoclear;
	int rtautoclear_enabled;
	int domainsasrealm;        /* 1 = use From/To domain (if in domain_list) as auth realm in challenge, else sofia_cfg.realm. Default 0. Via sofia_get_realm_for_dialog. */
	int allow_external_domains; /* 0 + domain_list non-empty = reject 403 non-local Request-URI/Refer-To (anti domain-traversal); default 1 (PERMISSIVE). Auto-sets when domain_list empty. */
	int autodomain;            /* 1 = auto-add bindaddr/tls/ws/externaddr + FQDN to domain_list at load (via sofia_domain_list_add); default 0 */
	int matchexternaddrlocally; /* parse-compatibility only (chan_sofia externaddr logic compares peer not our-IP; not implemented); dual-key matchexternaddrlocally/matchexterniplocally; default 0 */
	/* RTP-timeout 3-key bundle defaults inherited by peers; default 0 = disabled (no enforcement). */
	int default_rtptimeout;
	int default_rtpholdtimeout;
	int default_rtpkeepalive;
	/* QoS markings (8-key) for SIP signaling + RTP audio/video/text; default 0 = no markings.
	 * tos_sip via TPTAG_TOS at nua_create; tos/cos audio+video via ast_rtp_instance_set_qos.
	 * cos_sip + tos/cos text = parse-compatibility only (no TPTAG_COS / no text-RTP infra). */
	unsigned int tos_sip;
	unsigned int tos_audio;
	unsigned int tos_video;
	unsigned int tos_text;
	unsigned int cos_sip;
	unsigned int cos_audio;
	unsigned int cos_video;
	unsigned int cos_text;
	/* User-Agent header (outbound requests) + Server header (responses). Default = DEFAULT_USERAGENT + version;
	 * [general] useragent= overrides. Implemented via SIPTAG_USER_AGENT_STR at nua_create (sofia emits on every request). */
	char useragent[AST_MAX_EXTENSION];
		int default_qualify;
		int default_qualifyfreq;
		int default_qualifytimeout;
		format_t capability;
		struct ast_codec_pref prefs;
};

extern struct sofia_config sofia_cfg;

/* ao2 hash-table introspection: each split module exposes its container so
 * `sip show hashstats` (in chan_sofia.c) can report usage + collisions. */
struct ao2_container;
struct ao2_container *sofia_blacklist_container(void);
struct ao2_container *sofia_eventsub_container(void);
struct ao2_container *sofia_publications_container(void);
struct ao2_container *sofia_presence_container(void);
struct ao2_container *sofia_mwisubs_container(void);
/* sip show sched: sofia_push.c adds the names of the callbacks it schedules on sofia_sched (they are static there). */
struct ast_cb_names;
void sofia_push_sched_names(struct ast_cb_names *cbnames);

#endif /* CHAN_SOFIA_INTERNAL_H */
