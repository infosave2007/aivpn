#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Диагностика активной сессии. Вызывать в фоне с буфером от 4096 байт.
intptr_t aivpn_run_benchmark(uint8_t *out_buf, size_t out_cap);

/// Callback invoked from Rust when the VPN tunnel is ready (handshake complete).
/// @param host  NUL-terminated server hostname (valid only for the duration of the callback).
/// @param ctx   Opaque pointer passed back from aivpn_run_tunnel.
typedef void (*aivpn_ready_callback_t)(const char *host, void *ctx);

/// Run a full VPN tunnel session (blocks until done).
///
/// @param tun_fd         AF_UNIX SOCK_DGRAM socketpair fd (Rust reads/writes IP packets).
///                       Rust dups it internally — caller keeps ownership.
/// @param server_host    NUL-terminated server hostname or IP address.
/// @param server_port    UDP port.
/// @param server_key     32-byte server X25519 public key.
/// @param psk            32-byte pre-shared key, or NULL.
/// @param cert_bytes     104-byte mTLS client certificate blob, or NULL.
/// @param cert_len       Length of cert_bytes (104 or 0).
/// @param static_privkey  32-byte device static private key for JIT enrollment, or NULL.
/// @param adaptive_level  Adaptive mode level: 0=Off, 1=Light, 2=Aggressive, 3=Satellite.
/// @param on_ready        Callback invoked once the handshake succeeds (may be NULL).
/// @param ctx             Opaque pointer forwarded to on_ready (may be NULL).
/// @param server_signing_key  32-byte ed25519 verifying key used to authenticate the
///                       server's ServerHello signature, or NULL to skip verification
///                       (mirrors desktop's --server-signing-key; opt-in, same as
///                       desktop's behavior when no signing key is configured).
/// @param polymorphic_base  NUL-terminated base mask id (e.g. "webrtc_zoom_v3") to
///                       request a per-session polymorphic variant of, or NULL to
///                       disable (§3; mirrors desktop's --polymorphic-base).
/// @param share_mask_feedback  Non-zero to opt in to reporting mask success/fail
///                       outcomes to the server (§2; mirrors desktop's
///                       --share-mask-feedback). No effect unless country_code is
///                       also non-NULL. OFF by default (pass 0).
/// @param receive_mask_hints  Non-zero to opt in to accepting RegionalMaskHints
///                       pushed by the server (§2; mirrors desktop's
///                       --receive-mask-hints). OFF by default (pass 0).
/// @param country_code   NUL-terminated ISO-3166-1 alpha-2 country code (e.g. "US"),
///                       or NULL. Validated as exactly 2 ASCII letters on the Rust
///                       side; anything else is treated as not set.
/// @param prior_outcomes_json  NUL-terminated JSON array of prior (unreported) mask
///                       outcomes the platform has persisted across earlier
///                       failed/succeeded attempts, e.g.
///                       `[{"mask_id":"quic_https","success":2,"fail":1}]`, or
///                       NULL/empty for none. Merged with a success entry for THIS
///                       attempt's mask family and reported as one MaskFeedback on
///                       success (§2; mirrors desktop's
///                       MaskFeedbackLog::aggregate_unreported — persistence itself
///                       lives in the platform layer, not this core). Malformed
///                       JSON collapses to an empty batch, never an error.
/// @param preferred_mask  NUL-terminated preset mask id (e.g. "webrtc_zoom_v3") the
///                       mask picker selected, or NULL/empty/"auto" for the
///                       PSK-derived bootstrap mask. Mirrors Android's
///                       preferred_mask; shapes the handshake + opening burst.
/// @param cached_descriptors_json  NUL-terminated JSON array of app-persisted,
///                       ed25519-signed BootstrapDescriptors saved from a prior
///                       session, or NULL/empty for none. Signature-verified and
///                       validity-filtered, then loaded into the descriptor
///                       store BEFORE the handshake so a COLD-START first
///                       handshake is shaped with a COVERT rotated descriptor
///                       mask instead of a public preset (mirrors desktop
///                       bootstrap_cache::select_initial_mask; persistence lives
///                       in the Swift App Group layer). A truly-first-ever
///                       connect with no persisted descriptor still uses the
///                       preset.
/// @param mask_operator_pubkey  Optional 32-byte ed25519 verifying key used to
///                       check the embedded operator signature on mask
///                       artifacts pushed via MaskUpdate (R2 Phase B), or NULL
///                       to leave it unconfigured (mirrors desktop's
///                       --mask-operator-pubkey / config-file / connection-key
///                       "mop" field precedence — the Swift layer resolves
///                       which source wins before this call).
/// @param mask_verify_mode  Optional NUL-terminated verification mode string
///                       ("off"|"warn"|"enforce", case-insensitive), or
///                       NULL/empty/unrecognized for the default ("warn" —
///                       same default desktop uses with no override
///                       configured). Never fails the call on a bad string.
/// @return 0 on a clean rekey-triggered exit, -1 on error.
int aivpn_run_tunnel(
    int tun_fd,
    const char *server_host,
    int server_port,
    const uint8_t *server_key,
    const uint8_t *psk,
    const uint8_t *cert_bytes,
    int cert_len,
    const uint8_t *static_privkey,
    int static_privkey_len,
    int adaptive_level,
    aivpn_ready_callback_t on_ready,
    void *ctx,
    const uint8_t *server_signing_key,
    const char *polymorphic_base,
    int share_mask_feedback,
    int receive_mask_hints,
    const char *country_code,
    const char *prior_outcomes_json,
    const char *preferred_mask,
    const char *cached_descriptors_json,
    const uint8_t *mask_operator_pubkey,
    const char *mask_verify_mode
);

/// Close the active UDP socket so the tunnel loop exits immediately.
/// Safe to call from any thread.
void aivpn_stop_tunnel(void);

/// Clear a stop that arrived while no session was active (STOP_PENDING), so a
/// stale stop from a previously aborted setup cannot immediately abort a fresh
/// connection. Call at the start of startTunnel, before aivpn_run_tunnel
/// (mirrors Android's clearPendingStop). Safe to call from any thread.
void aivpn_clear_pending_stop(void);

/// Total bytes sent to the server in the current session.
int64_t aivpn_get_upload_bytes(void);

/// Total bytes received from the server in the current session.
int64_t aivpn_get_download_bytes(void);

/// Wall-clock epoch milliseconds at which the current session became
/// established, or 0 when no session is active. Same session scope as the
/// byte counters, so the UI stopwatch can never desync from them.
int64_t aivpn_get_connected_since_ms(void);

/// Current connection quality score (0–100). Returns 0 when no session is active.
int aivpn_get_quality_score(void);

/// Most recent AdaptiveHint level received from the server (0–3).
int aivpn_get_adaptive_level_hint(void);

/// VPN IPv4 the server assigned to this session in its ServerHello network
/// config, as a host-order u32 (10.0.0.3 = 0x0A000003), or 0 when none has
/// been received this session. Differs from the connection-key IP after a
/// pool re-home — re-apply tunnel network settings with this address or the
/// server's anti-spoof check silently drops all uplink data.
unsigned int aivpn_get_assigned_vpn_ip(void);
size_t aivpn_get_assigned_network_config(char *buf, size_t capacity);

/// Monotonically increasing counter, bumped each time new mask-recording
/// feedback (RecordingAck/RecordingComplete/RecordingFailed/RecordingStatus)
/// arrives from the server. Compare against the last-seen value to detect a
/// fresh message before re-reading kind/confidence/message.
int64_t aivpn_get_recording_feedback_seq(void);

/// Kind of the most recent mask-recording feedback message.
/// 0 = none received yet, 1 = RecordingAck, 2 = RecordingComplete,
/// 3 = RecordingFailed, 4 = RecordingStatus.
int aivpn_get_recording_feedback_kind(void);

/// Confidence score (0.0-1.0) from the most recent RecordingComplete message.
/// Returns 0.0 if the current feedback is not a RecordingComplete.
float aivpn_get_recording_confidence(void);

/// Whether the current authenticated session may record masks, from the most
/// recent RecordingStatus message. Returns 0 if no RecordingStatus has been
/// received yet.
int aivpn_recording_can_record(void);

/// Copies the 16-byte recording session id from the most recent RecordingAck
/// message into `out16`. Returns 1 if the current feedback is a RecordingAck
/// (buffer populated), 0 otherwise (buffer left untouched).
/// @param out16 Buffer to receive the 16-byte session id; must point to at
///              least 16 writable bytes.
int aivpn_get_recording_session_id(uint8_t *out16);

/// Copies the service name associated with the most recent recording
/// feedback into `buf` as a NUL-terminated UTF-8 string, truncated to fit:
/// the service that finished recording (RecordingComplete), or the service
/// currently being recorded, if any (RecordingStatus). Empty string for
/// RecordingAck/RecordingFailed.
/// @param buf      Buffer to receive the NUL-terminated string; must point
///                  to at least buf_len writable bytes.
/// @param buf_len  Size of buf in bytes.
/// @return Number of bytes written excluding the NUL terminator, or -1 if
///         buf is NULL, buf_len <= 0, or no feedback has been received yet.
int aivpn_get_recording_service(char *buf, int buf_len);

/// Copies a human-readable message for the most recent recording feedback
/// into `buf` as a NUL-terminated UTF-8 string, truncated to fit:
///  - RecordingAck      -> the status string ("started", "analyzing", ...)
///  - RecordingComplete -> the mask_id
///  - RecordingFailed   -> the failure reason
///  - RecordingStatus   -> the active_service name, or an empty string if None
/// @param buf      Buffer to receive the NUL-terminated string; must point
///                  to at least buf_len writable bytes.
/// @param buf_len  Size of buf in bytes.
/// @return Number of bytes written excluding the NUL terminator, or -1 if
///         buf is NULL, buf_len <= 0, or no feedback has been received yet.
int aivpn_get_recording_message(char *buf, int buf_len);

/// Send RecordingStart to the active tunnel. Returns 1 on success, 0 if not connected.
/// @param service NUL-terminated service name string (truncated to 128 chars).
int aivpn_start_recording(const char *service);

/// Send RecordingStop to the active tunnel.
void aivpn_stop_recording(void);

/// Seed the process-global consecutive handshake-fail streak from a
/// platform-persisted value. The streak drives the descriptor→builtin-preset
/// fallback; it lives in a process-global static, but iOS tears the Network
/// Extension process down between failed starts, so without re-seeding the
/// fallback threshold could never be reached and a poisoned cached descriptor
/// would block connecting until it expires. Call ONCE per extension process,
/// before the first aivpn_run_tunnel attempt, with the value previously read
/// via aivpn_get_handshake_fail_streak and persisted per server. Clamped
/// internally against corrupted persisted values.
void aivpn_seed_handshake_fail_streak(unsigned int streak);

/// Current consecutive handshake-fail streak (see
/// aivpn_seed_handshake_fail_streak). Read after each aivpn_run_tunnel return
/// and persist per server; reset to 0 internally when a session's PFS ratchet
/// completes and when the server key changes.
unsigned int aivpn_get_handshake_fail_streak(void);

/// §2 crowdsourced blocking feedback — whether the most recently completed
/// aivpn_run_tunnel call ever reached a connected (post-handshake, PFS ratchet
/// complete) state. Read immediately after the call returns: 0 means the
/// attempt never connected, so the platform should count it toward
/// aivpn_get_feedback_threshold() consecutive failures for
/// aivpn_get_attempted_mask_family() (mirrors desktop main.rs's
/// client.ever_connected() check in the reconnect loop).
int aivpn_ever_connected(void);

/// Whether the server sent CertRejected (mTLS certificate rejected) during the
/// most recently completed aivpn_run_tunnel call. 0 = not rejected (or no
/// mTLS cert was configured). Poll alongside get_traffic and, when 1, prompt
/// the user to re-provision their mTLS cert instead of retrying forever in
/// silence.
int aivpn_cert_was_rejected(void);

/// Whether the server sent HandshakeReject (an AEAD-authenticated,
/// handshake-time refusal sent only to a peer that already proved knowledge
/// of the PSK) during the most recently completed aivpn_run_tunnel call.
/// 0 = not rejected. Unlike a timeout or transient disconnect this is a
/// TERMINAL refusal — the platform must stop its reconnect loop instead of
/// retrying. Poll alongside get_traffic and, when 1, show the user the
/// reason from aivpn_get_handshake_reject_reason() and stop reconnecting.
int aivpn_handshake_was_rejected(void);

/// Reason code for the most recent HandshakeReject (only meaningful when
/// aivpn_handshake_was_rejected() returns non-zero). 0 = unspecified,
/// 1 - использованный ключ, 2 - истек срок, 4 - сертификат, 5 - доступ отозван.
int aivpn_get_handshake_reject_reason(void);
int aivpn_access_retry_seconds(void);

/// §2 crowdsourced blocking feedback — whether a MaskFeedback control message
/// was actually sent during the most recently completed aivpn_run_tunnel call
/// (a share send or a hints-only probe). Use to decide whether to clear the
/// persisted outcome buffer and record a new last-report timestamp (mirrors
/// desktop's MaskFeedbackLog::mark_reported).
int aivpn_mask_feedback_sent(void);

/// §2 crowdsourced blocking feedback — server-pushed
/// FeedbackConfig.report_failure_threshold received during the most recently
/// completed aivpn_run_tunnel call. Returns 0 if no FeedbackConfig was
/// received this session — the platform should keep whichever value it had
/// previously persisted (defaulting to 3 if none).
int aivpn_get_feedback_threshold(void);

/// §2 crowdsourced blocking feedback — server-pushed
/// FeedbackConfig.report_interval_secs received during the most recently
/// completed aivpn_run_tunnel call. Returns 0 if no FeedbackConfig was
/// received this session — the platform should keep whichever value it had
/// previously persisted (defaulting to 3600 if none).
int64_t aivpn_get_feedback_interval_secs(void);

/// §2 crowdsourced blocking feedback — copies the base mask family (already
/// normalized, e.g. "webrtc_zoom_v3") that the most recently completed
/// aivpn_run_tunnel call attempted, into buf as a NUL-terminated UTF-8
/// string, truncated to fit. Set as soon as the mask is chosen — before the
/// handshake — so it is populated even when the attempt never reaches
/// aivpn_ever_connected(). Needed because mask selection (including the
/// AIVPN_PREFERRED_MASK=auto PSK-derived pick) happens inside this one-shot
/// call; the platform has no other way to learn which family a failed "auto"
/// attempt used.
/// @param buf      Buffer to receive the NUL-terminated string; must point
///                  to at least buf_len writable bytes.
/// @param buf_len  Size of buf in bytes.
/// @return Number of bytes written excluding the NUL terminator, or -1 if
///         buf is NULL, buf_len <= 0, or no attempt has run yet.
int aivpn_get_attempted_mask_family(char *buf, int buf_len);

/// §2 crowdsourced blocking feedback — monotonically increasing counter,
/// bumped each time a new RegionalMaskHints message is received (only when
/// receive_mask_hints was enabled for that call). Compare against the
/// last-seen value before re-reading via aivpn_get_regional_hints_json.
int64_t aivpn_get_regional_hints_seq(void);

/// §2 crowdsourced blocking feedback — copies the most recently received
/// RegionalMaskHints as a JSON object
/// (`{"country_code":"US","masks":[["webrtc_zoom_v3",0.87],...]}`) into buf
/// as a NUL-terminated UTF-8 string, truncated to fit. The platform should
/// persist this per-region and use it to softly bias mask selection
/// (AIVPN_PREFERRED_MASK) on the next reconnect attempt, never overriding an
/// explicit user mask choice (mirrors desktop's HINT_BIAS_MIN_SCORE gate).
/// @param buf      Buffer to receive the NUL-terminated string; must point
///                  to at least buf_len writable bytes.
/// @param buf_len  Size of buf in bytes.
/// @return Number of bytes written excluding the NUL terminator, or -1 if
///         buf is NULL, buf_len <= 0, or no hints have been received yet.
int aivpn_get_regional_hints_json(char *buf, int buf_len);

/// Monotonically increasing counter, bumped each time a fresh MaskCatalog is
/// received from the server. Compare against the last-seen value before
/// re-reading via aivpn_get_mask_catalog_json.
int64_t aivpn_get_mask_catalog_seq(void);

/// Copies the most recent MaskCatalog as a JSON array
/// (`[{"mask_id":"auto_quic_v1","label":"QUIC","generated":true},...]`) into
/// buf as a NUL-terminated UTF-8 string, truncated to fit. The mask Picker
/// renders this list and appends "(auto)" to entries with generated:true.
/// @param buf      Buffer to receive the NUL-terminated string; must point
///                  to at least buf_len writable bytes.
/// @param buf_len  Size of buf in bytes.
/// @return Number of bytes written excluding the NUL terminator, or -1 if
///         buf is NULL, buf_len <= 0, or no catalog has been received yet.
int aivpn_get_mask_catalog_json(char *buf, int buf_len);

/// Copies the currently-stored bootstrap descriptors as a JSON array into `buf`
/// as a NUL-terminated UTF-8 string, truncated to fit. Swift persists this into
/// the shared App Group so the very next COLD START can pass it back into
/// aivpn_run_tunnel(cached_descriptors_json=…) and shape its first handshake
/// with a COVERT rotated descriptor mask instead of a public preset. The blobs
/// are ed25519-signed and self-authenticating and are re-verified on load.
/// Poll after aivpn_run_tunnel returns (the store is process-global and
/// survives the call).
/// @param buf      Buffer to receive the NUL-terminated string; must point to
///                  at least buf_len writable bytes.
/// @param buf_len  Size of buf in bytes.
/// @return Number of bytes written excluding the NUL terminator, or -1 if buf
///         is NULL or buf_len <= 0. Writes "[]" when the store is empty.
int aivpn_get_bootstrap_descriptors_json(char *buf, int buf_len);

/// Verify a bootstrap descriptor fetched by the main app's multi-channel
/// discovery flow (CDN/GitHub/Telegram) — NOT called from the tunnel
/// extension. Has no dependency on any active tunnel/session state, so it is
/// safe to call at any time, from any thread, before a VPN profile exists.
///
/// @param descriptor_json  Pointer to a single JSON-encoded BootstrapDescriptor
///                         object (not a JSON array — callers must iterate the
///                         fetched array and call this once per element).
/// @param descriptor_json_len  Length in bytes of descriptor_json.
/// @param signing_pubkey   Pointer to exactly 32 bytes: the operator's
///                         ed25519 verifying key.
/// @return 1 if the descriptor's JSON parses, is not expired, and its
///         signature verifies against signing_pubkey. 0 for any failure
///         (malformed JSON, null/invalid pointers, bad signature, expired).
///         Never panics/crashes across the FFI boundary.
int aivpn_verify_bootstrap_descriptor(
    const uint8_t *descriptor_json,
    size_t descriptor_json_len,
    const uint8_t *signing_pubkey
);

/// Current server-assigned role (0=User, 1=Viewer, 2=Admin) cached from the
/// most recent Capabilities control message this session, or 0 (User)
/// before one has arrived. Reset at the start of each aivpn_run_tunnel
/// attempt.
uint8_t aivpn_get_role(void);

/// Issue an in-tunnel management API call (Phase A in-app admin) and block
/// until the correlated response arrives or the call times out (10s).
///
/// @param method      0=GET, 1=POST, 2=PATCH, 3=DELETE, 4=PUT.
/// @param path         NUL-terminated, curated REST-shaped path (e.g.
///                     "/api/v1/clients").
/// @param body         Optional JSON request payload, or NULL for none.
/// @param body_len     Length of body in bytes (0 if body is NULL).
/// @param out_status   Receives the response status code on success. Must
///                     point to a writable uint16_t.
/// @param out_buf      Buffer to receive the response body bytes (NOT
///                     NUL-terminated — it is arbitrary JSON, not a C
///                     string). May be NULL only if out_cap is 0.
/// @param out_cap      Size of out_buf in bytes.
/// @return Buffer convention shared with aivpn_qr_png: if the response body
///         fits in out_cap, it is copied into out_buf and the number of
///         bytes written is returned (always <= out_cap). If it does not
///         fit, out_buf is left untouched and the needed length is
///         returned instead (always > out_cap) — the caller distinguishes
///         the two cases by comparing the return value against the
///         out_cap it passed in, then retries with a buffer of at least
///         that size. Returns -1 on any error: NULL/invalid path, no
///         active tunnel session, the control channel is closed, or the
///         call times out awaiting a response.
intptr_t aivpn_mgmt_request(
    uint8_t method,
    const char *path,
    const uint8_t *body,
    size_t body_len,
    uint16_t *out_status,
    uint8_t *out_buf,
    size_t out_cap
);

/// Render `text` (typically an aivpn://... connection key) as a QR code PNG
/// and copy the encoded bytes into out_buf.
///
/// @param text     NUL-terminated, valid-UTF-8 string to encode.
/// @param out_buf  Buffer to receive the PNG bytes. May be NULL only if
///                 out_cap is 0.
/// @param out_cap  Size of out_buf in bytes.
/// @return Same written-len-or-needed-len convention as
///         aivpn_mgmt_request: the number of PNG bytes written when out_cap
///         was large enough, or the needed length (out_buf left untouched)
///         otherwise. Returns -1 if text is NULL/not valid UTF-8/empty, or
///         PNG encoding fails.
intptr_t aivpn_qr_png(
    const char *text,
    uint8_t *out_buf,
    size_t out_cap
);

// ─────────────────────────────────────────────────────────────────────────
// Wave C2b-iOS — in-app SSH server installer (crates/aivpn-ios-core/src/
// ssh_install_ffi/, wrapping aivpn_common::ssh_install; gated behind this
// crate's `ssh-install` feature, DEFAULT-on so `make ios`'s plain
// `cargo build -p aivpn-ios-core` picks it up with no extra flag).
//
// There is NO cancellation of an in-flight install (see
// aivpn_ssh_install_start's doc comment below) — once started it runs to
// completion on its own background thread regardless of polling/free calls.
// ─────────────────────────────────────────────────────────────────────────

/// Probes host:port over SSH as `user` — no real authentication is attempted
/// (auth is never reached; key exchange alone yields the host key) — and
/// writes the server's OpenSSH-style `SHA256:<base64>` host-key fingerprint
/// into out_buf. Show this to the user for out-of-band TOFU confirmation
/// (e.g. against `ssh-keyscan`/a hosting control panel) BEFORE calling
/// aivpn_ssh_install_start with it as the `fingerprint` field of that call's
/// params_json.
///
/// Blocking: runs on a private current_thread Tokio runtime local to this
/// call; does not touch any active tunnel session or its runtime.
///
/// Buffer contract shared with aivpn_mgmt_request/aivpn_qr_png: returns the
/// number of bytes written when out_cap was large enough (always <=
/// out_cap), or the needed length (out_buf left untouched, always >
/// out_cap) otherwise — compare the return value against the out_cap you
/// passed to tell the two cases apart, then retry with a bigger buffer.
/// Returns -1 on any error: NULL host/user, non-UTF-8 input, DNS/TCP/SSH
/// protocol failure, or local runtime creation failure.
///
/// @param host     NUL-terminated hostname or IP address.
/// @param port     SSH port (usually 22).
/// @param user     NUL-terminated SSH username (unused for the actual probe,
///                 but part of the SSH handshake target).
/// @param out_buf  Buffer to receive the NUL-free fingerprint string bytes.
///                 May be NULL only if out_cap is 0.
/// @param out_cap  Size of out_buf in bytes.
intptr_t aivpn_ssh_probe_hostkey(
    const char *host,
    uint16_t port,
    const char *user,
    uint8_t *out_buf,
    size_t out_cap
);

/// Copies the SHA256 (hex, 64 ASCII chars) of the embedded installer script
/// into out_buf — show it to the user alongside aivpn_ssh_install_script's
/// output so they can verify what will run on their VPS before confirming.
/// Computed at compile time from the same script embedded in the binary;
/// cannot fail other than a too-small/NULL buffer.
///
/// Buffer contract: same written-len-or-needed-len convention as
/// aivpn_ssh_probe_hostkey.
///
/// @param out_buf  Buffer to receive the hex string bytes. May be NULL only
///                 if out_cap is 0.
/// @param out_cap  Size of out_buf in bytes.
intptr_t aivpn_ssh_install_bundle_sha256(
    uint8_t *out_buf,
    size_t out_cap
);

/// Decodes privkey_b64 (32 raw bytes, base64 STANDARD) as the device's
/// X25519 static private key — the same 32 bytes the app already owns and
/// passes as aivpn_run_tunnel's static_privkey parameter for JIT enrollment;
/// this core does NOT persist a device key of its own — and copies its
/// derived public key, base64 STANDARD-encoded, into out_buf. Lets the
/// in-app SSH install wizard populate install_params_from_json's
/// "device_pubkey_b64" field to request a device-bound (admin-capable)
/// client at add time (mirrors desktop's `aivpn ssh-install run
/// --device-pubkey` flow), without the app linking its own X25519 crate.
///
/// Buffer contract: same written-len-or-needed-len convention as
/// aivpn_ssh_probe_hostkey.
///
/// @param privkey_b64  NUL-terminated base64 STANDARD encoding of the
///                     device's 32-byte X25519 static private key.
/// @param out_buf      Buffer to receive the base64 pubkey bytes. May be
///                     NULL only if out_cap is 0.
/// @param out_cap      Size of out_buf in bytes.
/// @return Number of bytes written / needed length per the shared buffer
///         contract, or -1 if privkey_b64 is NULL, not valid UTF-8, not
///         valid base64, or does not decode to exactly 32 bytes.
intptr_t aivpn_device_pubkey_from_privkey(
    const char *privkey_b64,
    uint8_t *out_buf,
    size_t out_cap
);

/// Copies the embedded installer script's own text
/// (deploy/install-server.sh, typically ~20 KB) into out_buf, for display
/// before the user confirms an install.
///
/// Buffer contract: same written-len-or-needed-len convention as
/// aivpn_ssh_probe_hostkey.
///
/// @param out_buf  Buffer to receive the script text bytes. May be NULL
///                 only if out_cap is 0.
/// @param out_cap  Size of out_buf in bytes.
intptr_t aivpn_ssh_install_script(
    uint8_t *out_buf,
    size_t out_cap
);

/// Parses params_json and starts the SSH install on a dedicated background
/// thread, returning immediately with an opaque job handle for
/// aivpn_ssh_install_poll. JSON contract (mirrors
/// aivpn_common::ssh_install::install_params_from_json):
/// ```
/// {
///   "host": "1.2.3.4", "port": 22, "user": "root",
///   "auth": {"type":"password","password":"..."}
///         | {"type":"key_pem","pem":"...","passphrase":null}
///         | {"type":"key_file","path":"/abs/path","passphrase":null},
///   "fingerprint": "SHA256:...",
///   "binary": {"type":"url","url":"..."}
///           | {"type":"file","path":"..."}
///           | {"type":"default"},
///   "server_ip": null, "server_port": null,
///   "mode": "systemd" | "docker",
///   "device_pubkey_b64": null,
///   "extra_args": []
/// }
/// ```
/// `fingerprint` is required — TOFU confirmation (via
/// aivpn_ssh_probe_hostkey) must already have happened out-of-band.
/// `binary` defaults to "default", `mode` to "systemd", `extra_args` to [].
///
/// Every InstallEvent the install produces is queued as a single-line JSON
/// string (aivpn_common::ssh_install::install_event_to_json's wire format:
/// `{"type":"connected"|"uploading"|"line"|"marker"|"finished",...}`) for
/// aivpn_ssh_install_poll to drain, in order. If the SSH session itself
/// fails before producing its own "finished" event (connect/auth/host-key-
/// mismatch/IO error — as opposed to the remote script merely exiting
/// nonzero, which surfaces as a normal finished event with that exit code),
/// two synthetic events are queued instead, in order:
///   1. {"type":"line","line":"ERROR: <err>"}
///   2. {"type":"finished","exit_code":-1,"connection_key":null}
///
/// @param params_json  NUL-terminated JSON object per the contract above.
/// @return  Job handle (always >= 1) on success, or -1 if params_json is
///          NULL, not valid UTF-8, or fails to parse.
int64_t aivpn_ssh_install_start(const char *params_json);

/// Pops the next queued InstallEvent (JSON-encoded, see
/// aivpn_ssh_install_start) for `handle` into out_buf.
///
/// Buffer contract — peek-then-pop, a variant of the written-len-or-
/// needed-len convention:
///  - > 0:  an event was available and fit in out_cap; it has been POPPED
///          from the queue and its JSON bytes (<= out_cap) were written
///          into out_buf. Return value = bytes written.
///  - an event is available but does NOT fit in out_cap: return value is
///          the needed length (always > out_cap); the event is left in the
///          queue (NOT popped) — retry with a buffer of at least that size
///          to get the exact same event.
///  - 0:    the queue is empty and the job is still running. Poll again
///          later.
///  - -2:   the queue is empty and the job has finished — no more events
///          will ever arrive for this handle. Call aivpn_ssh_install_free
///          and stop polling.
///  - -1:   `handle` is not a currently registered job (never returned by
///          aivpn_ssh_install_start, or already freed).
///
/// @param handle   Job handle from aivpn_ssh_install_start.
/// @param out_buf  Buffer to receive the event's JSON bytes (NOT
///                 NUL-terminated). May be NULL only if out_cap is 0.
/// @param out_cap  Size of out_buf in bytes.
intptr_t aivpn_ssh_install_poll(
    int64_t handle,
    uint8_t *out_buf,
    size_t out_cap
);

/// Removes `handle` from the job registry so aivpn_ssh_install_poll no
/// longer recognizes it. Does NOT cancel an in-flight install: if the
/// background SSH thread is still running, it keeps producing events into
/// the registry after this call — those become silent no-ops for `handle`
/// (nothing leaks, nothing crashes); the SSH session and remote script run
/// to completion with no observer.
///
/// @param handle  Job handle from aivpn_ssh_install_start.
/// @return 0 if `handle` was found and removed, -1 if it was not
///         registered (never issued, or already freed).
int aivpn_ssh_install_free(int64_t handle);

#ifdef __cplusplus
}
#endif
