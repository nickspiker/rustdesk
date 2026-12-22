//! FGTW fleet authentication for RustDesk.
//!
//! Replaces the password/click trust layer for peers in the same FGTW fleet: both
//! sides use their fleet device key (Ed25519, derived from the machine fingerprint,
//! never stored) as their RustDesk identity keypair, and each verifies the other
//! against its own fleet membership fold. For fleet peers the rendezvous server drops
//! out of the trust path and login is authorized from channel state. Vanilla peers are
//! untouched — they never set the `PublicKey.fgtw` handshake field.
//!
//! This module owns three things: the HTTP transport binding fgtw's oracle to RustDesk's
//! reqwest stack, a PUBLIC chain cache (never a root), and the sign/verify halves of the
//! handshake. It is compiled only under the `fgtw` cargo feature.
//!
//! # Nothing secret touches disk
//!
//! The session roots (`handle_proof`, `identity_seed`) live in tohu's boot-locked session and
//! are read from there at every use — client-side only, since only a client acts on the fleet.
//! An earlier version copied them to `fgtw_auth.vsf` in plaintext at first adoption, which made
//! every device the "unattended reboot" case tohu refuses to make the default: a powered-off
//! stolen laptop came back as its owner, and the fleet's name sat readable on disk. That file is
//! scrubbed on sight.
//!
//! # The host is stateless
//!
//! A host holds one key — the device key, re-derived from the machine fingerprint — and needs no
//! session. The guest presents `handle_proof` in the handshake (verification-only material; it is
//! already the public registry slot key), the host fetches THAT fleet's chain, checks its own key
//! is in it (else a foreign fleet), then checks the guest's eggs against the bundle the chain
//! records for it, at the fleet's floor. Powered on ⇒ hosting; a locked or wiped device still
//! hosts, which is what lets the owner always reach it. The only thing cached is the chain's
//! public bytes, so hosting survives the fleet server being unreachable for a bounded time; a
//! reader of that cache learns which devices are in the fleet and nothing else.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use fgtw::client::{FgtwResponse, FgtwTransport};
use fgtw::fleet::{scheme, Egg, MembershipBlob};
use fgtw::keys::{derive_device_keypair, Keypair};
use fgtw::pq::{self, FleetSigner, KeyBundle, SigningBundle};
use hbb_common::config::Config;
use hbb_common::{log, ResultType};
use vsf::VsfType;

const FGTW_URL_DEFAULT: &str = "https://fgtw.org";
/// Domain separator for the handshake signature — binds the signed bytes to this
/// exact protocol so a signature can never be lifted into another context.
const HS_DOMAIN: &[u8] = b"fgtw-rustdesk-hs-v1";
/// The retired plaintext-roots file. Deleted whenever it is seen — it held `handle_proof` and `identity_seed` in the clear.
const LEGACY_STATE_FILE: &str = "fgtw_auth.vsf";
/// The public chain cache: the last verified membership chain's bytes and when they were fetched. Public data only.
const CHAIN_CACHE_FILE: &str = "fgtw_chain.vsf";
/// The schemes a per-connection epoch proof carries: Ed25519 + Falcon-512. SPHINCS+ is left to the chain, where an op is rare and archival — at 7.8 KB a signature it has no place on every handshake.
const EPOCH_TIER: scheme::Mask = pq::ENVELOPE_TIER;
/// Default max age (seconds) of a cached member set used when the fleet server is
/// unreachable. Beyond this, an incoming fleet auth is denied rather than trusted stale.
const CACHE_MAX_AGE_DEFAULT: u64 = 3600;
const AUTH_TIMEOUT_SECS: u64 = 3;
const ENROLL_TIMEOUT_SECS: u64 = 15;

// ── transport ──

/// RustDesk's HTTP reach to FGTW: a blocking POST over the app's configured reqwest
/// client (proxy + TLS settings honored), handing fgtw back `{status, body}` so the
/// crate owns all `error`-frame / success interpretation.
pub struct RdTransport {
    timeout: std::time::Duration,
}

impl RdTransport {
    pub fn auth() -> Self {
        Self { timeout: std::time::Duration::from_secs(AUTH_TIMEOUT_SECS) }
    }
    pub fn enroll() -> Self {
        Self { timeout: std::time::Duration::from_secs(ENROLL_TIMEOUT_SECS) }
    }
    fn url() -> String {
        let u = Config::get_option("fgtw-url");
        if u.is_empty() { FGTW_URL_DEFAULT.to_owned() } else { u }
    }
}

impl FgtwTransport for RdTransport {
    fn post(&self, body: Vec<u8>) -> Result<FgtwResponse, String> {
        let url = Self::url();
        let client = crate::hbbs_http::create_http_client_with_url(&url);
        let resp = client
            .post(&url)
            .timeout(self.timeout)
            .header("Content-Type", "application/octet-stream")
            .body(body)
            .send()
            .map_err(|e| format!("reach FGTW: {e}"))?;
        let status = resp.status().as_u16();
        let body = resp.bytes().map_err(|e| format!("reach FGTW: {e}"))?.to_vec();
        Ok(FgtwResponse { status, body })
    }
}

// ── device identity ──

/// The machine fingerprint. Delegates to tohu's per-platform oracle; a dev-only env
/// override lets a second instance masquerade as a different device for local testing.
pub fn machine_fingerprint() -> ResultType<Vec<u8>> {
    #[cfg(debug_assertions)]
    if let Ok(fp) = std::env::var("RUSTDESK_FGTW_FINGERPRINT") {
        if !fp.is_empty() {
            return Ok(fp.into_bytes());
        }
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    ensure_root_selected();
    Ok(tohu::device::machine_fingerprint()?)
}

// ── which root the device key comes from (Linux, Windows) ──
//
// Photon moved Linux and Windows devices off the machine identity onto the TPM's papers (tohu `DesktopRoot`, 2026-11-08): a new device key and bundle, and the old device departs the fleet once the session is live. tohu's root is per-process and defaults to the machine identity, so RustDesk kept deriving the OLD key — on leviathan the host was left holding `90e571bf`, no longer a member, and refused every guest as ForeignFleet.
// Photon chooses by which root its vault sits under, which RustDesk cannot open. The fleet chain answers the same question from public data: of the two candidate device keys, the one the chain lists is this device. Both listed (mid-move) → the papers, as Photon runs on them then. Neither, or no chain to ask → Photon's own priority: the papers when the chip answers.

/// The root for a device given the fold's members (if any could be read) and the two candidate device keys. `true` = the papers.
fn root_is_papers(members: Option<&[[u8; 32]]>, papers_pk: &[u8; 32], legacy_pk: &[u8; 32]) -> bool {
    match members {
        Some(m) if m.contains(papers_pk) => true,
        Some(m) if m.contains(legacy_pk) => false,
        _ => true,
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn ensure_root_selected() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        use tohu::device::{desktop_select_root, DesktopRoot};
        let root = choose_desktop_root();
        if desktop_select_root(root) {
            log::info!("fgtw: device root selected: {root:?}");
        }
        let _ = DesktopRoot::Legacy; // the enum is named so the log above stays readable across tohu revisions
    });
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn choose_desktop_root() -> tohu::device::DesktopRoot {
    use tohu::device::DesktopRoot;
    let legacy = match tohu::device::machine_identity() {
        Ok(id) => id,
        Err(e) => {
            log::warn!("fgtw: the machine identity does not read ({e}); staying on it");
            return DesktopRoot::Legacy;
        }
    };
    let papers = match tohu::device::papers_root() {
        Ok(p) => p,
        Err(e) => {
            log::info!("fgtw: no papers on this machine ({e}); the device key comes from the machine identity");
            return DesktopRoot::Legacy;
        }
    };
    let papers_pk = derive_device_keypair(&papers).public.to_bytes();
    let legacy_pk = derive_device_keypair(&legacy).public.to_bytes();
    // Which fleet to ask: the cached chain names its own (a host keeps one for its fleet), else a live session. The session may not open yet — its capsule can be sealed under the root we are choosing — which is exactly why the cache is asked first.
    let cached = ChainCache::load().and_then(|c| c.chain());
    let hp = cached
        .as_ref()
        .and_then(|c| c.genesis_handle_proof())
        .or_else(|| session_roots().map(|(hp, _)| hp));
    // The cache decides when it names either key: fgtw.org is the last resort, and every use of the device key waits on this choice (field 2026-12-07: the network half down, five fetches of ~4 min each, and every guest on a grey screen for 20 minutes behind them). It only cannot when it predates a move to a key it does not list yet; then fgtw.org is asked — a few times for a service starting ahead of the network, each bounded.
    let cached_members = cached.as_ref().and_then(|c| c.fold().ok());
    let cache_decides = cached_members.as_ref().is_some_and(|m| m.contains(&papers_pk) || m.contains(&legacy_pk));
    let mut fresh = None;
    if let Some(hp) = hp.filter(|_| !cache_decides) {
        for attempt in 0..5 {
            let fetched = bounded(std::time::Duration::from_secs(1 << 3), move || fgtw::client::fetch(&RdTransport::auth(), &hp))
                .unwrap_or_else(|| Err("no answer within 8 s".into()));
            match fetched {
                Ok(Some(chain)) => {
                    *RECENT.lock().unwrap() = Some((hp, std::time::Instant::now(), chain.clone()));
                    fresh = Some(chain);
                    break;
                }
                Ok(None) => break,
                Err(e) => {
                    log::info!("fgtw: root selection could not fetch the chain (try {}): {e}", attempt + 1);
                    std::thread::sleep(std::time::Duration::from_secs(2));
                }
            }
        }
    }
    let basis = if fresh.is_some() { "the fleet chain" } else if cached.is_some() { "the cached chain" } else { "no chain — Photon's priority" };
    let members = fresh.or(cached).and_then(|c| c.fold().ok());
    let papers_first = root_is_papers(members.as_deref(), &papers_pk, &legacy_pk);
    log::info!("fgtw: device root from {basis}: {}", if papers_first { "the papers" } else { "the machine identity" });
    if papers_first { DesktopRoot::Papers } else { DesktopRoot::Legacy }
}

/// fgtw.org's Ed25519 key, the one every released client pins: it signs the challenge that opens a relay pipe (`fgtw::pipe::read_challenge`). The source of truth is Photon's `src/network/fgtw/bootstrap.rs` (`FGTW_ED25519_PUBLIC_KEY`), which the worker's deploy key-guard checks against; a rotation changes both. A custom `fgtw-url` seed signs with its own key, and its challenge goes unanswered.
pub const FGTW_SEED_PUBLIC: [u8; 32] = [
    0x02, 0x1C, 0xDF, 0x80, 0x43, 0x0C, 0x09, 0xFD, 0x58, 0xA4, 0xF7, 0xCD, 0x86, 0x03, 0x78, 0x0A,
    0xFC, 0x30, 0x87, 0xEF, 0x16, 0x24, 0x3F, 0xC1, 0x63, 0x9D, 0x31, 0x5F, 0x94, 0x06, 0xEB, 0x6D,
];

/// The fgtw seed URL for this fork — the `fgtw-url` option, defaulting to fgtw.org. Public so
/// the relay-pipe transport derives its WebSocket host from the same source as everything else.
pub fn fgtw_url() -> String {
    let u = Config::get_option("fgtw-url");
    if u.is_empty() { FGTW_URL_DEFAULT.to_owned() } else { u }
}

/// The fleet device keypair for this machine — the same keypair photon derives, because
/// both hash the same oracle bytes into the same Ed25519 seed.
pub fn device_keypair() -> ResultType<Keypair> {
    if let Some(b) = keys_from_root_service() {
        return Ok(fgtw::pq::FleetSigner::keypair(b).clone());
    }
    Ok(derive_device_keypair(&machine_fingerprint()?))
}

/// The device's signing keys as handed over by the root service, for a session server that cannot read the TPM itself — the login screen's server runs as the display manager's user, outside `tss` (field 2026-12-13: leviathan at its greeter derived the pre-TPM key, which the fleet no longer lists, and refused every connection). Asked once per process, only when the TPM answers this process with "permission denied"; any other case derives locally exactly as before, so a server running as the logged-in user is untouched.
/// Both bundles come over: a sealed Falcon bundle holds no seed for its Spirix successor, so a session server handed only that one could never follow the lattice move.
fn keys_from_root_service() -> Option<&'static DeviceSigner> {
    static K: OnceLock<Option<DeviceSigner>> = OnceLock::new();
    K.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            #[cfg(debug_assertions)]
            if std::env::var_os("RUSTDESK_FGTW_FINGERPRINT").is_some_and(|v| !v.is_empty()) {
                return None;
            }
            if crate::platform::is_root() {
                return None;
            }
            match tohu::device::papers_root() {
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
                _ => return None,
            }
            let keys = std::thread::spawn(crate::ipc::fetch_fgtw_device_keys).join().ok().flatten();
            let Some(keys) = keys else {
                log::warn!("fgtw: the TPM is closed to this process and the root service did not answer; deriving locally (the device key may not be the fleet's)");
                return None;
            };
            let held = match SigningBundle::from_sealable_bytes(&keys.held.0) {
                Ok(b) => b,
                Err(e) => {
                    log::warn!("fgtw: the root service's device keys did not parse ({e}); deriving locally");
                    return None;
                }
            };
            // An empty successor is a root service with none to give (a held bundle already on the Spirix scheme); one that does not parse, or is not the same device, is refused with the rest.
            let successor = if keys.successor.0.is_empty() {
                None
            } else {
                match SigningBundle::from_sealable_bytes(&keys.successor.0) {
                    Ok(s) if FleetSigner::keypair(&s).public == FleetSigner::keypair(&held).public => Some(s),
                    Ok(_) => {
                        log::warn!("fgtw: the root service's successor keys are another device's; deriving locally");
                        return None;
                    }
                    Err(e) => {
                        log::warn!("fgtw: the root service's successor keys did not parse ({e}); deriving locally");
                        return None;
                    }
                }
            };
            log::info!("fgtw: this process cannot read the TPM; signing with the device keys the root service derived");
            Some(DeviceSigner { held, successor })
        }
        #[cfg(not(target_os = "linux"))]
        None
    })
    .as_ref()
}

// ── roots: read from the session, never from disk ──

/// The fleet identity this device acts under, from tohu's boot-locked session: `(handle_proof, identity_seed)`. `None` when nobody is logged in on this machine — and then this device can HOST but cannot act as a client, because nothing on disk stands in for the session.
fn session_roots() -> Option<([u8; 32], [u8; 32])> {
    let s = tohu::session()?;
    Some((s.handle_proof, s.identity_seed))
}

/// This device's signer — Ed25519, the lattice key, and SPHINCS+, all derived from the machine fingerprint — computed once per process. Derivation costs about a second of SLH-DSA keygen, which is far too much per handshake and exactly right per launch.
pub(crate) fn signing_bundle() -> Option<&'static DeviceSigner> {
    static B: OnceLock<Option<DeviceSigner>> = OnceLock::new();
    if let Some(b) = keys_from_root_service() {
        return Some(b);
    }
    B.get_or_init(|| machine_fingerprint().ok().map(|fp| DeviceSigner::of(SigningBundle::derive(&fp)))).as_ref()
}

/// This device's signer across the lattice move (fgtw::pq::LATTICE_MOVE), Photon's `DeviceSigner::Live`: the bundle it derives, whose lattice key is Falcon-512 until the move, and the Spirix bundle that succeeds it — one Ed25519 key and one SLH-DSA key under both.
/// Photon on this machine signs as the same device, so the chain's word on which lattice key it knows this device by is Photon's as much as ours: once Photon declares the Spirix bundle, a Falcon egg from RustDesk is refused, and RustDesk must never declare Falcon back. Which key signs is therefore the chain's word and never this signer's choice: a chain op is asked for by the mask the chain declares for the device, and the egg comes from the key that mask names; an envelope and a declaration follow [`lattice_now`].
#[derive(Clone)]
pub(crate) struct DeviceSigner {
    held: SigningBundle,
    /// `None` when `held` is already on the Spirix scheme, or was handed over sealed without the seed of its successor.
    successor: Option<SigningBundle>,
}

impl DeviceSigner {
    fn of(held: SigningBundle) -> Self {
        let successor = match held.lattice_scheme() {
            scheme::FALCON512 => held.on_spirix(),
            _ => None,
        };
        DeviceSigner { held, successor }
    }

    /// The signer that declares this device's bundle under the lattice move: the successor alone, signed by itself, once the build's switch is thrown — the declare that moves the chain's word. `None` when there is no move to make.
    fn moving(&self) -> Option<SigningBundle> {
        if pq::LATTICE_MOVE {
            self.successor.clone()
        } else {
            None
        }
    }

    /// The sealed bytes of both bundles, for the root service to hand to a session server that cannot read the TPM ([`keys_from_root_service`]). Secret keys: they go only over the protected service channel.
    #[cfg(target_os = "linux")]
    pub(crate) fn to_sealable_bytes(&self) -> (Vec<u8>, Vec<u8>) {
        (self.held.to_sealable_bytes(), self.successor.as_ref().map(|s| s.to_sealable_bytes()).unwrap_or_default())
    }
}

impl FleetSigner for DeviceSigner {
    fn keypair(&self) -> &Keypair {
        self.held.keypair()
    }

    fn eggs(&self, msg: &[u8], schemes: scheme::Mask) -> Vec<Egg> {
        // By the scheme asked for: the mask is the chain's word for this device on a chain op, and this signer's own bundle on an envelope or a declaration.
        match &self.successor {
            Some(spirix) if schemes & (1 << scheme::FN_DSA_512_SPIRIX) != 0 => spirix.eggs(msg, schemes),
            _ => self.held.eggs(msg, schemes),
        }
    }

    fn bundle(&self) -> Option<KeyBundle> {
        match &self.successor {
            Some(spirix) if lattice_now() => spirix.bundle(),
            _ => self.held.bundle(),
        }
    }
}

/// No chain has said which lattice key it knows this device by.
const LATTICE_NO_WORD: u8 = u8::MAX;

/// The lattice scheme this device's own chain declares for it (`scheme::FALCON512` or `scheme::FN_DSA_512_SPIRIX`), taken from every chain of our fleet this process verifies ([`lattice_word`]); [`LATTICE_NO_WORD`] until one says. In memory only: the chain cache is the record, read for the word at the first signature.
static LATTICE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(LATTICE_NO_WORD);

/// Take the chain's word for this device's lattice key from a chain of our fleet. One way only: a chain that declares the Spirix key never declares Falcon again (the fold refuses it), so an older copy read late does not turn the signer back.
fn lattice_word(chain: &MembershipBlob, me: &[u8; 32]) {
    use std::sync::atomic::Ordering;
    if LATTICE.load(Ordering::Acquire) == scheme::FN_DSA_512_SPIRIX || !chain.is_member(me) {
        return;
    }
    let mask = chain.declared_mask(me);
    let Some(word) = [scheme::FN_DSA_512_SPIRIX, scheme::FALCON512].into_iter().find(|s| mask & (1 << s) != 0) else { return };
    if LATTICE.swap(word, Ordering::AcqRel) != word && word == scheme::FN_DSA_512_SPIRIX {
        log::info!("fgtw: the chain knows this device by its Spirix lattice key; it signs with that key from here on");
    }
}

/// Whether this device signs its envelopes and states its bundle under the Spirix lattice key: the chain's word when it has given one, else the move's switch (a device in no chain yet joins under the key the build declares).
fn lattice_now() -> bool {
    use std::sync::atomic::Ordering;
    // The first ask in a process reads the word off the cached chain, so a process that signs before it fetches any chain still signs with the key the chain knows.
    static FROM_CACHE: std::sync::Once = std::sync::Once::new();
    FROM_CACHE.call_once(|| {
        let me = signing_bundle().map(|s| s.keypair().public.to_bytes());
        if let (Some(chain), Some(me)) = (ChainCache::load().and_then(|c| c.chain()), me) {
            lattice_word(&chain, &me);
        }
    });
    match LATTICE.load(Ordering::Acquire) {
        scheme::FN_DSA_512_SPIRIX => true,
        scheme::FALCON512 => false,
        _ => pq::LATTICE_MOVE,
    }
}

// ── the public chain cache ──

/// The last verified membership chain, kept so a host can verify guests while the fleet server is unreachable (within `fgtw-cache-max-age`). PUBLIC data: the worker serves these bytes to anyone holding the slot key. Holds no root — the fleet it belongs to is named by the chain's own genesis, and this device's membership by the fold.
#[derive(Clone)]
pub struct ChainCache {
    pub blob: Vec<u8>,
    /// The last verified fan-out DOCUMENT (the signed `fanout_put` the worker stored), so a host can re-run the provenance check and read the epoch public bundle while the fleet server is unreachable. Public: the worker serves it to anyone holding the slot key.
    pub fanout_doc: Option<Vec<u8>>,
    pub fetched_at: u64,
    /// The last fleet roster this device read (each device's RustDesk id and direct paths), sealed under a key only this device derives ([`roster_key`]) — NOT the fleet key, which itself needs fgtw.org to recover. What a dial falls back to when fgtw.org cannot be read (field 2026-12-14: Verizon guest Wi-Fi mangled every fgtw.org reply, and no dial ever started).
    pub roster: Option<Vec<u8>>,
}

fn cache_path() -> PathBuf {
    Config::path(CHAIN_CACHE_FILE)
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl ChainCache {
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut section = vsf::VsfSection::new("fgtw_chain");
        section.add_field("cb", VsfType::ge(self.blob.clone()));
        if let Some(fd) = &self.fanout_doc {
            section.add_field("fd", VsfType::ge(fd.clone()));
        }
        // Fixed 8-byte LE, not VSF's auto-sized int: the `i`/`u` variants re-type on decode, so raw bytes round-trip cleanly.
        section.add_field("at", VsfType::hR(self.fetched_at.to_le_bytes().to_vec()));
        if let Some(r) = &self.roster {
            section.add_field("ro", VsfType::v(b'e', r.clone()));
        }
        vsf::VsfBuilder::new()
            .creation_time_oscillations(vsf::eagle_time_oscillations())
            .add_section_direct(section)
            .build()
            .map_err(|e| format!("encode chain cache: {e}"))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let (_, header_end) = vsf::verification::read_verified(bytes, None).map_err(|e| format!("chain cache: {e}"))?;
        let mut ptr = header_end;
        let section = vsf::VsfSection::parse(bytes, &mut ptr).map_err(|e| format!("chain cache section: {e}"))?;
        let blob = match section.get_field("cb").and_then(|f| f.values.first()) {
            Some(VsfType::ge(b)) if !b.is_empty() => b.clone(),
            _ => return Err("chain cache: missing chain bytes".into()),
        };
        let fetched_at = match section.get_field("at").and_then(|f| f.values.first()) {
            Some(VsfType::hR(b)) if b.len() == 8 => u64::from_le_bytes(b.as_slice().try_into().unwrap()),
            _ => 0,
        };
        let fanout_doc = match section.get_field("fd").and_then(|f| f.values.first()) {
            Some(VsfType::ge(b)) if !b.is_empty() => Some(b.clone()),
            _ => None,
        };
        let roster = match section.get_field("ro").and_then(|f| f.values.first()) {
            Some(VsfType::v(b'e', b)) if !b.is_empty() => Some(b.clone()),
            _ => None,
        };
        Ok(Self { blob, fanout_doc, fetched_at, roster })
    }

    pub fn load() -> Option<Self> {
        scrub_legacy_state();
        let bytes = std::fs::read(cache_path()).ok()?;
        match Self::from_bytes(&bytes) {
            Ok(c) => Some(c),
            Err(e) => {
                log::warn!("fgtw chain cache unreadable: {e}");
                None
            }
        }
    }

    pub fn save(&self) -> Result<(), String> {
        let bytes = self.to_bytes()?;
        let path = cache_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("create fgtw cache dir: {e}"))?;
        }
        std::fs::write(&path, bytes).map_err(|e| format!("write fgtw chain cache: {e}"))
    }

    /// The chain this cache holds, if it still parses.
    fn chain(&self) -> Option<MembershipBlob> {
        MembershipBlob::from_vsf_bytes(&self.blob).ok()
    }
}

/// Delete the retired plaintext-roots file if it is still here. It held `handle_proof` and `identity_seed` in the clear, which is the one thing this module must never leave on disk again.
fn scrub_legacy_state() {
    let legacy = Config::path(LEGACY_STATE_FILE);
    if legacy.exists() {
        match std::fs::remove_file(&legacy) {
            Ok(()) => log::warn!("fgtw: removed legacy plaintext enroll state {}", legacy.display()),
            Err(e) => log::error!("fgtw: could not remove legacy plaintext enroll state {}: {e}", legacy.display()),
        }
    }
}

/// Can this machine act in a fleet at all? A logged-in session makes it a client; a cached chain makes it a host that can verify guests offline. Neither implies the other.
pub fn is_enrolled() -> bool {
    scrub_legacy_state();
    session_roots().is_some() || cache_path().exists()
}

// ── pending handshake auth ──
//
// The handshake is verified in the TCP-accept path (server.rs), where the client's box key
// and our identity key are both in hand, but the login decision happens later in the
// Connection state machine (connection.rs). We bridge the two by connection id rather than
// threading a new field through ConnectionMeta / Connection::start — one insert at handshake,
// one take at first login. Entries are created only on a VALID fleet handshake.

fn pending() -> &'static Mutex<HashMap<i32, [u8; 32]>> {
    static P: OnceLock<Mutex<HashMap<i32, [u8; 32]>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record that connection `id` completed a valid fleet handshake as `device_pk`.
pub fn remember_authed(id: i32, device_pk: [u8; 32]) {
    if let Ok(mut m) = pending().lock() {
        m.insert(id, device_pk);
    }
}

/// Take (and clear) the fleet-authenticated device pubkey for connection `id`, if any.
pub fn take_authed(id: i32) -> Option<[u8; 32]> {
    pending().lock().ok().and_then(|mut m| m.remove(&id))
}

/// Drop any pending entry for `id` (connection closed before login).
pub fn forget_authed(id: i32) {
    if let Ok(mut m) = pending().lock() {
        m.remove(&id);
    }
}

// ── membership freshness ──

fn cache_max_age() -> u64 {
    let v = Config::get_option("fgtw-cache-max-age");
    v.parse().unwrap_or(CACHE_MAX_AGE_DEFAULT)
}

/// The membership chain for `handle_proof`, fetched from FGTW when reachable, else the cached chain within the staleness bound. Adopts a fresh chain only when its tip is `>=` the cached tip (monotonic guard against a stale read overwriting a post-removal set). Updates the cache on a successful refresh. `Err` when neither a fresh nor a fresh-enough cached chain is available.
///
/// The cache is only ever written with a chain THIS device is a member of, so it always names this device's own fleet. A guest naming a foreign fleet gets a live fetch and, on failure, no fallback — there is nothing legitimate to fall back to.
fn current_chain(handle_proof: &[u8; 32]) -> Result<MembershipBlob, String> {
    let cached = ChainCache::load();
    let cached_chain = cached.as_ref().and_then(|c| c.chain());
    let cached_is_this_fleet = cached_chain.as_ref().and_then(|c| c.genesis_handle_proof()) == Some(*handle_proof);
    // WHY saturating: fetched_at is read from disk and the clock can step back past it; a plain subtraction would underflow (a panic in debug). A future stamp reads as age 0, i.e. fresh — the same as the offline path below has always treated it.
    let age = cached.as_ref().map(|c| now_secs().saturating_sub(c.fetched_at));
    // A chain this host refreshed moments ago answers alone: fgtw.org is the last resort, not a step in every handshake.
    if cached_is_this_fleet && age.is_some_and(|a| a < CHAIN_FRESH_SECS) {
        if let Some(chain) = cached_chain {
            return Ok(chain);
        }
    }
    let hp = *handle_proof;
    let fetched = bounded(FETCH_BUDGET, move || fetch_and_cache(&hp));
    let e = match fetched {
        Some(Ok(Some(chain))) => return Ok(chain),
        Some(Ok(None)) => return Err("no fleet chain exists for that identity".into()),
        Some(Err(e)) => e,
        None => format!("fgtw.org did not answer within {} s", FETCH_BUDGET.as_secs()),
    };
    let Some(age) = age else { return Err(format!("fgtw unreachable and no cached chain: {e}")) };
    if !cached_is_this_fleet {
        return Err(format!("fgtw unreachable and the cached chain is for a different fleet: {e}"));
    }
    if age <= cache_max_age() {
        log::info!("fgtw offline ({e}); using cached fleet chain ({age}s old)");
        cached_chain.ok_or_else(|| "cached chain unreadable".to_string())
    } else {
        Err(format!("fgtw unreachable and cache stale ({age}s): {e}"))
    }
}

/// Fetch the chain from fgtw.org and keep it in the cache when it names this device and is no older than what the cache holds. `Ok(None)`: no chain exists for that identity. Runs to completion even after [`current_chain`] has stopped waiting, so a late answer still refreshes the cache.
fn fetch_and_cache(handle_proof: &[u8; 32]) -> Result<Option<MembershipBlob>, String> {
    let Some(fresh) = fgtw::client::fetch(&RdTransport::auth(), handle_proof)? else { return Ok(None) };
    let cached = ChainCache::load();
    let cached_chain = cached.as_ref().and_then(|c| c.chain());
    let cached_is_this_fleet = cached_chain.as_ref().and_then(|c| c.genesis_handle_proof()) == Some(*handle_proof);
    let cached_tip = cached_chain.as_ref().and_then(|c| c.fold_with_ts().ok()).map(|(_, t)| t).unwrap_or(i64::MIN);
    let (members, tip) = fresh.fold_with_ts().map_err(|e| format!("fetched fleet does not fold: {e:?}"))?;
    if cached_is_this_fleet && tip < cached_tip {
        // Fresh fetch is older than what we hold (eventual-consistency lag) — keep cached.
        return Ok(cached_chain);
    }
    // Cache only our own fleet: a chain we are a member of.
    if let Ok(me) = device_keypair() {
        if members.contains(&me.public.to_bytes()) {
            lattice_word(&fresh, &me.public.to_bytes());
            // Keep the fan-out document we already hold; the epoch check refreshes it separately.
            let fanout_doc = cached.as_ref().and_then(|c| c.fanout_doc.clone());
            let roster = cached.as_ref().and_then(|c| c.roster.clone());
            if let Err(e) = (ChainCache { blob: fresh.to_vsf_bytes().map_err(|e| format!("{e}"))?, fanout_doc, fetched_at: now_secs(), roster }).save() {
                log::warn!("fgtw cache update failed: {e}");
            }
        }
    }
    Ok(Some(fresh))
}

/// How long a guest-side read may reuse a chain or fleet key this process fetched moments ago. Measured 2026-11-26: a roster cost ~6.5 s of sequential fgtw.org round trips (chain fetch and fold, fan-out recovery, fleet state), and a connect paid it again in the handshake right after its lookup — every one of those within the same few seconds.
const RECENT_SECS: u64 = 1 << 5;

/// The chain this process fetched last, and when — read by [`recent_chain`], also primed by the device-root selection, which fetches the same chain first thing in every process.
static RECENT: Mutex<Option<([u8; 32], std::time::Instant, MembershipBlob)>> = Mutex::new(None);

/// [`current_chain`], reusing this process's fetch from the last [`RECENT_SECS`]. For a GUEST's reads only — the roster, our handshake payload, checking a host's signed id. The host's verification of a guest, enrolment and adoption always fetch: that is where a removal or a fresh approval must be seen at once.
fn recent_chain(handle_proof: &[u8; 32]) -> Result<MembershipBlob, String> {
    if let Some((hp, at, chain)) = RECENT.lock().unwrap().as_ref() {
        if hp == handle_proof && at.elapsed().as_secs() < RECENT_SECS {
            return Ok(chain.clone());
        }
    }
    let chain = current_chain(handle_proof)?;
    *RECENT.lock().unwrap() = Some((*handle_proof, std::time::Instant::now(), chain.clone()));
    Ok(chain)
}

/// The fleet key recovered in the last [`RECENT_SECS`] by this process, with the epoch signer its fan-out header names, for reads only (opening the fleet state, the handshake's epoch proof). Never for a write: sealing fleet state under a key the fleet rotated a moment ago would hand every other device a blob it cannot open.
static RECENT_KEY: Mutex<Option<([u8; 32], std::time::Instant, [u8; 32], std::sync::Arc<SigningBundle>)>> = Mutex::new(None);

fn recent_epoch_get(handle_proof: &[u8; 32]) -> Option<([u8; 32], std::sync::Arc<SigningBundle>)> {
    RECENT_KEY
        .lock()
        .unwrap()
        .as_ref()
        .filter(|(hp, at, _, _)| hp == handle_proof && at.elapsed().as_secs() < RECENT_SECS)
        .map(|(_, _, k, s)| (*k, s.clone()))
}

fn recent_key_get(handle_proof: &[u8; 32]) -> Option<[u8; 32]> {
    recent_epoch_get(handle_proof).map(|(k, _)| k)
}

fn recent_epoch_put(handle_proof: &[u8; 32], key: [u8; 32], epoch: std::sync::Arc<SigningBundle>) {
    *RECENT_KEY.lock().unwrap() = Some((*handle_proof, std::time::Instant::now(), key, epoch));
}

/// The fleet key from this device's wrap in the fan-out, and the epoch signer the fan-out's header names: fgtw's `recover_fleet_key`, keeping the signer its header check derives. That derivation is about a second (an SLH-DSA keygen), and the handshake's epoch proof needs exactly that signer, so it is derived once per recovery rather than once more per handshake.
/// The header names the signer, not this build: a fan-out written before the lattice move names the Falcon epoch bundle and one written after it the Spirix one, whatever `fgtw::pq::LATTICE_MOVE` says here, and a proof under the other would not verify.
/// `Ok(None)`: no wrap for this device, or no fan-out a reader of this build can open (fgtw's `fanout:` errors, read as recover_fleet_key reads them).
fn recover_epoch(t: &RdTransport, handle_proof: &[u8; 32], device_key: &Keypair, identity_seed: &[u8; 32]) -> Result<Option<([u8; 32], SigningBundle)>, String> {
    let f = match fgtw::client::fetch_fanout_full(t, handle_proof) {
        Ok(Some(f)) => f,
        Ok(None) => return Ok(None),
        Err(e) if e.starts_with("fanout:") => return Ok(None),
        Err(e) => return Err(e),
    };
    let Some(key) = fgtw::fanout::fanout_open(handle_proof, &f.kfp, &f.wraps, device_key, identity_seed) else { return Ok(None) };
    let epoch = pq::epoch_bundle_named(&key, &f.epoch_pub).ok_or("fanout: header epoch bundle does not match the fleet key — tampered header")?;
    Ok(Some((key, epoch)))
}

/// [`fleet_key`] for a read: the key recovered moments ago when there is one.
fn recent_fleet_key(t: &RdTransport, handle_proof: &[u8; 32], identity_seed: &[u8; 32]) -> Result<[u8; 32], String> {
    if let Some(k) = recent_key_get(handle_proof) {
        return Ok(k);
    }
    fleet_key(t, handle_proof, identity_seed)
}

/// The longest a host waits on fgtw.org inside a guest's handshake before trusting its cache. The transport asks for AUTH_TIMEOUT_SECS, but the HTTP client's first-contact TLS probe waits ~30 s per TLS stack whatever is asked (field 2026-12-07: DNS hanging, every fetch a minute, every guest left on a grey screen), so the wait is bounded here.
const FETCH_BUDGET: std::time::Duration = std::time::Duration::from_secs(1 << 2);
/// A cached chain this young is used as it is, no fgtw.org at all: fgtw.org is the last resort, not a step in every handshake (Nick, 2026-12-07). A removal reaches a host within this long.
const CHAIN_FRESH_SECS: u64 = 1 << 6;

/// Run `f` on its own thread and wait at most `budget` for it. `None` when it is still running — it finishes on its own, and anything it caches is kept for the next call.
fn bounded<T: Send + 'static>(budget: std::time::Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(budget).ok()
}

/// The fleet's current fan-out with its provenance verified from public data — the envelope signature, its signer being the rotator, the rotator being in `members` — so a stateless host can read the epoch public bundle it checks a guest's proof against. Cached alongside the chain; offline, the cached document is re-verified against the (cached) member set within the same staleness bound.
fn current_fanout(handle_proof: &[u8; 32], members: &[[u8; 32]]) -> Result<fgtw::fanout::Fanout, String> {
    // Bounded like the chain: a late answer still lands in the cache for the next guest.
    let (hp, m) = (*handle_proof, members.to_vec());
    let fetched = bounded(FETCH_BUDGET, move || {
        let r = fgtw::client::fetch_fanout_verified(&RdTransport::auth(), &hp, &m);
        if let Ok(Some((_, doc))) = &r {
            if let Some(mut c) = ChainCache::load() {
                c.fanout_doc = Some(doc.clone());
                if let Err(e) = c.save() {
                    log::warn!("fgtw fan-out cache update failed: {e}");
                }
            }
        }
        r.map(|o| o.map(|(f, _)| f))
    })
    .unwrap_or_else(|| Err(format!("fgtw.org did not answer within {} s", FETCH_BUDGET.as_secs())));
    match fetched {
        Ok(Some(f)) => Ok(f),
        Ok(None) => Err("no fan-out published for this fleet".into()),
        Err(e) => {
            let c = ChainCache::load().ok_or_else(|| format!("fgtw unreachable and no cached fan-out: {e}"))?;
            let age = now_secs().saturating_sub(c.fetched_at);
            if age > cache_max_age() {
                return Err(format!("fgtw unreachable and cache stale ({age}s): {e}"));
            }
            let doc = c.fanout_doc.ok_or_else(|| format!("fgtw unreachable and no cached fan-out: {e}"))?;
            log::info!("fgtw offline ({e}); using cached fan-out ({age}s old)");
            fgtw::client::verify_fanout_doc(&doc, members)
        }
    }
}

/// What a relay frame from `peer` must be verified against: the bundle the (cached) chain declares for it, and the schemes an envelope from this fleet must carry — the envelope tier clipped to the fleet's floor, so an Ed25519-only fleet still talks and a promoted one is held to Falcon. `None` when we hold no chain naming that peer.
/// The fleet's current members as the cached chain names them — local, no round trip. `None` when no chain is cached.
pub(crate) fn cached_members() -> Option<Vec<[u8; 32]>> {
    ChainCache::load()?.chain()?.fold().ok()
}

pub(crate) fn peer_envelope_policy(peer: &[u8; 32]) -> Option<(KeyBundle, scheme::Mask)> {
    let chain = ChainCache::load()?.chain()?;
    let (members, floor) = chain.fold_full().ok()?;
    if !members.contains(peer) {
        return None;
    }
    let bundle = chain.declared_bundle(peer).unwrap_or_else(|| KeyBundle::ed25519_only(peer));
    Some((bundle, pq::ENVELOPE_TIER & floor))
}

// ── fleet-shared state (device chooser) ──
//
// Each device publishes its own RustDesk ID into the fleet's sealed device-settings map
// (fgtw::fstate DeviceSettings — per-device, single-writer, CRDT-merged), and the chooser
// reads the map back to render "My Fleet": every member pubkey named by device_name_default
// plus the RustDesk ID to hand to the ordinary rendezvous connect path. The rendezvous
// server keeps doing discovery + NAT traversal only; trust stays with the FGTW handshake.
// The map is sealed under the fan-out fleet key, so a revoked device (absent from the next
// epoch's fan-out) can't even read the roster.

/// Settings key under which a device publishes its RustDesk ID in its own device map.
const SETTING_RUSTDESK_ID: &str = "rustdesk.id";
/// The retired text form of this device's LAN addresses (`ip:port` comma-joined in an `x`). Replaced by the typed address sets of `fgtw_direct` (`rustdesk.tcp`, `rustdesk.udp`) on 2026-11-25; nothing reads it, and each device deletes its own on its next publish.
const SETTING_RUSTDESK_LAN_RETIRED: &str = "rustdesk.lan";

/// The paths this process last published, so the upkeep loop republishes only when they move (a network change, a rotated IPv6 privacy address, a router mapping won or lost).
static PUBLISHED_PATHS: Mutex<Option<crate::fgtw_direct::PeerPaths>> = Mutex::new(None);
/// Photon's per-device display name, keyed `fleet.name.<pubkey hex>` in the fleet-global layer.
const SETTING_NAME_PREFIX: &str = "fleet.name.";

/// 64 hex chars back to a device pubkey; `None` for anything malformed.
fn decode_pubkey_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Fleet-state AEAD, wire-compatible with photon's `kete`: `random 24-byte nonce ‖
/// XChaCha20-Poly1305 ct` since the 2026-08-18 stack-wide migration, so rustdesk and photon
/// devices share one fleet-state blob. `open` read-boths the legacy 12-byte ChaCha20 form,
/// mirroring `fgtw::scoped_blob::open_content`, so pre-migration blobs still open.
struct RdSealer;

impl fgtw::client::FleetSealer for RdSealer {
    fn seal(&self, plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        use hbb_common::rand::RngCore;
        let cipher = XChaCha20Poly1305::new(key.into());
        let mut nonce_bytes = [0u8; 24];
        hbb_common::rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(&XNonce::from(nonce_bytes), plaintext)
            .map_err(|e| format!("fgtw seal: {e}"))?;
        let mut out = Vec::with_capacity(24 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open(&self, sealed: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce, XChaCha20Poly1305, XNonce};
        // Read-both: current XChaCha20 ([nonce:24][ct]), then legacy ChaCha20 ([nonce:12][ct]).
        if sealed.len() >= 24 + 16 {
            if let Ok(n) = XNonce::try_from(&sealed[..24]) {
                if let Ok(pt) = XChaCha20Poly1305::new(key.into()).decrypt(&n, &sealed[24..]) {
                    return Ok(pt);
                }
            }
        }
        if sealed.len() < 12 + 16 {
            return Err(format!("fgtw open: blob too short ({} bytes)", sealed.len()));
        }
        let (nonce_bytes, ct) = sealed.split_at(12);
        let nonce = Nonce::try_from(nonce_bytes).map_err(|_| "fgtw open: bad nonce".to_string())?;
        ChaCha20Poly1305::new(key.into())
            .decrypt(&nonce, ct)
            .map_err(|e| format!("fgtw open: {e}"))
    }
}

/// The fleet key for this device, or why we can't have it right now: RECOVERED from this device's wrap in the fan-out, never minted. A freshly-paired device whose wrap hasn't been rotated in yet gets `None` — that's the two-phase gate, not an error.
///
/// RustDesk never mints a fleet key. A mint replaces the key every device's sealed state is under, and only an app that carries that state across the change (Photon's carrying mint) may do it. This used fgtw's recover_or_establish, which took a failed fan-out fetch for an absent fan-out and minted (field 2026-12-21: a Mac on flaky networks had re-keyed the fleet to fan-out revision 2798, and siblings read fleet state as aead::Error; fgtw now refuses that path too).
fn fleet_key(t: &RdTransport, handle_proof: &[u8; 32], identity_seed: &[u8; 32]) -> Result<[u8; 32], String> {
    let kp = device_keypair().map_err(|e| e.to_string())?;
    let (key, epoch) = recover_epoch(t, handle_proof, &kp, identity_seed)?.ok_or_else(|| "no fleet-key wrap for this device yet (awaiting sponsor rotation)".to_string())?;
    recent_epoch_put(handle_proof, key, std::sync::Arc::new(epoch));
    Ok(key)
}

/// Publish this device's RustDesk ID into its own fleet device-settings map.
/// Pull-merge-push (like photon's push_roster) so sibling maps and the roster ride along
/// untouched. Best-effort: chooser data, not auth — failure is logged, never fatal, and the
/// next enroll/ID-change retries.
pub fn publish_own_id(handle_proof: &[u8; 32], identity_seed: &[u8; 32], device_key: &Keypair) {
    match publish_own_id_inner(handle_proof, identity_seed, device_key) {
        Ok(()) => log::info!("fgtw: published this device's rustdesk id ({}) to the fleet", Config::get_id()),
        Err(e) => log::warn!("fgtw: publishing rustdesk id to fleet failed (will retry later): {e}"),
    }
}

fn publish_own_id_inner(handle_proof: &[u8; 32], identity_seed: &[u8; 32], device_key: &Keypair) -> Result<(), String> {
    use fgtw::fstate::{DeviceSetting, DeviceSettings};
    let t = RdTransport::enroll();
    let key = fleet_key(&t, handle_proof, identity_seed)?;
    let mut fs = fgtw::client::pull_fstate(&t, &RdSealer, handle_proof, &key)?
        .unwrap_or_default();
    let me = device_key.public.to_bytes();
    let now = vsf::eagle_time_oscillations();
    // The id, plus where we can be reached directly — all per-device, never fleet-linked.
    let mut entries = vec![DeviceSetting {
        key: SETTING_RUSTDESK_ID.to_owned(),
        // fstate v7: setting values are typed VSF now. The RustDesk id is text → VsfType::x.
        value: VsfType::x(Config::get_id()),
        updated: now,
        linked: false, // per-device by nature; never follows a fleet-global value
    }];
    // Only the hosting process knows the paths (it holds the fleet UDP socket and the router mapping); any other process publishes the id and leaves the paths the host wrote.
    let paths = crate::fgtw_direct::own_paths();
    if let Some(p) = &paths {
        for (key, addrs) in [(crate::fgtw_direct::SETTING_TCP, &p.tcp), (crate::fgtw_direct::SETTING_UDP, &p.udp)] {
            entries.push(DeviceSetting {
                key: key.to_owned(),
                value: crate::fgtw_direct::set_value(addrs),
                updated: now,
                linked: false,
            });
        }
    }
    match fs.device_settings.iter_mut().find(|d| d.device_pubkey == me) {
        Some(map) => {
            map.entries.retain(|e| e.key != SETTING_RUSTDESK_LAN_RETIRED);
            for entry in entries {
                match map.entries.iter_mut().find(|e| e.key == entry.key) {
                    Some(e) => *e = entry,
                    None => map.entries.push(entry),
                }
            }
            map.updated = now;
        }
        None => fs.device_settings.push(DeviceSettings {
            device_pubkey: me,
            updated: now,
            entries,
        }),
    }
    // Sign with the full bundle when this device has one: the worker holds a member's envelope to the fleet's floor, and once the floor is the basket a bare Ed25519 envelope is refused as below_floor (field 2026-11-08: no device's ID published, every tile offline).
    match signing_bundle().filter(|b| fgtw::pq::FleetSigner::keypair(*b).public == device_key.public) {
        Some(bundle) => fgtw::client::push_fstate(&t, &RdSealer, handle_proof, bundle, &key, &fs)?,
        None => fgtw::client::push_fstate(&t, &RdSealer, handle_proof, device_key, &key, &fs)?,
    }
    if paths.is_some() {
        *PUBLISHED_PATHS.lock().unwrap() = paths;
    }
    Ok(())
}

/// Have this process's direct paths moved since it last published them? `false` outside the hosting process, which publishes none.
fn paths_moved() -> bool {
    match crate::fgtw_direct::own_paths() {
        Some(now) => PUBLISHED_PATHS.lock().unwrap().as_ref() != Some(&now),
        None => false,
    }
}

/// Re-publish this device's RustDesk ID after it changed (e.g. the rendezvous server forced
/// a new one on UUID mismatch), so the fleet's chooser map tracks it. Off-thread — callers
/// sit in async/networking paths and publish_own_id blocks on HTTP. No-op when not enrolled.
pub fn republish_own_id() {
    // Publishing needs the fleet key, and the fleet key needs the session — a host alone has nothing to publish with.
    let Some((hp, seed)) = session_roots() else { return };
    std::thread::spawn(move || {
        let Ok(kp) = device_keypair() else { return };
        publish_own_id(&hp, &seed, &kp);
    });
}

/// This machine's own fleet-scoped name — the label every other fleet device shows for
/// us in its chooser (device_name_default over our pubkey + the identity seed). Pure
/// local derivation; `None` when not enrolled.
pub fn self_fleet_name() -> Option<String> {
    let (_, seed) = session_roots()?;
    let kp = device_keypair().ok()?;
    Some(fgtw::pair::device_name_default(&kp.public.to_bytes(), &seed))
}

/// Is this device's rustdesk relay pipe open right now? The seed answers with one bit.
/// `None` when the seed can't be reached — the caller shows "unknown" rather than guessing,
/// because calling a live device offline is worse than admitting we don't know.
pub fn pipe_alive(device_pubkey: &[u8; 32]) -> Option<bool> {
    let hex: String = device_pubkey.iter().map(|b| format!("{b:02x}")).collect();
    let url = format!(
        "{}/pipe-alive?dev={hex}&svc={}",
        fgtw_url(),
        fgtw::pipe::SVC_RUSTDESK
    );
    let client = crate::hbbs_http::create_http_client_with_url(&url);
    let resp = client
        .get(&url)
        .timeout(std::time::Duration::from_secs(AUTH_TIMEOUT_SECS))
        .send()
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    Some(resp.text().ok()?.trim() == "1")
}

/// One fleet device as the chooser renders it.
pub struct FleetDevice {
    pub pubkey: [u8; 32],
    /// Fleet-scoped two-word default name (`device_name_default`); the roster petname
    /// supersedes this once roster sync lands.
    pub name: String,
    /// The device's RustDesk ID for the rendezvous connect path; `None` until that device
    /// has published it (older build, or publish still pending).
    pub rustdesk_id: Option<String>,
    /// True for this machine's own entry (the chooser greys it out).
    pub is_self: bool,
    /// Pipe open right now? `None` = the seed didn't answer, so reachability is unknown.
    pub online: Option<bool>,
    /// Where the device said it can be reached directly (its published TCP and UDP address sets).
    pub paths: crate::fgtw_direct::PeerPaths,
    /// The best direct path that answered a probe, if any — what the tile colours by.
    pub direct_tier: Option<fgtw::traverse::gather::PathTier>,
}

/// Reverse-map a peer's RustDesk id to its fleet device pubkey, for the relay-pipe transport.
/// Blocking (folds the fleet + pulls the id map); the caller runs it off the async runtime.
/// `None` when we're not enrolled, the peer isn't in the fleet, or hasn't published an id yet.
pub fn device_for_rustdesk_id(id: &str) -> Option<[u8; 32]> {
    device_and_paths_for_rustdesk_id(id).map(|(pk, _)| pk)
}

/// Our own LAN v4, for the same-subnet judgment the tier classifier needs.
pub fn our_lan_v4() -> Option<std::net::Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?; // routing lookup only, sends nothing
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) => Some(ip),
        _ => None,
    }
}

/// Ping every way we know of reaching a device and report the BEST tier that answers.
///
/// Direct paths first (`fgtw_direct::probe_tier`: its published TCP and UDP addresses), then the relay as the floor: a device that answers nothing directly but whose pipe is open is reachable, just expensively. `None` means genuinely nothing answered — offline.
pub fn probe_best_tier(
    device: &[u8; 32],
    paths: &crate::fgtw_direct::PeerPaths,
) -> Option<fgtw::traverse::gather::PathTier> {
    use fgtw::traverse::gather::PathTier;
    if let Some(t) = crate::fgtw_direct::probe_tier(device, paths) {
        return Some(t);
    }
    match pipe_alive(device) {
        Some(true) => Some(PathTier::Relay),
        _ => None,
    }
}

/// The fleet device behind a RustDesk id, plus where it said it can be reached directly.
/// One roster pull serves both, so trying the direct paths costs no extra round trip.
pub fn device_and_paths_for_rustdesk_id(id: &str) -> Option<([u8; 32], crate::fgtw_direct::PeerPaths)> {
    // Ids and paths only: a connect has no use for every device's probe.
    fleet_roster_with(false)
        .ok()?
        .into_iter()
        .find(|d| !d.is_self && d.rustdesk_id.as_deref() == Some(id))
        .map(|d| (d.pubkey, d.paths))
}

/// What one device published in its own settings map.
#[derive(Default)]
struct Published {
    id: Option<String>,
    paths: crate::fgtw_direct::PeerPaths,
}

/// How long a roster read waits on fgtw.org for the fleet state before the remembered roster stands in.
const ROSTER_BUDGET: std::time::Duration = std::time::Duration::from_secs(1 << 3);

/// The fleet state from fgtw.org — the fleet key, then the sealed settings: every device's published RustDesk id and direct paths, and the names set in Photon's Fleet page.
fn read_fleet_state(hp: [u8; 32], seed: [u8; 32]) -> Result<(Vec<([u8; 32], Published)>, Vec<([u8; 32], String)>), String> {
    let t = RdTransport::auth();
    let key = recent_fleet_key(&t, &hp, &seed)?;
    let fs = fgtw::client::pull_fstate(&t, &RdSealer, &hp, &key)?.unwrap_or_default();
    // Names the user set in photon's Fleet page. Photon writes `fleet.name.<pkhex>` as a
    // fleet-LINKED setting, so the value lives in the fleet-global layer, not the authoring
    // device's own map. Same blob we already fetched for the ids — no extra round trip.
    let names = fs
        .global_settings
        .iter()
        .filter_map(|e| {
            let hex = e.key.strip_prefix(SETTING_NAME_PREFIX)?;
            let raw = decode_pubkey_hex(hex)?;
            match &e.value {
                VsfType::x(n) if !n.trim().is_empty() => Some((raw, n.trim().to_owned())),
                _ => None,
            }
        })
        .collect();
    let published = fs
        .device_settings
        .into_iter()
        .map(|d| {
            let mut p = Published::default();
            for e in d.entries {
                match (e.key.as_str(), &e.value) {
                    (SETTING_RUSTDESK_ID, VsfType::x(v)) => p.id = Some(v.clone()),
                    (crate::fgtw_direct::SETTING_TCP, v) => p.paths.tcp = crate::fgtw_direct::set_from_value(v).unwrap_or_default(),
                    (crate::fgtw_direct::SETTING_UDP, v) => p.paths.udp = crate::fgtw_direct::set_from_value(v).unwrap_or_default(),
                    _ => {}
                }
            }
            (d.device_pubkey, p)
        })
        .collect();
    Ok((published, names))
}

/// The chain as a DIALLING device reads it: [`recent_chain`], and when fgtw.org cannot be read, this fleet's cached chain of any age. The staleness bound in [`current_chain`] guards a host admitting guests; a guest finding a host and checking its signed id loses nothing to a chain older than an hour — membership changes rarely, and the host checks the guest against its own fresh chain regardless.
fn guest_chain(handle_proof: &[u8; 32]) -> Result<MembershipBlob, String> {
    recent_chain(handle_proof).or_else(|e| {
        let chain = ChainCache::load()
            .and_then(|c| c.chain())
            .filter(|c| c.genesis_handle_proof() == Some(*handle_proof))
            .ok_or_else(|| format!("{e}; and no cached chain for this fleet"))?;
        log::info!("fgtw: {e}; dialling against the cached chain");
        Ok(chain)
    })
}

/// The key the remembered roster is sealed under: derived from this device's own key, so only this device opens it, and with no network — unlike the fleet key, whose recovery needs fgtw.org.
fn roster_key() -> Option<[u8; 32]> {
    Some(blake3::derive_key("rustdesk 2026-12-14 remembered fleet roster", &device_keypair().ok()?.secret.to_bytes()))
}

/// The roster as a complete VSF document: one `device` section each — the device key, its RustDesk id, its TCP and UDP address sets.
fn roster_doc(published: &[([u8; 32], Published)]) -> Option<Vec<u8>> {
    let mut b = vsf::VsfBuilder::new().creation_time_oscillations(vsf::eagle_time_oscillations()).provenance_only();
    for (dk, p) in published {
        let mut fields = vec![("dk".to_string(), VsfType::ke(dk.to_vec()))];
        if let Some(id) = &p.id {
            fields.push(("id".to_string(), VsfType::x(id.clone())));
        }
        fields.push(("tcp".to_string(), crate::fgtw_direct::set_value(&p.paths.tcp)));
        fields.push(("udp".to_string(), crate::fgtw_direct::set_value(&p.paths.udp)));
        b = b.add_section("device", fields);
    }
    b.build().ok()
}

/// A roster document back to its devices; `None` unless it verifies.
fn roster_from_doc(doc: &[u8]) -> Option<Vec<([u8; 32], Published)>> {
    let (header, end) = vsf::verification::read_verified(doc, None).ok()?;
    let mut out = Vec::new();
    for s in header.sections(doc, end).ok()?.iter().filter(|s| s.name == "device") {
        let dk: [u8; 32] = match s.get_field("dk").and_then(|f| f.values.first()) {
            Some(VsfType::ke(b)) => b.as_slice().try_into().ok()?,
            _ => continue,
        };
        let id = match s.get_field("id").and_then(|f| f.values.first()) {
            Some(VsfType::x(v)) => Some(v.clone()),
            _ => None,
        };
        let set = |name: &str| s.get_field(name).and_then(|f| f.values.first()).and_then(crate::fgtw_direct::set_from_value).unwrap_or_default();
        out.push((dk, Published { id, paths: crate::fgtw_direct::PeerPaths { tcp: set("tcp"), udp: set("udp") } }));
    }
    Some(out)
}

/// Keep `published` as the remembered roster, sealed, in the chain cache. Written only when it changed: tile refreshes read the roster often.
fn remember_roster(published: &[([u8; 32], Published)]) {
    static LAST: Mutex<Option<[u8; 32]>> = Mutex::new(None);
    // Compared on the devices' contents, not the document: its creation stamp differs every build.
    let mut h = blake3::Hasher::new();
    for (dk, p) in published {
        h.update(dk);
        h.update(p.id.as_deref().unwrap_or("").as_bytes());
        for a in p.paths.tcp.iter().chain(p.paths.udp.iter()) {
            h.update(a.to_string().as_bytes());
        }
    }
    let digest = *h.finalize().as_bytes();
    if *LAST.lock().unwrap() == Some(digest) {
        return;
    }
    let (Some(doc), Some(key), Some(mut cache)) = (roster_doc(published), roster_key(), ChainCache::load()) else { return };
    match fgtw::client::FleetSealer::seal(&RdSealer, &doc, &key) {
        Ok(sealed) => {
            cache.roster = Some(sealed);
            match cache.save() {
                Ok(()) => *LAST.lock().unwrap() = Some(digest),
                Err(e) => log::warn!("fgtw: could not remember the fleet roster: {e}"),
            }
        }
        Err(e) => log::warn!("fgtw: could not seal the fleet roster: {e}"),
    }
}

/// The roster this device last read, when fgtw.org cannot be read now.
fn recalled_roster() -> Option<Vec<([u8; 32], Published)>> {
    let sealed = ChainCache::load()?.roster?;
    let doc = fgtw::client::FleetSealer::open(&RdSealer, &sealed, &roster_key()?).ok()?;
    roster_from_doc(&doc)
}

/// The current fleet as the chooser shows it, every device probed for its best path. See [`fleet_roster_with`].
pub fn fleet_roster() -> Result<Vec<FleetDevice>, String> {
    fleet_roster_with(true)
}

/// The current fleet: every member, its name, its published id and direct paths, and — when `probe` — whether its pipe is open and the best direct path that answers right now. A connect only needs the ids and paths; the tiles need the probes.
pub fn fleet_roster_with(probe: bool) -> Result<Vec<FleetDevice>, String> {
    let (hp, seed) = session_roots().ok_or("not logged in on this machine")?;
    // The fleet state (fleet key, then the sealed settings) is fetched beside the chain, and waited for at most ROSTER_BUDGET: on a network that mangles fgtw.org every request stalls for a minute before failing, and the remembered roster should stand in within seconds.
    let state = {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_fleet_state(hp, seed));
        });
        rx
    };
    let members = guest_chain(&hp)?.fold().map_err(|e| format!("fleet does not fold: {e:?}"))?;
    let me = device_keypair().map(|k| k.public.to_bytes()).ok();
    // The settings are best-effort: an unreachable slot or missing wrap degrades to names-only. A fleet is a handful of devices, so both lists are searched linearly.
    #[allow(clippy::type_complexity)]
    let (published, names): (Vec<([u8; 32], Published)>, Vec<([u8; 32], String)>) = state
    .recv_timeout(ROSTER_BUDGET)
    .unwrap_or_else(|_| Err(format!("fgtw.org did not answer within {} s", ROSTER_BUDGET.as_secs())))
    .map(|(published, names)| {
        remember_roster(&published);
        (published, names)
    })
    .unwrap_or_else(|e| match recalled_roster() {
        // fgtw.org is the last resort: the roster this device last read stands in, names falling back to the defaults.
        Some(published) => {
            log::info!("fgtw: fleet state unreadable ({e}); using the roster this device remembered");
            (published, Vec::new())
        }
        None => {
            log::warn!("fgtw: fleet id map unavailable ({e}) and none remembered; chooser degrades to names-only");
            (Vec::new(), Vec::new())
        }
    });
    // Every device is probed at once: each probe waits on the network, and one after another a fleet tab would take seconds per device to colour.
    let roster: Vec<FleetDevice> = std::thread::scope(|s| {
        let probes: Vec<_> = members
            .iter()
            .map(|m| {
                let p = published.iter().find(|(d, _)| d == m).map(|(_, p)| p);
                let paths = p.map(|p| p.paths.clone()).unwrap_or_default();
                let is_self = me == Some(*m);
                let probe = s.spawn(move || {
                    // Only probe peers: our own pipe's state is not interesting and would cost a round trip per refresh.
                    if is_self || !probe {
                        (None, None, paths)
                    } else {
                        let online = pipe_alive(m);
                        let tier = crate::fgtw_direct::probe_tier(m, &paths);
                        (online, tier, paths)
                    }
                });
                (m, p, is_self, probe)
            })
            .collect();
        probes
            .into_iter()
            .map(|(m, p, is_self, probe)| {
                let (online, direct_tier, paths) = probe.join().unwrap_or((None, None, Default::default()));
                FleetDevice {
                    pubkey: *m,
                    // The name the user set in photon wins; the deterministic two-word default is the fallback.
                    name: names
                        .iter()
                        .find(|(d, _)| d == m)
                        .map(|(_, n)| n.clone())
                        .unwrap_or_else(|| fgtw::pair::device_name_default(m, &seed)),
                    rustdesk_id: p.and_then(|p| p.id.clone()),
                    is_self,
                    online,
                    direct_tier,
                    paths,
                }
            })
            .collect()
    });
    *LAST_ROSTER.lock().unwrap() = roster
        .iter()
        .filter_map(|d| Some((d.rustdesk_id.clone()?, d.pubkey, d.paths.clone())))
        .collect();
    Ok(roster)
}

/// Each published id's device and paths from this process's last roster, so pinging one tile probes that device alone instead of rebuilding the whole fleet (seconds of fgtw.org round trips — the tile went red and stayed there because its repaint window closed first, field 2026-11-26).
static LAST_ROSTER: Mutex<Vec<(String, [u8; 32], crate::fgtw_direct::PeerPaths)>> = Mutex::new(Vec::new());

/// The device and paths behind a RustDesk id as the last roster had them, falling back to a fresh lookup when there is none yet.
pub fn device_and_paths_recent(id: &str) -> Option<([u8; 32], crate::fgtw_direct::PeerPaths)> {
    let hit = LAST_ROSTER.lock().unwrap().iter().find(|(i, _, _)| i == id).map(|(_, d, p)| (*d, p.clone()));
    hit.or_else(|| device_and_paths_for_rustdesk_id(id))
}

// ── handshake payload ──

/// Why an incoming fleet handshake was rejected. `Ok` authorizes the connection.
#[derive(Debug, PartialEq, Eq)]
pub enum FgtwVerdict {
    Ok,
    /// This host has no device key to verify with — the machine fingerprint is unavailable.
    NotEnrolled,
    BadPayload,
    BadSignature,
    /// The guest is not a current member of the fleet it named.
    NotMember,
    /// The guest named a fleet THIS host is not a member of. A host only ever accepts its own fleet.
    ForeignFleet,
    /// The guest is in the chain but could not prove the CURRENT epoch — it holds no wrap under the re-minted fleet key. Lock-out, or a departed device, or a fresh bind awaiting its sponsor's grow. Membership is not enough; the epoch is what lock-out removes.
    LockedOut,
    StaleCache,
}

impl FgtwVerdict {
    pub fn is_ok(&self) -> bool {
        matches!(self, FgtwVerdict::Ok)
    }
}

/// The bytes both sides sign/verify: domain-tagged, binding the FLEET, the client's fresh per-connection box public key, and the host's stable identity key. A relayed signature is useless (the MITM lacks the box secret), it cannot be replayed against a different host, and it cannot be replayed into a different fleet.
fn hs_digest(handle_proof: &[u8; 32], client_box_pk: &[u8; 32], host_sign_pk: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(HS_DOMAIN);
    h.update(handle_proof);
    h.update(client_box_pk);
    h.update(host_sign_pk);
    *h.finalize().as_bytes()
}

/// Encode a handshake payload: VSF `{hp, dk, eggs, ee?}` — the fleet, the guest's device key, its device egg list over [`hs_digest`], and (when it holds the current fleet key) its EPOCH egg list over the same digest under the fleet's epoch bundle. Separated from [`build_hs_payload`] so tests can drive it with chosen signers and masks.
fn encode_hs_payload(handle_proof: &[u8; 32], device_pubkey: &[u8; 32], eggs: &[Egg], epoch_eggs: Option<&[Egg]>) -> Option<Vec<u8>> {
    let mut section = vsf::VsfSection::new("fgtw_hs");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("dk", VsfType::ke(device_pubkey.to_vec()));
    section.add_field("eggs", VsfType::ge(pq::eggs_to_bytes(eggs)));
    if let Some(ee) = epoch_eggs {
        section.add_field("ee", VsfType::ge(pq::eggs_to_bytes(ee)));
    }
    vsf::VsfBuilder::new()
        .creation_time_oscillations(vsf::eagle_time_oscillations())
        .add_section_direct(section)
        .build()
        .ok()
}

/// Build the client's `PublicKey.fgtw` payload. `None` when nobody is logged in on this machine — a device without a session cannot act as a client, by construction: the fleet it would name lives only in the session.
///
/// Signs with every scheme the chain knows this device holds (its declared bundle, else Ed25519 alone). Emitting an egg the host has no key for would fail closed under the every-egg-must-verify rule, so the mask is read off the chain rather than assumed.
pub fn build_hs_payload(client_box_pk: &[u8; 32], host_sign_pk: &[u8; 32]) -> Option<Vec<u8>> {
    let (hp, seed) = session_roots()?;
    let kp = device_keypair().ok()?;
    let me = kp.public.to_bytes();
    let mask = recent_chain(&hp).ok().map(|c| c.declared_mask(&me)).unwrap_or(scheme::MASK_BASE);
    let digest = hs_digest(&hp, client_box_pk, host_sign_pk);
    let eggs = match signing_bundle() {
        Some(b) => b.eggs(&digest, mask),
        None => kp.eggs(&digest, mask),
    };
    // The epoch proof: only a device holding the CURRENT fleet key — one with a wrap under it, i.e. an unlocked member of this epoch — can derive the epoch bundle. A locked device cannot, sends no `ee`, and the host refuses it as LockedOut. Nothing else in the handshake can stand in for this.
    // Signed by the epoch bundle the fan-out header names (recover_epoch), which is what the host verifies against: across the lattice move a header may name either scheme.
    let epoch_eggs = recent_epoch_get(&hp)
        .map(|(_, s)| s)
        .or_else(|| {
            let (k, s) = recover_epoch(&RdTransport::auth(), &hp, &kp, &seed).ok().flatten()?;
            let s = std::sync::Arc::new(s);
            recent_epoch_put(&hp, k, s.clone());
            Some(s)
        })
        .map(|s| s.eggs(&digest, EPOCH_TIER));
    encode_hs_payload(&hp, &me, &eggs, epoch_eggs.as_deref())
}

/// `(handle_proof, device_pubkey, eggs, epoch_eggs)` from a payload, or `None` if it is not a well-formed handshake. `epoch_eggs` is `None` when the guest sent none — which the host treats as "cannot prove the current epoch".
fn parse_hs_payload(payload: &[u8]) -> Option<([u8; 32], [u8; 32], Vec<Egg>, Option<Vec<Egg>>)> {
    let (_, header_end) = vsf::verification::read_verified(payload, None).ok()?;
    let mut ptr = header_end;
    // Near-form sections are anonymous on the wire (the name lives in the header TOC and comes back empty here), so we gate on field presence, not section.name. The verified read above already rejects tampered/foreign bytes; the eggs are the real authenticity check.
    let section = vsf::VsfSection::parse(payload, &mut ptr).ok()?;
    let take32 = |name: &str| -> Option<[u8; 32]> {
        match section.get_field(name).and_then(|f| f.values.first()) {
            Some(VsfType::hP(b)) | Some(VsfType::ke(b)) if b.len() == 32 => {
                let mut a = [0u8; 32];
                a.copy_from_slice(b);
                Some(a)
            }
            _ => None,
        }
    };
    let hp = take32("hp")?;
    let dk = take32("dk")?;
    let eggs = match section.get_field("eggs").and_then(|f| f.values.first()) {
        Some(VsfType::ge(b)) => pq::eggs_from_bytes(b).ok()?,
        _ => return None,
    };
    let epoch_eggs = match section.get_field("ee").and_then(|f| f.values.first()) {
        Some(VsfType::ge(b)) => Some(pq::eggs_from_bytes(b).ok()?),
        _ => None,
    };
    Some((hp, dk, eggs, epoch_eggs))
}

/// Host side, STATELESS: verify an incoming `PublicKey.fgtw` payload holding nothing but our own device key.
///
/// The guest names the fleet. We fetch that fleet's chain (cache within bound when offline), require that WE are a current member of it — a host only ever accepts its own fleet — then that the guest is, then verify the guest's eggs against the bundle the chain records for it, at the fleet's scheme floor. Returns the verified device pubkey.
///
/// Then the EPOCH: lock-out is a fan-out fact (no wrap under the re-minted key), not a chain fact, so chain membership alone would accept a locked device. The guest must also sign the digest under the fleet's epoch bundle — derivable only from the current fleet key — and the host verifies that against the epoch public bundle in the fan-out header, whose provenance it checks from public data (`fetch_fanout_verified`). A guest that cannot is `LockedOut`.
pub fn verify_hs_payload(
    payload: &[u8],
    client_box_pk: &[u8; 32],
    our_sign_pk: &[u8; 32],
) -> Result<[u8; 32], FgtwVerdict> {
    let me = device_keypair().map_err(|_| FgtwVerdict::NotEnrolled)?.public.to_bytes();
    let (hp, device_pk, eggs, epoch_eggs) = parse_hs_payload(payload).ok_or(FgtwVerdict::BadPayload)?;
    let chain = current_chain(&hp).map_err(|e| {
        log::warn!("fgtw membership check failed: {e}");
        FgtwVerdict::StaleCache
    })?;
    let (members, floor) = chain.fold_full().map_err(|_| FgtwVerdict::StaleCache)?;
    if !members.contains(&me) {
        return Err(FgtwVerdict::ForeignFleet);
    }
    if !members.contains(&device_pk) {
        return Err(FgtwVerdict::NotMember);
    }
    // The chain's own lock-out, beside the epoch proof below: a device the fleet has written off on the chain is refused even if it somehow holds a wrap under the current key. Public data, no secret needed — exactly what a stateless host can check.
    if chain.locked_out().map_err(|_| FgtwVerdict::StaleCache)?.contains(&device_pk) {
        return Err(FgtwVerdict::LockedOut);
    }
    let bundle = chain.declared_bundle(&device_pk).unwrap_or_else(|| KeyBundle::ed25519_only(&device_pk));
    let digest = hs_digest(&hp, client_box_pk, our_sign_pk);
    if !pq::verify_eggs(&eggs, &bundle, &digest, floor) {
        return Err(FgtwVerdict::BadSignature);
    }
    // Identity proved; now the epoch.
    let Some(ee) = epoch_eggs else { return Err(FgtwVerdict::LockedOut) };
    let fanout = current_fanout(&hp, &members).map_err(|e| {
        log::warn!("fgtw epoch check unavailable: {e}");
        FgtwVerdict::StaleCache
    })?;
    if !pq::verify_eggs(&ee, &fanout.epoch_pub, &digest, EPOCH_TIER) {
        return Err(FgtwVerdict::LockedOut);
    }
    Ok(device_pk)
}

/// Client side: is `signed_id` (the host's `SignedId.id` bytes) signed by a device in OUR fleet? Tries each member pubkey as the verifying key over the `IdPk` bytes. Returns `(rustdesk_id, host_box_pk, host_device_sign_pk)` on the first hit — the third element is the host's identity key (rustdesk sign key == fleet device key, `seed_rustdesk_identity`), which the fleet handshake binds the client's box key to. `None` when nobody is logged in or the host isn't a fleet member.
pub fn verify_host_signed_id(signed_id: &[u8]) -> Option<(String, [u8; 32], [u8; 32])> {
    use hbb_common::sodiumoxide::crypto::sign;
    let (hp, _) = session_roots()?;
    let members = guest_chain(&hp).ok()?.fold().ok()?;
    for m in &members {
        // Reuse rustdesk's own IdPk decode (verify sig + parse) — same path secure_connection uses.
        if let Ok((id, box_pk)) = crate::common::decode_id_pk(signed_id, &sign::PublicKey(*m)) {
            return Some((id, box_pk, *m));
        }
    }
    None
}

// ── session adoption (the passless path) ──

/// Act on this machine's login: read the tohu session (set by whichever app the user attested in — e.g. Photon) and prove membership with the FLEET KEY — if this device's key opens a wrap in the fleet's fan-out, the machine is a current member; no handle typed, no ceremony. Caches the fleet's PUBLIC chain (so this host can verify guests offline), seeds the RustDesk identity from the device key, publishes our RustDesk ID to the fleet's chooser map, and declares our key bundle to the chain.
///
/// Persists no root. Every later use reads the session again; when the session is gone this device stops being a client and keeps being a host.
///
/// `Err` means "couldn't adopt right now", not "unauthorized": no session, no wrap yet (freshly-bound device awaiting its sponsor's confirm rotation), or the fleet server unreachable.
pub fn adopt_session() -> Result<String, String> {
    let (hp, seed) = session_roots().ok_or("no session on this machine — log in (e.g. Photon), or run --fgtw-enroll <handle>")?;
    let device_key = device_keypair().map_err(|e| e.to_string())?;
    let t = RdTransport::enroll();
    // The fleet-key gate: only current members hold a wrap in the fan-out.
    recover_epoch(&t, &hp, &device_key, &seed)?.ok_or("this device has no fleet-key wrap yet (not a member, or awaiting sponsor rotation)")?;
    let chain = current_chain(&hp)?;
    let members = chain.fold().map_err(|e| format!("fleet does not fold: {e:?}"))?;
    seed_rustdesk_identity(&device_key);
    publish_own_id(&hp, &seed, &device_key);
    declare_own_bundle(&hp);
    Ok(format!("Adopted session: fleet member on this machine ({} member(s)).", members.len()))
}

/// Publish this device's key bundle to the chain, off-thread — what lifts this device to three eggs, and, when the last member does it, lifts the fleet's floor. Idempotent; no-op for a device with nothing beyond Ed25519.
fn declare_own_bundle(handle_proof: &[u8; 32]) {
    let Some(signer) = signing_bundle() else { return };
    let hp = *handle_proof;
    // THE LATTICE MOVE: once the switch is thrown this device declares its Spirix bundle, signed by that bundle itself, as Photon does; with the switch off the signer declares whichever bundle the chain's word gives it, which the chain already holds.
    let moving = signer.moving();
    std::thread::spawn(move || {
        let declared = match &moving {
            Some(spirix) => fgtw::client::declare_device(&RdTransport::enroll(), spirix, &hp),
            None => fgtw::client::declare_device(&RdTransport::enroll(), signer, &hp),
        };
        match declared {
            Ok(()) => log::info!("fgtw: key bundle declared (or already on the chain)"),
            Err(e) => log::warn!("fgtw: key-bundle declare failed (will retry next start): {e}"),
        }
    });
}

/// Background fleet bootstrap and upkeep for the hosting process, off-thread, never blocks.
///
/// Adopts the session (idempotent — re-publishes our id every start because the id is what the My Fleet chooser connects by, and re-declares our bundle), and KEEPS TRYING until it can: at boot RustDesk starts before the login it adopts exists (field 2026-11-25: adoption at 12:23:10, Photon's session at 12:24, and a one-shot attempt left the host unpublished until its next restart). Meanwhile the machine hosts only.
/// Then keeps the published paths true: a laptop changes networks, IPv6 privacy addresses rotate, a router mapping comes and goes.
pub fn try_adopt_session() {
    scrub_legacy_state();
    std::thread::spawn(|| {
        // No session is a cheap local read, so it is looked for often; a session that fails to adopt (no wrap yet, the fleet server unreachable) costs round trips, so those retries back off.
        let look = std::time::Duration::from_secs(1 << 3);
        let mut backoff = std::time::Duration::from_secs(1 << 4);
        let backoff_max = std::time::Duration::from_secs(1 << 9);
        let mut said = false;
        loop {
            if session_roots().is_none() {
                if !said {
                    log::info!("fgtw: no session on this machine yet (hosting only) — adopting it once one appears");
                    said = true;
                }
                std::thread::sleep(look);
                continue;
            }
            match adopt_session() {
                Ok(msg) => {
                    log::info!("fgtw: {msg}");
                    break;
                }
                Err(e) => {
                    log::info!("fgtw: session adoption not available yet (hosting only), retrying in {}s: {e}", backoff.as_secs());
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(backoff_max);
                }
            }
        }
        let every = std::time::Duration::from_secs(1 << 7);
        loop {
            std::thread::sleep(every);
            if paths_moved() {
                log::info!("fgtw: this device's direct paths moved — republishing");
                republish_own_id();
            }
        }
    });
}

// ── enrollment (CLI) ──

/// Enroll this machine into the fleet for `handle_input`. Creates the fleet genesis if none
/// exists; otherwise, if this device isn't a member yet, runs the pair-words flow and waits
/// for an already-enrolled device (e.g. Photon) to approve. Persists the verified member set
/// on success. Blocking + prints progress — it's a CLI command.
pub fn enroll(handle_input: &str) -> Result<String, String> {
    // Handles are byte-precise now (fgtw deleted the fold/canonical step) — use the input as-is.
    let handle = handle_input.to_string();
    println!("Deriving identity for \"{handle}\" (memory-hard, ~1s)...");
    let identity_seed = *ihi::handle_to_hash(&handle).as_bytes();
    let handle_proof = *ihi::handle_to_proof(&handle).as_bytes();
    // On success this bootstrap IS the machine's login: park the derived roots in the tohu
    // session registers so every other app (and future rustdesk runs) adopts them instead of
    // re-prompting for the handle. The string itself is dropped here, never stored.
    let session_regs = tohu::SessionIdentity {
        identity_seed,
        vault_seed: tohu::handle_seed(&handle),
        handle_proof,
    };
    let park_session = move || {
        if let Err(e) = tohu::set_session(&session_regs) {
            log::warn!("fgtw: couldn't park session registers: {e}");
        }
    };
    let device_key = device_keypair().map_err(|e| e.to_string())?;
    let me = device_key.public.to_bytes();
    let t = RdTransport::enroll();

    // ensure_member publishes a genesis then re-fetches to adjudicate; the fleet server's
    // storage is read-after-write eventually consistent, so a fresh genesis can miss its own
    // immediate re-fetch. Retry a few times — a later fetch sees the persisted chain.
    let mut last_err = String::new();
    let mut established = false;
    for attempt in 0..4 {
        let member = match signing_bundle().filter(|b| fgtw::pq::FleetSigner::keypair(*b).public == device_key.public) {
            Some(b) => fgtw::client::ensure_member(&t, b, &handle_proof, &identity_seed),
            None => fgtw::client::ensure_member(&t, &device_key, &handle_proof, &identity_seed),
        };
        match member {
            Ok(()) => {
                established = true;
                break;
            }
            // Not a member and a fleet already exists → must be added from an existing device.
            Err(e) if e.contains("enroll it from an existing device") => {
                park_session();
                return pair_flow(&t, &device_key, &handle_proof, &identity_seed);
            }
            Err(e) => {
                last_err = e;
                if attempt < 3 {
                    println!("  establishing fleet... (retry {})", attempt + 1);
                    std::thread::sleep(std::time::Duration::from_secs(2));
                }
            }
        }
    }
    if !established {
        return Err(last_err);
    }
    // The session must be parked BEFORE anything that reads roots, since nothing else holds them now.
    park_session();
    let members = current_chain(&handle_proof)?.fold().map_err(|e| format!("fleet does not fold: {e:?}"))?;
    seed_rustdesk_identity(&device_key);
    publish_own_id(&handle_proof, &identity_seed, &device_key);
    declare_own_bundle(&handle_proof);
    Ok(format!(
        "Enrolled. This device ({:02x?}…) is one of {} fleet member(s).",
        &me[..4],
        members.len()
    ))
}

/// Make RustDesk's identity keypair BE the fleet device key, so the host signs its `SignedId`
/// with the fleet key and fleet peers verify it against the membership fold. sodiumoxide's
/// Ed25519 secret key is the 64-byte `seed || public`; ed25519-dalek's `to_bytes()` is the
/// 32-byte seed — same algorithm, so a signature made by one verifies with the other.
fn seed_rustdesk_identity(device_key: &Keypair) {
    let seed = device_key.secret.to_bytes();
    let pk = device_key.public.to_bytes();
    let mut sk = Vec::with_capacity(64);
    sk.extend_from_slice(&seed);
    sk.extend_from_slice(&pk);
    Config::set_key_pair((sk, pk.to_vec()));
}

fn pair_flow(
    t: &RdTransport,
    device_key: &Keypair,
    handle_proof: &[u8; 32],
    identity_seed: &[u8; 32],
) -> Result<String, String> {
    let me = device_key.public.to_bytes();
    // Post the binding request: consent with every scheme we hold plus our bundle (a promoted fleet refuses a bare Ed25519 join), co-signed by the identity key (the registry write gate). No NFC secret from a CLI enroll — all-zero = none offered.
    match signing_bundle() {
        Some(b) => fgtw::client::bindreq_put(t, b, identity_seed, handle_proof, &[0u8; 32])?,
        None => fgtw::client::bindreq_put(t, device_key, identity_seed, handle_proof, &[0u8; 32])?,
    };
    println!("\nThis device isn't in the fleet yet. On an already-enrolled device (e.g. Photon),");
    println!("approve pairing for these words:\n");
    println!("    {}\n", fgtw::pair::masked_device_words(&me, identity_seed));
    println!("Waiting up to 5 minutes for approval...");
    // The approving device runs bind_device, which folds our pubkey into the chain; we detect
    // completion by our pubkey appearing in the current member set. The request stamp lapses
    // at 5 min, so re-post at ~3.5 min in case the human is slow to pick up the other device.
    for i in 0..150 {
        std::thread::sleep(std::time::Duration::from_secs(2));
        if i == 105 {
            let _ = match signing_bundle() {
                Some(b) => fgtw::client::bindreq_put(t, b, identity_seed, handle_proof, &[0u8; 32]),
                None => fgtw::client::bindreq_put(t, device_key, identity_seed, handle_proof, &[0u8; 32]),
            };
        }
        let (members, tip) = match fgtw::client::current_members_with_ts(t, handle_proof) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if members.contains(&me) {
            // Best-effort: clear our own request now that we're bound (else the stamp lapses).
            let _ = match signing_bundle().filter(|b| fgtw::pq::FleetSigner::keypair(*b).public == device_key.public) {
                Some(b) => fgtw::client::bindreq_withdraw(t, b, handle_proof),
                None => fgtw::client::bindreq_withdraw(t, device_key, handle_proof),
            };
            let _ = tip;
            // Refresh the public chain cache now that we are in it.
            let _ = current_chain(handle_proof);
            seed_rustdesk_identity(device_key);
            publish_own_id(handle_proof, identity_seed, device_key);
            declare_own_bundle(handle_proof);
            return Ok(format!(
                "Paired. This device ({:02x?}…) is now one of {} fleet member(s).",
                &me[..4],
                members.len()
            ));
        }
    }
    Err("timed out waiting for approval".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kp(seed: u8) -> Keypair {
        Keypair::from_seed(&[seed; 32])
    }

    #[test]
    fn payload_round_trips_and_verifies_binding() {
        let dev = kp(7);
        let hp = [0xAB; 32];
        let box_pk = [3u8; 32];
        let host_pk = [9u8; 32];
        let eggs = dev.eggs(&hs_digest(&hp, &box_pk, &host_pk), scheme::MASK_BASE);
        let payload = encode_hs_payload(&hp, &dev.public.to_bytes(), &eggs, None).unwrap();
        let (parsed_hp, parsed_dk, parsed_eggs, parsed_ee) = parse_hs_payload(&payload).unwrap();
        assert_eq!(parsed_hp, hp);
        assert_eq!(parsed_dk, dev.public.to_bytes());
        assert_eq!(parsed_eggs, eggs);
        assert!(parsed_ee.is_none(), "no fleet key ⇒ no epoch proof on the wire");

        let bundle = KeyBundle::ed25519_only(&parsed_dk);
        // Right binding verifies.
        assert!(pq::verify_eggs(&parsed_eggs, &bundle, &hs_digest(&hp, &box_pk, &host_pk), scheme::MASK_BASE));
        // Wrong box key does not — the signature is channel-bound.
        assert!(!pq::verify_eggs(&parsed_eggs, &bundle, &hs_digest(&hp, &[4u8; 32], &host_pk), scheme::MASK_BASE));
        // Wrong fleet does not — it is fleet-bound too.
        assert!(!pq::verify_eggs(&parsed_eggs, &bundle, &hs_digest(&[0xCD; 32], &box_pk, &host_pk), scheme::MASK_BASE));
    }

    /// Three-egg handshake against a real chain: the host verifies the guest's Falcon and SPHINCS+ eggs against the bundle the CHAIN holds for it, and a short handshake fails once the fleet's floor has risen.
    #[test]
    /// LIVE: the handshake this machine would send, verified the way a host verifies it — against the REAL chain and fan-out fetched from fgtw.org, with a stand-in host key. Every host check reads public data plus the guest's own key, so a refusal caused by the data (a stale fan-out, a bundle the chain disagrees with, an epoch proof that cannot be minted) reproduces here, on the guest, with the verdict named. Needs an attested Photon session on this machine. `cargo test live_hs -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_hs_roundtrip_names_the_verdict() {
        let host = Keypair::from_seed(&[0x51u8; 32]);
        let host_pk = host.public.to_bytes();
        let box_pk = [7u8; 32];
        let payload = build_hs_payload(&box_pk, &host_pk).expect("no session roots — attest in Photon first");
        let (hp, me, eggs, ee) = parse_hs_payload(&payload).expect("our own payload parses");
        println!("payload: {} bytes, {} egg(s) {:?}, epoch eggs: {}", payload.len(), eggs.len(), eggs.iter().map(|e| e.scheme).collect::<Vec<_>>(), ee.as_ref().map(|e| e.len().to_string()).unwrap_or("NONE".into()));
        let chain = current_chain(&hp).expect("chain");
        let (members, floor) = chain.fold_full().expect("fold");
        println!("chain: {} member(s), floor {:#b}, locked {:?}, my declared mask {:#b}", members.len(), floor, chain.locked_out().map(|l| l.len()), chain.declared_mask(&me));
        let locked = chain.locked_out().unwrap_or_default();
        for m in &members {
            println!("  member {}: declared {:#b}{}{}", hex::encode(&m[..4]), chain.declared_mask(m), if *m == me { " (me)" } else { "" }, if locked.contains(m) { " LOCKED" } else { "" });
        }
        match current_fanout(&hp, &members) {
            Ok(f) => println!("fan-out: revision {}, epoch bundle mask {:#b}, {} wrap(s)", f.revision, f.epoch_pub.mask(), f.wraps.len()),
            Err(e) => println!("fan-out: UNAVAILABLE — {e}"),
        }
        // What the host does, minus the one thing it checks that we cannot stand in for: that the HOST itself is a member (it is, on both machines).
        match verify_hs_payload(&payload, &box_pk, &host_pk) {
            Ok(pk) => println!("VERDICT: Ok ({})", hex::encode(&pk[..4])),
            Err(v) => println!("VERDICT: {v:?}"),
        }
    }

    /// The device root follows the chain: whichever candidate key the fold lists is this device; mid-move (both) and unknown (neither, or no chain) take the papers, Photon's own priority.
    #[test]
    fn device_root_follows_the_chain() {
        let (papers, legacy, other) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        assert!(root_is_papers(Some(&[papers, other]), &papers, &legacy), "moved: the chain lists the papers");
        assert!(!root_is_papers(Some(&[legacy, other]), &papers, &legacy), "not yet moved: the chain lists the machine identity");
        assert!(root_is_papers(Some(&[legacy, papers]), &papers, &legacy), "mid-move: both listed, the papers win");
        assert!(root_is_papers(Some(&[other]), &papers, &legacy), "neither listed: Photon's priority");
        assert!(root_is_papers(None, &papers, &legacy), "no chain: Photon's priority");
    }

    fn three_egg_handshake_verifies_against_the_declared_bundle() {
        let host = SigningBundle::derive(b"host-machine");
        let guest = SigningBundle::derive(b"guest-machine");
        let hp = [0xAB; 32];
        let seed = [0x11; 32];
        let mut chain = MembershipBlob::genesis(&host, hp, &seed, 100);
        let gpk = guest.keypair().public.to_bytes();
        let msg = fgtw::fleet::bindreq_signing_bytes(&hp, &gpk, 190);
        chain.add_declared(&host, gpk, 200, 190, guest.eggs(&msg, scheme::MASK_ALL), guest.public());
        chain.declare(&host, 300);
        let (members, floor) = chain.fold_full().unwrap();
        assert_eq!(floor, scheme::MASK_ALL);
        assert!(members.contains(&gpk));

        let box_pk = [3u8; 32];
        let host_pk = host.keypair().public.to_bytes();
        let digest = hs_digest(&hp, &box_pk, &host_pk);
        let bundle = chain.declared_bundle(&gpk).unwrap();

        // Full eggs: verifies at the floor. The epoch half rides beside them, signed under the bundle only a current-key holder can derive.
        let fleet_key = [0x77u8; 32];
        let epoch = pq::epoch_bundle(&fleet_key);
        let full = guest.eggs(&digest, chain.declared_mask(&gpk));
        let ee = epoch.eggs(&digest, EPOCH_TIER);
        let (_, dk, eggs, parsed_ee) = parse_hs_payload(&encode_hs_payload(&hp, &gpk, &full, Some(&ee)).unwrap()).unwrap();
        assert!(pq::verify_eggs(&eggs, &bundle, &digest, floor));
        assert_eq!(dk, gpk);
        // The epoch proof verifies against the header's public bundle — and only under THIS epoch's key. A device holding the previous epoch's key (locked out at the re-mint) produces eggs that fail.
        let header_pub = epoch.public();
        assert!(pq::verify_eggs(&parsed_ee.unwrap(), &header_pub, &digest, EPOCH_TIER));
        let stale = pq::epoch_bundle(&[0x66u8; 32]).eggs(&digest, EPOCH_TIER);
        assert!(!pq::verify_eggs(&stale, &header_pub, &digest, EPOCH_TIER), "a previous epoch's key proves nothing");
        // Ed25519 alone: short of the floor, refused — the payload cannot be stripped down.
        let short = guest.keypair().eggs(&digest, scheme::MASK_BASE);
        assert!(!pq::verify_eggs(&short, &bundle, &digest, floor));
        // A tampered Falcon egg is rejected.
        let mut bad = full.clone();
        bad.iter_mut().find(|e| e.scheme == scheme::FALCON512).unwrap().sig[5] ^= 1;
        assert!(!pq::verify_eggs(&bad, &bundle, &digest, floor));
    }

    /// The lattice move, before its switch is thrown: the device signer answers a mask naming the Spirix scheme with its Spirix key and any other with the key it derives, the root service's handover carries both, and an epoch proof is signed with whichever bundle the fan-out header names.
    #[test]
    fn a_live_signer_signs_with_the_key_the_mask_names() {
        let held = SigningBundle::derive(b"live-machine");
        let spirix = held.on_spirix().expect("a derived bundle holds its successor's seed");
        let live = DeviceSigner::of(held.clone());
        let msg = [0x5Au8; 32];
        for b in [held.public(), spirix.public()] {
            assert!(pq::verify_eggs(&live.eggs(&msg, b.mask()), &b, &msg, b.mask()), "the egg comes from the key the mask names");
        }
        assert!(!pq::verify_eggs(&live.eggs(&msg, held.public().mask()), &spirix.public(), &msg, spirix.public().mask()), "a Falcon egg never passes for the Spirix key");

        #[cfg(target_os = "linux")]
        {
            let (h, s) = live.to_sealable_bytes();
            let handed = DeviceSigner { held: SigningBundle::from_sealable_bytes(&h).unwrap(), successor: Some(SigningBundle::from_sealable_bytes(&s).unwrap()) };
            assert!(pq::verify_eggs(&handed.eggs(&msg, spirix.public().mask()), &spirix.public(), &msg, spirix.public().mask()), "a session server handed both bundles can follow the move");
        }

        let fleet_key = [0x77u8; 32];
        for moved in [false, true] {
            let header = pq::epoch_bundle_on(&fleet_key, moved).public();
            let epoch = pq::epoch_bundle_named(&fleet_key, &header).expect("the fleet key derives the header's bundle");
            assert!(pq::verify_eggs(&epoch.eggs(&msg, EPOCH_TIER), &header, &msg, EPOCH_TIER));
        }
    }

    #[test]
    fn sodiumoxide_and_dalek_sign_interop() {
        // Load-bearing: the host signs its SignedId with sodiumoxide using the seed||pk secret
        // key we seed from the fgtw device key; fleet peers verify with ed25519-dalek against
        // the fold. If these two libs disagreed on Ed25519, fleet auth would silently never work.
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        use hbb_common::sodiumoxide::crypto::sign;

        let dev = kp(42);
        let seed = dev.secret.to_bytes();
        let pk = dev.public.to_bytes();
        let mut sk64 = [0u8; 64];
        sk64[..32].copy_from_slice(&seed);
        sk64[32..].copy_from_slice(&pk);
        let so_sk = sign::SecretKey(sk64);
        let so_pk = sign::PublicKey(pk);

        let msg = b"fleet identity attestation";
        // sodiumoxide signs -> dalek verifies
        let so_sig = sign::sign_detached(msg, &so_sk);
        let vk = VerifyingKey::from_bytes(&pk).unwrap();
        let dalek_sig = Signature::from_bytes(&so_sig.to_bytes());
        assert!(vk.verify(msg, &dalek_sig).is_ok(), "dalek must accept sodiumoxide's signature");

        // dalek signs -> sodiumoxide verifies
        let d_sig = dev.sign(msg);
        let so_sig2 = sign::Signature::new(d_sig.to_bytes());
        assert!(sign::verify_detached(&so_sig2, msg, &so_pk), "sodiumoxide must accept dalek's signature");
    }

    #[test]
    fn garbage_payload_is_bad_not_panic() {
        assert!(parse_hs_payload(&[]).is_none());
        assert!(parse_hs_payload(&[0u8; 8]).is_none());
        assert!(parse_hs_payload(b"not vsf at all").is_none());
    }

    #[test]
    fn sealer_round_trips_and_rejects_wrong_key() {
        use fgtw::client::FleetSealer;
        let key = [7u8; 32];
        let sealed = RdSealer.seal(b"fleet state bytes", &key).unwrap();
        // kete wire form: XChaCha20-Poly1305, 24-byte nonce ‖ ct(+16 tag). The old comment said 12 and the assert agreed with the comment rather than the code — this test had been failing since the sealer went XChaCha.
        assert_eq!(sealed.len(), 24 + 17 + 16);
        assert_eq!(RdSealer.open(&sealed, &key).unwrap(), b"fleet state bytes");
        assert!(RdSealer.open(&sealed, &[8u8; 32]).is_err());
        assert!(RdSealer.open(&sealed[..20], &key).is_err());
    }

    #[test]
    fn chain_cache_round_trips_and_holds_no_root() {
        let a = kp(1);
        let chain = MembershipBlob::genesis(&a, [5u8; 32], &[6u8; 32], 100);
        let c = ChainCache { blob: chain.to_vsf_bytes().unwrap(), fanout_doc: None, fetched_at: 99, roster: None };
        let back = ChainCache::from_bytes(&c.to_bytes().unwrap()).unwrap();
        assert_eq!(back.blob, c.blob);
        assert_eq!(back.fetched_at, 99);
        assert_eq!(back.chain().unwrap().fold().unwrap(), vec![a.public.to_bytes()]);
        // The identity seed is nowhere in the cache — only what the public chain already carries.
        assert!(!c.to_bytes().unwrap().windows(32).any(|w| w == [6u8; 32]));
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::bounded;
    use std::time::{Duration, Instant};

    /// A quick answer comes back; a slow one is given up on at the budget, not waited out.
    #[test]
    fn bounded_returns_quick_answers_and_gives_up_on_slow_ones() {
        assert_eq!(bounded(Duration::from_secs(1), || 7), Some(7));
        let t = Instant::now();
        let slow = bounded(Duration::from_millis(1 << 7), || {
            std::thread::sleep(Duration::from_secs(1 << 2));
            7
        });
        assert_eq!(slow, None);
        assert!(t.elapsed() < Duration::from_secs(1), "waited {:?}", t.elapsed());
    }
}

#[cfg(test)]
mod roster_memory_tests {
    use super::{roster_doc, roster_from_doc, Published, RdSealer};
    use fgtw::client::FleetSealer;

    /// A roster survives the document and the seal whole — ids, both address sets — and a wrong key opens nothing.
    #[test]
    fn a_remembered_roster_round_trips_sealed() {
        let paths = crate::fgtw_direct::PeerPaths {
            tcp: vec!["192.168.1.100:21118".parse().unwrap()],
            udp: vec!["97.46.103.153:21118".parse().unwrap(), "[2600:100f::1]:21118".parse().unwrap()],
        };
        let roster = vec![
            ([1u8; 32], Published { id: Some("1825817194".to_string()), paths: paths.clone() }),
            ([2u8; 32], Published { id: None, paths: Default::default() }),
        ];
        let doc = roster_doc(&roster).expect("encodes");
        let sealed = RdSealer.seal(&doc, &[7u8; 32]).unwrap();
        assert!(RdSealer.open(&sealed, &[8u8; 32]).is_err(), "another device's key opens nothing");
        let back = roster_from_doc(&RdSealer.open(&sealed, &[7u8; 32]).unwrap()).expect("decodes");
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].0, [1u8; 32]);
        assert_eq!(back[0].1.id.as_deref(), Some("1825817194"));
        assert_eq!(back[0].1.paths, paths);
        assert_eq!(back[1].1.id, None);
    }
}
