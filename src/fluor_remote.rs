//! Passless remote viewer on fluor — a third `InvokeUiSession` backend beside sciter and
//! flutter, used for fleet peers. fluor is a pure-Rust CPU compositor that works in TRUE
//! device pixels on every platform, so the sciter-on-retina scaling/coordinate mess (the
//! x=0 mouse, the 2x magnification) is designed out: the frame is blitted 1:1 and the cursor
//! maps by identity.
//!
//! RustDesk's Rust session machinery is reused untouched — we construct a `Session`, spawn
//! its `io_loop`, and this module only implements the UI trait (receive decoded frames,
//! render, and translate input back into `send_mouse`/`send_key`).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fluor::canvas::Canvas;
use fluor::event::{
    ElementState, Event as FEvent, Key, ModifiersState, MouseButton, MouseScrollDelta, NamedKey,
};
use fluor::host::app::{run_app, Context, FluorApp};
use fluor::host::{EventResponse, MenuItem, WakeSender};
use fluor::paint::draw_image;
use fluor::pixel::Blend;
use fluor::text::TextStyle;
use fluor::{BlendMode, Coord};

use hbb_common::config::keys;
use hbb_common::{log, message_proto::*, rendezvous_proto::ConnType};
use scrap::ImageFormat;

use crate::ui_session_interface::{io_loop, InvokeUiSession, Session};

/// Cross-thread wake payload: the io_loop thread nudges the fluor UI thread.
#[derive(Clone, Copy)]
pub enum Wake {
    Frame,
    /// The link clock: a few times a second, so a host that has gone quiet is noticed even though nothing arrives to say so.
    Tick,
}

/// How long the host may be silent before the picture goes grey. It sends a latency probe every second (`TEST_DELAY_TIMEOUT` on the host), so four missed beats is a link in trouble, not a still desktop.
const STALL: Duration = Duration::from_secs(1 << 2);
/// How long the host may be silent before we stop waiting and reconnect. The core's own dead-connection check waits thirty seconds; sixteen missed beats is dead enough.
const RECONNECT_QUIET: Duration = Duration::from_secs(1 << 4);
/// The longest wait between reconnect attempts: 1, 2, 4 … seconds, then this.
const RECONNECT_MAX_SHIFT: u32 = 5;

/// The connection error the core last reported, and whether it judged it worth retrying (`check_if_retry`: a timeout or a reset is; a refusal or "not allowed" is not).
struct Lost {
    reason: String,
    retry: bool,
}

/// A decoded frame already converted to fluor's α+darkness packing, plus its dimensions.
#[derive(Default)]
struct FrameBuf {
    pixels: Vec<u32>,
    w: usize,
    h: usize,
    /// Bumped on every new frame so the renderer knows there's something fresh.
    gen: u64,
}

/// How much bigger than the host's own pixels to paint its cursor shape. Retina viewers show a 1:1 frame at half the point size, so a host arrow needs doubling to read as a pointer.
const CURSOR_SCALE: f32 = 2.0;

/// Whether the viewer paints the host's cursor shape at the pointer and hides the OS pointer under it. OFF (Nick, 2026-09-20): with the shape tinted magenta the second cursor turned out to be the Mac's own arrow, still visible under every hide this compositor offers, and a painted shape on top of a native pointer is exactly the double nobody wants. The native pointer is the one cursor; its size is the macOS Accessibility pointer-size setting. The host's shape changes (I-beam, resize arrows) are not shown — mapping them onto native cursor icons is the way to bring them back, not painting.
const PAINT_REMOTE_CURSOR: bool = false;

/// Scale an ARGB bitmap by `f` with bilinear sampling (alpha included). Done once per cursor shape at decode, never per frame.
fn scale_bilinear(src: &[u32], w: usize, h: usize, f: f32) -> (Vec<u32>, usize, usize) {
    let dw = ((w as f32) * f).round().max(1.0) as usize;
    let dh = ((h as f32) * f).round().max(1.0) as usize;
    let mut out = vec![0u32; dw * dh];
    let ch = |p: u32, s: u32| ((p >> s) & 0xFF) as f32;
    for y in 0..dh {
        let sy = ((y as f32 + 0.5) / f - 0.5).max(0.0);
        let y0 = (sy.floor() as usize).min(h - 1);
        let y1 = (y0 + 1).min(h - 1);
        let ty = sy - y0 as f32;
        for x in 0..dw {
            let sx = ((x as f32 + 0.5) / f - 0.5).max(0.0);
            let x0 = (sx.floor() as usize).min(w - 1);
            let x1 = (x0 + 1).min(w - 1);
            let tx = sx - x0 as f32;
            let (p00, p10, p01, p11) = (src[y0 * w + x0], src[y0 * w + x1], src[y1 * w + x0], src[y1 * w + x1]);
            let mut px = 0u32;
            for s in [24u32, 16, 8, 0] {
                let top = ch(p00, s) * (1.0 - tx) + ch(p10, s) * tx;
                let bot = ch(p01, s) * (1.0 - tx) + ch(p11, s) * tx;
                let v = (top * (1.0 - ty) + bot * ty).round().clamp(0.0, 255.0) as u32;
                px |= v << s;
            }
            out[y * dw + x] = px;
        }
    }
    (out, dw, dh)
}

/// State shared between the io_loop-side handler (writer) and the fluor app (reader).
#[derive(Default)]
struct Shared {
    frame: Mutex<FrameBuf>,
    /// Set once the fluor host hands us the wake proxy (after app construction).
    proxy: Mutex<Option<Arc<dyn WakeSender<Wake>>>>,
    /// How we are reaching the host, for the connection strip. See `TransportKind`.
    transport: Mutex<TransportKind>,
    /// Remote cursor position (device px in the remote's space), for drawing our own pointer.
    cursor: Mutex<(i32, i32)>,
    /// Cursor bitmaps the host has sent, by id. The host sends each shape ONCE and then refers
    /// to it by id, so a shape must be kept to be drawn again later.
    cursors: Mutex<std::collections::HashMap<u64, CursorImage>>,
    /// Which cursor shape is current, `None` before the host names one.
    cursor_id: Mutex<Option<u64>>,
    /// The host draws its own pointer INTO the video (Wayland/pipewire capture does; X11 does not). Then there is already a cursor in the frame — a round trip behind the hand — and painting our shape on top makes two. We paint nothing and leave the native arrow as the live one.
    cursor_embedded: Mutex<bool>,
    /// Set by `switch_display`; `maybe_follow` consumes it and starts the retry budget over.
    follow_reset: std::sync::atomic::AtomicBool,
    /// The current display's origin (x, y) in the remote's virtual-desktop space. Added to
    /// mapped coords so a non-primary monitor (origin != 0,0) targets the right pixels.
    display_origin: Mutex<(i32, i32)>,
    /// Each host display's ORIGINAL resolution as the host reported it at login, by index — what the follow must put back when the session ends. A follow that outlives the connection leaves the host's desktop reflowed around a mode nobody is looking at (field 2026-09-20: panels shuffled, a second monitor stranded 1280 px away), and a host restarted mid-follow forgets its own original, so the restore has to be ours.
    original_resolutions: Mutex<Vec<(i32, i32)>>,
    /// Which host display index we're viewing — the target of resolution-follow.
    display_idx: Mutex<i32>,
    /// The peer's OS ("Linux"/"Windows"/"Mac"), from PeerInfo. Map-mode keys carry a
    /// peer-platform keycode, converted from our canonical Windows scancode.
    peer_platform: Mutex<String>,
    /// How many displays the host has — for wrap-around host-monitor switching (Ctrl+Alt+←/→).
    /// Filled from PeerInfo/set_displays; 0 until connected (switch is a no-op until then).
    display_count: Mutex<usize>,
    /// When anything last arrived from the host — a frame, the cursor, its once-a-second latency probe. `None` before first contact.
    heard: Mutex<Option<Instant>>,
    /// The connection error the core last reported; cleared by the next thing heard from the host.
    lost: Mutex<Option<Lost>>,
}

impl Shared {
    /// Something arrived from the host: the link is alive, whatever was said about it before.
    fn heard_now(&self) {
        *self.heard.lock().unwrap() = Some(Instant::now());
        *self.lost.lock().unwrap() = None;
    }

    fn wake(&self, w: Wake) {
        if let Some(p) = self.proxy.lock().unwrap().as_ref() {
            // A failed send means the event loop is gone — the window is closing and nothing is left
            // to wake. Dropping it is correct; there is no recovery and no one to report it to.
            let _ = p.send(w);
        }
    }
}

/// The `InvokeUiSession` implementor. Cheap to clone (just an Arc), which the session and the
/// io_loop both need. Almost every method is a no-op for a viewer — the ones that matter are
/// `on_rgba` (frame), `set_cursor_position`, and `close_success`.
#[derive(Clone, Default)]
pub struct FluorHandler {
    shared: Arc<Shared>,
}

impl InvokeUiSession for FluorHandler {
    fn on_rgba(&self, _display: usize, rgba: &mut scrap::ImageRgb) {
        let (w, h) = (rgba.w, rgba.h);
        if w == 0 || h == 0 || rgba.raw.len() < w * h * 4 {
            return;
        }
        // Source is a 32-bit RGBA (ARGB fmt on this build). fluor wants α + per-channel
        // darkness: keep α, invert the low 24 bits (255-x == !x per byte). If red/blue look
        // swapped on first run, the fmt is ABGR — flip here.
        let src = &rgba.raw;
        let n = w * h;
        let mut out = vec![0u32; n];
        let swap_rb = matches!(rgba.fmt(), ImageFormat::ABGR);
        const T: &[u8; 256] = &fluor::theme::GAMMA2_TO_G2T;
        for i in 0..n {
            let b0 = src[i * 4] as u32;
            let b1 = src[i * 4 + 1] as u32;
            let b2 = src[i * 4 + 2] as u32;
            let a = src[i * 4 + 3] as u32;
            // Interpret little-endian channel order; produce 0xAARRGGBB darkness.
            let (r, g, b) = if swap_rb { (b0, b1, b2) } else { (b2, b1, b0) };
            // fluor's buffer holds VSF g2t codes with headroom above white (fluor 5487994, 2026-10-20): code 255 is brighter than white, white is 194. A display-encoded frame must take the same light's g2t code on the way in, as fluor's own emoji and icons do — written raw, every pixel landed a stop too bright and the top half of a gradient clipped (field 2026-11-20).
            let (r, g, b) = (T[r as usize] as u32, T[g as usize] as u32, T[b as usize] as u32);
            out[i] = (a << 24) | ((255 - r) << 16) | ((255 - g) << 8) | (255 - b);
        }
        let mut f = self.shared.frame.lock().unwrap();
        f.pixels = out;
        f.w = w;
        f.h = h;
        f.gen = f.gen.wrapping_add(1);
        drop(f);
        self.shared.heard_now();
        self.shared.wake(Wake::Frame);
    }

    fn set_cursor_position(&self, cp: CursorPosition) {
        *self.shared.cursor.lock().unwrap() = (cp.x, cp.y);
        self.shared.heard_now();
        self.shared.wake(Wake::Frame);
    }

    fn close_success(&self) {
        // Despite the name, this fires on the FIRST FRAME to dismiss the "connecting…"
        // dialog — it means CONNECTED, not closed. Do NOT tear down the window here.
        log::info!("fluor: first frame — connected");
        self.shared.heard_now();
        self.shared.wake(Wake::Frame);
    }

    fn msgbox(&self, msgtype: &str, title: &str, text: &str, _link: &str, retry: bool) {
        log::info!("fluor msgbox [{msgtype}] {title}: {text} (retry: {retry})");
        // An error is the session telling us the link is gone. The picture goes grey and, when the core judged it worth retrying, the viewer reconnects (`check_link`) — a frozen last frame with nothing said was all a drop used to leave.
        if msgtype.contains("error") {
            // The host spoke within the last few seconds, so this is not about the live link: it is a connection we already replaced, reporting its own death late (a superseded io_loop times out thirty seconds after the reconnect that left it behind). Taking it at its word would grey a working session and tear it down for another reconnect.
            if self.shared.heard.lock().unwrap().is_some_and(|t| t.elapsed() < STALL) {
                log::info!("fluor: ignoring an error from a superseded connection — the host is live");
                return;
            }
            *self.shared.lost.lock().unwrap() = Some(Lost { reason: text.to_owned(), retry });
            self.shared.wake(Wake::Tick);
        }
    }

    // ── everything below is not needed by a bare viewer (yet) ──
    fn set_cursor_data(&self, cd: CursorData) {
        let (w, h) = (cd.width.max(0) as usize, cd.height.max(0) as usize);
        // The host zstd-compresses the pixels before sending (input_service run_cursor), and
        // the sciter/flutter backends decompress on receipt. Reading `cd.colors` raw meant the
        // buffer was always shorter than w*h*4, the guard below dropped EVERY shape, and the
        // cursor stayed a plain pointer no matter what the host sent.
        let colors = hbb_common::compress::decompress(&cd.colors);
        if w == 0 || h == 0 || colors.len() < w * h * 4 {
            log::warn!(
                "fluor: cursor {} dropped — {}x{} but {} bytes ({} on the wire)",
                cd.id, w, h, colors.len(), cd.colors.len()
            );
            return;
        }
        // Same packing as on_rgba: keep alpha, invert the colour channels. The wire order here
        // is RGBA (not the frame's ARGB), so channels are read straight through.
        let mut pixels = vec![0u32; w * h];
        for i in 0..w * h {
            let r = colors[i * 4] as u32;
            let g = colors[i * 4 + 1] as u32;
            let b = colors[i * 4 + 2] as u32;
            let a = colors[i * 4 + 3] as u32;
            let t = &fluor::theme::GAMMA2_TO_G2T;
            let (r, g, b) = (t[r as usize] as u32, t[g as usize] as u32, t[b as usize] as u32);
            pixels[i] = (a << 24) | ((255 - r) << 16) | ((255 - g) << 8) | (255 - b);
        }
        // Pre-scale ONCE, here, with bilinear filtering: draw_image is nearest-neighbour, and a 24-px host arrow blown up 2× on every frame was a staircase. The scaled bitmap is what gets painted 1:1, the hotspot scales with it.
        let (pixels, w, h) = scale_bilinear(&pixels, w, h, CURSOR_SCALE);
        let hot = ((cd.hotx as f32 * CURSOR_SCALE) as i32, (cd.hoty as f32 * CURSOR_SCALE) as i32);
        let img = CursorImage { pixels, w, h, hot };
        self.shared.cursors.lock().unwrap().insert(cd.id, img);
        // A shape usually arrives BECAUSE it just became current, and the host does not always
        // follow up with a separate id message — adopt it so the change is visible immediately.
        *self.shared.cursor_id.lock().unwrap() = Some(cd.id);
        self.shared.wake(Wake::Frame);
    }

    fn set_cursor_id(&self, id: String) {
        if let Ok(id) = id.parse::<u64>() {
            *self.shared.cursor_id.lock().unwrap() = Some(id);
            self.shared.wake(Wake::Frame);
        }
    }
    fn set_display(&self, x: i32, y: i32, _w: i32, _h: i32, cursor_embedded: bool, _scale: f64) {
        *self.shared.display_origin.lock().unwrap() = (x, y);
        let mut e = self.shared.cursor_embedded.lock().unwrap();
        if *e != cursor_embedded {
            log::info!("fluor: host cursor embedded in the video: {cursor_embedded} — {}", if cursor_embedded { "not painting our own shape over it" } else { "painting the host's shape at our pointer" });
        }
        *e = cursor_embedded;
    }
    fn switch_display(&self, display: &hbb_common::message_proto::SwitchDisplay) {
        *self.shared.display_idx.lock().unwrap() = display.display;
        *self.shared.display_origin.lock().unwrap() = (display.x, display.y);
        // A different display is a fresh follow: the retry budget spent on the old one (every
        // request refused while capture sat on a physical monitor) must not stop us asking here.
        self.shared.follow_reset.store(true, std::sync::atomic::Ordering::Relaxed);
        self.shared.wake(Wake::Frame);
    }
    fn set_peer_info(&self, pi: &hbb_common::message_proto::PeerInfo) {
        *self.shared.display_idx.lock().unwrap() = pi.current_display;
        *self.shared.peer_platform.lock().unwrap() = pi.platform.clone();
        *self.shared.display_count.lock().unwrap() = pi.displays.len();
        *self.shared.original_resolutions.lock().unwrap() = pi
            .displays
            .iter()
            .map(|d| d.original_resolution.as_ref().map(|r| (r.width, r.height)).unwrap_or((d.width, d.height)))
            .collect();
        // Seed the origin from the CURRENT display, not just on a later SwitchDisplay. Without
        // this, display_origin stays (0,0) and every click lands on the primary panel even
        // when we are viewing a monitor at a non-zero offset (the virtual head at +3840+0).
        if let Some(d) = pi.displays.get(pi.current_display as usize) {
            *self.shared.display_origin.lock().unwrap() = (d.x, d.y);
        }
    }
    fn set_displays(&self, displays: &Vec<hbb_common::message_proto::DisplayInfo>) {
        *self.shared.display_count.lock().unwrap() = displays.len();
    }
    fn set_platform_additions(&self, _data: &str) {}
    fn on_connected(&self, _conn_type: ConnType) {}
    fn update_privacy_mode(&self) {}
    fn set_permission(&self, _name: &str, _value: bool) {}
    // The host's latency probe lands here once a second, carrying its delay: the heartbeat a still desktop, which sends no frames, still has. The io_loop also calls this every second from its own clock with speed and fps and no delay — that one says nothing about the host and must not count.
    fn update_quality_status(&self, qs: crate::client::QualityStatus) {
        if qs.delay.is_some() {
            self.shared.heard_now();
        }
    }
    fn set_connection_type(&self, _is_secured: bool, _direct: bool, stream_type: &str) {
        let kind = TransportKind::from_tag(stream_type);
        *self.shared.transport.lock().unwrap() = kind;
        log::info!("fluor: transport is {stream_type}");
    }
    fn set_fingerprint(&self, _fingerprint: String) {}
    fn job_error(&self, _id: i32, _err: String, _file_num: i32) {}
    fn job_done(&self, _id: i32, _file_num: i32) {}
    fn clear_all_jobs(&self) {}
    fn new_message(&self, _msg: String) {}
    fn update_transfer_list(&self) {}
    fn load_last_job(&self, _cnt: i32, _job_json: &str, _auto_start: bool) {}
    fn update_folder_files(
        &self,
        _id: i32,
        _entries: &Vec<FileEntry>,
        _path: String,
        _is_local: bool,
        _only_count: bool,
    ) {
    }
    fn confirm_delete_files(&self, _id: i32, _i: i32, _name: String) {}
    fn override_file_confirm(
        &self,
        _id: i32,
        _file_num: i32,
        _to: String,
        _is_upload: bool,
        _is_identical: bool,
    ) {
    }
    fn update_block_input_state(&self, _on: bool) {}
    fn job_progress(&self, _id: i32, _file_num: i32, _speed: f64, _finished_size: f64) {}
    fn adapt_size(&self) {}
    fn cancel_msgbox(&self, _tag: &str) {}
    fn switch_back(&self, _id: &str) {}
    fn portable_service_running(&self, _running: bool) {}
    fn on_voice_call_started(&self) {}
    fn on_voice_call_closed(&self, _reason: &str) {}
    fn on_voice_call_waiting(&self) {}
    fn on_voice_call_incoming(&self) {}
    fn get_rgba(&self, _display: usize) -> *const u8 {
        std::ptr::null()
    }
    fn next_rgba(&self, _display: usize) {}
    fn set_multiple_windows_session(
        &self,
        _sessions: Vec<hbb_common::message_proto::WindowsSession>,
    ) {
    }
    fn set_current_display(&self, _disp_idx: i32) {}
    fn update_record_status(&self, _start: bool) {}
    fn printer_request(&self, _id: i32, _path: String) {}
    fn handle_screenshot_resp(&self, _sid: String, _msg: String) {}
    fn handle_terminal_response(&self, _response: hbb_common::message_proto::TerminalResponse) {}
}

// ── the fluor application ──

/// Native-menu item ids (echoed back as `FEvent::MenuItem`). Our namespace; kept stable.
const MENU_FULLSCREEN: u32 = 1;
const MENU_HUD: u32 = 2;
const MENU_HOST_NEXT: u32 = 3;
const MENU_HOST_PREV: u32 = 4;
const MENU_LOCAL_NEXT: u32 = 5;
const MENU_LOCAL_PREV: u32 = 6;
const MENU_AUDIO: u32 = 7;

/// Trackpad `Pixels` scroll → "lines" divisor. A swipe is hundreds of px; this + accumulation
/// keeps scroll speed sane (bigger = slower). Wheel `Lines` bypass this (already ±1/notch).
const SCROLL_PX_PER_LINE: f32 = 120.0;

/// Mouse button masks matching RustDesk's `send_mouse` protocol (buttons << 3 | type).
const TYPE_MOVE: i32 = 0;
const TYPE_DOWN: i32 = 1;
const TYPE_UP: i32 = 2;
const TYPE_WHEEL: i32 = 3;
const BTN_LEFT: i32 = 1;
const BTN_RIGHT: i32 = 2;
const BTN_MIDDLE: i32 = 4;

/// Opaque dark-grey letterbox, α+darkness packed (darkness 0xC0 → visible 0x3F).
const BACKDROP: u32 = 0xFFC0_C0C0;
/// Height of the connection strip in pixels — enough to notice, thin enough to ignore.
const STRIP_PX: usize = 3;

/// Quiet time after the last window-size change before we ask the host to follow — long enough
/// that dragging the window doesn't mint an xrandr mode per pixel, short enough to feel live.
const FOLLOW_DEBOUNCE: Duration = Duration::from_millis(300);
/// If the host's frame still hasn't become our window size this long after a follow request,
/// re-send it. Makes the follow self-healing against a dropped/ignored request (host restart,
/// reconnect blip) instead of the old fire-once-and-hope that left the crop stuck forever.
const FOLLOW_RETRY: Duration = Duration::from_millis(1200);
/// Retries per target before we stop asking. Each request restarts the host's capturer, so an unreachable size must not be retried forever.
const FOLLOW_MAX_TRIES: u32 = 5;

/// Visible-RGB → fluor's α+darkness packing (same as on_rgba / opsin's `argb`). Const so HUD
/// colours are compile-time.
const fn argb(r: u8, g: u8, b: u8, a: u8) -> u32 {
    ((a as u32) << 24) | (((255 - r) as u32) << 16) | (((255 - g) as u32) << 8) | ((255 - b) as u32)
}
/// Bright HUD colours (α+darkness). Green for the mouse line, amber for keys, black shadow.
const HUD_GREEN: u32 = argb(0x30, 0xFF, 0x50, 0xFF);
const HUD_AMBER: u32 = argb(0xFF, 0xC0, 0x20, 0xFF);
const HUD_SHADOW: u32 = argb(0x00, 0x00, 0x00, 0xFF);
/// The connection strip while the link is down — the red the fleet tile shows for offline, so the strip stops naming a path that is no longer carrying anything.
const LINK_DOWN: u32 = argb(0xC0, 0x39, 0x2B, 0xFF);

/// How the session reaches the host — drawn as a strip along the top edge so the path is
/// visible at a glance, because the difference between them is milliseconds versus a WAN
/// round trip and you cannot feel which one you got until something is slow.
/// Mirrors `fgtw::traverse::gather::PathTier`, the ladder photon rings by.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum TransportKind {
    /// Relayed through the fgtw seed — works anywhere, costs a WAN round trip.
    #[default]
    Relay,
    /// Direct across the internet.
    Wan,
    /// A local network: no internet needed, just the building's own wiring.
    Lan,
    /// No router at all — a hotspot or peer-to-peer link, nothing in the middle.
    NoRouter,
}

impl TransportKind {
    /// Map the transport tag `Client::start` reports into a kind.
    fn from_tag(tag: &str) -> Self {
        match tag {
            "FGTW-P2P" => Self::NoRouter,
            "FGTW-LAN" => Self::Lan,
            "FGTW-WAN" => Self::Wan,
            _ => Self::Relay, // "FGTW" and anything unrecognised rides the seed's pipe
        }
    }

    /// Strip colour: blue no-router, cyan LAN, green WAN, amber relay.
    fn colour(self) -> u32 {
        match self {
            Self::NoRouter => argb(0x40, 0x90, 0xFF, 0xFF),
            Self::Lan => argb(0x20, 0xE0, 0xE0, 0xFF),
            Self::Wan => argb(0x32, 0xCD, 0x32, 0xFF),
            Self::Relay => argb(0xFF, 0xC0, 0x20, 0xFF),
        }
    }
}

/// One cursor shape, pre-packed into fluor's α+darkness format so render does no conversion.
struct CursorImage {
    pixels: Vec<u32>,
    w: usize,
    h: usize,
    /// The point INSIDE the image that sits on the hotspot — an arrow points from its tip, an
    /// I-beam from its middle. Ignoring it puts every shape a few pixels off.
    hot: (i32, i32),
}

struct FluorViewer {
    session: Session<FluorHandler>,
    shared: Arc<Shared>,
    /// Scroll accumulators: sub-line wheel/trackpad deltas pile up here and we forward whole
    /// lines as they cross ±1, keeping the remainder. No forced ±1-per-event, so fine-grained
    /// trackpad `Pixels` scroll proportionally instead of flooding the host with a line per micro-event.
    scroll_acc_x: f32,
    scroll_acc_y: f32,
    // input bookkeeping
    buttons: i32, // currently-held button mask
    last_seen_gen: u64,
    // ── resolution-follow: ask the host to render at exactly this window's backing size, so
    //    the frame fills the window 1:1 (no scaling) and the mouse maps by identity ──
    /// Set until the first render starts the io_loop with our real viewport size.
    io_pending: Option<Session<FluorHandler>>,
    follow_target: (i32, i32), // most recent window backing size seen
    follow_at: Option<Instant>, // when the debounce elapses and we send the follow
    follow_tries: u32,          // retries spent on the CURRENT target (reset when the target moves)
    /// Cursor derived from the last raw CursorMoved (raw − window_origin, pass-0 px). Used by
    /// MouseInput (which carries no position) and as the send_move source.
    last_cursor: (Coord, Coord),
    /// This redraw was asked for by a cursor move and nothing else — so only the old and new cursor rects need repainting, not a 65 MB Retina viewport (the per-move full blit was the "laggy" pointer, field 2026-09-20). Set by CursorMoved, cleared by every other event, wake and resize.
    cursor_only_hint: bool,
    /// Where the cursor shape was painted last, in viewport px — the half of the next cursor-only damage that erases it.
    prev_cursor_rect: Option<fluor::canvas::PixelRect>,
    /// The pointer is over our window. The remote cursor shape is painted at `last_cursor`
    /// only while this is true, and the OS pointer is hidden only while this is true — once
    /// the pointer leaves, the stale `last_cursor` must not keep a phantom cursor on screen.
    pointer_inside: bool,
    /// Last time HUD telemetry was chatted to the host (throttle ~2s). The host logs HUD|
    /// lines, giving us the viewer's runtime numbers on the HOST's disk — readable even when
    /// the viewer machine is unreachable.
    last_telemetry: Option<std::time::Instant>,
    // ── on-screen diagnostic HUD (Ctrl+Alt+H toggles) ──
    hud: bool,
    dbg_raw: (Coord, Coord),     // raw winit event position (untransformed)
    dbg_worg: (i32, i32),        // ctx.window_origin at that event
    dbg_cur: (Coord, Coord),     // raw − window_origin = what we map with
    dbg_ctx_cur: (Coord, Coord), // fluor's ctx.cursor_x/y (for comparison — mac reads 0)
    dbg_vp: (u32, u32),          // ctx.viewport.width_px/height_px
    dbg_org: (f32, f32),         // frame origin used to map
    dbg_rem: (i32, i32),         // resulting remote px sent (−1,−1 = off-frame)
    dbg_key: String,             // last keypress: logical key + text + path taken
    // ── the link: a quiet or lost host greys the picture and the viewer reconnects ──
    /// The picture is shown greyscale: the host has gone quiet, or the connection is lost.
    grey: bool,
    /// What the grey picture says, centred-left over it.
    link_note: String,
    /// The greyscale copy of the last frame, by frame generation, so a quiet screen is converted once and not on every redraw.
    grey_frame: Option<(u64, Vec<u32>)>,
    /// When the next reconnect may fire, and how many have fired since the host was last heard.
    reconnect_at: Option<Instant>,
    reconnect_tries: u32,
}

/// A frame in α + darkness packing, greyscale: each pixel's three channels become one, weighted 1:2:1 (green carries most of what an eye calls brightness), alpha kept.
fn greyscale(pixels: &[u32]) -> Vec<u32> {
    pixels
        .iter()
        .map(|&p| {
            let r = (p >> 16) & 0xff;
            let g = (p >> 8) & 0xff;
            let b = p & 0xff;
            let d = (r + (g << 1) + b) >> 2;
            (p & 0xff00_0000) | (d << 16) | (d << 8) | d
        })
        .collect()
}

impl FluorViewer {
    /// Read the link and act on it, once per tick: grey the picture when the host has gone quiet or the connection is lost, reconnect with backoff when it is worth it, and come back to colour the moment the host is heard again. `true` when what the screen should show changed.
    fn check_link(&mut self) -> bool {
        let now = Instant::now();
        let heard = *self.shared.heard.lock().unwrap();
        let lost = self.shared.lost.lock().unwrap().as_ref().map(|l| (l.reason.clone(), l.retry));
        let quiet = heard.map(|t| now.duration_since(t));
        let live = lost.is_none() && quiet.map_or(true, |q| q < STALL);
        if live {
            self.reconnect_at = None;
            self.reconnect_tries = 0;
            let changed = self.grey;
            self.grey = false;
            self.link_note.clear();
            return changed;
        }
        // Worth reconnecting: the core said the error is retryable; or this session has reached the host before, which proves we are welcome there, so any drop short of the host closing us on purpose is a link to rebuild (the core's verdict refuses anything mentioning a handshake, and a host still starting up after a reboot answers exactly that — field 2026-11-29: one such failure ended every retry and left a grey screen while the host was back); or the host has been silent long past a blip with no error at all (the core's own timeout is thirty seconds away).
        let reached_before = heard.is_some();
        let retry = match &lost {
            Some((reason, core_retry)) => *core_retry || (reached_before && !reason.to_lowercase().contains("manually")),
            None => quiet.is_some_and(|q| q >= RECONNECT_QUIET),
        };
        if retry {
            let due = *self.reconnect_at.get_or_insert(now);
            if now >= due {
                self.reconnect_tries += 1;
                log::info!("fluor: link lost — reconnecting (attempt {})", self.reconnect_tries);
                self.session.reconnect(false);
                // WHY the min: the shift grows with every attempt, and past 63 it overflows (a panic in debug builds); the waits stop being useful long before that, so they stop growing at 1 << RECONNECT_MAX_SHIFT seconds.
                let wait = Duration::from_secs(1 << (self.reconnect_tries - 1).min(RECONNECT_MAX_SHIFT));
                self.reconnect_at = Some(now + wait);
            }
        }
        let silent = quiet.map(|q| format!("No signal for {} s", q.as_secs())).unwrap_or_else(|| "Not connected".to_owned());
        let note = match &lost {
            Some((reason, false)) => format!("Disconnected: {reason}"),
            _ if retry => {
                let wait = self.reconnect_at.map_or(0, |t| t.duration_since(now).as_secs());
                let why = lost.as_ref().map(|(r, _)| format!(" ({r})")).unwrap_or_default();
                format!("{silent}{why} — reconnecting in {wait} s, attempt {}", self.reconnect_tries + 1)
            }
            _ => silent,
        };
        let changed = !self.grey || note != self.link_note;
        self.grey = true;
        self.link_note = note;
        changed
    }

    /// Frame dimensions, or (0,0) if none yet.
    fn frame_dims(&self) -> (usize, usize) {
        let f = self.shared.frame.lock().unwrap();
        (f.w, f.h)
    }

    /// The frame's top-left corner in the window, in window pixels. ALWAYS 1:1 — scale is a
    /// constant 1.0, NEVER fit/zoom. Centered: letterbox when the frame is smaller than the
    /// window, center-crop when larger (only transiently, while the host is still catching up
    /// to a resolution-follow — steady state is frame == viewport, origin 0,0). Returns
    /// `(ox, oy, 1.0)`; the ONE source of truth — render draws the frame here, the mouse
    /// inverts it by plain subtraction.
    fn view_rect(&self, vw: f32, vh: f32, fw: f32, fh: f32) -> (f32, f32, f32) {
        ((vw - fw) * 0.5, (vh - fh) * 0.5, 1.0)
    }

    /// Map a window cursor position to a remote pixel: subtract the frame's origin, clamp to
    /// the frame. With scale pinned at 1.0 this is pure subtraction — no transform left to
    /// get wrong.
    fn to_remote(&self, ctx: &Context, x: Coord, y: Coord) -> Option<(i32, i32)> {
        let (fw, fh) = self.frame_dims();
        if fw == 0 {
            return None;
        }
        let vw = ctx.viewport.width_px as f32;
        let vh = ctx.viewport.height_px as f32;
        let (ox, oy, scale) = self.view_rect(vw, vh, fw as f32, fh as f32);
        let rx = ((x - ox) / scale) as i32;
        let ry = ((y - oy) / scale) as i32;
        // Clamp to the frame, THEN shift into the host's absolute desktop space. The host maps
        // the coordinate straight to the OS (mouse_move_to takes absolute screen coords), so a
        // monitor at a non-zero offset — the virtual head at +3840+0 — needs its origin added
        // or every click lands that many pixels to the left, on the primary panel. This field
        // was set for exactly this and never actually read; here is where it is read.
        let (dox, doy) = *self.shared.display_origin.lock().unwrap();
        let rx = rx.clamp(0, fw as i32 - 1) + dox;
        let ry = ry.clamp(0, fh as i32 - 1) + doy;
        Some((rx, ry))
    }

    /// The modifiers held RIGHT NOW, in `send_mouse`'s `(alt, ctrl, shift, command)` order. Every
    /// mouse event must carry them: on each mouse-down the host runs `fix_modifiers`, which
    /// RELEASES any modifier that is physically held but not listed in the event ("ctrl is down
    /// but not in modifiers → change ctrl to up"). Sending none — as this viewer did — meant the
    /// host lifted a held Shift/Cmd/Ctrl at the instant of the click, so shift-click multi-select
    /// and every modifier+click combo landed as a plain click even though the key path had
    /// pressed the modifier correctly. Wheel events read them too (shift = horizontal scroll,
    /// ctrl = zoom on most hosts).
    fn mouse_mods(ctx: &Context) -> (bool, bool, bool, bool) {
        let m = ctx.modifiers;
        (m.alt, m.ctrl, m.shift, m.meta)
    }

    fn send_move(&self, ctx: &Context, x: Coord, y: Coord) {
        if let Some((rx, ry)) = self.to_remote(ctx, x, y) {
            let (alt, ctrl, shift, cmd) = Self::mouse_mods(ctx);
            self.session
                .send_mouse((self.buttons << 3) | TYPE_MOVE, rx, ry, alt, ctrl, shift, cmd);
        }
    }

    /// Resolution-follow: ask the host to render at exactly this window's backing-pixel size.
    /// When it does, frame == viewport, so the video fills the window 1:1 (crisp, no scaling)
    /// and `to_remote` becomes identity — the whole "hard-left" transform class disappears.
    /// Debounced so dragging the window doesn't mint an xrandr mode per pixel. Returns `true`
    /// while a follow is still pending (caller keeps redrawing so the flush isn't stranded on a
    /// static screen with no input).
    fn maybe_follow(&mut self, ctx: &Context) -> bool {
        let target = (ctx.viewport.width_px as i32, ctx.viewport.height_px as i32);
        if target.0 <= 0 || target.1 <= 0 {
            return false;
        }
        // No frame yet: there is nothing to follow, and asking now is actively harmful. We
        // already stated this exact size at login, and every change_resolution restarts the
        // host's capturer — so firing here starved the first frame, which kept the dims at
        // 0x0, which fired again. That loop is the black screen; the session was healthy the
        // whole time. Wait for a frame, then correct it if it is the wrong size.
        let (fw, fh) = self.frame_dims();
        if fw == 0 || fh == 0 {
            return false;
        }
        if self.shared.follow_reset.swap(false, std::sync::atomic::Ordering::Relaxed) {
            self.follow_tries = 0;
            self.follow_at = Some(Instant::now() + FOLLOW_DEBOUNCE);
        }
        // DONE when the host's frame is already exactly our window — the follow converged.
        if (fw as i32, fh as i32) == target {
            self.follow_at = None;
            self.follow_target = target;
            self.follow_tries = 0;
            return false;
        }
        // Window size changed — (re)start the debounce so dragging doesn't spam requests.
        if target != self.follow_target {
            self.follow_target = target;
            self.follow_tries = 0;
            self.follow_at = Some(Instant::now() + FOLLOW_DEBOUNCE);
            return true;
        }
        // Debounce elapsed and the frame still isn't our size → (re)send, then re-arm a RETRY.
        // Self-healing: keep asking until the frame actually becomes `target`. The old code sent
        // ONCE and marked success — so a single dropped request (host restarting mid-send, a
        // reconnect blip) left the crop forever. Now a lost request just retries next tick.
        // Give up after FOLLOW_MAX_TRIES on one target. Retrying forever is worse than not
        // following: every request restarts the host's capturer, so a host that cannot reach
        // this size gets thrashed into sending nothing at all (the black screen). Stopping
        // leaves the last good frame drawn 1:1 and centred — small, but honest and alive.
        if self.follow_tries >= FOLLOW_MAX_TRIES {
            return false;
        }
        let due = self.follow_at.map_or(true, |t| Instant::now() >= t);
        if due {
            self.follow_tries += 1;
            let idx = *self.shared.display_idx.lock().unwrap();
            log::info!(
                "fgtw-diag: follow SEND change_resolution display={} {}x{} (frame is {fw}x{fh})",
                idx, target.0, target.1
            );
            self.session.change_resolution(idx, target.0, target.1);
            if self.follow_tries == FOLLOW_MAX_TRIES {
                log::warn!(
                    "fluor: host did not reach {}x{} after {} tries — leaving the frame 1:1 and centred",
                    target.0, target.1, FOLLOW_MAX_TRIES
                );
            }
            self.follow_at = Some(Instant::now() + FOLLOW_RETRY);
        }
        true // keep ticking until frame == target
    }
}

impl FluorApp for FluorViewer {
    type UserEvent = Wake;

    fn set_event_proxy(&mut self, proxy: Arc<dyn WakeSender<Self::UserEvent>>) {
        *self.shared.proxy.lock().unwrap() = Some(proxy);
    }

    fn init(&mut self, _ctx: &mut Context) {}

    /// Cover the macOS system menu bar.
    ///
    /// The viewer's surface is monitor-sized, and resolution-follow asks the host to render at
    /// exactly that surface's backing size. On macOS the menu bar is drawn above ordinary windows,
    /// so without this the top strip is not ours: the surface loses those rows, the host is asked
    /// for a correspondingly shorter frame, and a 4K display streams the guest at less than 4K.
    /// Hiding it makes the request match the panel exactly, which is also what removes the rescale.
    ///
    /// Auto-hide, not hide. Fully hiding the bar was tried and AppKit's pairing rule makes it
    /// unusable: `HideMenuBar` forces `HideDock`, so the app ends up with no menu bar AND no Dock,
    /// and its own controls become unreachable without Cmd-Tabbing off the session first. Auto-hide
    /// keeps both one pointer-to-edge gesture away. The cost is that the viewer forwards that same
    /// top-edge gesture to the guest, so reaching for the guest's own menu bar can pull ours in.
    fn covers_menu_bar(&self) -> bool {
        true
    }

    /// The same controls on the Dock icon — a second route to them, since the auto-hidden menu bar
    /// competes with the guest for the top edge. Clicks arrive as `FEvent::MenuItem(id)` from either
    /// surface and are handled in `on_event`, so neither is privileged.
    fn dock_menu(&self) -> Vec<MenuItem> {
        self.menu()
    }

    /// The control spec itself, shared by the menu bar and `dock_menu`. Static for now.
    fn menu(&self) -> Vec<MenuItem> {
        vec![
            // "Remote" = the host (leviathan): which of ITS monitors we're viewing.
            MenuItem::Sub {
                label: "Remote".into(),
                items: vec![
                    MenuItem::Action { id: MENU_HOST_NEXT, label: "Next Host Monitor".into() },
                    MenuItem::Action { id: MENU_HOST_PREV, label: "Previous Host Monitor".into() },
                ],
            },
            // "Local" = this Mac: which of OUR monitors the viewer window lives on, plus view toggles.
            MenuItem::Sub {
                label: "Local".into(),
                items: vec![
                    MenuItem::Action { id: MENU_LOCAL_NEXT, label: "Move to Next Monitor".into() },
                    MenuItem::Action { id: MENU_LOCAL_PREV, label: "Move to Previous Monitor".into() },
                    MenuItem::Separator,
                    MenuItem::Action { id: MENU_FULLSCREEN, label: "Toggle Fullscreen".into() },
                    MenuItem::Action { id: MENU_HUD, label: "Toggle Input HUD".into() },
                    MenuItem::Separator,
                    MenuItem::Action { id: MENU_AUDIO, label: "Toggle Remote Audio".into() },
                ],
            },
        ]
    }

    /// Open at the FULL monitor, not fluor's default half. This is the visible-window size; the
    /// default `monitor/2` was the "quarter area / mostly wallpaper" the user kept reporting.
    fn initial_size(&self, monitor: (u32, u32)) -> (u32, u32) {
        monitor
    }

    fn on_resize(&mut self, _w: u32, _h: u32, ctx: &mut Context) {
        self.cursor_only_hint = false;
        // Window resized → the host should follow to the new backing size.
        if self.maybe_follow(ctx) {
            ctx.window.request_redraw();
        }
    }

    fn on_user_event(&mut self, event: Self::UserEvent, ctx: &mut Context) -> EventResponse {
        match event {
            Wake::Frame => {
                self.cursor_only_hint = false;
                // A frame from a host we had given up on brings the colour back now, not at the next tick.
                if self.grey {
                    self.check_link();
                }
                ctx.window.request_redraw()
            }
            Wake::Tick => {
                if self.check_link() {
                    self.cursor_only_hint = false;
                    ctx.window.request_redraw()
                }
            }
        }
        EventResponse::Pass
    }

    fn on_event(&mut self, event: &FEvent, ctx: &mut Context) -> EventResponse {
        // Keep the host sized to this window (debounced inside). Cheap; runs on every event.
        self.cursor_only_hint = false;
        if self.maybe_follow(ctx) {
            ctx.window.request_redraw();
        }
        match event {
            FEvent::CloseRequested => {
                // Put the host's display back before we go: the follow was for OUR window, and our window is closing. Only when the frame we last saw differs from what the host said its original was — a host already at its original gets no mode switch at all.
                let idx = *self.shared.display_idx.lock().unwrap();
                let orig = self.shared.original_resolutions.lock().unwrap().get(idx as usize).copied();
                let (fw, fh) = self.frame_dims();
                if let Some((ow, oh)) = orig {
                    if (ow, oh) != (fw as i32, fh as i32) && ow > 0 && oh > 0 {
                        log::info!("fluor: restoring host display {idx} to its original {ow}x{oh} (was following at {fw}x{fh})");
                        self.session.change_resolution(idx, ow, oh);
                    }
                }
                return EventResponse::Close;
            }
            FEvent::CursorLeft => {
                self.pointer_inside = false;
                ctx.window.request_redraw();
            }
            FEvent::CursorMoved { x, y } => {
                self.pointer_inside = true;
                // Map from the RAW winit position minus the window's origin — both in pass-0
                // pixel space — bypassing fluor's internal cursor bookkeeping entirely. On the
                // Mac (fullscreen-compositor host) ctx.cursor_x arrives ≈0 with garbage y; the
                // raw event position is the one value winit reports directly from the OS.
                let wo = ctx.window_origin;
                let (cx, cy) = (*x - wo.0 as Coord, *y - wo.1 as Coord);
                self.last_cursor = (cx, cy);
                // Capture the exact runtime values for the on-screen HUD — this is the ground
                // truth we could never get off the Mac's logs.
                let (fw, fh) = self.frame_dims();
                let (ox, oy, _scale) = self.view_rect(
                    ctx.viewport.width_px as f32,
                    ctx.viewport.height_px as f32,
                    fw as f32,
                    fh as f32,
                );
                self.dbg_raw = (*x, *y);
                self.dbg_worg = wo;
                self.dbg_cur = (cx, cy);
                self.dbg_ctx_cur = (ctx.cursor_x, ctx.cursor_y);
                self.dbg_vp = (ctx.viewport.width_px, ctx.viewport.height_px);
                self.dbg_org = (ox, oy);
                self.dbg_rem = self.to_remote(ctx, cx, cy).unwrap_or((-1, -1));
                self.send_move(ctx, cx, cy);
                // The painted cursor shape lives at `last_cursor`, so every move needs a frame or the shape only catches up when the VIDEO does — on an idle desktop that is seconds, and the pointer visibly trails the hand (field 2026-09-20: "a laggy double cursor"). This was gated behind the HUD by mistake.
                ctx.window.request_redraw();
            }
            FEvent::MouseInput { state, button } => {
                let (cx, cy) = self.last_cursor;
                let btn = match button {
                    MouseButton::Left => BTN_LEFT,
                    MouseButton::Right => BTN_RIGHT,
                    MouseButton::Middle => BTN_MIDDLE,
                    _ => 0,
                };
                if btn == 0 {
                    return EventResponse::Pass;
                }
                // Send the REAL coordinate on down/up — NOT 0,0. The old "host reuses the last
                // MOVE position" assumption was false for this host: it took the 0,0 literally
                // and every click landed at the top-left. Position with a MOVE, then click at
                // the SAME coordinate.
                let Some((rx, ry)) = self.to_remote(ctx, cx, cy) else {
                    return EventResponse::Pass; // click outside the frame
                };
                self.send_move(ctx, cx, cy);
                let pressed = matches!(state, ElementState::Pressed);
                let ty = if pressed { TYPE_DOWN } else { TYPE_UP };
                if pressed {
                    self.buttons |= btn;
                } else {
                    self.buttons &= !btn;
                }
                let (alt, ctrl, shift, cmd) = Self::mouse_mods(ctx);
                self.session
                    .send_mouse((btn << 3) | ty, rx, ry, alt, ctrl, shift, cmd);
            }
            FEvent::MouseWheel { delta } => {
                // Pass the wheel THROUGH to the host (RustDesk MOUSE_TYPE_WHEEL), not a local pan —
                // the follow makes frame == window, so there's nothing to pan. Normalize to the
                // dominant axis and send small signed line-counts, exactly like the stock client;
                // the host applies its own sign/scale. Pixels (trackpad) scale down to ~lines.
                // To "lines": a wheel notch is Lines(±1); trackpad Pixels are fine-grained, so
                // scale them WAY down (a single swipe is hundreds of px). Then ACCUMULATE and only
                // forward whole lines as they cross ±1, carrying the remainder — no forced ±1 per
                // micro-event, which was flooding the host (the "scroll is HUGE" bug).
                let (dx, dy) = match delta {
                    MouseScrollDelta::Lines(x, y) => (*x, *y),
                    MouseScrollDelta::Pixels(x, y) => {
                        (*x / SCROLL_PX_PER_LINE, *y / SCROLL_PX_PER_LINE)
                    }
                };
                self.scroll_acc_x += dx;
                self.scroll_acc_y += dy;
                let (mut x, mut y) = (self.scroll_acc_x.trunc() as i32, self.scroll_acc_y.trunc() as i32);
                self.scroll_acc_x -= x as f32;
                self.scroll_acc_y -= y as f32;
                // Dominant axis only, like the stock client.
                if x.abs() >= y.abs() {
                    y = 0;
                } else {
                    x = 0;
                }
                if x != 0 || y != 0 {
                    let (alt, ctrl, shift, cmd) = Self::mouse_mods(ctx);
                    self.session
                        .send_mouse(TYPE_WHEEL, x, y, alt, ctrl, shift, cmd);
                }
            }
            FEvent::KeyboardInput { event } => {
                let down = matches!(event.state, ElementState::Pressed);
                // NO local hotkey interception — every combo (Ctrl+Alt+anything included) passes
                // straight through to the guest. Viewer controls (Fullscreen, HUD, host/local
                // monitor switch) live in the macOS menu bar instead, so nothing is stolen from the
                // remote. `m` still feeds the keysym fallback below.
                let m = ctx.modifiers;
                // RAW KEY PASSTHROUGH — a keyboard is just key-down and key-up. Forward the
                // PHYSICAL key position on BOTH edges (KeyboardMode::Map) so the host replays the
                // exact press/release sequence: modifiers are ordinary held keys, and simultaneous
                // chords ([ ] h all down at once), held keys, key-repeat, and games all Just Work
                // because nothing is fused. The host's XTEST device is layout-resynced to the real
                // keyboard (ensure_injection_layout_synced) so each position becomes the right
                // character — the mangle that once forced the keysym-click detour is gone. Keysym
                // "click" modeled TYPING, not a keyboard: it collapsed down+up, so holds/chords
                // were structurally impossible. This is the keyboard.
                if let Some(code) = self.map_physical(event.physical_key) {
                    let mut e = KeyEvent::new();
                    e.mode = KeyboardMode::Map.into();
                    e.down = down;
                    e.set_chr(code);
                    self.session.send_key_event(&e);
                } else {
                    // Non-Linux peer or unmapped key: fall back to layout-independent keysym text
                    // (down edge only — correct characters on any host layout, but no hold/chord).
                    self.send_key(ctx, &event.logical_key, down, event.text.as_deref(), m);
                }
            }
            FEvent::MenuItem(id) => match *id {
                MENU_FULLSCREEN => return EventResponse::ToggleMaximized,
                MENU_HUD => {
                    self.hud = !self.hud;
                    ctx.window.request_redraw();
                }
                MENU_AUDIO => {
                    self.session.toggle_option("disable-audio".to_owned());
                    let muted = self.session.get_toggle_option("disable-audio".to_owned());
                    log::info!("fluor: remote audio {}", if muted { "muted" } else { "on" });
                }
                MENU_HOST_NEXT => self.switch_host_display(1),
                MENU_HOST_PREV => self.switch_host_display(-1),
                MENU_LOCAL_NEXT => return EventResponse::MoveToMonitor(1),
                MENU_LOCAL_PREV => return EventResponse::MoveToMonitor(-1),
                _ => {}
            },
            _ => {}
        }
        EventResponse::Pass
    }

    fn render(&mut self, target: &mut [u32], ctx: &mut Context) {
        let bw = ctx.viewport.width_px as usize;
        let bh = ctx.viewport.height_px as usize;
        // First render: we finally know the window size, so state it and connect. Everything
        // downstream (login custom_resolution, the host reaching that size before its video
        // service starts) keys off this one value.
        if let Some(io) = self.io_pending.take() {
            let (w, h) = (ctx.viewport.width_px as i32, ctx.viewport.height_px as i32);
            if w > 0 && h > 0 {
                log::info!("fluor: requesting {w}x{h} at login (our window size)");
                *io.lc.read().unwrap().fgtw_desired_resolution.lock().unwrap() = Some((w, h));
            }
            let round = io.connection_round_state.lock().unwrap().new_round();
            std::thread::spawn(move || {
                io_loop(io, round);
            });
        }
        let vw = bw as f32;
        let vh = bh as f32;
        // Drive resolution-follow from render too, so the initial follow fires even if the user
        // never moves the mouse (keep ticking until the debounce flushes, then stop).
        if self.maybe_follow(ctx) {
            ctx.window.request_redraw();
        }
        // Transparent first — draw_image composes UNDER existing content, so an opaque pre-fill
        // would hide the video (that was the grey box). Backdrop goes under at the END.
        for px in target.iter_mut() {
            *px = 0;
        }
        let f = self.shared.frame.lock().unwrap();
        let (fw, fh) = (f.w, f.h);
        if fw == 0 || fh == 0 || f.pixels.len() < fw * fh {
            drop(f);
            for px in target.iter_mut() {
                *px = BACKDROP;
            }
            return;
        }
        // The frame drawn 1:1 at its centered origin — same rect the mouse inverts, so draw
        // and input can't disagree. Steady state (after host follow) is frame == viewport.
        let (ox, oy, scale) = self.view_rect(vw, vh, fw as f32, fh as f32);
        let dw = fw as f32 * scale;
        let dh = fh as f32 * scale;
        // Only log while frame != viewport (following/transient); silent once converged to 1:1
        // steady state so we don't spam a line per frame (that buried the follow-SEND line once).
        if self.last_seen_gen != f.gen {
            self.last_seen_gen = f.gen;
            if fw != bw || fh != bh {
                log::info!(
                    "fluor: blit {fw}x{fh} into viewport {bw}x{bh} org=({ox:.0},{oy:.0}) — following"
                );
            }
        }
        let cx = ox + dw * 0.5;
        let cy = oy + dh * 0.5;
        // The remote's cursor SHAPE, over the video. The host sends shapes (resize arrows,
        // I-beam, hand) and we only ever showed the Mac's own arrow, so every shape change was
        // invisible — you could not see what the remote pointer had become. Mapped through the
        // same scale/origin as the frame so it lands exactly where the host has it.
        //
        // Painted BEFORE the frame, and that order is the whole trick: fluor's draw_image composes
        // each pixel UNDER what is already in the buffer, so first-drawn is topmost. Painting the
        // cursor after the (fully opaque) video put it underneath the video — and with the native
        // arrow hidden in cursor_for, the pointer vanished entirely. Same rule the backdrop below
        // relies on from the other side: it is drawn last precisely so it ends up under everything.
        {
            let id = *self.shared.cursor_id.lock().unwrap();
            let cursors = self.shared.cursors.lock().unwrap();
            let embedded = *self.shared.cursor_embedded.lock().unwrap();
            if let Some(img) = id.and_then(|i| cursors.get(&i)).filter(|_| PAINT_REMOTE_CURSOR && self.pointer_inside && !embedded) {
                // Paint the shape at OUR pointer, not at the position the host echoes back.
                // We are the thing moving the host's pointer, so we already know exactly where
                // it is — and the echo only flows when the cursor-POSITION service is subscribed
                // (`show_remote_cursor`), which it was not: the echoed position stayed (0,0) and
                // every shape was painted in the top-left corner under the connection strip,
                // invisible, while the native arrow showed on top. Local placement is also
                // zero-latency: the shape moves with the hand, not a round trip behind it.
                let (lx, ly) = self.last_cursor;
                // The bitmap was pre-scaled by CURSOR_SCALE at decode (with its hotspot), so it paints 1:1 here.
                let cs = scale;
                let dwc = img.w as f32 * cs;
                let dhc = img.h as f32 * cs;
                let ccx = lx - img.hot.0 as f32 * cs + dwc * 0.5;
                let ccy = ly - img.hot.1 as f32 * cs + dhc * 0.5;
                let mut canvas = Canvas::new(target, bw, bh, ctx.damage);
                draw_image(&mut canvas, &img.pixels, img.w, img.h, ccx, ccy, dwc, dhc, None);
            }
        }
        // A quiet or lost link shows the last frame in greyscale: still there to read, plainly not live.
        if self.grey && self.grey_frame.as_ref().map(|(g, _)| *g) != Some(f.gen) {
            self.grey_frame = Some((f.gen, greyscale(&f.pixels)));
        }
        {
            let pixels: &[u32] = match (&self.grey_frame, self.grey) {
                (Some((_, g)), true) => g,
                _ => &f.pixels,
            };
            let mut canvas = Canvas::new(target, bw, bh, ctx.damage);
            draw_image(&mut canvas, pixels, fw, fh, cx, cy, dw, dh, None);
        }
        drop(f);
        // Connection strip along the very top, drawn OVER the video: a few pixels of colour
        // naming the path we got (amber relay / green WAN / cyan LAN / blue direct).
        {
            let colour = if self.grey { LINK_DOWN } else { self.shared.transport.lock().unwrap().colour() };
            let rows = STRIP_PX.min(bh);
            for px in target.iter_mut().take(rows * bw) {
                *px = colour;
            }
        }
        // Backdrop UNDER everything: fills the letterbox and makes the window opaque, while
        // the (opaque) video pixels ride through unchanged.
        for px in target.iter_mut() {
            *px = px.under(BACKDROP, BlendMode::Normal);
        }
        // What a grey picture means — no signal for how long, and when the next reconnect fires.
        if self.grey && !self.link_note.is_empty() {
            let size = bh as f32 / (1 << 5) as f32;
            let (x, y) = (size, bh as f32 * 0.5);
            let mut canvas = Canvas::new(target, bw, bh, ctx.damage);
            ctx.text.draw_text_left(&mut canvas, &self.link_note, x + 1.5, y + 1.5, &TextStyle::new(size, HUD_SHADOW), None, None);
            ctx.text.draw_text_left(&mut canvas, &self.link_note, x, y, &TextStyle::new(size, HUD_AMBER), None, None);
        }
        // ── On-screen diagnostic HUD (menu bar → Local → HUD). Drawn last so it sits over everything. ──
        if self.hud {
            let line1 = format!(
                "raw={:.0},{:.0}  worg={},{}  cur={:.0},{:.0}  fluorcur={:.0},{:.0}",
                self.dbg_raw.0, self.dbg_raw.1, self.dbg_worg.0, self.dbg_worg.1,
                self.dbg_cur.0, self.dbg_cur.1, self.dbg_ctx_cur.0, self.dbg_ctx_cur.1
            );
            let line2 = format!(
                "vp={}x{}  frame={}x{}  org={:.0},{:.0}  ->remote={},{}   (1:1, subtract only)",
                self.dbg_vp.0, self.dbg_vp.1, fw, fh,
                self.dbg_org.0, self.dbg_org.1, self.dbg_rem.0, self.dbg_rem.1
            );
            let line3 = format!("key: {}", self.dbg_key);
            let line4 = "menu bar (top edge) or dock icon: Local/Remote monitor · Fullscreen · HUD";
            let size = (bh as f32 * 0.028).clamp(16.0, 40.0);
            let x = size * 0.5;
            let mut y = size * 0.9;
            let mut canvas = Canvas::new(target, bw, bh, ctx.damage);
            for (i, s) in [line1.as_str(), line2.as_str(), line3.as_str(), line4].into_iter().enumerate() {
                let colour = if i == 2 { HUD_AMBER } else { HUD_GREEN };
                // 1px shadow for legibility over bright video, then the text.
                ctx.text.draw_text_left(&mut canvas, s, x + 1.5, y + 1.5, &TextStyle::new(size, HUD_SHADOW), None, None);
                ctx.text.draw_text_left(&mut canvas, s, x, y, &TextStyle::new(size, colour), None, None);
                y += size * 1.25;
            }
        }
    }

    /// Zero local interception: every chord goes to the guest.
    ///
    /// fluor's host otherwise keeps Ctrl/Cmd + `=` `+` `-` `0` and Ctrl+scroll for its own window
    /// zoom, swallowing them before the app sees them. For a viewer that is a keystroke the remote
    /// never gets: Ctrl+`-` in the guest's editor did nothing anywhere, because our window zoomed
    /// instead. Our zoom is the host's resolution-follow, not a local scale, so we want none of it.
    fn builtin_zoom_chords(&self) -> bool {
        false
    }

    fn cursor_for(
        &self,
        _x: Coord,
        _y: Coord,
        _ctx: &Context,
    ) -> fluor::event::CursorIcon {
        // While the host has told us what its cursor looks like, WE paint that shape at the
        // pointer (see render) — so the Mac's own arrow must not sit on top of it, or every
        // shape change (resize arrows, I-beam, hand) stays invisible under a plain pointer.
        // Before the first shape arrives, the native arrow is the honest fallback.
        let have_shape = {
            let id = *self.shared.cursor_id.lock().unwrap();
            id.is_some_and(|i| self.shared.cursors.lock().unwrap().contains_key(&i))
        };
        let embedded = *self.shared.cursor_embedded.lock().unwrap();
        if PAINT_REMOTE_CURSOR && self.pointer_inside && have_shape && !embedded {
            fluor::event::CursorIcon::Hidden
        } else {
            fluor::event::CursorIcon::Default
        }
    }
}

impl FluorViewer {
    /// Switch which HOST monitor we view by `delta` (±1), wrapping over the host's display count.
    /// Shared by the Ctrl+Alt+←/→ hotkey and the "Remote" menu. No-op with a single host display;
    /// the host switches, echoes SwitchDisplay back, and resolution-follow re-fits the new monitor.
    fn switch_host_display(&self, delta: i32) {
        let count = *self.shared.display_count.lock().unwrap() as i32;
        if count > 1 {
            let cur = *self.shared.display_idx.lock().unwrap();
            let next = (cur + delta).rem_euclid(count);
            log::info!("fluor: switch to host display {next}/{count}");
            // `switch_display` re-sends the per-display size saved in the peer config, and the
            // host applies it — a stale 2560x1600 from an earlier window shrank the head under a
            // 4K window. Our window size is the only size that matters; the follow drives it.
            self.session.lc.write().unwrap().set_custom_resolution(next, None);
            self.session.switch_display(next);
        }
    }

    /// fluor's neutral USB HID usage (`physical_key`) → the PEER's Map-mode keycode. `None` →
    /// caller falls back to the keysym text path. On Linux the peer wants an Xorg keycode =
    /// evdev + 8, where HID→evdev is the kernel's usage→keycode table. The host is layout-
    /// resynced, so keycode 45 (physical K) → Dvorak 't', held for real. Windows/macOS peers
    /// aren't wired (their HID→keycode tables) — those fall back; the Linux fleet is the target.
    fn map_physical(&self, hid: u16) -> Option<u32> {
        if hid == 0 {
            return None;
        }
        let plat = self.shared.peer_platform.lock().unwrap().to_lowercase();
        if plat.contains("windows") || plat.contains("mac") {
            return None;
        }
        let evdev: u32 = match hid {
            0x04 => 30, 0x05 => 48, 0x06 => 46, 0x07 => 32, 0x08 => 18, 0x09 => 33, 0x0A => 34,
            0x0B => 35, 0x0C => 23, 0x0D => 36, 0x0E => 37, 0x0F => 38, 0x10 => 50, 0x11 => 49,
            0x12 => 24, 0x13 => 25, 0x14 => 16, 0x15 => 19, 0x16 => 31, 0x17 => 20, 0x18 => 22,
            0x19 => 47, 0x1A => 17, 0x1B => 45, 0x1C => 21, 0x1D => 44,
            0x1E => 2, 0x1F => 3, 0x20 => 4, 0x21 => 5, 0x22 => 6, 0x23 => 7, 0x24 => 8,
            0x25 => 9, 0x26 => 10, 0x27 => 11,
            0x28 => 28, 0x29 => 1, 0x2A => 14, 0x2B => 15, 0x2C => 57, 0x2D => 12, 0x2E => 13,
            0x2F => 26, 0x30 => 27, 0x31 => 43, 0x33 => 39, 0x34 => 40, 0x35 => 41, 0x36 => 51,
            0x37 => 52, 0x38 => 53, 0x39 => 58,
            0x3A => 59, 0x3B => 60, 0x3C => 61, 0x3D => 62, 0x3E => 63, 0x3F => 64, 0x40 => 65,
            0x41 => 66, 0x42 => 67, 0x43 => 68, 0x44 => 87, 0x45 => 88,
            0x49 => 110, 0x4A => 102, 0x4B => 104, 0x4C => 111, 0x4D => 107, 0x4E => 109,
            0x4F => 106, 0x50 => 105, 0x51 => 108, 0x52 => 103, 0x53 => 69, 0x65 => 127,
            0x54 => 98, 0x55 => 55, 0x56 => 74, 0x57 => 78, 0x58 => 96, 0x59 => 79, 0x5A => 80,
            0x5B => 81, 0x5C => 75, 0x5D => 76, 0x5E => 77, 0x5F => 71, 0x60 => 72, 0x61 => 73,
            0x62 => 82, 0x63 => 83,
            0xE0 => 29, 0xE1 => 42, 0xE2 => 56, 0xE3 => 125, 0xE4 => 97, 0xE5 => 54, 0xE6 => 100,
            0xE7 => 126,
            _ => return None,
        };
        Some(evdev + 8) // Xorg keycode
    }

    /// The held modifiers as RustDesk `ControlKey`s, for `KeyEvent::modifiers`. The host's Legacy
    /// `sync_modifiers` presses/releases these around the key so combos (Shift+Enter, Ctrl+←,
    /// Alt+…, Cmd/Super+…) actually land instead of arriving as the bare key.
    fn mod_keys(m: ModifiersState) -> Vec<hbb_common::protobuf::EnumOrUnknown<ControlKey>> {
        let mut v = Vec::new();
        if m.shift {
            v.push(ControlKey::Shift.into());
        }
        if m.ctrl {
            v.push(ControlKey::Control.into());
        }
        if m.alt {
            v.push(ControlKey::Alt.into());
        }
        if m.meta {
            v.push(ControlKey::Meta.into());
        }
        v
    }

    fn send_key(&self, _ctx: &Context, key: &Key, down: bool, text: Option<&str>, mods: ModifiersState) {
        // RustDesk's `chr` field is a VIRTUAL KEYCODE, not a Unicode codepoint — stuffing a
        // char into it scrambles every key (what "keymap completely fucked" was). Two correct
        // paths instead: named keys go through set_control_key (down+up); printable text is
        // TYPED verbatim via a Legacy `seq` on the down edge — layout-agnostic, so Dvorak (or
        // anything) on either side produces exactly the character the sender saw.
        let control = match key {
            Key::Named(n) => match n {
                NamedKey::Enter => Some(ControlKey::Return),
                NamedKey::Backspace => Some(ControlKey::Backspace),
                NamedKey::Tab => Some(ControlKey::Tab),
                NamedKey::Escape => Some(ControlKey::Escape),
                NamedKey::Delete => Some(ControlKey::Delete),
                NamedKey::ArrowLeft => Some(ControlKey::LeftArrow),
                NamedKey::ArrowRight => Some(ControlKey::RightArrow),
                NamedKey::ArrowUp => Some(ControlKey::UpArrow),
                NamedKey::ArrowDown => Some(ControlKey::DownArrow),
                NamedKey::Home => Some(ControlKey::Home),
                NamedKey::End => Some(ControlKey::End),
                NamedKey::PageUp => Some(ControlKey::PageUp),
                NamedKey::PageDown => Some(ControlKey::PageDown),
                _ => None,
            },
            _ => None,
        };
        if let Some(ck) = control {
            let mut evt = KeyEvent::new();
            evt.mode = KeyboardMode::Legacy.into();
            evt.down = down;
            evt.modifiers = Self::mod_keys(mods);
            evt.set_control_key(ck);
            self.session.send_key_event(&evt);
            return;
        }
        // Printable character (incl. NamedKey::Space via its text " "): type on the down edge.
        // Send each codepoint as Unicode (NOT Seq): the host types it as a direct keysym,
        // layout-independent. Seq went through xdo_enter_text's physical-key lookup, which a
        // Dvorak host re-translated ("the" -> "kjd"). `text` already holds the layout-resolved
        // character fluor produced, so this is exactly what the user pressed.
        if down {
            let t = text.unwrap_or("");
            for c in t.chars() {
                if c.is_control() {
                    continue;
                }
                let mut evt = KeyEvent::new();
                evt.mode = KeyboardMode::Legacy.into();
                evt.press = true;
                evt.modifiers = Self::mod_keys(mods);
                evt.set_unicode(c as u32);
                self.session.send_key_event(&evt);
            }
        }
    }
}

/// Launch the fluor remote viewer for a fleet peer. Blocks on the fluor event loop; the
/// io_loop runs on a spawned thread, exactly as the sciter/flutter paths spawn theirs.
pub fn run(cmd: String, id: String, password: String, args: Vec<String>) {
    let _ = keys::OPTION_VIEW_STYLE; // keep the keys import meaningful for future settings
    let force_relay = args.contains(&"--relay".to_string());
    let session: Session<FluorHandler> = Session {
        password: password.clone(),
        args,
        server_keyboard_enabled: Arc::new(std::sync::RwLock::new(true)),
        server_file_transfer_enabled: Arc::new(std::sync::RwLock::new(true)),
        server_clipboard_enabled: Arc::new(std::sync::RwLock::new(true)),
        reconnect_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        ..Default::default()
    };
    let conn_type = if cmd == "--file-transfer" {
        ConnType::FILE_TRANSFER
    } else if cmd == "--view-camera" {
        ConnType::VIEW_CAMERA
    } else if cmd == "--port-forward" {
        ConnType::PORT_FORWARD
    } else if cmd == "--rdp" {
        ConnType::RDP
    } else {
        ConnType::DEFAULT_CONN
    };
    session
        .lc
        .write()
        .unwrap()
        .initialize(id, conn_type, None, force_relay, None, None, None);

    let shared = session.ui_handler.shared.clone();

    // The link clock: twice a second, so silence is noticed with nothing arriving to announce it. A wake before the window exists is a no-op; the thread ends with the process.
    {
        let shared = shared.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(1 << 9));
            shared.wake(Wake::Tick);
        });
    }

    // The io_loop is NOT started here. What the host must match is our WINDOW, not our
    // monitor — they differ by the menu bar, and asking for the monitor size meant a second,
    // corrective resolution change a moment later, with each change restarting the host's
    // capturer (the glitching). The viewport is only known once the window exists, so the
    // first render states it and starts the connection; login then carries the right size and
    // the host changes resolution exactly once.
    let io_pending = Some(session.clone());

    let app = FluorViewer {
        session,
        shared,
        scroll_acc_x: 0.0,
        scroll_acc_y: 0.0,
        buttons: 0,
        last_seen_gen: 0,
        io_pending,
        follow_target: (0, 0),
        follow_tries: 0,
        follow_at: None,
        last_cursor: (0.0, 0.0),
        pointer_inside: false,
        cursor_only_hint: false,
        prev_cursor_rect: None,
        last_telemetry: None,
        hud: false, // off by default; Ctrl+Alt+H toggles the on-screen diagnostic overlay
        dbg_raw: (0.0, 0.0),
        dbg_worg: (0, 0),
        dbg_cur: (0.0, 0.0),
        dbg_ctx_cur: (0.0, 0.0),
        dbg_vp: (0, 0),
        dbg_org: (0.0, 0.0),
        dbg_rem: (0, 0),
        dbg_key: String::new(),
        grey: false,
        link_note: String::new(),
        grey_frame: None,
        reconnect_at: None,
        reconnect_tries: 0,
    };
    if let Err(e) = run_app(app) {
        log::error!("fluor viewer event loop: {e:?}");
    }
}

#[cfg(test)]
mod link_tests {
    use super::greyscale;

    /// Greyscale keeps alpha and weights the three darkness channels 1:2:1.
    #[test]
    fn greyscale_keeps_alpha_and_weights_green_double() {
        assert_eq!(greyscale(&[0xFF10_2030]), vec![0xFF20_2020]);
        assert_eq!(greyscale(&[0x80FF_FFFF]), vec![0x80FF_FFFF]);
        assert_eq!(greyscale(&[0x0000_0000]), vec![0x0000_0000]);
    }
}
