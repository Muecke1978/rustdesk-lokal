//! Local input priority ("lokaler Vorrang").
//!
//! While the person sitting at this Windows machine is using their own mouse or
//! keyboard, input from remote peers is dropped. As soon as the local user has been
//! idle for `local-priority-ms` milliseconds, remote peers have control again.
//!
//! Upstream RustDesk had a similar protection (`active_mouse_` in input_service.rs),
//! but it compared cursor positions with a blocking retry loop and was disabled in
//! 2023. This implementation never blocks: a low-level hook records the time of the
//! last *physical* input event (events created with SendInput carry the
//! LLMHF_INJECTED / LLKHF_INJECTED flag and are ignored), and the input path only
//! compares that timestamp.
//!
//! Option `local-priority-ms` (RustDesk2.toml, [options]):
//!   unset -> DEFAULT_WINDOW_MS, "0" -> feature off, any other number -> window in ms.
//!
//! Only "press" events are dropped (mouse move, button down, wheel, key down). Button
//! and key *releases* always pass, so a peer can never leave a key or button stuck.

use base::message_proto::{KeyEvent, MouseEvent};
use hbb_common::{config::Config, log};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Once, OnceLock,
    },
    time::Instant,
};
use winapi::{
    ctypes::c_int,
    shared::{
        minwindef::{LPARAM, LRESULT, WPARAM},
        ntdef::NULL,
        windef::POINT,
    },
    um::{libloaderapi::GetModuleHandleW, winuser::*},
};

pub const OPTION_KEY: &str = "local-priority-ms";
const DEFAULT_WINDOW_MS: u64 = 1500;

static START: OnceLock<Instant> = OnceLock::new();
static START_HOOK: Once = Once::new();
static HOOK_OK: AtomicBool = AtomicBool::new(false);
/// Milliseconds since START of the last physical input; 0 = none yet.
static LAST_LOCAL_INPUT_MS: AtomicU64 = AtomicU64::new(0);
/// Set while remote input is being dropped, for log messages on transitions only.
static BLOCKING: AtomicBool = AtomicBool::new(false);

#[inline]
fn now_ms() -> u64 {
    // +1 so that a real timestamp is never 0.
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

fn window_ms() -> u64 {
    let v = Config::get_option(OPTION_KEY);
    let v = v.trim();
    if v.is_empty() {
        return DEFAULT_WINDOW_MS;
    }
    v.parse::<u64>().unwrap_or(DEFAULT_WINDOW_MS)
}

unsafe extern "system" fn hook_mouse(code: c_int, w_param: WPARAM, l_param: LPARAM) -> LRESULT {
    if code >= 0 && l_param != 0 {
        let info = &*(l_param as *const MSLLHOOKSTRUCT);
        if info.flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED) == 0 {
            LAST_LOCAL_INPUT_MS.store(now_ms(), Ordering::Relaxed);
        }
    }
    CallNextHookEx(NULL as _, code, w_param, l_param)
}

unsafe extern "system" fn hook_keyboard(code: c_int, w_param: WPARAM, l_param: LPARAM) -> LRESULT {
    if code >= 0 && l_param != 0 {
        let info = &*(l_param as *const KBDLLHOOKSTRUCT);
        if info.flags & (LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED) == 0 {
            LAST_LOCAL_INPUT_MS.store(now_ms(), Ordering::Relaxed);
        }
    }
    CallNextHookEx(NULL as _, code, w_param, l_param)
}

/// Installs the low-level hooks on a dedicated thread with its own message loop.
/// Safe to call any number of times; only the first call does anything.
pub fn start() {
    START_HOOK.call_once(|| {
        START.get_or_init(Instant::now);
        let r = std::thread::Builder::new()
            .name("local-priority-hook".into())
            .spawn(|| unsafe {
                let module = GetModuleHandleW(NULL as _);
                let km = SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_keyboard), module, 0);
                let mm = SetWindowsHookExW(WH_MOUSE_LL, Some(hook_mouse), module, 0);
                if km.is_null() || mm.is_null() {
                    log::error!(
                        "local priority: SetWindowsHookExW failed ({}), feature inactive",
                        std::io::Error::last_os_error()
                    );
                    if !km.is_null() {
                        UnhookWindowsHookEx(km);
                    }
                    if !mm.is_null() {
                        UnhookWindowsHookEx(mm);
                    }
                    return;
                }
                HOOK_OK.store(true, Ordering::SeqCst);
                log::info!("local priority: input hooks installed");
                let mut msg = MSG {
                    hwnd: NULL as _,
                    message: 0,
                    wParam: 0,
                    lParam: 0,
                    time: 0,
                    pt: POINT { x: 0, y: 0 },
                };
                // LL hooks are called on this thread; it only has to keep pumping.
                while GetMessageW(&mut msg, NULL as _, 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                UnhookWindowsHookEx(km);
                UnhookWindowsHookEx(mm);
                HOOK_OK.store(false, Ordering::SeqCst);
            });
        if let Err(e) = r {
            log::error!("local priority: failed to spawn hook thread: {}", e);
        }
    });
}

/// True while the local user has priority and remote "press" input must be dropped.
fn local_user_active() -> bool {
    start();
    if !HOOK_OK.load(Ordering::Relaxed) {
        return false;
    }
    let window = window_ms();
    if window == 0 {
        return false;
    }
    let last = LAST_LOCAL_INPUT_MS.load(Ordering::Relaxed);
    // Privacy mode blocks the local user on purpose; never fight it.
    let active = last != 0
        && now_ms().saturating_sub(last) < window
        && !crate::privacy_mode::is_in_privacy_mode();
    if BLOCKING.swap(active, Ordering::Relaxed) != active {
        if active {
            log::trace!("local priority: local user active, dropping remote input");
        } else {
            log::trace!("local priority: local user idle, remote input enabled");
        }
    }
    active
}

/// Remote mouse event to drop: everything except a button release.
pub fn drop_mouse(evt: &MouseEvent) -> bool {
    let evt_type = evt.mask & crate::input::MOUSE_TYPE_MASK;
    evt_type != crate::input::MOUSE_TYPE_UP && local_user_active()
}

/// Remote key event to drop: key down, click and text; key releases always pass.
pub fn drop_key(evt: &KeyEvent) -> bool {
    (evt.down || evt.press) && local_user_active()
}
