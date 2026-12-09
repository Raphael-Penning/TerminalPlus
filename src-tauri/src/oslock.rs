//! OS screen-lock detection by polling.
//!
//! Each platform has a small probe that returns `Some(true)` when the screen is
//! locked, `Some(false)` when it is not, and `None` when the state is unknown.
//! `spawn_monitor` polls the probe and fires a callback on every
//! unlocked -> locked transition. No window subclassing is involved.

use std::thread;
use std::time::Duration;

/// How often the lock state is polled.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Returns the current OS screen-lock state, or `None` if it cannot be determined.
pub fn is_screen_locked() -> Option<bool> {
    platform::probe()
}

/// Starts a background thread that polls the lock state and calls `on_lock`
/// on every unlocked -> locked transition.
pub fn spawn_monitor(on_lock: impl Fn() + Send + 'static) {
    let spawned = thread::Builder::new().name("oslock-monitor".into()).spawn(move || {
        monitor_loop(is_screen_locked, on_lock, POLL_INTERVAL, None);
    });
    if let Err(err) = spawned {
        eprintln!("oslock: monitor thread not started: {err}");
    }
}

/// Polls `probe` every `interval` and calls `on_lock` on unlocked -> locked
/// transitions. `rounds` limits the number of polls; `None` polls forever.
/// Panics from the probe or the callback are caught so the monitor never dies.
fn monitor_loop<P, F>(mut probe: P, on_lock: F, interval: Duration, rounds: Option<usize>)
where
    P: FnMut() -> Option<bool>,
    F: Fn(),
{
    let mut tracker = LockTracker::default();
    let mut remaining = rounds;
    loop {
        if let Some(left) = remaining.as_mut() {
            if *left == 0 {
                return;
            }
            *left -= 1;
        }
        let reading = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut probe)).ok().flatten();
        if tracker.update(reading) {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&on_lock));
        }
        thread::sleep(interval);
    }
}

/// Detects the unlocked -> locked transition from a series of readings.
#[derive(Default)]
struct LockTracker {
    last: Option<bool>,
}

impl LockTracker {
    /// Returns true only when the state changes from unlocked to locked.
    /// Unknown readings keep the last known state. A first reading of
    /// "locked" does not fire, because the app never saw it unlocked.
    fn update(&mut self, reading: Option<bool>) -> bool {
        let Some(now) = reading else {
            return false;
        };
        let fire = now && self.last == Some(false);
        self.last = Some(now);
        fire
    }
}

/// Parses the output of `loginctl show-session -p LockedHint --value`.
#[cfg(any(target_os = "linux", test))]
fn parse_locked_hint(output: &str) -> Option<bool> {
    match output.trim() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

/// Returns the session ids that belong to `uid`, from `loginctl list-sessions --no-legend`.
/// Each line has the columns SESSION UID USER SEAT TTY.
#[cfg(any(target_os = "linux", test))]
fn sessions_for_uid(output: &str, uid: u32) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            let session = columns.next()?;
            let owner: u32 = columns.next()?.parse().ok()?;
            (owner == uid).then(|| session.to_string())
        })
        .collect()
}

/// Combines per-session readings: any locked session means locked. Otherwise
/// any known unlocked session means unlocked. Otherwise the state is unknown.
#[cfg(any(target_os = "linux", test))]
fn combine_readings(readings: &[Option<bool>]) -> Option<bool> {
    if readings.contains(&Some(true)) {
        Some(true)
    } else if readings.contains(&Some(false)) {
        Some(false)
    } else {
        None
    }
}

/// Lock probe for macOS, using CoreGraphics' `CGSessionCopyCurrentDictionary`.
#[cfg(target_os = "macos")]
mod platform {
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::string::CFString;

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    }

    pub fn probe() -> Option<bool> {
        // SAFETY: the function takes no arguments. It returns a +1 retained
        // CFDictionary, or NULL when there is no session.
        let raw = unsafe { CGSessionCopyCurrentDictionary() };
        if raw.is_null() {
            return None;
        }
        // SAFETY: `raw` is a create-rule reference that we own. The wrapper
        // releases it on drop.
        let session: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_create_rule(raw) };
        let key = CFString::from_static_string("CGSSessionScreenIsLocked");
        // The key is absent while the screen is unlocked.
        let locked = session
            .find(&key)
            .and_then(|value| value.downcast::<CFBoolean>())
            .map(bool::from)
            .unwrap_or(false);
        Some(locked)
    }
}

/// Lock probe for Windows. The desktop is `Winlogon` while locked, and
/// `OpenInputDesktop` fails when the secure desktop is active.
#[cfg(windows)]
mod platform {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_READOBJECTS, UOI_NAME,
    };

    pub fn probe() -> Option<bool> {
        // SAFETY: OpenInputDesktop takes only plain values. It returns NULL on failure.
        let desk = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
        if desk.is_null() {
            return Some(true);
        }
        let mut buf = [0u16; 256];
        let mut needed: u32 = 0;
        // SAFETY: `desk` is a valid HDESK from above and is closed below. `buf`
        // is writable, and the length passed is its size in bytes.
        let ok = unsafe {
            GetUserObjectInformationW(
                desk as HANDLE,
                UOI_NAME,
                buf.as_mut_ptr() as *mut c_void,
                std::mem::size_of_val(&buf) as u32,
                &mut needed,
            )
        };
        // SAFETY: `desk` was returned by OpenInputDesktop and is not used after this.
        unsafe { CloseDesktop(desk) };
        if ok == 0 {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(desktop_is_locked(&String::from_utf16_lossy(&buf[..len])))
    }

    fn desktop_is_locked(name: &str) -> bool {
        name == "Winlogon"
    }
}

/// Lock probe for Linux, using `loginctl` and the `LockedHint` session property.
#[cfg(target_os = "linux")]
mod platform {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{combine_readings, parse_locked_hint, sessions_for_uid};

    /// Upper bound for one `loginctl` call, so a hung D-Bus cannot stall the monitor.
    const COMMAND_TIMEOUT: Duration = Duration::from_secs(1);

    pub fn probe() -> Option<bool> {
        if let Some(id) = std::env::var("XDG_SESSION_ID").ok().filter(|id| !id.is_empty()) {
            if let Some(locked) = locked_hint(&id) {
                return Some(locked);
            }
        }
        // SAFETY: getuid has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        let listing = run_loginctl(&["list-sessions", "--no-legend"])?;
        let readings: Vec<Option<bool>> = sessions_for_uid(&listing, uid).iter().map(|id| locked_hint(id)).collect();
        combine_readings(&readings)
    }

    fn locked_hint(session: &str) -> Option<bool> {
        let output = run_loginctl(&["show-session", session, "-p", "LockedHint", "--value"])?;
        parse_locked_hint(&output)
    }

    /// Runs `loginctl` with a timeout. Returns stdout on success and `None`
    /// otherwise.
    fn run_loginctl(args: &[&str]) -> Option<String> {
        let mut child = Command::new("loginctl")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return None;
                    }
                    let mut stdout = String::new();
                    child.stdout.take()?.read_to_string(&mut stdout).ok()?;
                    return Some(stdout);
                }
                Ok(None) if started.elapsed() < COMMAND_TIMEOUT => {
                    thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    }
}

/// Fallback for other platforms: the lock state is never known.
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
mod platform {
    pub fn probe() -> Option<bool> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[test]
    fn parses_locked_hint() {
        assert_eq!(parse_locked_hint("yes\n"), Some(true));
        assert_eq!(parse_locked_hint("no"), Some(false));
        assert_eq!(parse_locked_hint(""), None);
        assert_eq!(parse_locked_hint("maybe"), None);
    }

    #[test]
    fn finds_sessions_of_user() {
        let listing = "1 1000 raphael seat0 tty2\n2 1001 other seat0 -\n17 1000 raphael - pts/1\n";
        assert_eq!(sessions_for_uid(listing, 1000), vec!["1", "17"]);
        assert!(sessions_for_uid(listing, 0).is_empty());
        assert!(sessions_for_uid("garbage\n\n", 1000).is_empty());
    }

    #[test]
    fn combines_session_readings() {
        assert_eq!(combine_readings(&[Some(false), Some(true)]), Some(true));
        assert_eq!(combine_readings(&[None, Some(false)]), Some(false));
        assert_eq!(combine_readings(&[None, None]), None);
        assert_eq!(combine_readings(&[]), None);
    }

    #[test]
    fn tracker_fires_only_on_unlocked_to_locked() {
        let mut tracker = LockTracker::default();
        let readings = [
            Some(true),  // first reading locked: no fire
            Some(false), // unlocked
            Some(true),  // fire
            Some(true),  // still locked: no fire
            None,        // unknown keeps state
            Some(true),  // still locked: no fire
            Some(false),
            Some(true), // fire again
        ];
        let fired: Vec<bool> = readings.iter().map(|r| tracker.update(*r)).collect();
        assert_eq!(fired, vec![false, false, true, false, false, false, false, true]);
    }

    #[test]
    fn tracker_ignores_unknown_before_unlocked() {
        let mut tracker = LockTracker::default();
        assert!(!tracker.update(None));
        assert!(!tracker.update(Some(true)));
    }

    #[test]
    fn monitor_loop_calls_back_once_per_lock() {
        let readings = RefCell::new(vec![Some(false), Some(true), Some(true), Some(false), Some(true)].into_iter());
        let probe = || readings.borrow_mut().next().flatten();
        let count = Cell::new(0);
        monitor_loop(probe, || count.set(count.get() + 1), Duration::ZERO, Some(5));
        assert_eq!(count.get(), 2);
    }

    #[test]
    fn monitor_loop_survives_panicking_callback() {
        let readings = RefCell::new(vec![Some(false), Some(true), Some(false), Some(true)].into_iter());
        let probe = || readings.borrow_mut().next().flatten();
        let count = Cell::new(0);
        monitor_loop(
            probe,
            || {
                count.set(count.get() + 1);
                panic!("callback failure");
            },
            Duration::ZERO,
            Some(4),
        );
        assert_eq!(count.get(), 2);
    }

    /// Needs a logged-in GUI session that is not locked. Run manually with
    /// `cargo test is_screen_locked -- --ignored`.
    #[test]
    #[ignore = "depends on the desktop session state"]
    fn is_screen_locked_reports_unlocked_session() {
        assert_eq!(is_screen_locked(), Some(false));
    }
}
