//! Isolated cross-platform raw terminal controller (Linux, macOS, Windows).
//!
//! Safety boundary: all OS FFI calls (`termios`/`ioctl` on Unix, Win32 Console API on Windows)
//! are quarantined in this leaf module with RAII restoration on [`Drop`].

#![allow(unsafe_code)]

use std::io;

/// Detected terminal capabilities after entering raw mode.
#[derive(Debug, Clone, Copy)]
pub struct TtyCaps {
    pub cols: usize,
    pub rows: usize,
    pub supports_ansi: bool,
    pub supports_utf8: bool,
}

/// RAII raw-terminal guard that restores the user's console state unconditionally on drop.
pub struct RawTerminalGuard {
    caps: TtyCaps,
    #[cfg(unix)]
    orig_termios: libc::termios,
    #[cfg(windows)]
    in_handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    out_handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    orig_in_mode: u32,
    #[cfg(windows)]
    orig_out_mode: u32,
    #[cfg(windows)]
    orig_out_cp: u32,
    #[cfg(windows)]
    orig_in_cp: u32,
}

impl RawTerminalGuard {
    /// Enters raw VT100 input/output mode on Linux, macOS, or Windows.
    #[cfg(unix)]
    pub fn enter() -> io::Result<Self> {
        let mut orig = std::mem::MaybeUninit::<libc::termios>::zeroed();
        // SAFETY: `STDIN_FILENO` is a valid fd and `orig.as_mut_ptr()` is properly aligned.
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, orig.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `tcgetattr` succeeded and fully initialized `orig`.
        let orig_termios = unsafe { orig.assume_init() };
        let mut raw = orig_termios;
        // SAFETY: `cfmakeraw` only mutates the stack-local `termios` struct.
        unsafe { libc::cfmakeraw(&mut raw) };
        // Keep OPOST off (we emit explicit `\r\n`), disable echo/canonical/signals so Ctrl+C/D
        // travel cleanly into `ShellSession::feed_input`.
        // SAFETY: `raw` is a valid `termios` struct for `STDIN_FILENO`.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let (cols, rows) = query_terminal_size().unwrap_or((100, 30));
        let term_env = std::env::var("TERM").unwrap_or_default();
        let no_color = std::env::var_os("NO_COLOR").is_some();
        let supports_ansi = !no_color && term_env != "dumb";

        Ok(Self {
            caps: TtyCaps {
                cols,
                rows,
                supports_ansi,
                supports_utf8: true,
            },
            orig_termios,
        })
    }

    /// Enters raw VT100 + UTF-8 console mode on Windows (Windows Terminal, PowerShell, ConPTY,
    /// Git Bash, and legacy `cmd.exe` with graceful ASCII fallback).
    #[cfg(windows)]
    pub fn enter() -> io::Result<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            GetConsoleCP, GetConsoleMode, GetConsoleOutputCP, GetStdHandle, SetConsoleCP,
            SetConsoleMode, SetConsoleOutputCP, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
            ENABLE_PROCESSED_INPUT, ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
            ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };

        const CP_UTF8: u32 = 65_001;

        // SAFETY: Standard Win32 console handle queries.
        let in_handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        // SAFETY: Standard Win32 console handle queries.
        let out_handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if in_handle == INVALID_HANDLE_VALUE || out_handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }

        let mut orig_in_mode = 0u32;
        let mut orig_out_mode = 0u32;
        // SAFETY: Valid console handles and stack-local `u32` out pointers.
        if unsafe { GetConsoleMode(in_handle, &mut orig_in_mode) } == 0
            || unsafe { GetConsoleMode(out_handle, &mut orig_out_mode) } == 0
        {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: Standard codepage queries.
        let orig_out_cp = unsafe { GetConsoleOutputCP() };
        let orig_in_cp = unsafe { GetConsoleCP() };
        // SAFETY: Switch console to UTF-8 for Unicode box-drawing and UTF-8 SQL literals.
        let utf8_ok = unsafe { SetConsoleOutputCP(CP_UTF8) != 0 && SetConsoleCP(CP_UTF8) != 0 };

        // Enable VT100 output processing (gracefully fall back on legacy consoles if rejected).
        let desired_out =
            orig_out_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        // SAFETY: Valid console output handle.
        let vt_out_ok = unsafe { SetConsoleMode(out_handle, desired_out) } != 0;

        // Raw byte-at-a-time input with VT100 arrow, Home, and End sequences enabled.
        let raw_in = (orig_in_mode
            & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
            | ENABLE_VIRTUAL_TERMINAL_INPUT;
        // SAFETY: Valid console input handle.
        if unsafe { SetConsoleMode(in_handle, raw_in) } == 0 {
            let fallback_in =
                orig_in_mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
            // SAFETY: Valid console input handle.
            let _ = unsafe { SetConsoleMode(in_handle, fallback_in) };
        }

        let (cols, rows) = query_terminal_size().unwrap_or((100, 30));
        let no_color = std::env::var_os("NO_COLOR").is_some();

        Ok(Self {
            caps: TtyCaps {
                cols,
                rows,
                supports_ansi: vt_out_ok && !no_color,
                supports_utf8: utf8_ok && vt_out_ok,
            },
            in_handle,
            out_handle,
            orig_in_mode,
            orig_out_mode,
            orig_out_cp,
            orig_in_cp,
        })
    }

    pub const fn caps(&self) -> TtyCaps {
        self.caps
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            // SAFETY: Restores the exact `termios` saved in `enter()`.
            unsafe {
                let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig_termios);
            }
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::{
                SetConsoleCP, SetConsoleMode, SetConsoleOutputCP,
            };
            // SAFETY: Restores original Win32 console modes and codepages saved in `enter()`.
            unsafe {
                let _ = SetConsoleMode(self.in_handle, self.orig_in_mode);
                let _ = SetConsoleMode(self.out_handle, self.orig_out_mode);
                let _ = SetConsoleOutputCP(self.orig_out_cp);
                let _ = SetConsoleCP(self.orig_in_cp);
            }
        }
    }
}

/// Queries current `(cols, rows)` terminal dimensions across Linux, macOS, and Windows.
#[cfg(unix)]
pub fn query_terminal_size() -> Option<(usize, usize)> {
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `TIOCGWINSZ` writes into stack-local `winsize` on valid stdout fd.
    let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        Some((usize::from(ws.ws_col), usize::from(ws.ws_row)))
    } else {
        None
    }
}

#[cfg(windows)]
pub fn query_terminal_size() -> Option<(usize, usize)> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_OUTPUT_HANDLE,
    };

    // SAFETY: Valid Win32 stdout query and zeroed `CONSOLE_SCREEN_BUFFER_INFO`.
    let out = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if out == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `out` is a valid console handle and `info` is stack-allocated.
    if unsafe { GetConsoleScreenBufferInfo(out, &mut info) } != 0 {
        let cols = (info.srWindow.Right - info.srWindow.Left + 1).max(40) as usize;
        let rows = (info.srWindow.Bottom - info.srWindow.Top + 1).max(10) as usize;
        Some((cols, rows))
    } else {
        None
    }
}
