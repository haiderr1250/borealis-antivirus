//! The native Win32 window: custom frame, input, file drops, tray icon and single instance.
use anyhow::{Result, bail};
use imgui::Key;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Dwm::*;
use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, HBRUSH, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow, ScreenToClient, ValidateRect};
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{MARGINS, WM_MOUSELEAVE};
use windows::Win32::UI::HiDpi::*;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

pub const CLASS: PCWSTR = w!("BorealisWindow");
const WM_TRAY: u32 = WM_APP + 1;

pub enum Ev {
    Mouse([f32; 2]), Button(imgui::MouseButton, bool), Wheel([f32; 2]), Key(Key, bool), Char(char),
    Drop(Vec<PathBuf>), Scan(PathBuf), Show, QuickScan, Quit, CloseRequest, TrayReset,
}
thread_local! {
    static EVENTS: RefCell<Vec<Ev>> = const { RefCell::new(vec![]) };
    /// Draws one frame. Called while Windows runs its own loop during a move or resize.
    static FRAME: Cell<Option<fn()>> = const { Cell::new(None) };
    static TASKBAR: Cell<u32> = const { Cell::new(0) };
}
pub fn push(e: Ev) { EVENTS.with_borrow_mut(|v| v.push(e)) }
pub fn take_events() -> Vec<Ev> { EVENTS.take() }
pub fn on_frame(f: fn()) { FRAME.set(Some(f)) }
fn frame() { if let Some(f) = FRAME.get() { f() } }

pub fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain([0]).collect() }
fn point(l: LPARAM) -> POINT { POINT { x: l.0 as i16 as i32, y: (l.0 >> 16) as i16 as i32 } }
// SAFETY (here and below): simple Win32 queries on our own window; every pointer is to a live local.
pub fn scale(h: HWND) -> f32 { (unsafe { GetDpiForWindow(h) }.max(96)) as f32 / 96.0 }
pub fn client(h: HWND) -> (u32, u32) { let mut r = RECT::default(); let _ = unsafe { GetClientRect(h, &mut r) }; (r.right.max(0) as u32, r.bottom.max(0) as u32) }
pub fn maximised(h: HWND) -> bool { unsafe { IsZoomed(h) }.as_bool() }
pub fn visible(h: HWND) -> bool { unsafe { IsWindowVisible(h).as_bool() && !IsIconic(h).as_bool() } }
pub fn focused(h: HWND) -> bool { unsafe { GetForegroundWindow() == h } }
fn work_area(h: HWND) -> RECT {
    let mut m = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
    let _ = unsafe { GetMonitorInfoW(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST), &mut m) };
    m.rcWork
}

pub fn create() -> Result<HWND> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        TASKBAR.set(RegisterWindowMessageW(w!("TaskbarCreated")));
        let inst: HINSTANCE = GetModuleHandleW(None)?.into();
        let icon = LoadIconW(Some(inst), PCWSTR(1 as _)).unwrap_or_default();
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32, lpfnWndProc: Some(wndproc), hInstance: inst, hIcon: icon, hIconSm: icon,
            hCursor: LoadCursorW(None, IDC_ARROW)?, hbrBackground: HBRUSH::default(), lpszClassName: CLASS, ..Default::default()
        };
        if RegisterClassExW(&wc) == 0 { bail!("the window class could not be registered") }
        let h = CreateWindowExW(WS_EX_ACCEPTFILES, CLASS, w!("Borealis Anti Virus"), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1440, 900, None, None, Some(inst), None)?;
        let _ = DwmExtendFrameIntoClientArea(h, &MARGINS { cxLeftWidth: 0, cxRightWidth: 0, cyTopHeight: 1, cyBottomHeight: 0 });
        let round = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(h, DWMWA_WINDOW_CORNER_PREFERENCE, (&raw const round).cast(), 4);
        let (s, a) = (scale(h), work_area(h));
        let (aw, ah) = (a.right - a.left, a.bottom - a.top);
        let (cw, ch) = (((1440.0 * s) as i32).min(aw), ((900.0 * s) as i32).min(ah));
        SetWindowPos(h, None, a.left + (aw - cw) / 2, a.top + (ah - ch) / 2, cw, ch, SWP_NOZORDER | SWP_FRAMECHANGED | SWP_NOACTIVATE)?;
        tray(h, NIM_ADD, None);
        Ok(h)
    }
}

pub fn show(h: HWND) {
    unsafe {
        let _ = ShowWindow(h, if IsIconic(h).as_bool() { SW_RESTORE } else { SW_SHOW });
        let _ = SetForegroundWindow(h);
    }
}
pub fn hide(h: HWND) { let _ = unsafe { ShowWindow(h, SW_HIDE) }; }
pub fn minimise(h: HWND) { let _ = unsafe { ShowWindow(h, SW_MINIMIZE) }; }
pub fn toggle_maximise(h: HWND) { let _ = unsafe { ShowWindow(h, if maximised(h) { SW_RESTORE } else { SW_MAXIMIZE }) }; }

fn copy(to: &mut [u16], t: &str) { let mut v: Vec<u16> = t.encode_utf16().take(to.len() - 1).collect(); v.push(0); to[..v.len()].copy_from_slice(&v) }

/// Adds, changes or removes the tray icon, optionally with a Windows notification.
pub fn tray(h: HWND, op: NOTIFY_ICON_MESSAGE, note: Option<(bool, &str, &str)>) {
    let mut d = NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: h, uID: 1, uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP, uCallbackMessage: WM_TRAY, ..Default::default() };
    copy(&mut d.szTip, "Borealis Anti Virus");
    if let Some((serious, title, body)) = note {
        d.uFlags |= NIF_INFO;
        d.dwInfoFlags = if serious { NIIF_WARNING } else { NIIF_INFO };
        copy(&mut d.szInfoTitle, title);
        copy(&mut d.szInfo, body);
    }
    unsafe {
        d.hIcon = GetModuleHandleW(None).ok().and_then(|m| LoadIconW(Some(m.into()), PCWSTR(1 as _)).ok()).unwrap_or_default();
        let _ = Shell_NotifyIconW(op, &d);
    }
}

fn tray_menu(h: HWND) {
    unsafe {
        let Ok(m) = CreatePopupMenu() else { return };
        let _ = AppendMenuW(m, MF_STRING, 1, w!("Open Borealis"));
        let _ = AppendMenuW(m, MF_STRING, 2, w!("Smart scan"));
        let _ = AppendMenuW(m, MF_SEPARATOR, 0, None);
        let _ = AppendMenuW(m, MF_STRING, 3, w!("Quit (turns protection off)"));
        let mut p = POINT::default();
        let _ = GetCursorPos(&mut p);
        let _ = SetForegroundWindow(h);
        let c = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, p.x, p.y, None, h, None);
        let _ = DestroyMenu(m);
        match c.0 { 1 => push(Ev::Show), 2 => push(Ev::QuickScan), 3 => push(Ev::Quit), _ => {} }
    }
}

/// Hands `path` (or nothing) to a window that is already open. True when there was one.
pub fn already_open(quiet: bool, path: Option<&std::path::Path>) -> bool {
    use std::os::windows::ffi::OsStrExt;
    unsafe {
        let Ok(h) = FindWindowW(CLASS, None) else { return false };
        if quiet { return true }
        let mut pid = 0;
        GetWindowThreadProcessId(h, Some(&mut pid));
        let _ = AllowSetForegroundWindow(pid);
        let v: Vec<u16> = path.map(|p| p.as_os_str().encode_wide().collect()).unwrap_or_default();
        let d = COPYDATASTRUCT { dwData: 0xB0EA, cbData: (v.len() * 2) as u32, lpData: v.as_ptr() as _ };
        SendMessageTimeoutW(h, WM_COPYDATA, WPARAM(0), LPARAM(&raw const d as isize), SMTO_ABORTIFHUNG, 5000, None).0 != 0
    }
}

fn hit_test(h: HWND, l: LPARAM) -> u32 {
    let mut p = point(l);
    let _ = unsafe { ScreenToClient(h, &mut p) };
    let ((w, hh), s) = (client(h), scale(h));
    let (w, hh, e) = (w as i32, hh as i32, (6.0 * s) as i32);
    if !maximised(h) {
        let (l, r, t, b) = (p.x < e, p.x >= w - e, p.y < e, p.y >= hh - e);
        match (l, r, t, b) {
            (true, _, true, _) => return HTTOPLEFT, (_, true, true, _) => return HTTOPRIGHT, (true, _, _, true) => return HTBOTTOMLEFT, (_, true, _, true) => return HTBOTTOMRIGHT,
            (true, ..) => return HTLEFT, (_, true, ..) => return HTRIGHT, (_, _, true, _) => return HTTOP, (_, _, _, true) => return HTBOTTOM, _ => {}
        }
    }
    if p.y < (46.0 * s) as i32 && p.x < w - (4.0 * 46.0 * s) as i32 { HTCAPTION } else { HTCLIENT }
}

fn key(v: u16) -> Option<Key> {
    const LETTERS: [Key; 26] = [Key::A, Key::B, Key::C, Key::D, Key::E, Key::F, Key::G, Key::H, Key::I, Key::J, Key::K, Key::L, Key::M, Key::N, Key::O, Key::P, Key::Q, Key::R, Key::S, Key::T, Key::U, Key::V, Key::W, Key::X, Key::Y, Key::Z];
    Some(match VIRTUAL_KEY(v) {
        VK_TAB => Key::Tab, VK_LEFT => Key::LeftArrow, VK_RIGHT => Key::RightArrow, VK_UP => Key::UpArrow, VK_DOWN => Key::DownArrow, VK_PRIOR => Key::PageUp, VK_NEXT => Key::PageDown,
        VK_HOME => Key::Home, VK_END => Key::End, VK_INSERT => Key::Insert, VK_DELETE => Key::Delete, VK_BACK => Key::Backspace, VK_SPACE => Key::Space, VK_RETURN => Key::Enter, VK_ESCAPE => Key::Escape,
        _ if (0x41..=0x5A).contains(&v) => LETTERS[v as usize - 0x41],
        _ => return None,
    })
}
pub fn down(k: VIRTUAL_KEY) -> bool { unsafe { GetKeyState(k.0 as i32) < 0 } }

fn button(h: HWND, b: imgui::MouseButton, on: bool, l: LPARAM) -> LRESULT {
    let p = point(l);
    push(Ev::Mouse([p.x as f32, p.y as f32]));
    push(Ev::Button(b, on));
    unsafe { if on { SetCapture(h); } else { let _ = ReleaseCapture(); } }
    LRESULT(0)
}

// SAFETY: Windows calls this on the thread that made the window, with pointers valid for the call.
unsafe extern "system" fn wndproc(h: HWND, m: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    use imgui::MouseButton as B;
    const OK: LRESULT = LRESULT(0);
    unsafe {
        match m {
            WM_NCCALCSIZE if wp.0 != 0 => {
                // The whole window is ours. When maximised, Windows pushes the frame off-screen: pull it back.
                if maximised(h) {
                    let d = GetDpiForWindow(h);
                    let pad = GetSystemMetricsForDpi(SM_CXPADDEDBORDER, d);
                    let (x, y) = (GetSystemMetricsForDpi(SM_CXSIZEFRAME, d) + pad, GetSystemMetricsForDpi(SM_CYSIZEFRAME, d) + pad);
                    let r = &mut (*(lp.0 as *mut NCCALCSIZE_PARAMS)).rgrc[0];
                    r.left += x; r.right -= x; r.top += y; r.bottom -= y;
                }
                OK
            }
            WM_NCHITTEST => LRESULT(hit_test(h, lp) as isize),
            WM_GETMINMAXINFO => {
                let (s, a) = (scale(h), work_area(h));
                let i = &mut *(lp.0 as *mut MINMAXINFO);
                i.ptMinTrackSize = POINT { x: ((1000.0 * s) as i32).min(a.right - a.left), y: ((640.0 * s) as i32).min(a.bottom - a.top) };
                OK
            }
            WM_ERASEBKGND => LRESULT(1),
            WM_PAINT => { let _ = ValidateRect(Some(h), None); OK }
            WM_ENTERSIZEMOVE => { SetTimer(Some(h), 1, 10, None); OK }
            WM_EXITSIZEMOVE => { let _ = KillTimer(Some(h), 1); OK }
            WM_TIMER | WM_SIZE => { frame(); OK }
            WM_DPICHANGED => {
                let r = &*(lp.0 as *const RECT);
                let _ = SetWindowPos(h, None, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
                OK
            }
            WM_MOUSEMOVE => {
                let p = point(lp);
                push(Ev::Mouse([p.x as f32, p.y as f32]));
                let mut t = TRACKMOUSEEVENT { cbSize: size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE, hwndTrack: h, dwHoverTime: 0 };
                let _ = TrackMouseEvent(&mut t);
                OK
            }
            WM_MOUSELEAVE => { push(Ev::Mouse([-f32::MAX; 2])); OK }
            WM_LBUTTONDOWN => button(h, B::Left, true, lp),
            WM_LBUTTONUP => button(h, B::Left, false, lp),
            WM_RBUTTONDOWN => button(h, B::Right, true, lp),
            WM_RBUTTONUP => button(h, B::Right, false, lp),
            WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
                let v = (wp.0 >> 16) as i16 as f32 / 120.0;
                push(Ev::Wheel(if m == WM_MOUSEWHEEL { [0.0, v] } else { [-v, 0.0] }));
                OK
            }
            WM_KEYDOWN | WM_KEYUP => { if let Some(k) = key(wp.0 as u16) { push(Ev::Key(k, m == WM_KEYDOWN)) } OK }
            WM_CHAR => {
                thread_local! { static HIGH: Cell<u16> = const { Cell::new(0) } }
                let u = wp.0 as u16;
                if (0xD800..0xDC00).contains(&u) { HIGH.set(u); return OK }
                let pair = [HIGH.take(), u];
                let it = if pair[0] != 0 { &pair[..] } else { &pair[1..] };
                for c in char::decode_utf16(it.iter().copied()).flatten() { if !c.is_control() { push(Ev::Char(c)) } }
                OK
            }
            // Always the normal arrow, also at the edges where the window can be resized.
            WM_SETCURSOR => { if let Ok(c) = LoadCursorW(None, IDC_ARROW) { SetCursor(Some(c)); } LRESULT(1) }
            WM_DROPFILES => {
                let d = HDROP(wp.0 as _);
                let files = (0..DragQueryFileW(d, u32::MAX, None)).map(|i| {
                    let mut b = vec![0u16; DragQueryFileW(d, i, None) as usize + 1];
                    let n = DragQueryFileW(d, i, Some(&mut b)) as usize;
                    PathBuf::from(<std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(&b[..n]))
                }).collect::<Vec<_>>();
                DragFinish(d);
                if !files.is_empty() { push(Ev::Drop(files)) }
                OK
            }
            WM_COPYDATA => {
                let d = &*(lp.0 as *const COPYDATASTRUCT);
                if d.dwData != 0xB0EA { return OK }
                push(Ev::Show);
                if d.cbData >= 2 && d.cbData < 65_536 && !d.lpData.is_null() {
                    // Copied byte by byte: the other process does not promise alignment.
                    let b = std::slice::from_raw_parts(d.lpData as *const u8, d.cbData as usize);
                    let v: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    push(Ev::Scan(PathBuf::from(<std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(&v))));
                }
                LRESULT(1)
            }
            WM_TRAY => {
                match lp.0 as u32 { WM_LBUTTONUP | NIN_BALLOONUSERCLICK => push(Ev::Show), WM_RBUTTONUP => tray_menu(h), _ => {} }
                OK
            }
            WM_CLOSE => { push(Ev::CloseRequest); OK }
            WM_DESTROY => { PostQuitMessage(0); OK }
            _ if m != 0 && m == TASKBAR.get() => { push(Ev::TrayReset); OK }
            _ => DefWindowProcW(h, m, wp, lp),
        }
    }
}

pub struct Clipboard;
impl imgui::ClipboardBackend for Clipboard {
    fn get(&mut self) -> Option<String> {
        use windows::Win32::System::{DataExchange::*, Memory::*};
        unsafe {
            OpenClipboard(None).ok()?;
            let t = GetClipboardData(13).ok().and_then(|d| {
                let g = HGLOBAL(d.0);
                let p = GlobalLock(g) as *const u16;
                if p.is_null() { return None }
                let max = GlobalSize(g) / 2;
                let v = std::slice::from_raw_parts(p, max);
                let s = String::from_utf16_lossy(&v[..v.iter().position(|c| *c == 0).unwrap_or(max)]);
                let _ = GlobalUnlock(g);
                Some(s)
            });
            let _ = CloseClipboard();
            t
        }
    }
    fn set(&mut self, t: &str) {
        use windows::Win32::System::{DataExchange::*, Memory::*};
        let v = wide(t);
        unsafe {
            if OpenClipboard(None).is_err() { return }
            let _ = EmptyClipboard();
            if let Ok(g) = GlobalAlloc(GMEM_MOVEABLE, v.len() * 2) {
                let p = GlobalLock(g) as *mut u16;
                if !p.is_null() {
                    std::ptr::copy_nonoverlapping(v.as_ptr(), p, v.len());
                    let _ = GlobalUnlock(g);
                    // Windows owns the memory once this succeeds.
                    if SetClipboardData(13, Some(HANDLE(g.0))).is_err() { let _ = GlobalFree(Some(g)); }
                }
            }
            let _ = CloseClipboard();
        }
    }
}
