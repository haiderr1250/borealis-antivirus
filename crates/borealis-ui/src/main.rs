//! Borealis Anti Virus: the desktop app.
#![windows_subsystem = "windows"]

mod backend;
mod decompile;
mod dotnet;
mod java;
#[cfg(test)]
mod managed_tests;
mod stack;
mod fonts;
mod gfx;
mod pages;
#[cfg(feature = "selftest")]
mod selftest;
mod shell;
mod ui;
mod window;

use std::sync::atomic::{AtomicIsize, Ordering::Relaxed};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MessageBoxW};
use windows::core::{PCWSTR, w};

static RUNNING: AtomicIsize = AtomicIsize::new(0);

/// Lets setup and uninstall notice that Borealis is open and ask the user to close it.
pub fn mark_running() {
    // SAFETY: the name is a static NUL-terminated string.
    if let Ok(h) = unsafe { CreateMutexW(None, false, w!("Global\\BorealisAntiVirusRunning")) } { RUNNING.store(h.0 as isize, Relaxed) }
}
pub fn mark_closed() {
    let h = RUNNING.swap(0, Relaxed);
    // SAFETY: the handle came from CreateMutexW and `swap` closes it only once.
    if h != 0 { let _ = unsafe { CloseHandle(HANDLE(h as _)) }; }
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let first = args.first().and_then(|a| a.to_str()).unwrap_or("");
    if first == "--analyze-worker" { return backend::worker_main() }
    #[cfg(feature = "selftest")]
    if first == "--selftest" { return selftest::run(std::path::Path::new(&args[1])) }

    let scan = if first == "--scan" { args.get(1).map(|p| std::path::absolute(p).unwrap_or_else(|_| p.into())) } else { None };
    let tray = first == "--tray";
    if window::already_open(tray, scan.as_deref()) { return }
    mark_running();
    if let Err(e) = shell::run(tray, scan) {
        let t = window::wide(&format!("Borealis could not start.\n\n{e:#}"));
        // SAFETY: both strings are NUL-terminated and outlive the call.
        unsafe { MessageBoxW(None, PCWSTR(t.as_ptr()), w!("Borealis Anti Virus"), MB_ICONERROR) };
    }
    mark_closed();
}
