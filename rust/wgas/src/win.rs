//! Kleine Bausteine fuer Windows-Aufrufe: nullterminierte UTF-16-Texte, Handles und LocalAlloc-Speicher, die sich
//! selbst freigeben. Alles `unsafe` der Aufrufer bleibt in kleinen Funktionen mit sicherer Schnittstelle.
#![cfg(windows)]

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree};

/// Text als nullterminiertes UTF-16.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Nullterminierter UTF-16-Text aus einem Zeiger (nullptr = leer).
///
/// # Safety
/// `p` ist nullptr oder zeigt auf einen nullterminierten Text.
pub unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0usize;
    // SAFETY: laut Vertrag nullterminiert.
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

pub fn last_error() -> u32 {
    // SAFETY: ohne Argumente.
    unsafe { GetLastError() }
}

/// Handle, das beim Verlassen geschlossen wird.
pub struct Handle(pub HANDLE);

impl Handle {
    /// `None` bei nullptr oder `INVALID_HANDLE_VALUE`.
    pub fn new(h: HANDLE) -> Option<Handle> {
        (!h.is_null() && h != INVALID_HANDLE_VALUE).then_some(Handle(h))
    }
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: gueltiges, eigenes Handle.
        unsafe { CloseHandle(self.0) };
    }
}

/// Mit LocalAlloc beschaffter Speicher (z. B. von ConvertStringSecurityDescriptor... oder GetSecurityInfo),
/// der beim Verlassen freigegeben wird.
pub struct Local(pub *mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Speicher stammt von LocalAlloc (laut Aufrufer).
            unsafe { LocalFree(self.0) };
        }
    }
}

/// Geheimnisse ueberschreiben (wie `SecureZeroMemory`): fluechtige Schreibzugriffe, die der Optimierer vor dem
/// Freigeben des Speichers nicht weglassen darf.
pub fn secure_zero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: b ist eine gueltige, ausgerichtete Referenz.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
