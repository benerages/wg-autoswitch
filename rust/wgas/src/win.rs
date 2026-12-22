//! Kleine Bausteine fuer Windows-Aufrufe: nullterminierte UTF-16-Texte, Handles und LocalAlloc-Speicher, die sich
//! selbst freigeben. Alles `unsafe` der Aufrufer bleibt in kleinen Funktionen mit sicherer Schnittstelle.
#![cfg(windows)]

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, SetLastError,
};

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

/// Fehlercode wieder setzen, nachdem Aufraeumen (z. B. Speicher freigeben) ihn ueberschrieben haben koennte.
pub fn set_last_error(e: u32) {
    // SAFETY: einfacher Systemaufruf.
    unsafe { SetLastError(e) };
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

/// Werte, die `Secret` nach Gebrauch ueberschreibt.
pub trait Wipe {
    fn wipe(&mut self);
}

impl<T: Copy + Default> Wipe for [T] {
    /// Fluechtige Schreibzugriffe, die der Optimierer vor dem Freigeben des Speichers nicht weglassen darf.
    fn wipe(&mut self) {
        for x in self.iter_mut() {
            // SAFETY: x ist eine gueltige, ausgerichtete Referenz.
            unsafe { std::ptr::write_volatile(x, T::default()) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl<T: Copy + Default, const N: usize> Wipe for [T; N] {
    fn wipe(&mut self) {
        self.as_mut_slice().wipe();
    }
}

impl<T: Copy + Default> Wipe for Vec<T> {
    fn wipe(&mut self) {
        // auch den Teil hinter der Laenge (nach truncate/pop)
        self.resize(self.capacity(), T::default());
        self.as_mut_slice().wipe();
    }
}

/// Geheimnis (Schluessel, Passwort, entschluesselte Tunnel), das beim Verlassen ueberschrieben wird. Ein `Vec` darin
/// nicht ueber seine Kapazitaet wachsen lassen: der alte Speicher bliebe sonst lesbar liegen.
pub struct Secret<T: Wipe = Vec<u8>>(pub T);

impl<T: Wipe> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl<T: Copy + Default> std::ops::Deref for Secret<Vec<T>> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

/// Geheimnisse ueberschreiben (wie `SecureZeroMemory`).
pub fn secure_zero(buf: &mut [u8]) {
    buf.wipe();
}
