//! Internet-Probe waehrend der Portal-Anmeldung (`PortalProbeInternet` in src/portal_fw.cpp): GET
//! http://www.msftconnecttest.com/connecttest.txt ohne Proxy und ohne Weiterleitungen.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::wide;
use windows_sys::Win32::Networking::WinHttp::*;

pub const EXPECT: &[u8] = b"Microsoft Connect Test";
/// Laenger als erwartet: abbrechen, nie den Rest einer Portalseite laden.
const MAX_BODY: usize = 64;

struct Http(*mut core::ffi::c_void);

impl Http {
    fn new(h: *mut core::ffi::c_void) -> Option<Http> {
        (!h.is_null()).then_some(Http(h))
    }
}

impl Drop for Http {
    fn drop(&mut self) {
        // SAFETY: eigenes Handle.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

/// Internet erreichbar? Ein Captive Portal antwortet mit einer Weiterleitung oder einer eigenen Seite.
pub fn internet_probe() -> bool {
    probe("www.msftconnecttest.com", 80, "/connecttest.txt")
}

/// `true` nur bei HTTP 200 und genau dem erwarteten Text. Kurze Zeitlimits: laeuft alle 5 s im Dienst-Thread und
/// haelt ihn so lange auf (hoechstens etwa 4 s).
pub fn probe(host: &str, port: u16, path: &str) -> bool {
    fetch(host, port, path).is_some_and(|b| b == EXPECT)
}

fn fetch(host: &str, port: u16, path: &str) -> Option<Vec<u8>> {
    let (agent, host, verb, path) = (wide("WG-AutoSwitch"), wide(host), wide("GET"), wide(path));
    let null = std::ptr::null();
    // SAFETY: alle Texte nullterminiert; Handles werden in umgekehrter Reihenfolge geschlossen (r, c, s).
    unsafe {
        let s = Http::new(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_NO_PROXY, null, null, 0))?;
        WinHttpSetTimeouts(s.0, 1000, 1000, 1000, 1000);
        let c = Http::new(WinHttpConnect(s.0, host.as_ptr(), port, 0))?;
        let r = Http::new(WinHttpOpenRequest(
            c.0,
            verb.as_ptr(),
            path.as_ptr(),
            null,
            null,
            std::ptr::null(),
            WINHTTP_FLAG_REFRESH,
        ))?;
        let off: u32 = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_KEEP_ALIVE;
        if WinHttpSetOption(r.0, WINHTTP_OPTION_DISABLE_FEATURE, (&raw const off).cast(), 4) == 0
            || WinHttpSendRequest(r.0, null, 0, std::ptr::null(), 0, 0, 0) == 0
            || WinHttpReceiveResponse(r.0, std::ptr::null_mut()) == 0
        {
            return None;
        }
        let (mut status, mut size) = (0u32, 4u32);
        let ok = WinHttpQueryHeaders(
            r.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null,
            (&raw mut status).cast(),
            &mut size,
            std::ptr::null_mut(),
        );
        if ok == 0 || status != 200 {
            return None;
        }
        let mut body = Vec::new();
        loop {
            let mut buf = [0u8; MAX_BODY];
            let mut got = 0u32;
            let cap = u32::try_from(buf.len()).ok()?;
            if WinHttpReadData(r.0, buf.as_mut_ptr().cast(), cap, &mut got) == 0 {
                return None;
            }
            if got == 0 {
                return Some(body);
            }
            body.extend_from_slice(buf.get(..usize::try_from(got).ok()?)?);
            if body.len() >= MAX_BODY {
                return None;
            }
        }
    }
}
