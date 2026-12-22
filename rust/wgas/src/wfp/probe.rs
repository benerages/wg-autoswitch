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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;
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

/// So lange wartet der Dienst-Thread hoechstens auf eine Probe.
const PROBE_LIMIT: Duration = Duration::from_secs(4);
/// Hoechstens so viele Proben zugleich: aufgegebene koennen noch auf ein troepfelndes Portal warten.
const MAX_RUNNING: usize = 4;
static RUNNING: AtomicUsize = AtomicUsize::new(0);

/// Zaehlt eine laufende Probe, bis ihr Thread endet.
struct Slot;

impl Slot {
    fn take() -> Option<Slot> {
        let free = |n: usize| (n < MAX_RUNNING).then(|| n.saturating_add(1));
        RUNNING.try_update(Ordering::AcqRel, Ordering::Acquire, free).ok().map(|_| Slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::AcqRel);
    }
}

/// `true` nur bei HTTP 200 und genau dem erwarteten Text, spaetestens nach `PROBE_LIMIT`. Die Zeitlimits von WinHTTP
/// gelten je Lesevorgang: Ein Portal, das tropfenweise antwortet, hielte sonst den einzigen Dienst-Thread
/// minutenlang auf (kein Schalten, kein Stopp). Darum laeuft die Abfrage in einem eigenen Thread.
pub fn probe(host: &str, port: u16, path: &str) -> bool {
    let Some(slot) = Slot::take() else { return false };
    let (host, path) = (host.to_string(), path.to_string());
    let (tx, rx) = mpsc::channel();
    let started = std::thread::Builder::new().name("wgas-probe".into()).spawn(move || {
        let _slot = slot;
        let _ = tx.send(fetch(&host, port, &path).is_some_and(|b| b == EXPECT));
    });
    started.is_ok() && rx.recv_timeout(PROBE_LIMIT).unwrap_or(false)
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
