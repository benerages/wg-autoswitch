// Internet-Probe (PortalProbeInternet in src/portal_fw.cpp) gegen einen lokalen Webserver: nur HTTP 200 mit genau dem
// erwarteten Text zaehlt - Weiterleitungen und eigene Seiten eines Captive Portals nicht.
#![cfg(windows)]
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use wgas::wfp::probe::probe;

/// Antwortet auf die naechste Anfrage mit `rsp`; Ergebnis der Probe und die empfangene Anfrage.
fn with_server(rsp: String) -> (bool, String) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).unwrap();
        tx.send(String::from_utf8_lossy(&buf[..n]).into_owned()).unwrap();
        let _ = s.write_all(rsp.as_bytes());
    });
    let ok = probe("127.0.0.1", port, "/connecttest.txt");
    t.join().unwrap();
    (ok, rx.recv().unwrap())
}

fn http(status: &str, extra: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
}

#[test]
fn only_the_exact_answer_counts() {
    let (ok, req) = with_server(http("200 OK", "", "Microsoft Connect Test"));
    assert!(ok);
    assert!(req.starts_with("GET /connecttest.txt HTTP/1.1\r\n"), "{req}");
    assert!(!with_server(http("200 OK", "", "Microsoft Connect Test ")).0, "zu lang");
    assert!(!with_server(http("200 OK", "", "Microsoft Connect")).0, "zu kurz");
    assert!(!with_server(http("200 OK", "", &"<html>Willkommen im Hotel</html>".repeat(500))).0, "Portalseite");
    assert!(!with_server(http("200 OK", "", "")).0);
    assert!(!with_server(http("511 Network Authentication Required", "", "Microsoft Connect Test")).0);
}

#[test]
fn redirects_are_not_followed() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = l.local_addr().unwrap().port();
    l.set_nonblocking(true).unwrap();
    let loc = format!("Location: http://127.0.0.1:{target}/connecttest.txt\r\n");
    assert!(!with_server(http("302 Found", &loc, "")).0);
    assert!(l.accept().is_err(), "Ziel der Weiterleitung nie angefragt");
}

#[test]
fn unreachable_server_is_no_internet() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    assert!(!probe("127.0.0.1", port, "/connecttest.txt"));
}

#[test]
fn a_dripping_portal_cannot_hold_the_service() {
    // Ein Portal, das Kopfzeilen bzw. Inhalt tropfenweise liefert, setzt das Zeitlimit von WinHTTP immer wieder
    // zurueck; der Dienst wartet trotzdem hoechstens wenige Sekunden.
    for head in ["HTTP/1.1 200 OK\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 60\r\n\r\n"] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.read(&mut [0u8; 2048]);
            let _ = s.write_all(head.as_bytes());
            let drip: &[u8] = if head.ends_with("\r\n\r\n") { b"M" } else { b"X-A: b\r\n" };
            for _ in 0..14 {
                std::thread::sleep(std::time::Duration::from_millis(700));
                if s.write_all(drip).is_err() {
                    break;
                }
            }
        });
        let t0 = std::time::Instant::now();
        assert!(!probe("127.0.0.1", port, "/connecttest.txt"));
        assert!(t0.elapsed().as_millis() < 5_500, "{:?}", t0.elapsed());
        t.join().unwrap();
    }
    // danach arbeitet die Probe wieder normal
    assert!(with_server(http("200 OK", "", "Microsoft Connect Test")).0);
}
