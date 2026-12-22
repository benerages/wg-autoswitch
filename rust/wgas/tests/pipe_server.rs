// Pipe-Server (PipeCreate/PipeListen/PipeOnEvent/PipeReset in src/wgas.cpp) mit eigenem Namen: eine Anfrage, eine
// Antwort je Verbindung; zu lange Anfragen trennen ohne Antwort; der Name kann nur einmal belegt werden.
#![cfg(windows)]
use std::thread;
use wgas::pipe::server::{PipeServer, Step};
use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};
use windows_sys::Win32::System::Pipes::{
    PIPE_READMODE_MESSAGE, SetNamedPipeHandleState, TransactNamedPipe, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Client: Anfrage senden, Antwort oder Win32-Fehler.
fn client(name: &str, req: &str) -> Result<String, u32> {
    let n = wide(name);
    unsafe {
        WaitNamedPipeW(n.as_ptr(), 5000);
        let h = CreateFileW(
            n.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(GetLastError());
        }
        let mode = PIPE_READMODE_MESSAGE;
        SetNamedPipeHandleState(h, &mode, std::ptr::null(), std::ptr::null());
        let r: Vec<u16> = req.encode_utf16().collect();
        let mut out = vec![0u16; 32768];
        let mut got = 0u32;
        let ok = TransactNamedPipe(
            h,
            r.as_ptr().cast(),
            (r.len() * 2) as u32,
            out.as_mut_ptr().cast(),
            65534,
            &mut got,
            std::ptr::null_mut(),
        );
        let e = GetLastError();
        CloseHandle(h);
        if ok == 0 {
            return Err(e);
        }
        Ok(String::from_utf16_lossy(&out[..got as usize / 2]))
    }
}

/// Server-Schleife, bis `n` Verbindungen beendet sind; Antwort = "echo:" + Anfrage.
fn serve(srv: &mut PipeServer, mut n: usize) -> Vec<Option<usize>> {
    let mut seen = Vec::new();
    while n > 0 {
        assert_eq!(unsafe { WaitForSingleObject(srv.event(), 10_000) }, 0, "Zeitlimit");
        match srv.on_event() {
            Step::Request(bytes) => {
                seen.push(Some(bytes.len()));
                let text = String::from_utf16_lossy(
                    &bytes.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect::<Vec<_>>(),
                );
                srv.respond(&format!("echo:{text}"));
            }
            Step::Closed => n -= 1,
            Step::Rejected => {
                seen.push(None);
                n -= 1;
            }
            Step::ArmIdle | Step::None => {}
        }
    }
    seen
}

#[test]
fn one_transaction_per_connection_and_limits() {
    let name = format!(r"\\.\pipe\wgas-rs-test-{}", std::process::id());
    let mut srv = PipeServer::new(&name).unwrap();
    srv.create().unwrap();
    // zweiter Server mit demselben Namen: abgelehnt (erste Instanz, Schutz vor Vorab-Belegung)
    let mut other = PipeServer::new(&name).unwrap();
    assert!(other.create().is_err());

    let n2 = name.clone();
    let c = thread::spawn(move || {
        let a = client(&n2, "status");
        let b = client(&n2, &"x".repeat(511));
        let c = client(&n2, &"x".repeat(512));
        (a, b, c)
    });
    let seen = serve(&mut srv, 3);
    let (a, b, c) = c.join().unwrap();
    assert_eq!(a.unwrap(), "echo:status");
    assert_eq!(b.unwrap().len(), 5 + 511);
    assert!(c.is_err(), "512 Zeichen: Verbindung ohne Antwort getrennt");
    assert_eq!(seen, vec![Some(6 * 2), Some(511 * 2), None]);
}
