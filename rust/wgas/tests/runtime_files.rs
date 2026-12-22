// Laufzeitkopien der WireGuard-Bestandteile (runtime\<Kennung>\) und die Befehlszeile der eigenen Tunneldienste. Mit
// Attrappen in Temp-Ordnern; echte Dienste legt nur die CI an.
#![cfg(windows)]

use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use wgas::runtime::{self, FILES};
use wgas::tunnels::{conf_from_command, host_from_command, own_command};

struct Dirs {
    root: PathBuf,
    src: String,
    runtime: String,
}

impl Dirs {
    fn new(name: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!("wgas-rs-rt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (src, runtime) = (root.join("prog"), root.join("runtime"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&runtime).unwrap();
        for f in FILES {
            std::fs::write(src.join(f), format!("Inhalt von {f}")).unwrap();
        }
        let s = |p: PathBuf| p.to_str().unwrap().to_string();
        Dirs { src: s(src), runtime: s(runtime), root }
    }
    fn entries(&self) -> Vec<String> {
        let mut v: Vec<_> =
            std::fs::read_dir(&self.runtime).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        v.sort();
        v
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn dir_of(host: &str) -> &Path {
    Path::new(host).parent().unwrap()
}

#[test]
fn deploy_is_complete_or_absent() {
    let d = Dirs::new("complete");
    let host = runtime::deploy_in(&d.src, &d.runtime).unwrap();
    assert!(host.starts_with(&format!(r"{}\{}-", d.runtime, wgas::VERSION)) && host.ends_with(r"\wgas-tunnel.exe"));
    for f in FILES {
        assert_eq!(std::fs::read(dir_of(&host).join(f)).unwrap(), std::fs::read(Path::new(&d.src).join(f)).unwrap());
    }
    assert_eq!(d.entries().len(), 1);
    // Quelle unvollstaendig: Fehler, und der bisherige Ordner bleibt unberuehrt
    std::fs::remove_file(Path::new(&d.src).join("wireguard.dll")).unwrap();
    assert!(runtime::deploy_in(&d.src, &d.runtime).is_err());
    assert_eq!(d.entries().len(), 1);
    assert!(Path::new(&host).exists());
}

#[test]
fn same_files_are_not_copied_again() {
    let d = Dirs::new("same");
    let host = runtime::deploy_in(&d.src, &d.runtime).unwrap();
    // laufender Tunnel: Dateien offen und nicht ersetzbar
    let lock = std::fs::OpenOptions::new().read(true).share_mode(1).open(&host).unwrap();
    assert_eq!(runtime::deploy_in(&d.src, &d.runtime).unwrap(), host);
    drop(lock);
}

#[test]
fn incomplete_or_changed_runtime_is_replaced() {
    let d = Dirs::new("broken");
    let host = runtime::deploy_in(&d.src, &d.runtime).unwrap();
    std::fs::remove_file(dir_of(&host).join("tunnel.dll")).unwrap();
    assert_eq!(runtime::deploy_in(&d.src, &d.runtime).unwrap(), host);
    assert!(dir_of(&host).join("tunnel.dll").exists());
    std::fs::write(dir_of(&host).join("wireguard.dll"), b"veraendert").unwrap();
    assert_eq!(runtime::deploy_in(&d.src, &d.runtime).unwrap(), host);
    assert_eq!(std::fs::read(dir_of(&host).join("wireguard.dll")).unwrap(), b"Inhalt von wireguard.dll");
    // Rest eines abgebrochenen Kopierens stoert nicht
    let id = dir_of(&host).file_name().unwrap().to_str().unwrap().to_string();
    let tmp = Path::new(&d.runtime).join(format!(".{id}.tmp"));
    std::fs::create_dir(&tmp).unwrap();
    std::fs::write(tmp.join("tunnel.dll"), b"halb").unwrap();
    std::fs::remove_dir_all(dir_of(&host)).unwrap();
    assert_eq!(runtime::deploy_in(&d.src, &d.runtime).unwrap(), host);
    assert_eq!(d.entries(), [id]);
}

#[test]
fn new_wireguard_gets_its_own_folder() {
    let d = Dirs::new("new");
    let first = runtime::deploy_in(&d.src, &d.runtime).unwrap();
    std::fs::write(Path::new(&d.src).join("wgas-tunnel.exe"), b"neues Startprogramm").unwrap();
    let second = runtime::deploy_in(&d.src, &d.runtime).unwrap();
    let dir = |h: &str| dir_of(h).to_str().unwrap().to_string();
    assert_ne!(first, second);
    // nur das Startprogramm neu: ein laufender Tunnel muss nicht unterbrochen werden
    assert!(runtime::same_wireguard(&dir(&first), &dir(&second)));
    std::fs::write(Path::new(&d.src).join("tunnel.dll"), b"neues WireGuard").unwrap();
    let third = runtime::deploy_in(&d.src, &d.runtime).unwrap();
    assert!(!runtime::same_wireguard(&dir(&second), &dir(&third)));
    assert!(!runtime::same_wireguard(&dir(&second), r"C:\gibt\es\nicht"));
    let mut hosts = runtime::hosts_in(&d.runtime);
    hosts.sort();
    let mut want = vec![first, second, third];
    want.sort();
    assert_eq!(hosts, want);
}

#[test]
fn clean_unused_keeps_running_hosts() {
    let d = Dirs::new("clean");
    let used = runtime::deploy_in(&d.src, &d.runtime).unwrap();
    std::fs::write(Path::new(&d.src).join("tunnel.dll"), b"2").unwrap();
    let running = runtime::deploy_in(&d.src, &d.runtime).unwrap();
    std::fs::write(Path::new(&d.src).join("tunnel.dll"), b"3").unwrap();
    let unused = runtime::deploy_in(&d.src, &d.runtime).unwrap();
    // fremder Ordner hinter einer Umleitung bleibt unberuehrt
    let other = d.root.join("other");
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("tunnel.dll"), b"fremd").unwrap();
    let link = Path::new(&d.runtime).join("link");
    let ok = std::process::Command::new("cmd").args(["/d", "/c", "mklink", "/J"]).arg(&link).arg(&other).output();
    assert!(ok.unwrap().status.success());
    // laeuft noch, obwohl kein Dienst mehr darauf zeigt: bleibt vollstaendig stehen
    let lock = std::fs::OpenOptions::new().read(true).share_mode(1).open(&running).unwrap();
    runtime::clean_unused_in(&d.runtime, &[used.to_uppercase()]);
    assert!(Path::new(&used).exists());
    assert!(!dir_of(&unused).exists());
    for f in FILES {
        assert!(dir_of(&running).join(f).exists(), "{f}");
    }
    assert_eq!(std::fs::read(other.join("tunnel.dll")).unwrap(), b"fremd");
    drop(lock);
    // der ganze Laufzeitordner als Umleitung: nichts dahinter loeschen
    let junction = d.root.join("runtime2");
    let ok =
        std::process::Command::new("cmd").args(["/d", "/c", "mklink", "/J"]).arg(&junction).arg(&d.runtime).output();
    assert!(ok.unwrap().status.success());
    runtime::clean_unused_in(junction.to_str().unwrap(), &[]);
    assert!(Path::new(&used).exists());
}

#[test]
fn staged_copies_are_no_hosts() {
    let d = Dirs::new("staged");
    let host = runtime::deploy_in(&d.src, &d.runtime).unwrap();
    let tmp = Path::new(&d.runtime).join(".2.1.0-0123abcd.tmp");
    std::fs::create_dir(&tmp).unwrap();
    std::fs::write(tmp.join(runtime::HOST), b"halb").unwrap();
    assert_eq!(runtime::hosts_in(&d.runtime), [host]);
}

#[test]
fn only_files_of_the_same_owner_are_trusted() {
    let d = Dirs::new("trusted");
    let (exe, dll) = (format!(r"{}\wgas-tunnel.exe", d.src), format!(r"{}\tunnel.dll", d.src));
    let system = format!(r"{}\System32\kernel32.dll", std::env::var("SystemRoot").unwrap());
    assert!(runtime::trusted(&exe, &dll));
    assert!(runtime::trusted(&exe, &system)); // nur TrustedInstaller schreibt
    assert!(!runtime::trusted(&system, &dll)); // fremde Datei neben dem Programm
    assert!(!runtime::trusted(&exe, &format!(r"{}\fehlt", d.src)));
}

#[test]
fn longest_name_round_trip() {
    let name = format!("{}_=+.-z", "x".repeat(26));
    assert_eq!(name.len(), 32);
    let host = r"C:\Program Files\WgAutoSwitch\runtime\2.1.0-0123abcd\wgas-tunnel.exe";
    let conf = format!(r"C:\ProgramData\WgAutoSwitch\tunnels\{name}.conf.dpapi");
    let cmd = own_command(host, &conf);
    assert_eq!(cmd, format!("\"{host}\" /service \"{conf}\""));
    assert_eq!(conf_from_command(&cmd).as_deref(), Some(conf.as_str()));
    assert_eq!(host_from_command(&cmd).as_deref(), Some(host));
    // Dienst der WireGuard-App, mit und ohne Anfuehrungszeichen
    let app = r#""C:\Program Files\WireGuard\wireguard.exe" /tunnelservice "D:\a b\x.conf.dpapi""#;
    assert_eq!(conf_from_command(app).as_deref(), Some(r"D:\a b\x.conf.dpapi"));
    assert_eq!(conf_from_command(r"C:\W\wireguard.exe /tunnelservice C:\x.conf").as_deref(), Some(r"C:\x.conf"));
    // "/service" im Pfad des Programms ist kein Argument
    assert_eq!(
        conf_from_command(r#""C:\a/service x\wgas-tunnel.exe" /service "C:\t.conf.dpapi""#).as_deref(),
        Some(r"C:\t.conf.dpapi")
    );
    for bad in [
        "",
        "\"",
        "\"C:\\x.exe\"",
        "\"C:\\x.exe\" /service",
        "\"C:\\x.exe\" /service \"\"",
        "\"C:\\x.exe\" /other \"C:\\y\"",
    ] {
        assert_eq!(conf_from_command(bad), None, "{bad}");
    }
}
