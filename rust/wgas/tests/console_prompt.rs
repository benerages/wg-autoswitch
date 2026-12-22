// Passwort-Eingabe an einer echten Konsole: nichts davon erscheint auf dem Bildschirm, und nach der Eingabe wie nach
// Strg+C ist das Echo wieder an. Der Test startet sich selbst in einer neuen, unsichtbaren Konsole, tippt dort und liest
// den Bildschirminhalt aus.
#![cfg(windows)]

use std::os::windows::process::CommandExt;
use wgas::cli::password::{Purpose, get};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
use windows_sys::Win32::System::Console::*;
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, ExitProcess};

const CHILD: &str = "WGAS_CONSOLE_TEST";

/// Startet `case` in eigener Konsole; Ergebnis: was der Kindprozess in die Datei schrieb.
fn run(case: &str) -> String {
    let file = std::env::temp_dir().join(format!("wgas-rs-console-{case}-{}", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child", "--nocapture", "--test-threads=1"])
        .env(CHILD, format!("{case}|{}", file.display()))
        .creation_flags(CREATE_NO_WINDOW) // eigene Konsole ohne Fenster
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..300 {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    let text = std::fs::read_to_string(&file).unwrap_or_else(|_| "kein Ergebnis".into());
    let _ = std::fs::remove_file(&file);
    text
}

#[test]
fn password_is_never_shown() {
    // zweimal gleich: angenommen, Umlaut und Zeichen ausserhalb der BMP eingeschlossen
    let r = run("same");
    assert!(r.contains("Ergebnis: Some(\"Gehe\u{ef}m \u{1F511}77\")"), "{r}");
    assert!(r.contains("Echo: an") && r.contains("Abfragen: 2"), "{r}");
    assert!(!r.contains("Bildschirm zeigt das Passwort"), "{r}");
    // verschieden: abgelehnt
    let r = run("different");
    assert!(r.contains("Ergebnis: None") && r.contains("Echo: an") && r.contains("Abfragen: 2"), "{r}");
    assert!(!r.contains("Bildschirm zeigt das Passwort"), "{r}");
    // zu kurz: keine zweite Abfrage
    let r = run("short");
    assert!(r.contains("Ergebnis: None") && r.contains("Echo: an") && r.contains("Abfragen: 1"), "{r}");
}

#[test]
fn ctrl_c_brings_the_echo_back() {
    let r = run("ctrlc");
    assert!(r.contains("waehrend der Eingabe: aus") && r.contains("nach Strg+C: an"), "{r}");
}

// ------------------------------------------------------------------ Kindprozess mit eigener Konsole

fn open(name: &str) -> HANDLE {
    let w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let access = GENERIC_READ | GENERIC_WRITE;
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    let null = std::ptr::null_mut();
    let h = unsafe { CreateFileW(w.as_ptr(), access, share, std::ptr::null(), OPEN_EXISTING, 0, null) };
    assert_ne!(h, INVALID_HANDLE_VALUE);
    h
}

fn echo_on() -> bool {
    let mut mode = 0;
    assert_ne!(unsafe { GetConsoleMode(open("CONIN$"), &mut mode) }, 0);
    mode & ENABLE_ECHO_INPUT != 0
}

fn type_text(text: &str) {
    let input = open("CONIN$");
    for unit in text.encode_utf16() {
        for down in [1, 0] {
            let mut rec: INPUT_RECORD = unsafe { std::mem::zeroed() };
            rec.EventType = KEY_EVENT as u16;
            let key = KEY_EVENT_RECORD {
                bKeyDown: down,
                wRepeatCount: 1,
                wVirtualKeyCode: if unit == 13 { 13 } else { 0 },
                wVirtualScanCode: 0,
                uChar: KEY_EVENT_RECORD_0 { UnicodeChar: unit },
                dwControlKeyState: 0,
            };
            rec.Event.KeyEvent = key;
            let mut n = 0;
            assert_ne!(unsafe { WriteConsoleInputW(input, &rec, 1, &mut n) }, 0);
        }
    }
}

fn screen() -> String {
    let out = open("CONOUT$");
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    assert_ne!(unsafe { GetConsoleScreenBufferInfo(out, &mut info) }, 0);
    let len = info.dwSize.X as u32 * (info.dwCursorPosition.Y as u32 + 1);
    let mut buf = vec![0u16; len as usize];
    let mut n = 0;
    let start = COORD { X: 0, Y: 0 };
    assert_ne!(unsafe { ReadConsoleOutputCharacterW(out, buf.as_mut_ptr(), len, start, &mut n) }, 0);
    String::from_utf16_lossy(&buf[..n as usize])
}

/// Wartet, bis die Abfrage laeuft (Echo aus).
fn wait_for_prompt() {
    for _ in 0..100 {
        if !echo_on() {
            std::thread::sleep(std::time::Duration::from_millis(200));
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("keine Abfrage");
}

static RESULT_FILE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Laeuft nach dem Handler der Abfrage (zuletzt angemeldet = zuerst gerufen) und haelt den Zustand danach fest.
unsafe extern "system" fn after_ctrl_c(_: u32) -> i32 {
    let text = format!("waehrend der Eingabe: aus\nnach Strg+C: {}\n", if echo_on() { "an" } else { "aus" });
    let _ = std::fs::write(RESULT_FILE.get().unwrap(), text);
    unsafe { ExitProcess(0) }
}

#[test]
fn child() {
    let Ok(job) = std::env::var(CHILD) else { return }; // nur im Kindprozess
    let (case, file) = job.split_once('|').unwrap();
    RESULT_FILE.set(file.to_string()).unwrap();
    unsafe {
        SetStdHandle(STD_INPUT_HANDLE, open("CONIN$"));
        SetStdHandle(STD_OUTPUT_HANDLE, open("CONOUT$"));
        SetStdHandle(STD_ERROR_HANDLE, open("CONOUT$"));
    }
    assert!(echo_on());
    let secret = "Gehe\u{ef}m \u{1F511}77";
    if case == "ctrlc" {
        // ein uebergeordneter Prozess kann Strg+C abgeschaltet haben; das vererbt sich
        unsafe {
            SetConsoleCtrlHandler(None, 0);
            SetConsoleCtrlHandler(Some(after_ctrl_c), 1);
        }
        std::thread::spawn(|| {
            wait_for_prompt();
            unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) };
        });
        get(None, Purpose::Backup);
        std::thread::sleep(std::time::Duration::from_secs(5));
        return;
    }
    let lines = match case {
        "same" => vec![secret, secret],
        "different" => vec!["Testpasswort1", "Testpasswort2"],
        _ => vec!["kurz"],
    };
    let typed = lines.clone().into_iter().map(String::from).collect::<Vec<_>>();
    let typist = std::thread::spawn(move || {
        for line in typed {
            wait_for_prompt();
            type_text(&line);
            std::thread::sleep(std::time::Duration::from_millis(300));
            type_text("\r");
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
    });
    let pw = get(None, Purpose::Backup).map(|p| String::from_utf8(p.to_vec()).unwrap());
    typist.join().unwrap();
    // die Abfragetexte muessen lesbar sein ("Abfragen"), sonst bewiese ein leerer Bildschirm nichts
    let shown = screen();
    let leaked = ["Gehe", "77", "Testpasswort", "kurz"].iter().any(|s| shown.contains(s));
    let mut report = format!("Ergebnis: {pw:?}\nEcho: {}\n", if echo_on() { "an" } else { "aus" });
    let questions = shown.matches("Passwort f\u{fc}r die Sicherung:").count()
        + shown.matches("Passwort wiederholen:").count()
        + shown.matches("Password for the backup:").count()
        + shown.matches("Repeat password:").count();
    report += &format!("Abfragen: {questions}\n");
    if leaked {
        report += "Bildschirm zeigt das Passwort\n";
    }
    report += &format!("Bildschirm: {}\n", shown.split_whitespace().collect::<Vec<_>>().join(" "));
    std::fs::write(file, report).unwrap();
}
