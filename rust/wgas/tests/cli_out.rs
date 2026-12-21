// Ausgabe-Modi der Kommandozeile (wie Out/Err/Warn und wmain in src/wgas.cpp).
use wgas::cli::out::{GUI_BUF_UNITS, Mode, Output};

#[test]
fn gui_buffer_caps_at_8k() {
    let mut o = Output::new(Mode::Gui);
    let line = "x".repeat(1000);
    for _ in 0..20 {
        o.out(&line);
    }
    // wie g_guiOut[8192] mit _TRUNCATE: hoechstens 8191 Zeichen, der Rest faellt weg
    assert_eq!(o.buffer().len(), GUI_BUF_UNITS - 1);
    assert_eq!(GUI_BUF_UNITS, 8192);
    // Zeichen ausserhalb der BMP zaehlen als zwei UTF-16-Einheiten
    let mut o = Output::new(Mode::Silent);
    o.out("\u{1F680}");
    assert_eq!(o.buffer().len(), 2);
}

#[test]
fn err_and_warn_set_flags() {
    let mut o = Output::new(Mode::Silent);
    assert!(!o.had_error() && !o.had_warning());
    o.out("ok\n");
    assert!(!o.had_error() && !o.had_warning());
    o.warn("WARNUNG: x\n");
    assert!(o.had_warning() && !o.had_error());
    o.err("Fehler: y\n");
    assert!(o.had_error());
    assert_eq!(String::from_utf16_lossy(o.buffer()), "ok\nWARNUNG: x\nFehler: y\n");
}

#[cfg(windows)]
#[test]
fn silent_uses_ansi_codepage() {
    // --silent: wie WideCharToMultiByte(CP_ACP); "ü" ist in jeder westlichen ANSI-Codepage ein Byte (0xFC)
    let bytes = wgas::cli::out::to_ansi(&"Grüsse".encode_utf16().collect::<Vec<u16>>());
    if unsafe { windows_sys::Win32::Globalization::GetACP() } == 1252 {
        assert_eq!(bytes, b"Gr\xFCsse");
    } else {
        assert!(!bytes.is_empty());
    }
}

#[cfg(windows)]
#[test]
fn paths_like_init_paths() {
    let p = wgas::store::paths::Paths::init().expect("ProgramFiles/ProgramData");
    let pd = std::env::var("ProgramData").unwrap();
    let pf = std::env::var("ProgramFiles").unwrap();
    assert_eq!(p.cfg, format!(r"{pd}\WgAutoSwitch\config.ini"));
    assert_eq!(p.tun_dir, format!(r"{pd}\WgAutoSwitch\tunnels"));
    assert_eq!(p.exe, format!(r"{pf}\WgAutoSwitch\wgas.exe"));
    assert_eq!(p.wg_exe, format!(r"{pf}\WireGuard\wireguard.exe"));
}

#[test]
fn redirected_console_text_is_utf16_with_crlf() {
    // wie _O_U16TEXT (Textmodus): jedes LF wird CR LF, UTF-16 LE ohne BOM
    use wgas::cli::out::u16_text_bytes;
    assert_eq!(u16_text_bytes("a\nü"), vec![b'a', 0, b'\r', 0, b'\n', 0, 0xFC, 0]);
    assert_eq!(u16_text_bytes("x\r\n"), vec![b'x', 0, b'\r', 0, b'\r', 0, b'\n', 0]);
    assert_eq!(u16_text_bytes("\u{1F680}"), vec![0x3D, 0xD8, 0x80, 0xDE]);
}
