// unnecessary_cast: WChar ist unter Linux 32 Bit.
#![allow(clippy::unnecessary_cast)]
// Dateiname ohne "update": Windows startet update*.exe sonst nur mit Adminrechten (Installer-Erkennung).
// Parser der Update-Pruefung (bis 1.9 update.cpp/common.cpp; Faelle aus tests/test_parsers.cpp).
use wgas_core::WChar;
use wgas_core::ffi::*;
use wgas_core::text::{w, wstr};
use wgas_core::update::*;

const REPO: &str = "benerages/wg-autoswitch";
const BASE: &str = "https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/";

#[cfg(windows)]
fn s(buf: &[WChar]) -> String {
    char::decode_utf16(wstr(buf).iter().copied()).map(|r| r.unwrap_or('\u{fffd}')).collect()
}

#[cfg(not(windows))]
fn s(buf: &[WChar]) -> String {
    wstr(buf).iter().map(|&c| char::from_u32(c as u32).unwrap_or('\u{fffd}')).collect()
}

fn parse(js: &str, arch: &str) -> Box<UpdateInfo> {
    let mut u = Box::new(UpdateInfo::zeroed());
    parse_release_json(js.as_bytes(), &w(arch), &w(REPO), &mut u);
    u
}

fn asset(url: &str) -> String {
    format!("{{\"browser_download_url\": \"{url}\"}}")
}

#[test]
fn valid_release() {
    let js = format!(
        "{{ \"tag_name\": \"v1.6.0\", \"html_url\": \"https://github.com/{REPO}/releases/tag/v1.6.0\",\
         \"body\": \"Fix \\u00fc & \\uD83D\\uDE80 & nul\\u0000tail\", \"assets\": [\
         {{\"name\": \"x\", \"size\": 123, \"uploader\": {{\"login\": \"x\"}}, \"browser_download_url\": \"{BASE}wg-autoswitch-1.6.0-windows-arm64.msi\"}},\
         {{\"browser_download_url\": \"{BASE}wg-autoswitch-1.6.0-windows-x64.msi\", \"state\": \"uploaded\"}},\
         {}, {}, {} ] }}",
        asset(&format!("{BASE}wg-autoswitch-1.6.0-windows-x64.zip")),
        asset(&format!("{BASE}SHA256SUMS.txt")),
        asset(&format!("{BASE}SHA256SUMS.txt.sig"))
    );
    let u = parse(&js, "x64");
    assert_eq!(s(&u.tag), "v1.6.0");
    assert_eq!(s(&u.page_url), format!("https://github.com/{REPO}/releases/tag/v1.6.0"));
    assert_eq!(s(&u.notes), "Fix \u{fc} & \u{1f680} & nul?tail");
    assert_eq!(s(&u.pkg_url), format!("{BASE}wg-autoswitch-1.6.0-windows-x64.msi"));
    assert_eq!(s(&u.pkg_name), "wg-autoswitch-1.6.0-windows-x64.msi");
    assert_eq!(s(&u.sums_url), format!("{BASE}SHA256SUMS.txt"));
    assert_eq!(s(&u.sig_url), format!("{BASE}SHA256SUMS.txt.sig"));
    assert_eq!(s(&parse(&js, "arm64").pkg_name), "wg-autoswitch-1.6.0-windows-arm64.msi");
}

#[test]
fn foreign_and_nested_urls_are_ignored() {
    let bad = [
        "https://evil.example/x/wg-autoswitch-1.6.0-windows-x64.msi".to_string(),
        format!("https://github.com.evil.example/{REPO}/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi"),
        "https://github.com/benerages/wg-autoswitch-evil/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi"
            .to_string(),
        format!("http://github.com/{REPO}/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi"),
        "https://evil.example/v1.6.0/SHA256SUMS.txt".to_string(),
    ];
    let list: Vec<String> = bad.iter().map(|b| asset(b)).collect();
    let u = parse(&format!("{{\"assets\": [{}]}}", list.join(",")), "x64");
    assert!(wstr(&u.pkg_url).is_empty() && wstr(&u.sums_url).is_empty());
    // verschachtelte Felder hinter den echten ueberschreiben nichts
    let js = format!(
        "{{\"tag_name\": \"v1.6.0\", \"assets\": [{{\"browser_download_url\": \"{BASE}SHA256SUMS.txt\",\
         \"uploader\": {{\"browser_download_url\": \"https://github.com/{REPO}/releases/download/v9.9.9/SHA256SUMS.txt\"}}}}],\
         \"author\": {{\"tag_name\": \"v9.9.9\", \"assets\": [{}]}}, \"reactions\": [{{\"tag_name\": \"v9\"}}, \"x\", 1, true, null]}}",
        asset(&format!("https://github.com/{REPO}/releases/download/v9.9.9/wg-autoswitch-9.9.9-windows-x64.msi"))
    );
    let u = parse(&js, "x64");
    assert_eq!(s(&u.tag), "v1.6.0");
    assert_eq!(s(&u.sums_url), format!("{BASE}SHA256SUMS.txt"));
    assert!(wstr(&u.pkg_url).is_empty());
}

#[test]
fn path_tricks_are_rejected() {
    for b in [
        "v1.6.0/../wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/%2e%2e/wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0%2F..%2Fx/wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/x%5Cwg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0\\\\..\\\\wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/extra/wg-autoswitch-1.6.0-windows-x64.msi",
        "/wg-autoswitch-1.6.0-windows-x64.msi",
        "wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi?x=1",
        "./wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/x/../SHA256SUMS.txt",
        "../SHA256SUMS.txt",
    ] {
        let u = parse(
            &format!("{{\"assets\": [{}]}}", asset(&format!("https://github.com/{REPO}/releases/download/{b}"))),
            "x64",
        );
        assert!(wstr(&u.pkg_url).is_empty() && wstr(&u.sums_url).is_empty(), "{b}");
    }
}

#[test]
fn stray_brace_in_assets_terminates() {
    let js = format!(
        "{{\"tag_name\": \"v1.6.0\", \"assets\":[ \"x\": \"y\" }} , }} {} ]}}",
        asset(&format!("{BASE}SHA256SUMS.txt"))
    );
    let u = parse(&js, "x64");
    assert_eq!(s(&u.sums_url), format!("{BASE}SHA256SUMS.txt"));
}

#[test]
fn truncated_json_is_rejected_without_panic() {
    let full = format!(
        "{{\"tag_name\": \"v1.6.0\", \"body\": \"x\\uD83D\\uDE80\\\\\", \"assets\": [{}, {}]}}",
        asset(&format!("{BASE}wg-autoswitch-1.6.0-windows-x64.msi")),
        asset(&format!("{BASE}SHA256SUMS.txt"))
    );
    for n in 0..full.len() {
        let mut u = Box::new(UpdateInfo::zeroed());
        parse_release_json(&full.as_bytes()[..n], &w("x64"), &w(REPO), &mut u);
        let sums = s(&u.sums_url);
        assert!(sums.is_empty() || sums == format!("{BASE}SHA256SUMS.txt"), "{n}");
    }
    // beliebige Bytes, auch ungueltiges UTF-8
    let mut bytes: Vec<u8> = (0..=255u8).collect();
    bytes.extend_from_slice(b"{\"body\": \"\xff\xfe\x80 ok\"}");
    let mut u = Box::new(UpdateInfo::zeroed());
    parse_release_json(&bytes, &w("x64"), &w(REPO), &mut u);
    let mut u = Box::new(UpdateInfo::zeroed());
    parse_release_json(b"{\"body\": \"\xc3\x28 \xc3\xa4\"}", &w("x64"), &w(REPO), &mut u);
    assert_eq!(s(&u.notes), "\u{fffd}( \u{e4}");
}

#[test]
fn json_unicode_escape_at_end_of_input() {
    assert!(wstr(&parse("{\"body\": \"a\\u12", "x64").notes).is_empty()); // ohne Stringende: nichts
    assert!(wstr(&parse("{\"body\": \"a\\", "x64").notes).is_empty());
    assert_eq!(s(&parse("{\"body\": \"a\\uD83D\"}", "x64").notes), "a?");
    assert_eq!(s(&parse("{\"body\": \"a\\uD83D\\u0041\"}", "x64").notes), "a?A");
    assert_eq!(s(&parse("{\"body\": \"a\\uDE80\"}", "x64").notes), "a?");
    assert_eq!(s(&parse("{\"body\": \"a\\u00zz\"}", "x64").notes), "a?00zz");
    assert_eq!(s(&parse("{\"body\": \"a\\q\\/\\\"\"}", "x64").notes), "aq/\"");
}

#[test]
fn long_values_are_truncated() {
    let long = "x".repeat(5000);
    let u = parse(&format!("{{\"tag_name\": \"{long}\", \"body\": \"{long}\"}}"), "x64");
    assert_eq!((wstr(&u.tag).len(), wstr(&u.notes).len()), (31, 1199));
}

#[test]
fn msi_package_names() {
    let p = |n: &str, a: &str| parse_msi_package_name(&w(n), &w(a));
    assert_eq!(p("wg-autoswitch-1.7.0-windows-x64.msi", "x64"), Some([1, 7, 0]));
    assert_eq!(p("WG-AutoSwitch-1.10.12-windows-arm64.msi", "arm64"), Some([1, 10, 12]));
    for (n, a) in [
        ("wg-autoswitch-1.7.0-windows-x64.msi", "arm64"),
        ("wg-autoswitch-1.7.0-windows-x64.zip", "x64"),
        ("wg-autoswitch-1.7.0-windows-x64.msi.exe", "x64"),
        ("wg-autoswitch-1.7-windows-x64.msi", "x64"),
        ("wg-autoswitch-v1.7.0-windows-x64.msi", "x64"),
        ("wg-autoswitch-1.7.0-dev-abc-windows-x64.msi", "x64"),
        ("evil-wg-autoswitch-1.7.0-windows-x64.msi", "x64"),
        ("wg-autoswitch-1.7.0-windows-x64.msi ", "x64"),
        ("wg-autoswitch-1.7.0-windows-X64.msi", "x64"),
        ("", "x64"),
    ] {
        assert_eq!(p(n, a), None, "{n} {a}");
    }
    let long_arch = "a".repeat(40);
    assert_eq!(p(&format!("wg-autoswitch-1.7.0-windows-{long_arch}.msi"), &long_arch), None);
}

#[test]
fn sha256sums() {
    let sums = b"\xEF\xBB\xBF0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  wg-autoswitch-1.6.0-windows-arm64.msi\r\n\
fedcba9876543210FEDCBA9876543210fedcba9876543210fedcba9876543210 *wg-autoswitch-1.6.0-windows-x64.msi\r\n\
zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  bad.zip\r\n";
    let h = |f: &str| parse_sha256sums(sums, &w(f)).map(|h| String::from_utf8(h.to_vec()).unwrap());
    assert_eq!(h("wg-autoswitch-1.6.0-windows-arm64.msi").unwrap(), "0123456789abcdef".repeat(4));
    assert_eq!(
        h("wg-autoswitch-1.6.0-windows-x64.msi").unwrap(),
        "fedcba9876543210FEDCBA9876543210fedcba9876543210fedcba9876543210"
    );
    assert_eq!(h("bad.zip"), None);
    assert_eq!(h("missing.zip"), None);
    assert_eq!(h(""), None);
    assert_eq!(h(&"x".repeat(200)), None);
    // Name muss genau passen; Text nach einem Nullzeichen zaehlt nicht
    assert_eq!(h("wg-autoswitch-1.6.0-windows-arm64"), None);
    let mut t = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  a.msi\n".to_vec();
    t.insert(10, 0);
    assert_eq!(parse_sha256sums(&t, &w("a.msi")), None);
}

#[test]
fn ffi_exports() {
    let mut out = [0 as WChar; 80];
    let sums = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  a.msi\n";
    let f = {
        let mut v = w("a.msi");
        v.push(0);
        v
    };
    let arch = {
        let mut v = w("x64");
        v.push(0);
        v
    };
    let name = {
        let mut v = w("wg-autoswitch-2.0.1-windows-x64.msi");
        v.push(0);
        v
    };
    let mut ver = [0u32; 3];
    unsafe {
        assert!(wgas_parse_sha256sums(sums.as_ptr(), sums.len(), f.as_ptr(), out.as_mut_ptr(), out.len()));
        assert_eq!(wstr(&out).len(), 64);
        assert!(!wgas_parse_sha256sums(sums.as_ptr(), sums.len(), f.as_ptr(), out.as_mut_ptr(), 64));
        // ohne Text: false, Ausgabe unveraendert (wie 1.9)
        assert!(!wgas_parse_sha256sums(core::ptr::null(), 0, f.as_ptr(), out.as_mut_ptr(), out.len()));
        // unbekannte Datei: false, Ausgabe leer
        let other = {
            let mut v = w("b.msi");
            v.push(0);
            v
        };
        assert!(!wgas_parse_sha256sums(sums.as_ptr(), sums.len(), other.as_ptr(), out.as_mut_ptr(), out.len()));
        assert_eq!(out[0], 0);
        assert!(wgas_parse_msi_package_name(name.as_ptr(), arch.as_ptr(), ver.as_mut_ptr()));
        assert_eq!(ver, [2, 0, 1]);
        assert!(!wgas_parse_msi_package_name(core::ptr::null(), arch.as_ptr(), ver.as_mut_ptr()));
        let mut u = Box::new(UpdateInfo::zeroed());
        let repo = {
            let mut v = w(REPO);
            v.push(0);
            v
        };
        let js = format!("{{\"assets\": [{}]}}", asset(&format!("{BASE}SHA256SUMS.txt")));
        wgas_parse_release_json(js.as_ptr(), js.len(), arch.as_ptr(), repo.as_ptr(), &mut *u);
        assert_eq!(s(&u.sums_url), format!("{BASE}SHA256SUMS.txt"));
        wgas_parse_release_json(core::ptr::null(), 0, arch.as_ptr(), repo.as_ptr(), &mut *u);
        let mut l = [0u32; 10];
        wgas_update_layout(l.as_mut_ptr());
        assert_eq!(l[0] as usize, core::mem::size_of::<UpdateInfo>());
    }
}

#[test]
fn missing_arch_or_repo_accepts_nothing() {
    // ohne Architektur kein Paket (1.9: ParseMsiPackageName mit arch == nullptr -> false)
    assert_eq!(parse_msi_package_name(&w("wg-autoswitch-1.0.0-windows-.msi"), &[]), None);
    let js = format!(
        "{{\"assets\": [{}, {}]}}",
        asset("https://github.com/benerages/wg-autoswitch/releases/download/v1/wg-autoswitch-1.0.0-windows-.msi"),
        asset("https://github.com//releases/download/v1/SHA256SUMS.txt")
    );
    let mut u = Box::new(UpdateInfo::zeroed());
    parse_release_json(js.as_bytes(), &[], &w(REPO), &mut u);
    assert!(wstr(&u.pkg_url).is_empty());
    parse_release_json(js.as_bytes(), &w("x64"), &[], &mut u);
    assert!(wstr(&u.sums_url).is_empty()); // ohne Repository keine Adresse
}
