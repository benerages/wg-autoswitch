// unnecessary_cast: WChar ist unter Linux 32 Bit.
#![allow(clippy::unnecessary_cast)]
// Status-Antwort der Pipe (bis 1.9 ParseStatus in common.cpp; Faelle aus tests/test_parsers.cpp).
use wgas_core::WChar;
use wgas_core::ffi::*;
use wgas_core::status::*;
use wgas_core::text::{w, wstr};
use wgas_core::types::*;
use wgas_core::validate::str_eq;

fn parse(text: &str, m: &mut StatusModel) {
    parse_status(&w(text), m);
}

fn model() -> Box<StatusModel> {
    Box::new(StatusModel::zeroed())
}

fn s(buf: &[WChar]) -> String {
    char::decode_utf16(wstr(buf).iter().map(|&c| c as u16)).map(|r| r.unwrap_or('?')).collect()
}

#[test]
fn full_response() {
    let mut m = model();
    parse(
        "V\t2\nSEQ\t42\nVER\t1.5.1\nSVC\tmanual\t0\twg-office\nCFG\t1\t\nOPT\t3000\t1\t0\twg-home\n\
         TARGET\twg-home\t0\t0\t1\nCONN\t4\nWHY\ttest reason\n\
         IF\t2\tWLAN\t00:11:22:33:44:55\thome.lan\tMeinWLAN\taa:bb:cc:dd:ee:ff\thome\n\
         TUN\twg-home\t3\t1024\t2048\n\
         RULE\thome\t2\tMeinWLAN\taa:bb:cc:dd:ee:ff\t00:11:22:33:44:55\thome.lan\tnone\n",
        &mut m,
    );
    assert_eq!(m.state_seq, 42);
    assert_eq!(s(&m.svc_version), "1.5.1");
    assert_eq!((s(&m.mode).as_str(), s(&m.manual_tunnel).as_str()), ("manual", "wg-office"));
    assert!(m.cfg_valid && m.cfg.debounce_ms == 3000 && m.cfg.no_network_on && !m.cfg.captive_wait);
    assert!(str_eq(&m.target, &w("wg-home")) && !m.captive && !m.failsafe && m.conflict);
    assert_eq!(m.conn, 4);
    assert_eq!(s(&m.why), "test reason");
    assert_eq!(m.n_if, 1);
    let f = &m.ifs[0];
    assert!(f.kind == IfKind::WIFI && f.has_mac && f.has_ssid && f.has_bssid && !f.ssid_lossy);
    assert_eq!(
        (s(&f.alias).as_str(), s(&f.ssid).as_str(), s(&f.dns_suffix).as_str()),
        ("WLAN", "MeinWLAN", "home.lan")
    );
    assert_eq!(f.gw_mac, [0, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert_eq!(s(&m.if_rule[0]), "home");
    assert_eq!((m.n_tun, m.tun[0].state, m.tun[0].rx, m.tun[0].tx), (1, 3, 1024, 2048));
    assert_eq!(s(&m.tun[0].name), "wg-home");
    assert_eq!((m.cfg.rule_count, m.cfg.rules[0].tunnel), (1, K_NO_TUNNEL));
    let r = &m.cfg.rules[0];
    assert!(r.has_kind && r.kind == IfKind::WIFI && r.has_ssid && r.has_bssid && r.has_mac && r.has_dns);
    // aelterer Dienst ohne SNAP/PORTAL/CAPTIVETO/TUNOK: gueltig, kein Portal
    assert!(m.snap_ok && m.tun_list_ok && !m.portal && !m.captive_expired);
}

#[test]
fn status_reset_between_calls() {
    let mut m = model();
    parse(
        "V\t3\nSEQ\t9\nSVC\tpaused\t123\twg-x\nCFG\t1\tkaputt\nTARGET\twg-home\t1\t1\t1\nSNAP\t0\nPORTAL\t1\n\
         CAPTIVETO\t1\nTUNOK\t0\nPLOGIN\t120\nPLEND\t7\t4\nHEALTH\t9\t4\twg-home\nFALLBACK\t1\twg-home\n\
         GUARD\t1\t2\t5\t1\t1\nSTART\t11001\t25\nCONN\t4\nWHY\tx\nVER\t1.9.1\nOPT\t3000\t1\t1\twg-home\nOPT2\t0\twg-b\n\
         IF\t1\tLAN\t\t\t\t\t\nTUN\ta\t3\t1\t1\nRULE\tr\t1\t\t\t\t\twg-c\n",
        &mut m,
    );
    assert!(m.proto_newer && m.guard_known && m.fallback_active && m.n_if == 1 && m.n_tun == 1);
    assert_eq!((m.start_err, m.start_retry), (11001, 25));
    parse("CONN\t2\n", &mut m);
    assert!(!m.proto_newer && m.proto_major == 0);
    assert_eq!(m.state_seq, 9); // SEQ bleibt (Ping-Pong-Zaehler), wie in 1.9
    assert!(wstr(&m.mode).is_empty() && wstr(&m.manual_tunnel).is_empty() && m.paused_until == 0);
    assert!(!m.cfg_valid && wstr(&m.cfg_err).is_empty() && wstr(&m.target).is_empty());
    assert!(!m.captive && !m.failsafe && !m.conflict && m.snap_ok && !m.portal && !m.captive_expired && m.tun_list_ok);
    assert_eq!((m.portal_login_left, m.portal_end_seq, m.portal_end_reason), (0, 0, 0));
    assert_eq!((m.start_err, m.start_retry), (0, 0));
    assert_eq!((m.health_seq, m.health_event), (0, 0));
    assert!(wstr(&m.health_tunnel).is_empty() && !m.fallback_active && wstr(&m.fallback_from).is_empty());
    assert!(!m.guard_known && !m.guard_active && !m.guard_failed && m.guard_seq == 0 && m.guard_event == 0);
    assert_eq!(m.conn, 2);
    assert!(wstr(&m.why).is_empty() && wstr(&m.svc_version).is_empty());
    assert_eq!((m.n_if, m.n_tun, m.cfg.rule_count, m.cfg.tunnel_count), (0, 0, 0, 0));
    assert!(m.cfg.health_check && m.cfg.fallback_tunnel == K_NO_TUNNEL && m.cfg.leak_mode == LeakMode::SWITCHING);
    assert_eq!(m.cfg.debounce_ms, 2500);
}

#[test]
fn status_fields_at_capacity_are_truncated_and_terminated() {
    let mut m = model();
    let long = |n: usize| "x".repeat(n);
    parse(
        &format!(
            "SVC\t{}\t0\t{}\nVER\t{}\nCFG\t0\t{}\nTARGET\t{}\t0\t0\t0\nWHY\t{}\nHEALTH\t1\t1\t{}\nFALLBACK\t1\t{}\n\
             IF\t0\t{}\t\t{}\t{}\t\t{}\nTUN\t{}\t0\t0\t0\nRULE\t{}\t-1\t{}\t\t\t{}\tnone\n",
            long(16),
            long(33),
            long(16),
            long(512),
            long(33),
            long(768),
            long(33),
            long(33),
            long(64),
            long(256),
            long(33),
            long(48),
            long(33),
            long(48),
            long(33),
            long(256)
        ),
        &mut m,
    );
    // Hoechstens Kapazitaet - 1 Zeichen, immer nullterminiert
    assert_eq!(wstr(&m.mode).len(), 15);
    assert_eq!(wstr(&m.manual_tunnel).len(), K_NAME_LEN - 1);
    assert_eq!(wstr(&m.svc_version).len(), 15);
    assert_eq!(wstr(&m.cfg_err).len(), 511);
    assert_eq!(wstr(&m.target).len(), K_NAME_LEN - 1);
    assert_eq!(wstr(&m.why).len(), 767);
    assert_eq!(wstr(&m.health_tunnel).len(), K_NAME_LEN - 1);
    assert_eq!(wstr(&m.fallback_from).len(), K_NAME_LEN - 1);
    let f = &m.ifs[0];
    assert_eq!((wstr(&f.alias).len(), wstr(&f.dns_suffix).len(), wstr(&f.ssid).len()), (63, 255, 32));
    assert_eq!(wstr(&m.if_rule[0]).len(), K_RULE_LEN - 1);
    assert_eq!(wstr(&m.tun[0].name).len(), K_NAME_LEN - 1);
    let r = &m.cfg.rules[0];
    assert_eq!((wstr(&r.name).len(), wstr(&r.ssid).len(), wstr(&r.dns_suffix).len()), (47, 32, 255));
    for buf in [&m.mode[..], &m.cfg_err, &m.why, &f.alias, &f.dns_suffix, &r.dns_suffix] {
        assert_eq!(buf.last(), Some(&0));
    }
}

#[test]
fn list_limits() {
    let mut m = model();
    let mut text = String::new();
    for i in 0..20 {
        text += &format!("IF\t1\tif{i}\t\t\t\t\t\n");
    }
    for i in 0..40 {
        text += &format!("TUN\tt{i}\t3\t0\t0\n");
    }
    for i in 0..40 {
        text += &format!("RULE\tr{i}\t1\t\t\t\t\tnone\n");
    }
    parse(&text, &mut m);
    assert_eq!((m.n_if, m.n_tun, m.cfg.rule_count), (K_MAX_IFS as i32, K_MAX_KNOWN as i32, K_MAX_RULES as i32));
    assert_eq!(s(&m.ifs[15].alias), "if15");
    // Tunnelliste voll: Regel mit neuem Tunnel zaehlt nicht (AddTunnel -2)
    let mut text = String::from("OPT\t2500\t0\t0\twg-home\n");
    for i in 0..20 {
        text += &format!("RULE\tr{i}\t1\t\t\t\t\tt{i}\n");
    }
    parse(&text, &mut m);
    assert_eq!((m.cfg.tunnel_count, m.cfg.rule_count), (16, 15));
}

#[test]
fn numbers_like_the_c_runtime() {
    assert_eq!((wtoi(&w(" 42x")), wtoi(&w("-7")), wtoi(&w("+3")), wtoi(&w("x1"))), (42, -7, 3, 0));
    assert_eq!((wtoi(&w("99999999999")), wtoi(&w("-99999999999"))), (i32::MAX, i32::MIN));
    assert_eq!((wtoi(&w("2147483647")), wtoi(&w("-2147483648"))), (i32::MAX, i32::MIN));
    assert_eq!((wcstoul(&w("2.1")), wcstoul(&w("4294967295")), wcstoul(&w("4294967296"))), (2, u32::MAX, u32::MAX));
    assert_eq!(wcstoul(&w("-1")), u32::MAX);
    assert_eq!((wcstoui64(&w("18446744073709551615")), wcstoui64(&w("18446744073709551616"))), (u64::MAX, u64::MAX));
    assert_eq!(wcstoui64(&w("\t12")), 12);
}

#[test]
fn enums_out_of_range() {
    let mut m = model();
    parse(
        "V\t2\nCONN\t9\nIF\t7\tX\t\t\t\t\t\nIF\t-1\tY\t\t\t\t\t\nTUN\twg-a\t42\t0\t0\nTUN\twg-b\t-3\t0\t0\n\
         TUN\twg-c\t3\t0\t0\nRULE\tr1\t5\t\t\t\t\tnone\nRULE\tr2\t-1\t\t\t\t\tnone\nGUARD\t0\t9\t1\t1\nPLOGIN\t-5\n",
        &mut m,
    );
    assert_eq!(m.conn, 0);
    assert!(m.ifs[0].kind == IfKind::OTHER && m.ifs[1].kind == IfKind::OTHER);
    assert_eq!((m.tun[0].state, m.tun[1].state, m.tun[2].state), (TSTATE_ERROR, TSTATE_ERROR, 3));
    assert!(m.cfg.rules[0].has_kind && m.cfg.rules[0].kind == IfKind::OTHER && !m.cfg.rules[1].has_kind);
    assert_eq!((m.cfg.leak_mode, m.guard_seq, m.portal_login_left), (LeakMode::SWITCHING, 1, 0));
}

#[test]
fn lossy_ssid_and_missing_fields() {
    let mut m = model();
    parse("IF\t2\tWLAN\t00:11:22:33:44:55\t\t\t02:00:00:00:00:09\t\tCaf\u{fffd}\nGUARD\t1\t2\t5\t1\n", &mut m);
    let f = &m.ifs[0];
    assert!(!f.has_ssid && f.ssid_lossy && f.has_bssid && s(&f.ssid) == "Caf\u{fffd}");
    assert!(m.guard_known && m.guard_active && !m.guard_failed && m.cfg.leak_mode == LeakMode::STRICT);
    // abgeschnittene Antwort, leere Zeilen, CR und Text nach einem Nullzeichen
    let mut t = w("V\t2\n\n\nTARGET\twg-home");
    t.push(0);
    t.extend(w("\nCONN\t4\n"));
    parse_status(&t, &mut m);
    assert_eq!((m.proto_major, s(&m.target).as_str(), m.conn), (2, "wg-home", 0));
}

#[test]
fn ffi_parse_and_layout() {
    let mut m = model();
    let t = w("V\t2\nCONN\t3\n");
    unsafe {
        wgas_parse_status(t.as_ptr(), t.len(), &mut *m);
        assert_eq!((m.proto_major, m.conn), (2, 3));
        wgas_parse_status(core::ptr::null(), 0, &mut *m);
        assert_eq!((m.proto_major, m.conn), (0, 0));
        wgas_parse_status(t.as_ptr(), t.len(), core::ptr::null_mut());
    }
    let l = status_layout();
    assert_eq!(l.size[0] as usize, core::mem::size_of::<TunInfo>());
    assert_eq!(l.offset[46] as usize, core::mem::offset_of!(StatusModel, state_seq));
}
