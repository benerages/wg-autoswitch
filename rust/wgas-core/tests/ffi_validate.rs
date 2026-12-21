// C-Exporte der Pruefungen: nullterminierte Zeiger wie von der C++-Seite, nullptr wird wie leer behandelt.
use wgas_core::WChar;
use wgas_core::ffi::*;
use wgas_core::text::w;

fn z(s: &str) -> Vec<WChar> {
    let mut v = w(s);
    v.push(0);
    v
}

#[test]
fn exports_follow_rust_functions() {
    unsafe {
        let mut mac = [0u8; 6];
        assert!(wgas_parse_mac(
            z("00-11-22-33-44-55").as_ptr(),
            mac.as_mut_ptr()
        ));
        assert_eq!(mac, [0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let mut v = 0u32;
        assert!(wgas_parse_uint(z("2500").as_ptr(), &mut v) && v == 2500);
        assert!(wgas_parse_seconds(z("2,5").as_ptr(), &mut v) && v == 2500);
        assert!(wgas_is_valid_tunnel_name(z("wg-home").as_ptr()));
        assert!(!wgas_is_valid_tunnel_name(z("CON").as_ptr()));
        assert!(wgas_is_reserved_dos_name(z("nul.txt").as_ptr()));
        assert!(wgas_is_valid_rule_name(z("home-lan").as_ptr()));
        assert!(wgas_is_valid_dns_suffix(z("home.lan").as_ptr()));
        let mut ver = [0u32; 3];
        assert!(wgas_parse_version(z("v1.10.0").as_ptr(), ver.as_mut_ptr()) && ver == [1, 10, 0]);
    }
}

#[test]
fn exports_treat_null_as_empty_and_leave_output_on_failure() {
    unsafe {
        assert!(!wgas_is_valid_tunnel_name(core::ptr::null()));
        let mut v = 7u32;
        assert!(!wgas_parse_uint(core::ptr::null(), &mut v));
        assert_eq!(v, 7);
        let mut mac = [9u8; 6];
        assert!(!wgas_parse_mac(z("zz").as_ptr(), mac.as_mut_ptr()));
        assert_eq!(mac, [9; 6]);
    }
}
