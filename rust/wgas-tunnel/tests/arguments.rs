// Welche Aufrufe wgas-tunnel.exe annimmt: Es laeuft als SYSTEM, jede andere Datei waere ein Weg zu fremden Rechten.
use wgas_tunnel::tunnel_file;

const DATA: &str = r"C:\ProgramData\WgAutoSwitch";

fn check(args: &[&str]) -> Option<String> {
    tunnel_file(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>(), DATA)
}

#[test]
fn only_our_tunnel_files_are_accepted() {
    for ok in [
        r"C:\ProgramData\WgAutoSwitch\tunnels\wg-home.conf.dpapi",
        r"c:\programdata\WGAUTOSWITCH\Tunnels\wg-home.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitch\tunnels\a_=+.-b.conf.dpapi",
    ] {
        assert_eq!(check(&["/service", ok]).as_deref(), Some(ok));
    }
    let good = r"C:\ProgramData\WgAutoSwitch\tunnels\wg-home.conf.dpapi";
    assert_eq!(check(&[]), None);
    assert_eq!(check(&[good]), None);
    assert_eq!(check(&["/service"]), None);
    assert_eq!(check(&["/tunnelservice", good]), None);
    assert_eq!(check(&["/service", good, "x"]), None);
    assert_eq!(check(&["/service", &format!("\"{good}\"")]), None);
    for bad in [
        "",
        "wg-home.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitch\tunnels\wg-home.conf",
        r"C:\ProgramData\WgAutoSwitch\tunnels\wg-home.conf.dpapi.bak",
        r"C:\ProgramData\WgAutoSwitch\tunnels\.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitch\tunnels\sub\wg-home.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitch\tunnels\..\wg-home.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitch\tunnels/wg-home.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitch\tunnels\x:wg-home.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitch\tunnels\bad name.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitch\tunnels\CON.conf.dpapi",
        "C:\\ProgramData\\WgAutoSwitch\\tunnels\\a\0..\\evil.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitch\tunnels\wäg.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitch\wg-home.conf.dpapi",
        r"C:\ProgramData\WgAutoSwitchX\tunnels\wg-home.conf.dpapi",
        r"D:\ProgramData\WgAutoSwitch\tunnels\wg-home.conf.dpapi",
        r"\\?\C:\ProgramData\WgAutoSwitch\tunnels\wg-home.conf.dpapi",
        r"\\server\share\tunnels\wg-home.conf.dpapi",
    ] {
        assert_eq!(check(&["/service", bad]), None, "{bad}");
    }
    assert_eq!(tunnel_file(&["/service".into(), r"\tunnels\wg-home.conf.dpapi".into()], ""), None);
}

/// Das fertige Programm: falscher Aufruf endet mit ERROR_INVALID_PARAMETER, ohne etwas zu laden.
#[cfg(windows)]
#[test]
fn wrong_calls_end_with_87() {
    for args in [&[][..], &["/service"], &["/service", r"C:\Windows\win.ini"], &["/help"]] {
        let code = std::process::Command::new(env!("CARGO_BIN_EXE_wgas-tunnel")).args(args).status().unwrap().code();
        assert_eq!(code, Some(87), "{args:?}");
    }
}
