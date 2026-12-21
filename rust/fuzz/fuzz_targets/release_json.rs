#![no_main]
// Release-JSON von GitHub. Was uebernommen wird, muss eine Projektadresse sein.
use libfuzzer_sys::fuzz_target;
use wgas_core::WChar;
use wgas_core::text::wstr;
use wgas_core::update::{UpdateInfo, parse_release_json};

fn w(s: &str) -> Vec<WChar> {
    s.chars().map(|c| c as WChar).collect()
}

fuzz_target!(|data: &[u8]| {
    let prefix = w("https://github.com/benerages/wg-autoswitch/releases/download/");
    for arch in ["x64", "arm64"] {
        let mut u = Box::new(UpdateInfo::zeroed());
        parse_release_json(data, &w(arch), &w("benerages/wg-autoswitch"), &mut u);
        for url in [&u.pkg_url[..], &u.sums_url, &u.sig_url] {
            let url = wstr(url);
            assert!(url.is_empty() || url.len() > prefix.len());
            let lower = |c: WChar| if (0x41..=0x5A).contains(&c) { c + 0x20 } else { c };
            assert!(url.is_empty() || url.iter().zip(&prefix).all(|(&a, &b)| lower(a) == lower(b)));
        }
    }
});
