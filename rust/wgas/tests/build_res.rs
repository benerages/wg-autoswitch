// WGAS_RES-Pruefung von build.rs.
#[path = "../build_rs/res.rs"]
mod res;
use res::res_to_link;

#[test]
fn res_must_exist_and_be_non_empty() {
    let yes = |_: &str| true;
    let no = |_: &str| false;
    assert_eq!(res_to_link(Some(r"C:\b\wgas.res"), true, yes), Ok(Some(r"C:\b\wgas.res".into())));
    assert!(res_to_link(Some(""), true, yes).is_err());
    assert!(res_to_link(Some("  "), false, yes).is_err());
    assert!(res_to_link(Some(r"C:\fehlt.res"), false, no).unwrap_err().contains(r"C:\fehlt.res"));
    assert!(res_to_link(None, true, yes).is_err());
    assert_eq!(res_to_link(None, false, yes), Ok(None));
}
