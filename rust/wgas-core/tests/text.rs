use wgas_core::WChar;
use wgas_core::text::{str_copy, w, wstr};

#[test]
fn str_copy_truncates_at_capacity() {
    let mut buf = [0xFFFF as WChar; 33];
    let src = w("0123456789012345678901234567890123456789"); // 40 Zeichen
    str_copy(&mut buf, &src);
    assert_eq!(wstr(&buf).len(), 32);
    assert_eq!(buf[32], 0);
    assert_eq!(wstr(&buf), &src[..32]);
}

#[test]
fn str_copy_stops_at_source_terminator() {
    let mut buf = [0xFFFF as WChar; 8];
    let mut src = w("ab");
    src.push(0);
    src.extend(w("cd"));
    str_copy(&mut buf, &src);
    assert_eq!(wstr(&buf), &w("ab")[..]);
    assert_eq!(buf[2], 0);
}

#[test]
fn str_copy_into_empty_buffer_does_nothing() {
    let mut buf: [WChar; 0] = [];
    str_copy(&mut buf, &w("abc")); // darf nicht abstuerzen
}

#[test]
fn wstr_of_unterminated_buffer_is_whole_buffer() {
    let buf = w("abc");
    assert_eq!(wstr(&buf).len(), 3);
}

#[test]
fn w_matches_wchar_t_encoding() {
    // wie L"\U0001F600": zwei UTF-16-Einheiten unter Windows, ein UTF-32-Zeichen sonst
    let expected = if cfg!(windows) { 2 } else { 1 };
    assert_eq!(w("\u{1F600}").len(), expected);
}
