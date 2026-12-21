//! Anfragen an den Dienst ueber die Pipe (`PipeOnEvent`/`HandleRequest` mit `NextField` in src/wgas.cpp): Felder
//! durch Tab getrennt, Befehl exakt (mit Gross/klein), hoechstens 511 Zeichen. Plattformunabhaengig (Fuzz-Ziel).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

/// Lesepuffer des Dienstes: (512 - 1) Zeichen (`kPipeReqChars`); eine laengere Nachricht scheitert beim Lesen.
pub const MAX_REQUEST_BYTES: usize = (512 - 1) * 2;

/// Anfrage (Feld 1, Werte roh; Pruefung der Werte in der Ablaufsteuerung wie in `HandleRequest`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ReqKind {
    Status,
    Connect(String),
    Disconnect,
    Auto,
    /// Minuten, roh wie uebermittelt
    Pause(String),
    Resume,
    /// gewuenschter Browser ("" = keiner angegeben)
    PortalStart(String),
    PortalStop,
    Unknown,
}

/// Anfrage samt anfragendem Benutzer (fuer das Protokoll der Schaltbefehle).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    pub kind: ReqKind,
    pub who: String,
}

/// Empfangene Nachricht auswerten. `None`: zu lang - die Verbindung wird ohne Antwort getrennt (wie ein
/// gescheitertes `ReadFile` mit ERROR_MORE_DATA). Ein Nullzeichen beendet die Anfrage, ein ungerades letztes Byte
/// zaehlt nicht.
pub fn parse_request(bytes: &[u8]) -> Option<ReqKind> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return None;
    }
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let text = units.get(..end).unwrap_or(&[]);
    let mut fields = text.split(|&u| u == u16::from(b'\t'));
    let mut next = || String::from_utf16_lossy(fields.next().unwrap_or(&[]));
    let cmd = next();
    let arg = next();
    Some(match cmd.as_str() {
        "status" => ReqKind::Status,
        "portal" => match arg.as_str() {
            "start" => ReqKind::PortalStart(next()),
            "stop" => ReqKind::PortalStop,
            _ => ReqKind::Unknown,
        },
        "connect" => ReqKind::Connect(arg),
        "disconnect" => ReqKind::Disconnect,
        "auto" => ReqKind::Auto,
        "pause" => ReqKind::Pause(arg),
        "resume" => ReqKind::Resume,
        _ => ReqKind::Unknown,
    })
}
