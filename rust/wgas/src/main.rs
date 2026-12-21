//! wgas.exe - Dienst und Kommandozeile von WG-AutoSwitch.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("version" | "--version")) {
        println!("WG-AutoSwitch {}", wgas::VERSION);
        return;
    }
    std::process::exit(2);
}
