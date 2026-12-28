use std::fs::File;
use std::io::Write;

fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml");
    let Ok(mut file) = File::create("src/version.rs") else {
        return;
    };
    if let Ok(contents) = std::fs::read_to_string("Cargo.toml") {
        for line in contents.lines() {
            let parts: Vec<&str> = line.split('=').map(str::trim).collect();
            if parts.len() == 2 && parts[0] == "version" {
                let _ = writeln!(file, "pub const VERSION: &str = {};", parts[1]);
                break;
            }
        }
    }
    let build_date = chrono::Local::now().format("%Y-%m-%d %H:%M");
    let _ = writeln!(
        file,
        "#[allow(dead_code)]\npub const BUILD_DATE: &str = \"{build_date}\";"
    );
    let _ = file.sync_all();
}
