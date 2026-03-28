use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml");

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let cargo_toml = manifest_dir.join("Cargo.toml");
    let contents = fs::read_to_string(&cargo_toml).unwrap_or_default();

    let mut in_meta = false;
    let mut release_version = None;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_meta = trimmed == "[package.metadata.duta]";
            continue;
        }
        if in_meta && trimmed.starts_with("release-version") {
            if let Some((_, rhs)) = trimmed.split_once('=') {
                release_version = Some(rhs.trim().trim_matches('"').to_string());
                break;
            }
        }
    }

    let release_version =
        release_version.unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_default());
    println!("cargo:rustc-env=DUTA_RELEASE_VERSION={}", release_version);
}
