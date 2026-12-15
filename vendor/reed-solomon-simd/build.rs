use std::{env, error::Error, fs, path::PathBuf};

// ======================================================================
// CONST

const CRATE_NAME: &str = "reed_solomon_simd";

// ======================================================================
// MAIN

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=README.md");
    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join("README-rustdocified.md"),
        readme_rustdocifier::rustdocify(
            &fs::read_to_string("README.md")?,
            &env::var("CARGO_PKG_NAME")?,
            // Sovright: docs.rs URLs carry the version without build metadata
            // (3.1.0, not 3.1.0+sovright.1); every other check is unchanged.
            Some(env::var("CARGO_PKG_VERSION")?.split('+').next().unwrap_or_default()),
            Some(CRATE_NAME),
        )?,
    )?;
    Ok(())
}
