//! Generates `schema/config.schema.json` from the configuration `JsonSchema` definition.
//!
//! Run with:
//!   cargo run --bin gen_schema

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::{fs, path::Path, process::ExitCode};

use nft_blockd::config::generate_config_schema_json;

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let schema_json = generate_config_schema_json()?;
    let out_path = Path::new("schema/config.schema.json");
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, schema_json)?;
    println!("Wrote {}", out_path.display());
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("failed to generate config schema: {err}");
            ExitCode::FAILURE
        }
    }
}
