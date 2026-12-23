//! Release tool, never shipped to users. It never prints the private key.
//!   sign pubkey <key file>
//!   sign release <key file> <version> <setup.exe> <update.json>
use anyhow::{Context, Result, bail};
use borealis_updater::{Update, sign};
use ed25519_dalek::SigningKey;

fn key(path: &str) -> Result<[u8; 32]> {
    std::fs::read(path).context("cannot read the signing key")?.try_into().ok().context("the signing key must be 32 bytes")
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["pubkey", k] => print!("{}", hex::encode(SigningKey::from_bytes(&key(k)?).verifying_key().to_bytes())),
        ["release", k, version, setup, out] => {
            let data = std::fs::read(setup)?;
            let update = Update { version: version.into(), sha256: borealis_core::hash_bytes(&data).0, size: data.len() as u64 };
            std::fs::write(out, sign(&update, &key(k)?)?)?;
        }
        _ => bail!("usage: sign pubkey <key> | sign release <key> <version> <setup.exe> <update.json>"),
    }
    Ok(())
}
