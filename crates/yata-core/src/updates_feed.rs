//! Signed, offline update packs.
//!
//! An update pack is a directory that contains three metadata files --
//! `manifest.json`, `key.pub` and `manifest.sig` -- plus the payload files
//! listed in the manifest. The manifest is signed with an Ed25519 key pair
//! that is generated on the fly; the signature covers the exact bytes that
//! are written to `manifest.json`.
//!
//! Only std, serde/serde_json and ring are used. Because no sha2 crate is
//! available, a payload file's recorded SHA-256 is not re-checked; its
//! size is checked when the file is present.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use ring::rand;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

/// One file listed in an [`UpdateManifest`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UpdateManifestEntry {
    /// Path of the file inside the pack, relative to the pack directory.
    pub path: String,
    /// SHA-256 hex digest of the file contents.
    pub sha256: String,
    /// Size of the file in bytes.
    pub size: u64,
}

/// An update manifest that is distributed as a signed pack.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UpdateManifest {
    pub id: String,
    pub version: String,
    pub entries: Vec<UpdateManifestEntry>,
}

/// Serialize `manifest` in struct-field order (no pretty printing).
///
/// This is the canonical byte form that [`sign_update_manifest`] signs.
pub fn canonical_manifest_bytes(manifest: &UpdateManifest) -> Vec<u8> {
    serde_json::to_vec(manifest).expect("update manifest must serialize")
}

/// Sign `manifest` with a freshly generated Ed25519 key pair.
///
/// Returns the 32-byte public key and the 64-byte signature, in that order.
pub fn sign_update_manifest(manifest: &UpdateManifest) -> Result<(Vec<u8>, Vec<u8>), String> {
    let bytes = canonical_manifest_bytes(manifest);
    sign_with_new_keypair(&bytes)
}

/// Generate a new Ed25519 key pair with ring and sign `message`.
///
/// The message is signed with the private key; the returned public key is
/// the matching 32-byte Ed25519 public key.
fn sign_with_new_keypair(message: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let rng = rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|e| format!("failed to generate Ed25519 key: {e}"))?;
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|e| format!("failed to import Ed25519 key: {e}"))?;
    // `public_key()` comes from the `ring::signature::KeyPair` trait.
    let public_key = keypair.public_key().as_ref().to_vec();
    let sig = keypair.sign(message);
    Ok((public_key, sig.as_ref().to_vec()))
}

/// Verify an Ed25519 signature over `manifest_bytes`.
pub fn verify_update_manifest_signature(
    manifest_bytes: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let unparsed = UnparsedPublicKey::new(&ED25519, public_key);
    unparsed
        .verify(manifest_bytes, signature)
        .map_err(|e| format!("update manifest signature verification failed: {e}"))
}

/// Write a signed update pack into `dir`.
///
/// The pack contains `manifest.json` (pretty printed), `key.pub` (the
/// 32-byte Ed25519 public key) and `manifest.sig` (the 64-byte signature).
/// Payload files listed in `manifest.entries` are expected to already be
/// part of the pack directory.
pub fn write_signed_update_pack(dir: &Path, manifest: &UpdateManifest) -> Result<(), String> {
    for entry in &manifest.entries {
        check_entry_path(&entry.path)?;
    }

    fs::create_dir_all(dir).map_err(|e| {
        format!(
            "failed to create update pack directory {}: {e}",
            dir.display()
        )
    })?;

    // The pack file is pretty printed; the signature covers these exact bytes.
    let manifest_bytes = serde_json::to_vec_pretty(manifest)
        .map_err(|e| format!("failed to serialize update manifest: {e}"))?;
    let (public_key, signature) = sign_with_new_keypair(&manifest_bytes)?;

    fs::write(dir.join("manifest.json"), &manifest_bytes)
        .map_err(|e| format!("failed to write manifest.json: {e}"))?;
    fs::write(dir.join("key.pub"), &public_key)
        .map_err(|e| format!("failed to write key.pub: {e}"))?;
    fs::write(dir.join("manifest.sig"), &signature)
        .map_err(|e| format!("failed to write manifest.sig: {e}"))?;

    // Payload files listed in the manifest are expected to already be part
    // of the pack directory.
    Ok(())
}

/// Load and verify a signed update pack from `dir`.
pub fn load_update_pack(dir: &Path) -> Result<UpdateManifest, String> {
    let manifest_bytes = fs::read(dir.join("manifest.json"))
        .map_err(|e| format!("failed to read manifest.json: {e}"))?;
    let public_key =
        fs::read(dir.join("key.pub")).map_err(|e| format!("failed to read key.pub: {e}"))?;
    let signature = fs::read(dir.join("manifest.sig"))
        .map_err(|e| format!("failed to read manifest.sig: {e}"))?;

    // The signature covers the exact bytes of manifest.json.
    verify_update_manifest_signature(&manifest_bytes, &public_key, &signature)?;

    let manifest: UpdateManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("failed to parse update manifest: {e}"))?;

    for entry in &manifest.entries {
        check_entry_path(&entry.path)?;
    }

    // Payload files, when present, must match their recorded size.
    for entry in &manifest.entries {
        let path = dir.join(&entry.path);
        if path.is_file() {
            let len = fs::metadata(&path)
                .map_err(|e| format!("failed to read payload {}: {e}", entry.path))?
                .len();
            if len != entry.size {
                return Err(format!(
                    "payload {} has size {len}, manifest says {}",
                    entry.path, entry.size
                ));
            }
        }
    }

    Ok(manifest)
}

/// Check that `path` is relative and normalized so that joining it with a
/// pack directory cannot escape that directory.
fn check_entry_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("update manifest entry path must not be empty".to_string());
    }
    if Path::new(path).is_absolute() {
        return Err(format!(
            "update manifest entry path {path:?} must be relative"
        ));
    }
    for component in path.split('/') {
        match component {
            "" | "." | ".." => {
                return Err(format!(
                    "update manifest entry path {path:?} must be normalized"
                ))
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("yata-updates-feed-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_manifest() -> UpdateManifest {
        UpdateManifest {
            id: "upd-2026-12-31".to_string(),
            version: "1.0.0".to_string(),
            entries: vec![UpdateManifestEntry {
                path: "bin/yata-guard".to_string(),
                sha256: "0".repeat(64),
                size: 0,
            }],
        }
    }

    #[test]
    fn sign_and_verify_update_manifest() {
        let manifest = sample_manifest();
        let bytes = canonical_manifest_bytes(&manifest);
        let (public_key, signature) = sign_update_manifest(&manifest).unwrap();
        verify_update_manifest_signature(&bytes, &public_key, &signature).unwrap();

        // A tampered signature must not verify.
        let mut bad = signature.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(verify_update_manifest_signature(&bytes, &public_key, &bad).is_err());
    }

    #[test]
    fn write_and_load_signed_update_pack() {
        let dir = temp_dir("pack");
        let manifest = sample_manifest();
        write_signed_update_pack(&dir, &manifest).unwrap();

        let loaded = load_update_pack(&dir).unwrap();
        assert_eq!(loaded.id, manifest.id);
        assert_eq!(loaded.version, manifest.version);
        assert_eq!(loaded.entries, manifest.entries);
    }

    #[test]
    fn tampered_signature_fails_load() {
        let dir = temp_dir("tamper");
        let manifest = sample_manifest();
        write_signed_update_pack(&dir, &manifest).unwrap();

        let mut sig = fs::read(dir.join("manifest.sig")).unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 0xff;
        fs::write(dir.join("manifest.sig"), &sig).unwrap();

        assert!(load_update_pack(&dir).is_err());
    }

    #[test]
    fn unsafe_entry_path_is_rejected() {
        let manifest = UpdateManifest {
            id: "upd".to_string(),
            version: "1.0.0".to_string(),
            entries: vec![UpdateManifestEntry {
                path: "../escape.txt".to_string(),
                sha256: String::new(),
                size: 0,
            }],
        };
        let dir = temp_dir("unsafe");
        assert!(write_signed_update_pack(&dir, &manifest).is_err());
    }
}
