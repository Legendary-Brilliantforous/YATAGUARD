//! Signed offline reputation feeds and explicit sample submission.
//!
//! A reputation feed pack is a directory containing `feed.json` (pretty
//! printed JSON), `key.pub` (the raw 32-byte Ed25519 public key) and
//! `feed.sig` (the 64-byte signature over the exact bytes of `feed.json`).
//!
//! Sample submission is always explicit: staging copies a file into a private
//! directory and uploads only happen after the caller passes `confirm = true`
//! and an HTTPS endpoint. Nothing in this module uploads automatically.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

use crate::threat::signatures::sha256_hex;
use crate::updates_feed::{verify_update_manifest_signature, UpdateManifest};
use crate::util::{now_iso, read_text, write_atomic};

// ---------------------------------------------------------------------------
// Reputation feeds
// ---------------------------------------------------------------------------

/// One reputation indicator and its verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationEntry {
    pub indicator: String,
    /// `"sha256"`, `"domain"`, `"ip"` or `"url"`.
    pub kind: String,
    /// `"malicious"`, `"suspicious"` or `"trusted"`.
    pub verdict: String,
    pub confidence: u8,
    pub category: String,
    pub note: String,
    pub expires_at: Option<String>,
}

/// A signed offline reputation feed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationFeed {
    pub id: String,
    pub version: String,
    pub generated_at: String,
    pub entries: Vec<ReputationEntry>,
}

fn normalize_indicator(indicator: &str, kind: &str) -> String {
    let kind = kind.trim().to_ascii_lowercase();
    match kind.as_str() {
        "sha256" => indicator.trim().to_ascii_lowercase(),
        "domain" => indicator.trim().trim_end_matches('.').to_ascii_lowercase(),
        "ip" => {
            let text = indicator.trim();
            text.parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|_| text.to_ascii_lowercase())
        }
        "url" => indicator.trim().to_ascii_lowercase(),
        _ => indicator.trim().to_string(),
    }
}

fn entry_is_expired(entry: &ReputationEntry, now: &str) -> bool {
    match &entry.expires_at {
        Some(expires_at) if !expires_at.trim().is_empty() => {
            // Both timestamps are ISO-8601 UTC, so lexicographic order matches
            // chronological order.
            expires_at.trim() <= now
        }
        _ => false,
    }
}

impl ReputationFeed {
    /// Normalize every indicator and kind in place.
    pub fn normalize_in_place(&mut self) {
        for entry in &mut self.entries {
            entry.kind = entry.kind.trim().to_ascii_lowercase();
            entry.indicator = normalize_indicator(&entry.indicator, &entry.kind);
        }
    }

    /// Look up an indicator, normalizing the query and skipping expired rows.
    pub fn lookup(&self, indicator: &str, kind: &str) -> Option<&ReputationEntry> {
        let kind_norm = kind.trim().to_ascii_lowercase();
        if kind_norm.is_empty() {
            return None;
        }
        let query_norm = normalize_indicator(indicator, &kind_norm);
        if query_norm.is_empty() {
            return None;
        }
        let now = now_iso();
        for entry in &self.entries {
            if entry.kind.trim().to_ascii_lowercase() != kind_norm {
                continue;
            }
            if entry_is_expired(entry, &now) {
                continue;
            }
            let entry_norm = normalize_indicator(&entry.indicator, &kind_norm);
            if entry_norm == query_norm {
                return Some(entry);
            }
        }
        None
    }

    /// Validate feed entries; rejects empty/unknown kinds and verdicts and
    /// confidence values above 100.
    pub fn validate(&self) -> Result<(), String> {
        for (idx, entry) in self.entries.iter().enumerate() {
            let kind = entry.kind.trim().to_ascii_lowercase();
            if kind.is_empty() {
                return Err(format!("entry {idx} has an empty kind"));
            }
            if !matches!(kind.as_str(), "sha256" | "domain" | "ip" | "url") {
                return Err(format!("entry {idx} has unknown kind {:?}", entry.kind));
            }
            if entry.indicator.trim().is_empty() {
                return Err(format!("entry {idx} has an empty indicator"));
            }
            if entry.confidence > 100 {
                return Err(format!(
                    "entry {idx} has confidence {} above 100",
                    entry.confidence
                ));
            }
            let verdict = entry.verdict.trim().to_ascii_lowercase();
            if !matches!(verdict.as_str(), "malicious" | "suspicious" | "trusted") {
                return Err(format!(
                    "entry {idx} has unknown verdict {:?}",
                    entry.verdict
                ));
            }
        }
        Ok(())
    }

    /// Number of entries that have not expired.
    pub fn active_len(&self) -> usize {
        let now = now_iso();
        self.entries
            .iter()
            .filter(|entry| !entry_is_expired(entry, &now))
            .count()
    }
}

/// Canonical bytes for a feed: compact JSON in struct-field order.
pub fn canonical_feed_bytes(feed: &ReputationFeed) -> Vec<u8> {
    serde_json::to_vec(feed).expect("reputation feed must serialize")
}

/// Sign `feed`'s canonical bytes with a freshly generated Ed25519 key pair.
///
/// Returns `(public_key, signature)` with 32 and 64 bytes respectively.
pub fn sign_feed_with_new_key(feed: &ReputationFeed) -> Result<(Vec<u8>, Vec<u8>), String> {
    let bytes = canonical_feed_bytes(feed);
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|e| format!("failed to generate Ed25519 key: {e}"))?;
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|e| format!("failed to import Ed25519 key: {e}"))?;
    let public_key = keypair.public_key().as_ref().to_vec();
    let signature = keypair.sign(&bytes).as_ref().to_vec();
    Ok((public_key, signature))
}

/// Verify an Ed25519 signature over the exact feed bytes.
pub fn verify_feed_signature(
    feed_bytes: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let key = parse_trusted_key(public_key)?;
    let unparsed = UnparsedPublicKey::new(&ED25519, &key);
    unparsed
        .verify(feed_bytes, signature)
        .map_err(|e| format!("feed signature verification failed: {e}"))
}

/// Write a signed feed pack using a newly generated key pair.
///
/// The `public_key` argument is accepted for API compatibility; a feed cannot
/// be signed with a public key alone, so `Some(_)` is rejected. Use
/// [`write_feed_pack_with_keypair`] when an existing private key must be used.
/// Returns the 32-byte public key so the caller can pin it.
pub fn write_feed_pack(
    dir: &Path,
    feed: &ReputationFeed,
    public_key: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    if public_key.is_some() {
        return Err(
            "write_feed_pack cannot sign with an existing public key; use write_feed_pack_with_keypair with a PKCS#8 private key"
                .to_string(),
        );
    }
    feed.validate()?;
    fs::create_dir_all(dir).map_err(|e| {
        format!(
            "failed to create feed pack directory {}: {e}",
            dir.display()
        )
    })?;

    let feed_bytes = serde_json::to_vec_pretty(feed)
        .map_err(|e| format!("failed to serialize reputation feed: {e}"))?;
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|e| format!("failed to generate Ed25519 key: {e}"))?;
    write_feed_pack_signed(dir, &feed_bytes, pkcs8.as_ref())
}

/// Write a signed feed pack using a caller-provided PKCS#8 Ed25519 private key.
///
/// The signature covers the exact bytes written to `feed.json`. Returns the
/// 32-byte public key matching the private key.
pub fn write_feed_pack_with_keypair(
    dir: &Path,
    feed: &ReputationFeed,
    pkcs8: &[u8],
) -> Result<Vec<u8>, String> {
    feed.validate()?;
    fs::create_dir_all(dir).map_err(|e| {
        format!(
            "failed to create feed pack directory {}: {e}",
            dir.display()
        )
    })?;

    let feed_bytes = serde_json::to_vec_pretty(feed)
        .map_err(|e| format!("failed to serialize reputation feed: {e}"))?;
    write_feed_pack_signed(dir, &feed_bytes, pkcs8)
}

fn write_feed_pack_signed(dir: &Path, feed_bytes: &[u8], pkcs8: &[u8]) -> Result<Vec<u8>, String> {
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8)
        .map_err(|e| format!("failed to import Ed25519 key: {e}"))?;
    let public_key = keypair.public_key().as_ref().to_vec();
    let signature = keypair.sign(feed_bytes);

    fs::write(dir.join("feed.json"), feed_bytes)
        .map_err(|e| format!("failed to write feed.json: {e}"))?;
    fs::write(dir.join("key.pub"), &public_key)
        .map_err(|e| format!("failed to write key.pub: {e}"))?;
    fs::write(dir.join("feed.sig"), signature.as_ref())
        .map_err(|e| format!("failed to write feed.sig: {e}"))?;
    Ok(public_key)
}

/// Load and verify a feed pack against a pinned trusted public key.
///
/// No trust-on-first-use: `key.pub` must equal `trusted_public_key`, and the
/// signature is verified with the trusted key over the exact `feed.json` bytes.
pub fn load_feed_pack(dir: &Path, trusted_public_key: &[u8]) -> Result<ReputationFeed, String> {
    let trusted = parse_trusted_key(trusted_public_key)?;

    let feed_bytes =
        fs::read(dir.join("feed.json")).map_err(|e| format!("failed to read feed.json: {e}"))?;
    let pack_key_bytes =
        fs::read(dir.join("key.pub")).map_err(|e| format!("failed to read key.pub: {e}"))?;
    let pack_key = parse_trusted_key(&pack_key_bytes)
        .map_err(|e| format!("invalid feed pack key.pub: {e}"))?;
    if pack_key != trusted {
        return Err("feed pack public key mismatch with trusted key".to_string());
    }
    let signature =
        fs::read(dir.join("feed.sig")).map_err(|e| format!("failed to read feed.sig: {e}"))?;

    verify_feed_signature(&feed_bytes, &trusted, &signature)?;

    let feed: ReputationFeed = serde_json::from_slice(&feed_bytes)
        .map_err(|e| format!("failed to parse reputation feed: {e}"))?;
    feed.validate()?;
    Ok(feed)
}

// ---------------------------------------------------------------------------
// Trusted key helpers
// ---------------------------------------------------------------------------

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("hex string has odd length".to_string());
    }
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo = nibble(pair[1]).ok_or_else(|| "invalid hex character".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Parse a trusted key from either raw 32-byte Ed25519 key bytes or a
/// 64-character hex string (surrounding whitespace is ignored for hex).
pub fn parse_trusted_key(bytes_or_hex: &[u8]) -> Result<Vec<u8>, String> {
    if bytes_or_hex.len() == 32 {
        return Ok(bytes_or_hex.to_vec());
    }
    let text = std::str::from_utf8(bytes_or_hex)
        .map_err(|_| "trusted key must be 32 raw bytes or 64 hex characters".to_string())?
        .trim();
    if text.len() == 64 {
        let key = decode_hex(text)?;
        if key.len() == 32 {
            return Ok(key);
        }
    }
    Err("trusted key must be 32 raw bytes or 64 hex characters".to_string())
}

/// Load a trusted public key from a file containing raw bytes or hex.
pub fn load_trusted_key(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("failed to read trusted key {}: {e}", path.display()))?;
    parse_trusted_key(&bytes)
}

/// Save a trusted public key as a 0600 hex file.
pub fn save_trusted_key(path: &Path, key: &[u8]) -> Result<(), String> {
    let key = parse_trusted_key(key)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create key directory: {e}"))?;
        }
    }
    let hex = format!("{}\n", encode_hex(&key));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed to open trusted key {}: {e}", path.display()))?;
    file.write_all(hex.as_bytes())
        .map_err(|e| format!("failed to write trusted key {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync trusted key {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to set trusted key permissions: {e}"))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Trusted update pack verification
// ---------------------------------------------------------------------------

fn sha256_hex_ring(data: &[u8]) -> String {
    let digest = digest(&SHA256, data);
    encode_hex(digest.as_ref())
}

fn check_relative_entry_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("update manifest entry path must not be empty".to_string());
    }
    if Path::new(path).is_absolute() {
        return Err(format!(
            "update manifest entry path {path:?} must be relative"
        ));
    }
    for component in Path::new(path).components() {
        match component {
            Component::Normal(_) => {}
            _ => {
                return Err(format!(
                    "update manifest entry path {path:?} contains an unsafe component"
                ))
            }
        }
    }
    Ok(())
}

/// Verify an update pack against a pinned trusted public key.
///
/// Checks that `key.pub` matches the trusted key, verifies the signature over
/// the exact `manifest.json` bytes, validates entry paths, and for every
/// payload file that is present checks its size and SHA-256 against the
/// manifest.
pub fn verify_update_pack_trusted(
    dir: &Path,
    trusted_public_key: &[u8],
) -> Result<UpdateManifest, String> {
    let trusted = parse_trusted_key(trusted_public_key)?;

    let manifest_bytes = fs::read(dir.join("manifest.json"))
        .map_err(|e| format!("failed to read manifest.json: {e}"))?;
    let pack_key_bytes =
        fs::read(dir.join("key.pub")).map_err(|e| format!("failed to read key.pub: {e}"))?;
    let pack_key = parse_trusted_key(&pack_key_bytes)
        .map_err(|e| format!("invalid update pack key.pub: {e}"))?;
    if pack_key != trusted {
        return Err("update pack public key mismatch with trusted key".to_string());
    }
    let signature = fs::read(dir.join("manifest.sig"))
        .map_err(|e| format!("failed to read manifest.sig: {e}"))?;

    verify_update_manifest_signature(&manifest_bytes, &trusted, &signature)?;

    let manifest: UpdateManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("failed to parse update manifest: {e}"))?;

    for entry in &manifest.entries {
        check_relative_entry_path(&entry.path)?;
    }

    for entry in &manifest.entries {
        let payload_path = dir.join(&entry.path);
        let meta = match fs::symlink_metadata(&payload_path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("failed to stat payload {}: {e}", entry.path)),
        };
        if !meta.file_type().is_file() {
            return Err(format!("payload {} is not a regular file", entry.path));
        }
        if meta.len() != entry.size {
            return Err(format!(
                "payload {} has size {}, manifest says {}",
                entry.path,
                meta.len(),
                entry.size
            ));
        }
        let data = fs::read(&payload_path)
            .map_err(|e| format!("failed to read payload {}: {e}", entry.path))?;
        let actual = sha256_hex_ring(&data);
        if actual != entry.sha256.trim().to_ascii_lowercase() {
            return Err(format!(
                "payload {} SHA-256 mismatch: expected {}, got {actual}",
                entry.path, entry.sha256
            ));
        }
    }

    Ok(manifest)
}

// ---------------------------------------------------------------------------
// Local reputation state
// ---------------------------------------------------------------------------

/// Verify a feed pack, persist it as the applied reputation state, and append
/// an audit record. Returns the number of entries in the feed.
pub fn apply_feed_pack(
    dir: &Path,
    trusted_key_path: &Path,
    state_dir: &Path,
) -> Result<usize, String> {
    let trusted = load_trusted_key(trusted_key_path)?;
    let feed = load_feed_pack(dir, &trusted)?;
    let count = feed.entries.len();

    fs::create_dir_all(state_dir).map_err(|e| {
        format!(
            "failed to create state directory {}: {e}",
            state_dir.display()
        )
    })?;

    let feed_json = serde_json::to_string_pretty(&feed)
        .map_err(|e| format!("failed to serialize applied reputation: {e}"))?;
    write_atomic(&state_dir.join("reputation.json"), &feed_json)
        .map_err(|e| format!("failed to write reputation.json: {e}"))?;

    let audit = serde_json::json!({
        "timestamp": now_iso(),
        "feed_id": feed.id,
        "version": feed.version,
        "entry_count": count,
    });
    let line = serde_json::to_string(&audit)
        .map_err(|e| format!("failed to serialize reputation audit: {e}"))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(state_dir.join("reputation-audit.jsonl"))
        .map_err(|e| format!("failed to open reputation audit: {e}"))?;
    writeln!(file, "{line}").map_err(|e| format!("failed to write reputation audit: {e}"))?;

    Ok(count)
}

/// Load the currently applied reputation feed, if any.
pub fn load_applied_reputation(state_dir: &Path) -> Option<ReputationFeed> {
    let text = read_text(state_dir.join("reputation.json"))?;
    let feed: ReputationFeed = serde_json::from_str(&text).ok()?;
    feed.validate().ok()?;
    Some(feed)
}

/// Check an indicator against the currently applied reputation state.
pub fn check_indicator(state_dir: &Path, indicator: &str, kind: &str) -> Option<ReputationEntry> {
    let feed = load_applied_reputation(state_dir)?;
    feed.lookup(indicator, kind).cloned()
}

// ---------------------------------------------------------------------------
// Sample submission staging and upload
// ---------------------------------------------------------------------------

/// Metadata for a sample staged on disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedSample {
    pub id: String,
    pub original_path: String,
    pub stored_path: String,
    pub sha256: String,
    pub size: u64,
    pub created_at: String,
}

/// Staging directory for samples.
pub fn default_samples_dir() -> PathBuf {
    match std::env::var_os("YATA_GUARD_SAMPLES_DIR") {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => PathBuf::from("/var/lib/yata-guard/samples"),
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("failed to set permissions on {}: {e}", path.display()))
}

/// Copy a regular file into the sample staging directory and compute its hash.
///
/// Rejects symlinks, empty files and files larger than `max_bytes`. The source
/// file is never modified or deleted.
pub fn stage_sample(path: &Path, dir: &Path, max_bytes: u64) -> Result<StagedSample, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat sample {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("sample {} must not be a symlink", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("sample {} is not a regular file", path.display()));
    }
    if meta.len() == 0 {
        return Err(format!("sample {} is empty", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "sample {} is {} bytes, above limit of {max_bytes}",
            path.display(),
            meta.len()
        ));
    }

    let data = fs::read(path).map_err(|e| format!("failed to read sample: {e}"))?;
    if data.is_empty() {
        return Err(format!("sample {} is empty", path.display()));
    }
    if data.len() as u64 > max_bytes {
        return Err(format!(
            "sample {} is {} bytes, above limit of {max_bytes}",
            path.display(),
            data.len()
        ));
    }

    let digest = sha256_hex(&data);
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let id = format!("sample-{}-{secs}", &digest[..16]);

    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create sample directory {}: {e}", dir.display()))?;
    set_mode(dir, 0o700)?;
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());

    let stored_path = dir.join(format!("{id}.bin"));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&stored_path)
            .map_err(|e| format!("failed to create staged sample: {e}"))?;
        file.write_all(&data)
            .map_err(|e| format!("failed to write staged sample: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync staged sample: {e}"))?;
    }
    set_mode(&stored_path, 0o600)?;

    let original_path = path
        .canonicalize()
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    let staged = StagedSample {
        id,
        original_path,
        stored_path: stored_path.to_string_lossy().into_owned(),
        sha256: digest,
        size: data.len() as u64,
        created_at: now_iso(),
    };

    let meta_json = serde_json::to_string_pretty(&staged)
        .map_err(|e| format!("failed to serialize sample metadata: {e}"))?;
    let meta_path = dir.join(format!("{}.json", staged.id));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&meta_path)
            .map_err(|e| format!("failed to create sample metadata: {e}"))?;
        file.write_all(meta_json.as_bytes())
            .map_err(|e| format!("failed to write sample metadata: {e}"))?;
    }
    set_mode(&meta_path, 0o600)?;

    Ok(staged)
}

/// List staged samples, newest first.
pub fn list_staged_samples(dir: &Path) -> Vec<StagedSample> {
    let mut samples = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return samples;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(text) = read_text(&path) else {
            continue;
        };
        if let Ok(sample) = serde_json::from_str::<StagedSample>(&text) {
            samples.push(sample);
        }
    }
    samples.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.id.cmp(&a.id))
    });
    samples
}

fn validate_sample_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("sample id must not be empty".to_string());
    }
    if id.len() > 200 {
        return Err("sample id is too long".to_string());
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("invalid sample id {id:?}"));
    }
    Ok(())
}

/// Delete a staged sample's `.bin` and `.json` files. Returns true when at
/// least one file was removed.
pub fn delete_staged_sample(dir: &Path, id: &str) -> Result<bool, String> {
    validate_sample_id(id)?;
    let mut removed = false;
    for name in [format!("{id}.bin"), format!("{id}.json")] {
        let path = dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "failed to remove staged sample {}: {e}",
                    path.display()
                ))
            }
        }
    }
    Ok(removed)
}

/// Upload a staged sample to an HTTPS endpoint.
///
/// Requires `confirm == true` and an `https://` endpoint, re-verifies the
/// staged file's size and SHA-256, and never uploads automatically. Returns up
/// to 4 KiB of the response body.
pub fn upload_sample(
    staged: &StagedSample,
    endpoint: &str,
    bearer_token: Option<&str>,
    confirm: bool,
) -> Result<String, String> {
    if !confirm {
        return Err("sample upload requires explicit confirmation".to_string());
    }
    let endpoint = endpoint.trim();
    if !endpoint.to_ascii_lowercase().starts_with("https://") {
        return Err("sample upload requires an https:// endpoint".to_string());
    }

    let stored_path = Path::new(&staged.stored_path);
    let meta = fs::symlink_metadata(stored_path).map_err(|e| {
        format!(
            "failed to stat staged sample {}: {e}",
            stored_path.display()
        )
    })?;
    if !meta.file_type().is_file() {
        return Err("staged sample is not a regular file".to_string());
    }
    if meta.len() != staged.size {
        return Err(format!(
            "staged sample size changed: expected {}, got {}",
            staged.size,
            meta.len()
        ));
    }
    let data = fs::read(stored_path).map_err(|e| format!("failed to read staged sample: {e}"))?;
    if data.len() as u64 != staged.size {
        return Err(format!(
            "staged sample size changed: expected {}, got {}",
            staged.size,
            data.len()
        ));
    }
    let actual_hash = sha256_hex(&data);
    if actual_hash != staged.sha256.trim().to_ascii_lowercase() {
        return Err("staged sample SHA-256 changed; refusing to upload".to_string());
    }

    let original_name = Path::new(&staged.original_path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or(&staged.id)
        .to_string();

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .build();
    let mut request = agent
        .post(endpoint)
        .set("Content-Type", "application/octet-stream")
        .set("X-Yata-Sample-Id", &staged.id)
        .set("X-Yata-Sha256", &staged.sha256)
        .set("X-Yata-Original-Name", &original_name)
        // Only the basename is sent so the user's full path is not disclosed.
        .set("X-Yata-Original-Path", &original_name);
    if let Some(token) = bearer_token {
        if !token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {token}"));
        }
    }

    let response = request
        .send_bytes(&data)
        .map_err(|e| format!("sample upload failed: {e}"))?;
    let mut body = Vec::new();
    response
        .into_reader()
        .take(4096)
        .read_to_end(&mut body)
        .map_err(|e| format!("failed to read upload response: {e}"))?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Append an audit record for a sample submission. No secrets are recorded.
pub fn record_submission_audit(
    state_dir: &Path,
    staged: &StagedSample,
    endpoint: &str,
    result: &str,
) {
    let line = serde_json::json!({
        "timestamp": now_iso(),
        "sample_id": staged.id,
        "sha256": staged.sha256,
        "size": staged.size,
        "endpoint": endpoint,
        "result": result,
    });
    let Ok(serialized) = serde_json::to_string(&line) else {
        return;
    };
    if fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(state_dir.join("samples-audit.jsonl"))
    else {
        return;
    };
    let _ = writeln!(file, "{serialized}");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::updates_feed::UpdateManifestEntry;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yata-feed-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_feed() -> ReputationFeed {
        ReputationFeed {
            id: "rep-2027-01-01".to_string(),
            version: "1.0.0".to_string(),
            generated_at: "2027-01-01T00:00:00Z".to_string(),
            entries: vec![
                ReputationEntry {
                    indicator: "AA:BB".to_string(),
                    kind: "sha256".to_string(),
                    verdict: "malicious".to_string(),
                    confidence: 95,
                    category: "test".to_string(),
                    note: "sha indicator".to_string(),
                    expires_at: Some("2999-01-01T00:00:00Z".to_string()),
                },
                ReputationEntry {
                    indicator: "  Example.COM. ".to_string(),
                    kind: "domain".to_string(),
                    verdict: "suspicious".to_string(),
                    confidence: 60,
                    category: "test".to_string(),
                    note: "domain indicator".to_string(),
                    expires_at: None,
                },
                ReputationEntry {
                    indicator: "2001:0DB8:0000::0001".to_string(),
                    kind: "ip".to_string(),
                    verdict: "trusted".to_string(),
                    confidence: 80,
                    category: "test".to_string(),
                    note: "ip indicator".to_string(),
                    expires_at: Some("2999-01-01T00:00:00Z".to_string()),
                },
                ReputationEntry {
                    indicator: "https://Example.COM/Path".to_string(),
                    kind: "url".to_string(),
                    verdict: "malicious".to_string(),
                    confidence: 70,
                    category: "test".to_string(),
                    note: "url indicator".to_string(),
                    expires_at: Some("2999-01-01T00:00:00Z".to_string()),
                },
            ],
        }
    }

    #[test]
    fn normalize_lookup_and_expiry() {
        let mut feed = sample_feed();
        feed.entries.push(ReputationEntry {
            indicator: "old.example".to_string(),
            kind: "domain".to_string(),
            verdict: "malicious".to_string(),
            confidence: 90,
            category: "test".to_string(),
            note: "expired".to_string(),
            expires_at: Some("2000-01-01T00:00:00Z".to_string()),
        });
        feed.normalize_in_place();

        assert_eq!(feed.entries[0].indicator, "aa:bb");
        assert_eq!(feed.entries[1].indicator, "example.com");
        assert_eq!(feed.entries[2].indicator, "2001:db8::1");
        assert_eq!(feed.entries[3].indicator, "https://example.com/path");

        assert!(feed.lookup("aa:bb", "sha256").is_some());
        assert!(feed.lookup("  AABB  ", "sha256").is_none());
        assert!(feed.lookup("EXAMPLE.com.", "domain").is_some());
        assert!(feed.lookup("2001:db8::1", "ip").is_some());
        assert!(feed.lookup("2001:0db8:0:0:0:0:0:1", "ip").is_some());
        assert!(feed.lookup("HTTPS://example.com/PATH", "url").is_some());
        assert!(feed.lookup("old.example", "domain").is_none());
        assert_eq!(feed.active_len(), 4);
        assert!(feed.validate().is_ok());
    }

    #[test]
    fn validate_rejects_bad_entries() {
        let mut feed = sample_feed();
        feed.entries[0].kind = "   ".to_string();
        assert!(feed.validate().is_err());

        let mut feed = sample_feed();
        feed.entries[0].confidence = 101;
        assert!(feed.validate().is_err());

        let mut feed = sample_feed();
        feed.entries[0].verdict = "maybe".to_string();
        assert!(feed.validate().is_err());
    }

    #[test]
    fn canonical_bytes_and_signature() {
        let feed = sample_feed();
        let bytes = canonical_feed_bytes(&feed);
        let (public_key, signature) = sign_feed_with_new_key(&feed).unwrap();
        assert_eq!(public_key.len(), 32);
        assert_eq!(signature.len(), 64);
        verify_feed_signature(&bytes, &public_key, &signature).unwrap();

        let mut bad = signature.clone();
        bad[0] ^= 0xff;
        assert!(verify_feed_signature(&bytes, &public_key, &bad).is_err());
    }

    #[test]
    fn write_load_feed_pack_and_reject_tampering() {
        let dir = temp_dir("pack");
        let feed = sample_feed();
        let public_key = write_feed_pack(&dir, &feed, None).unwrap();

        let loaded = load_feed_pack(&dir, &public_key).unwrap();
        assert_eq!(loaded, feed);

        // Wrong trusted key must fail.
        assert!(load_feed_pack(&dir, &[9u8; 32]).is_err());

        // Tampered feed.json must fail even though key.pub is unchanged.
        let mut bytes = fs::read(dir.join("feed.json")).unwrap();
        let pos = bytes.len() / 2;
        bytes[pos] ^= 0x01;
        fs::write(dir.join("feed.json"), &bytes).unwrap();
        assert!(load_feed_pack(&dir, &public_key).is_err());
    }

    #[test]
    fn write_feed_pack_with_keypair_and_key_mismatch() {
        let dir = temp_dir("pack-keypair");
        let feed = sample_feed();
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let public_key = write_feed_pack_with_keypair(&dir, &feed, pkcs8.as_ref()).unwrap();

        let loaded = load_feed_pack(&dir, &public_key).unwrap();
        assert_eq!(loaded, feed);

        // key.pub mismatch should be reported explicitly.
        let other = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let other_keypair = Ed25519KeyPair::from_pkcs8(other.as_ref()).unwrap();
        fs::write(dir.join("key.pub"), other_keypair.public_key().as_ref()).unwrap();
        let err = load_feed_pack(&dir, &public_key).unwrap_err();
        assert!(err.contains("mismatch"));
    }

    #[test]
    fn trusted_key_hex_roundtrip() {
        let dir = temp_dir("trusted-key");
        let key = [0xabu8; 32];
        let hex = encode_hex(&key);
        assert_eq!(parse_trusted_key(hex.as_bytes()).unwrap(), key);
        let upper = format!("  {}\n", hex.to_ascii_uppercase());
        assert_eq!(parse_trusted_key(upper.as_bytes()).unwrap(), key);
        assert_eq!(parse_trusted_key(&key).unwrap(), key);
        assert!(parse_trusted_key(b"short").is_err());
        assert!(parse_trusted_key(&[0u8; 31]).is_err());

        let path = dir.join("trusted.pub");
        save_trusted_key(&path, &key).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(load_trusted_key(&path).unwrap(), key);
    }

    #[test]
    fn apply_feed_pack_writes_state_and_audit() {
        let pack_dir = temp_dir("apply-pack");
        let state_dir = temp_dir("apply-state");
        let key_dir = temp_dir("apply-key");
        let feed = sample_feed();
        let public_key = write_feed_pack(&pack_dir, &feed, None).unwrap();
        let key_path = key_dir.join("trusted.pub");
        save_trusted_key(&key_path, &public_key).unwrap();

        let count = apply_feed_pack(&pack_dir, &key_path, &state_dir).unwrap();
        assert_eq!(count, feed.entries.len());
        let applied = load_applied_reputation(&state_dir).unwrap();
        assert_eq!(applied, feed);
        assert!(check_indicator(&state_dir, "EXAMPLE.com.", "domain").is_some());
        assert!(check_indicator(&state_dir, "missing.example", "domain").is_none());
        let audit = fs::read_to_string(state_dir.join("reputation-audit.jsonl")).unwrap();
        assert!(audit.contains("rep-2027-01-01"));
    }

    fn write_update_pack_manual(dir: &Path, keypair: &Ed25519KeyPair) -> UpdateManifest {
        let payload = b"hello update";
        let sha = sha256_hex_ring(payload);
        let manifest = UpdateManifest {
            id: "upd-test".to_string(),
            version: "2.0.0".to_string(),
            entries: vec![UpdateManifestEntry {
                path: "payload.bin".to_string(),
                sha256: sha,
                size: payload.len() as u64,
            }],
        };
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("payload.bin"), payload).unwrap();
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let sig = keypair.sign(&manifest_bytes);
        fs::write(dir.join("manifest.json"), &manifest_bytes).unwrap();
        fs::write(dir.join("key.pub"), keypair.public_key().as_ref()).unwrap();
        fs::write(dir.join("manifest.sig"), sig.as_ref()).unwrap();
        manifest
    }

    #[test]
    fn verify_update_pack_trusted_success_and_failures() {
        let dir = temp_dir("update-pack");
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public_key = keypair.public_key().as_ref().to_vec();
        let manifest = write_update_pack_manual(&dir, &keypair);

        let verified = verify_update_pack_trusted(&dir, &public_key).unwrap();
        assert_eq!(verified, manifest);

        // Wrong trusted key fails.
        assert!(verify_update_pack_trusted(&dir, &[7u8; 32]).is_err());

        // Tampered manifest fails signature verification.
        let original = fs::read(dir.join("manifest.json")).unwrap();
        let mut tampered = original.clone();
        tampered.push(b' ');
        fs::write(dir.join("manifest.json"), &tampered).unwrap();
        assert!(verify_update_pack_trusted(&dir, &public_key).is_err());
        fs::write(dir.join("manifest.json"), &original).unwrap();

        // Tampered payload fails hash check.
        fs::write(dir.join("payload.bin"), b"HELLO UPDATE").unwrap();
        assert!(verify_update_pack_trusted(&dir, &public_key).is_err());
    }

    #[test]
    fn stage_list_delete_sample() {
        let work = temp_dir("stage-work");
        let samples = temp_dir("stage-samples");
        let source = work.join("malware.bin");
        fs::write(&source, b"sample bytes").unwrap();

        let staged = stage_sample(&source, &samples, 1024).unwrap();
        assert_eq!(staged.size, 12);
        assert_eq!(staged.sha256, sha256_hex(b"sample bytes"));
        assert!(staged.id.starts_with("sample-"));
        assert_eq!(fs::read(&staged.stored_path).unwrap(), b"sample bytes");
        assert!(source.exists(), "source must never be deleted");

        let dir_mode = fs::metadata(&samples).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file_mode = fs::metadata(&staged.stored_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);

        let listed = list_staged_samples(&samples);
        assert_eq!(listed, vec![staged.clone()]);

        // Invalid id traversal is rejected.
        assert!(delete_staged_sample(&samples, "../bad").is_err());
        assert!(delete_staged_sample(&samples, &staged.id).unwrap());
        assert!(list_staged_samples(&samples).is_empty());
        assert!(!delete_staged_sample(&samples, &staged.id).unwrap());
    }

    #[test]
    fn stage_sample_rejects_bad_inputs() {
        let work = temp_dir("stage-bad");
        let samples = temp_dir("stage-bad-samples");

        let empty = work.join("empty.bin");
        fs::write(&empty, b"").unwrap();
        assert!(stage_sample(&empty, &samples, 1024).is_err());

        let big = work.join("big.bin");
        fs::write(&big, vec![1u8; 64]).unwrap();
        assert!(stage_sample(&big, &samples, 10).is_err());

        let real = work.join("real.bin");
        fs::write(&real, b"abc").unwrap();
        let link = work.join("link.bin");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(stage_sample(&link, &samples, 1024).is_err());

        let dir_path = work.join("adir");
        fs::create_dir_all(&dir_path).unwrap();
        assert!(stage_sample(&dir_path, &samples, 1024).is_err());
    }

    #[test]
    fn upload_refuses_without_confirm_or_https() {
        let work = temp_dir("upload-work");
        let samples = temp_dir("upload-samples");
        let source = work.join("doc.bin");
        fs::write(&source, b"payload").unwrap();
        let staged = stage_sample(&source, &samples, 1024).unwrap();

        let err =
            upload_sample(&staged, "https://example.invalid/upload", None, false).unwrap_err();
        assert!(err.contains("explicit confirmation"));

        let err = upload_sample(&staged, "http://example.invalid/upload", None, true).unwrap_err();
        assert!(err.contains("https://"));

        // Tampering with the staged file must also be rejected before upload.
        fs::write(&staged.stored_path, b"tampered").unwrap();
        assert!(upload_sample(&staged, "https://example.invalid/upload", None, true).is_err());
    }

    #[test]
    fn submission_audit_appends_lines() {
        let state = temp_dir("audit");
        let staged = StagedSample {
            id: "sample-0123456789abcdef-1".to_string(),
            original_path: "/tmp/a.bin".to_string(),
            stored_path: "/tmp/a.bin".to_string(),
            sha256: "a".repeat(64),
            size: 3,
            created_at: "2027-01-01T00:00:00Z".to_string(),
        };
        record_submission_audit(&state, &staged, "https://example.invalid/u", "ok");
        record_submission_audit(&state, &staged, "https://example.invalid/u", "failed");
        let text = fs::read_to_string(state.join("samples-audit.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(!text.contains("Bearer"));
        assert!(text.contains("sample-0123456789abcdef-1"));
    }
}
