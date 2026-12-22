//! The `DYNOSEAL` container (cryptographic design section 8): a clear binary header, then
//! AES-256-GCM ciphertext under a single-use key derived from the epoch key and a random
//! salt, with a key commitment checked before decryption. The service validates the header,
//! size, child references and address ([`validate`]) and never decrypts.
//!
//! Without `persistence` (the WebAssembly engine) only the keyless half builds: [`Header`],
//! [`address`], [`validate`], [`references`] and [`aad`]; browsers seal and open with Web Crypto.
#[cfg(feature = "local")]
use super::keys;
use super::{lp, sha256, Error};
use crate::shared_checkpoint::Address;
#[cfg(feature = "local")]
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
#[cfg(feature = "local")]
use serde_json::{json, Value};
#[cfg(feature = "local")]
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub const MAGIC: &[u8; 8] = b"DYNOSEAL";
pub const FORMAT_VERSION: u8 = 1;
/// Suite 0x01: AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256, Ed25519, HPKE X25519 (design 3.1).
pub const SUITE: u8 = 1;
pub const HEADER_LEN: usize = 74;
pub const TAG_LEN: usize = 16;
/// The existing `MAX_OBJECT_BYTES` of the object store.
pub const MAX_OBJECT_BYTES: usize = 1024 * 1024;
pub const MAX_REFS: usize = 4096;
pub const AAD_LABEL: &[u8] = b"dynodoc.seal.v1";
pub const KEY_BLOCK_INFO: &[u8] = b"dynodoc.seal.v1/aead+nonce+commit\0";
pub const ADDRESS_DOMAIN: &[u8] = b"dynodoc.sealed-object\0v1\0";
/// Padding buckets of design 8.6 (extended up to 1 MiB so compressed payloads > 64 KiB
/// do not leak exact byte length).
pub const BUCKETS: [usize; 14] = [
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288, 1048576,
];
/// Flag bit 0: payload inside the framed plaintext is raw-DEFLATE compressed (`miniz_oxide`)
/// BEFORE power-of-two bucket padding and AES-256-GCM encryption.
pub const FLAG_DEFLATE: u8 = 0x01;
/// Flag bit 1: payload is a semantic delta (`Kind::Delta`) encoded relative to a local base.
pub const FLAG_ZSTD_DELTA: u8 = 0x02;
pub const KNOWN_FLAGS: u8 = FLAG_DEFLATE | FLAG_ZSTD_DELTA;

/// Options controlling compression when sealing an object.
///
/// CRIME/BREACH mitigation: compression always happens BEFORE power-of-two bucket padding
/// (`128..65536 B`) and AEAD encryption. Setting `allow_compression = false` forces
/// uncompressed bucket-padded output even when `compress = true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealOptions {
    pub compress: bool,
    pub allow_compression: bool,
}

impl Default for SealOptions {
    fn default() -> Self {
        Self {
            compress: false,
            allow_compression: true,
        }
    }
}

impl SealOptions {
    pub const fn compressed() -> Self {
        Self {
            compress: true,
            allow_compression: true,
        }
    }

    pub const fn uncompressed() -> Self {
        Self {
            compress: false,
            allow_compression: false,
        }
    }
}

/// Object kinds of design 8.2, plus `Delta = 10` for `zk_delta_only` commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Kind {
    NodeFields = 1,
    TextChunk = 2,
    Comment = 3,
    Suggestion = 4,
    Meta = 5,
    AssetChunk = 6,
    Bundle = 7,
    Event = 8,
    StateIndex = 9,
    Delta = 10,
}

impl Kind {
    pub fn from_byte(byte: u8) -> Result<Self, Error> {
        Ok(match byte {
            1 => Self::NodeFields,
            2 => Self::TextChunk,
            3 => Self::Comment,
            4 => Self::Suggestion,
            5 => Self::Meta,
            6 => Self::AssetChunk,
            7 => Self::Bundle,
            8 => Self::Event,
            9 => Self::StateIndex,
            10 => Self::Delta,
            _ => return Err(Error::Unsupported("sealed object kind")),
        })
    }
    /// The kind's name, as the SDK writes it (`node_fields`, `comment`, ...).
    pub fn name(self) -> &'static str {
        match self {
            Self::NodeFields => "node_fields",
            Self::TextChunk => "text_chunk",
            Self::Comment => "comment",
            Self::Suggestion => "suggestion",
            Self::Meta => "meta",
            Self::AssetChunk => "asset_chunk",
            Self::Bundle => "bundle",
            Self::Event => "event",
            Self::StateIndex => "state_index",
            Self::Delta => "delta",
        }
    }
    /// The plaintext body key: node fields are `fields`, everything else `value`.
    #[cfg(feature = "local")]
    fn body_key(self) -> &'static str {
        if self == Self::NodeFields {
            "fields"
        } else {
            "value"
        }
    }
}

/// Where an object sits. A reader builds this from its own knowledge (design 8.9 step 4),
/// never from fields the service supplied separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context<'a> {
    pub project: Uuid,
    /// `None` for project-level kinds (16 zero bytes in the AAD).
    pub document: Option<Uuid>,
    /// Node id, or the client event ULID for kind 8; empty when not node-bound.
    pub node: &'a str,
    pub kind: Kind,
    pub epoch: u32,
    /// Node revision, the author's base sequence for kind 8, or 0.
    pub revision: u64,
}

/// The clear header. `key_id` selects among held epoch keys; it is not authenticated alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub suite: u8,
    pub kind: Kind,
    pub flags: u8,
    pub epoch: u32,
    pub key_id: [u8; 8],
    pub salt: [u8; 32],
    pub key_commitment: [u8; 16],
    pub refs: Vec<[u8; 32]>,
}

impl Header {
    pub fn is_deflated(&self) -> bool {
        self.flags & FLAG_DEFLATE != 0
    }

    pub fn is_delta_encoded(&self) -> bool {
        self.flags & FLAG_ZSTD_DELTA != 0
    }

    /// Strict parse of a whole object. Returns the header and the ciphertext offset.
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), Error> {
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(Error::Limit("sealed object bytes"));
        }
        if bytes.len() < HEADER_LEN + TAG_LEN || &bytes[..8] != MAGIC {
            return Err(Error::Malformed("sealed object header"));
        }
        if bytes[8] != FORMAT_VERSION {
            return Err(Error::Unsupported("sealed object version"));
        }
        if bytes[9] != SUITE {
            return Err(Error::Unsupported("suite"));
        }
        let kind = Kind::from_byte(bytes[10])?;
        let flags = bytes[11];
        if flags & !KNOWN_FLAGS != 0 {
            return Err(Error::Unsupported("sealed object flags"));
        }
        if (flags & FLAG_ZSTD_DELTA != 0) != (kind == Kind::Delta) {
            return Err(Error::Malformed("sealed object flags"));
        }
        let epoch = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if epoch == 0 {
            return Err(Error::Malformed("epoch"));
        }
        let ref_count = u16::from_be_bytes([bytes[72], bytes[73]]) as usize;
        if ref_count > MAX_REFS {
            return Err(Error::Limit("child references"));
        }
        let body = HEADER_LEN + 32 * ref_count;
        if bytes.len() < body + TAG_LEN {
            return Err(Error::Malformed("sealed object length"));
        }
        let mut refs = Vec::with_capacity(ref_count);
        for chunk in bytes[HEADER_LEN..body].chunks_exact(32) {
            let mut r = [0u8; 32];
            r.copy_from_slice(chunk);
            if refs.last().is_some_and(|last: &[u8; 32]| *last >= r) {
                return Err(Error::Malformed(
                    "child references must be strictly ascending",
                ));
            }
            refs.push(r);
        }
        let ciphertext = bytes.len() - body - TAG_LEN;
        if ciphertext < 4 || !padded_len_ok(ciphertext) {
            return Err(Error::Malformed("padded length"));
        }
        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&bytes[16..24]);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&bytes[24..56]);
        let mut key_commitment = [0u8; 16];
        key_commitment.copy_from_slice(&bytes[56..72]);
        Ok((
            Self {
                suite: SUITE,
                kind,
                flags,
                epoch,
                key_id,
                salt,
                key_commitment,
                refs,
            },
            body,
        ))
    }
}

fn padded_len_ok(len: usize) -> bool {
    BUCKETS.contains(&len) || len > *BUCKETS.last().unwrap_or(&1_048_576)
}

#[cfg(feature = "local")]
fn padded_len(framed: usize) -> usize {
    BUCKETS
        .iter()
        .copied()
        .find(|b| *b >= framed)
        .unwrap_or(framed)
}

/// `SHA-256("dynodoc.sealed-object\0v1\0" || bytes)`, the object's store address.
pub fn address(bytes: &[u8]) -> Result<Address, Error> {
    to_address(sha256(&[ADDRESS_DOMAIN, bytes]))
}

pub(crate) fn to_address(bytes: [u8; 32]) -> Result<Address, Error> {
    Address::try_from(super::hex(&bytes)).map_err(|_| Error::Malformed("address"))
}

/// The service-side check: header syntax, bounds, sorted unique refs and the address.
/// Grants no access and never decrypts.
pub fn validate(expected: &Address, bytes: &[u8]) -> Result<Header, Error> {
    let (header, _) = Header::parse(bytes)?;
    if address(bytes)? != *expected {
        return Err(Error::Malformed("sealed object address"));
    }
    Ok(header)
}

/// Child addresses in the clear header, for retention, transfer and erasure planning.
pub fn references(expected: &Address, bytes: &[u8]) -> Result<Vec<Address>, Error> {
    validate(expected, bytes)?
        .refs
        .into_iter()
        .map(to_address)
        .collect()
}

/// The associated data of design 8.3 (175 bytes for a 26-character node id).
pub fn aad(ctx: &Context<'_>, refs: &[[u8; 32]]) -> Vec<u8> {
    aad_with_flags(ctx, refs, 0)
}

/// Associated data binding non-zero `flags` into AEAD/commitment authentication while
/// preserving v1 zero-flag byte parity.
pub fn aad_with_flags(ctx: &Context<'_>, refs: &[[u8; 32]], flags: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(160 + ctx.node.len() + usize::from(flags != 0) * 9);
    lp(&mut out, AAD_LABEL);
    lp(&mut out, ctx.project.as_bytes());
    lp(&mut out, ctx.document.unwrap_or(Uuid::nil()).as_bytes());
    lp(&mut out, ctx.node.as_bytes());
    lp(&mut out, &[ctx.kind as u8]);
    out.extend_from_slice(&ctx.epoch.to_be_bytes());
    out.extend_from_slice(&ctx.revision.to_be_bytes());
    lp(&mut out, &[SUITE]);
    let concatenated: Vec<u8> = refs.concat();
    lp(&mut out, &sha256(&[&concatenated]));
    if flags != 0 {
        lp(&mut out, &[flags]);
    }
    out
}

/// The 76-byte per-object key block: AEAD key, nonce, commitment key.
#[cfg(feature = "local")]
pub struct KeyBlock {
    pub key: keys::Key,
    pub nonce: [u8; 12],
    pub commit_key: keys::Key,
}

#[cfg(feature = "local")]
pub fn key_block(key: &keys::Key, salt: &[u8; 32]) -> Result<KeyBlock, Error> {
    let mut okm = [0u8; 76];
    keys::hkdf(key.as_bytes(), salt, &[KEY_BLOCK_INFO, &[SUITE]], &mut okm)?;
    let block = KeyBlock {
        key: keys::Key::from_slice(&okm[..32])?,
        nonce: okm[32..44]
            .try_into()
            .map_err(|_| Error::Malformed("nonce"))?,
        commit_key: keys::Key::from_slice(&okm[44..76])?,
    };
    zeroize::Zeroize::zeroize(&mut okm);
    Ok(block)
}

#[cfg(feature = "local")]
pub fn commitment(commit_key: &keys::Key, aad: &[u8]) -> [u8; 16] {
    let tag = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, commit_key.as_bytes()),
        aad,
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag.as_ref()[..16]);
    out
}

/// The canonical plaintext body `{"cid":..,"fields"|"value":..,"v":1}` with the keyed
/// identifier of the content inside, so the service never sees it (design 9.2).
#[cfg(feature = "local")]
pub fn body(cid_key: &keys::Key, kind: Kind, content: &Value) -> Vec<u8> {
    let canonical = crate::hashing::canonical_json(content);
    let cid = keys::cid(cid_key, kind as u8, &canonical);
    let mut body = serde_json::Map::new();
    body.insert("cid".into(), json!(super::hex(&cid)));
    body.insert(kind.body_key().into(), content.clone());
    body.insert("v".into(), json!(1));
    crate::hashing::canonical_json(&Value::Object(body))
}

/// Seal `content` for `ctx` under `key` (K_doc, K_meta or an explicit document root) with a
/// fresh random salt. `refs` are child addresses; they stay in the clear, sorted.
#[cfg(feature = "local")]
pub fn seal(
    key: &keys::Key,
    key_id: [u8; 8],
    cid_key: &keys::Key,
    ctx: &Context<'_>,
    refs: &[Address],
    content: &Value,
) -> Result<Vec<u8>, Error> {
    seal_with_options(
        key,
        key_id,
        cid_key,
        ctx,
        refs,
        content,
        SealOptions::default(),
    )
}

/// Seal `content` for `ctx` with explicit compression options (`SealOptions`).
/// Strictly enforces: Compress (if enabled & allowed) -> Power-of-Two Bucket Pad -> AEAD.
#[cfg(feature = "local")]
pub fn seal_with_options(
    key: &keys::Key,
    key_id: [u8; 8],
    cid_key: &keys::Key,
    ctx: &Context<'_>,
    refs: &[Address],
    content: &Value,
    options: SealOptions,
) -> Result<Vec<u8>, Error> {
    seal_with_options_and_salt(
        key,
        key_id,
        cid_key,
        ctx,
        refs,
        content,
        options,
        super::random::<32>()?,
    )
}

/// [`seal`] with a caller-chosen salt, for published test vectors only: a repeated salt
/// under one key repeats the AES-GCM key and nonce.
#[cfg(feature = "local")]
pub fn seal_with_salt(
    key: &keys::Key,
    key_id: [u8; 8],
    cid_key: &keys::Key,
    ctx: &Context<'_>,
    refs: &[Address],
    content: &Value,
    salt: [u8; 32],
) -> Result<Vec<u8>, Error> {
    seal_with_options_and_salt(
        key,
        key_id,
        cid_key,
        ctx,
        refs,
        content,
        SealOptions::default(),
        salt,
    )
}

/// [`seal_with_options`] with a caller-chosen salt, for deterministic tests and vectors only.
#[cfg(feature = "local")]
#[allow(clippy::too_many_arguments)]
pub fn seal_with_options_and_salt(
    key: &keys::Key,
    key_id: [u8; 8],
    cid_key: &keys::Key,
    ctx: &Context<'_>,
    refs: &[Address],
    content: &Value,
    options: SealOptions,
    salt: [u8; 32],
) -> Result<Vec<u8>, Error> {
    if ctx.epoch == 0 {
        return Err(Error::Malformed("epoch"));
    }
    let mut raw: Vec<[u8; 32]> = refs
        .iter()
        .map(|a| super::unhex::<32>(a.as_str(), "address"))
        .collect::<Result<_, _>>()?;
    raw.sort();
    raw.dedup();
    if raw.len() > MAX_REFS {
        return Err(Error::Limit("child references"));
    }
    let body = body(cid_key, ctx.kind, content);
    let mut flags = 0u8;
    let payload = if options.compress && options.allow_compression {
        flags |= FLAG_DEFLATE;
        miniz_oxide::deflate::compress_to_vec(&body, 6)
    } else {
        body
    };
    if ctx.kind == Kind::Delta {
        flags |= FLAG_ZSTD_DELTA;
    }
    let framed = 4 + payload.len();
    let mut plaintext = Vec::with_capacity(padded_len(framed));
    plaintext.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    plaintext.extend_from_slice(&payload);
    plaintext.resize(padded_len(framed), 0);
    let aad = aad_with_flags(ctx, &raw, flags);
    let block = key_block(key, &salt)?;
    let mut out = Vec::with_capacity(HEADER_LEN + 32 * raw.len() + plaintext.len() + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[FORMAT_VERSION, SUITE, ctx.kind as u8, flags]);
    out.extend_from_slice(&ctx.epoch.to_be_bytes());
    out.extend_from_slice(&key_id);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&commitment(&block.commit_key, &aad));
    out.extend_from_slice(&(raw.len() as u16).to_be_bytes());
    for r in &raw {
        out.extend_from_slice(r);
    }
    let cipher = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, block.key.as_bytes()).map_err(|_| Error::Malformed("key"))?,
    );
    let tag = cipher
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(block.nonce),
            Aad::from(&aad),
            &mut plaintext,
        )
        .map_err(|_| Error::Authentication)?;
    out.extend_from_slice(&plaintext);
    out.extend_from_slice(tag.as_ref());
    if out.len() > MAX_OBJECT_BYTES {
        return Err(Error::Limit("sealed object bytes"));
    }
    Ok(out)
}

/// Open an object at `ctx` with the epoch key whose identifier is `key_id`: commitment first, then AES-256-GCM, then the frame, padding,
/// optional bounded decompression (`FLAG_DEFLATE`), body shape and the keyed identifier. Returns the content (`fields` or `value`).
#[cfg(feature = "local")]
pub fn open(
    key: &keys::Key,
    key_id: [u8; 8],
    cid_key: &keys::Key,
    ctx: &Context<'_>,
    bytes: &[u8],
) -> Result<Value, Error> {
    let (header, body_at) = Header::parse(bytes)?;
    // The hint is outside the AAD; checking it against the chosen key makes every header
    // byte fail closed (design 14).
    if !bool::from(header.key_id.ct_eq(&key_id)) {
        return Err(Error::Refused(
            "object key id differs from the held epoch key",
        ));
    }
    if header.kind != ctx.kind {
        return Err(Error::Refused("object kind differs from its position"));
    }
    if header.epoch != ctx.epoch {
        return Err(Error::Refused("object epoch differs from its position"));
    }
    let aad = aad_with_flags(ctx, &header.refs, header.flags);
    let block = key_block(key, &header.salt)?;
    if !bool::from(commitment(&block.commit_key, &aad).ct_eq(&header.key_commitment)) {
        return Err(Error::Commitment);
    }
    let cipher = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, block.key.as_bytes()).map_err(|_| Error::Malformed("key"))?,
    );
    let mut buffer = bytes[body_at..].to_vec();
    let plaintext = cipher
        .open_in_place(
            Nonce::assume_unique_for_key(block.nonce),
            Aad::from(&aad),
            &mut buffer,
        )
        .map_err(|_| Error::Authentication)?;
    let length =
        u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
    if 4 + length > plaintext.len()
        || padded_len(4 + length) != plaintext.len()
        || plaintext[4 + length..].iter().any(|b| *b != 0)
    {
        return Err(Error::Malformed("plaintext frame or padding"));
    }
    let raw_body = &plaintext[4..4 + length];
    let decompressed;
    let body: &[u8] = if header.is_deflated() {
        decompressed =
            miniz_oxide::inflate::decompress_to_vec_with_limit(raw_body, MAX_OBJECT_BYTES)
                .map_err(|e| match e.status {
                    miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
                        Error::Limit("decompressed sealed object bytes")
                    }
                    _ => Error::Malformed("compressed sealed body"),
                })?;
        &decompressed
    } else {
        raw_body
    };
    let value: Value =
        serde_json::from_slice(body).map_err(|_| Error::Malformed("plaintext body"))?;
    let map = value
        .as_object()
        .ok_or(Error::Malformed("plaintext body"))?;
    let content = map
        .get(ctx.kind.body_key())
        .ok_or(Error::Malformed("plaintext body"))?;
    if map.len() != 3
        || map.get("v") != Some(&json!(1))
        || self::body(cid_key, ctx.kind, content) != body
    {
        return Err(Error::Malformed("plaintext body or keyed identifier"));
    }
    Ok(content.clone())
}

#[cfg(all(test, feature = "local"))]
mod compression_tests {
    use super::*;

    fn test_ctx(kind: Kind) -> Context<'static> {
        Context {
            project: Uuid::from_u128(1),
            document: Some(Uuid::from_u128(2)),
            node: "delta",
            kind,
            epoch: 1,
            revision: 1,
        }
    }

    #[test]
    fn compress_then_bucket_pad_then_aead_and_allow_compression_policy() {
        let root = keys::Key::from_bytes([0x42; 32]);
        let doc = keys::doc_key(&root, Uuid::from_u128(1), Uuid::from_u128(2)).unwrap();
        let cid = keys::cid_key(&root).unwrap();
        let key_id = keys::key_id(1, &root);
        let ctx = test_ctx(Kind::Delta);
        let payload = json!({"text": "repeated contract clause ".repeat(400)});

        let compressed = seal_with_options(
            &doc,
            key_id,
            &cid,
            &ctx,
            &[],
            &payload,
            SealOptions::compressed(),
        )
        .unwrap();
        let (hdr, body_at) = Header::parse(&compressed).unwrap();
        assert_eq!(hdr.kind, Kind::Delta);
        assert!(hdr.is_deflated());
        assert!(hdr.is_delta_encoded());
        let ct_len = compressed.len() - body_at - TAG_LEN;
        assert!(
            BUCKETS.contains(&ct_len),
            "ct_len={ct_len} must be bucketed"
        );
        assert!(
            compressed.len() < 512,
            "compressed payload should shrink dramatically"
        );
        assert_eq!(
            open(&doc, key_id, &cid, &ctx, &compressed).unwrap(),
            payload
        );

        // Policy `allow_compression = false` forces uncompressed bucket-padded output
        // even when `compress = true`.
        let uncompressed = seal_with_options(
            &doc,
            key_id,
            &cid,
            &ctx,
            &[],
            &payload,
            SealOptions {
                compress: true,
                allow_compression: false,
            },
        )
        .unwrap();
        let (hdr2, body_at2) = Header::parse(&uncompressed).unwrap();
        assert!(!hdr2.is_deflated());
        assert!(hdr2.is_delta_encoded());
        let ct_len2 = uncompressed.len() - body_at2 - TAG_LEN;
        assert!(BUCKETS.contains(&ct_len2));
        assert!(uncompressed.len() > compressed.len());
        assert_eq!(
            open(&doc, key_id, &cid, &ctx, &uncompressed).unwrap(),
            payload
        );
    }

    #[test]
    fn zip_bomb_exceeding_max_object_bytes_is_rejected_before_allocating_unbounded_memory() {
        let root = keys::Key::from_bytes([0x77; 32]);
        let doc = keys::doc_key(&root, Uuid::from_u128(1), Uuid::from_u128(2)).unwrap();
        let cid = keys::cid_key(&root).unwrap();
        let key_id = keys::key_id(1, &root);
        let ctx = test_ctx(Kind::Delta);

        // Craft a raw DEFLATE stream expanding to MAX_OBJECT_BYTES + 4096 zeros (~1.5 KiB compressed).
        let huge = vec![b'A'; MAX_OBJECT_BYTES + 4096];
        let deflated = miniz_oxide::deflate::compress_to_vec(&huge, 6);
        assert!(deflated.len() < 4096);

        let salt = crate::e2ee::random::<32>().unwrap();
        let framed = 4 + deflated.len();
        let mut plaintext = Vec::with_capacity(padded_len(framed));
        plaintext.extend_from_slice(&(deflated.len() as u32).to_be_bytes());
        plaintext.extend_from_slice(&deflated);
        plaintext.resize(padded_len(framed), 0);

        let flags = FLAG_DEFLATE | FLAG_ZSTD_DELTA;
        let aad_bytes = aad_with_flags(&ctx, &[], flags);
        let block = key_block(&doc, &salt).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&[FORMAT_VERSION, SUITE, Kind::Delta as u8, flags]);
        out.extend_from_slice(&ctx.epoch.to_be_bytes());
        out.extend_from_slice(&key_id);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&commitment(&block.commit_key, &aad_bytes));
        out.extend_from_slice(&0u16.to_be_bytes());
        let cipher = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, block.key.as_bytes()).unwrap());
        let tag = cipher
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(block.nonce),
                Aad::from(&aad_bytes),
                &mut plaintext,
            )
            .unwrap();
        out.extend_from_slice(&plaintext);
        out.extend_from_slice(tag.as_ref());

        let err = open(&doc, key_id, &cid, &ctx, &out).unwrap_err();
        assert_eq!(err, Error::Limit("decompressed sealed object bytes"));
    }

    #[test]
    fn flags_are_bound_in_aad_delta_flag_matches_kind_and_large_buckets_pad_above_64k() {
        let root = keys::Key::from_bytes([0x55; 32]);
        let doc = keys::doc_key(&root, Uuid::from_u128(1), Uuid::from_u128(2)).unwrap();
        let cid = keys::cid_key(&root).unwrap();
        let key_id = keys::key_id(1, &root);

        // 1. Flipping FLAG_DEFLATE in header fails commitment/AAD authentication.
        let ctx_comment = test_ctx(Kind::Comment);
        let payload = json!({"text": "flag binding check ".repeat(30)});
        let mut sealed = seal_with_options(
            &doc,
            key_id,
            &cid,
            &ctx_comment,
            &[],
            &payload,
            SealOptions::compressed(),
        )
        .unwrap();
        assert_eq!(sealed[11], FLAG_DEFLATE);
        sealed[11] = 0;
        assert_eq!(
            open(&doc, key_id, &cid, &ctx_comment, &sealed).unwrap_err(),
            Error::Commitment
        );

        // 2. FLAG_ZSTD_DELTA must strictly match Kind::Delta in Header::parse.
        let mut bad_non_delta = seal_with_options(
            &doc,
            key_id,
            &cid,
            &ctx_comment,
            &[],
            &payload,
            SealOptions::uncompressed(),
        )
        .unwrap();
        bad_non_delta[11] = FLAG_ZSTD_DELTA;
        assert_eq!(
            Header::parse(&bad_non_delta).unwrap_err(),
            Error::Malformed("sealed object flags")
        );

        let ctx_delta = test_ctx(Kind::Delta);
        let mut bad_delta = seal_with_options(
            &doc,
            key_id,
            &cid,
            &ctx_delta,
            &[],
            &payload,
            SealOptions::uncompressed(),
        )
        .unwrap();
        assert_eq!(bad_delta[11], FLAG_ZSTD_DELTA);
        bad_delta[11] = 0;
        assert_eq!(
            Header::parse(&bad_delta).unwrap_err(),
            Error::Malformed("sealed object flags")
        );

        // 3. Payloads > 64 KiB are padded to 131072 / 262144 / 524288 buckets instead of leaking exact size.
        let big = json!({"data": "x".repeat(70_000)});
        let sealed_big = seal_with_options(
            &doc,
            key_id,
            &cid,
            &ctx_delta,
            &[],
            &big,
            SealOptions::uncompressed(),
        )
        .unwrap();
        let (_, body_at) = Header::parse(&sealed_big).unwrap();
        let ct_len = sealed_big.len() - body_at - TAG_LEN;
        assert_eq!(ct_len, 131_072);
        assert_eq!(
            open(&doc, key_id, &cid, &ctx_delta, &sealed_big).unwrap(),
            big
        );

        // 4. Rust <-> TypeScript parity vector with non-zero flags (FLAG_DEFLATE | FLAG_ZSTD_DELTA) bound in AAD.
        let root_parity = keys::Key::from_bytes([0x42; 32]);
        let doc_parity =
            keys::doc_key(&root_parity, Uuid::from_u128(1), Uuid::from_u128(2)).unwrap();
        let cid_parity = keys::cid_key(&root_parity).unwrap();
        let key_id_parity = keys::key_id(1, &root_parity);
        let parity_hex = concat!(
            "44594e4f5345414c01010a0300000001d243b13951c0c9ab",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "67e616c664e5810119b9897449da62500000",
            "4314c347c8457b7d9d80a1d3527dda79228e2f67606bb6eff8f44000f78f29e5",
            "82ffe2f5969bbd655b5cb74e5a983f1a9b6aef3d1a749b56d8a757c75da04bfa",
            "fd74b8ec0489f142cece8131c2fe124dafec860ea211da8694ac144b65db5b6f",
            "cd1e1df63ada4c41167ac1b60e027320f13427c9dbb11cd44746ea0757498743",
            "8906fafb0af55cc799593798ed13a01c"
        );
        let parity_bytes = hex::decode(parity_hex).unwrap();
        assert_eq!(
            address(&parity_bytes).unwrap().as_str(),
            "51ec1fd943a9d1788639197a01f713e857bfdc04b40a608306a8ec8af3b08a7c"
        );
        assert_eq!(
            open(
                &doc_parity,
                key_id_parity,
                &cid_parity,
                &ctx_delta,
                &parity_bytes
            )
            .unwrap(),
            json!({"ops": [], "version": 1})
        );
    }
}
