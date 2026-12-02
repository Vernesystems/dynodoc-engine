//! Project revision vector for live documents (backlog B3, docs/PROJECT-REVISION.md).
//!
//! Each live document of a project has an event-chain head `(seq, chain_hash)`. The vector
//! is those heads, one per document, and its id is
//!
//! ```text
//! SHA-256("dynodoc.project-revision\0v1\0" || project UUID (16 bytes)
//!         || for each head, in document-UUID byte order:
//!            document UUID (16) || seq (u64 big-endian) || chain_hash (32))
//! ```
//!
//! The id uses only values every replica of the chains holds, so the service, a client
//! that synced the same heads and an independent engine compute the same id. It is pure
//! (also in the WebAssembly build). Checkpoint state roots are not hashed: a checkpoint is
//! derived from the chain and created lazily, so hashing it would change the id without
//! an edit. A document without events is `seq` 0 with the zero hash.
use crate::hashing::{sha256, ZERO_HASH};
use uuid::Uuid;

const DOMAIN: &[u8] = b"dynodoc.project-revision\0v1\0";

/// One document's event-chain head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub document: Uuid,
    pub seq: u64,
    pub chain_hash: [u8; 32],
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("document {0} has two heads")]
    DuplicateDocument(Uuid),
    #[error("document {0}: seq 0 goes with the zero chain hash, and only it")]
    Genesis(Uuid),
}

/// The revision id of `heads`, in any order.
pub fn id(project: Uuid, heads: &[Head]) -> Result<[u8; 32], Error> {
    let mut sorted: Vec<&Head> = heads.iter().collect();
    sorted.sort_by_key(|h| h.document);
    let mut bytes = Vec::with_capacity(DOMAIN.len() + 16 + 56 * sorted.len());
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(project.as_bytes());
    for (i, head) in sorted.iter().enumerate() {
        if i > 0 && sorted[i - 1].document == head.document {
            return Err(Error::DuplicateDocument(head.document));
        }
        if (head.seq == 0) != (head.chain_hash == ZERO_HASH) {
            return Err(Error::Genesis(head.document));
        }
        bytes.extend_from_slice(head.document.as_bytes());
        bytes.extend_from_slice(&head.seq.to_be_bytes());
        bytes.extend_from_slice(&head.chain_hash);
    }
    Ok(sha256(&[&bytes]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(byte: u8, seq: u64) -> Head {
        Head {
            document: Uuid::from_bytes([byte; 16]),
            seq,
            chain_hash: if seq == 0 { ZERO_HASH } else { [byte; 32] },
        }
    }

    #[test]
    fn order_free_and_every_field_counts() {
        let project = Uuid::from_bytes([7; 16]);
        let (a, b) = (head(1, 3), head(2, 0));
        let base = id(project, &[a, b]).unwrap();
        assert_eq!(base, id(project, &[b, a]).unwrap());
        assert_ne!(base, id(Uuid::from_bytes([8; 16]), &[a, b]).unwrap());
        assert_ne!(base, id(project, &[a]).unwrap());
        assert_ne!(base, id(project, &[head(1, 4), b]).unwrap());
        let mut other = a;
        other.chain_hash[31] ^= 1;
        assert_ne!(base, id(project, &[other, b]).unwrap());
    }

    #[test]
    fn duplicates_and_genesis_mismatches_are_refused() {
        let project = Uuid::nil();
        assert_eq!(
            id(project, &[head(1, 1), head(1, 2)]),
            Err(Error::DuplicateDocument(Uuid::from_bytes([1; 16])))
        );
        let mut empty = head(1, 0);
        empty.chain_hash[0] = 1;
        assert!(matches!(id(project, &[empty]), Err(Error::Genesis(_))));
        let mut zero = head(1, 1);
        zero.chain_hash = ZERO_HASH;
        assert!(matches!(id(project, &[zero]), Err(Error::Genesis(_))));
    }
}
