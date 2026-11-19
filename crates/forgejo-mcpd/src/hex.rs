// SPDX-License-Identifier: AGPL-3.0-or-later

//! Private lowercase hexadecimal encoding for fixed digest outputs.
//!
//! `digest` 0.11 returns a `hybrid_array` output that no longer implements
//! `LowerHex`. This helper preserves the previous `{:x}` representation:
//! exactly two lowercase ASCII hex digits per byte, no separators, including
//! leading zero nibbles.

/// Encode bytes as lowercase hexadecimal, two digits per byte.
pub(crate) fn lower_hex(bytes: impl AsRef<[u8]>) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let bytes = bytes.as_ref();
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::lower_hex;
    // `sha1` and `sha2` re-export the same `digest::Digest` trait.
    use sha1::Digest as _;

    #[test]
    fn empty_input_encodes_to_empty_string() {
        assert!(lower_hex([0u8; 0]).is_empty());
        assert!(lower_hex(Vec::<u8>::new()).is_empty());
    }

    #[test]
    fn bytes_use_two_lowercase_digits_without_separators() {
        assert_eq!(lower_hex([0x00, 0x0f, 0x10, 0xab, 0xff]), "000f10abff");
        assert_eq!(lower_hex([0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        assert_eq!(lower_hex([0x00, 0x00, 0x01]), "000001");
    }

    #[test]
    fn every_byte_matches_two_digit_lowercase_encoding() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        let expected: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(lower_hex(&bytes), expected);
        assert_eq!(lower_hex(&bytes).len(), 512);
    }

    #[test]
    fn known_sha256_vectors_are_unchanged() {
        assert_eq!(
            lower_hex(sha2::Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            lower_hex(sha2::Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn known_sha1_vectors_and_git_empty_blob_oid_are_unchanged() {
        assert_eq!(
            lower_hex(sha1::Sha1::digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            lower_hex(sha1::Sha1::digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            lower_hex(sha1::Sha1::digest(b"blob 0\0")),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
    }
}
