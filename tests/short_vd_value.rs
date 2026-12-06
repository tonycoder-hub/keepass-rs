//! Database::parse must return an error, not panic, on a short typed VariantDictionary value (#395).

use keepass::{Database, DatabaseKey};

#[test]
fn short_uint64_kdf_parameter_returns_error() {
    let mut data: Vec<u8> = vec![
        0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, // signatures
        0x00, 0x00, 0x04, 0x00, // version 4.0
    ];
    // VariantDictionary: version 0x0100, one UInt64 (0x05) item "I" with a 0-byte value, end
    let vd: Vec<u8> = vec![0x00, 0x01, 0x05, 1, 0, 0, 0, b'I', 0, 0, 0, 0, 0x00];
    data.push(11); // KdfParameters
    data.extend((vd.len() as u32).to_le_bytes());
    data.extend(&vd);
    data.extend([0, 0, 0, 0, 0]); // EndOfHeader

    let res = Database::parse(&data, DatabaseKey::new().with_password("x"));
    assert!(
        res.is_err(),
        "expected a parse error for a short UInt64 KDF parameter, got {:?}",
        res
    );
}
