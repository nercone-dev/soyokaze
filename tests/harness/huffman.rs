use soyokaze::codecs::huffman::Huffman;

pub fn check(data: &[u8]) {
    decode(data);
    roundtrip(data);
}

pub fn decode(data: &[u8]) {
    let Ok(decoded) = Huffman::decode(data) else {
        return;
    };

    let reencoded = Huffman::encode(&decoded);
    assert_eq!(
        reencoded.len(),
        Huffman::encoded_len(&decoded),
        "encoded_len disagreed with encode for {decoded:?}",
    );

    assert_eq!(
        Huffman::decode(&reencoded).as_deref(),
        Ok(&decoded[..]),
        "re-encoding a decoded string did not decode back to it",
    );
}

pub fn roundtrip(data: &[u8]) {
    let encoded = Huffman::encode(data);

    assert_eq!(encoded.len(), Huffman::encoded_len(data), "encoded_len disagreed with encode");
    assert_eq!(Huffman::decode(&encoded).as_deref(), Ok(data), "a round trip changed the string");
}
