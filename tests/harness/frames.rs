use bytes::BytesMut;

use soyokaze::versions::{h2, h3};
use soyokaze::websocket;
use soyokaze::versions::quic;

pub fn check(data: &[u8]) {
    http2(data);
    http3(data);
    varints(data);
    websocket(data);
}

pub fn http2(data: &[u8]) {
    let Some(head) = data.get(..h2::FrameHeader::SIZE) else {
        return;
    };

    let Ok(octets) = <[u8; h2::FrameHeader::SIZE]>::try_from(head) else {
        return;
    };

    let (_, header) = h2::FrameHeader::decode(&octets);
    let Some(header) = header else {
        return;
    };

    let payload = &data[h2::FrameHeader::SIZE..];
    if payload.len() > h2::Settings::MAXIMUM_FRAME_SIZE as usize {
        return;
    }

    let header = h2::FrameHeader { length: payload.len() as u32, ..header };
    let Ok(frame) = h2::Frame::decode(header, bytes::Bytes::copy_from_slice(payload)) else {
        return;
    };

    let encoded = frame.encode();
    assert_eq!(
        encoded.len(),
        h2::FrameHeader::SIZE + frame.payload().len(),
        "a re-encoded frame disagreed with its own payload length",
    );

    let Ok(octets) = <[u8; h2::FrameHeader::SIZE]>::try_from(&encoded[..h2::FrameHeader::SIZE]) else {
        panic!("a re-encoded frame had no frame header");
    };

    let (_, header) = h2::FrameHeader::decode(&octets);
    let header = header.expect("a re-encoded frame named a frame type that does not exist");

    let again = h2::Frame::decode(header, bytes::Bytes::copy_from_slice(&encoded[h2::FrameHeader::SIZE..]));
    assert_eq!(again.ok(), Some(frame), "an HTTP/2 frame did not survive re-encoding");
}

pub fn http3(data: &[u8]) {
    let mut buffer = BytesMut::from(data);

    while let Ok(Some(frame)) = h3::Frame::parse(&mut buffer) {
        let encoded = frame.encode();

        let mut written = BytesMut::from(&encoded[..]);
        let again = h3::Frame::parse(&mut written);

        assert_eq!(again.ok().flatten(), Some(frame), "an HTTP/3 frame did not survive re-encoding");
        assert!(written.is_empty(), "re-parsing a frame left octets behind");
    }
}

pub fn varints(data: &[u8]) {
    let (consumed, value) = quic::Varint::decode(data);
    if consumed == 0 {
        return;
    }

    assert!(consumed <= data.len(), "the varint decoder ran past the end of the input");
    assert!(value <= quic::Varint::MAXIMUM, "the varint decoder returned a value no varint can hold");

    let mut out = BytesMut::new();
    quic::Varint::encode(&mut out, value);

    assert_eq!(out.len(), quic::Varint::len(value), "varint_len disagreed with encode_varint");
    assert_eq!(quic::Varint::decode(&out), (out.len(), value), "varint {value} did not survive re-encoding");
}

/// Reads one frame from `data` with [`websocket::Frame::take`], returning how
/// many octets it took.
pub fn websocket_decode(data: &[u8]) -> Result<Option<(usize, websocket::Frame)>, soyokaze::Error> {
    let mut buffer = BytesMut::from(data);
    let frame = websocket::Frame::take(&mut buffer)?;
    Ok(frame.map(|frame| (data.len() - buffer.len(), frame)))
}

pub fn websocket(data: &[u8]) {
    let Ok(Some((consumed, frame))) = websocket_decode(data) else {
        return;
    };

    assert!(consumed <= data.len(), "the frame decoder ran past the end of the input");

    let encoded = frame.encode();
    let again = websocket_decode(&encoded);

    assert_eq!(
        again.ok().flatten(),
        Some((encoded.len(), frame)),
        "a WebSocket frame did not survive re-encoding",
    );
}
