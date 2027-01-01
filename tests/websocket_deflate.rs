//! permessage-deflate (RFC 7692), checked against the RFC's own examples and
//! its negotiation rules rather than against what the code happens to do.

use soyokaze::Error;
use soyokaze::types::{ConnectionID, Headers, Limits, Role};
use soyokaze::websocket::deflate::{Deflate, DeflateConfig, DeflateParameters, MessageDeflater, MessageInflater};
use soyokaze::websocket::extension::Extension;
use soyokaze::websocket::{CloseCode, Frame, FrameHead, Opcode, WebSocketConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn limits() -> Limits {
    Limits { read_timeout: 5.0, write_timeout: 5.0, websocket_linger_timeout: 0.0, ..Limits::default() }
}

fn id() -> ConnectionID {
    ConnectionID(bytes::Bytes::from_static(b"test"))
}

fn config(no_context_takeover: bool) -> DeflateConfig {
    DeflateConfig { level: 6, no_context_takeover }
}

fn agreed(local: bool, peer: bool) -> Deflate {
    Deflate { level: 6, local_no_context_takeover: local, peer_no_context_takeover: peer }
}

fn offer(value: &str) -> Headers {
    let mut headers = Headers::new();
    headers.append("sec-websocket-extensions", value);
    headers
}

/// A client receiving from a server (unmasked frames) that agreed on
/// permessage-deflate as `deflate` says.
fn client(deflate: Deflate, limits: Limits) -> (tokio::io::DuplexStream, WebSocketConnection<tokio::io::DuplexStream>) {
    let (peer, transport) = tokio::io::duplex(1 << 20);
    (peer, WebSocketConnection::new(transport, Role::UserAgent, id(), limits).with_deflate(Some(deflate)))
}

async fn received(frames: &[&[u8]], deflate: Deflate) -> Vec<bytes::Bytes> {
    let (mut peer, mut socket) = client(deflate, limits());
    for frame in frames {
        peer.write_all(frame).await.expect("the fixture did not write");
    }

    let mut messages = Vec::new();
    while messages.len() < frames.len() {
        match tokio::time::timeout(std::time::Duration::from_millis(500), socket.receive_message()).await {
            Ok(Ok((_, payload))) => messages.push(payload),
            _ => break,
        }
    }
    messages
}

// RFC 7692 §7.2.3.1: "Hello" compressed into one frame.
#[tokio::test]
async fn decompresses_a_single_frame_message() {
    let messages = received(&[&[0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00]], agreed(false, false)).await;
    assert_eq!(messages, vec![bytes::Bytes::from_static(b"Hello")]);
}

// RFC 7692 §7.2.3.1: the same message in two fragments, RSV1 on the first only.
#[tokio::test]
async fn decompresses_a_fragmented_message() {
    let (mut peer, mut socket) = client(agreed(false, false), limits());
    peer.write_all(&[0x41, 0x03, 0xf2, 0x48, 0xcd]).await.expect("the fixture did not write");
    peer.write_all(&[0x80, 0x04, 0xc9, 0xc9, 0x07, 0x00]).await.expect("the fixture did not write");

    let (opcode, payload) = socket.receive_message().await.expect("the message did not arrive");
    assert_eq!((opcode, &payload[..]), (Opcode::Text, &b"Hello"[..]));
}

// RFC 7692 §7.2.3.2: the second "Hello" refers back to the first through the
// window kept between messages.
#[tokio::test]
async fn keeps_the_window_between_messages() {
    let first: &[u8] = &[0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    let second: &[u8] = &[0xc1, 0x05, 0xf2, 0x00, 0x11, 0x00, 0x00];
    let messages = received(&[first, second], agreed(false, false)).await;
    assert_eq!(messages, vec![bytes::Bytes::from_static(b"Hello"), bytes::Bytes::from_static(b"Hello")]);
}

// RFC 7692 §7.2.3.2: an uncompressed message between the two does not touch
// the window.
#[tokio::test]
async fn an_uncompressed_message_leaves_the_window_alone() {
    let first: &[u8] = &[0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    let plain: &[u8] = &[0x81, 0x02, b'h', b'i'];
    let second: &[u8] = &[0xc1, 0x05, 0xf2, 0x00, 0x11, 0x00, 0x00];
    let messages = received(&[first, plain, second], agreed(false, false)).await;
    assert_eq!(messages, vec![bytes::Bytes::from_static(b"Hello"), bytes::Bytes::from_static(b"hi"), bytes::Bytes::from_static(b"Hello")]);
}

// RFC 7692 §7.2.3.3: DEFLATE with no compression (a stored block).
#[tokio::test]
async fn decompresses_a_stored_block() {
    let messages = received(&[&[0xc1, 0x0b, 0x00, 0x05, 0x00, 0xfa, 0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00]], agreed(false, false)).await;
    assert_eq!(messages, vec![bytes::Bytes::from_static(b"Hello")]);
}

// RFC 7692 §7.2.3.4: a block with BFINAL set, followed by the 0x00 that lets
// the tail be appended the usual way; and a message after it still decodes.
#[tokio::test]
async fn decompresses_a_block_with_bfinal_set() {
    let last: &[u8] = &[0xc1, 0x08, 0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00];
    let after: &[u8] = &[0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    let messages = received(&[last, after], agreed(false, false)).await;
    assert_eq!(messages, vec![bytes::Bytes::from_static(b"Hello"), bytes::Bytes::from_static(b"Hello")]);
}

// RFC 7692 §7.2.2: with context takeover a message decompresses with the
// window the last one left, and §7.2.3.4 lets that one end in a BFINAL block.
// The second message is §7.2.3.2's back-reference to "Hello".
#[tokio::test]
async fn a_message_after_a_bfinal_block_refers_back_through_the_window() {
    let last: &[u8] = &[0xc1, 0x08, 0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00];
    let referring: &[u8] = &[0xc1, 0x05, 0xf2, 0x00, 0x11, 0x00, 0x00];
    let messages = received(&[last, referring], agreed(false, false)).await;
    assert_eq!(messages, vec![bytes::Bytes::from_static(b"Hello"), bytes::Bytes::from_static(b"Hello")]);
}

/// A DEFLATE bit stream (RFC 1951 §3.1.1): fields packed from the least
/// significant bit, Huffman codes from their most significant.
struct Bits {
    octets: Vec<u8>,
    used: u32,
}

impl Bits {
    fn new() -> Self {
        Self { octets: Vec::new(), used: 0 }
    }

    fn field(&mut self, value: u32, count: u32) {
        for bit in 0..count {
            if self.used.is_multiple_of(8) {
                self.octets.push(0);
            }
            let last = self.octets.len() - 1;
            self.octets[last] |= (((value >> bit) & 1) as u8) << (self.used % 8);
            self.used += 1;
        }
    }

    fn code(&mut self, code: u32, count: u32) {
        for bit in (0..count).rev() {
            self.field((code >> bit) & 1, 1);
        }
    }

    /// A final block of fixed Huffman codes (RFC 1951 §3.2.6) holding one
    /// match of length 3 at distance 32768 (length code 257; distance code
    /// 29, extra 32768 - 24577), followed, as RFC 7692 §7.2.3.4 does, by the
    /// 0x00 that lets the tail be put back.
    fn farthest_match() -> Vec<u8> {
        let mut bits = Self::new();
        bits.field(1, 1);
        bits.field(1, 2);
        bits.code(0b0000001, 7);
        bits.code(29, 5);
        bits.field(32768 - 24577, 13);
        bits.code(0b0000000, 7);
        bits.octets.push(0x00);
        bits.octets
    }

    /// A stored block (RFC 1951 §3.2.4) holding `data`, then the 0x00 that
    /// begins the empty stored block the tail completes, as in RFC 7692
    /// §7.2.3.3 and §7.2.3.4.
    fn stored(data: &[u8], last: bool) -> Vec<u8> {
        let length = u16::try_from(data.len()).expect("a stored block holds at most 65535 octets");
        let mut block = vec![u8::from(last)];
        block.extend_from_slice(&length.to_le_bytes());
        block.extend_from_slice(&(!length).to_le_bytes());
        block.extend_from_slice(data);
        block.push(0x00);
        block
    }
}

// RFC 1951 §2: a back-reference reaches 32768 octets back, which after a
// BFINAL block (RFC 7692 §7.2.3.4) still reaches across earlier messages
// (RFC 7692 §7.2.2). The window here spans two messages.
#[test]
fn the_whole_window_outlives_a_bfinal_block() {
    let earlier = wandering(30_000, 7, 1);
    let ending = wandering(5_000, 11, 2);
    let mut inflater = MessageInflater::new(false);

    // A stored block without BFINAL (RFC 7692 §7.2.3.3).
    let first = Bits::stored(&earlier, false);
    assert_eq!(inflater.inflate(&first, true, 1 << 20).expect("the first message did not decompress"), earlier);
    assert_eq!(inflater.inflate(&Bits::stored(&ending, true), true, 1 << 20).expect("the BFINAL message did not decompress"), ending);

    let mut window = earlier.clone();
    window.extend_from_slice(&ending);
    let expected = window[window.len() - 32768..window.len() - 32768 + 3].to_vec();
    assert_eq!(inflater.inflate(&Bits::farthest_match(), true, 1 << 20).expect("the back-reference did not decompress"), expected);
}

// RFC 7692 §7.2.2: without context takeover each message starts from an empty
// window, so a reference into the last one is not valid DEFLATE.
#[test]
fn a_window_given_up_is_not_carried_over_a_bfinal_block() {
    let earlier = wandering(40_000, 7, 3);
    let mut inflater = MessageInflater::new(true);
    assert_eq!(inflater.inflate(&Bits::stored(&earlier, true), true, 1 << 20).expect("the message did not decompress"), earlier);

    // A decoder may refuse the reference or fill it from an empty window, but
    // never with the octets of the message before.
    let carried = earlier[earlier.len() - 32768..earlier.len() - 32768 + 3].to_vec();
    assert_ne!(carried, vec![0, 0, 0]);
    let result = inflater.inflate(&Bits::farthest_match(), true, 1 << 20);
    assert!(result.as_ref().map_or(true, |out| *out != carried), "{result:?}");
}

// A BFINAL block may end a frame in the middle of a message, and the window
// carries over to the frames after it within the message too.
#[test]
fn a_bfinal_block_inside_a_message_keeps_the_window_for_the_rest_of_it() {
    let earlier = wandering(40_000, 13, 4);
    let mut inflater = MessageInflater::new(true);
    let mut first = Bits::stored(&earlier, true);
    first.pop();
    assert_eq!(inflater.inflate(&first, false, 1 << 20).expect("the first frame did not decompress"), earlier);

    let expected = earlier[earlier.len() - 32768..earlier.len() - 32768 + 3].to_vec();
    assert_eq!(inflater.inflate(&Bits::farthest_match(), true, 1 << 20).expect("the back-reference did not decompress"), expected);
}

// RFC 7692 §7.2.3.5: two DEFLATE blocks in one message.
#[tokio::test]
async fn decompresses_two_blocks_in_one_message() {
    let frame: &[u8] = &[0xc1, 0x0d, 0xf2, 0x48, 0x05, 0x00, 0x00, 0x00, 0xff, 0xff, 0xca, 0xc9, 0xc9, 0x07, 0x00];
    let messages = received(&[frame], agreed(false, false)).await;
    assert_eq!(messages, vec![bytes::Bytes::from_static(b"Hello")]);
}

// RFC 7692 §7.2.3.6: an empty message is the empty stored block 0x00.
#[tokio::test]
async fn decompresses_an_empty_message() {
    let messages = received(&[&[0xc2, 0x01, 0x00]], agreed(false, false)).await;
    assert_eq!(messages, vec![bytes::Bytes::new()]);
}

#[test]
fn compresses_an_empty_message_into_one_empty_block() {
    // RFC 7692 §7.2.3.6.
    let compressed = MessageDeflater::new(6, false).compress(b"").expect("an empty message did not compress");
    let mut inflater = MessageInflater::new(false);
    assert_eq!(inflater.inflate(&compressed, true, 16).expect("it did not decompress"), b"");
    assert!(!compressed.is_empty(), "a compressed message is never an empty payload");
}

#[test]
fn compressed_messages_drop_the_four_tail_octets() {
    // RFC 7692 §7.2.1: the 0x00 0x00 0xff 0xff of the sync flush is removed.
    let compressed = MessageDeflater::new(6, false).compress(b"Hello").expect("the message did not compress");
    assert!(!compressed.ends_with(&[0x00, 0x00, 0xff, 0xff]));
    assert_eq!(MessageInflater::new(false).inflate(&compressed, true, 64).expect("it did not decompress"), b"Hello");
}

/// `length` octets that wander by at most `step` from one to the next, as
/// samples of a signal do: compressible, but not by much.
fn wandering(length: usize, step: u64, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut value: i64 = 128;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            value = (value + (state % (2 * step + 1)) as i64 - step as i64).clamp(0, 255);
            value as u8
        })
        .collect()
}

#[test]
fn every_message_compresses_into_a_whole_flushed_payload() {
    // RFC 7692 §7.2.1: each message is compressed and flushed whole, so it
    // decodes on its own, at any level and size. Messages that need more
    // than one pass of the compressor to flush (64 KiB of samples at level 1,
    // as Autobahn's case 12.2.9 sends) are among them.
    for level in 0..=9 {
        for no_context_takeover in [false, true] {
            let mut deflater = MessageDeflater::new(level, no_context_takeover);
            let mut inflater = MessageInflater::new(no_context_takeover);

            for (length, step) in [(16, 2), (4096, 2), (65536, 2), (65536, 8), (131072, 2), (262144, 1)] {
                let message = wandering(length, step, length as u64 + step);
                let compressed = deflater.compress(&message).unwrap_or_else(|error| panic!("level {level}, {length} octets did not compress: {error:?}"));
                let decompressed =
                    inflater.inflate(&compressed, true, 1 << 20).unwrap_or_else(|error| panic!("level {level}, {length} octets did not decompress: {error:?}"));
                assert!(decompressed == message, "level {level}, {length} octets came back different");
            }
        }
    }
}

#[test]
fn a_window_kept_between_messages_is_used_and_one_given_up_is_not() {
    let message = b"the same words, over and over, the same words".repeat(4);

    let mut keeping = MessageDeflater::new(6, false);
    let first = keeping.compress(&message).expect("no compression");
    let second = keeping.compress(&message).expect("no compression");
    assert!(second.len() < first.len(), "a repeated message refers back to the first");

    let mut inflater = MessageInflater::new(false);
    assert_eq!(inflater.inflate(&first, true, 1 << 20).expect("no decompression"), message);
    assert_eq!(inflater.inflate(&second, true, 1 << 20).expect("no decompression"), message);

    // RFC 7692 §7.2.1: no context takeover starts each message from an empty
    // window, so each decodes on a decompressor that forgot the last.
    let mut forgetting = MessageDeflater::new(6, true);
    let a = forgetting.compress(&message).expect("no compression");
    let b = forgetting.compress(&message).expect("no compression");
    assert_eq!(a, b);
    assert_eq!(MessageInflater::new(true).inflate(&b, true, 1 << 20).expect("no decompression"), message);
}

#[test]
fn a_message_is_held_to_its_ceiling_once_decompressed() {
    let bomb = MessageDeflater::new(9, true).compress(&vec![0u8; 1 << 20]).expect("no compression");
    assert!(bomb.len() < 4096, "a megabyte of zeros compresses to little");

    let result = MessageInflater::new(true).inflate(&bomb, true, 1024);
    assert!(matches!(result, Err(Error::Limit(_))), "{result:?}");
}

#[tokio::test]
async fn a_bomb_fails_the_connection_with_1009() {
    let bomb = MessageDeflater::new(9, true).compress(&vec![0u8; 1 << 20]).expect("no compression");
    let (mut peer, mut socket) = client(agreed(false, false), Limits { max_message_size: 4096, ..limits() });

    let mut frame = Frame::new(Opcode::Binary, bomb);
    frame.reserved = 0x40;
    peer.write_all(&frame.encode()).await.expect("the fixture did not write");

    let result = socket.receive_message().await;
    assert!(matches!(result, Err(Error::Limit(_))), "{result:?}");
    assert_eq!(close_code(&mut peer).await, Some(CloseCode::MessageTooBig.code()));
}

/// The code of the close frame the socket sent the peer, if it sent one.
async fn close_code(peer: &mut tokio::io::DuplexStream) -> Option<u16> {
    let mut data = vec![0u8; 256];
    let count = tokio::time::timeout(std::time::Duration::from_secs(2), peer.read(&mut data)).await.ok()?.ok()?;
    let mut buffer = bytes::BytesMut::from(&data[..count]);
    let frame = Frame::take(&mut buffer).ok()??;
    (frame.opcode == Opcode::Close).then(|| u16::from_be_bytes([frame.payload[0], frame.payload[1]]))
}

// RFC 7692 §6: RSV1 only on the first frame of a data message.
#[tokio::test]
async fn refuses_rsv1_on_a_continuation_or_a_control_frame() {
    for frames in [vec![vec![0x01, 0x01, b'a'], vec![0xc0, 0x01, b'b']], vec![vec![0xc9, 0x00]]] {
        let (mut peer, mut socket) = client(agreed(false, false), limits());
        for frame in &frames {
            peer.write_all(frame).await.expect("the fixture did not write");
        }

        let result = socket.receive_message().await;
        assert!(matches!(result, Err(Error::Protocol(_))), "{frames:?}: {result:?}");
        assert_eq!(close_code(&mut peer).await, Some(CloseCode::ProtocolError.code()), "{frames:?}");
    }
}

// RFC 6455 §5.2: without the extension, RSV1 is a reserved bit like any other.
#[tokio::test]
async fn refuses_rsv1_when_nothing_was_negotiated() {
    let (mut peer, transport) = tokio::io::duplex(1024);
    let mut socket = WebSocketConnection::new(transport, Role::UserAgent, id(), limits());
    peer.write_all(&[0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00]).await.expect("the fixture did not write");
    assert!(matches!(socket.receive_message().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn refuses_compressed_text_that_is_not_utf8() {
    // RFC 6455 §8.1, after decompression.
    let payload = MessageDeflater::new(6, false).compress(&[0xff, 0xfe]).expect("no compression");
    let mut frame = Frame::new(Opcode::Text, payload);
    frame.reserved = 0x40;

    let (mut peer, mut socket) = client(agreed(false, false), limits());
    peer.write_all(&frame.encode()).await.expect("the fixture did not write");
    assert!(matches!(socket.receive_message().await, Err(Error::Protocol(_))));
    assert_eq!(close_code(&mut peer).await, Some(CloseCode::InvalidPayload.code()));
}

#[tokio::test]
async fn messages_round_trip_between_two_compressing_ends() {
    for (local, peer) in [(false, false), (true, true), (true, false), (false, true)] {
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = WebSocketConnection::new(a, Role::Origin, id(), limits()).with_deflate(Some(agreed(local, peer)));
        let client = WebSocketConnection::new(b, Role::UserAgent, id(), limits()).with_deflate(Some(agreed(peer, local)));
        let (mut server_reader, server_writer) = server.split();
        let (mut client_reader, client_writer) = client.split();

        let messages: Vec<Vec<u8>> = (0..20).map(|index| format!("message {index} {}", "abc".repeat(index * 10)).into_bytes()).collect();
        for message in &messages {
            client_writer.send_message(Opcode::Text, message.clone()).await.expect("the message was not sent");
            let (opcode, payload) = server_reader.receive_message().await.expect("the message did not arrive");
            assert_eq!((opcode, &payload[..]), (Opcode::Text, &message[..]));

            server_writer.send_message(Opcode::Binary, message.clone()).await.expect("the message was not sent");
            let (opcode, payload) = client_reader.receive_message().await.expect("the message did not arrive");
            assert_eq!((opcode, &payload[..]), (Opcode::Binary, &message[..]));
        }
    }
}

#[tokio::test]
async fn a_compressed_message_goes_out_with_rsv1_and_a_control_frame_without() {
    let (mut peer, transport) = tokio::io::duplex(1 << 16);
    let socket = WebSocketConnection::new(transport, Role::Origin, id(), limits()).with_deflate(Some(agreed(false, false)));
    socket.writer().send_message(Opcode::Text, "Hello").await.expect("the message was not sent");
    socket.writer().pong("p").await.expect("the pong was not sent");

    let mut data = [0u8; 64];
    let mut read = 0;
    while read < 2 + 7 + 3 {
        read += peer.read(&mut data[read..]).await.expect("nothing arrived");
    }

    // RFC 7692 §7.2.3.1 gives these very octets for "Hello".
    assert_eq!(&data[..9], &[0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00]);
    assert_eq!(data[9], 0x8a, "a pong is never compressed");
}

#[tokio::test]
async fn a_frame_with_reserved_bits_of_its_own_is_refused() {
    let (_peer, transport) = tokio::io::duplex(1024);
    let socket = WebSocketConnection::new(transport, Role::Origin, id(), limits()).with_deflate(Some(agreed(false, false)));
    let mut frame = Frame::new(Opcode::Text, "x");
    frame.reserved = 0x40;
    assert!(matches!(socket.writer().send(frame).await, Err(Error::Invalid(_))));
}

#[test]
fn frame_heads_keep_reserved_bits_an_extension_defines() {
    let data = [0xc1, 0x00];
    assert!(FrameHead::decode(&data).is_err(), "RFC 6455 §5.2: no extension, no reserved bits");
    let head = FrameHead::decode_with(&data, 0x40).expect("RSV1 was refused").expect("the head did not decode");
    assert_eq!(head.reserved, 0x40);
    assert!(FrameHead::decode_with(&[0xa1, 0x00], 0x40).is_err(), "RSV2 is still reserved");
}

// Sec-WebSocket-Extensions, RFC 6455 §9.1.

#[test]
fn extension_lists_parse_with_parameters_and_quoted_values() {
    let list = Extension::parse_list([&b"permessage-deflate; client_max_window_bits, foo ;x=\"10\" ; y"[..]]).expect("the list did not parse");
    assert_eq!(list.len(), 2);
    assert_eq!(list[0], Extension::new("permessage-deflate").with("client_max_window_bits", None));
    assert_eq!(list[1], Extension::new("foo").with("x", Some("10".into())).with("y", None));
}

#[test]
fn extension_lists_that_break_the_grammar_are_refused() {
    for value in [&b"a;"[..], b"a; =1", b"a; b=", b"a; b=\"c d\"", b"a; b=\"unterminated", b"a b", b";a"] {
        assert!(Extension::parse_list([value]).is_none(), "{:?}", String::from_utf8_lossy(value));
    }
}

// Negotiation, RFC 7692 §5 and §7.

#[test]
fn a_server_accepts_a_plain_offer() {
    let (deflate, answer) = Deflate::accept(&offer("permessage-deflate"), &config(false)).expect("the offer was declined");
    assert_eq!(answer, "permessage-deflate");
    assert_eq!(deflate, agreed(false, false));
}

#[test]
fn a_server_honours_server_no_context_takeover() {
    // RFC 7692 §7.1.1.1: accepted by putting it in the answer.
    let (deflate, answer) = Deflate::accept(&offer("permessage-deflate; server_no_context_takeover"), &config(false)).expect("the offer was declined");
    assert!(answer.contains("server_no_context_takeover"));
    assert!(deflate.local_no_context_takeover);
}

#[test]
fn a_server_never_answers_client_max_window_bits_unless_offered() {
    // RFC 7692 §7.1.2.2.
    for value in ["permessage-deflate", "permessage-deflate; client_max_window_bits", "permessage-deflate; client_max_window_bits=10"] {
        let (_, answer) = Deflate::accept(&offer(value), &config(true)).expect("the offer was declined");
        assert!(!answer.contains("client_max_window_bits"), "{value}: {answer}");
    }
}

#[test]
fn a_server_declines_a_window_it_cannot_keep_to_and_takes_the_next_offer() {
    // RFC 7692 §7.1.2.1: declined when the server cannot use that window.
    assert!(Deflate::accept(&offer("permessage-deflate; server_max_window_bits=10"), &config(false)).is_none());

    let (_, answer) =
        Deflate::accept(&offer("permessage-deflate; server_max_window_bits=10, permessage-deflate"), &config(false)).expect("the fallback was declined");
    assert_eq!(answer, "permessage-deflate");

    let (_, answer) = Deflate::accept(&offer("permessage-deflate; server_max_window_bits=15"), &config(false)).expect("a full window was declined");
    assert!(answer.contains("server_max_window_bits=15"), "RFC 7692 §7.1.2.1: accepted by answering it: {answer}");
}

#[test]
fn a_server_declines_offers_that_are_not_valid() {
    // RFC 7692 §7: unknown, repeated or invalid parameters decline the offer.
    for value in [
        "permessage-deflate; unknown",
        "permessage-deflate; server_no_context_takeover; server_no_context_takeover",
        "permessage-deflate; server_no_context_takeover=1",
        "permessage-deflate; server_max_window_bits",
        "permessage-deflate; server_max_window_bits=015",
        "permessage-deflate; server_max_window_bits=16",
        "permessage-deflate; client_max_window_bits=7",
        "x-webkit-deflate-frame",
    ] {
        assert!(Deflate::accept(&offer(value), &config(false)).is_none(), "{value}");
    }
}

#[test]
fn a_quoted_window_size_counts_when_it_unquotes_to_a_token() {
    assert!(Deflate::accept(&offer("permessage-deflate; server_max_window_bits=\"15\""), &config(false)).is_some());
}

#[test]
fn a_server_asks_for_no_context_takeover_when_configured_to() {
    let (deflate, answer) = Deflate::accept(&offer("permessage-deflate"), &config(true)).expect("the offer was declined");
    assert!(answer.contains("server_no_context_takeover") && answer.contains("client_no_context_takeover"), "{answer}");
    assert_eq!(deflate, agreed(true, true));
}

#[test]
fn a_client_offer_never_asks_for_a_window_limit_it_cannot_keep() {
    for no_context_takeover in [false, true] {
        let value = Deflate::offer(&config(no_context_takeover));
        assert!(!value.contains("client_max_window_bits"), "{value}");
        let list = Extension::parse_list([value.as_bytes()]).expect("the offer does not parse");
        assert!(list.iter().all(|extension| extension.name == "permessage-deflate"));
        assert!(list.iter().all(|extension| DeflateParameters::parse(&extension.params).is_some()));
    }
}

#[test]
fn a_client_checks_the_answer() {
    assert_eq!(Deflate::accepted(&Headers::new(), Some(&config(false))).expect("no answer is fine"), None);
    assert_eq!(Deflate::accepted(&offer("permessage-deflate"), Some(&config(false))).expect("refused"), Some(agreed(false, false)));
    assert_eq!(
        Deflate::accepted(
            &offer("permessage-deflate; server_no_context_takeover; client_no_context_takeover; server_max_window_bits=10"),
            Some(&config(false))
        )
        .expect("refused"),
        Some(agreed(true, true))
    );

    // RFC 6455 §4.1, §9.1, §11.3.2 and RFC 7692 §5, §7.
    for value in [
        "permessage-deflate; client_max_window_bits=10",
        "permessage-deflate; unknown",
        "permessage-deflate, permessage-deflate",
        "x-other",
        "permessage-deflate; server_max_window_bits=7",
        "permessage-deflate;",
    ] {
        assert!(Deflate::accepted(&offer(value), Some(&config(false))).is_err(), "{value}");
    }

    let mut twice = offer("permessage-deflate");
    twice.append("sec-websocket-extensions", "permessage-deflate");
    assert!(Deflate::accepted(&twice, Some(&config(false))).is_err(), "the field appears once in a response");

    assert!(Deflate::accepted(&offer("permessage-deflate"), None).is_err(), "nothing was offered");
}

#[test]
fn compression_is_off_unless_asked_for() {
    assert!(!Limits::default().websocket_deflate);
    assert!(soyokaze::WebSocketLimits::default().deflate().is_none());
}

#[test]
fn a_client_and_server_negotiate_and_echo_over_http_1_1() {
    use soyokaze::api::client::ClientConfig;
    use soyokaze::api::server::ServerConfig;
    use soyokaze::{Port, Request, Response, blocking};

    struct Echo;

    impl soyokaze::Handler for Echo {
        async fn on_request(&self, _request: Request) -> Response {
            Response::new(404)
        }

        async fn accept_websocket(&self, _request: &Request) -> bool {
            true
        }

        fn websocket_limits(&self) -> soyokaze::WebSocketLimits {
            let mut limits: soyokaze::WebSocketLimits = Limits { websocket_deflate: true, ..Limits::default() }.into();
            limits.origins = None;
            limits
        }

        async fn on_websocket(&self, socket: soyokaze::WebSocketConnection, _request: Request) {
            let mut socket = socket;
            let compressed = socket.deflate().is_some();
            while let Ok(Some(message)) = socket.read().await {
                let answer = match message {
                    soyokaze::WebSocketMessage::Text(text) => soyokaze::WebSocketMessage::Text(format!("{compressed}:{text}")),
                    other => other,
                };
                if socket.write(answer).await.is_err() {
                    break;
                }
            }
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().expect("no runtime");
    let handle = runtime.block_on(soyokaze::Server::new(ServerConfig::default()).serve(Echo, &[Port::TCP(0)])).expect("the port did not bind");
    let port = handle.address().expect("no address").port();

    for (offered, expected) in [(true, "true:hello"), (false, "false:hello")] {
        let mut config = ClientConfig { secure: false, ..ClientConfig::default() };
        config.limits.message.websocket_deflate = offered;
        let client = blocking::Client::new(config).expect("no runtime");
        let mut socket = client.websocket(&format!("ws://127.0.0.1:{port}/")).expect("the handshake failed");
        socket.write("hello").expect("the message was not sent");
        assert_eq!(socket.read().expect("nothing was read"), Some(soyokaze::WebSocketMessage::Text(expected.into())));
        socket.close(soyokaze::CloseCode::Normal, "").expect("the socket did not close");
    }

    runtime.block_on(handle.close(Some(1.0)));
}

/// Ending a DEFLATE stream is allowed in a message (RFC 7692 §7.2.3.4), but
/// each restart replays the whole window; a run of two-octet empty final
/// blocks (`03 00`) must be bounded by the message's size limit rather than
/// cost work without end.
#[test]
fn a_run_of_empty_final_blocks_is_held_to_the_message_limit() {
    let mut inflater = soyokaze::websocket::deflate::MessageInflater::new(false);
    let payload: Vec<u8> = std::iter::repeat_n([0x03u8, 0x00], 4096).flatten().collect();
    let started = std::time::Instant::now();
    let result = inflater.inflate(&payload, true, 1024 * 1024);
    assert!(matches!(result, Err(soyokaze::Error::Limit(_))), "{result:?}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

/// A few streams ended inside one message are ordinary and still decode.
#[test]
fn a_message_of_a_few_final_blocks_decodes() {
    let mut inflater = soyokaze::websocket::deflate::MessageInflater::new(false);
    // Two complete streams, each a final fixed-Huffman block holding "a".
    let one: [u8; 3] = [0x4b, 0x04, 0x00];
    let payload: Vec<u8> = one.iter().chain(one.iter()).copied().collect();
    let out = inflater.inflate(&payload, true, 1024 * 1024).unwrap();
    assert_eq!(out, b"aa");
}

/// RFC 7692 §7.2.3.4 lets a message end its DEFLATE stream, so how it does
/// cannot change how large a message is taken: `max` is what it inflates to
/// and nothing else, under the size of the window as well as over it.
#[test]
fn a_final_block_costs_a_message_none_of_its_size() {
    for size in [1, 1000, 60_000] {
        let data = vec![b'a'; size];
        let message = Bits::stored(&data, true);
        assert_eq!(MessageInflater::new(false).inflate(&message, true, size as u64).ok().as_ref(), Some(&data), "{size}");
        assert!(matches!(MessageInflater::new(false).inflate(&message, true, size as u64 - 1), Err(Error::Limit(_))), "{size}");
    }
}

/// The bound on ended streams holds across the frames of a message
/// (RFC 7692 §7.2.3.4, RFC 6455 §5.4), and starts over with the next one.
#[test]
fn ended_streams_are_counted_over_the_whole_message() {
    let mut inflater = MessageInflater::new(false);
    for _ in 0..100 {
        assert_eq!(inflater.inflate(&[0x03, 0x00, 0x00], true, 1 << 20).ok(), Some(Vec::new()));
    }

    let ended = (0..4096).map(|_| inflater.inflate(&[0x03, 0x00], false, 1 << 20)).take_while(Result::is_ok).count();
    assert!(ended < 4096, "a message ended {ended} streams that inflate to nothing");
}

/// A message is held by the application for as long as it likes, so a short
/// one must not hold on to much more room than it needs.
#[tokio::test]
async fn a_short_message_does_not_hold_a_large_allocation() {
    let deflate = agreed(false, false);
    let (peer, mut socket) = client(deflate, limits());
    let mut peer = WebSocketConnection::new(peer, Role::Origin, id(), limits()).with_deflate(Some(deflate));
    peer.write("0123456789").await.expect("the message was not sent");

    let Some(soyokaze::WebSocketMessage::Text(text)) = socket.read().await.expect("nothing was read") else { panic!("not a text message") };
    assert_eq!(text, "0123456789");
    assert!(text.capacity() <= 256, "ten octets hold {}", text.capacity());
}
