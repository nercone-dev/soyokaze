#![allow(dead_code)]

pub mod capsules;
pub mod codecs;
pub mod fields;
pub mod frames;
pub mod http1;
pub mod hpack;
pub mod huffman;
pub mod input;
pub mod qpack;
pub mod rng;
pub mod session;

pub fn all(data: &[u8]) {
    fields::check(data);
    huffman::check(data);
    hpack::check(data);
    qpack::check(data);
    frames::check(data);
    http1::check(data);
    codecs::check(data);
    session::check(data);
    capsules::check(data);
}
