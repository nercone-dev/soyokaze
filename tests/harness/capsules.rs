//! Capsules (RFC 9297 §3) and the Structured Fields a Priority is written
//! in (RFC 9651, RFC 9218), from arbitrary octets.

use soyokaze::capsule::{Capsule, CapsuleReader};
use soyokaze::codecs::structured::{Dictionary, Item, List};
use soyokaze::Priority;

pub fn check(data: &[u8]) {
    capsules(data);
    structured(data);
    priority(data);
}

/// The input is fed to a reader in pieces whose sizes it picks itself. Each
/// capsule taken is within the ceiling and reads back as itself once
/// re-encoded, and what was taken plus what is held is everything fed —
/// counted from the reader, since a variable-length integer may arrive in a
/// longer form than it re-encodes to (RFC 9000 §16).
pub fn capsules(data: &[u8]) {
    let mut reader = CapsuleReader::new(4096);
    let mut fed = 0;
    let mut consumed = 0;

    let mut rest = data;
    while !rest.is_empty() {
        let size = (rest[0] as usize % 32 + 1).min(rest.len());
        reader.feed(&rest[..size]);
        fed += size;
        rest = &rest[size..];

        loop {
            match reader.next_capsule() {
                Ok(Some(capsule)) => {
                    let encoded = capsule.encode().expect("a capsule read off the wire did not encode");
                    assert_eq!(encoded.len(), capsule.len(), "a capsule's length disagreed with its encoding");
                    assert!(encoded.len() as u64 <= 4096, "a capsule past the ceiling was taken");

                    let mut again = CapsuleReader::new(4096);
                    again.feed(&encoded);
                    assert_eq!(again.next_capsule().ok().flatten(), Some(capsule), "a capsule did not survive re-encoding");
                    assert_eq!(again.buffered(), 0);

                    consumed = fed - reader.buffered();
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }

    assert!(consumed <= fed, "the reader took more than it was fed");
    assert_eq!(fed, data.len());
    if reader.buffered() == 0 {
        assert!(reader.finish().is_ok(), "a stream that ended between capsules was refused");
    } else {
        assert!(reader.finish().is_err(), "a stream that ended inside a capsule was accepted");
    }
    let _ = Capsule::DATAGRAM;
}

/// What parses serializes, and what serializes parses back the same.
pub fn structured(data: &[u8]) {
    if let Ok(item) = Item::parse(data) {
        let again = Item::parse(item.to_string().as_bytes()).expect("a serialized item did not parse");
        assert_eq!(again, item, "an item did not survive serializing");
    }
    if let Ok(list) = List::parse(data) {
        let again = List::parse(list.to_string().as_bytes()).expect("a serialized list did not parse");
        assert_eq!(again, list, "a list did not survive serializing");
    }
    if let Ok(dictionary) = Dictionary::parse(data) {
        let again = Dictionary::parse(dictionary.to_string().as_bytes()).expect("a serialized dictionary did not parse");
        assert_eq!(again, dictionary, "a dictionary did not survive serializing");
    }
}

/// Any value reads as a priority in range, and a priority written out reads
/// back as itself.
pub fn priority(data: &[u8]) {
    let priority = Priority::parse(data);
    assert!(priority.urgency <= Priority::LOWEST, "an urgency out of range was taken");
    assert_eq!(Priority::parse(priority.to_field().as_bytes()), priority, "a priority did not survive writing out");
}
