//! SHA-256, as FIPS 180-4 §6.2 defines it.
//!
//! A general-purpose digest; HTTP Digest authentication (RFC 7616) is what
//! the crate uses it for.

/// The size of one compression block, in octets.
pub const BLOCK_SIZE: usize = 64;
/// The size of the digest, in octets.
pub const DIGEST_SIZE: usize = 32;

/// The eight words the state starts at (FIPS 180-4 §5.3.3).
pub const INITIAL_STATE: [u32; 8] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];

/// The constant of each of the sixty-four rounds (FIPS 180-4 §4.2.2).
pub const CONSTANTS: [u32; 64] = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
];

/// How many words of the message schedule are kept at once.
///
/// Each word of the sixty-four-word schedule is built from four of the
/// sixteen before it, so a window of sixteen is all that has to be held, as
/// in [`sha1::SCHEDULE`](crate::helpers::sha1::SCHEDULE).
pub const SCHEDULE: usize = 16;

/// An in-progress SHA-256 hash.
///
/// Feed it with [`SHA256::update`] as many times as needed, then consume it
/// with [`SHA256::finish`]. For a single buffer, [`SHA256::digest`] does both in one
/// call.
pub struct SHA256 {
    state: [u32; 8],
    block: [u8; BLOCK_SIZE],
    filled: usize,
    length: u64,
}

impl SHA256 {
    /// A hash over nothing yet.
    pub fn new() -> Self {
        Self { state: INITIAL_STATE, block: [0; BLOCK_SIZE], filled: 0, length: 0 }
    }

    /// The SHA-256 digest of one buffer.
    pub fn digest(input: &[u8]) -> [u8; DIGEST_SIZE] {
        let mut hash = Self::new();
        hash.update(input);
        hash.finish()
    }

    /// Feeds more octets in.
    ///
    /// Whole blocks are compressed where they lie: only a partial block at
    /// either end is ever copied into the one held here.
    pub fn update(&mut self, input: &[u8]) {
        self.length = self.length.wrapping_add(input.len() as u64 * 8);

        let mut input = input;

        if self.filled > 0 {
            let taken = (BLOCK_SIZE - self.filled).min(input.len());
            self.block[self.filled..self.filled + taken].copy_from_slice(&input[..taken]);
            self.filled += taken;
            input = &input[taken..];

            if self.filled < BLOCK_SIZE {
                return;
            }

            let block = self.block;
            self.compress(&block);
            self.filled = 0;
        }

        let (blocks, rest) = input.as_chunks::<BLOCK_SIZE>();
        for block in blocks {
            self.compress(block);
        }

        self.block[..rest.len()].copy_from_slice(rest);
        self.filled = rest.len();
    }

    /// The message schedule word for `round` (FIPS 180-4 §6.2.2 step 1),
    /// extending the window in place once the block's own sixteen words have
    /// been used.
    #[inline]
    pub fn extend(words: &mut [u32; SCHEDULE], round: usize) -> u32 {
        if round < SCHEDULE {
            return words[round];
        }

        // The recurrence reaches two, seven, fifteen and sixteen words back,
        // which around a window of sixteen are these four slots.
        let slot = round % SCHEDULE;
        let two = words[(round + 14) % SCHEDULE];
        let fifteen = words[(round + 1) % SCHEDULE];
        let sigma1 = two.rotate_right(17) ^ two.rotate_right(19) ^ (two >> 10);
        let sigma0 = fifteen.rotate_right(7) ^ fifteen.rotate_right(18) ^ (fifteen >> 3);
        let extended = sigma1.wrapping_add(words[(round + 9) % SCHEDULE]).wrapping_add(sigma0).wrapping_add(words[slot]);

        words[slot] = extended;
        extended
    }

    /// One round (FIPS 180-4 §6.2.2 step 3), given the word and constant it
    /// mixes in.
    #[inline]
    pub fn round(state: [u32; 8], word: u32, constant: u32) -> [u32; 8] {
        let [a, b, c, d, e, f, g, h] = state;

        let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choice = g ^ (e & (f ^ g));
        let first = h.wrapping_add(sum1).wrapping_add(choice).wrapping_add(constant).wrapping_add(word);
        let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) | (c & (a | b));
        let second = sum0.wrapping_add(majority);

        [first.wrapping_add(second), a, b, c, d.wrapping_add(first), e, f, g]
    }

    /// Mixes one full block into the state.
    ///
    /// [`SHA256::update`] calls this as blocks fill; it is rarely useful on
    /// its own.
    pub fn compress(&mut self, block: &[u8; BLOCK_SIZE]) {
        let mut words = [0u32; SCHEDULE];
        for (index, word) in words.iter_mut().enumerate() {
            *word = u32::from_be_bytes([block[index * 4], block[index * 4 + 1], block[index * 4 + 2], block[index * 4 + 3]]);
        }

        let mut state = self.state;
        for (round, constant) in CONSTANTS.into_iter().enumerate() {
            state = Self::round(state, Self::extend(&mut words, round), constant);
        }

        for (held, added) in self.state.iter_mut().zip(state) {
            *held = held.wrapping_add(added);
        }
    }

    /// Pads the last block (FIPS 180-4 §5.1.1) and returns the digest.
    pub fn finish(mut self) -> [u8; DIGEST_SIZE] {
        let length = self.length;

        let mut padding = [0u8; BLOCK_SIZE * 2];
        padding[0] = 0x80;

        let zeroes = (BLOCK_SIZE + BLOCK_SIZE - 8 - (self.filled + 1) % BLOCK_SIZE) % BLOCK_SIZE;
        let end = 1 + zeroes;
        padding[end..end + 8].copy_from_slice(&length.to_be_bytes());
        self.update(&padding[..end + 8]);

        let mut digest = [0u8; DIGEST_SIZE];
        for (index, word) in self.state.iter().enumerate() {
            digest[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        digest
    }
}

impl Default for SHA256 {
    fn default() -> Self {
        Self::new()
    }
}
