//! MD5, as RFC 1321 defines it.
//!
//! This is kept for one reason: HTTP Digest authentication (RFC 7616) still
//! names MD5 as its default algorithm, and many servers offer nothing else.
//! MD5 is not collision resistant — collisions can be produced in seconds —
//! so it must not be relied on anywhere a hash is load-bearing. Prefer
//! [`SHA256`](crate::helpers::sha256::SHA256) wherever there is a choice.

/// The size of one compression block, in octets.
pub const BLOCK_SIZE: usize = 64;
/// The size of the digest, in octets.
pub const DIGEST_SIZE: usize = 16;

/// The four words the state starts at (RFC 1321 §3.3).
pub const INITIAL_STATE: [u32; 4] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476];

/// The constant added in each of the sixty-four steps (RFC 1321 §3.4): the
/// integer part of 2^32 times the absolute value of the sine of the step
/// number, counted from one.
pub const CONSTANTS: [u32; 64] = [
    0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE, 0xF57C0FAF, 0x4787C62A, 0xA8304613, 0xFD469501,
    0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE, 0x6B901122, 0xFD987193, 0xA679438E, 0x49B40821,
    0xF61E2562, 0xC040B340, 0x265E5A51, 0xE9B6C7AA, 0xD62F105D, 0x02441453, 0xD8A1E681, 0xE7D3FBC8,
    0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED, 0xA9E3E905, 0xFCEFA3F8, 0x676F02D9, 0x8D2A4C8A,
    0xFFFA3942, 0x8771F681, 0x6D9D6122, 0xFDE5380C, 0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70,
    0x289B7EC6, 0xEAA127FA, 0xD4EF3085, 0x04881D05, 0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
    0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039, 0x655B59C3, 0x8F0CCC92, 0xFFEFF47D, 0x85845DD1,
    0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1, 0xF7537E82, 0xBD3AF235, 0x2AD7D2BB, 0xEB86D391,
];

/// The left rotations each of the four rounds cycles through (RFC 1321 §3.4).
pub const SHIFTS: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];

/// How many steps one round runs for.
pub const ROUND_STEPS: usize = 16;

/// An in-progress MD5 hash.
///
/// Feed it with [`MD5::update`] as many times as needed, then consume it with
/// [`MD5::finish`]. For a single buffer, [`MD5::digest`] does both in one call.
pub struct MD5 {
    state: [u32; 4],
    block: [u8; BLOCK_SIZE],
    filled: usize,
    length: u64,
}

impl MD5 {
    /// A hash over nothing yet.
    pub fn new() -> Self {
        Self { state: INITIAL_STATE, block: [0; BLOCK_SIZE], filled: 0, length: 0 }
    }

    /// The MD5 digest of one buffer.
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

    /// The auxiliary function of `round` (F, G, H or I of RFC 1321 §3.4) and
    /// the index of the message word step `step` of that round reads.
    #[inline]
    pub fn mixed(round: usize, step: usize, b: u32, c: u32, d: u32) -> (u32, usize) {
        match round {
            0 => (d ^ (b & (c ^ d)), step),
            1 => (c ^ (d & (b ^ c)), (5 * step + 1) % ROUND_STEPS),
            2 => (b ^ c ^ d, (3 * step + 5) % ROUND_STEPS),
            _ => (c ^ (b | !d), (7 * step) % ROUND_STEPS),
        }
    }

    /// Mixes one full block into the state.
    ///
    /// [`MD5::update`] calls this as blocks fill; it is rarely useful on its own.
    pub fn compress(&mut self, block: &[u8; BLOCK_SIZE]) {
        let mut words = [0u32; ROUND_STEPS];
        for (index, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes([block[index * 4], block[index * 4 + 1], block[index * 4 + 2], block[index * 4 + 3]]);
        }

        let [mut a, mut b, mut c, mut d] = self.state;

        for (round, shifts) in SHIFTS.iter().enumerate() {
            for step in 0..ROUND_STEPS {
                let (mixed, word) = Self::mixed(round, step, b, c, d);
                let sum = a.wrapping_add(mixed).wrapping_add(CONSTANTS[round * ROUND_STEPS + step]).wrapping_add(words[word]);
                let next = b.wrapping_add(sum.rotate_left(shifts[step % 4]));

                (a, b, c, d) = (d, next, b, c);
            }
        }

        for (held, added) in self.state.iter_mut().zip([a, b, c, d]) {
            *held = held.wrapping_add(added);
        }
    }

    /// Pads the last block (RFC 1321 §3.1 and §3.2) and returns the digest.
    pub fn finish(mut self) -> [u8; DIGEST_SIZE] {
        let length = self.length;

        let mut padding = [0u8; BLOCK_SIZE * 2];
        padding[0] = 0x80;

        let zeroes = (BLOCK_SIZE + BLOCK_SIZE - 8 - (self.filled + 1) % BLOCK_SIZE) % BLOCK_SIZE;
        let end = 1 + zeroes;
        // MD5 is little-endian throughout, the length included.
        padding[end..end + 8].copy_from_slice(&length.to_le_bytes());
        self.update(&padding[..end + 8]);

        let mut digest = [0u8; DIGEST_SIZE];
        for (index, word) in self.state.iter().enumerate() {
            digest[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        digest
    }
}

impl Default for MD5 {
    fn default() -> Self {
        Self::new()
    }
}
