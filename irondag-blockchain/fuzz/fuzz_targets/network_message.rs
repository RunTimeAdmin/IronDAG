//! Every P2P message is bincode-decoded from bytes a peer chose. Decoding, and
//! encoding what decoded, must never panic or run away with memory. Also the
//! `GetBlocksAfter` locator decoder, which reads its own length prefix, and the
//! sync page that carries each public key once.
#![no_main]

use irondag::network::sync::{decode_blocks_after, KeysOncePage};
use irondag::network::TimestampedMessage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = bincode::deserialize::<TimestampedMessage>(data) {
        let _ = bincode::serialize(&message);
    }
    if let Some((len, rest)) = data.split_first_chunk::<4>() {
        let _ = decode_blocks_after(u32::from_le_bytes(*len), rest);
    }
    let _ = KeysOncePage::decode(data);
});
