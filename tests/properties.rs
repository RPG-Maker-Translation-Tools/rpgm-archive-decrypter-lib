//! Round trips through the library itself: what the encoder writes, the decoder reads back, for both engines and both
//! encoder entry points.
#![cfg(feature = "alloc")]

use proptest::{collection::vec, prelude::*, test_runner::Config as ProptestConfig};
use rpgmad_lib::{ArchiveEntry, Engine, decrypt, encrypt, encrypt_to_vec, encrypted_buffer_size};

fn engine(index: usize) -> Engine {
    if index == 0 { Engine::Older } else { Engine::Vxace }
}

fn entries() -> impl Strategy<Value = Vec<(Vec<u8>, Vec<u8>)>> {
    vec((vec(any::<u8>(), 0..24), vec(any::<u8>(), 0..160)), 0..6)
}

fn borrow(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<ArchiveEntry<'_>> {
    entries.iter().map(|(path, data)| ArchiveEntry { path, data }).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 4 } else { 256 }))]

    // Whatever the encoder writes, the decoder reads back exactly, with the same paths and contents in the same order.
    #[test]
    fn encode_then_decode_restores_the_entries(entries in entries(), index in 0usize..2) {
        let mut archive = encrypt_to_vec(borrow(&entries), engine(index)).unwrap();

        let decoded: Vec<(Vec<u8>, Vec<u8>)> = decrypt(&mut archive)
            .unwrap()
            .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
            .collect();
        prop_assert_eq!(decoded, entries);
    }

    // The buffer size the library asks for is the archive's size, and encoding into a buffer of that size gives the
    // same bytes as `encrypt_to_vec`.
    #[test]
    fn encrypt_into_a_sized_buffer_matches_encrypt_to_vec(entries in entries(), index in 0usize..2) {
        let borrowed = borrow(&entries);
        let engine = engine(index);
        let expected = encrypt_to_vec(&borrowed, engine).unwrap();

        let size = encrypted_buffer_size(&borrowed, engine);
        prop_assert_eq!(size, expected.len());

        let mut buffer = vec![0; size];
        encrypt(&borrowed, engine, &mut buffer).unwrap();
        prop_assert_eq!(buffer, expected);
    }
}
