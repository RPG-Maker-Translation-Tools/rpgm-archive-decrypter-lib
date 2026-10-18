//! The library's encoder and decoders must agree with the reference model in `common::reference`, which is written from
//! the format description, on valid archives, damaged ones and arbitrary bytes.
mod common;

#[cfg(feature = "std")]
use common::reference::Trickle;
use common::reference::{Entries, reference, reference_encode};
use proptest::{
    collection::vec,
    prelude::*,
    sample::select,
    test_runner::{Config as ProptestConfig, TestCaseError},
};
#[cfg(feature = "alloc")]
use rpgmad_lib::ArchiveEntry;
#[cfg(feature = "std")]
use rpgmad_lib::decrypt_from_reader;
#[cfg(feature = "alloc")]
use rpgmad_lib::encrypt_to_vec;
use rpgmad_lib::{Engine, decrypt};
#[cfg(feature = "std")]
use std::io::{Cursor, Read};

// The engine and the number the reference writes for it.
fn engine_and_id(index: usize) -> (Engine, u8) {
    if index == 0 {
        (Engine::Older, 1)
    } else {
        (Engine::Vxace, 3)
    }
}

fn entries() -> impl Strategy<Value = Entries> {
    vec((vec(any::<u8>(), 0..24), vec(any::<u8>(), 0..160)), 0..6)
}

fn decode_in_memory(data: &[u8]) -> Option<Entries> {
    let mut buffer = data.to_vec();
    decrypt(&mut buffer).ok().map(|entries| {
        entries
            .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
            .collect()
    })
}

#[cfg(feature = "std")]
fn decode_streamed(data: &[u8]) -> Option<Entries> {
    let source = Trickle {
        inner: Cursor::new(data),
        seed: usize::from(data.last().copied().unwrap_or(0)),
        reads: 0,
    };
    decrypt_from_reader(source).ok().map(|mut archive| {
        (0..archive.entry_count())
            .map(|index| {
                let path = archive.path(index).to_vec();
                let mut content = Vec::new();
                archive.read_entry(index).unwrap().read_to_end(&mut content).unwrap();
                (path, content)
            })
            .collect()
    })
}

// Both decoders must give the reference's answer: the same entries, or a rejection.
fn check_decoders(data: &[u8]) -> Result<(), TestCaseError> {
    let expected = reference(data);
    prop_assert_eq!(decode_in_memory(data), expected.clone());
    #[cfg(feature = "std")]
    prop_assert_eq!(decode_streamed(data), expected);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 4 } else { 256 }))]

    // The encoder writes the same bytes as the reference encoder, for both engines.
    #[cfg(feature = "alloc")]
    #[test]
    fn encoders_match_the_reference(entries in entries(), index in 0usize..2) {
        let (engine, id) = engine_and_id(index);
        let borrowed: Vec<ArchiveEntry> = entries.iter().map(|(path, data)| ArchiveEntry { path, data }).collect();

        let encoded = encrypt_to_vec(&borrowed, engine).unwrap();
        prop_assert!(encoded == reference_encode(&entries, id));
    }

    // Archives written as the reference writes them decode to their entries through both decoders.
    #[test]
    fn decoders_match_the_reference_on_valid_archives(entries in entries(), index in 0usize..2) {
        let (_, id) = engine_and_id(index);
        let data = reference_encode(&entries, id);

        prop_assert_eq!(reference(&data), Some(entries.clone()));
        prop_assert_eq!(decode_in_memory(&data), Some(entries.clone()));
        #[cfg(feature = "std")]
        prop_assert_eq!(decode_streamed(&data), Some(entries));
    }

    // Archives with flipped bytes and cut tails get the reference's answer, whether that is entries or a rejection.
    #[test]
    fn decoders_match_the_reference_on_damaged_archives(
        entries in entries(),
        index in 0usize..2,
        flips in vec((any::<usize>(), any::<u8>()), 0..4),
        cut in proptest::option::of(any::<usize>()),
    ) {
        let (_, id) = engine_and_id(index);
        let mut data = reference_encode(&entries, id);
        for (position, value) in flips {
            // The header alone is 8 bytes, so `data` is never empty here.
            let at = position % data.len();
            data[at] = value;
        }
        if let Some(cut) = cut {
            data.truncate(cut % data.len());
        }

        check_decoders(&data)?;
    }

    // Arbitrary bytes, and bytes that start like an archive of either engine, get the reference's answer.
    #[test]
    fn decoders_match_the_reference_on_arbitrary_bytes(
        data in prop_oneof![
            vec(any::<u8>(), 0..512),
            (select(vec![1u8, 3]), vec(any::<u8>(), 0..512))
                .prop_map(|(engine, body)| [&b"RGSSAD\0"[..], &[engine][..], &body[..]].concat()),
        ],
    ) {
        check_decoders(&data)?;
    }
}
