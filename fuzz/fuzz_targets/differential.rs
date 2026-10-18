#![no_main]
//! Compares the library's parser with a small, safe, allocating decoder written from the format description. Both
//! reject the input, or both produce the same entries.
#[path = "../../tests/common/reference.rs"]
mod reference;

use libfuzzer_sys::fuzz_target;
use reference::{Entries, Trickle, reference, reference_encode};
use rpgmad_lib::{ArchiveEntry, Engine, decrypt, decrypt_from_reader, encrypt_to_vec};
use std::io::{Cursor, Read};

fuzz_target!(|data: &[u8]| {
    let mut buffer = data.to_vec();
    let mine = decrypt(&mut buffer).ok().map(|entries| {
        let len = entries.len();
        let entries: Entries = entries
            .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
            .collect();
        assert_eq!(entries.len(), len);
        entries
    });

    assert_eq!(mine, reference(data), "input: {data:?}");

    // The streaming reader has its own copy of the checks, so it gets the same comparison, with reads of varying size.
    let seed = usize::from(data.last().copied().unwrap_or(0));
    let source = Trickle {
        inner: Cursor::new(data),
        seed,
        reads: 0,
    };
    let streamed = decrypt_from_reader(source).ok().map(|mut archive| {
        (0..archive.entry_count())
            .map(|index| {
                let path = archive.path(index).to_vec();
                let mut content = Vec::new();
                archive.read_entry(index).unwrap().read_to_end(&mut content).unwrap();
                (path, content)
            })
            .collect::<Entries>()
    });

    assert_eq!(streamed, reference(data), "streamed input: {data:?}");

    // Encoding the parsed entries must match the reference encoder. An XP/VX input must also come back byte for byte,
    // since it has no per-entry keys and the parse accepted nothing the encoder doesn't write.
    if let Some(entries) = &mine {
        let borrowed: Vec<ArchiveEntry> = entries.iter().map(|(path, data)| ArchiveEntry { path, data }).collect();

        for (engine, id) in [(Engine::Older, 1), (Engine::Vxace, 3)] {
            let encoded = encrypt_to_vec(&borrowed, engine).unwrap();
            assert!(
                encoded == reference_encode(entries, id),
                "{engine} encoder differs from the reference.\ninput: {data:?}"
            );
        }

        if data.get(7) == Some(&1) {
            let reencoded = encrypt_to_vec(&borrowed, Engine::Older).unwrap();
            assert!(reencoded == data, "XP/VX re-encode changed the input.\ninput: {data:?}");
        }
    }
});
