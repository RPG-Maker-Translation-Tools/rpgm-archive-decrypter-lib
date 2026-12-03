#![no_main]
//! Compares the library's parser with a small, safe, allocating decoder written from the format description. Both
//! reject the input, or both produce the same entries.
#[path = "../../tests/common/reference.rs"]
mod reference;

use libfuzzer_sys::fuzz_target;
use reference::{Entries, Trickle, reference, reference_encode};
use rpgmad_lib::{ArchiveEntry, Engine, EntrySource, decrypt_in_place, encrypt_to_vec};
use std::io::Read;

struct Source<'a>(ArchiveEntry<'a>);

impl EntrySource for Source<'_> {
    fn path(&self) -> &[u8] {
        self.0.path
    }

    fn size(&self) -> usize {
        self.0.data.len()
    }

    fn open(&self) -> rpgmad_lib::io::Result<impl rpgmad_lib::io::Read> {
        Ok(self.0.data)
    }
}

fuzz_target!(|data: &[u8]| {
    let mut buffer = data.to_vec();
    let mine = decrypt_in_place(&mut buffer).ok().map(|entries| {
        let len = entries.len();
        let entries: Entries = entries
            .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
            .collect();
        assert_eq!(entries.len(), len);
        entries
    });

    let expected = reference(data);
    let mut streamed = Entries::new();
    let mut input = Trickle {
        inner: data,
        seed: data.len(),
        reads: 0,
    };
    let result = rpgmad_lib::decrypt_alloc(&mut input, |path, _, reader| {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        streamed.push((path.to_vec(), bytes));
        Ok::<_, std::io::Error>(())
    });
    assert_eq!(result.ok().map(|()| streamed), expected);
    assert_eq!(mine, expected, "input: {data:?}");

    // Encoding the parsed entries must match the reference encoder. An XP/VX input must also come back byte for byte,
    // since it has no per-entry keys and the parse accepted nothing the encoder doesn't write.
    if let Some(entries) = &mine {
        let borrowed: Vec<ArchiveEntry> = entries.iter().map(|(path, data)| ArchiveEntry { path, data }).collect();
        let sources: Vec<_> = borrowed.iter().copied().map(Source).collect();

        for (engine, id) in [(Engine::Older, 1), (Engine::Vxace, 3)] {
            let mut encoded = encrypt_to_vec(&borrowed, engine).unwrap();
            assert!(
                encoded == reference_encode(entries, id),
                "{engine} encoder differs from the reference.\ninput: {data:?}"
            );

            let mut streamed = Vec::new();
            rpgmad_lib::encrypt(&sources, engine, &mut streamed).unwrap();
            assert_eq!(streamed, encoded);
            if engine.is_older() && data.get(7) == Some(&1) {
                assert!(encoded == data, "XP/VX re-encode changed the input.\ninput: {data:?}");
            }
            assert!(decrypt_in_place(&mut encoded).unwrap().eq(borrowed.iter().copied()));
        }
    }
});
