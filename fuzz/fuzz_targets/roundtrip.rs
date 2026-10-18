#![no_main]
use libfuzzer_sys::fuzz_target;
use rpgmad_lib::{ArchiveEntry, Engine, EntrySource, decrypt, encrypt_to_vec, encrypt_to_writer};
use std::io::Read;

/// An entry for the streaming writer.
struct Source<'a> {
    path: &'a [u8],
    data: &'a [u8],
}

impl EntrySource for Source<'_> {
    fn path(&self) -> &[u8] {
        self.path
    }

    fn size(&self) -> usize {
        self.data.len()
    }

    fn open(&self) -> std::io::Result<impl Read> {
        Ok(self.data)
    }
}

fn entries_of(buffer: &mut [u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let entries = decrypt(buffer).ok()?;
    Some(
        entries
            .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
            .collect(),
    )
}

fuzz_target!(|data: &[u8]| {
    let mut buffer = data.to_vec();
    let Some(entries) = entries_of(&mut buffer) else {
        return;
    };

    let borrowed: Vec<_> = entries.iter().map(|(path, data)| ArchiveEntry { path, data }).collect();

    for engine in [Engine::Older, Engine::Vxace] {
        let encrypted = encrypt_to_vec(&borrowed, engine).unwrap();

        // Printed on failure: libFuzzer can't write the crashing input on Windows.
        let again = entries_of(&mut encrypted.clone()).unwrap_or_else(|| {
            panic!("{engine}: own output must parse.\ninput: {data:?}\nentries: {entries:?}\nencrypted: {encrypted:?}")
        });
        assert!(
            again == entries,
            "{engine} round trip changed the entries.\ninput: {data:?}"
        );

        let sources: Vec<Source> = entries.iter().map(|(path, data)| Source { path, data }).collect();
        let mut streamed = Vec::new();
        encrypt_to_writer(&sources, engine, &mut streamed).unwrap();
        assert!(
            streamed == encrypted,
            "{engine} streamed archive differs from the buffered one.\ninput: {data:?}"
        );
    }
});
