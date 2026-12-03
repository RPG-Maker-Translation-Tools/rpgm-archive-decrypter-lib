#![no_main]
//! Drives the C ABI the way a C caller does: starts an archive, pulls its entries, and encrypts entries that point into
//! the input. Every result must match the Rust API.
use libfuzzer_sys::fuzz_target;
use rpgmad_lib::{ArchiveEntry, Engine, decrypt_in_place, encrypt_to_vec};
use rpgmard::{
    RpgmardArchiveEntry, RpgmardDecrypter, RpgmardStatus, rpgmard_decrypter_entries_left, rpgmard_decrypter_init,
    rpgmard_decrypter_next_entry, rpgmard_decrypter_start, rpgmard_encrypt, rpgmard_encrypted_buffer_size,
};
use std::{mem::MaybeUninit, ptr, slice};

/// Copies `len` bytes from `ptr`, which may be null or dangling when `len` is 0.
///
/// # Safety
///
/// `ptr` must be valid for `len` reads unless `len` is 0.
unsafe fn copy_bytes(ptr: *const u8, len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }

    // SAFETY: the caller guarantees `len` readable bytes at `ptr`.
    unsafe { slice::from_raw_parts(ptr, len) }.to_vec()
}

type Entries = Vec<(Vec<u8>, Vec<u8>)>;

/// Decrypts `archive` through the C ABI, returning every entry or the status that refused the archive.
fn c_decrypt(archive: &mut [u8]) -> Result<Entries, RpgmardStatus> {
    let mut decrypter = MaybeUninit::<RpgmardDecrypter>::uninit();
    let decrypter = decrypter.as_mut_ptr();

    // SAFETY: `decrypter` is writable storage that `rpgmard_decrypter_init` initialises before any other call uses it.
    // `archive` stays alive and untouched by Rust until the decrypter is no longer used.
    unsafe {
        assert!(rpgmard_decrypter_init(decrypter) == RpgmardStatus::Ok);

        let status = rpgmard_decrypter_start(decrypter, archive.as_mut_ptr(), archive.len());
        if status != RpgmardStatus::Ok {
            assert_eq!(rpgmard_decrypter_entries_left(decrypter), 0);
            return Err(status);
        }

        let left = rpgmard_decrypter_entries_left(decrypter);
        let mut found = Vec::with_capacity(left);
        let mut out = RpgmardArchiveEntry {
            path: ptr::null(),
            path_len: 0,
            data: ptr::null(),
            data_len: 0,
        };
        while rpgmard_decrypter_next_entry(decrypter, &mut out) {
            found.push((copy_bytes(out.path, out.path_len), copy_bytes(out.data, out.data_len)));
        }
        assert_eq!(found.len(), left);

        Ok(found)
    }
}

/// Encrypts the input, split into entries, through the C ABI and checks the archive against `encrypt_to_vec`.
fn check_encrypt(data: &[u8]) {
    // Each chunk is an entry: its first half is the path, the rest is the data.
    let chunks: Vec<(&[u8], &[u8])> = data.chunks(9).map(|chunk| chunk.split_at(chunk.len() / 2)).collect();
    let raw: Vec<RpgmardArchiveEntry> = chunks
        .iter()
        .map(|(path, body)| RpgmardArchiveEntry {
            path: path.as_ptr(),
            path_len: path.len(),
            data: body.as_ptr(),
            data_len: body.len(),
        })
        .collect();
    let borrowed: Vec<ArchiveEntry> = chunks.iter().map(|&(path, data)| ArchiveEntry { path, data }).collect();

    for (engine, c_engine) in [(Engine::Older, 1), (Engine::Vxace, 3)] {
        // The writer only refuses over 1048576 entries or 4 GiB, which the capped input can't reach.
        let expected = encrypt_to_vec(&borrowed, engine).expect("the Rust API refused a small archive");

        // SAFETY: `raw` and the input its pointers come from stay alive for every call below.
        let size = unsafe { rpgmard_encrypted_buffer_size(raw.as_ptr(), raw.len(), c_engine) };
        let mut buffer = vec![0xAA; size];
        let status = unsafe { rpgmard_encrypt(raw.as_ptr(), raw.len(), c_engine, buffer.as_mut_ptr(), buffer.len()) };

        assert!(
            status == RpgmardStatus::Ok,
            "{engine}: C encrypt refused an archive the Rust API wrote"
        );
        assert_eq!(buffer, expected, "{engine}: C archive differs from the Rust one");
    }
}

fuzz_target!(|data: &[u8]| {
    // Statuses are compared as numbers, which can be printed.
    let expected = decrypt_in_place(&mut data.to_vec())
        .map(|entries| {
            entries
                .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
                .collect::<Vec<_>>()
        })
        .map_err(|error| RpgmardStatus::from(error) as u32);
    let found = c_decrypt(&mut data.to_vec()).map_err(|status| status as u32);
    assert_eq!(found, expected, "input: {data:?}");

    // Capped, since the real-archive seeds raise the input limit to hundreds of KiB, and encrypting that many entries
    // leaves few runs. It also keeps the archive far below what the writer refuses.
    check_encrypt(&data[..data.len().min(4096)]);
});
