//! WASM bindings for `rpgmad-lib`. The borrowing Rust API can't cross into JS, so `decryptArchive` and `encryptArchive`
//! copy data in and out, and `engineFromExtension` and `isSafeEntryPath` are small helpers.
#![warn(clippy::all, clippy::pedantic, clippy::nursery)]

use core::fmt::Display;
use js_sys::Uint8Array;
use rpgmad_lib::{ArchiveEntry as InnerArchiveEntry, Engine as InnerEngine, EntrySource, decrypt, encrypt_to_writer};
use std::io::{self, Read};
use wasm_bindgen::prelude::*;

/// Target/source RPG Maker engine of an archive.
#[wasm_bindgen]
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Engine {
    /// RPG Maker XP / VX (`.rgssad` / `.rgss2a`).
    Older = 1,
    /// RPG Maker VX Ace (`.rgss3a`).
    Vxace = 3,
}

impl From<Engine> for InnerEngine {
    fn from(engine: Engine) -> Self {
        match engine {
            Engine::Older => Self::Older,
            Engine::Vxace => Self::Vxace,
        }
    }
}

impl From<InnerEngine> for Engine {
    fn from(engine: InnerEngine) -> Self {
        match engine {
            InnerEngine::Older => Self::Older,
            InnerEngine::Vxace => Self::Vxace,
        }
    }
}

/// Returns the engine for a file extension such as `rgss3a` (case-insensitive), or `undefined` if it isn't one.
#[wasm_bindgen(js_name = engineFromExtension)]
#[must_use]
pub fn engine_from_extension(extension: &str) -> Option<Engine> {
    InnerEngine::from_extension(extension).map(Engine::from)
}

/// Returns whether `path` is safe to join onto an output directory, see `ArchiveEntry::path_components`.
///
/// `path` must be UTF-8. Decode Shift JIS names first: the byte `\` (0x5C) can end a Shift JIS character.
#[wasm_bindgen(js_name = isSafeEntryPath)]
#[must_use]
pub fn is_safe_entry_path(path: &[u8]) -> bool {
    InnerArchiveEntry { path, data: &[] }.path_components().is_some()
}

/// A single file of an archive.
///
/// `path` and `data` are ordinary `Uint8Array`s owned by JS: reading them from JS doesn't copy anything.
#[wasm_bindgen(getter_with_clone)]
pub struct ArchiveEntry {
    pub path: Uint8Array,
    pub data: Uint8Array,
}

#[wasm_bindgen]
impl ArchiveEntry {
    /// Creates an entry to pass to `encryptArchive`.
    #[wasm_bindgen(constructor)]
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn new(path: Uint8Array, data: Uint8Array) -> Self {
        Self { path, data }
    }
}

fn to_js_error(error: impl Display) -> JsError {
    JsError::new(&error.to_string())
}

/// Decrypts an RPG Maker archive, returning its entries.
///
/// `archiveData` is copied in and left unchanged. The returned entries are independent, owned copies.
///
/// # Errors
///
/// Throws if the archive is malformed.
#[wasm_bindgen(js_name = decryptArchive)]
pub fn decrypt_archive(mut archive_data: Vec<u8>) -> Result<Vec<ArchiveEntry>, JsError> {
    let entries = decrypt(&mut archive_data).map_err(to_js_error)?;

    let mut decrypted = Vec::with_capacity(entries.len());
    decrypted.extend(entries.map(|entry| ArchiveEntry {
        path: Uint8Array::from(entry.path),
        data: Uint8Array::from(entry.data),
    }));

    Ok(decrypted)
}

/// An entry whose content stays in JS memory until the archive writer reads it.
struct JsSource {
    path: Vec<u8>,
    data: Uint8Array,
}

impl EntrySource for JsSource {
    fn path(&self) -> &[u8] {
        &self.path
    }

    fn size(&self) -> usize {
        // A `Uint8Array` length is at most `u32::MAX`, which fits in `usize` on every wasm32 and 64-bit target.
        self.data.length() as usize
    }

    fn open(&self) -> io::Result<impl Read> {
        Ok(JsReader {
            data: self.data.clone(),
            pos: 0,
        })
    }
}

/// Reads a `Uint8Array` a chunk at a time, so an entry is never copied into the wasm heap whole.
struct JsReader {
    data: Uint8Array,
    pos: u32,
}

impl Read for JsReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Saturating: the array can shrink after `size` was read, and then `pos` is past its end.
        let left = self.data.length().saturating_sub(self.pos);
        let count = left.min(u32::try_from(buf.len()).unwrap_or(u32::MAX));
        let end = self.pos + count;

        self.data.subarray(self.pos, end).copy_to(&mut buf[..count as usize]);
        self.pos = end;
        Ok(count as usize)
    }
}

/// Encrypts archive entries into a full archive buffer for the given engine.
///
/// The `ArchiveEntry` objects are consumed by the call: create new ones to encrypt again.
///
/// # Errors
///
/// Throws if the archive is 4 GiB or more, or has more than 1,048,576 entries. Running out of memory traps the module
/// instead of throwing.
// By value: `wasm_bindgen` can't take a slice of exported structs.
#[allow(clippy::needless_pass_by_value)]
#[wasm_bindgen(js_name = encryptArchive)]
pub fn encrypt_archive(entries: Vec<ArchiveEntry>, engine: Engine) -> Result<Vec<u8>, JsError> {
    let sources: Vec<JsSource> = entries
        .into_iter()
        .map(|entry| JsSource {
            path: entry.path.to_vec(),
            data: entry.data,
        })
        .collect();

    // An upper bound on the output: the 28-byte VX Ace header, then per entry its path, its content and up to 16 bytes
    // of entry overhead (the VX Ace size). Saturating, so a huge total can't wrap.
    let capacity = sources.iter().fold(28_usize, |total, source| {
        total.saturating_add(source.path().len().saturating_add(source.size()).saturating_add(16))
    });

    // Reserved up front, so the output isn't re-allocated as it grows. If the reserve fails, `encrypt_to_writer` still
    // refuses oversized archives before anything is written.
    let mut archive = Vec::new();
    let _ = archive.try_reserve_exact(capacity);

    // Each entry is copied out of JS a chunk at a time while it's written, so the wasm heap holds the output and one chunk.
    encrypt_to_writer(&sources, engine.into(), &mut archive).map_err(to_js_error)?;

    Ok(archive)
}
