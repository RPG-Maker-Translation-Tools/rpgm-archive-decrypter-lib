#![cfg_attr(not(feature = "std"), no_std)]
#![warn(clippy::all, clippy::pedantic, clippy::nursery)]
#![allow(clippy::cast_possible_truncation)]
#![doc = include_str!("../README.md")]

#[cfg(feature = "alloc")]
extern crate alloc;

use core::{borrow::Borrow, fmt, iter::FusedIterator};
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "std")]
use std::io::{self, Read, Seek, SeekFrom, Write};
use thiserror::Error;

/// Copies `src` to `buf[*offset..]`, advances `offset` past it and returns the written region.
fn put<'b>(buf: &'b mut [u8], offset: &mut usize, src: &[u8]) -> &'b mut [u8] {
    let dst = &mut buf[*offset..*offset + src.len()];
    dst.copy_from_slice(src);
    *offset += src.len();
    dst
}

macro_rules! sizeof {
    ($t:ty) => {{ core::mem::size_of::<$t>() }};
}

const ARCHIVE_HEADER: &[u8; 7] = b"RGSSAD\0";

const OLDER_DECRYPTION_KEY: u32 = 0xDEAD_CAFE;
const ENCRYPTION_KEY: u32 = 0;

/// Entry cap, so a tiny archive can't make [`decrypt_from_reader`] allocate far more than its own size.
const MAX_ENTRIES: usize = 1 << 20;

/// File extension of RPG Maker XP archives.
pub const XP_RGSSAD_EXT: &str = "rgssad";
/// File extension of RPG Maker VX archives.
pub const VX_RGSS2A_EXT: &str = "rgss2a";
/// File extension of RPG Maker VX Ace archives.
pub const VXACE_RGSS3A_EXT: &str = "rgss3a";

/// Why [`decrypt`] or [`decrypt_from_reader`] could not open an archive.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[cfg_attr(feature = "serde", derive(Deserialize, Serialize))]
#[non_exhaustive]
pub enum ExtractError {
    #[error("Invalid archive file header: {0:?}. Expected: RGSSAD␀ ([82, 71, 83, 83, 65, 68, 0])")]
    InvalidHeader([u8; 7]),
    #[error("Invalid game engine byte: {0}. Expected `1` for XP/VX or `3` for VX Ace.")]
    InvalidEngine(u8),
    #[error("Archive ends unexpectedly: what starts at byte {offset} does not fit.")]
    Truncated { offset: usize },
    #[error("Archive entries overlap or precede the entry table: the table record at byte {offset} is inconsistent.")]
    Corrupt { offset: usize },
    #[error("Archive has more entries than the library accepts (at most 1048576).")]
    TooManyEntries,
}

/// Why [`encrypt`], [`encrypt_to_vec`] or [`encrypt_to_writer`] could not write an archive.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[cfg_attr(feature = "serde", derive(Deserialize, Serialize))]
#[non_exhaustive]
pub enum EncryptError {
    #[error("Archive is too large for the format, or there was not enough memory to build it.")]
    TooLarge,
    #[error("Archive buffer is smaller than the size `encrypted_buffer_size` returns.")]
    BufferTooSmall,
    #[error("Archive has more entries than the library accepts (at most 1048576).")]
    TooManyEntries,
}

/// The engine an archive is for. Its value is the engine byte in the archive header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Engine {
    /// RPG Maker XP and VX (`.rgssad`, `.rgss2a`).
    Older = 1,
    /// RPG Maker VX Ace (`.rgss3a`).
    Vxace = 3,
}

impl Engine {
    /// Whether this is the XP/VX engine.
    #[must_use]
    pub const fn is_older(self) -> bool {
        matches!(self, Self::Older)
    }

    /// Whether this is the VX Ace engine.
    #[must_use]
    pub const fn is_vx_ace(self) -> bool {
        matches!(self, Self::Vxace)
    }

    /// The engine for a file extension such as `rgss3a`, matched case-insensitively, or [`None`] if it isn't one.
    #[must_use]
    pub fn from_extension(extension: &str) -> Option<Self> {
        if extension.eq_ignore_ascii_case(XP_RGSSAD_EXT) || extension.eq_ignore_ascii_case(VX_RGSS2A_EXT) {
            Some(Self::Older)
        } else if extension.eq_ignore_ascii_case(VXACE_RGSS3A_EXT) {
            Some(Self::Vxace)
        } else {
            None
        }
    }
}

/// `XP/VX` or `VXAce`.
impl fmt::Display for Engine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Older => "XP/VX",
            Self::Vxace => "VXAce",
        })
    }
}

/// A file in an archive. `path` is raw bytes since it may not be UTF-8 (e.g. Shift JIS), so decoding is up to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchiveEntry<'a> {
    pub path: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> ArchiveEntry<'a> {
    /// Splits [`Self::path`] on `\` and `/` into components for joining onto an output directory.
    ///
    /// `path` must be UTF-8. Shift JIS names from Japanese games must be decoded first: the byte `\` (0x5C) can be the
    /// second half of a character, so splitting the raw bytes cuts such a name in the wrong place.
    ///
    /// Returns [`None`] for paths that could escape it: empty, `.` or `..` components, absolute paths, or components
    /// containing `:` or NUL.
    #[must_use]
    pub fn path_components(&self) -> Option<impl Iterator<Item = &'a [u8]>> {
        let is_separator = |byte: &u8| matches!(byte, b'\\' | b'/');
        let is_valid = |part: &[u8]| {
            !part.is_empty() && part != b"." && part != b".." && !part.iter().any(|&byte| byte == b':' || byte == 0)
        };

        self.path
            .split(is_separator)
            .all(is_valid)
            .then(|| self.path.split(is_separator))
    }
}

/// Splits the first `count` bytes off `buf`, or returns [`None`] (leaving `buf` untouched) if it's shorter.
#[allow(clippy::mut_mut)]
fn take<'a>(buf: &mut &'a mut [u8], count: usize) -> Option<&'a mut [u8]> {
    if count > buf.len() {
        return None;
    }

    let (head, tail) = core::mem::take(buf).split_at_mut(count);
    *buf = tail;
    Some(head)
}

#[allow(clippy::mut_mut)]
fn take_u32(buf: &mut &mut [u8]) -> Option<u32> {
    let bytes = take(buf, sizeof!(u32))?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u32(data: &[u8], pos: usize) -> Result<u32, ExtractError> {
    data.get(pos..)
        .and_then(<[u8]>::first_chunk::<{ sizeof!(u32) }>)
        .map(|bytes| u32::from_le_bytes(*bytes))
        .ok_or(ExtractError::Truncated { offset: pos })
}

const fn step_older(key: u32) -> u32 {
    key.wrapping_mul(7).wrapping_add(3)
}

/// How many words `Cipher::xor_data` processes per block, each with its own key.
const BLOCK_WORDS: usize = 8;

/// `(multiplier, addend)` of `BLOCK_WORDS` applications of [`step_older`], which is affine:
/// `step^n(key) = 7^n * key + step^n(0)`.
const BLOCK_JUMP: (u32, u32) = {
    let (mut multiplier, mut addend, mut count) = (1u32, 0u32, 0);
    while count < BLOCK_WORDS {
        multiplier = multiplier.wrapping_mul(7);
        addend = step_older(addend);
        count += 1;
    }
    (multiplier, addend)
};

/// Archive bytes, read by position. The walkers below check an archive through this, so the in-memory and streamed
/// decoders share one set of rules.
trait Fields {
    type Error: From<ExtractError>;

    /// Length of the archive in bytes.
    fn archive_len(&self) -> u64;

    /// Fails with `Truncated` at `pos` unless `count` bytes from `pos` are inside the archive.
    fn check(&self, pos: u64, count: u64) -> Result<(), Self::Error>;

    /// Reads the `u32` at `pos`, still encrypted.
    fn u32_at(&mut self, pos: u64) -> Result<u32, Self::Error>;
}

/// An archive in memory.
struct Memory<'a>(&'a [u8]);

impl Fields for Memory<'_> {
    type Error = ExtractError;

    fn archive_len(&self) -> u64 {
        self.0.len() as u64
    }

    fn check(&self, pos: u64, count: u64) -> Result<(), ExtractError> {
        match pos.checked_add(count) {
            Some(end) if end <= self.archive_len() => Ok(()),
            _ => Err(ExtractError::Truncated { offset: pos as usize }),
        }
    }

    fn u32_at(&mut self, pos: u64) -> Result<u32, ExtractError> {
        self.check(pos, sizeof!(u32) as u64)?;
        read_u32(self.0, pos as usize)
    }
}

/// An entry as its header describes it, found by the walkers. Positions are archive offsets.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
struct Header {
    path_pos: u64,
    path_size: u64,
    /// The key the path is decrypted with. XP/VX only; VX Ace paths use the table key.
    path_key: u32,
    data_offset: u64,
    data_size: u64,
    /// The key the content is decrypted with.
    key: u32,
}

/// Walks the XP/VX entry stream from its first byte to the end of the archive, without decrypting it, so [`Entries`]
/// can't run out of bounds. `each` gets every entry in order. Returns the entry count.
fn walk_older<F: Fields>(fields: &mut F, mut each: impl FnMut(Header)) -> Result<usize, F::Error> {
    let end = fields.archive_len();
    let mut key = OLDER_DECRYPTION_KEY;
    let mut pos = ARCHIVE_HEADER.len() as u64 + 1;
    let mut count = 0;

    while pos != end {
        if count == MAX_ENTRIES {
            return Err(ExtractError::TooManyEntries.into());
        }

        let path_size = u64::from(fields.u32_at(pos)? ^ key);
        key = step_older(key);
        let path_pos = pos + sizeof!(u32) as u64;
        fields.check(path_pos, path_size)?;

        let path_key = key;
        // Each path byte advances the key.
        for _ in 0..path_size {
            key = step_older(key);
        }

        let data_size_pos = path_pos + path_size;
        let data_size = u64::from(fields.u32_at(data_size_pos)? ^ key);
        key = step_older(key);
        let data_offset = data_size_pos + sizeof!(u32) as u64;
        fields.check(data_offset, data_size)?;

        each(Header {
            path_pos,
            path_size,
            path_key,
            data_offset,
            data_size,
            key,
        });
        pos = data_offset + data_size;
        count += 1;
    }

    Ok(count)
}

/// Walks the VX Ace entry table and checks the contents it points to, without decrypting them, so [`Entries`] can't
/// run out of bounds. Contents must follow the table in entry order, without overlap, as RPG Maker and [`encrypt`] lay
/// them out. That lets [`Entries`] hand out each region as its own `&mut` borrow. `each` gets every entry in table
/// order. Returns the table's end offset and the entry count.
// shortcut: an archive that shares or reorders entry contents is rejected as `Corrupt`; supporting one needs a
// copying or index-based iterator, add it if such archives turn up in the wild.
fn walk_vxace<F: Fields>(fields: &mut F, key: u32, mut each: impl FnMut(Header)) -> Result<(u64, usize), F::Error> {
    const TABLE_START: u64 = 12;
    const ENTRY_HEADER_SIZE: u64 = 16;

    // The table, up to its zero offset.
    let mut pos = TABLE_START;
    let mut count = 0;
    while fields.u32_at(pos)? ^ key != 0 {
        if count == MAX_ENTRIES {
            return Err(ExtractError::TooManyEntries.into());
        }

        let path_size = u64::from(fields.u32_at(pos + 12)? ^ key);
        fields.check(pos + ENTRY_HEADER_SIZE, path_size)?;
        pos += ENTRY_HEADER_SIZE + path_size;
        count += 1;
    }

    // The zero offset terminating the table is part of the archive, and the contents start after it.
    let table_end = pos;
    fields.check(table_end, sizeof!(u32) as u64)?;
    let mut min_offset = table_end + sizeof!(u32) as u64;

    pos = TABLE_START;
    while pos < table_end {
        // In bounds: the table pass read the last field of this header.
        let offset = u64::from(fields.u32_at(pos)? ^ key);
        let data_size = u64::from(fields.u32_at(pos + 4)? ^ key);
        let entry_key = fields.u32_at(pos + 8)? ^ key;
        let path_size = u64::from(fields.u32_at(pos + 12)? ^ key);

        if offset < min_offset {
            return Err(ExtractError::Corrupt { offset: pos as usize }.into());
        }
        fields.check(offset, data_size)?;
        min_offset = offset + data_size;

        each(Header {
            path_pos: pos + ENTRY_HEADER_SIZE,
            path_size,
            path_key: 0,
            data_offset: offset,
            data_size,
            key: entry_key,
        });
        pos += ENTRY_HEADER_SIZE + path_size;
    }

    Ok((table_end, count))
}

/// The key state and xor primitives shared by decryption and encryption.
struct Cipher {
    engine: Engine,
    key: u32,
    key_bytes: [u8; sizeof!(u32)],
}

impl Cipher {
    const fn new(engine: Engine) -> Self {
        Self {
            engine,
            key: OLDER_DECRYPTION_KEY,
            key_bytes: OLDER_DECRYPTION_KEY.to_le_bytes(),
        }
    }

    #[inline]
    fn update_key(&mut self, new_key: u32) {
        self.key = new_key;
        self.key_bytes = new_key.to_le_bytes();
    }

    #[inline]
    fn update_key_older(&mut self) {
        self.update_key(step_older(self.key));
    }

    #[inline]
    fn update_key_vxace(&mut self) {
        self.update_key(self.key.wrapping_mul(9).wrapping_add(3));
    }

    #[inline]
    /// Decrypts u32 if `u32` is encrypted, encrypts u32 if `u32` is decrypted.
    const fn xor_u32_vxace(&self, u32: u32) -> u32 {
        u32 ^ self.key
    }

    #[inline]
    /// Decrypts u32 if `u32` is encrypted, encrypts u32 if `u32` is decrypted.
    fn xor_u32_older(&mut self, u32: u32) -> u32 {
        let decrypted = u32 ^ self.key;
        self.update_key_older();
        decrypted
    }

    #[inline]
    /// Decrypts path if `path_data` is encrypted, encrypts path if `path_data` is decrypted.
    fn xor_path_vxace(&self, path_data: &mut [u8]) {
        for (idx, byte) in path_data.iter_mut().enumerate() {
            *byte ^= self.key_bytes[idx % 4];
        }
    }

    #[inline]
    /// Decrypts path if `path_data` is encrypted, encrypts path if `path_data` is decrypted.
    fn xor_path_older(&mut self, path_data: &mut [u8]) {
        for byte in path_data {
            *byte ^= self.key as u8;
            self.update_key_older();
        }
    }

    #[inline]
    /// Decrypts data if `data` is encrypted, encrypts data if `data` is decrypted.
    ///
    /// Returns the key of the word after the last whole one, so chunks of whole words can be xor'd separately.
    fn xor_data(mut key: u32, data: &mut [u8]) -> u32 {
        // Keys are kept in independent lanes so the multiply-adds don't form one latency-bound chain.
        let mut blocks = data.chunks_exact_mut(BLOCK_WORDS * sizeof!(u32));

        if blocks.len() != 0 {
            let mut keys = [key; BLOCK_WORDS];
            for index in 1..BLOCK_WORDS {
                keys[index] = step_older(keys[index - 1]);
            }

            for block in &mut blocks {
                for (word, key) in block.chunks_exact_mut(4).zip(&keys) {
                    let xored = u32::from_le_bytes([word[0], word[1], word[2], word[3]]) ^ key;
                    word.copy_from_slice(&xored.to_le_bytes());
                }

                for key in &mut keys {
                    *key = key.wrapping_mul(BLOCK_JUMP.0).wrapping_add(BLOCK_JUMP.1);
                }
            }

            // The first lane is the key of the first word after the blocks.
            key = keys[0];
        }

        let mut words = blocks.into_remainder().chunks_exact_mut(4);
        for word in &mut words {
            let xored = u32::from_le_bytes([word[0], word[1], word[2], word[3]]) ^ key;
            word.copy_from_slice(&xored.to_le_bytes());
            key = step_older(key);
        }

        for (byte, key_byte) in words.into_remainder().iter_mut().zip(key.to_le_bytes()) {
            *byte ^= key_byte;
        }

        key
    }

    /// `archive_buffer` must be at least [`encrypted_buffer_size`] long and that size must fit in `u32`, which
    /// [`encrypt`] checks. Every offset and size written below is at most that size, so the `as u32` casts can't
    /// truncate.
    fn encrypt_entries<'e, I>(&mut self, entries: I, archive_buffer: &mut [u8])
    where
        I: Iterator + Clone,
        I::Item: Borrow<ArchiveEntry<'e>>,
    {
        let mut offset = 8;

        if self.engine.is_vx_ace() {
            self.update_key(ENCRYPTION_KEY);
            put(archive_buffer, &mut offset, &self.key_bytes);
            self.update_key_vxace();

            // Metadata: content size, key, path size and path.
            for entry in entries.clone() {
                let entry = entry.borrow();
                // Placeholder, patched once the content offset is known.
                put(archive_buffer, &mut offset, &0u32.to_le_bytes());
                put(
                    archive_buffer,
                    &mut offset,
                    &self.xor_u32_vxace(entry.data.len() as u32).to_le_bytes(),
                );
                // self.key ^ self.key = 0
                put(archive_buffer, &mut offset, &ENCRYPTION_KEY.to_le_bytes());
                put(
                    archive_buffer,
                    &mut offset,
                    &self.xor_u32_vxace(entry.path.len() as u32).to_le_bytes(),
                );
                self.xor_path_vxace(put(archive_buffer, &mut offset, entry.path));
            }

            // Terminates the table: decrypts to a zero offset. Padding mirrors RPG Maker's full entry.
            put(archive_buffer, &mut offset, &self.key.to_le_bytes());
            put(archive_buffer, &mut offset, &[0; 3 * sizeof!(u32)]);

            // Write contents, patching each placeholder with its content offset.
            let mut placeholder_offset = 12;
            for entry in entries {
                let entry = entry.borrow();
                let encrypted_offset = self.xor_u32_vxace(offset as u32);
                archive_buffer[placeholder_offset..placeholder_offset + 4]
                    .copy_from_slice(&encrypted_offset.to_le_bytes());
                placeholder_offset += 16 + entry.path.len();

                Self::xor_data(self.key, put(archive_buffer, &mut offset, entry.data));
            }
        } else {
            for entry in entries {
                let entry = entry.borrow();
                let path_size = self.xor_u32_older(entry.path.len() as u32);
                put(archive_buffer, &mut offset, &path_size.to_le_bytes());
                self.xor_path_older(put(archive_buffer, &mut offset, entry.path));

                let data_size = self.xor_u32_older(entry.data.len() as u32);
                put(archive_buffer, &mut offset, &data_size.to_le_bytes());
                Self::xor_data(self.key, put(archive_buffer, &mut offset, entry.data));
            }
        }
    }
}

/// The decrypted entries of an archive, in archive order. Created by [`decrypt`].
///
/// Entries are decrypted in place, one at a time, as they are pulled out. The exact number of entries is known up front
/// ([`ExactSizeIterator::len`]).
pub struct Entries<'a> {
    cipher: Cipher,
    /// Entry table not yet consumed. For the older engines it's the whole entry stream (path, size, contents, ...).
    table: &'a mut [u8],
    /// VX Ace only: file contents not yet consumed, starting at archive offset `payload_offset`.
    payload: &'a mut [u8],
    payload_offset: usize,
    remaining: usize,
}

impl<'a> Entries<'a> {
    /// Validates `data` and points the decryption state into it.
    fn open(data: &'a mut [u8]) -> Result<Self, ExtractError> {
        let Some(&[h0, h1, h2, h3, h4, h5, h6, engine_type]) = data.first_chunk::<8>() else {
            return Err(ExtractError::Truncated { offset: 0 });
        };

        let header = [h0, h1, h2, h3, h4, h5, h6];
        if header != *ARCHIVE_HEADER {
            return Err(ExtractError::InvalidHeader(header));
        }

        let engine = match engine_type {
            1 => Engine::Older,
            3 => Engine::Vxace,
            _ => {
                return Err(ExtractError::InvalidEngine(engine_type));
            }
        };

        let mut cipher = Cipher::new(engine);

        if engine.is_vx_ace() {
            let key = read_u32(data, 8)?;
            cipher.update_key(key);
            cipher.update_key_vxace();

            let (table_end, remaining) = walk_vxace(&mut Memory(data), cipher.key, |_| {})?;
            let table_end = table_end as usize;

            // The table's terminating zero offset sits between the table and the contents.
            let (head, payload) = data.split_at_mut(table_end + sizeof!(u32));
            let (_, table_and_terminator) = head.split_at_mut(12);
            let (table, _) = table_and_terminator.split_at_mut(table_end - 12);

            Ok(Self {
                cipher,
                table,
                payload,
                payload_offset: table_end + sizeof!(u32),
                remaining,
            })
        } else {
            let remaining = walk_older(&mut Memory(data), |_| {})?;

            Ok(Self {
                cipher,
                table: data.split_at_mut(ARCHIVE_HEADER.len() + 1).1,
                payload: &mut [],
                payload_offset: 0,
                remaining,
            })
        }
    }

    fn next_entry(&mut self) -> Option<ArchiveEntry<'a>> {
        if self.cipher.engine.is_vx_ace() {
            let mut fields = [0u32; 4];
            for field in &mut fields {
                let raw = take_u32(&mut self.table)?;
                *field = self.cipher.xor_u32_vxace(raw);
            }
            let [offset, data_size, entry_key, path_size] = fields;
            let (offset, data_size, path_size) = (offset as usize, data_size as usize, path_size as usize);

            let path = take(&mut self.table, path_size)?;
            self.cipher.xor_path_vxace(path);

            take(&mut self.payload, offset.checked_sub(self.payload_offset)?)?;
            let data = take(&mut self.payload, data_size)?;
            self.payload_offset = offset + data_size;
            Cipher::xor_data(entry_key, data);

            Some(ArchiveEntry { path, data })
        } else {
            let raw = take_u32(&mut self.table)?;
            let path_size = self.cipher.xor_u32_older(raw) as usize;

            let path = take(&mut self.table, path_size)?;
            self.cipher.xor_path_older(path);

            let raw = take_u32(&mut self.table)?;
            let data_size = self.cipher.xor_u32_older(raw) as usize;
            let entry_key = self.cipher.key;

            let data = take(&mut self.table, data_size)?;
            Cipher::xor_data(entry_key, data);

            Some(ArchiveEntry { path, data })
        }
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = ArchiveEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }

        self.remaining -= 1;
        let entry = self.next_entry();
        // `open` walked exactly these bytes and counted the entries, so reading them again can't fail.
        debug_assert!(entry.is_some(), "validated entry could not be read");
        entry
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for Entries<'_> {}

impl FusedIterator for Entries<'_> {}

/// Validates an archive and returns its decrypted entries.
///
/// The archive is validated up front, so the returned iterator never fails. Its entries borrow `archive_data`, decrypted
/// in place as they're pulled out. Decrypting the same buffer twice yields garbage: it already holds plaintext.
///
/// # Errors
///
/// - [`ExtractError::InvalidHeader`] for invalid header.
/// - [`ExtractError::InvalidEngine`] for invalid header engine type byte.
/// - [`ExtractError::Truncated`] if the archive ends before its header or entries do, with the offset of what didn't fit.
/// - [`ExtractError::Corrupt`] if entries overlap each other or the entry table, with the offset of the table record.
/// - [`ExtractError::TooManyEntries`] if the archive holds more than 1048576 entries.
///
/// # Example
/// ```no_run
/// use rpgmad_lib::{decrypt, ArchiveEntry};
/// use std::{path::PathBuf, fs::{read, write, create_dir_all}};
///
/// let mut data = read("C:/Game/Game.rgss3a").unwrap();
///
/// for entry in decrypt(&mut data).unwrap() {
///     // Japanese archives store paths in Shift JIS. Decode them before splitting, see `ArchiveEntry::path_components`.
///     let path = encoding_rs::SHIFT_JIS.decode(entry.path).0;
///     let utf8_entry = ArchiveEntry { path: path.as_bytes(), data: entry.data };
///
///     // Entry paths come from the archive, so this skips the ones that could leave the output directory.
///     let Some(components) = utf8_entry.path_components() else { continue };
///
///     let mut output_path = PathBuf::from("C:/Game");
///     output_path.extend(components.map(|part| String::from_utf8_lossy(part).into_owned()));
///
///     if let Some(parent) = output_path.parent() {
///         create_dir_all(parent).unwrap();
///     }
///
///     write(output_path, entry.data).unwrap();
/// }
/// ```
pub fn decrypt(archive_data: &mut [u8]) -> Result<Entries<'_>, ExtractError> {
    Entries::open(archive_data)
}

/// Returns the size for the encrypted buffer of archive entries in bytes.
///
/// Use this to size the buffer for [`encrypt`]. If the archive can't be written at all, see [`encrypt`], this returns
/// [`usize::MAX`] instead.
///
/// # Example
/// See [`encrypt`].
#[must_use]
pub fn encrypted_buffer_size<'e, I>(archive_entries: I, engine: Engine) -> usize
where
    I: IntoIterator,
    I::Item: Borrow<ArchiveEntry<'e>>,
{
    entries_size(archive_entries.into_iter(), engine).map_or(usize::MAX, |size| size as usize)
}

/// Size of an archive whose entries have the given `(path length, content length)` pairs. Errors if the archive can't
/// be written: more than [`MAX_ENTRIES`] entries, or a size the format's `u32` sizes and offsets can't hold.
fn archive_size(engine: Engine, lengths: impl Iterator<Item = (usize, usize)>) -> Result<u32, EncryptError> {
    // Header and engine byte, then for VX Ace: key, stop offset and the rest of the entry RPG Maker writes with it.
    // Per entry: the older engines store path and data sizes, VX Ace also an offset and a key.
    let (fixed, per_entry) = if engine.is_vx_ace() {
        (ARCHIVE_HEADER.len() + 1 + sizeof!(u32) * 5, sizeof!(u32) * 4)
    } else {
        (ARCHIVE_HEADER.len() + 1, sizeof!(u32) * 2)
    };

    // Summed in u64, so a 32-bit target can't saturate to a value that still passes the `u32` check below.
    let mut count: usize = 0;
    let size = lengths.fold(fixed as u64, |size, (path_len, data_len)| {
        count += 1;
        size.saturating_add(per_entry as u64)
            .saturating_add(path_len as u64)
            .saturating_add(data_len as u64)
    });

    if count > MAX_ENTRIES {
        return Err(EncryptError::TooManyEntries);
    }

    // Every size and offset the encoders write is at most this, so it covers all of their `as u32` casts.
    u32::try_from(size).map_err(|_| EncryptError::TooLarge)
}

/// [`archive_size`] of borrowed entries.
fn entries_size<'e, I>(archive_entries: I, engine: Engine) -> Result<u32, EncryptError>
where
    I: Iterator,
    I::Item: Borrow<ArchiveEntry<'e>>,
{
    archive_size(
        engine,
        archive_entries.map(|entry| {
            let entry: &ArchiveEntry<'_> = entry.borrow();
            (entry.path.len(), entry.data.len())
        }),
    )
}

/// Writes encrypted archive data to `archive_buffer`.
///
/// `archive_buffer` must be at least [`encrypted_buffer_size`] bytes. The caller allocates it for `no_std`:
/// [`encrypt_to_vec`] does it with the `alloc` feature.
///
/// RPG Maker stores paths with `\` as the separator (`Graphics\Tilesets\Tileset1.png`), and `encrypt` writes
/// `ArchiveEntry::path` as is.
///
/// # Parameters
/// - `archive_entries`: Entries to encrypt, as for [`encrypted_buffer_size`]. Its iterator must be [`Clone`], as they
///   are walked more than once. Nothing is collected or copied.
/// - `engine`: Target archive engine.
/// - `archive_buffer`: Buffer to write encrypted data into.
///
/// # Errors
///
/// - [`EncryptError::TooLarge`] if the archive would not fit the format's 32-bit sizes and offsets.
/// - [`EncryptError::TooManyEntries`] if there are more than 1048576 entries.
/// - [`EncryptError::BufferTooSmall`] if `archive_buffer` is smaller than [`encrypted_buffer_size`].
///
/// # Example
/// ```no_run
/// use rpgmad_lib::{encrypt, encrypted_buffer_size, Engine, ArchiveEntry};
/// use std::fs::{read, write};
///
/// let data = read("Graphics/Tilesets/Tileset1.png").unwrap();
/// let archive_entries = [ArchiveEntry {
///     path: b"Graphics\\Tilesets\\Tileset1.png",
///     data: &data,
/// }];
///
/// let mut archive_buffer = vec![0; encrypted_buffer_size(&archive_entries, Engine::Vxace)];
/// encrypt(&archive_entries, Engine::Vxace, &mut archive_buffer).unwrap();
/// write("./Game.rgss3a", archive_buffer).unwrap();
/// ```
pub fn encrypt<'e, I>(archive_entries: I, engine: Engine, archive_buffer: &mut [u8]) -> Result<(), EncryptError>
where
    I: IntoIterator,
    I::IntoIter: Clone,
    I::Item: Borrow<ArchiveEntry<'e>>,
{
    // The entries are walked more than once, so only the (cheap) iterator is cloned.
    let archive_entries = archive_entries.into_iter();
    let size = entries_size(archive_entries.clone(), engine)? as usize;

    if archive_buffer.len() < size {
        return Err(EncryptError::BufferTooSmall);
    }

    archive_buffer[..ARCHIVE_HEADER.len()].copy_from_slice(ARCHIVE_HEADER);
    archive_buffer[ARCHIVE_HEADER.len()] = engine as u8;

    Cipher::new(engine).encrypt_entries(archive_entries, archive_buffer);
    Ok(())
}

/// Like [`encrypt`], but allocates and returns the archive.
///
/// # Errors
///
/// - [`EncryptError::TooLarge`] if the archive would not fit the format's 32-bit sizes and offsets, or the memory for
///   it can't be allocated.
/// - [`EncryptError::TooManyEntries`] if there are more than 1048576 entries.
///
/// # Example
/// ```no_run
/// use rpgmad_lib::{encrypt_to_vec, Engine, ArchiveEntry};
///
/// let entries = [ArchiveEntry { path: b"Data\\Scripts.rvdata2", data: b"..." }];
/// let archive = encrypt_to_vec(&entries, Engine::Vxace).unwrap();
/// std::fs::write("./Game.rgss3a", archive).unwrap();
/// ```
#[cfg(feature = "alloc")]
pub fn encrypt_to_vec<'e, I>(archive_entries: I, engine: Engine) -> Result<alloc::vec::Vec<u8>, EncryptError>
where
    I: IntoIterator,
    I::IntoIter: Clone,
    I::Item: Borrow<ArchiveEntry<'e>>,
{
    let archive_entries = archive_entries.into_iter();
    // Checked before allocating, so that a huge size is an error and not an allocation failure.
    let size = entries_size(archive_entries.clone(), engine)? as usize;

    let mut buffer = alloc::vec::Vec::new();
    buffer.try_reserve_exact(size).map_err(|_| EncryptError::TooLarge)?;
    buffer.resize(size, 0);

    encrypt(archive_entries, engine, &mut buffer)?;
    Ok(buffer)
}

/// Content bytes [`encrypt_to_writer`] holds at once. A multiple of 4, so that all but the last chunk are whole words.
#[cfg(feature = "std")]
const CHUNK_SIZE: usize = 64 * 1024;

/// A file to store with [`encrypt_to_writer`]. Content is opened only while the archive is written.
#[cfg(feature = "std")]
pub trait EntrySource {
    /// Path to store, as [`ArchiveEntry::path`].
    fn path(&self) -> &[u8];

    /// Content length in bytes. Called more than once, so it must return the same value each time.
    fn size(&self) -> usize;

    /// Opens the content. It must yield exactly [`Self::size`] bytes: fewer make [`encrypt_to_writer`] fail with
    /// [`io::ErrorKind::UnexpectedEof`], more with [`io::ErrorKind::InvalidInput`].
    ///
    /// # Errors
    ///
    /// Any error from opening the content.
    fn open(&self) -> io::Result<impl Read>;
}

#[cfg(feature = "std")]
impl<T: EntrySource + ?Sized> EntrySource for &T {
    fn path(&self) -> &[u8] {
        (**self).path()
    }

    fn size(&self) -> usize {
        (**self).size()
    }

    fn open(&self) -> io::Result<impl Read> {
        (**self).open()
    }
}

/// Why [`encrypt_to_writer`] could not write an archive.
#[cfg(feature = "std")]
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StreamEncryptError {
    #[error(transparent)]
    Encrypt(#[from] EncryptError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Writes an archive to `writer`, reading each entry's content only as it's written. Output matches [`encrypt`].
/// The iterator must be [`Clone`], as it's walked once per pass.
///
/// `writer` gets many small writes, so wrap a file in a [`io::BufWriter`]. It isn't flushed.
///
/// # Errors
///
/// - [`EncryptError::TooLarge`] if the archive would not fit the format's 32-bit sizes and offsets. Nothing is written.
/// - [`EncryptError::TooManyEntries`] if there are more than 1048576 entries. Nothing is written.
/// - [`StreamEncryptError::Io`] if `writer` fails, or content can't be opened, or isn't exactly its declared size.
///
/// # Example
/// ```no_run
/// use rpgmad_lib::{encrypt_to_writer, ArchiveEntry, Engine, EntrySource};
/// use std::{fs::{read, File}, io::{self, BufWriter}, path::PathBuf};
///
/// struct Disk { path: Vec<u8>, file: PathBuf, size: usize }
///
/// impl EntrySource for Disk {
///     fn path(&self) -> &[u8] { &self.path }
///     fn size(&self) -> usize { self.size }
///     fn open(&self) -> io::Result<impl io::Read> { File::open(&self.file) }
/// }
///
/// let entries = vec![Disk {
///     path: b"Graphics\\Tilesets\\Tileset1.png".to_vec(),
///     file: PathBuf::from("Graphics/Tilesets/Tileset1.png"),
///     size: read("Graphics/Tilesets/Tileset1.png").unwrap().len(),
/// }];
///
/// let mut writer = BufWriter::new(File::create("./Game.rgss3a").unwrap());
/// encrypt_to_writer(&entries, Engine::Vxace, &mut writer).unwrap();
/// writer.into_inner().unwrap().sync_all().unwrap();
/// ```
#[cfg(feature = "std")]
pub fn encrypt_to_writer<I, W>(entries: I, engine: Engine, mut writer: W) -> Result<(), StreamEncryptError>
where
    I: IntoIterator,
    I::IntoIter: Clone,
    I::Item: EntrySource,
    W: Write,
{
    let entries = entries.into_iter();
    // Checked before anything is written, so a rejected archive leaves `writer` untouched.
    archive_size(engine, entries.clone().map(|entry| (entry.path().len(), entry.size())))?;

    let mut chunk = vec![0u8; CHUNK_SIZE];
    let mut path = Vec::new();
    let mut cipher = Cipher::new(engine);

    writer.write_all(ARCHIVE_HEADER)?;
    writer.write_all(&[engine as u8])?;

    if engine.is_vx_ace() {
        // The archive key is zero. The working key derived from it xors the table and every entry's content.
        cipher.update_key(ENCRYPTION_KEY);
        writer.write_all(&cipher.key_bytes)?;
        cipher.update_key_vxace();

        // Contents start after the table, the terminating key and the 12 zero bytes. Offsets only depend on sizes, so
        // the table can be written before any content is read.
        let table_size: usize = entries.clone().map(|entry| sizeof!(u32) * 4 + entry.path().len()).sum();
        let mut offset = ARCHIVE_HEADER.len() + 1 + sizeof!(u32) * 5 + table_size;

        for entry in entries.clone() {
            writer.write_all(&cipher.xor_u32_vxace(offset as u32).to_le_bytes())?;
            writer.write_all(&cipher.xor_u32_vxace(entry.size() as u32).to_le_bytes())?;
            writer.write_all(&ENCRYPTION_KEY.to_le_bytes())?;
            writer.write_all(&cipher.xor_u32_vxace(entry.path().len() as u32).to_le_bytes())?;

            path.clear();
            path.extend_from_slice(entry.path());
            cipher.xor_path_vxace(&mut path);
            writer.write_all(&path)?;

            offset += entry.size();
        }

        // Terminates the table, see `walk_vxace`.
        writer.write_all(&cipher.key.to_le_bytes())?;
        writer.write_all(&[0; 3 * sizeof!(u32)])?;

        for entry in entries {
            write_content(&entry, cipher.key, &mut writer, &mut chunk)?;
        }
    } else {
        for entry in entries {
            let path_size = cipher.xor_u32_older(entry.path().len() as u32);
            writer.write_all(&path_size.to_le_bytes())?;

            path.clear();
            path.extend_from_slice(entry.path());
            cipher.xor_path_older(&mut path);
            writer.write_all(&path)?;

            let data_size = cipher.xor_u32_older(entry.size() as u32);
            writer.write_all(&data_size.to_le_bytes())?;
            write_content(&entry, cipher.key, &mut writer, &mut chunk)?;
        }
    }

    Ok(())
}

/// Xors the content of `source` with the cipher starting at `key`, and writes it a chunk at a time.
#[cfg(feature = "std")]
fn write_content<E: EntrySource, W: Write>(
    source: &E,
    mut key: u32,
    writer: &mut W,
    chunk: &mut [u8],
) -> io::Result<()> {
    let mut reader = source.open()?;
    let mut remaining = source.size();

    while remaining != 0 {
        let count = remaining.min(chunk.len());
        let chunk = &mut chunk[..count];
        reader.read_exact(chunk)?;

        // Every chunk but the last is whole words, so the key returned here is the one the next chunk starts with.
        key = Cipher::xor_data(key, chunk);
        writer.write_all(chunk)?;
        remaining -= count;
    }

    // Extra bytes would be cut off here, and the archive would hold a shorter file than the source.
    if reader.read(&mut chunk[..1])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "entry content is longer than its size",
        ));
    }

    Ok(())
}

/// Why [`decrypt_from_reader`] could not open an archive.
#[cfg(feature = "std")]
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StreamExtractError {
    #[error(transparent)]
    Extract(#[from] ExtractError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Where an entry's content is, and how it's encrypted. Found by [`decrypt_from_reader`].
#[cfg(feature = "std")]
struct Located {
    path: Vec<u8>,
    data_offset: u64,
    data_size: u64,
    /// The key the content starts with.
    key: u32,
}

/// Reads from an archive of known length, checking that every region is inside it before reading.
#[cfg(feature = "std")]
struct Source<R> {
    reader: R,
    len: u64,
}

#[cfg(feature = "std")]
impl<R: Read + Seek> Source<R> {
    fn new(mut reader: R) -> io::Result<Self> {
        let len = reader.seek(SeekFrom::End(0))?;
        Ok(Self { reader, len })
    }

    fn read_at(&mut self, pos: u64, buffer: &mut [u8]) -> io::Result<()> {
        self.reader.seek(SeekFrom::Start(pos))?;
        self.reader.read_exact(buffer)
    }

    fn bytes_at(&mut self, pos: u64, count: u64) -> Result<Vec<u8>, StreamExtractError> {
        self.check(pos, count)?;
        let count = usize::try_from(count).map_err(|_| ExtractError::Truncated { offset: pos as usize })?;
        let mut buffer = vec![0; count];
        self.read_at(pos, &mut buffer)?;
        Ok(buffer)
    }
}

#[cfg(feature = "std")]
impl<R: Read + Seek> Fields for Source<R> {
    type Error = StreamExtractError;

    fn archive_len(&self) -> u64 {
        self.len
    }

    fn check(&self, pos: u64, count: u64) -> Result<(), StreamExtractError> {
        match pos.checked_add(count) {
            Some(end) if end <= self.len => Ok(()),
            _ => Err(ExtractError::Truncated { offset: pos as usize }.into()),
        }
    }

    fn u32_at(&mut self, pos: u64) -> Result<u32, StreamExtractError> {
        self.check(pos, sizeof!(u32) as u64)?;
        let mut bytes = [0; sizeof!(u32)];
        self.read_at(pos, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }
}

/// Decrypts content as it's read. Reads can stop mid-word, so `phase` tracks the position within it.
#[cfg(feature = "std")]
struct Keystream {
    key: u32,
    /// Bytes of the current word already decrypted.
    phase: usize,
}

#[cfg(feature = "std")]
impl Keystream {
    fn apply(&mut self, mut data: &mut [u8]) {
        if self.phase != 0 {
            let head = data.len().min(sizeof!(u32) - self.phase);
            let (head_bytes, rest) = data.split_at_mut(head);
            for byte in head_bytes {
                *byte ^= self.key.to_le_bytes()[self.phase];
                self.phase += 1;
            }

            if self.phase == sizeof!(u32) {
                self.phase = 0;
                self.key = step_older(self.key);
            }

            if rest.is_empty() {
                return;
            }
            data = rest;
        }

        // Whole words go through the same block code as `decrypt`, the rest byte by byte.
        let whole = data.len() / sizeof!(u32) * sizeof!(u32);
        let (words, tail) = data.split_at_mut(whole);
        if !words.is_empty() {
            self.key = Cipher::xor_data(self.key, words);
        }

        for (index, byte) in tail.iter_mut().enumerate() {
            *byte ^= self.key.to_le_bytes()[index];
        }
        self.phase = tail.len();
    }
}

/// The decrypted content of one entry. Returned by [`StreamArchive::read_entry`].
#[cfg(feature = "std")]
pub struct EntryReader<'a, R> {
    reader: &'a mut R,
    remaining: u64,
    keystream: Keystream,
}

#[cfg(feature = "std")]
impl<R: Read> Read for EntryReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let limit = usize::try_from(self.remaining).map_or(buf.len(), |remaining| remaining.min(buf.len()));
        let buf = &mut buf[..limit];
        if buf.is_empty() {
            return Ok(0);
        }

        let count = self.reader.read(buf)?;
        if count == 0 {
            // The archive ended before the size recorded for this entry, so it changed after it was opened.
            return Err(io::ErrorKind::UnexpectedEof.into());
        }

        self.keystream.apply(&mut buf[..count]);
        self.remaining -= count as u64;
        Ok(count)
    }
}

/// An archive opened by [`decrypt_from_reader`]. Contents are read on demand, in any order.
#[cfg(feature = "std")]
pub struct StreamArchive<R> {
    source: Source<R>,
    entries: Vec<Located>,
}

#[cfg(feature = "std")]
impl<R: Read + Seek> StreamArchive<R> {
    /// Number of entries in the archive.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Path of entry `index`, as stored in the archive. Panics if `index` is out of range.
    #[must_use]
    pub fn path(&self, index: usize) -> &[u8] {
        &self.entries[index].path
    }

    /// Reader for the decrypted content of entry `index`. Panics if `index` is out of range.
    ///
    /// # Errors
    ///
    /// - [`io::Error`] if the source can't seek to the content.
    pub fn read_entry(&mut self, index: usize) -> io::Result<EntryReader<'_, R>> {
        let entry = &self.entries[index];
        let (data_offset, remaining, key) = (entry.data_offset, entry.data_size, entry.key);

        self.source.reader.seek(SeekFrom::Start(data_offset))?;
        Ok(EntryReader {
            reader: &mut self.source.reader,
            remaining,
            keystream: Keystream { key, phase: 0 },
        })
    }
}

/// Opens an archive from a seekable source, like [`decrypt`], without holding its contents in memory. Only entry
/// headers are read here, so [`StreamArchive::read_entry`] only fails with I/O errors.
///
/// # Errors
///
/// - The same [`ExtractError`]s as [`decrypt`], inside [`StreamExtractError::Extract`].
/// - [`StreamExtractError::Io`] if the source fails.
///
/// # Example
/// ```no_run
/// use rpgmad_lib::decrypt_from_reader;
/// use std::{fs::File, io};
///
/// let mut archive = decrypt_from_reader(File::open("C:/Game/Game.rgss3a").unwrap()).unwrap();
///
/// for index in 0..archive.entry_count() {
///     // Paths come from the archive; decode Shift JIS names, then check them with `ArchiveEntry::path_components` before writing in real code.
///     let mut output = File::create(format!("out-{index}.bin")).unwrap();
///     io::copy(&mut archive.read_entry(index).unwrap(), &mut output).unwrap();
/// }
/// ```
#[cfg(feature = "std")]
pub fn decrypt_from_reader<R: Read + Seek>(reader: R) -> Result<StreamArchive<R>, StreamExtractError> {
    let mut source = Source::new(reader)?;

    let mut header = [0; 8];
    source.check(0, header.len() as u64)?;
    source.read_at(0, &mut header)?;

    let magic = [
        header[0], header[1], header[2], header[3], header[4], header[5], header[6],
    ];
    if magic != *ARCHIVE_HEADER {
        return Err(ExtractError::InvalidHeader(magic).into());
    }

    let engine = match header[7] {
        1 => Engine::Older,
        3 => Engine::Vxace,
        other => return Err(ExtractError::InvalidEngine(other).into()),
    };

    let entries = if engine.is_vx_ace() {
        open_vxace(&mut source)?
    } else {
        open_older(&mut source)?
    };

    Ok(StreamArchive { source, entries })
}

/// Walks the XP/VX entries like [`walk_older`], keeping where each entry's content is.
#[cfg(feature = "std")]
fn open_older<R: Read + Seek>(source: &mut Source<R>) -> Result<Vec<Located>, StreamExtractError> {
    let mut headers = Vec::new();
    walk_older(source, |header| headers.push(header))?;

    headers
        .into_iter()
        .map(|header| -> Result<Located, StreamExtractError> {
            let mut path = source.bytes_at(header.path_pos, header.path_size)?;
            let mut cipher = Cipher::new(Engine::Older);
            cipher.update_key(header.path_key);
            cipher.xor_path_older(&mut path);

            Ok(Located {
                path,
                data_offset: header.data_offset,
                data_size: header.data_size,
                key: header.key,
            })
        })
        .collect()
}

/// Reads the VX Ace entry table like [`walk_vxace`], keeping where each entry's content is.
#[cfg(feature = "std")]
fn open_vxace<R: Read + Seek>(source: &mut Source<R>) -> Result<Vec<Located>, StreamExtractError> {
    let mut cipher = Cipher::new(Engine::Vxace);
    cipher.update_key(source.u32_at(8)?);
    cipher.update_key_vxace();

    let mut headers = Vec::new();
    walk_vxace(source, cipher.key, |header| headers.push(header))?;

    headers
        .into_iter()
        .map(|header| -> Result<Located, StreamExtractError> {
            let mut path = source.bytes_at(header.path_pos, header.path_size)?;
            cipher.xor_path_vxace(&mut path);

            Ok(Located {
                path,
                data_offset: header.data_offset,
                data_size: header.data_size,
                key: header.key,
            })
        })
        .collect()
}

// TODO: Move somewhere
#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::{string::ToString, vec::Vec};

    #[cfg(feature = "std")]
    const ENGINES: [Engine; 2] = [Engine::Older, Engine::Vxace];

    /// The byte-at-a-time definition of `Cipher::xor_data`.
    fn xor_data_reference(mut key: u32, data: &mut [u8]) {
        for (index, byte) in data.iter_mut().enumerate() {
            if index != 0 && index % 4 == 0 {
                key = step_older(key);
            }
            *byte ^= key.to_le_bytes()[index % 4];
        }
    }

    #[test]
    fn xor_data_matches_reference_for_every_remainder() {
        for len in 0..200_u8 {
            let original: Vec<u8> = (0..len).map(|byte| byte.wrapping_mul(37).wrapping_add(11)).collect();

            let (mut fast, mut slow) = (original.clone(), original.clone());
            Cipher::xor_data(0xDEAD_CAFE, &mut fast);
            xor_data_reference(0xDEAD_CAFE, &mut slow);
            assert_eq!(fast, slow, "length {len}");

            Cipher::xor_data(0xDEAD_CAFE, &mut fast);
            assert_eq!(fast, original, "length {len} must xor back");
        }
    }

    #[test]
    fn path_components_accept_plain_relative_paths() {
        let entry = ArchiveEntry {
            path: b"Graphics\\Actors/Actor1.png",
            data: b"",
        };
        let components: Vec<_> = entry.path_components().unwrap().collect();
        assert_eq!(components, [&b"Graphics"[..], b"Actors", b"Actor1.png"]);
    }

    #[test]
    fn path_components_split_decoded_shift_jis_names() {
        // In Shift JIS, 表 is `95 5C`: the `5C` is part of the character, not a separator. Decoded, it's plain UTF-8.
        let (picture, _, _) = encoding_rs::SHIFT_JIS.decode(b"Pictures\\\x95\x5C\x8E\x86.png");
        let entry = ArchiveEntry {
            path: picture.as_bytes(),
            data: b"",
        };
        let components: Vec<_> = entry.path_components().unwrap().collect();
        assert_eq!(components, [&b"Pictures"[..], "表紙.png".as_bytes()]);

        // A folder whose name ends in such a character must not look like an empty component.
        let (folder, _, _) = encoding_rs::SHIFT_JIS.decode(b"\x95\x5C\\a.png");
        let entry = ArchiveEntry {
            path: folder.as_bytes(),
            data: b"",
        };
        let components: Vec<_> = entry.path_components().unwrap().collect();
        assert_eq!(components, ["表".as_bytes(), &b"a.png"[..]]);
    }

    #[test]
    fn path_components_reject_escaping_paths() {
        for path in [
            &b""[..],
            b"..\\x",
            b"a\\..\\..\\x",
            b"a/./b",
            b"\\absolute",
            b"/absolute",
            b"trailing\\",
            b"double\\\\separator",
            b"C:\\Windows\\x",
            b"file.txt:stream",
            b"nul\0byte",
        ] {
            assert!(ArchiveEntry { path, data: b"" }.path_components().is_none(), "{path:?}");
        }
    }

    #[test]
    fn engine_from_extension() {
        assert_eq!(Engine::from_extension("rgssad"), Some(Engine::Older));
        assert_eq!(Engine::from_extension("RGSS2A"), Some(Engine::Older));
        assert_eq!(Engine::from_extension("rgss3a"), Some(Engine::Vxace));
        assert_eq!(Engine::from_extension("zip"), None);
    }

    #[test]
    fn archives_over_the_entry_limit_are_rejected() {
        let entry = ArchiveEntry { path: b"", data: b"" };
        let over_limit = || core::iter::repeat(entry).take(MAX_ENTRIES + 1);

        // The encoder refuses before it looks at the buffer, so an empty one is enough.
        assert_eq!(
            encrypt(over_limit(), Engine::Older, &mut []),
            Err(EncryptError::TooManyEntries)
        );
        assert_eq!(
            encrypt(over_limit(), Engine::Vxace, &mut []),
            Err(EncryptError::TooManyEntries)
        );
        assert_eq!(encrypted_buffer_size(over_limit(), Engine::Vxace), usize::MAX);

        // The encoder won't write these, so they're built by hand. An empty XP/VX entry is two `u32`s, each xored with
        // the key, and the key steps after each one.
        let mut older = b"RGSSAD\0\x01".to_vec();
        let mut key = OLDER_DECRYPTION_KEY;
        for _ in 0..2 * (MAX_ENTRIES + 1) {
            older.extend_from_slice(&key.to_le_bytes());
            key = step_older(key);
        }

        // A zero seed gives VX Ace key 3. A record is offset, size, entry key and path length, each xored with it.
        // Its offset must be nonzero, since a zero offset ends the table.
        let mut vxace = b"RGSSAD\0\x03".to_vec();
        vxace.extend_from_slice(&[0; 4]);
        for _ in 0..=MAX_ENTRIES {
            for field in [1, 0, 0, 0] {
                vxace.extend_from_slice(&(field ^ 3u32).to_le_bytes());
            }
        }
        vxace.extend_from_slice(&3u32.to_le_bytes());

        for mut archive in [older, vxace] {
            #[cfg(feature = "std")]
            assert!(matches!(
                decrypt_from_reader(std::io::Cursor::new(&archive)),
                Err(StreamExtractError::Extract(ExtractError::TooManyEntries))
            ));
            assert_eq!(decrypt(&mut archive).err(), Some(ExtractError::TooManyEntries));
        }
    }

    #[cfg(all(feature = "std", target_pointer_width = "64"))]
    #[test]
    fn writer_refuses_oversized_archives_before_writing() {
        // Declares its size, and never opens its content.
        #[derive(Clone, Copy)]
        struct Declared(usize);

        impl EntrySource for Declared {
            fn path(&self) -> &[u8] {
                b"a"
            }

            fn size(&self) -> usize {
                self.0
            }

            fn open(&self) -> std::io::Result<impl std::io::Read> {
                Ok(std::io::empty())
            }
        }

        let mut output = Vec::new();
        let too_large = [Declared(1 << 32)];
        assert!(matches!(
            encrypt_to_writer(too_large, Engine::Older, &mut output),
            Err(StreamEncryptError::Encrypt(EncryptError::TooLarge))
        ));

        let empty = Declared(0);
        let over_limit = core::iter::repeat(&empty).take(MAX_ENTRIES + 1);
        assert!(matches!(
            encrypt_to_writer(over_limit, Engine::Vxace, &mut output),
            Err(StreamEncryptError::Encrypt(EncryptError::TooManyEntries))
        ));

        assert_eq!(output, Vec::<u8>::new());
    }

    #[cfg(feature = "std")]
    struct Memory<'a> {
        path: &'a [u8],
        data: &'a [u8],
    }

    #[cfg(feature = "std")]
    impl EntrySource for Memory<'_> {
        fn path(&self) -> &[u8] {
            self.path
        }

        fn size(&self) -> usize {
            self.data.len()
        }

        fn open(&self) -> std::io::Result<impl std::io::Read> {
            Ok(self.data)
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn streamed_archive_matches_buffered_and_decrypts() {
        // Around the word, the xor block and the chunk boundaries.
        let lengths = [0, 1, 3, 4, 5, 31, 32, 33, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 7];
        let contents: Vec<Vec<u8>> = lengths
            .iter()
            .map(|&length| {
                (0..length)
                    .map(|index: usize| (index.wrapping_mul(31) ^ (index >> 8)) as u8)
                    .collect()
            })
            .collect();
        let paths: Vec<Vec<u8>> = (0..lengths.len())
            .map(|index| format!("Graphics\\Pictures\\File{index}.png").into_bytes())
            .collect();

        let entries: Vec<ArchiveEntry> = paths
            .iter()
            .zip(&contents)
            .map(|(path, data)| ArchiveEntry { path, data })
            .collect();
        let sources: Vec<Memory> = paths
            .iter()
            .zip(&contents)
            .map(|(path, data)| Memory { path, data })
            .collect();
        let expected: Vec<(Vec<u8>, Vec<u8>)> = paths.iter().cloned().zip(contents.iter().cloned()).collect();

        for engine in [Engine::Older, Engine::Vxace] {
            let mut buffered = vec![0; encrypted_buffer_size(&entries, engine)];
            encrypt(&entries, engine, &mut buffered).unwrap();

            let mut streamed = Vec::new();
            encrypt_to_writer(&sources, engine, &mut streamed).unwrap();
            assert!(
                streamed == buffered,
                "{engine}: streamed archive differs from the buffered one"
            );

            let decrypted: Vec<(Vec<u8>, Vec<u8>)> = decrypt(&mut streamed)
                .unwrap()
                .map(|entry| (entry.path.to_vec(), entry.data.to_vec()))
                .collect();
            assert_eq!(decrypted, expected, "{engine}");
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn streamed_decrypt_reads_entries_in_any_order_and_in_small_reads() {
        use std::io::{Cursor, Read};

        let lengths = [0, 1, 3, 4, 5, 31, 32, 33, CHUNK_SIZE + 7];
        let contents: Vec<Vec<u8>> = lengths
            .iter()
            .map(|&length| {
                (0..length)
                    .map(|index: usize| (index.wrapping_mul(131) ^ (index >> 3)) as u8)
                    .collect()
            })
            .collect();
        let paths: Vec<Vec<u8>> = (0..lengths.len())
            .map(|index| format!("Data\\Map{index:03}.rvdata2").into_bytes())
            .collect();
        let entries: Vec<ArchiveEntry> = paths
            .iter()
            .zip(&contents)
            .map(|(path, data)| ArchiveEntry { path, data })
            .collect();

        for engine in [Engine::Older, Engine::Vxace] {
            let archive = encrypt_to_vec(&entries, engine).unwrap();
            let mut streamed = decrypt_from_reader(Cursor::new(&archive)).unwrap();
            assert_eq!(streamed.entry_count(), entries.len(), "{engine}");

            for index in (0..streamed.entry_count()).rev() {
                assert_eq!(streamed.path(index), paths[index].as_slice(), "{engine}");

                // Three bytes per read, so most reads end in the middle of a word.
                let mut reader = streamed.read_entry(index).unwrap();
                let mut content = Vec::new();
                let mut buffer = [0; 3];
                loop {
                    let count = reader.read(&mut buffer).unwrap();
                    if count == 0 {
                        break;
                    }
                    content.extend_from_slice(&buffer[..count]);
                }

                assert!(content == contents[index], "{engine}: entry {index} differs");
            }
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn streamed_decrypt_rejects_truncated_archives() {
        use std::io::Cursor;

        let entries = [
            ArchiveEntry {
                path: b"Data\\Scripts.rvdata2",
                data: &[7; 100],
            },
            ArchiveEntry {
                path: b"Graphics\\a.png",
                data: &[9; 50],
            },
        ];

        for engine in [Engine::Older, Engine::Vxace] {
            let archive = encrypt_to_vec(entries, engine).unwrap();

            // The last byte belongs to the last entry's content, so it can't be read.
            assert!(
                decrypt_from_reader(Cursor::new(&archive[..archive.len() - 1])).is_err(),
                "{engine}"
            );
            assert!(decrypt_from_reader(Cursor::new(&archive[..5])).is_err(), "{engine}");
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn streamed_writer_reports_failures() {
        use std::io::{self, Write};

        // Content of the declared size, or of a different one.
        struct Declared<'a> {
            data: &'a [u8],
            size: usize,
        }

        impl EntrySource for Declared<'_> {
            fn path(&self) -> &[u8] {
                b"Data\\a.rvdata2"
            }

            fn size(&self) -> usize {
                self.size
            }

            fn open(&self) -> io::Result<impl Read> {
                Ok(self.data)
            }
        }

        struct Unopenable;

        impl EntrySource for Unopenable {
            fn path(&self) -> &[u8] {
                b"a"
            }

            fn size(&self) -> usize {
                1
            }

            fn open(&self) -> io::Result<impl Read> {
                Err::<io::Empty, _>(io::ErrorKind::NotFound.into())
            }
        }

        // Accepts `left` bytes, then fails.
        struct Limited {
            left: usize,
        }

        impl Write for Limited {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.left == 0 {
                    return Err(io::Error::other("full"));
                }
                let count = buf.len().min(self.left);
                self.left -= count;
                Ok(count)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        fn io_kind(result: Result<(), StreamEncryptError>) -> Option<io::ErrorKind> {
            match result {
                Err(StreamEncryptError::Io(error)) => Some(error.kind()),
                _ => None,
            }
        }

        let content = [7u8; 10];
        for engine in ENGINES {
            let entry = ArchiveEntry {
                path: b"Data\\a.rvdata2",
                data: &content,
            };
            let archive_len = encrypt_to_vec([entry], engine).unwrap().len();

            // Fails at every byte of the archive.
            for budget in 0..archive_len {
                let source = [Declared {
                    data: &content,
                    size: content.len(),
                }];
                let writer = Limited { left: budget };
                assert_eq!(
                    io_kind(encrypt_to_writer(&source, engine, writer)),
                    Some(io::ErrorKind::Other),
                    "{engine} budget {budget}"
                );
            }

            assert_eq!(
                io_kind(encrypt_to_writer(&[Unopenable], engine, Vec::new())),
                Some(io::ErrorKind::NotFound),
                "{engine}"
            );

            // Content shorter than its size, then longer.
            let short = [Declared {
                data: &content[..4],
                size: content.len(),
            }];
            assert_eq!(
                io_kind(encrypt_to_writer(&short, engine, Vec::new())),
                Some(io::ErrorKind::UnexpectedEof),
                "{engine}"
            );

            let long = [Declared {
                data: &content,
                size: 4,
            }];
            assert_eq!(
                io_kind(encrypt_to_writer(&long, engine, Vec::new())),
                Some(io::ErrorKind::InvalidInput),
                "{engine}"
            );
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn streamed_reader_accepts_one_byte_reads() {
        use std::io::{self, Cursor, Read, Seek, SeekFrom};

        // Hands out at most one byte per read.
        struct OneByte<R>(R);

        impl<R: Read> Read for OneByte<R> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let end = buf.len().min(1);
                self.0.read(&mut buf[..end])
            }
        }

        impl<R: Seek> Seek for OneByte<R> {
            fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
                self.0.seek(from)
            }
        }

        let contents: [&[u8]; 4] = [b"", b"x", b"12345", &[9; 40]];
        let paths: Vec<Vec<u8>> = (0..contents.len())
            .map(|index| format!("Data\\{index}.rvdata2").into_bytes())
            .collect();

        for engine in ENGINES {
            let entries: Vec<ArchiveEntry> = paths
                .iter()
                .zip(contents)
                .map(|(path, data)| ArchiveEntry { path, data })
                .collect();
            let archive = encrypt_to_vec(&entries, engine).unwrap();

            let mut streamed = decrypt_from_reader(OneByte(Cursor::new(&archive))).unwrap();
            for (index, data) in contents.iter().enumerate() {
                let mut content = Vec::new();
                streamed.read_entry(index).unwrap().read_to_end(&mut content).unwrap();
                assert!(content == *data, "{engine}: entry {index}");
            }
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn streamed_content_cut_after_opening_is_an_error() {
        use std::{
            cell::Cell,
            io::{self, Read, Seek, SeekFrom},
            rc::Rc,
        };

        // Reads stop at `visible` bytes, as if the file was cut after it was opened.
        struct Cut {
            data: Vec<u8>,
            pos: usize,
            visible: Rc<Cell<usize>>,
        }

        impl Read for Cut {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let end = self.visible.get().min(self.data.len());
                let count = buf.len().min(end.saturating_sub(self.pos));
                buf[..count].copy_from_slice(&self.data[self.pos..self.pos + count]);
                self.pos += count;
                Ok(count)
            }
        }

        impl Seek for Cut {
            fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
                self.pos = match from {
                    SeekFrom::Start(pos) => usize::try_from(pos).unwrap(),
                    SeekFrom::End(0) => self.data.len(),
                    _ => return Err(io::ErrorKind::Unsupported.into()),
                };
                Ok(self.pos as u64)
            }
        }

        let entries = [
            ArchiveEntry {
                path: b"Data\\a",
                data: &[1; 20],
            },
            ArchiveEntry {
                path: b"Data\\b",
                data: &[2; 20],
            },
        ];

        for engine in ENGINES {
            let archive = encrypt_to_vec(entries, engine).unwrap();
            let visible = Rc::new(Cell::new(usize::MAX));
            let source = Cut {
                data: archive.clone(),
                pos: 0,
                visible: Rc::clone(&visible),
            };
            let mut streamed = decrypt_from_reader(source).unwrap();

            // Cut the last byte, which belongs to the last entry's content.
            visible.set(archive.len() - 1);
            let mut content = Vec::new();
            let error = streamed.read_entry(1).unwrap().read_to_end(&mut content).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{engine}");
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn declared_sizes_past_the_end_are_truncated() {
        // XP/VX archives whose first entry claims the given sizes, with nothing after them.
        let older = |sizes: &[u32]| {
            let mut archive = b"RGSSAD\0\x01".to_vec();
            let mut key = OLDER_DECRYPTION_KEY;
            for size in sizes {
                archive.extend_from_slice(&(*size ^ key).to_le_bytes());
                key = step_older(key);
            }
            archive
        };

        // A path size, and a data size behind an empty path. Neither may be allocated before it's checked.
        for mut archive in [older(&[u32::MAX]), older(&[0, u32::MAX])] {
            assert!(matches!(
                decrypt_from_reader(std::io::Cursor::new(&archive)),
                Err(StreamExtractError::Extract(ExtractError::Truncated { .. }))
            ));
            assert!(matches!(decrypt(&mut archive), Err(ExtractError::Truncated { .. })));
        }
    }

    #[test]
    fn vxace_entry_starting_inside_the_previous_one_is_corrupt() {
        let entries = [
            ArchiveEntry {
                path: b"Graphics\\a.png",
                data: b"0123456789",
            },
            ArchiveEntry {
                path: b"c",
                data: b"xyz",
            },
        ];
        let mut archive = std::vec![0; encrypted_buffer_size(entries, Engine::Vxace)];
        encrypt(entries, Engine::Vxace, &mut archive).unwrap();

        // The second record starts after the first record's 16-byte header and its path.
        let key = u32::from_le_bytes(archive[8..12].try_into().unwrap())
            .wrapping_mul(9)
            .wrapping_add(3);
        let second = 12 + 16 + entries[0].path.len();

        // One byte into the first entry's 10-byte content.
        let first_offset = u32::from_le_bytes(archive[12..16].try_into().unwrap()) ^ key;
        archive[second..second + 4].copy_from_slice(&((first_offset + 1) ^ key).to_le_bytes());

        #[cfg(feature = "std")]
        assert!(matches!(
            decrypt_from_reader(std::io::Cursor::new(&archive)),
            Err(StreamExtractError::Extract(ExtractError::Corrupt { offset })) if offset == second
        ));
        assert_eq!(
            decrypt(&mut archive).err(),
            Some(ExtractError::Corrupt { offset: second })
        );
    }

    #[test]
    fn engine_names() {
        assert_eq!(Engine::Older.to_string(), "XP/VX");
        assert_eq!(Engine::Vxace.to_string(), "VXAce");
    }
}
