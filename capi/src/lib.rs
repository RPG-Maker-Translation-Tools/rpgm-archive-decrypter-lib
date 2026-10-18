#![cfg_attr(not(feature = "std"), no_std)]
#![warn(clippy::all, clippy::pedantic, clippy::nursery)]

use core::{
    ffi::{CStr, c_char},
    mem, slice,
};
use rpgmad_lib::{ArchiveEntry as InnerArchiveEntry, EncryptError, Engine as InnerEngine, Entries, ExtractError};

// No heap types, so no_std needs only a panic handler. Doesn't link `std`, to avoid a duplicate lang item.
#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    extern "C" {
        fn abort() -> !;
    }
    unsafe { abort() }
}

/// Target/source RPG Maker engine of an archive. Passed as a plain `uint32_t`, so out-of-range values are rejected.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum RpgmardEngine {
    /// RPG Maker XP / VX (`.rgssad` / `.rgss2a`).
    Older = 1,
    /// RPG Maker VX Ace (`.rgss3a`).
    Vxace = 3,
}

const fn parse_engine(raw: u32) -> Option<InnerEngine> {
    const OLDER: u32 = RpgmardEngine::Older as u32;
    const VXACE: u32 = RpgmardEngine::Vxace as u32;

    match raw {
        OLDER => Some(InnerEngine::Older),
        VXACE => Some(InnerEngine::Vxace),
        _ => None,
    }
}

/// Returns the `RpgmardEngine` value for a file extension such as `rgss3a` (case-insensitive), or 0 if it isn't one.
///
/// # Safety
///
/// `extension` must be null or valid for reading `extension_len` bytes (null is fine for a length of 0).
#[no_mangle]
pub unsafe extern "C" fn rpgmard_engine_from_extension(extension: *const u8, extension_len: usize) -> u32 {
    // SAFETY: caller guarantees `extension` is valid for `extension_len` reads, see `bytes`.
    let Ok(extension) = core::str::from_utf8(unsafe { bytes(extension, extension_len) }) else {
        return 0;
    };

    InnerEngine::from_extension(extension).map_or(0, |engine| engine as u32)
}

/// Returned by every fallible `rpgmard_*` function. Only `RPGMARD_STATUS_OK` is success.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub enum RpgmardStatus {
    /// Success.
    Ok = 0,
    /// The archive doesn't start with the `RGSSAD` header.
    InvalidHeader = 1,
    /// The archive's engine byte, or the `engine` argument, is neither 1 nor 3.
    InvalidEngine = 2,
    /// A pointer argument that must not be null (`out`, `decrypter`, `data`, `entries`, `out_buffer`) was null.
    NullArgument = 3,
    /// `out_buffer_len` was smaller than the size returned by `rpgmard_encrypted_buffer_size` for the same
    /// `entries`/`engine`.
    BufferTooSmall = 5,
    /// The archive ends before its header or entry table does.
    Truncated = 6,
    /// The archive's entries overlap each other or the entry table.
    Corrupt = 7,
    /// The archive is too large for the format, or there was not enough memory to build it.
    TooLarge = 8,
    /// An error this version of the C API has no code for.
    Unknown = 9,
    /// The archive has more entries than the library accepts.
    TooManyEntries = 10,
}

impl From<ExtractError> for RpgmardStatus {
    fn from(error: ExtractError) -> Self {
        match error {
            ExtractError::InvalidHeader(_) => Self::InvalidHeader,
            ExtractError::InvalidEngine(_) => Self::InvalidEngine,
            ExtractError::Truncated { .. } => Self::Truncated,
            ExtractError::Corrupt { .. } => Self::Corrupt,
            ExtractError::TooManyEntries => Self::TooManyEntries,
            _ => Self::Unknown,
        }
    }
}

impl From<EncryptError> for RpgmardStatus {
    fn from(error: EncryptError) -> Self {
        match error {
            EncryptError::TooLarge => Self::TooLarge,
            EncryptError::BufferTooSmall => Self::BufferTooSmall,
            EncryptError::TooManyEntries => Self::TooManyEntries,
            _ => Self::Unknown,
        }
    }
}

/// Returns a static, NUL-terminated, human-readable description of a `RpgmardStatus` value, or of an unknown value.
#[no_mangle]
pub extern "C" fn rpgmard_status_message(status: u32) -> *const c_char {
    const MESSAGES: [&CStr; 11] = [
        c"Ok.",
        c"Invalid archive file header.",
        c"Invalid game engine, expected 1 for XP/VX or 3 for VX Ace.",
        c"A pointer argument that must not be null was null.",
        c"Unused status code.",
        c"The output buffer is smaller than the size rpgmard_encrypted_buffer_size returns.",
        c"The archive ends unexpectedly.",
        c"The archive's entries overlap each other or the entry table.",
        c"The archive is too large for the format, or there was not enough memory to build it.",
        c"Unknown error.",
        c"The archive has more entries than the library accepts.",
    ];

    MESSAGES
        .get(status as usize)
        .map_or(c"Unknown status.", |message| *message)
        .as_ptr()
}

/// A single archive entry, as passed to/from the FFI boundary. `path`/`data` point to `path_len`/`data_len`
/// bytes respectively.
#[repr(C)]
pub struct RpgmardArchiveEntry {
    pub path: *const u8,
    pub path_len: usize,
    pub data: *const u8,
    pub data_len: usize,
}

/// Returns whether `path` (`path_len` bytes) is safe to join onto an output directory, see
/// `ArchiveEntry::path_components`. Null is fine for a length of 0.
///
/// `path` must be UTF-8: decode Shift JIS names first, since the byte `\` (0x5C) can end a Shift JIS character.
///
/// # Safety
///
/// `path` must be null or valid for reading `path_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn rpgmard_entry_path_is_safe(path: *const u8, path_len: usize) -> bool {
    // SAFETY: caller guarantees `path` is valid for `path_len` reads, see `bytes`.
    let path = unsafe { bytes(path, path_len) };

    InnerArchiveEntry { path, data: &[] }.path_components().is_some()
}

type DecrypterState = Option<Entries<'static>>;

/// Decrypter state. Caller-owned storage, no heap. Init with `rpgmard_decrypter_init`. No free function: the storage
/// just goes out of scope. Contents are private.
#[repr(C)]
pub struct RpgmardDecrypter {
    storage: [u64; 8],
}

const _: () = {
    assert!(mem::size_of::<DecrypterState>() <= mem::size_of::<RpgmardDecrypter>());
    assert!(mem::align_of::<DecrypterState>() <= mem::align_of::<RpgmardDecrypter>());
};

impl RpgmardDecrypter {
    /// # Safety
    /// `this` must point to a `RpgmardDecrypter` that `rpgmard_decrypter_init` initialised, and be unaliased.
    unsafe fn state<'a>(this: *mut Self) -> &'a mut DecrypterState {
        // SAFETY: the storage is large and aligned enough for `DecrypterState`, see the assertion above, and
        // `rpgmard_decrypter_init` wrote a valid one into it.
        unsafe { &mut *this.cast::<DecrypterState>() }
    }
}

/// Initializes a `Decrypter` in place. `out` must point to a `RpgmardDecrypter`.
///
/// Returns `RPGMARD_STATUS_OK` on success, or `RPGMARD_STATUS_NULL_ARGUMENT` if `out` is null.
///
/// # Safety
///
/// `out` must be null or valid for writing a `RpgmardDecrypter`.
#[no_mangle]
pub unsafe extern "C" fn rpgmard_decrypter_init(out: *mut RpgmardDecrypter) -> RpgmardStatus {
    if out.is_null() {
        return RpgmardStatus::NullArgument;
    }

    // SAFETY: caller guarantees `out` is valid for writes, and the storage fits a `DecrypterState`.
    unsafe { out.cast::<DecrypterState>().write(None) };

    RpgmardStatus::Ok
}

/// Validates the archive in `data`, then `rpgmard_decrypter_next_entry` pulls entries one at a time.
///
/// `data` is decrypted in place and must stay alive and unaliased while `decrypter` is in use. Don't start the same
/// buffer twice: the second time it holds plaintext. On error, `rpgmard_decrypter_next_entry` returns `false`. A null
/// `data` returns `RPGMARD_STATUS_NULL_ARGUMENT`.
///
/// # Safety
///
/// `decrypter` must be null or point to a `RpgmardDecrypter` that `rpgmard_decrypter_init` initialised. `data` must point
/// to `data_len` initialized bytes that stay valid and unaliased until `decrypter` is started again or dropped, and
/// `data_len` must be at most `isize::MAX`.
#[no_mangle]
pub unsafe extern "C" fn rpgmard_decrypter_start(
    decrypter: *mut RpgmardDecrypter,
    data: *mut u8,
    data_len: usize,
) -> RpgmardStatus {
    if decrypter.is_null() {
        return RpgmardStatus::NullArgument;
    }

    // SAFETY: caller guarantees `decrypter` points to a live `Decrypter` from `rpgmard_decrypter_init`.
    let state = unsafe { RpgmardDecrypter::state(decrypter) };
    // Drop the previous archive first, so that a failed call can't leave `next_entry` reading its freed buffer.
    *state = None;

    if data.is_null() {
        return RpgmardStatus::NullArgument;
    }

    // SAFETY: caller guarantees `data` points to `data_len` readable and writable, initialized bytes, and
    // that it stays alive and exclusively accessible for as long as `decrypter` is used afterwards.
    let data = unsafe { slice::from_raw_parts_mut(data, data_len) };
    // SAFETY: `Entries`' lifetime stands in for `data`'s, which the caller guarantees per this function's contract.
    let data: &'static mut [u8] = unsafe { mem::transmute(data) };

    match rpgmad_lib::decrypt(data) {
        Ok(entries) => {
            *state = Some(entries);
            RpgmardStatus::Ok
        }
        Err(error) => {
            *state = None;
            error.into()
        }
    }
}

/// Returns how many entries `rpgmard_decrypter_next_entry` will still return, or 0 if `decrypter` is null or has no
/// archive started.
///
/// # Safety
///
/// `decrypter` must be null or point to a `RpgmardDecrypter` that `rpgmard_decrypter_init` initialised.
#[no_mangle]
pub unsafe extern "C" fn rpgmard_decrypter_entries_left(decrypter: *mut RpgmardDecrypter) -> usize {
    if decrypter.is_null() {
        return 0;
    }

    // SAFETY: caller guarantees `decrypter` points to a live `Decrypter` from `rpgmard_decrypter_init`.
    unsafe { RpgmardDecrypter::state(decrypter) }
        .as_ref()
        .map_or(0, ExactSizeIterator::len)
}

/// Pulls the next decrypted entry out of `decrypter` into `*out_entry`.
///
/// Returns `true` and writes the entry, or `false` (leaving `*out_entry` untouched) when exhausted. The entry points
/// into the buffer given to `rpgmard_decrypter_start`.
///
/// # Safety
///
/// `decrypter` must be null or point to a `RpgmardDecrypter` that `rpgmard_decrypter_init` initialised. `out_entry` must be null
/// or valid for writing a `RpgmardArchiveEntry`. The buffer given to `rpgmard_decrypter_start` must still be alive.
#[no_mangle]
pub unsafe extern "C" fn rpgmard_decrypter_next_entry(
    decrypter: *mut RpgmardDecrypter,
    out_entry: *mut RpgmardArchiveEntry,
) -> bool {
    if decrypter.is_null() || out_entry.is_null() {
        return false;
    }

    // SAFETY: caller guarantees `decrypter` points to a live `Decrypter` from `rpgmard_decrypter_init`.
    let Some(entry) = unsafe { RpgmardDecrypter::state(decrypter) }
        .as_mut()
        .and_then(Iterator::next)
    else {
        return false;
    };

    // SAFETY: caller guarantees `out_entry` points to a writable `ArchiveEntry`.
    unsafe {
        out_entry.write(RpgmardArchiveEntry {
            path: entry.path.as_ptr(),
            path_len: entry.path.len(),
            data: entry.data.as_ptr(),
            data_len: entry.data.len(),
        });
    }

    true
}

/// Like `slice::from_raw_parts`, but a length of 0 may come with a null pointer, as C callers pass for empty files.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes for lifetime `'a`, unless `len` is 0.
const unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }

    // SAFETY: `len` is non-zero, so the caller guarantees `ptr` is non-null and valid for `len` bytes.
    unsafe { slice::from_raw_parts(ptr, len) }
}

/// Views `entries` as library entries, referencing the caller's own `path`/`data` buffers (no copying, no allocation).
///
/// # Safety
/// `entries` must point to `entries_len` readable, initialized `RpgmardArchiveEntry` values, each of whose
/// `path`/`data` pointers must be valid for their respective `path_len`/`data_len` for lifetime `'a`. `entries` may be
/// null if `entries_len` is 0.
unsafe fn entry_iter<'a>(
    entries: *const RpgmardArchiveEntry,
    entries_len: usize,
) -> impl Iterator<Item = InnerArchiveEntry<'a>> + Clone {
    // Rust needs a non-null pointer even for an empty slice, so an empty list doesn't touch `entries`.
    let raw_entries: &[RpgmardArchiveEntry] = if entries_len == 0 {
        &[]
    } else {
        // SAFETY: caller guarantees `entries` points to `entries_len` readable, initialized values.
        unsafe { slice::from_raw_parts(entries, entries_len) }
    };

    raw_entries.iter().map(|entry| InnerArchiveEntry {
        // SAFETY: caller guarantees `path`/`data` are valid for `path_len`/`data_len`.
        path: unsafe { bytes(entry.path, entry.path_len) },
        data: unsafe { bytes(entry.data, entry.data_len) },
    })
}

/// Returns the size, in bytes, of the encrypted archive buffer that `rpgmard_encrypt` would produce for
/// `entries`/`engine`. Use this to size the buffer passed to `rpgmard_encrypt`.
///
/// `engine` is an `RpgmardEngine` value.
///
/// Returns 0 if `engine` is invalid, or if `entries` is null and `entries_len` isn't 0. Returns `SIZE_MAX` if the archive
/// can't be written at all (more than 1048576 entries, or 4 GiB or more). Never allocates.
///
/// # Safety
///
/// `entries` must be null or point to `entries_len` initialized `RpgmardArchiveEntry` values, each `path`/`data` valid for
/// its length (null is fine for a length of 0).
#[no_mangle]
pub unsafe extern "C" fn rpgmard_encrypted_buffer_size(
    entries: *const RpgmardArchiveEntry,
    entries_len: usize,
    engine: u32,
) -> usize {
    let Some(engine) = parse_engine(engine) else {
        return 0;
    };

    if entries.is_null() && entries_len != 0 {
        return 0;
    }

    // SAFETY: caller guarantees `entries` upholds `entry_iter`'s safety contract for the duration of this call.
    rpgmad_lib::encrypted_buffer_size(unsafe { entry_iter(entries, entries_len) }, engine)
}

/// Writes an encrypted archive built from `entries` into `out_buffer`. Never allocates.
///
/// `out_buffer_len` must be at least the size returned by `rpgmard_encrypted_buffer_size` for the same
/// `entries`/`engine`, or the call fails with `RPGMARD_STATUS_BUFFER_TOO_SMALL`. If the archive is 4 GiB or more
/// it fails with `RPGMARD_STATUS_TOO_LARGE`, and if it has more than 1048576 entries it fails with
/// `RPGMARD_STATUS_TOO_MANY_ENTRIES`. In both cases `out_buffer` is left untouched. A null `out_buffer` returns
/// `RPGMARD_STATUS_NULL_ARGUMENT`.
///
/// # Safety
///
/// Same as `rpgmard_encrypted_buffer_size`, plus `out_buffer` must be valid for writing `out_buffer_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn rpgmard_encrypt(
    entries: *const RpgmardArchiveEntry,
    entries_len: usize,
    engine: u32,
    out_buffer: *mut u8,
    out_buffer_len: usize,
) -> RpgmardStatus {
    if (entries.is_null() && entries_len != 0) || out_buffer.is_null() {
        return RpgmardStatus::NullArgument;
    }

    let Some(engine) = parse_engine(engine) else {
        return RpgmardStatus::InvalidEngine;
    };

    // SAFETY: caller guarantees `out_buffer` points to `out_buffer_len` writable bytes.
    let out_buffer = unsafe { slice::from_raw_parts_mut(out_buffer, out_buffer_len) };

    // SAFETY: caller guarantees `entries` upholds `entry_iter`'s safety contract for the duration of this call.
    match rpgmad_lib::encrypt(unsafe { entry_iter(entries, entries_len) }, engine, out_buffer) {
        Ok(()) => RpgmardStatus::Ok,
        Err(error) => error.into(),
    }
}

#[cfg(all(test, feature = "std"))]
#[allow(clippy::pedantic, clippy::nursery, clippy::type_complexity)]
mod tests {
    use super::*;
    use core::ptr;

    const OLDER: u32 = RpgmardEngine::Older as u32;
    const VXACE: u32 = RpgmardEngine::Vxace as u32;

    fn entry(path: &'static [u8], data: &'static [u8]) -> RpgmardArchiveEntry {
        RpgmardArchiveEntry {
            path: path.as_ptr(),
            path_len: path.len(),
            data: data.as_ptr(),
            data_len: data.len(),
        }
    }

    fn encrypt(entries: &[RpgmardArchiveEntry], engine: u32) -> Result<Vec<u8>, RpgmardStatus> {
        let size = unsafe { rpgmard_encrypted_buffer_size(entries.as_ptr(), entries.len(), engine) };
        let mut buffer = vec![0xAA; size];
        let status = unsafe {
            rpgmard_encrypt(
                entries.as_ptr(),
                entries.len(),
                engine,
                buffer.as_mut_ptr(),
                buffer.len(),
            )
        };

        if status == RpgmardStatus::Ok {
            Ok(buffer)
        } else {
            Err(status)
        }
    }

    /// Returns every `(path, data)` of `archive`, or the status `rpgmard_decrypter_start` failed with.
    fn decrypt(archive: &mut [u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, RpgmardStatus> {
        let mut decrypter = mem::MaybeUninit::<RpgmardDecrypter>::uninit();
        let decrypter = decrypter.as_mut_ptr();

        unsafe {
            assert!(rpgmard_decrypter_init(decrypter) == RpgmardStatus::Ok);

            let status = rpgmard_decrypter_start(decrypter, archive.as_mut_ptr(), archive.len());
            if status != RpgmardStatus::Ok {
                assert!(!rpgmard_decrypter_next_entry(decrypter, &mut entry(b"", b"")));
                assert_eq!(rpgmard_decrypter_entries_left(decrypter), 0);
                return Err(status);
            }

            let mut found = Vec::new();
            let mut out = entry(b"", b"");
            while rpgmard_decrypter_next_entry(decrypter, &mut out) {
                found.push((
                    bytes(out.path, out.path_len).to_vec(),
                    bytes(out.data, out.data_len).to_vec(),
                ));
            }
            Ok(found)
        }
    }

    #[test]
    fn round_trip_with_null_empty_data() {
        for engine in [OLDER, VXACE] {
            let mut entries = [entry(b"Graphics\\a.png", b"0123456789"), entry(b"empty", b"")];
            entries[1].data = ptr::null();

            let mut archive = encrypt(&entries, engine).unwrap();

            assert_eq!(
                decrypt(&mut archive).unwrap(),
                [
                    (b"Graphics\\a.png".to_vec(), b"0123456789".to_vec()),
                    (b"empty".to_vec(), vec![])
                ]
            );
        }
    }

    #[test]
    fn decrypts_real_archives() {
        for archive in [
            &include_bytes!("../../tests/Game.rgss3a")[..],
            &include_bytes!("../../tests/Game.rgss2a")[..],
        ] {
            let mut archive = archive.to_vec();
            let found = decrypt(&mut archive).unwrap();
            assert!(!found.is_empty());
            assert!(found.iter().all(|(path, _)| path.contains(&b'\\')));
        }
    }

    #[test]
    fn entries_left_counts_down() {
        let entries = [entry(b"a", b"1"), entry(b"b", b"2"), entry(b"c", b"3")];
        let mut archive = encrypt(&entries, VXACE).unwrap();

        let mut decrypter = mem::MaybeUninit::<RpgmardDecrypter>::uninit();
        let decrypter = decrypter.as_mut_ptr();
        unsafe {
            rpgmard_decrypter_init(decrypter);
            assert_eq!(rpgmard_decrypter_entries_left(decrypter), 0);
            rpgmard_decrypter_start(decrypter, archive.as_mut_ptr(), archive.len());

            let mut out = entry(b"", b"");
            for left in [3, 2, 1, 0] {
                assert_eq!(rpgmard_decrypter_entries_left(decrypter), left);
                assert_eq!(rpgmard_decrypter_next_entry(decrypter, &mut out), left != 0);
            }
        }
    }

    #[test]
    fn invalid_archives_report_statuses() {
        assert_eq!(decrypt(&mut []).err(), Some(RpgmardStatus::Truncated));
        assert_eq!(decrypt(&mut [0; 8]).err(), Some(RpgmardStatus::InvalidHeader));
        assert_eq!(
            decrypt(&mut b"RGSSAD\0\x02".to_vec()).err(),
            Some(RpgmardStatus::InvalidEngine)
        );
        assert_eq!(
            decrypt(&mut b"RGSSAD\0\x01\x01".to_vec()).err(),
            Some(RpgmardStatus::Truncated)
        );

        let mut archive = encrypt(&[entry(b"a", b"hello")], VXACE).unwrap();
        archive.truncate(archive.len() - 1);
        assert_eq!(decrypt(&mut archive).err(), Some(RpgmardStatus::Truncated));
    }

    #[test]
    fn null_arguments() {
        let mut byte = 0u8;
        let mut out = entry(b"", b"");
        let entries = [entry(b"a", b"b")];

        unsafe {
            assert!(rpgmard_decrypter_init(ptr::null_mut()) == RpgmardStatus::NullArgument);
            assert!(rpgmard_decrypter_start(ptr::null_mut(), &mut byte, 1) == RpgmardStatus::NullArgument);
            assert!(!rpgmard_decrypter_next_entry(ptr::null_mut(), &mut out));
            assert_eq!(rpgmard_decrypter_entries_left(ptr::null_mut()), 0);
            assert_eq!(rpgmard_encrypted_buffer_size(ptr::null(), 1, VXACE), 0);
            assert!(rpgmard_encrypt(ptr::null(), 1, VXACE, &mut byte, 1) == RpgmardStatus::NullArgument);
            assert!(rpgmard_encrypt(entries.as_ptr(), 1, VXACE, ptr::null_mut(), 0) == RpgmardStatus::NullArgument);
        }
    }

    #[test]
    fn restart_replaces_the_archive() {
        let mut first = encrypt(&[entry(b"a", b"1"), entry(b"b", b"2")], VXACE).unwrap();
        let mut second = encrypt(&[entry(b"c", b"3")], OLDER).unwrap();

        let mut decrypter = mem::MaybeUninit::<RpgmardDecrypter>::uninit();
        let decrypter = decrypter.as_mut_ptr();
        unsafe {
            assert!(rpgmard_decrypter_init(decrypter) == RpgmardStatus::Ok);
            assert!(rpgmard_decrypter_start(decrypter, first.as_mut_ptr(), first.len()) == RpgmardStatus::Ok);
            assert_eq!(rpgmard_decrypter_entries_left(decrypter), 2);

            assert!(rpgmard_decrypter_start(decrypter, second.as_mut_ptr(), second.len()) == RpgmardStatus::Ok);
            assert_eq!(rpgmard_decrypter_entries_left(decrypter), 1);

            // A null `out_entry` is refused without taking an entry.
            assert!(!rpgmard_decrypter_next_entry(decrypter, ptr::null_mut()));
            assert_eq!(rpgmard_decrypter_entries_left(decrypter), 1);

            let mut out = entry(b"", b"");
            assert!(rpgmard_decrypter_next_entry(decrypter, &mut out));
            assert_eq!(bytes(out.path, out.path_len), b"c");
            assert_eq!(bytes(out.data, out.data_len), b"3");
            assert!(!rpgmard_decrypter_next_entry(decrypter, &mut out));
        }
    }

    #[test]
    fn vxace_output_has_no_unwritten_bytes() {
        // The buffer is pre-filled with 0xAA, so a byte `encrypt` skipped would stay 0xAA.
        let archive = encrypt(&[entry(b"a", b"hello")], VXACE).unwrap();
        assert_eq!(archive.len(), 12 + 16 + 1 + 16 + 5);
        assert!(!archive[12..].windows(12).any(|window| window == [0xAA; 12]));
    }

    #[test]
    fn rejects_invalid_arguments() {
        let entries = [entry(b"a", b"b")];
        assert!(encrypt(&entries, 2).err() == Some(RpgmardStatus::InvalidEngine));
        assert_eq!(unsafe { rpgmard_encrypted_buffer_size(entries.as_ptr(), 1, 2) }, 0);

        let mut buffer = [0u8; 1];
        let status = unsafe { rpgmard_encrypt(entries.as_ptr(), 1, VXACE, buffer.as_mut_ptr(), 1) };
        assert!(status == RpgmardStatus::BufferTooSmall);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn too_large_archives_are_reported_not_written() {
        // Zeroed memory is only committed when touched, so five of these cost nothing.
        let big = vec![0u8; 1 << 30];
        let big_entry = RpgmardArchiveEntry {
            path: b"a".as_ptr(),
            path_len: 1,
            data: big.as_ptr(),
            data_len: big.len(),
        };
        let entries = [(); 5].map(|()| RpgmardArchiveEntry { ..big_entry });

        let mut buffer = [0xAAu8; 16];
        let status = unsafe { rpgmard_encrypt(entries.as_ptr(), 5, VXACE, buffer.as_mut_ptr(), buffer.len()) };

        assert!(status == RpgmardStatus::TooLarge);
        assert_eq!(buffer, [0xAA; 16]);
    }

    #[test]
    fn failed_start_with_null_data_drops_the_previous_archive() {
        let mut archive = encrypt(&[entry(b"a", b"b")], VXACE).unwrap();

        let mut decrypter = mem::MaybeUninit::<RpgmardDecrypter>::uninit();
        let decrypter = decrypter.as_mut_ptr();
        unsafe {
            assert!(rpgmard_decrypter_init(decrypter) == RpgmardStatus::Ok);
            assert!(rpgmard_decrypter_start(decrypter, archive.as_mut_ptr(), archive.len()) == RpgmardStatus::Ok);
            assert!(rpgmard_decrypter_start(decrypter, ptr::null_mut(), 0) == RpgmardStatus::NullArgument);
            assert_eq!(rpgmard_decrypter_entries_left(decrypter), 0);
            assert!(!rpgmard_decrypter_next_entry(decrypter, &mut entry(b"", b"")));
        }
    }

    #[test]
    fn empty_archive_with_null_entry_list() {
        for engine in [OLDER, VXACE] {
            let size = unsafe { rpgmard_encrypted_buffer_size(ptr::null(), 0, engine) };
            let mut archive = vec![0xAA; size];

            let status = unsafe { rpgmard_encrypt(ptr::null(), 0, engine, archive.as_mut_ptr(), archive.len()) };
            assert!(status == RpgmardStatus::Ok);
            assert!(decrypt(&mut archive).unwrap().is_empty());
        }
    }

    #[test]
    fn engine_extensions_and_path_safety() {
        let engine = |ext: &str| unsafe { rpgmard_engine_from_extension(ext.as_ptr(), ext.len()) };
        assert_eq!(engine("RGSSAD"), OLDER);
        assert_eq!(engine("rgss2a"), OLDER);
        assert_eq!(engine("rgss3a"), VXACE);
        assert_eq!(engine("zip"), 0);
        assert_eq!(unsafe { rpgmard_engine_from_extension([0xFF].as_ptr(), 1) }, 0);

        let safe = |path: &[u8]| unsafe { rpgmard_entry_path_is_safe(path.as_ptr(), path.len()) };
        assert!(safe(b"Graphics\\a.png"));
        assert!(!safe(b"../escape.png"));
    }

    #[test]
    fn status_messages() {
        for status in 0..=10 {
            let message = unsafe { CStr::from_ptr(rpgmard_status_message(status)) };
            assert!(!message.to_bytes().is_empty());
        }
    }
}

#[cfg(test)]
mod error_mapping_tests {
    use super::*;

    #[test]
    fn archive_errors_map_to_their_statuses() {
        assert_eq!(
            RpgmardStatus::from(ExtractError::Corrupt { offset: 0 }),
            RpgmardStatus::Corrupt
        );
        assert_eq!(
            RpgmardStatus::from(ExtractError::TooManyEntries),
            RpgmardStatus::TooManyEntries
        );
        assert_eq!(
            RpgmardStatus::from(EncryptError::TooManyEntries),
            RpgmardStatus::TooManyEntries
        );
        assert_eq!(RpgmardStatus::from(EncryptError::TooLarge), RpgmardStatus::TooLarge);
    }
}
