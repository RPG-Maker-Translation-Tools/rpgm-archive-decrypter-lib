use super::{RpgmardStatus, bytes, parse_engine};
use core::{ffi::c_void, mem, slice};
use rpgmad_lib::{
    DecodeError, EncodeError, EntrySource, Record,
    io::{self},
};

/// Return the number of bytes transferred, zero for EOF, or `SIZE_MAX` on failure.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RpgmardReader {
    pub context: *mut c_void,
    pub read: Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> usize>,
}

/// Return the number of bytes accepted, or `SIZE_MAX` on failure.
#[repr(C)]
pub struct RpgmardWriter {
    pub context: *mut c_void,
    pub write: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> usize>,
}

/// A path and a payload reader initially positioned at the first byte.
#[repr(C)]
pub struct RpgmardStreamEntry {
    pub path: *const u8,
    pub path_len: usize,
    pub size: u32,
    pub reader: RpgmardReader,
}

/// Zero-initialize one workspace slot per VX Ace entry.
#[repr(C)]
pub struct RpgmardRecord {
    pub reserved: [u32; 4],
}
const _: () = assert!(
    mem::size_of::<Record>() == mem::size_of::<RpgmardRecord>()
        && mem::align_of::<Record>() == mem::align_of::<RpgmardRecord>()
);

// Keep the Rust I/O impls private: constructing a public C descriptor does not establish its pointer invariants.
struct Reader(RpgmardReader);
impl io::Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.0.read.ok_or(io::ErrorKind::InvalidData)?;
        // SAFETY: the exported function's caller guarantees the callback and context remain valid.
        let n = unsafe { read(self.0.context, buf.as_mut_ptr(), buf.len()) };
        if n > buf.len() {
            return Err(io::ErrorKind::Other.into());
        }
        Ok(n)
    }
}
struct Writer(RpgmardWriter);
impl io::Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let write = self.0.write.ok_or(io::ErrorKind::InvalidData)?;
        // SAFETY: the callback borrows the initialized buffer only for this call.
        let n = unsafe { write(self.0.context, buf.as_ptr(), buf.len()) };
        if n > buf.len() {
            return Err(io::ErrorKind::Other.into());
        }
        Ok(n)
    }
}

struct Source<'a>(&'a RpgmardStreamEntry);
impl EntrySource for Source<'_> {
    fn path(&self) -> &[u8] {
        // SAFETY: the caller keeps the entry's path readable throughout encryption.
        unsafe { bytes(self.0.path, self.0.path_len) }
    }
    fn size(&self) -> usize {
        self.0.size as usize
    }
    fn open(&self) -> io::Result<impl io::Read> {
        Ok(Reader(self.0.reader))
    }
}

/// Encrypts to a forward-only writer. Each payload reader is consumed once.
/// # Safety
/// The entries and paths must be initialized, immutable and readable for their specified lengths until return.
/// A zero-length array or path may be null. Callbacks must be valid with their contexts, return at most the
/// offered length or `SIZE_MAX`, and must not retain buffer pointers, unwind or longjmp through Rust.
#[no_mangle]
pub unsafe extern "C" fn rpgmard_encrypt_stream(
    entries: *const RpgmardStreamEntry,
    count: usize,
    engine: u32,
    writer: RpgmardWriter,
) -> RpgmardStatus {
    let Some(engine) = parse_engine(engine) else {
        return RpgmardStatus::InvalidEngine;
    };
    if writer.write.is_none() || (entries.is_null() && count != 0) {
        return RpgmardStatus::NullArgument;
    }
    let entries = if count == 0 {
        &[]
    } else {
        // SAFETY: non-null and readable for count entries by the caller's contract.
        unsafe { slice::from_raw_parts(entries, count) }
    };
    if entries
        .iter()
        .any(|e| (e.path_len != 0 && e.path.is_null()) || e.reader.read.is_none())
    {
        return RpgmardStatus::NullArgument;
    }
    match rpgmad_lib::encrypt(entries.iter().map(Source), engine, &mut Writer(writer)) {
        Ok(()) => RpgmardStatus::Ok,
        Err(EncodeError::Archive(err)) => err.into(),
        Err(EncodeError::Io(_)) => RpgmardStatus::IoError,
    }
}

unsafe extern "C" fn read_payload<R: io::Read>(context: *mut c_void, buf: *mut u8, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    if buf.is_null() || len > isize::MAX as usize {
        return usize::MAX;
    }
    let mut scratch = [0; 8192];
    let limit = len.min(scratch.len());
    // SAFETY: the visitor uses the live reader exclusively. The C output may be uninitialized;
    // copy only the initialized prefix returned by Read and leave the rest of the buffer untouched.
    unsafe {
        (&mut *context.cast::<R>())
            .read(&mut scratch[..limit])
            .ok()
            .filter(|&n| n <= limit)
            .map_or(usize::MAX, |n| {
                core::ptr::copy_nonoverlapping(scratch.as_ptr(), buf, n);
                n
            })
    }
}

fn borrowed_reader<R: io::Read>(reader: &mut R) -> RpgmardReader {
    RpgmardReader {
        context: core::ptr::from_mut(reader).cast(),
        read: Some(read_payload::<R>),
    }
}

/// Decrypts from a forward-only reader. The visitor returns true on success. Unread payload is skipped.
/// # Safety
/// Provide exclusive, initialized path bytes and zero-initialized record slots, disjoint from all callback state
/// and buffers. Zero-length workspaces may be null. Callbacks and contexts must remain valid until return.
/// Use the supplied path and payload reader only during the visit. Calls to the payload reader must be synchronous,
/// exclusive, with its original context and a disjoint writable output buffer. No callback may unwind or longjmp.
#[no_mangle]
pub unsafe extern "C" fn rpgmard_decrypt_stream(
    reader: RpgmardReader,
    paths: *mut u8,
    path_capacity: usize,
    records: *mut RpgmardRecord,
    record_capacity: usize,
    context: *mut c_void,
    visit: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, u32, RpgmardReader) -> bool>,
) -> RpgmardStatus {
    let Some(visit) = visit else {
        return RpgmardStatus::NullArgument;
    };
    if reader.read.is_none() || (path_capacity != 0 && paths.is_null()) || (record_capacity != 0 && records.is_null()) {
        return RpgmardStatus::NullArgument;
    }
    // SAFETY: caller provides initialized exclusive workspaces; Record is repr(C) with four u32 fields.
    let paths = if path_capacity == 0 {
        &mut []
    } else {
        unsafe { slice::from_raw_parts_mut(paths, path_capacity) }
    };
    let records = if record_capacity == 0 {
        &mut []
    } else {
        unsafe { slice::from_raw_parts_mut(records.cast::<Record>(), record_capacity) }
    };
    match rpgmad_lib::decrypt(&mut Reader(reader), paths, records, |name, size, payload| {
        // SAFETY: the visitor's borrows expire before the closure returns.
        unsafe { visit(context, name.as_ptr(), name.len(), size, borrowed_reader(payload)) }
            .then_some(())
            .ok_or(())
    }) {
        Ok(()) => RpgmardStatus::Ok,
        Err(DecodeError::Archive(err)) => err.into(),
        Err(DecodeError::Io(_) | DecodeError::Visitor(())) => RpgmardStatus::IoError,
        Err(DecodeError::WorkspaceTooSmall) => RpgmardStatus::WorkspaceTooSmall,
    }
}
