# rpgm-archive-decrypter-lib

**BLAZINGLY** 🔥 fast and tiny library for decrypting and encrypting RPG Maker XP/VX/VXAce `.rgssad`/`.rgss2a`/`.rgss3a` archives.

A Rust rewrite of uuksu's [RPGMakerDecrypter](https://github.com/uuksu/RPGMakerDecrypter) that also implements encryption and supports `no_std`.

Written in Rust 🦀🦀🦀: tiny, clean and performant.

Used in my [rpgm-archive-decrypter](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter) CLI tool and [RPGMTranslate](https://github.com/RPG-Maker-Translation-Tools/rpgmtranslate-qt).

Ports:

- [C API](./capi) - C bindings, installable via `cargo-c`.
- [WASM](./wasm) - WebAssembly bindings.

## Installation

```bash
cargo add rpgmad-lib
cargo add encoding_rs # used by the decrypt example
```

For `no_std`, see [Features](#features).

## Usage

### Decrypt

```rust no_run
use rpgmad_lib::{decrypt_alloc, ArchiveEntry};
use std::{fs::{self, OpenOptions}, io::{self, BufReader}, path::Path};

let mut archive = BufReader::new(fs::File::open("C:/Game/Game.rgss3a").unwrap());
// Choose the archive's encoding. Use SHIFT_JIS for archives that store Japanese names in Shift JIS.
let encoding = encoding_rs::UTF_8;
// Run from a directory that only you can write to. Refuse to reuse an existing extraction directory.
let output_dir = Path::new("extracted");
fs::create_dir(output_dir).unwrap();
let output_dir = output_dir.canonicalize().unwrap();

decrypt_alloc(&mut archive, |name, _size, contents| -> io::Result<()> {
    let Some(path) = encoding.decode_without_bom_handling_and_without_replacement(name) else {
        eprintln!("Skipping entry: name does not match the selected encoding");
        return Ok(());
    };
    let utf8_entry = ArchiveEntry { path: path.as_bytes(), data: &[] };
    let Some(components) = utf8_entry.path_components() else {
        eprintln!("Skipping entry: invalid archive path");
        return Ok(());
    };

    let mut output_path = output_dir.to_path_buf();
    for part in components {
        output_path.push(std::str::from_utf8(part).unwrap());
    }
    let result = fs::create_dir_all(output_path.parent().unwrap())
        .and_then(|()| OpenOptions::new().write(true).create_new(true).open(&output_path))
        .and_then(|mut file| io::copy(contents, &mut file));
    if let Err(error) = result {
        if error.kind() == io::ErrorKind::AlreadyExists {
            eprintln!("Skipping {}: {error}", output_path.display());
        } else {
            return Err(error);
        }
    }
    Ok(())
}).unwrap();
```

`path_components` rejects names Windows can't store, on every platform, including device names such as `NUL`. The
example also skips undecodable names and existing destination files. Other I/O errors stop extraction and can leave
partial output. Extraction into an existing directory also requires handling filesystem links. Decode names before
splitting because a Shift JIS character can contain the same byte as a backslash.

### Encrypt

```rust no_run
use rpgmad_lib::{encrypt, io, Engine, EntrySource};
use std::fs::File;

struct Tile { size: usize }
impl EntrySource for Tile {
    fn path(&self) -> &[u8] { b"Graphics\\Tilesets\\Tileset1.png" }
    fn size(&self) -> usize { self.size }
    fn open(&self) -> io::Result<impl io::Read> { File::open("Graphics/Tilesets/Tileset1.png") }
}

let size = std::fs::metadata("Graphics/Tilesets/Tileset1.png").unwrap().len();
let entries = [Tile { size: usize::try_from(size).unwrap() }];
let mut archive = File::create_new("./Game.rgss3a").unwrap();
encrypt(&entries, Engine::Vxace, &mut archive).unwrap();
```

For core-only decryption, call `decrypt(&mut reader, &mut paths, &mut records, visitor)`.
XP/VX needs enough bytes for the longest path and an empty record slice. VX Ace needs enough
bytes for all paths together and one `Record::default()` per entry. The visitor can read as
much of each payload as it needs. The decoder skips the rest when the visitor succeeds.
A malformed later entry can be reported after earlier entries have been delivered.

### Streaming (`no_std` / fixed workspace)

```rust no_run
use rpgmad_lib::{decrypt, Record};
use std::{fs::File, io};

let mut archive = File::open("C:/Game/Game.rgss3a").unwrap();
let mut paths = [0u8; 64 * 1024];
let mut records = [Record::default(); 4096];

decrypt(&mut archive, &mut paths, &mut records, |name, size, contents| -> io::Result<()> {
    println!("{} ({size} bytes)", String::from_utf8_lossy(name));
    io::copy(contents, &mut io::sink())?;
    Ok(())
}).unwrap();
```

For an archive already in memory, `decrypt_in_place` validates the entire buffer before
returning its zero-copy iterator. Use `encrypt_to_slice` for a preallocated output buffer or
`encrypt_to_vec` for an owned archive.

`Engine::from_extension` maps `rgssad`, `rgss2a` and `rgss3a` to an engine, so you don't have to hard-code it.

`DecodeError` distinguishes archive, I/O, workspace, and visitor errors. `EncodeError` distinguishes format and I/O failures. A write failure can leave partial output.

## API

The full API reference is on [docs.rs](https://docs.rs/rpgmad-lib). The [C API](./capi/README.md) and [WASM](./wasm/README.md) pages list their own functions.

## Features

- `default` - enables `std`. Disable default features for `no_std`.
- `alloc` - enables `decrypt_alloc` and `encrypt_to_vec`. Implied by `std`.
- `serde` - enables serde serialization/deserialization for the error types.

## Support

[Me](https://github.com/savannstm), the maintainer of this project, is a poor college student from Eastern Europe.

If you could, please consider supporting us through:

- [Boosty](https://boosty.to/mcdeimos) (has lower fees)
- [Ko-fi](https://ko-fi.com/savannstm)

Even if you don't, we will still continue working on the project anyways.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
