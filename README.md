# rpgm-archive-decrypter-lib

**BLAZINGLY** 🔥 fast and tiny library for decrypting and encrypting RPG Maker XP/VX/VXAce `.rgssad`/`.rgss2a`/`.rgss3a` archives.

A Rust rewrite of uuksu's [RPGMakerDecrypter](https://github.com/uuksu/RPGMakerDecrypter) that also implements encryption and supports `no_std`.

Written in Rust 🦀🦀🦀: tiny, clean and performant.

Used in my [rpgm-archive-decrypter](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter) CLI tool and [RPGMTranslate](https://github.com/RPG-Maker-Translation-Tools/rpgmtranslate-qt).

Ports:

- [WASM](./wasm) - WebAssembly bindings.
- [C API](./capi) - C bindings, installable via `cargo-c`.

## Example

### Decrypt

```rust no_run
use rpgmad_lib::{decrypt, ArchiveEntry};
use std::{path::PathBuf, fs::{read, write, create_dir_all}};

let mut archive_content: Vec<u8> = read("C:/Game/Game.rgss3a").unwrap();

for entry in decrypt(&mut archive_content).unwrap() {
    // Japanese archives store paths in Shift JIS. Decode them before splitting: the byte `\` (0x5C) can end a
    // Shift JIS character, so splitting the raw bytes cuts some names in the wrong place.
    let path = encoding_rs::SHIFT_JIS.decode(entry.path).0;
    let utf8_entry = ArchiveEntry { path: path.as_bytes(), data: entry.data };

    // Entry paths come from the archive, so this skips the ones that could leave the output directory.
    let Some(components) = utf8_entry.path_components() else { continue };

    let mut output_path = PathBuf::from("C:/Game");
    output_path.extend(components.map(|part| String::from_utf8_lossy(part).into_owned()));

    if let Some(parent) = output_path.parent() {
        create_dir_all(parent).unwrap();
    }

    write(output_path, entry.data).unwrap();
}
```

### Encrypt

```rust no_run
use rpgmad_lib::{encrypt_to_vec, ArchiveEntry, Engine};
use std::fs::{read, write};

let data = read("Graphics/Tilesets/Tileset1.png").unwrap();
let archive_entries = [ArchiveEntry {
    // RPG Maker stores paths with `\` as the separator.
    path: b"Graphics\\Tilesets\\Tileset1.png",
    data: &data
}];

let archive = encrypt_to_vec(&archive_entries, Engine::Vxace).unwrap();
write("./Game.rgss3a", archive).unwrap();
```

Without `alloc`, use `encrypted_buffer_size` and `encrypt` with a buffer you provide.

`Engine::from_extension` maps `rgssad`, `rgss2a` and `rgss3a` to an engine, so you don't have to hard-code it.

`decrypt` returns an `ExtractError` for a malformed archive. The `encrypt` functions return an `EncryptError` for an archive that can't be written, such as one with more than 1,048,576 entries. `encrypt_to_writer` returns a `StreamEncryptError`, which wraps it and adds I/O errors.

### Streaming

`decrypt_from_reader` opens an archive from any seekable source and reads each entry on demand, so the whole archive never has to fit in memory. `encrypt_to_writer` does the reverse: it writes an archive from `EntrySource`s and reads each file's content only while it's being written.

```rust no_run
use rpgmad_lib::decrypt_from_reader;
use std::{fs::File, io};

let mut archive = decrypt_from_reader(File::open("C:/Game/Game.rgss3a").unwrap()).unwrap();

for index in 0..archive.entry_count() {
    // Paths come from the archive, so decode Shift JIS names, then check them with `ArchiveEntry::path_components` before writing in real code.
    let mut output = File::create(format!("out-{index}.bin")).unwrap();
    io::copy(&mut archive.read_entry(index).unwrap(), &mut output).unwrap();
}
```

## Features

- `default` - enables `std`. Disable default features for `no_std`.
- `alloc` - enables `encrypt_to_vec`. Implied by `std`.
- `serde` - enables serde serialization/deserialization for the error types.

## Support

[Me](https://github.com/savannstm), the maintainer of this project, is a poor college student from Eastern Europe.

If you could, please consider supporting us through:

- [Boosty](https://boosty.to/mcdeimos) (has lower fees)
- [Ko-fi](https://ko-fi.com/savannstm)

Even if you don't, we will still continue working on the project anyways.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
