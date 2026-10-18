# rpgmard-capi

C bindings for `rpgmad-lib`.

## Install

```bash
cargo install cargo-c
cargo cinstall -p rpgmard-capi --release --prefix=/usr/local
```

Installs `librpgmard` (shared and static), `rpgmard/rpgmard.h` and a `pkg-config` file. The header documents every function.

## Usage

The library never allocates. Fallible functions return an `RpgmardStatus` (`RPGMARD_STATUS_OK` on success).

Decrypting: init a `RpgmardDecrypter` (a plain stack struct), `start` it on the archive data, then pull entries one at a time. Entry paths and data point into the archive buffer.

```c
#include <stdio.h>
#include <stdlib.h>
#include <rpgmard/rpgmard.h>

RpgmardDecrypter decrypter;
rpgmard_decrypter_init(&decrypter);

RpgmardStatus status = rpgmard_decrypter_start(&decrypter, archive_data, archive_data_len);
if (status != RPGMARD_STATUS_OK) {
    fprintf(stderr, "%s\n", rpgmard_status_message(status));
}

RpgmardArchiveEntry entry;
while (rpgmard_decrypter_next_entry(&decrypter, &entry)) {
    // entry.path / entry.data point into archive_data
}
```

`rpgmard_decrypter_start` decrypts `archive_data` in place, so don't start the same buffer again. `rpgmard_decrypter_entries_left` returns how many entries remain.

RPG Maker stores paths with a backslash as the separator, and they are untrusted: reject `..`, absolute paths and drive letters before joining them onto a directory.

`engine` arguments are plain `uint32_t` values (`RPGMARD_ENGINE_OLDER` or `RPGMARD_ENGINE_VXACE`); anything else returns `RPGMARD_STATUS_INVALID_ENGINE` (0 from `rpgmard_encrypted_buffer_size`). `rpgmard_engine_from_extension` maps an extension such as `rgss3a` to an engine value, or returns 0. `rpgmard_entry_path_is_safe` checks a path before it is written to disk, but it doesn't reject Windows device names such as `CON`. Pass it UTF-8: decode Shift JIS names first, because the byte `\` (0x5C) can end a Shift JIS character. Empty files may use a `NULL` pointer with a length of 0.

Encrypting: ask for the buffer size, allocate it, then encrypt.

```c
RpgmardArchiveEntry entries[] = {
    { .path = path, .path_len = path_len, .data = data, .data_len = data_len },
};
size_t entries_len = 1;

size_t buffer_len = rpgmard_encrypted_buffer_size(entries, entries_len, RPGMARD_ENGINE_VXACE);
uint8_t* buffer = malloc(buffer_len);

RpgmardStatus status = rpgmard_encrypt(entries, entries_len, RPGMARD_ENGINE_VXACE, buffer, buffer_len);
```

`rpgmard_encrypted_buffer_size` returns `SIZE_MAX` for an archive that can't be written at all. `malloc` fails for that size, so check for `SIZE_MAX` before you allocate. Passing a buffer anyway, `rpgmard_encrypt` fails with `RPGMARD_STATUS_TOO_LARGE` or `RPGMARD_STATUS_TOO_MANY_ENTRIES`.

## `no_std`

Because the library never allocates, `--no-default-features` is all a `no_std` build needs:

```bash
cargo build --release --no-default-features -p rpgmard-capi
```
