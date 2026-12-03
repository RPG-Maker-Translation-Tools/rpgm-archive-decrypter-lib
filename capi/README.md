# rpgmard-capi

C bindings for [`rpgmad-lib`](../README.md).

## Installation

```bash
cargo install cargo-c # or binstall
cargo cinstall --release --manifest-path capi/Cargo.toml --prefix=/usr/local
```

This installs `librpgmard` (shared and static), `rpgmard/rpgmard.h` and a `pkg-config` file. Prebuilt archives (`-O2 -g`, Linux x86_64 and Windows x86_64 MSVC) are attached to each [GitHub release](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter-lib/releases/latest).

```bash
cc main.c $(pkg-config --cflags --libs rpgmard) -o main
```

Linking the static library needs the system libraries Rust's `std` uses. `rustc --print native-static-libs` lists them.

## Usage

The library never allocates. Fallible functions return an `RpgmardStatus`, and `RPGMARD_STATUS_OK` means success.

### Decrypt

Init an `RpgmardDecrypter` (a plain stack struct), `start` it on the archive, then pull entries one at a time. The archive buffer must be writable: it's decrypted in place, and the entries point into it.

```c
#include <stdio.h>
#include <stdlib.h>
#include <rpgmard/rpgmard.h>

/* `archive` holds the whole archive. It is decrypted in place, so it must be writable. */
int extract(uint8_t *archive, size_t archive_len) {
    RpgmardDecrypter decrypter;
    rpgmard_decrypter_init(&decrypter);

    RpgmardStatus status = rpgmard_decrypter_start(&decrypter, archive, archive_len);
    if (status != RPGMARD_STATUS_OK) {
        fprintf(stderr, "%s\n", rpgmard_status_message(status));
        return EXIT_FAILURE;
    }

    RpgmardArchiveEntry entry;
    while (rpgmard_decrypter_next_entry(&decrypter, &entry)) {
        /* entry.path and entry.data point into archive. */
    }
    return EXIT_SUCCESS;
}
```

### Encrypt

Ask for the buffer size, allocate it, then encrypt. The encoder writes straight into uninitialized output storage.

```c
#include <stdlib.h>
#include <rpgmard/rpgmard.h>

int pack(const uint8_t *path, size_t path_len, const uint8_t *data, size_t data_len) {
    RpgmardArchiveEntry entries[] = {
        { .path = path, .path_len = path_len, .data = data, .data_len = data_len },
    };
    size_t entries_len = 1;

    size_t buffer_len = rpgmard_encrypted_buffer_size(entries, entries_len, RPGMARD_ENGINE_VXACE);
    if (buffer_len == 0 || buffer_len == SIZE_MAX) {
        return EXIT_FAILURE;
    }
    uint8_t *buffer = malloc(buffer_len);
    if (buffer == NULL) {
        return EXIT_FAILURE;
    }

    RpgmardStatus status = rpgmard_encrypt(entries, entries_len, RPGMARD_ENGINE_VXACE, buffer, buffer_len);
    /* On success, write buffer[0..buffer_len) to the .rgss3a file. */
    free(buffer);
    return status == RPGMARD_STATUS_OK ? EXIT_SUCCESS : EXIT_FAILURE;
}
```

### Streaming

Streaming reads and writes through callbacks, so the archive never has to fit in memory. Readers and writers are `{ context, function }` pairs. A reader returns the byte count, `0` for EOF, or `SIZE_MAX` on error. A writer returns the byte count accepted, or `SIZE_MAX` on error. Short transfers are supported.

Helpers for `FILE *`:

```c
#include <stdint.h>
#include <stdio.h>
#include <rpgmard/rpgmard.h>

static size_t file_read(void *file, uint8_t *buf, size_t len) {
    size_t n = fread(buf, 1, len, file);
    return n == 0 && ferror(file) ? SIZE_MAX : n;
}

static size_t file_write(void *file, const uint8_t *buf, size_t len) {
    return fwrite(buf, 1, len, file);
}
```

Encrypting one file. `script_size` is the payload's length in bytes. The library reads it once and checks for EOF at that size.

```c
static const uint8_t name[] = "Data\\Scripts.rvdata2";

FILE *in = fopen("Scripts.rvdata2", "rb");
FILE *out = fopen("Game.rgss3a", "wb");
uint32_t script_size = 0; /* set from the file length, e.g. with fseek/ftell */

RpgmardStreamEntry entries[] = {
    { .path = name, .path_len = sizeof(name) - 1, .size = script_size,
      .reader = { .context = in, .read = file_read } },
};
RpgmardWriter writer = { .context = out, .write = file_write };
RpgmardStatus status = rpgmard_encrypt_stream(entries, 1, RPGMARD_ENGINE_VXACE, writer);
```

Decrypting. The visitor gets each entry's path and a payload reader. Returning `true` skips unread payload; returning `false` aborts.

```c
static bool visit_entry(void *context, const uint8_t *path, size_t path_len, uint32_t size, RpgmardReader payload) {
    (void)context;
    (void)payload;
    printf("%.*s (%u bytes)\n", (int)path_len, (const char *)path, size);
    return true;
}

FILE *archive = fopen("Game.rgss3a", "rb");
RpgmardReader reader = { .context = archive, .read = file_read };
uint8_t paths[64 * 1024] = { 0 };
RpgmardRecord records[4096] = { 0 };
RpgmardStatus status = rpgmard_decrypt_stream(reader, paths, sizeof paths, records, 4096, NULL, visit_entry);
```

The payload reader in the visitor is `payload.read(payload.context, destination, capacity)`, and the same return rules apply.

## API

Every public symbol, as declared in `rpgmard/rpgmard.h`.

### Functions

```c
uint32_t rpgmard_engine_from_extension(const uint8_t *extension, size_t extension_len);
const char *rpgmard_status_message(uint32_t status);
bool rpgmard_entry_path_is_safe(const uint8_t *path, size_t path_len);

RpgmardStatus rpgmard_decrypter_init(RpgmardDecrypter *out);
RpgmardStatus rpgmard_decrypter_start(RpgmardDecrypter *decrypter, uint8_t *data, size_t data_len);
size_t rpgmard_decrypter_entries_left(RpgmardDecrypter *decrypter);
bool rpgmard_decrypter_next_entry(RpgmardDecrypter *decrypter, RpgmardArchiveEntry *out_entry);

size_t rpgmard_encrypted_buffer_size(const RpgmardArchiveEntry *entries, size_t entries_len, uint32_t engine);
RpgmardStatus rpgmard_encrypt(const RpgmardArchiveEntry *entries, size_t entries_len, uint32_t engine,
                              uint8_t *out_buffer, size_t out_buffer_len);

RpgmardStatus rpgmard_encrypt_stream(const RpgmardStreamEntry *entries, size_t count, uint32_t engine,
                                     RpgmardWriter writer);
RpgmardStatus rpgmard_decrypt_stream(RpgmardReader reader, uint8_t *paths, size_t path_capacity,
                                     RpgmardRecord *records, size_t record_capacity, void *context,
                                     bool (*visit)(void *context, const uint8_t *path, size_t path_len,
                                                   uint32_t size, RpgmardReader payload));
```

| Function                         | Purpose                                                                     |
| -------------------------------- | --------------------------------------------------------------------------- |
| `rpgmard_engine_from_extension`  | Engine for `rgssad`, `rgss2a` or `rgss3a` (case-insensitive), or 0.         |
| `rpgmard_status_message`         | Static description of a status value, or of an unknown one.                 |
| `rpgmard_entry_path_is_safe`     | Path syntax check; see [Notes](#notes).                                     |
| `rpgmard_decrypter_init`         | Initializes a decrypter in place.                                           |
| `rpgmard_decrypter_start`        | Validates the archive and starts decrypting it in place.                    |
| `rpgmard_decrypter_entries_left` | Entries `next_entry` will still return; 0 if none started.                  |
| `rpgmard_decrypter_next_entry`   | Writes the next entry. Returns `false` when exhausted.                      |
| `rpgmard_encrypted_buffer_size`  | Size of the archive `rpgmard_encrypt` will write; 0 or `SIZE_MAX` on error. |
| `rpgmard_encrypt`                | Writes the archive into a caller buffer.                                    |
| `rpgmard_encrypt_stream`         | Writes the archive through a forward-only writer.                           |
| `rpgmard_decrypt_stream`         | Reads an archive forward-only, calling `visit` per entry.                   |

### Types

| Type                  | Contents                                                                                          |
| --------------------- | ------------------------------------------------------------------------------------------------- |
| `RpgmardEngine`       | `RPGMARD_ENGINE_OLDER` (1, XP/VX), `RPGMARD_ENGINE_VXACE` (3). Functions take a plain `uint32_t`. |
| `RpgmardStatus`       | Return code. Only `RPGMARD_STATUS_OK` is success.                                                 |
| `RpgmardArchiveEntry` | `path`, `path_len`, `data`, `data_len`. Borrowed; never owned.                                    |
| `RpgmardDecrypter`    | Opaque caller-owned state. Initialize with `rpgmard_decrypter_init`; there is no free function.   |
| `RpgmardStreamEntry`  | `path`, `path_len`, `uint32_t size`, `reader`.                                                    |
| `RpgmardReader`       | `context` and `read`. `read` returns bytes read, `0` for EOF, or `SIZE_MAX` on error.             |
| `RpgmardWriter`       | `context` and `write`. `write` returns bytes accepted, or `SIZE_MAX` on error.                    |
| `RpgmardRecord`       | Opaque VX Ace workspace slot. Zero-initialize it.                                                 |

### Status codes

| Status                               | Meaning                                                                    |
| ------------------------------------ | -------------------------------------------------------------------------- |
| `RPGMARD_STATUS_OK`                  | Success.                                                                   |
| `RPGMARD_STATUS_INVALID_HEADER`      | The archive doesn't start with the `RGSSAD` header.                        |
| `RPGMARD_STATUS_INVALID_ENGINE`      | The engine argument, or the archive's engine byte, is neither 1 nor 3.     |
| `RPGMARD_STATUS_NULL_ARGUMENT`       | A pointer that must not be null was null.                                  |
| `RPGMARD_STATUS_BUFFER_TOO_SMALL`    | The output buffer is smaller than `rpgmard_encrypted_buffer_size` returns. |
| `RPGMARD_STATUS_TRUNCATED`           | The archive ends before its header or entry table does.                    |
| `RPGMARD_STATUS_CORRUPT`             | The archive's entries overlap each other or the entry table.               |
| `RPGMARD_STATUS_TOO_LARGE`           | The archive is too large for the format, or there wasn't enough memory.    |
| `RPGMARD_STATUS_UNKNOWN`             | An error with no dedicated code.                                           |
| `RPGMARD_STATUS_TOO_MANY_ENTRIES`    | The archive has more entries than the library accepts (1,048,576).         |
| `RPGMARD_STATUS_IO_ERROR`            | A stream callback failed or returned an invalid count.                     |
| `RPGMARD_STATUS_WORKSPACE_TOO_SMALL` | Streaming decryption needs more path bytes or VX Ace record slots.         |
| `RPGMARD_STATUS_CHANGED_ENTRIES`     | Entry metadata or a payload length changed during encryption.              |

## Notes

- **Paths are untrusted.** RPG Maker separates paths with a backslash. `rpgmard_entry_path_is_safe` rejects `..`, absolute paths, drive letters and names Windows can't store (such as `NUL`) on every platform. Handle filesystem links, path length limits and collisions yourself. Pass UTF-8: decode Shift JIS names first, because the byte `\` (0x5C) can end a Shift JIS character.
- **Decrypter lifetime.** The archive buffer must stay alive and unaliased while the decrypter is in use. Don't start the same buffer twice; the second time it holds plaintext. Keep an active decrypter in one place, use it from one thread at a time, and don't copy or move it after `start`.
- **Encryption buffers.** `rpgmard_encrypted_buffer_size` returns `SIZE_MAX` for an archive over 1,048,576 entries, 4 GiB, or the target's maximum slice size (about 2 GiB on 32-bit targets). The output buffer must not overlap the entries or their data. Empty files may use a `NULL` pointer with length 0.
- **Streaming callbacks** run synchronously and must not unwind or longjmp. A payload reader expires when its visitor returns. Errors can follow writes or visits that already succeeded, so output may be partial. Restart with a fresh reader after `RPGMARD_STATUS_WORKSPACE_TOO_SMALL`. Streaming decryption needs path workspace for the longest path (XP/VX) or for all paths together plus one record per entry (VX Ace).

## `no_std`

The library never allocates, so `--no-default-features` is all a `no_std` build needs:

```bash
cargo build --release --no-default-features -p rpgmard-capi
```

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
