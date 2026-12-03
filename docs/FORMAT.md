# The RGSSAD archive format

A self-contained description of the encrypted archives used by RPG Maker XP (`.rgssad`), VX (`.rgss2a`) and VX Ace
(`.rgss3a`): the byte layout, the cipher, and how to decode and encode them. It is written so the format can be
implemented in any language without reading this crate's source.

The format is not a compression format and not strong encryption. It is a fixed XOR obfuscation whose key stream depends
only on the archive's structure, never on the plaintext.

Everything here was cross-checked against this crate, its golden test vectors (section 9) and the two real archives in
`tests/`, using a separate implementation written only from this document.

## Contents

1. [Conventions](#1-conventions)
2. [Overview](#2-overview)
3. [The cipher primitives](#3-the-cipher-primitives)
4. [XP/VX archives (engine byte 1)](#4-xpvx-archives-engine-byte-1)
5. [VX Ace archives (engine byte 3)](#5-vx-ace-archives-engine-byte-3)
6. [Validation: what a decoder must reject](#6-validation-what-a-decoder-must-reject)
7. [Paths](#7-paths)
8. [Mathematical notes and optimizations](#8-mathematical-notes-and-optimizations)
9. [Worked example and test vectors](#9-worked-example-and-test-vectors)
10. [Pitfalls checklist](#10-pitfalls-checklist)

---

## 1. Conventions

- All integers in the file are **unsigned 32-bit, little-endian** ("u32"). There are no other field types.
- All arithmetic on keys is modulo 2^32 (wrapping `u32` arithmetic). `⊕` is bitwise XOR.
- `LE(x)` is the 4 bytes of `x`, least significant first. `LE(x)[i]` is byte `i` (0..3) of that.
- `A[i..j]` is bytes `i` up to but excluding `j`. Offsets are counted in bytes from the first byte of the file.
- Positions and sums of sizes can exceed 32 bits before they are checked, so compute them in 64 bits (or check for
  overflow). Every field read from the file is untrusted.
- Pseudocode uses `u32` for wrapping 32-bit values and `u64` for positions. `fail(...)` aborts decoding.

An archive is an ordered list of **entries**; each entry is a pair `(path, data)` of byte strings.

## 2. Overview

Every archive starts with an 8-byte header:

| Bytes | Content                                                             |
| ----- | ------------------------------------------------------------------- |
| 0..7  | ASCII `RGSSAD` followed by a zero byte: `52 47 53 53 41 44 00`      |
| 7     | Engine byte: `1` = XP or VX, `3` = VX Ace. Anything else is invalid |

The engine byte selects one of two layouts. They share the same content cipher (section 3.3) and differ in how the
metadata is arranged and keyed.

| Engine byte | Extensions          | Layout                                                | Metadata keying                      |
| ----------- | ------------------- | ----------------------------------------------------- | ------------------------------------ |
| 1           | `.rgssad` `.rgss2a` | Stream: `[path size][path][data size][data]` repeated | One running key, stepped as it goes  |
| 3           | `.rgss3a`           | Table of entry records, then all contents             | One constant key for the whole table |

The engine can also be taken from the file extension (case-insensitive): `rgssad` and `rgss2a` are engine 1, `rgss3a` is
engine 3. XP and VX share an engine byte, so the byte alone cannot tell them apart and the format has no need to.

## 3. The cipher primitives

### 3.1 Key step (XP/VX and content)

```
step(k) = 7·k + 3   (mod 2^32)
```

This is a linear congruential generator. It is used for the XP/VX metadata key and for the content key stream in both
engines.

### 3.2 VX Ace table key

VX Ace reads a 32-bit **seed** `s` from bytes 8..12 and derives a constant **table key**:

```
K = 9·s + 3   (mod 2^32)
```

`K` never changes within an archive. (This crate writes `s = 0`, so `K = 3`; real archives use other seeds.)

### 3.3 Content keystream (both engines)

The content of one entry is XORed with a keystream derived from a starting key `k0`. The data is cut into 4-byte
words; word `j` (bytes `4j .. 4j+3`) is XORed with `LE(kj)`, where `kj = step^j(k0)` (`step` applied `j` times).
A final partial word of `r` bytes (`r` = 1..3) is XORed with the first `r` bytes of `LE(kj)` for its `j`.

As a formula, for byte index `n` (0-based) in the content:

```
plain[n] = cipher[n] ⊕ LE( step^⌊n/4⌋(k0) )[ n mod 4 ]
```

Pseudocode (the same routine encrypts and decrypts, because XOR is its own inverse):

```
function xor_content(k0: u32, bytes: byte[]) -> void:
    key = k0
    for w = 0 to len(bytes) step 4:
        kb = LE(key)
        for i = 0 to min(4, len(bytes) - w) - 1:
            bytes[w + i] ^= kb[i]
        key = step(key)
```

Notes:

- The keystream restarts from the entry's own starting key for every entry. It is not carried over from the previous
  entry's content.
- The key does not depend on the data, so decrypting and encrypting are the same operation.
- A zero-length entry has no keystream; its starting key is irrelevant.
- The starting key `k0` is defined per engine: section 4 (it is the running key at that point) and section 5 (a field
  of the entry record).

## 4. XP/VX archives (engine byte 1)

### 4.1 Layout

After the 8-byte header, the rest of the file is a back-to-back sequence of entries with no count, no table and no
terminator. The sequence ends exactly at the end of the file.

```
offset 0   : "RGSSAD\0" 0x01                  (8 bytes)
offset 8   : entry 0, entry 1, ... entry n-1  (until end of file)

entry := path_size   u32   encrypted with the running key
         path        path_size bytes, each encrypted with the running key
         data_size   u32   encrypted with the running key
         data        data_size bytes, content cipher with k0 = running key at this point
```

An archive with only the 8-byte header and no entries is valid and has zero entries.

### 4.2 The running key

A single key `key` is threaded through the whole stream. It starts at the constant:

```
key = 0xDEADCAFE
```

For each entry, in order:

1. `path_size = u32_at(pos) ⊕ key`; then `key = step(key)`.
2. For each path byte `b`, in order: `plain_b = b ⊕ (key & 0xFF)` (the **low byte** of the key); then `key = step(key)`.
   So the path consumes exactly `path_size` key steps, one per byte.
3. `data_size = u32_at(pos) ⊕ key`; then `key = step(key)`.
4. The content's starting key is `k0 = key` (the value after step 3). Decrypt the data with `xor_content(k0, data)`.
   **The running key is not advanced by the content.** The next entry's `path_size` is decrypted with the same `key`
   value that `k0` held.

Point 4 is the one that is easy to get wrong: content uses a _copy_ of the key; the stream key skips over it.

Total on-disk size of an entry: `4 + path_size + 4 + data_size`.

### 4.3 Decode

```
function decode_older(file: byte[]) -> list of (path, data):
    key = 0xDEADCAFE
    pos = 8                                  // u64
    entries = []
    while pos != len(file):
        require pos + 4 <= len(file)
        path_size = u32_at(file, pos) ⊕ key ; key = step(key); pos += 4

        require pos + path_size <= len(file)
        path = file[pos .. pos + path_size]
        for i in 0 .. path_size - 1:
            path[i] ^= (key & 0xFF) ; key = step(key)
        pos += path_size

        require pos + 4 <= len(file)
        data_size = u32_at(file, pos) ⊕ key ; key = step(key) ; pos += 4

        require pos + data_size <= len(file)
        data = file[pos .. pos + data_size]
        xor_content(key, data)               // uses a copy of key; `key` itself is unchanged
        pos += data_size

        entries.append((path, data))
    return entries
```

`require` failing means the archive is truncated or corrupt. Because the loop condition is `pos != len(file)` and every
step checks bounds first, `pos` can never overshoot the end silently: it either lands exactly on the end or a check
fails.

### 4.4 Encode

```
function encode_older(entries) -> byte[]:
    out = "RGSSAD\0" ++ [0x01]
    key = 0xDEADCAFE
    for (path, data) in entries:
        out ++= LE( len(path) ⊕ key ) ; key = step(key)
        for b in path:
            out ++= [ b ⊕ (key & 0xFF) ] ; key = step(key)
        out ++= LE( len(data) ⊕ key ) ; key = step(key)
        out ++= xor_content(key, copy of data)
    return out
```

Total size: `8 + Σ (8 + |path| + |data|)`.

Because the cipher is deterministic and carries no per-entry randomness, re-encoding the decoded entries of an XP/VX
archive reproduces the original file byte for byte (verified on `tests/Game.rgss2a`).

## 5. VX Ace archives (engine byte 3)

### 5.1 Layout

```
offset 0        : "RGSSAD\0" 0x03                              (8 bytes)
offset 8        : seed s                                       (u32, NOT encrypted)
offset 12       : entry record 0, entry record 1, ...          (the table)
table end       : terminator                                   (u32 which decrypts to 0)
after that      : file contents                                (located by the records' offsets)

entry record := offset      u32   ⊕ K    absolute file offset of this entry's content
                data_size   u32   ⊕ K
                entry_key   u32   ⊕ K    starting key k0 of this entry's content cipher
                path_size   u32   ⊕ K
                path        path_size bytes, byte i XORed with LE(K)[i mod 4]
```

Each record is `16 + path_size` bytes. All four numeric fields are stored as `value ⊕ K`; `K = 9·s + 3` (section 3.2).
The seed itself is stored in the clear.

**Path cipher.** Path byte `i` (0-based within the path) is XORed with `LE(K)[i mod 4]`. The key is constant, so this is
a repeating 4-byte mask, not a stepping key stream.

**Table end.** The table is the run of records from offset 12 until a record whose first field decrypts to `0`
(`u32_at(pos) ⊕ K == 0`). A content offset of 0 is impossible for a real entry (the header alone is longer), so zero is
a safe sentinel. RPG Maker writes the terminator as a whole 16-byte record with a zero offset. A decoder only needs to
inspect its first 4 bytes; the other 12 bytes are padding and are ignored. This crate's encoder writes `LE(K)` for the
first four bytes (which decrypts to 0) followed by 12 zero bytes.

**Content.** Entry content is `data_size` bytes at the absolute file offset `offset`, decrypted with
`xor_content(entry_key, ·)`. Contents are normally stored back to back in table order, starting right after the
terminator's 16 bytes, but the format itself locates them only by the records' `offset` fields (see section 6 for the
stricter rule this crate applies).

`entry_key` is arbitrary in real archives (RPG Maker picks one per entry). This crate's encoder uses `entry_key = K`,
which it stores as the field value `K ⊕ K = 0`.

### 5.2 Decode

```
function decode_vxace(file: byte[]) -> list of (path, data):
    require len(file) >= 12
    s = u32_at(file, 8)
    K = 9·s + 3                               // u32 wrapping
    kb = LE(K)

    // Pass 1: walk the table.
    pos = 12                                  // u64
    records = []
    loop:
        require pos + 4 <= len(file)
        if (u32_at(file, pos) ⊕ K) == 0: break        // terminator
        require pos + 16 <= len(file)
        offset    = u32_at(file, pos +  0) ⊕ K
        data_size = u32_at(file, pos +  4) ⊕ K
        entry_key = u32_at(file, pos +  8) ⊕ K
        path_size = u32_at(file, pos + 12) ⊕ K
        require pos + 16 + path_size <= len(file)
        path = file[pos + 16 .. pos + 16 + path_size]
        for i in 0 .. path_size - 1:
            path[i] ^= kb[i mod 4]
        records.append((path, offset, data_size, entry_key))
        pos += 16 + path_size
    table_end = pos
    require table_end + 4 <= len(file)        // the terminator itself must be present

    // Pass 2: read the contents.
    for (path, offset, data_size, entry_key) in records:
        require offset + data_size <= len(file)
        data = file[offset .. offset + data_size]
        xor_content(entry_key, data)
        emit (path, data)
```

(`u32_at` must itself fail if fewer than 4 bytes remain; the `require` before each group of reads is the same check
written once.)

### 5.3 Encode

Offsets depend only on sizes, so every record can be written in one pass once the first content offset is known.

```
function encode_vxace(entries) -> byte[]:
    s = 0 ; K = 9·s + 3 = 3 ; kb = LE(K)
    out = "RGSSAD\0" ++ [0x03] ++ LE(s)

    offset = 28 + Σ (16 + |path_i|)           // 8 header + 4 seed + table + 16 terminator = 28 + table
    for (path, data) in entries:
        out ++= LE(offset ⊕ K)
        out ++= LE(|data| ⊕ K)
        out ++= LE(K ⊕ K)                     // entry_key = K, stored as 0
        out ++= LE(|path| ⊕ K)
        for i, b in enumerate(path):
            out ++= [ b ⊕ kb[i mod 4] ]
        offset += |data|

    out ++= LE(K) ++ [0] * 12                 // terminator: decrypts to offset 0, then padding

    for (path, data) in entries:
        out ++= xor_content(K, copy of data)  // entry_key = K for every entry
    return out
```

Total size: `28 + Σ (16 + |path| + |data|)`. The 28 is the 8-byte header, the 4-byte seed, and the 16-byte terminator record.

Any seed and any per-entry keys give a valid archive; fixing `s = 0` and `entry_key = K` just makes the output
deterministic. Encoded VX Ace archives therefore decode to the same entries as the original but are not byte-identical
to ones RPG Maker wrote (they have the same length).

## 6. Validation: what a decoder must reject

A decoder reading untrusted files should reject, before reading anything it cannot fully account for:

| Condition                                                               | This crate's error     |
| ----------------------------------------------------------------------- | ---------------------- |
| File shorter than 8 bytes, or any field/region extends past end of file | `Truncated { offset }` |
| First 7 bytes are not `RGSSAD\0`                                        | `InvalidHeader`        |
| Engine byte is not `1` or `3`                                           | `InvalidEngine`        |
| VX Ace: contents overlap each other or the table (see below)            | `Corrupt { offset }`   |
| More than 1 048 576 (2^20) entries                                      | `TooManyEntries`       |

Error offsets are 64-bit byte positions, including when reading a stream on a 32-bit target.

When several errors apply, the first one in file order is reported. The table is read before any content, so a table
that cannot be read is reported first: a VX Ace table with an overlapping record and then a cut-off end is `Truncated`,
not `Corrupt`. The in-memory and streaming decoders of this crate report the same error.

Implementation hints:

- Do all bounds checks as `pos + count <= len`, in 64 bits, with overflow treated as failure. Sizes are attacker
  controlled and up to 2^32 − 1.
- Check bounds on the encrypted bytes, before decrypting any content. That lets the decrypting pass run without
  re-checking. A streaming decoder cannot do this up front, so it reports `Truncated` when it reaches content that
  does not fit.
- For XP/VX, an empty tail (`pos == len`) ends the archive. A tail that is 1..3 bytes, or an entry that does not fit,
  is `Truncated`. There is no way to represent trailing padding.
- The 2^20 entry limit is a policy of this crate (so a tiny file cannot force a huge allocation), not part of the
  format. Pick any limit you like.

### The VX Ace content-order rule (library policy)

The format locates each content by an absolute `offset`, so in principle contents may appear in any order, overlap, or
be shared. This crate hands out each entry's content as a separate mutable slice decrypted in place, which requires
disjoint regions in table order. It therefore additionally requires, walking the records in order:

```
min_offset = table_end + 4
for each record:
    require offset >= min_offset            // else Corrupt at this record
    require offset + data_size <= len(file) // else Truncated
    min_offset = offset + data_size
```

Contents written by RPG Maker, and by this crate's encoder, satisfy this. An implementation that copies each entry out
(or decrypts into a separate buffer) can drop this restriction and accept any in-bounds `offset`. Bytes between
contents, and after the last one, are ignored.

## 7. Paths

- A path is a raw byte string with **no encoding guaranteed**: the bytes are whatever code page the archive was written
  with, for example Shift JIS for a Japanese game. Decode with the right charset before using it as text.
- RPG Maker uses `\` as the separator (`Data\Actors.rvdata2`, `Graphics\Tilesets\Tileset1.png`). Section 7's rules
  treat `/` as a separator too.
- The path is written back byte for byte by an encoder; there is no length limit besides the `u32` size and the total
  archive size.
- The path length field counts **bytes**, not characters.

**Security.** Entry paths come from the file and are attacker-controlled. Before writing an entry to disk:

1. Decode to Unicode first. In Shift JIS the byte `0x5C` (`\`) can be the second byte of a two-byte character, so
   splitting the raw bytes on `\` can cut a character in half and put names in the wrong folder.
2. Split on `\` and `/`, and reject the whole entry if any component is empty, is `.` or `..`, contains `<>"|?*:` or a
   byte from 0 to 31, ends in a period or space, or is a Windows device name: `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`,
   `CONOUT$`, `COM1`-`COM9`, `LPT1`-`LPT9`, or `COM¹`-`COM³`/`LPT¹`-`LPT³` with superscript digits, with or without an
   extension, in any case. Spaces between the name and the first period are ignored, so `nul .txt` is the NUL device
   too. This also rejects absolute and drive-letter paths. The rules apply on every platform, so an
   archive extracts the same everywhere.

This crate exposes that syntax check as `ArchiveEntry::path_components`. The caller must handle filesystem links,
path length limits, and collisions when writing files.

## 8. Mathematical notes and optimizations

None of this is needed for a correct implementation; it matters for speed, streaming, and random access.

### 8.1 `step` is affine

`step(k) = 7k + 3` is an affine map over the ring Z/2^32. Composing it with itself gives a closed form:

```
step^n(k) = 7^n · k + (7^n − 1)/2        (mod 2^32)
```

(`(7^n − 1)/2 = 3·(1 + 7 + … + 7^(n−1))` is an integer, and equals `step^n(0)`.) To avoid dividing in modular
arithmetic, track the pair `(a, b)` meaning `x ↦ a·x + b` and compose by:

```
(a1, b1) then (a2, b2)  =  (a2·a1,  a2·b1 + b2)
```

Exponentiation by squaring on this pair gives `step^n` in O(log n) multiplications. Consequences:

- **Random access.** The key for word `j` of a content is `step^j(k0)`, so you can start decrypting at any word
  boundary of a large file without decrypting what precedes it.
- **Jumping a path.** XP/VX's key after a path of length `L` is `step^L(key)`; no per-byte loop is needed if you only
  want to skip over a path (you still need the bytes to decrypt them).

### 8.2 Breaking the dependency chain

`k_{j+1} = 7·k_j + 3` is a serial chain, which limits throughput. Because of 8.1, 8 independent lanes can be kept:

```
lane[0] = k0 ;  lane[i] = step(lane[i−1])           // keys of words 0..7
each block of 8 words: word[i] ^= lane[i]
then lane[i] = 7^8·lane[i] + (7^8 − 1)/2            // advance every lane by 8 words
```

with `7^8` and `(7^8 − 1)/2` evaluated modulo 2^32. This crate does this in 32-byte blocks; the remaining whole words
use plain `step`, and the last 1..3 bytes use the next key's low bytes. The result is identical to section 3.3.

### 8.3 Streaming

Both engines can be read without loading the whole file:

- **XP/VX**: one forward pass over the stream suffices, but sizes must be read to skip over content: seek past
  `data_size` bytes after reading it, carrying the running key unchanged across it (section 4.2 point 4). Record each
  entry's `(path, data_offset, data_size, k0)` and decrypt the contents later.
- **VX Ace**: read the table, record `(offset, size, entry_key)` per entry, then read the contents. This crate needs them
  in table order without overlap (section 6). A reader that can seek may visit them in any order, but this crate's
  decoders do not.

A reader that returns content in pieces of arbitrary length must remember where it is inside the current 4-byte word.
Track `phase` (0..3, bytes of the current word already consumed) and the key of the current word. A piece first
finishes the current word with `LE(key)[phase..]`, then processes whole words (stepping the key after each), then a
final partial word, whose consumed length becomes the new `phase`. Step the key exactly once per completed word.

For writing, the VX Ace table can be written before any content is read, since every `offset` follows from the sizes
(section 5.3). XP/VX is already purely sequential.

## 9. Worked example and test vectors

Entries (used by `tests/test.rs`):

| #   | `path` (bytes)   | `data`       |
| --- | ---------------- | ------------ |
| 0   | `Graphics/a.png` | `0123456789` |
| 1   | `Data/b.rvdata2` | empty        |
| 2   | `c`              | `xyz`        |

### 9.1 XP/VX

Full archive, 74 bytes (hex, split into lines of 32 bytes for display; the file has no line breaks):

```
5247535341440001f0caaddeb2c49c9eedcfeead3af733becbe1a7264f398e3f
18a2015210cf4eebb00e2a91711749cfea04e3ec23323cfa8474edb4a89b7ff2
9c4116356a0a8f059e32
```

Derivation of entry 0 (all values in hex):

| Step                                | Key before | Computation                         | Result on disk              |
| ----------------------------------- | ---------- | ----------------------------------- | --------------------------- |
| path_size = 14 (`0e`)               | `deadcafe` | `0e ⊕ deadcafe = deadcaf0`          | `f0 ca ad de`               |
| (key steps)                         |            | `step(deadcafe)`                    | key = `16c08cf5`            |
| path byte 0 = `G` (`47`)            | `16c08cf5` | `47 ⊕ f5 = b2` (low byte `f5`)      | `b2`                        |
| …13 more path bytes, one step each  |            |                                     | key = `394f26ad` afterwards |
| data_size = 10 (`0a`)               | `394f26ad` | `0a ⊕ 394f26ad = 394f26a7`          | `a7 26 4f 39`               |
| (key steps)                         |            | `step(394f26ad)`                    | key = `912a0ebe` = `k0`     |
| data word 0 = `"0123"` (`30313233`) | `912a0ebe` | bytes `30 31 32 33` ⊕ `be 0e 2a 91` | `8e 3f 18 a2`               |

Entry 1 then starts with the _same_ key `912a0ebe` (content did not advance it): `0e ⊕ 912a0ebe = 912a0eb0`, stored
`b0 0e 2a 91`, which is exactly what follows entry 0's 10 content bytes in the dump above.

### 9.2 VX Ace

Full archive, 118 bytes, split into its fields for display (the file has no spaces or line breaks):

```
offset  bytes
0       52 47 53 53 41 44 00 03                          magic, engine 3
8       00 00 00 00                                      seed s = 0, so K = 9*0 + 3 = 3

12      6a 00 00 00 | 09 00 00 00 | 00 00 00 00 | 0d 00 00 00
        44 72 61 70 6b 69 63 73 2c 61 2e 70 6d 67       record 0: offset, size, entry_key, path_size, path
42      70 00 00 00 | 03 00 00 00 | 00 00 00 00 | 0d 00 00 00
        47 61 74 61 2c 62 2e 72 75 64 61 74 62 32       record 1
72      70 00 00 00 | 00 00 00 00 | 00 00 00 00 | 02 00 00 00
        60                                               record 2
89      03 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  terminator (03 ⊕ K = 0) + 12 padding bytes
105     33 31 32 33 2c 35 36 37 93 39                    content 0 (10 bytes)
115                                                      content 1 (empty)
115     7b 79 7a                                         content 2 (3 bytes)
```

As one hex string (identical to the unit test):

```
5247535341440003000000006a00000009000000000000000d000000447261706b6963732c612e706d677000000003000000000000000d000000476174612c622e72756461746232700000000000000000000000020000006003000000000000000000000000000000333132332c35363793397b797a
```

Decoding record 0 with `K = 3`, `kb = 03 00 00 00`:

- `offset = 0x6a ⊕ 3 = 0x69 = 105` (= 28 + (16+14) + (16+14) + (16+1)), `data_size = 9 ⊕ 3 = 10`,
  `entry_key = 0 ⊕ 3 = 3`, `path_size = 0x0d ⊕ 3 = 14`.
- Path byte 0: `0x44 ⊕ 03 = 0x47 = 'G'`; byte 1: `0x72 ⊕ 00 = 'r'`; byte 4: `0x6b ⊕ 03 = 0x68 = 'h'` (mask repeats every 4).
- Content 0 starts at 105 with `k0 = 3`: word 0 key `LE(3) = 03 00 00 00` turns `"0123"` into `33 31 32 33`; word 1 key
  `step(3) = 24 = 0x18` turns `"4567"` into `2c 35 36 37`; word 2 key `step(24) = 171 = 0xab` turns `"89"` into
  `93 39`.
- Record 1 has offset `0x70 ⊕ 3 = 115 = 105 + 10`, size 0. Record 2 has the same offset 115 (record 1 is empty) and
  size `0 ⊕ 3 = 3`.
- Content 2 (`"xyz"`, `k0 = 3`): `78 ⊕ 03 = 7b`, `79`, `7a`.

### 9.3 Real archives

`tests/Game.rgss2a` (XP/VX) and `tests/Game.rgss3a` (VX Ace) each hold 17 entries beginning `Data\Actors.rvdata` /
`Data\Actors.rvdata2`. Decrypted `.rvdata*` files begin with the Ruby Marshal header `04 08`, which is a quick sanity
check that your key handling is right.

## 10. Pitfalls checklist

- **XP/VX: the running key does not advance across content.** Content uses a copy starting at the key after
  `data_size`.
- **XP/VX: paths use the key's low byte and step once per byte**, while sizes use the full 32-bit key and step once per
  field.
- **VX Ace: the table key is `9s + 3`, not the stored seed.** The seed is the only unencrypted field in the table.
- **VX Ace: `entry_key` is a decrypted field**, i.e. the stored value `⊕ K`, and is the starting key `k0` of that
  entry's content cipher.
- **VX Ace: path mask is `LE(K)[i mod 4]` and does not step.** Content, by contrast, steps once per 4-byte word.
- **Content keys step per word, not per byte**, and a trailing partial word uses the low bytes of the next key.
- **Offsets in VX Ace are absolute** from the start of the file, not relative to the end of the table.
- **The VX Ace terminator is 4 bytes you must check and 12 you may ignore**, but contents still begin at the offsets
  the records say.
- **All sizes and offsets are `u32`**: a written archive must be smaller than 2^32 bytes. Compute positions in 64 bits
  when reading.
- **Paths are not text.** Do not split on `\` before decoding Shift JIS, and never trust `..`, drive letters, or
  absolute paths in an extracted name.
