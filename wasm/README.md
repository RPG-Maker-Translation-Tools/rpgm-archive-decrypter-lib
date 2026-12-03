# rpgmard-wasm

WebAssembly bindings for [`rpgmad-lib`](../README.md).

## Installation

> **I won't be continuing to publish this package on NPM.** NPM has made their 2FA completely unbearable, and I don't want to participate in this logging-in shitshow anymore.

Each [release](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter-lib/releases/latest) attaches the package as `rpgmard-wasm.tar.gz`: the `--target web` build, with the JavaScript glue, typings and `.wasm`. Extract it, and point the `rpgmard-wasm` import at the extracted directory.

To build it yourself, from the `wasm/` directory:

```bash
wasm-pack build --release --target web   # output in pkg/
```

The build uses WebAssembly SIMD and reference types, so it needs Chrome 96, Firefox 89, Safari 16.4, or Node.js 17.2 or newer.

## Usage

The examples import from `rpgmard-wasm`. Point that import at the extracted release or at `pkg/`. Call `init` once before using any other function.

### Decrypt

```ts
import { readFile } from "node:fs/promises";
import init, { decryptArchive } from "rpgmard-wasm";

await init({
  module_or_path: await readFile(
    new URL("./rpgmard_wasm_bg.wasm", import.meta.resolve("rpgmard-wasm")),
  ),
});

const archiveData = new Uint8Array(await readFile("Game.rgss3a"));

for (const entry of decryptArchive(archiveData)) {
  console.log(new TextDecoder().decode(entry.path)); // backslash separators; not necessarily UTF-8
}
```

### Encrypt

After `init`, as above:

```ts
import { ArchiveEntry, Engine, encryptArchive } from "rpgmard-wasm";

const entries = [
  new ArchiveEntry(
    new TextEncoder().encode("Data\\Scripts.rvdata2"),
    scriptBytes,
  ), // scriptBytes: Uint8Array
];
const archiveData = encryptArchive(entries, Engine.Vxace);
```

### Extract to disk (Node.js)

Checks each path with `isSafeEntryPath` before writing. This example assumes UTF-8 names; for Shift JIS names, decode them first and pass the UTF-8 bytes.

```ts
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { decryptArchive, isSafeEntryPath } from "rpgmard-wasm";

for (const entry of decryptArchive(archiveData)) {
  const name = new TextDecoder().decode(entry.path);
  if (!isSafeEntryPath(entry.path)) {
    console.warn(`Skipping unsafe path: ${name}`);
    continue;
  }
  const target = join("extracted", ...name.split("\\"));
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, entry.data, { flag: "wx" }); // throws if the file already exists
}
```

### Streaming (Node.js)

Streaming reads and writes through synchronous callbacks, so the whole archive never has to be in memory. Given open file descriptors positioned at byte zero:

```js
import { fstatSync, readSync, writeSync } from "node:fs";
import {
  StreamEntry,
  decryptArchiveStream,
  encryptArchiveStream,
  Engine,
} from "rpgmard-wasm";

const reader = (fd) => (maxBytes) => {
  const chunk = new Uint8Array(maxBytes);
  const count = readSync(fd, chunk, 0, maxBytes, null);
  return chunk.subarray(0, count);
};
const writer = (fd) => (chunk) => writeSync(fd, chunk);

const name = new TextEncoder().encode("Data/Map");
const entry = new StreamEntry(name, fstatSync(inputFd).size, reader(inputFd));
encryptArchiveStream([entry], Engine.Vxace, writer(archiveOutputFd));

// Open the completed archive for reading before extracting.
decryptArchiveStream(reader(archiveInputFd), (path) =>
  path.length === name.length && path.every((b, i) => b === name[i])
    ? writer(extractedFileFd)
    : null,
);
```

## API

Every public export of the module.

```ts
// Default export: loads the WebAssembly module. Call once, before anything else.
export default function init(moduleOrPath: object): Promise<unknown>;

// Functions
export function engineFromExtension(extension: string): Engine | undefined;
export function isSafeEntryPath(path: Uint8Array): boolean;
export function decryptArchive(archive: Uint8Array): ArchiveEntry[];
export function encryptArchive(
  entries: ArchiveEntry[],
  engine: Engine,
): Uint8Array;
export function decryptArchiveStream(
  read: ArchiveRead,
  visit: ArchiveVisit,
): void;
export function encryptArchiveStream(
  entries: StreamEntry[],
  engine: Engine,
  write: ArchiveWrite,
): void;

// Engine: 1 for XP/VX (.rgssad, .rgss2a), 3 for VX Ace (.rgss3a)
export enum Engine {
  Older = 1,
  Vxace = 3,
}

// Classes
export class ArchiveEntry {
  constructor(path: Uint8Array, data: Uint8Array);
  path: Uint8Array; // read-write
  data: Uint8Array; // read-write
}
export class StreamEntry {
  constructor(path: Uint8Array, size: number, read: ArchiveRead);
}

// Callback types
export type ArchiveRead = (maxBytes: number) => Uint8Array;
export type ArchiveWrite = (chunk: Uint8Array) => number;
export type ArchiveVisit = (
  path: Uint8Array,
  size: number,
) => ArchiveWrite | null;
```

Each class also has a `free()` method for releasing its WebAssembly-side handle; `ArchiveEntry`'s is omitted from the typings.

### Behavior

- `engineFromExtension` is case-insensitive and returns `undefined` for anything other than `rgssad`, `rgss2a` or `rgss3a`.
- `isSafeEntryPath` checks path syntax and the names Windows can't store, such as `NUL`, on every platform. It doesn't check filesystem links, path length limits or collisions; handle those when extracting.
- `decryptArchive` returns independent copies of each entry. It reads the archive a chunk at a time and holds only entry paths, metadata and one chunk of content in WebAssembly memory. Keep the archive bytes unchanged until it returns.
- `encryptArchive` consumes the `ArchiveEntry` objects you pass it, so create new ones for each call. It writes directly into the returned `Uint8Array` and holds one chunk of content in WebAssembly memory. Keep the entry bytes unchanged until it returns.
- `StreamEntry` copies the raw path. Each encryption source starts at byte zero and must end exactly at its declared size. Encryption consumes the `StreamEntry` objects.
- Stream callbacks run synchronously. A read returns at most the requested number of bytes, and an empty array marks EOF. A write returns the number of bytes accepted, and short transfers are retried. Return `null` from the visitor to skip an entry; empty entries still trigger a visit. Path and output chunks are JavaScript-owned and can be kept.

## Limits and errors

- Functions throw on invalid input, malformed archives, or insufficient WebAssembly memory.
- `decryptArchive` throws if the archive is malformed, if its paths or entry list don't fit in WebAssembly memory, or if an output array can't be allocated.
- `encryptArchive` throws if the archive reaches 2 GiB, has more than 1,048,576 entries, or if its output buffer can't be allocated.
- Stream functions throw to abort. A callback's exception propagates unchanged, and output written before the error stays written.
- Paths use a backslash as the separator and may not be UTF-8. Decode Shift JIS names first, because the byte `\` (0x5C) can end a Shift JIS character.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
