# rpgmard-wasm

WebAssembly bindings for [`rpgmad-lib`](https://github.com/RPG-Maker-Translation-Tools/rpgm-archive-decrypter-lib): decrypt and encrypt RPG Maker `rgss` archives.

> **I won't be continuing to publish this package on NPM.** NPM has made their 2FA completely unbearable, and I don't want to participate in this logging-in shitshow anymore. I'm looking for the first person I meet to whom I'll pass the ownership of this package on NPM, if they're willing to maintain it. Until then, you can always [build from source](#build-from-source).

## Install

```bash
npm install rpgmard-wasm
```

## API

```ts
function decryptArchive(archiveData: Uint8Array): ArchiveEntry[];
function encryptArchive(entries: ArchiveEntry[], engine: Engine): Uint8Array;
```

Plus the `ArchiveEntry` class (`path` and `data`, both `Uint8Array`s owned by JS, reading them copies nothing) and the `Engine` enum: `Older = 1` for RPG Maker XP/VX (`.rgssad`/`.rgss2a`), `Vxace = 3` for VX Ace (`.rgss3a`). `engineFromExtension` maps a file extension to an engine (or `undefined`), and `isSafeEntryPath` checks that an entry path is safe to join onto an output directory, but it doesn't reject Windows device names such as `CON`. Pass it UTF-8: decode Shift JIS names first, because the byte `\` (0x5C) can end a Shift JIS character. Data is copied in and out, so entries are independent values. `encryptArchive` consumes the `ArchiveEntry` objects you pass it, so create new ones for each call. `decryptArchive` throws on a malformed archive and `encryptArchive` throws if the archive is 4 GiB or more or has more than 1,048,576 entries. Running out of memory traps the module instead of throwing.

## Usage

The examples import from `rpgmard-wasm`. After a build, point that import at the `pkg/` directory.

```ts
import { readFile } from "node:fs/promises";
import init, { decryptArchive, Engine } from "rpgmard-wasm";

await init({
  module_or_path: await readFile(
    new URL("./rpgmard_wasm_bg.wasm", import.meta.resolve("rpgmard-wasm")),
  ),
}); // do this once, before first use

const archiveData = new Uint8Array(await readFile("Game.rgss3a"));

for (const entry of decryptArchive(archiveData)) {
  console.log(new TextDecoder().decode(entry.path)); // paths use a backslash as the separator, and may not be UTF-8
}
```

Packing entries back into an archive, after `init` as above:

```ts
import { ArchiveEntry, Engine, encryptArchive } from "rpgmard-wasm";

const entries = [
  new ArchiveEntry(
    new TextEncoder().encode("Data\\Scripts.rvdata2"),
    scriptBytes,
  ),
];
const archiveData = encryptArchive(entries, Engine.Vxace);
```

## Build from source

```bash
wasm-pack build --release --target web   # output in pkg/
```
