//! Writes tiny valid archives of both engines into the fuzz corpus, along with the real archives from `tests/`. A few
//! mutated bytes reach the entry table far faster than mutating the 400+ KB real archives. The real ones matter too:
//! `encrypt` writes zero entry keys, so only they hold the nonzero keys RPG Maker writes.
//! Run from `fuzz/`: `cargo run --example make_seeds`
use rpgmad_lib::{ArchiveEntry, Engine, encrypt_to_vec};

fn main() {
    let entries = [
        ArchiveEntry {
            path: b"Graphics\\a.png",
            data: b"0123456789",
        },
        ArchiveEntry {
            path: b"Data\\b.rvdata2",
            data: b"",
        },
        ArchiveEntry {
            path: b"c",
            data: b"xyz",
        },
    ];

    let tests = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests");

    for target in ["decrypt", "roundtrip", "differential", "capi"] {
        std::fs::create_dir_all(format!("corpus/{target}")).unwrap();

        for (engine, name) in [(Engine::Older, "tiny_older"), (Engine::Vxace, "tiny_vxace")] {
            std::fs::write(
                format!("corpus/{target}/{name}"),
                encrypt_to_vec(&entries, engine).unwrap(),
            )
            .unwrap();
        }

        for name in ["Game.rgss2a", "Game.rgss3a"] {
            std::fs::copy(format!("{tests}/{name}"), format!("corpus/{target}/{name}")).unwrap();
        }
    }
}
