#![no_main]
use libfuzzer_sys::fuzz_target;
use rpgmad_lib::decrypt_in_place;
use std::path::{Component, Path};

/// Whether Windows can store `name` as a plain file.
fn storable(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let numbered = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|digit| {
            matches!(
                digit,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        });

    !name.contains(|char: char| char < ' ' || "<>\"|?*:".contains(char))
        && !name.ends_with(['.', ' '])
        && !numbered
        && !["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str())
}

/// Checks the `components` returned for `path` against how `std::path` reads it once every `\` is a `/`.
fn check_components(path: &[u8], components: Option<Vec<&[u8]>>) {
    let normalized: Vec<u8> = path
        .iter()
        .map(|&byte| if byte == b'\\' { b'/' } else { byte })
        .collect();
    // Lossy decoding keeps every ASCII byte, so it changes neither where names end nor which ones are plain.
    let text = String::from_utf8_lossy(&normalized);
    // `None` if there's a root, a prefix, `.` or `..`.
    let names: Option<Vec<&str>> = Path::new(&*text)
        .components()
        .map(|component| match component {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect();
    // `Path` skips empty and inner `.` names, so the names must also join back into the whole path. It allows names
    // Windows can't store, which the library refuses.
    let plain =
        !text.is_empty() && names.is_some_and(|names| names.join("/") == text && names.into_iter().all(storable));

    match components {
        Some(components) => {
            assert!(plain, "accepted an unsafe path: {path:?}");
            assert_eq!(components.join(&b'/'), normalized, "path: {path:?}");
            assert!(
                components.iter().all(|part| !part.contains(&b'/')),
                "unsplit path: {path:?}"
            );
        }
        None => assert!(!plain, "refused a plain path: {path:?}"),
    }
}

fuzz_target!(|data: &[u8]| {
    // The decrypter works in place, so it needs an owned mutable copy.
    let mut buf = data.to_vec();
    if let Ok(entries) = decrypt_in_place(&mut buf) {
        let expected = entries.len();
        let mut seen = 0;
        for entry in entries {
            std::hint::black_box((entry.path, entry.data));
            check_components(
                entry.path,
                entry.path_components().map(|components| components.collect()),
            );
            seen += 1;
        }
        assert_eq!(seen, expected, "entry count must match what validation counted");
    }
});
