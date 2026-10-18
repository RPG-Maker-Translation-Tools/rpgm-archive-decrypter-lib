#![no_main]
use libfuzzer_sys::fuzz_target;
use rpgmad_lib::decrypt;

/// Splits `path` on both separators, and keeps it only if every part is a plain name. Written from the rules
/// `path_components` documents, not from its code.
fn reference_components(path: &[u8]) -> Option<Vec<&[u8]>> {
    let parts: Vec<&[u8]> = path.split(|&byte| byte == b'\\' || byte == b'/').collect();
    let plain = |part: &[u8]| {
        !part.is_empty() && part != b"." && part != b".." && !part.iter().any(|&byte| byte == b':' || byte == 0)
    };

    parts.iter().all(|&part| plain(part)).then_some(parts)
}

fuzz_target!(|data: &[u8]| {
    // The decrypter works in place, so it needs an owned mutable copy.
    let mut buf = data.to_vec();
    if let Ok(entries) = decrypt(&mut buf) {
        let expected = entries.len();
        let mut seen = 0;
        for entry in entries {
            std::hint::black_box((entry.path, entry.data));
            assert_eq!(
                entry.path_components().map(|components| components.collect::<Vec<_>>()),
                reference_components(entry.path),
                "path: {:?}",
                entry.path
            );
            seen += 1;
        }
        assert_eq!(seen, expected, "entry count must match what validation counted");
    }
});
