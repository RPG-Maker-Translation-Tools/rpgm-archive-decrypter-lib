use js_sys::Uint8Array;
use rpgmard_wasm::{ArchiveEntry, Engine, decrypt_archive, encrypt_archive, engine_from_extension, is_safe_entry_path};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::wasm_bindgen_test;

fn bytes(array: &Uint8Array) -> Vec<u8> {
    array.to_vec()
}

#[wasm_bindgen_test]
fn round_trip() {
    for engine in [Engine::Older, Engine::Vxace] {
        // "テ" in Shift JIS, which is not UTF-8.
        let entries = vec![
            ArchiveEntry::new(
                Uint8Array::from(&b"Data\\a.rvdata2"[..]),
                Uint8Array::from(&b"hello"[..]),
            ),
            ArchiveEntry::new(Uint8Array::from(&b"\x83e.txt"[..]), Uint8Array::from(&b""[..])),
        ];

        let archive = encrypt_archive(entries, engine).ok().unwrap();
        let decrypted = decrypt_archive(archive).ok().unwrap();

        assert_eq!(decrypted.len(), 2);
        assert_eq!(bytes(&decrypted[0].path), b"Data\\a.rvdata2");
        assert_eq!(bytes(&decrypted[0].data), b"hello");
        assert_eq!(bytes(&decrypted[1].path), b"\x83e.txt");
        assert_eq!(bytes(&decrypted[1].data), b"");
    }
}

#[wasm_bindgen_test]
fn real_archives_decrypt_to_safe_paths() {
    for archive in [
        include_bytes!("../../../tests/Game.rgss3a").to_vec(),
        include_bytes!("../../../tests/Game.rgss2a").to_vec(),
    ] {
        let entries = decrypt_archive(archive).ok().unwrap();
        assert!(!entries.is_empty());

        for entry in &entries {
            assert!(is_safe_entry_path(&bytes(&entry.path)));
        }
    }
}

#[wasm_bindgen_test]
fn engine_extensions_and_path_safety() {
    assert!(engine_from_extension("RGSS3A") == Some(Engine::Vxace));
    assert!(engine_from_extension("rgssad") == Some(Engine::Older));
    assert!(engine_from_extension("zip").is_none());

    assert!(is_safe_entry_path(b"Data\\Map001.rvdata2"));
    assert!(!is_safe_entry_path(b"..\\escape.png"));
}

#[wasm_bindgen_test]
fn malformed_archives_throw() {
    for archive in [vec![], vec![0; 8], b"RGSSAD\0\x02".to_vec(), b"RGSSAD\0\x03".to_vec()] {
        let error: JsValue = decrypt_archive(archive).err().unwrap().into();
        let error = error.dyn_into::<js_sys::Error>().unwrap();
        assert!(!String::from(error.message()).is_empty());
    }
}
