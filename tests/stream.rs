use rpgmad_lib::{
    ArchiveEntry, DecodeError, EncodeError, EncryptError, Engine, EntrySource, ExtractError, Record, decrypt, encrypt,
    io,
};

struct ShortReader<'a>(&'a [u8], usize);
impl io::Read for ShortReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.1 += 1;
        if self.1 % 5 == 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(1 + self.1 % 7);
        io::Read::read(&mut self.0, &mut buf[..n])
    }
}
struct ShortWriter(Vec<u8>, usize);
impl io::Write for ShortWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.1 += 1;
        if self.1 % 5 == 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(3);
        self.0.extend_from_slice(&buf[..n]);
        Ok(n)
    }
}
struct Source<'a> {
    bytes: &'a [u8],
    name: &'a [u8],
    size: usize,
    opens: core::cell::Cell<usize>,
}
impl EntrySource for Source<'_> {
    fn path(&self) -> &[u8] {
        self.name
    }
    fn size(&self) -> usize {
        self.size
    }
    fn open(&self) -> io::Result<impl io::Read> {
        self.opens.set(self.opens.get() + 1);
        Ok(ShortReader(self.bytes, 0))
    }
}

#[test]
fn short_transfers_match_buffers_and_skip_unread_plaintext() {
    let (data_len, path_len) = if cfg!(miri) { (200u32, 64) } else { (17011u32, 8195) };
    let bytes: Vec<u8> = (0..data_len).map(|i| i.wrapping_mul(717) as u8).collect();
    let entries = [
        ArchiveEntry {
            path: &bytes[..path_len],
            data: &bytes,
        },
        ArchiveEntry {
            path: b"second",
            data: &bytes,
        },
    ];
    for engine in [Engine::Older, Engine::Vxace] {
        let sources = entries.map(|entry| Source {
            bytes: entry.data,
            name: entry.path,
            size: entry.data.len(),
            opens: 0.into(),
        });
        let mut output = ShortWriter(Vec::new(), 0);
        encrypt(&sources, engine, &mut output).unwrap();
        assert!(sources.iter().all(|s| s.opens.get() == 1));
        let mut expected = vec![0; rpgmad_lib::encrypted_buffer_size(entries, engine)];
        rpgmad_lib::encrypt_to_slice(entries, engine, &mut expected).unwrap();
        assert_eq!(output.0, expected);

        let mut seen = 0;
        decrypt(
            &mut ShortReader(&expected, 0),
            &mut [0; 8201],
            &mut [Record::default(); 2],
            |path, size, data| {
                assert_eq!(path, entries[seen].path);
                assert_eq!(size as usize, bytes.len());
                let n = if seen == 0 { 3 } else { bytes.len() };
                let mut actual = vec![0; n];
                io::read_exact(data, &mut actual)?;
                assert_eq!(actual, bytes[..n]);
                if seen == 1 {
                    assert_eq!(io::Read::read(data, &mut [0])?, 0);
                }
                seen += 1;
                Ok::<_, io::Error>(())
            },
        )
        .unwrap();
        assert_eq!(seen, 2);
    }
}

#[test]
fn failures_distinguish_storage_payload_transport_and_visitor() {
    for engine in [Engine::Older, Engine::Vxace] {
        let entries = [ArchiveEntry {
            path: b"abc",
            data: b"test",
        }];
        let mut buf = [0; 64];
        let archive = rpgmad_lib::encrypt_to_slice(entries, engine, &mut buf).unwrap();
        let decode = |bytes: &[u8], paths: &mut [u8], records: &mut [Record]| {
            decrypt(&mut &*bytes, paths, records, |_, _, _| Ok::<_, ()>(()))
        };
        let mut records = [Record::default()];
        assert!(matches!(
            decode(archive, &mut [], &mut records),
            Err(DecodeError::WorkspaceTooSmall)
        ));
        if engine.is_vx_ace() {
            assert!(matches!(
                decode(archive, &mut [0; 3], &mut []),
                Err(DecodeError::WorkspaceTooSmall)
            ));
        }
        assert!(matches!(decode(&archive[..archive.len()-1], &mut [0; 3], &mut records),
            Err(DecodeError::Archive(ExtractError::Truncated { offset })) if offset == (archive.len()-4) as u64));
        assert!(matches!(
            decrypt(&mut &*archive, &mut [0; 3], &mut records, |_, _, _| Err(123)),
            Err(DecodeError::Visitor(123))
        ));

        for size in [3, 5] {
            let sources = [Source {
                bytes: b"test",
                name: b"abc",
                size,
                opens: 0.into(),
            }];
            assert!(matches!(
                encrypt(&sources, engine, &mut &mut [0; 64][..]),
                Err(EncodeError::Archive(EncryptError::ChangedEntries))
            ));
        }
        assert!(
            matches!(encrypt(entries, engine, &mut &mut [][..]), Err(EncodeError::Io(err)) if err.kind() == io::ErrorKind::WriteZero)
        );
    }
}

#[cfg(all(feature = "std", not(all(miri, windows))))]
#[test]
fn file_streams_round_trip() {
    use std::fs::{self, File};
    use std::path::Path;

    struct FileSource<'a>(&'a Path);
    const PLAINTEXT: &[u8] = b"file-backed payload\0\xff";
    impl EntrySource for FileSource<'_> {
        fn path(&self) -> &[u8] {
            b"Data/map"
        }
        fn size(&self) -> usize {
            PLAINTEXT.len()
        }
        fn open(&self) -> io::Result<impl io::Read> {
            File::open(self.0)
        }
    }

    let dir = std::env::temp_dir().join(format!("rpgmad-stream-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let input = dir.join("input");
    let archive = dir.join("archive");
    let output = dir.join("output");
    fs::write(&input, PLAINTEXT).unwrap();
    let source = FileSource(&input);
    for engine in [Engine::Older, Engine::Vxace] {
        encrypt([&source], engine, &mut File::create(&archive).unwrap()).unwrap();
        decrypt(
            &mut File::open(&archive).unwrap(),
            &mut [0; 8],
            &mut [Record::default()],
            |path, size, data| {
                assert_eq!(path, source.path());
                assert_eq!(size as usize, PLAINTEXT.len());
                std::io::copy(data, &mut File::create_new(&output)?)?;
                Ok::<_, io::Error>(())
            },
        )
        .unwrap();
        assert_eq!(fs::read(&output).unwrap(), PLAINTEXT);
        fs::remove_file(&output).unwrap();
    }
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(feature = "std")]
#[test]
fn original_transport_error_survives_payload_callback() {
    struct FailsAtEnd<'a>(&'a [u8]);
    impl std::io::Read for FailsAtEnd<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::Error::new(io::ErrorKind::UnexpectedEof, "device disconnected"));
            }
            self.0.read(buf)
        }
    }
    let mut buf = [0; 64];
    let archive = rpgmad_lib::encrypt_to_slice(
        [ArchiveEntry {
            path: b"",
            data: b"abc",
        }],
        Engine::Older,
        &mut buf,
    )
    .unwrap();
    let mut input = FailsAtEnd(&archive[..archive.len() - 1]);
    let result = decrypt(&mut input, &mut [], &mut [], |_, _, reader| {
        io::read_exact(reader, &mut [0; 3])
    });
    assert!(matches!(result, Err(DecodeError::Io(err)) if err.to_string() == "device disconnected"));
}

#[test]
fn vxace_nondefault_keys_and_payload_gap() {
    let table_key = 0x1234_5678u32.wrapping_mul(9).wrapping_add(3);
    let data_key = 0xabcd_efdcu32;
    let mut archive = b"RGSSAD\0\x03".to_vec();
    archive.extend(0x1234_5678u32.to_le_bytes());
    for field in [45, 3, data_key, 1] {
        archive.extend((field ^ table_key).to_le_bytes());
    }
    archive.push(b'p' ^ table_key as u8);
    archive.extend(table_key.to_le_bytes());
    archive.resize(45, 0x77);
    archive.extend(
        b"abc"
            .iter()
            .zip(data_key.to_le_bytes())
            .map(|(byte, mask)| byte ^ mask),
    );
    let mut count = 0;
    decrypt(
        &mut archive.as_slice(),
        &mut [0],
        &mut [Record::default()],
        |name, size, reader| {
            assert_eq!((name, size), (&b"p"[..], 3));
            let mut data = [0; 3];
            io::read_exact(reader, &mut data)?;
            assert_eq!(&data, b"abc");
            count += 1;
            Ok::<_, io::Error>(())
        },
    )
    .unwrap();
    assert_eq!(count, 1);
}

#[cfg(feature = "alloc")]
#[test]
fn stream_writer_matches_buffered_output_across_buffer_flushes() {
    // A path longer than the writer's buffer, a payload spanning several flushes, and one ending mid word.
    let path = [b'p'; 9000];
    let data: Vec<u8> = (0..20_000u32).map(|i| i.wrapping_mul(131) as u8).collect();
    let entries = [
        ArchiveEntry {
            path: &path,
            data: &data,
        },
        ArchiveEntry {
            path: b"tail",
            data: &data[..8195],
        },
        ArchiveEntry { path: b"", data: b"x" },
    ];
    for engine in [Engine::Older, Engine::Vxace] {
        let mut streamed = Vec::<u8>::new();
        encrypt(entries, engine, &mut streamed).unwrap();
        let mut expected = vec![0; rpgmad_lib::encrypted_buffer_size(entries, engine)];
        rpgmad_lib::encrypt_to_slice(entries, engine, &mut expected).unwrap();
        assert_eq!(streamed, expected);

        let mut seen = 0;
        decrypt(
            &mut streamed.as_slice(),
            &mut [0; 9004],
            &mut [Record::default(); 3],
            |name, size, payload| {
                assert_eq!((name, size as usize), (entries[seen].path, entries[seen].data.len()));
                let mut actual = vec![0; size as usize];
                io::read_exact(payload, &mut actual)?;
                assert_eq!(actual, entries[seen].data);
                seen += 1;
                Ok::<_, io::Error>(())
            },
        )
        .unwrap();
        assert_eq!(seen, 3);
    }
}

#[cfg(all(feature = "alloc", not(miri)))]
#[test]
fn fields_straddling_the_writer_buffer_end_match_buffered_output() {
    // The path length moves the next small field (a length, size or terminator) across a multiple of the writer's
    // 8192-byte buffer. Several multiples are swept, so the buffer end is hit for any power-of-two size up to 32 KiB.
    for engine in [Engine::Older, Engine::Vxace] {
        for len in (1..=4).flat_map(|multiple| 8192 * multiple - 22..=8192 * multiple + 8) {
            let path = vec![b'p'; len];
            let entries = [
                ArchiveEntry {
                    path: &path,
                    data: b"abcde",
                },
                ArchiveEntry { path: b"n", data: b"x" },
            ];
            let mut streamed = Vec::<u8>::new();
            encrypt(entries, engine, &mut streamed).unwrap();
            let mut expected = vec![0; rpgmad_lib::encrypted_buffer_size(entries, engine)];
            rpgmad_lib::encrypt_to_slice(entries, engine, &mut expected).unwrap();
            assert_eq!(streamed, expected, "path length {len}");

            let mut seen = 0;
            decrypt(
                &mut streamed.as_slice(),
                &mut vec![0; len + 1],
                &mut [Record::default(); 2],
                |name, size, payload| {
                    assert_eq!((name, size as usize), (entries[seen].path, entries[seen].data.len()));
                    let mut actual = vec![0; size as usize];
                    io::read_exact(payload, &mut actual)?;
                    assert_eq!(actual, entries[seen].data);
                    seen += 1;
                    Ok::<_, io::Error>(())
                },
            )
            .unwrap();
            assert_eq!(seen, 2);
        }
    }
}

#[cfg(feature = "alloc")]
struct WrongSize<'a> {
    bytes: &'a [u8],
    size: usize,
}
#[cfg(feature = "alloc")]
impl EntrySource for WrongSize<'_> {
    fn path(&self) -> &[u8] {
        b"Data/map"
    }
    fn size(&self) -> usize {
        self.size
    }
    fn open(&self) -> io::Result<impl io::Read> {
        Ok(self.bytes)
    }
    fn data_slice(&self) -> Option<&[u8]> {
        Some(self.bytes)
    }
}

#[cfg(feature = "alloc")]
#[test]
fn in_memory_payload_must_match_its_declared_size() {
    for size in [3, 5] {
        let source = WrongSize { bytes: b"test", size };
        assert!(matches!(
            encrypt([&source], Engine::Vxace, &mut Vec::<u8>::new()),
            Err(EncodeError::Archive(EncryptError::ChangedEntries))
        ));
    }
}

#[cfg(feature = "std")]
#[test]
fn source_read_failure_keeps_its_kind() {
    struct FailsAfterTwo;
    impl EntrySource for FailsAfterTwo {
        fn path(&self) -> &[u8] {
            b"Data/map"
        }
        fn size(&self) -> usize {
            8
        }
        fn open(&self) -> io::Result<impl io::Read> {
            Ok(std::io::Read::chain(&b"ab"[..], FailsNow))
        }
    }
    struct FailsNow;
    impl std::io::Read for FailsNow {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk fault"))
        }
    }

    for engine in [Engine::Older, Engine::Vxace] {
        assert!(matches!(
            encrypt([&FailsAfterTwo], engine, &mut Vec::<u8>::new()),
            Err(EncodeError::Io(err)) if err.kind() == io::ErrorKind::Other
        ));
    }
}

#[test]
fn payload_failure_is_replayed_without_touching_the_reader() {
    struct Flaky<'a> {
        bytes: &'a [u8],
        split: usize,
        calls: usize,
    }
    impl io::Read for Flaky<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            match self.calls {
                // Only the metadata arrives in the first read, so the payload read is the one that fails.
                1 => {
                    let n = buf.len().min(self.split);
                    io::Read::read(&mut self.bytes, &mut buf[..n])
                }
                2 => Err(io::ErrorKind::Other.into()),
                _ => io::Read::read(&mut self.bytes, buf),
            }
        }
    }

    let mut archive_buf = [0; 64];
    let archive = rpgmad_lib::encrypt_to_slice(
        [ArchiveEntry {
            path: b"abc",
            data: b"test",
        }],
        Engine::Older,
        &mut archive_buf,
    )
    .unwrap();
    let split = archive.len() - 4;
    let mut flaky = Flaky {
        bytes: archive,
        split,
        calls: 0,
    };
    let result = decrypt(&mut flaky, &mut [0; 3], &mut [], |_, _, payload| {
        let first = io::Read::read(&mut *payload, &mut [0; 4]).unwrap_err().kind();
        let second = io::Read::read(&mut *payload, &mut [0; 4]).unwrap_err().kind();
        assert_eq!((first, second), (io::ErrorKind::Other, io::ErrorKind::Other));
        Ok::<_, io::Error>(())
    });
    assert!(
        matches!(&result, Err(DecodeError::Io(err)) if err.kind() == io::ErrorKind::Other),
        "{result:?}"
    );
    assert_eq!(flaky.calls, 2);
}

#[test]
fn write_all_retries_interruptions_and_reports_other_errors() {
    struct InterruptOnce(Vec<u8>, bool);
    impl io::Write for InterruptOnce {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.1 {
                self.1 = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
    }
    struct Broken;
    impl io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::Other.into())
        }
    }

    let mut writer = InterruptOnce(Vec::new(), false);
    io::write_all(&mut writer, b"abc").unwrap();
    assert_eq!(writer.0, b"abc");
    let broken = io::write_all(&mut Broken, b"abc").unwrap_err();
    assert_eq!(broken.kind(), io::ErrorKind::Other);
}

#[test]
fn read_exact_reports_a_short_stream_as_unexpected_eof() {
    assert_eq!(
        io::read_exact(&mut &b"ab"[..], &mut [0; 3]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn reader_claiming_more_bytes_than_asked_is_invalid_data() {
    struct Liar;
    impl io::Read for Liar {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Ok(buf.len() + 1)
        }
    }

    let result = decrypt(&mut Liar, &mut [], &mut [], |_, _, _| Ok::<_, io::Error>(()));
    assert!(matches!(result, Err(DecodeError::Io(err)) if err.kind() == io::ErrorKind::InvalidData));
}

#[test]
fn overlapping_vxace_table_cut_short_is_truncated() {
    // The overlap is found first, but the table is cut short after it, and the table error comes first (section 6).
    let entries = [
        ArchiveEntry {
            path: b"p",
            data: b"12345678",
        },
        ArchiveEntry {
            path: b"q",
            data: b"abcdefgh",
        },
    ];
    let mut archive = std::vec![0; rpgmad_lib::encrypted_buffer_size(entries, Engine::Vxace)];
    rpgmad_lib::encrypt_to_slice(entries, Engine::Vxace, &mut archive).unwrap();
    // Record 1 starts at 12 + 17; its offset field (key 3) now points into record 0's content.
    archive[29..33].copy_from_slice(&(66u32 ^ 3).to_le_bytes());
    archive.truncate(46);

    let result = decrypt(&mut &*archive, &mut [0; 3], &mut [Record::default(); 2], |_, _, _| {
        Ok::<_, ()>(())
    });
    assert!(matches!(
        result,
        Err(DecodeError::Archive(ExtractError::Truncated { offset: 46 }))
    ));
}

#[cfg(feature = "alloc")]
#[test]
fn vxace_path_split_by_a_buffer_flush_matches_buffered_output() {
    // The second path starts at an offset that is not a multiple of 4, so the flush at 8192 splits it unaligned.
    let long = std::vec![b'x'; 9000];
    let entries = [
        ArchiveEntry {
            path: b"abcde",
            data: b"1",
        },
        ArchiveEntry {
            path: &long,
            data: b"2",
        },
    ];
    let mut buffered = std::vec![0; rpgmad_lib::encrypted_buffer_size(entries, Engine::Vxace)];
    let expected = rpgmad_lib::encrypt_to_slice(entries, Engine::Vxace, &mut buffered)
        .unwrap()
        .to_vec();
    let mut streamed = Vec::new();
    encrypt(entries, Engine::Vxace, &mut streamed).unwrap();
    assert_eq!(streamed, expected);
}
