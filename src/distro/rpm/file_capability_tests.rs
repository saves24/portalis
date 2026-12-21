use super::*;
use std::collections::BTreeMap;

fn header_with(entries: &[(u32, HeaderEntry)], data: &[u8]) -> Header {
    let mut map = BTreeMap::new();
    for (tag, entry) in entries {
        map.insert(
            *tag,
            HeaderEntry {
                kind: entry.kind,
                offset: entry.offset,
                count: entry.count,
            },
        );
    }
    Header {
        entries: map,
        data: data.to_vec(),
    }
}

fn payload_file(path: &str) -> crate::archive::RpmPayloadFile {
    crate::archive::RpmPayloadFile {
        path: path.into(),
        mode: 0o100755,
        size: 0,
        mtime: 0,
        link_target: None,
        device: 0,
        inode: 0,
        user: "root".into(),
        group: "root".into(),
    }
}

#[test]
fn empty_filexattrsx_is_legal_but_nonempty_is_rejected() {
    let empty = header_with(
        &[(
            TAG_FILEXATTRSX,
            HeaderEntry {
                kind: 4,
                offset: 0,
                count: 0,
            },
        )],
        &[],
    );
    assert!(empty.file_capabilities(&[]).unwrap().is_empty());

    let nonempty = header_with(
        &[(
            TAG_FILEXATTRSX,
            HeaderEntry {
                kind: 4,
                offset: 0,
                count: 1,
            },
        )],
        &[0u8; 4],
    );
    let error = nonempty.file_capabilities(&[]).unwrap_err().to_string();
    assert!(error.contains("cannot"), "{error}");
}

#[test]
fn capability_dictionary_is_rejected_and_filecaps_are_parsed() {
    let dict = b"security.capability\0";
    let header = header_with(
        &[
            (
                TAG_XATTRSDICT,
                HeaderEntry {
                    kind: 8,
                    offset: 0,
                    count: 1,
                },
            ),
            (
                TAG_FILEXATTRSX,
                HeaderEntry {
                    kind: 4,
                    offset: 0,
                    count: 0,
                },
            ),
        ],
        dict,
    );
    assert!(header.file_capabilities(&[]).is_err());

    let caps = b"cap_net_raw=ep\0\0";
    let header = header_with(
        &[(
            TAG_FILECAPS,
            HeaderEntry {
                kind: 8,
                offset: 0,
                count: 2,
            },
        )],
        caps,
    );
    let files = vec![
        payload_file("/usr/bin/arping"),
        payload_file("/usr/bin/ping"),
    ];
    let parsed = header.file_capabilities(&files).unwrap();
    let value = parsed.get("/usr/bin/arping").unwrap();
    let decoded = crate::file_capability::exec_capabilities(value).unwrap();
    assert!(decoded.effective);
    assert_eq!(decoded.permitted, [1 << 13, 0]);
    assert!(!parsed.contains_key("/usr/bin/ping"));

    let ineffective = b"cap_net_raw=p\0";
    let header = header_with(
        &[(
            TAG_FILECAPS,
            HeaderEntry {
                kind: 8,
                offset: 0,
                count: 1,
            },
        )],
        ineffective,
    );
    let parsed = header.file_capabilities(&files[..1]).unwrap();
    let decoded =
        crate::file_capability::exec_capabilities(parsed.get("/usr/bin/arping").unwrap()).unwrap();
    assert!(!decoded.effective);
    assert_eq!(decoded.permitted, [1 << 13, 0]);
}
