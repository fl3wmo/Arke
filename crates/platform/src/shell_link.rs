// Copyright (C) 2026 Koimsurai
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under section 7 of the license: see NOTICE.

//! Where a shortcut (`.lnk`, the MS-SHLLINK format) leads, from its bytes alone. The shell reads a
//! shortcut's icon from wherever it says, and signs in to a server on the way; so before it is
//! asked for one, the places it may take the icon from are looked at here.

/// Bits of the header's `LinkFlags`: which parts the file has.
const HAS_ID_LIST: u32 = 1;
const HAS_LINK_INFO: u32 = 1 << 1;
const HAS_NAME: u32 = 1 << 2;
const HAS_RELATIVE_PATH: u32 = 1 << 3;
const HAS_WORKING_DIR: u32 = 1 << 4;
const HAS_ARGUMENTS: u32 = 1 << 5;
const HAS_ICON_LOCATION: u32 = 1 << 6;
const IS_UNICODE: u32 = 1 << 7;

/// The extra blocks that hold a path: the target and the icon with variables in them, what the
/// shell's property store keeps, and the target as an ID list.
const ENVIRONMENT_BLOCK: u32 = 0xA000_0001;
const ICON_ENVIRONMENT_BLOCK: u32 = 0xA000_0007;
const PROPERTY_STORE_BLOCK: u32 = 0xA000_0009;
const ID_LIST_BLOCK: u32 = 0xA000_000C;

/// The header's length, which is also its first field.
const HEADER: usize = 0x4C;

/// Whether the shell might connect to a server for the icon of the shortcut with these bytes:
/// its icon or its target is on one, or the bytes can't be made out. What only describes it or is
/// handed to the program (its comment, its arguments) doesn't count.
pub fn leads_to_server(link: &[u8]) -> bool {
    look(link).unwrap_or(true)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    let bytes = bytes.get(at..)?.first_chunk::<2>()?;
    Some(usize::from(u16::from_le_bytes(*bytes)))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk::<4>()?))
}

fn len_at(bytes: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32_at(bytes, at)?).ok()
}

/// [`leads_to_server`]; `None` for what isn't a whole shortcut.
fn look(link: &[u8]) -> Option<bool> {
    if len_at(link, 0)? != HEADER {
        return None;
    }
    let flags = u32_at(link, 20)?;
    let mut rest = link.get(HEADER..)?;
    if flags & HAS_ID_LIST != 0 {
        let len = u16_at(rest, 0)?;
        if id_list(rest.get(2..2 + len)?)? {
            return Some(true);
        }
        rest = rest.get(2 + len..)?;
    }
    if flags & HAS_LINK_INFO != 0 {
        let len = len_at(rest, 0)?;
        if link_info(rest.get(..len)?)? {
            return Some(true);
        }
        rest = rest.get(len..)?;
    }
    let unit = if flags & IS_UNICODE != 0 { 2 } else { 1 };
    for part in [
        HAS_NAME,
        HAS_RELATIVE_PATH,
        HAS_WORKING_DIR,
        HAS_ARGUMENTS,
        HAS_ICON_LOCATION,
    ] {
        if flags & part == 0 {
            continue;
        }
        let end = 2 + u16_at(rest, 0)? * unit;
        let text = rest.get(2..end)?;
        if !matches!(part, HAS_NAME | HAS_ARGUMENTS) && is_on_server(text, unit) {
            return Some(true);
        }
        rest = rest.get(end..)?;
    }
    // The extra blocks, up to one too short to be one.
    while let Some(len) = len_at(rest, 0).filter(|&len| len >= 4) {
        let block = rest.get(..len)?;
        let found = match u32_at(block, 4)? {
            // The path twice: 260 bytes, then 260 UTF-16 units.
            ENVIRONMENT_BLOCK | ICON_ENVIRONMENT_BLOCK => {
                is_on_server(block.get(8..268)?, 1) || is_on_server(block.get(268..788)?, 2)
            }
            PROPERTY_STORE_BLOCK => holds_server(block.get(8..)?, 2),
            ID_LIST_BLOCK => id_list(block.get(8..)?)?,
            _ => false,
        };
        if found {
            return Some(true);
        }
        rest = rest.get(len..)?;
    }
    Some(false)
}

/// Whether the item IDs in `list` go through a server.
fn id_list(mut list: &[u8]) -> Option<bool> {
    while let Some(len) = u16_at(list, 0).filter(|&len| len != 0) {
        let item = list.get(2..len)?;
        let found = match item.first().map(|kind| kind & 0x70) {
            // A network place: a server, a share.
            Some(0x40) => true,
            // A file or folder in the item before it: its name can't lead elsewhere, and its
            // dates and short name look like anything.
            Some(0x30) => false,
            _ => holds_server(item, 1) || holds_server(item, 2),
        };
        if found {
            return Some(true);
        }
        list = list.get(len..)?;
    }
    Some(false)
}

/// Whether the `LinkInfo` part names a share, or a path on a server as a local one.
fn link_info(info: &[u8]) -> Option<bool> {
    const LOCAL_PATH: u32 = 1;
    const NETWORK_PATH: u32 = 2;
    let flags = u32_at(info, 8)?;
    if flags & NETWORK_PATH != 0 {
        return Some(true);
    }
    if flags & LOCAL_PATH == 0 {
        return Some(false);
    }
    if is_on_server(info.get(len_at(info, 16)?..)?, 1) {
        return Some(true);
    }
    // A longer header has the path in UTF-16 too.
    Some(len_at(info, 4)? >= 0x24 && is_on_server(info.get(len_at(info, 28)?..)?, 2))
}

/// The characters of `text`, `unit` bytes each, up to a NUL.
fn chars(text: &[u8], unit: usize) -> Vec<u16> {
    text.chunks_exact(unit)
        .map(|c| u16::from(c[0]) | c.get(1).map_or(0, |&high| u16::from(high) << 8))
        .take_while(|&c| c != 0)
        .collect()
}

/// Whether the path `text` starts as one on a server: with two slashes, in the NT form (`\??\`) or
/// as a `file:` address.
fn is_on_server(text: &[u8], unit: usize) -> bool {
    let text = String::from_utf16_lossy(&chars(text, unit))
        .replace('/', "\\")
        .to_ascii_lowercase();
    let path = text.trim_start_matches(|c: char| c.is_whitespace() || c.is_control() || c == '"');
    [r"\\", r"\??\", "file:"]
        .iter()
        .any(|start| path.starts_with(start))
}

/// Whether the path of a server is anywhere in `bytes`, whose layout isn't known: two slashes with
/// something behind them, but for those of a web address.
fn holds_server(bytes: &[u8], unit: usize) -> bool {
    let char_at = |at: usize| match unit {
        1 => bytes.get(at).map(|&b| u16::from(b)),
        _ => u16_at(bytes, at).and_then(|c| u16::try_from(c).ok()),
    };
    let is = |at: usize, c: u8| char_at(at) == Some(u16::from(c));
    let slash = |at: usize| is(at, b'\\') || is(at, b'/');
    let after = |at: usize, text: &[u8]| {
        at.checked_sub(text.len() * unit).is_some_and(|start| {
            text.iter()
                .enumerate()
                .all(|(i, &c)| is(start + i * unit, c))
        })
    };
    (0..bytes.len()).any(|at| {
        let next = char_at(at + 2 * unit).is_some_and(|c| c > u16::from(b' '));
        let nt = is(at, b'\\') && is(at + unit, b'?') && is(at + 2 * unit, b'?');
        let web = after(at, b"http:") || after(at, b"https:");
        nt || slash(at) && slash(at + unit) && next && !web
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn counted(text: &str) -> Vec<u8> {
        let len = u16::try_from(text.encode_utf16().count()).unwrap();
        [len.to_le_bytes().to_vec(), wide(text)].concat()
    }

    /// A shortcut with `flags` whose parts after the header are `parts`.
    fn link(flags: u32, parts: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0; HEADER];
        out[0] = 0x4C;
        out[20..24].copy_from_slice(&(flags | IS_UNICODE).to_le_bytes());
        out.extend(parts.concat());
        out.extend([0; 4]);
        out
    }

    fn block(signature: u32, data: &[u8]) -> Vec<u8> {
        let len = u32::try_from(data.len() + 8).unwrap();
        [&len.to_le_bytes(), &signature.to_le_bytes(), data].concat()
    }

    /// The two forms of a path in an environment block.
    fn both(ansi: &str, unicode: &str) -> Vec<u8> {
        let mut data = ansi.as_bytes().to_vec();
        data.resize(260, 0);
        data.extend(wide(unicode));
        data.resize(780, 0);
        data
    }

    fn items(items: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for item in items {
            out.extend(u16::try_from(item.len() + 2).unwrap().to_le_bytes());
            out.extend(*item);
        }
        out.extend([0, 0]);
        out
    }

    fn with_items(list: &[&[u8]]) -> Vec<u8> {
        let list = items(list);
        let len = u16::try_from(list.len()).unwrap().to_le_bytes().to_vec();
        link(HAS_ID_LIST, &[len, list])
    }

    const SERVERS: [&str; 7] = [
        r"\\evil\s\x.ico",
        "//evil/s/x.ico",
        r"\/evil\s\x.ico",
        r" \\evil\s\x.ico",
        r#""\\evil\s\x.ico""#,
        r"\??\UNC\evil\s\x.ico",
        "FILE://evil/s/x.ico",
    ];

    #[test]
    fn a_path_on_a_server_is_found_wherever_the_shell_may_take_the_icon_from() {
        for path in SERVERS {
            for part in [HAS_ICON_LOCATION, HAS_RELATIVE_PATH, HAS_WORKING_DIR] {
                assert!(leads_to_server(&link(part, &[counted(path)])), "{path}");
            }
            for signature in [ENVIRONMENT_BLOCK, ICON_ENVIRONMENT_BLOCK] {
                for data in [both(path, ""), both(r"C:\x.ico", path)] {
                    let link = link(0, &[block(signature, &data)]);
                    assert!(leads_to_server(&link), "{path}");
                }
            }
        }
        let store = [vec![1; 7], wide(r"\\evil\s\x.exe")].concat();
        let link = link(0, &[block(PROPERTY_STORE_BLOCK, &store)]);
        assert!(leads_to_server(&link));
    }

    #[test]
    fn a_target_on_a_server_is_found() {
        assert!(leads_to_server(&with_items(&[
            b"\x1f\x58",
            b"\xc3\x01\x85\\\\evil\\s"
        ])));
        assert!(leads_to_server(&with_items(&[b"\x2f\\\\evil\\s\0"])));
        assert!(leads_to_server(&with_items(&[b"\x61file://evil/s"])));
        let list = items(&[b"\x42\x01"]);
        assert!(leads_to_server(&link(0, &[block(ID_LIST_BLOCK, &list)])));

        let info = |flags: u32, path: &str| {
            let mut info = Vec::new();
            let len = u32::try_from(0x1C + path.len() + 1).unwrap();
            for field in [len, 0x1C, flags, 0, 0x1C, 0, 0] {
                info.extend(field.to_le_bytes());
            }
            info.extend(path.as_bytes());
            info.push(0);
            link(HAS_LINK_INFO, &[info])
        };
        assert!(leads_to_server(&info(2, "")), "a share");
        assert!(leads_to_server(&info(1, r"\\evil\s\x.exe")));
        assert!(!leads_to_server(&info(1, r"C:\x.exe")));
    }

    /// Discord's comment is its web address, and the Rockstar launcher's path has a doubled
    /// backslash in it; both keep their icons.
    #[test]
    fn what_leads_to_no_server_keeps_its_icon() {
        let link_of = |name: &str, arguments: &str, icon: &str| {
            let parts = [counted(name), counted(arguments), counted(icon)];
            link(HAS_NAME | HAS_ARGUMENTS | HAS_ICON_LOCATION, &parts)
        };
        for link in [
            link_of("Chat - https://discord.com", "", r"%LOCALAPPDATA%\app.ico"),
            link_of("", r"--open \\nas\share", r"C:\Games\Launcher\\Patcher.exe"),
            with_items(&[b"\x1f\x50", b"\x2fC:\\\0", b"\x32\0\\\\?WI3CF2~1\0"]),
            with_items(&[b"\x61https://example.com/"]),
            link(0, &[block(0xA000_0003, br"\\tracker")]),
        ] {
            assert!(!leads_to_server(&link));
        }
    }

    #[test]
    fn what_is_no_whole_shortcut_is_not_trusted() {
        assert!(leads_to_server(b""));
        assert!(leads_to_server(&[0; 200]));
        let whole = link(HAS_ICON_LOCATION, &[counted(r"C:\x.ico")]);
        assert!(!leads_to_server(&whole));
        assert!(leads_to_server(&whole[..HEADER + 6]));
    }
}
