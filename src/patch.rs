//! Verity/encryption pattern removal and hex patching.
//!
//! Ported from patch.rs in the Magisk source. Provides:
//! - `patch_verity()`: removes verify, avb, avb_keys, fsverity flags from fstab
//! - `patch_encryption()`: removes forceencrypt, forcefdeorfbe, fileencryption flags
//! - `hexpatch()`: searches for a hex pattern in a binary file and replaces it
//!
//! Pattern removal works by scanning the buffer for known keywords (optionally
//! preceded by a comma), consuming any "=value" suffix, and shifting remaining
//! bytes left to close the gap. The freed tail is zero-filled.

use std::io;

/// Remove verity-related patterns from a buffer.
/// Returns the new effective size of the buffer.
pub fn patch_verity(buf: &mut [u8]) -> usize {
    remove_pattern(buf, match_verity)
}

/// Remove encryption-related patterns from a buffer.
/// Returns the new effective size of the buffer.
pub fn patch_encryption(buf: &mut [u8]) -> usize {
    remove_pattern(buf, match_encryption)
}

fn match_verity(buf: &[u8]) -> Option<usize> {
    match_patterns(
        buf,
        &[
            b"verifyatboot",
            b"verify",
            b"avb_keys",
            b"avb",
            b"support_scfs",
            b"fsverity",
        ],
    )
}

fn match_encryption(buf: &[u8]) -> Option<usize> {
    match_patterns(
        buf,
        &[b"forceencrypt", b"forcefdeorfbe", b"fileencryption"],
    )
}

/// Match any of the given patterns at the start of buf, optionally preceded by a comma.
/// If matched, also consumes any "=value" that follows.
/// Returns the total length to remove, or None.
fn match_patterns(buf: &[u8], patterns: &[&[u8]]) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }

    let skip_comma = if buf[0] == b',' { 1 } else { 0 };
    let rest = &buf[skip_comma..];
    if rest.is_empty() {
        return None;
    }

    for pat in patterns {
        if rest.starts_with(pat) {
            let mut len = skip_comma + pat.len();
            // Also consume "=..." until whitespace or null
            if len < buf.len() && buf[len] == b'=' {
                while len < buf.len() && !b" \n\0".contains(&buf[len]) {
                    len += 1;
                }
            }
            return Some(len);
        }
    }

    None
}

/// Remove all occurrences of a pattern from buf in-place.
/// Zero-fills the removed region. Returns the new effective size.
fn remove_pattern(buf: &mut [u8], matcher: fn(&[u8]) -> Option<usize>) -> usize {
    let mut write = 0usize;
    let mut read = 0usize;
    let orig_len = buf.len();

    while read < orig_len {
        if let Some(len) = matcher(&buf[read..]) {
            let skipped = &buf[read..read + len];
            if let Ok(s) = std::str::from_utf8(skipped) {
                eprintln!("Remove pattern [{s}]");
            }
            read += len;
        } else {
            buf[write] = buf[read];
            write += 1;
            read += 1;
        }
    }

    // Zero-fill the rest
    for b in &mut buf[write..] {
        *b = 0;
    }

    write
}

/// Parse hex string to bytes
fn hex2byte(hex: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.chunks(2) {
        if chunk.len() != 2 {
            break;
        }
        let high = hex_digit(chunk[0]);
        let low = hex_digit(chunk[1]);
        if let (Some(h), Some(l)) = (high, low) {
            v.push((h << 4) | l);
        } else {
            break;
        }
    }
    v
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Apply a hex pattern patch to a file.
/// Searches for `from` pattern and replaces with `to` pattern.
pub fn hexpatch(file_path: &str, from_hex: &str, to_hex: &str) -> io::Result<bool> {
    let mut data = std::fs::read(file_path)?;
    let pattern = hex2byte(from_hex.as_bytes());
    let replacement = hex2byte(to_hex.as_bytes());

    let mut found = false;
    let mut pos = 0;
    while pos + pattern.len() <= data.len() {
        if &data[pos..pos + pattern.len()] == pattern.as_slice() {
            eprintln!(
                "Patch @ {:#010X} [{from_hex}] -> [{to_hex}]",
                pos
            );
            // Zero the pattern area then write replacement
            for b in &mut data[pos..pos + pattern.len()] {
                *b = 0;
            }
            let copy_len = std::cmp::min(replacement.len(), pattern.len());
            data[pos..pos + copy_len].copy_from_slice(&replacement[..copy_len]);
            found = true;
            pos += pattern.len();
        } else {
            pos += 1;
        }
    }

    if found {
        std::fs::write(file_path, &data)?;
    }

    Ok(found)
}
