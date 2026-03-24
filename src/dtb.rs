//! Device tree blob (DTB/FDT) operations.
//!
//! Ported from dtb.rs in the Magisk source. Supports:
//! - print: display DTB contents (compatible, model, fstab entries)
//! - test: check if DTB contains fstab/verity entries
//! - patch: remove verity flags from fstab, convert skip_initramfs to want_initramfs
//!
//! Handles concatenated DTBs (multiple FDTs in one file) by scanning for
//! the DTB magic (0xd00dfeed) and iterating over each blob.

use std::io;

use crate::format::DTB_MAGIC;
use crate::patch;

/// Iterate over concatenated DTBs in a binary blob
fn for_each_dtb(data: &[u8], mut callback: impl FnMut(usize, &[u8]) -> bool) {
    let mut pos = 0;
    let mut idx = 0;
    while pos + 8 < data.len() {
        // Search for DTB magic
        if &data[pos..pos + 4] != DTB_MAGIC {
            pos += 4;
            continue;
        }

        // Read totalsize (big-endian u32 at offset 4)
        let totalsize = u32::from_be_bytes([
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]) as usize;

        if totalsize <= 0x48 || pos + totalsize > data.len() {
            pos += 4;
            continue;
        }

        let dtb = &data[pos..pos + totalsize];
        if !callback(idx, dtb) {
            break;
        }

        pos += totalsize;
        idx += 1;
    }
}

/// Print DTB contents
pub fn dtb_print(file_path: &str) -> io::Result<()> {
    let data = std::fs::read(file_path)?;

    for_each_dtb(&data, |idx, dtb| {
        eprintln!("Printing DTB #{idx}");

        match fdt::Fdt::new(dtb) {
            Ok(fdt) => {
                // Print root compatible
                if let Some(root) = fdt.find_node("/") {
                    if let Some(compat) = root.compatible() {
                        let compats: Vec<&str> = compat.all().collect();
                        eprintln!("  compatible: {}", compats.join(", "));
                    }
                }

                // Print model
                if let Some(model) = fdt.root().properties().find(|p| p.name == "model") {
                    if let Ok(s) = std::str::from_utf8(model.value) {
                        eprintln!("  model: {}", s.trim_end_matches('\0'));
                    }
                }

                // Print all fstab entries
                for node in fdt.all_nodes() {
                    if node.name.contains("fstab") || node.name.contains("firmware") {
                        eprintln!("  node: {}", node.name);
                        for prop in node.properties() {
                            if let Ok(s) = std::str::from_utf8(prop.value) {
                                let s = s.trim_end_matches('\0');
                                if !s.is_empty() {
                                    eprintln!("    {}: {s}", prop.name);
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("  Failed to parse DTB: {e}");
            }
        }

        true // continue
    });

    Ok(())
}

/// Test DTB for fstab/verity status
pub fn dtb_test(file_path: &str) -> io::Result<bool> {
    let data = std::fs::read(file_path)?;
    let mut has_fstab = false;

    for_each_dtb(&data, |_idx, dtb| {
        if let Ok(fdt) = fdt::Fdt::new(dtb) {
            for node in fdt.all_nodes() {
                if node.name.starts_with("fstab") {
                    has_fstab = true;
                }
                for prop in node.properties() {
                    if let Ok(s) = std::str::from_utf8(prop.value) {
                        if s.contains("verify") || s.contains("avb") {
                            return true;
                        }
                    }
                }
            }
        }
        true
    });

    Ok(has_fstab)
}

/// Patch DTB: remove verity flags from fstab, convert skip_initramfs to want_initramfs
pub fn dtb_patch(file_path: &str) -> io::Result<bool> {
    let mut data = std::fs::read(file_path)?;
    let keep_verity = std::env::var("KEEPVERITY")
        .map(|v| v == "true")
        .unwrap_or(false);

    let mut patched = false;

    // Simple byte-level patching (matching upstream approach)
    // Replace "skip_initramfs" with "want_initramfs"
    let skip_init = b"skip_initramfs";
    let want_init = b"want_initramfs";
    let mut pos = 0;
    while pos + skip_init.len() <= data.len() {
        if &data[pos..pos + skip_init.len()] == skip_init {
            data[pos..pos + want_init.len()].copy_from_slice(want_init);
            eprintln!("Patch [skip_initramfs] -> [want_initramfs]");
            patched = true;
        }
        pos += 1;
    }

    // Patch verity flags in fstab entries
    if !keep_verity {
        // Find and patch fstab mount options
        // Look for common fstab patterns in the raw DTB data
        let fstab_markers = [b"fsmgr_flags" as &[u8], b"fstab" as &[u8]];
        for marker in &fstab_markers {
            let mut search_pos = 0;
            while search_pos + marker.len() < data.len() {
                if let Some(idx) = data[search_pos..]
                    .windows(marker.len())
                    .position(|w| w == *marker)
                {
                    let abs_pos = search_pos + idx;
                    // Try to find and patch verify/avb flags nearby
                    let region_end = std::cmp::min(abs_pos + 512, data.len());
                    let region = &mut data[abs_pos..region_end];
                    let new_sz = patch::patch_verity(region);
                    if new_sz < region.len() {
                        patched = true;
                    }
                    search_pos = abs_pos + marker.len();
                } else {
                    break;
                }
            }
        }
    }

    if patched {
        std::fs::write(file_path, &data)?;
    }

    Ok(patched)
}
