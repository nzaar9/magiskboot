//! magiskboot — Cross-platform Android boot image tool
//!
//! A pure Rust reimplementation of magiskboot from Magisk by topjohnwu.
//! Supports all major magiskboot operations: unpack/repack boot images,
//! manipulate CPIO ramdisk archives, compress/decompress, sign/verify,
//! patch verity/encryption, extract OTA payloads, and operate on DTBs.
//!
//! Runs natively on Linux, macOS, and Windows — no Android emulator needed.

#![allow(dead_code)]

use std::process;

mod bootimg;   // Boot image parsing, unpack/repack (ported from bootimg.cpp)
mod compress;  // Multi-format compression/decompression (gzip, xz, lzma, bzip2, lz4)
mod cpio;      // CPIO newc archive manipulation (add, rm, patch, backup, restore, etc.)
mod dtb;       // Device tree blob operations (print, test, patch)
mod format;    // File format detection via magic bytes
mod patch;     // Verity/encryption pattern removal and hex patching
mod payload;   // Android OTA payload.bin partition extraction
mod sign;      // AVB 1.0 boot image signing and verification

/// Print full usage/help text to stderr.
fn print_usage() {
    eprintln!(
        r#"magiskboot - Cross-platform Android boot image tool
(Ported from Magisk by topjohnwu)

Usage: magiskboot <action> [args...]

Supported actions:
  unpack [-n] [-h] <bootimg>
    Unpack <bootimg> to its components in the current directory.
    -n: do not decompress kernel/ramdisk/extra
    -h: dump header to file

  repack [-n] <bootimg> [outimg]
    Repack boot image components to [outimg] (default: new-boot.img).
    -n: do not recompress

  verify <bootimg>
    Check AVB 1.0 signature of <bootimg>.

  sign <bootimg> [name] [cert.pem] [key.pk8]
    Sign <bootimg> with AVB 1.0 signature.

  extract <payload.bin> [partition] [outfile]
    Extract partition from payload.bin.

  hexpatch <file> <hexpattern1> <hexpattern2>
    Search <hexpattern1> in <file> and replace with <hexpattern2>.

  cpio <incpio> [commands...]
    Modify cpio archive in-place. Supported commands:
      test                    Return status flags for Magisk patching
      exists <entry>          Return 0 if <entry> exists, else 1
      ls [-r] [path]          List entries (optionally recursive)
      add <mode> <entry> <file>  Add <file> as <entry> with <mode>
      mkdir <mode> <dir>      Create directory
      ln <entry> <target>     Create symlink
      rm [-r] <entry>         Remove entry (optionally recursive)
      mv <from> <to>          Move/rename entry
      extract [entry] [dest]  Extract entry or all entries
      patch                   Remove verity/encryption from fstab
      backup <orig>           Backup original ramdisk
      restore                 Restore from backup

  dtb <file> <action>
    Operate on DTB files. Actions: print, test, patch

  split [-n] <file>
    Split kernel+dtb image. -n: do not decompress

  sha1 <file>
    Print SHA1 checksum of <file>.

  compress[=format] <infile> [outfile]
    Compress <infile> with [format].
    Supported: gzip xz lzma bzip2 lz4 lz4_legacy lz4_lg

  decompress <infile> [outfile]
    Auto-detect format and decompress <infile>.

  cleanup
    Remove unpacked boot image files.
"#
    );
}

/// Entry point: parse the first argument as the action and dispatch.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(1);
    }

    let action = &args[1];
    let result = run_action(action, &args[2..]);

    match result {
        Ok(code) => process::exit(code),
        Err(e) => {
            eprintln!("! Error: {e}");
            process::exit(1);
        }
    }
}

/// Dispatch an action string to the appropriate module handler.
/// Returns an exit code (0 = success) or an error.
fn run_action(action: &str, args: &[String]) -> Result<i32, Box<dyn std::error::Error>> {
    // Handle "compress=format" syntax (e.g. "compress=xz")
    if action.starts_with("compress") {
        if let Some(fmt_str) = action.strip_prefix("compress=") {
            let fmt: format::Format = fmt_str.parse().map_err(|e: String| e)?;
            let input = args.first().map(|s| s.as_str()).unwrap_or("-");
            let output = args.get(1).map(|s| s.as_str());
            compress::compress_cmd(fmt, input, output)?;
            return Ok(0);
        } else if action == "compress" {
            if args.is_empty() {
                return Err("Usage: compress[=format] <infile> [outfile]".into());
            }
            let fmt = format::Format::Gzip;
            compress::compress_cmd(fmt, &args[0], args.get(1).map(|s| s.as_str()))?;
            return Ok(0);
        }
    }

    match action {
        // Unpack a boot image into its constituent parts (kernel, ramdisk, dtb, etc.)
        "unpack" => {
            let mut skip_decomp = false;
            let mut hdr = false;
            let mut img_path = None;

            for arg in args {
                match arg.as_str() {
                    "-n" => skip_decomp = true,
                    "-h" => hdr = true,
                    _ => img_path = Some(arg.as_str()),
                }
            }

            let img = img_path.ok_or("Usage: unpack [-n] [-h] <bootimg>")?;
            let code = bootimg::unpack(img, skip_decomp, hdr)?;
            Ok(code)
        }

        // Repack previously unpacked components back into a boot image
        "repack" => {
            let mut skip_comp = false;
            let mut positional = Vec::new();

            for arg in args {
                match arg.as_str() {
                    "-n" => skip_comp = true,
                    _ => positional.push(arg.as_str()),
                }
            }

            if positional.is_empty() {
                return Err("Usage: repack [-n] <bootimg> [outimg]".into());
            }
            let src = positional[0];
            let out = if positional.len() > 1 { positional[1] } else { format::NEW_BOOT };
            bootimg::repack(src, out, skip_comp)?;
            Ok(0)
        }

        // Verify AVB 1.0 signature on a boot image
        "verify" => {
            if args.is_empty() {
                return Err("Usage: verify <bootimg>".into());
            }
            let valid = sign::verify_boot_image(&args[0])?;
            Ok(if valid { 0 } else { 1 })
        }

        // Sign a boot image with AVB 1.0 (uses embedded verity keys by default)
        "sign" => {
            if args.is_empty() {
                return Err("Usage: sign <bootimg> [name] [cert] [key]".into());
            }
            sign::sign_boot_image(
                &args[0],
                args.get(1).map(|s| s.as_str()),
                args.get(2).map(|s| s.as_str()),
                args.get(3).map(|s| s.as_str()),
            )?;
            Ok(0)
        }

        // Extract a partition (boot/init_boot) from an Android OTA payload.bin
        "extract" => {
            if args.is_empty() {
                return Err("Usage: extract <payload.bin> [partition] [outfile]".into());
            }
            payload::extract_boot_from_payload(
                &args[0],
                args.get(1).map(|s| s.as_str()),
                args.get(2).map(|s| s.as_str()),
            )?;
            Ok(0)
        }

        // Search for a hex pattern in a binary file and replace it
        "hexpatch" => {
            if args.len() < 3 {
                return Err("Usage: hexpatch <file> <hexpattern1> <hexpattern2>".into());
            }
            let found = patch::hexpatch(&args[0], &args[1], &args[2])?;
            Ok(if found { 0 } else { 1 })
        }

        // Manipulate a CPIO archive in-place with one or more subcommands
        "cpio" => {
            if args.is_empty() {
                return Err("Usage: cpio <incpio> [commands...]".into());
            }
            let file = &args[0];
            let cmds: Vec<String> = args[1..].to_vec();
            cpio::cpio_commands(file, &cmds)?;
            Ok(0)
        }

        // Operate on device tree blob files
        "dtb" => {
            if args.len() < 2 {
                return Err("Usage: dtb <file> <action> (print|test|patch)".into());
            }
            match args[1].as_str() {
                "print" => { dtb::dtb_print(&args[0])?; Ok(0) }
                "test" => { let r = dtb::dtb_test(&args[0])?; Ok(if r { 0 } else { 1 }) }
                "patch" => { let r = dtb::dtb_patch(&args[0])?; Ok(if r { 0 } else { 1 }) }
                other => Err(format!("Unknown dtb action: {other}").into()),
            }
        }

        // Split a combined kernel+dtb image into separate files
        "split" => {
            let mut skip_decomp = false;
            let mut file = None;

            for arg in args {
                match arg.as_str() {
                    "-n" => skip_decomp = true,
                    _ => file = Some(arg.as_str()),
                }
            }

            let f = file.ok_or("Usage: split [-n] <file>")?;
            let code = bootimg::split_image_dtb(f, skip_decomp)?;
            Ok(code)
        }

        // Print SHA1 hash of a file
        "sha1" => {
            if args.is_empty() {
                return Err("Usage: sha1 <file>".into());
            }
            sign::sha1_cmd(&args[0])?;
            Ok(0)
        }

        // Auto-detect format and decompress a file
        "decompress" => {
            if args.is_empty() {
                return Err("Usage: decompress <infile> [outfile]".into());
            }
            compress::decompress_cmd(&args[0], args.get(1).map(|s| s.as_str()))?;
            Ok(0)
        }

        // Remove all files created by unpack
        "cleanup" => {
            bootimg::cleanup();
            Ok(0)
        }

        "--help" | "-h" | "help" => {
            print_usage();
            Ok(0)
        }

        _ => {
            eprintln!("Unknown action: {action}");
            print_usage();
            Ok(1)
        }
    }
}
