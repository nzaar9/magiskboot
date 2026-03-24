//! Multi-format compression and decompression engine.
//!
//! Ported from compress.rs in the Magisk source. Supports:
//! - Gzip (via flate2 with zlib-ng backend)
//! - XZ and LZMA (via lzma-rs, pure Rust)
//! - Bzip2 (via bzip2 crate)
//! - LZ4 frame format (via lz4_flex, pure Rust)
//! - LZ4 legacy block format (Android-specific, custom implementation)
//! - LZ4 LG variant (legacy with uncompressed size trailer)
//!
//! The LZ4 legacy format is used by Android boot images and consists of
//! a 4-byte magic (0x184c2102) followed by [block_size:4][compressed_data]
//! chunks, each up to 8MB uncompressed.

use std::io::{self, Read, Write};

use crate::format::Format;

/// LZ4 legacy block magic
const LZ4_LEGACY_MAGIC: u32 = 0x184c2102;
/// LZ4 legacy block size (8 MB)
const LZ4_BLOCK_SIZE: usize = 8 * 1024 * 1024;

// ─── Encoding ────────────────────────────────────────────────────────────────

pub fn compress(fmt: Format, input: &[u8], output: &mut dyn Write) -> io::Result<()> {
    match fmt {
        Format::Gzip | Format::Zopfli => {
            // Use standard gzip (zopfli is much slower, use gzip for host tool)
            let mut enc = flate2::write::GzEncoder::new(output, flate2::Compression::best());
            enc.write_all(input)?;
            enc.finish()?;
            Ok(())
        }
        Format::Xz => {
            let mut out_buf = Vec::new();
            lzma_rs::xz_compress(&mut io::Cursor::new(input), &mut out_buf)?;
            output.write_all(&out_buf)?;
            Ok(())
        }
        Format::Lzma => {
            let mut out_buf = Vec::new();
            lzma_rs::lzma_compress(&mut io::Cursor::new(input), &mut out_buf)?;
            output.write_all(&out_buf)?;
            Ok(())
        }
        Format::Bzip2 => {
            let mut enc = bzip2::write::BzEncoder::new(output, bzip2::Compression::best());
            enc.write_all(input)?;
            enc.finish()?;
            Ok(())
        }
        Format::Lz4 => {
            // LZ4 frame format
            let mut enc = lz4_flex::frame::FrameEncoder::new(output);
            enc.write_all(input)?;
            enc.finish()?;
            Ok(())
        }
        Format::Lz4Legacy | Format::Lz4Lg => {
            encode_lz4_legacy(input, output, fmt == Format::Lz4Lg)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Unsupported compression format: {fmt}"),
        )),
    }
}

/// Encode LZ4 legacy block format (used by Android boot images)
/// Format: [magic:4][block_sz:4][compressed_data]... [total_size_trailer:4]? (LG only)
fn encode_lz4_legacy(input: &[u8], output: &mut dyn Write, lg: bool) -> io::Result<()> {
    // Write magic
    output.write_all(&LZ4_LEGACY_MAGIC.to_le_bytes())?;

    let mut pos = 0;
    while pos < input.len() {
        let end = std::cmp::min(pos + LZ4_BLOCK_SIZE, input.len());
        let block = &input[pos..end];

        let compressed = lz4_flex::compress(block);
        output.write_all(&(compressed.len() as u32).to_le_bytes())?;
        output.write_all(&compressed)?;

        pos = end;
    }

    if lg {
        // LZ4_LG has a 4-byte uncompressed size trailer
        output.write_all(&(input.len() as u32).to_le_bytes())?;
    }

    Ok(())
}

// ─── Decoding ────────────────────────────────────────────────────────────────

pub fn decompress(fmt: Format, input: &[u8], output: &mut dyn Write) -> io::Result<()> {
    match fmt {
        Format::Gzip | Format::Zopfli => {
            let mut dec = flate2::read::GzDecoder::new(input);
            io::copy(&mut dec, output)?;
            Ok(())
        }
        Format::Xz => {
            let mut out_buf = Vec::new();
            lzma_rs::xz_decompress(&mut io::Cursor::new(input), &mut out_buf)?;
            output.write_all(&out_buf)?;
            Ok(())
        }
        Format::Lzma => {
            let mut out_buf = Vec::new();
            lzma_rs::lzma_decompress(&mut io::Cursor::new(input), &mut out_buf)?;
            output.write_all(&out_buf)?;
            Ok(())
        }
        Format::Bzip2 => {
            let mut dec = bzip2::read::BzDecoder::new(input);
            io::copy(&mut dec, output)?;
            Ok(())
        }
        Format::Lz4 => {
            let mut dec = lz4_flex::frame::FrameDecoder::new(input);
            io::copy(&mut dec, output)?;
            Ok(())
        }
        Format::Lz4Legacy | Format::Lz4Lg => decode_lz4_legacy(input, output),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Unsupported decompression format: {fmt}"),
        )),
    }
}

/// Decode LZ4 legacy block format
fn decode_lz4_legacy(input: &[u8], output: &mut dyn Write) -> io::Result<()> {
    if input.len() < 4 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "LZ4 data too short"));
    }

    let mut pos: usize = 4; // Skip magic

    while pos + 4 <= input.len() {
        let block_sz =
            u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
                as usize;
        pos += 4;

        if block_sz == 0 {
            break;
        }

        if pos + block_sz > input.len() {
            // Might be the LG trailer
            break;
        }

        let block = &input[pos..pos + block_sz];
        let decompressed = lz4_flex::decompress(block, LZ4_BLOCK_SIZE)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        output.write_all(&decompressed)?;

        pos += block_sz;
    }

    Ok(())
}

/// Auto-detect format from bytes and decompress
pub fn decompress_auto(input: &[u8], output: &mut dyn Write) -> io::Result<Format> {
    let fmt = crate::format::check_fmt_lg(input);
    if !fmt.is_compressed() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Input is not compressed (detected: {fmt})"),
        ));
    }
    decompress(fmt, input, output)?;
    Ok(fmt)
}

// ─── CLI commands ────────────────────────────────────────────────────────────

pub fn compress_cmd(fmt: Format, input_path: &str, output_path: Option<&str>) -> io::Result<()> {
    let data = if input_path == "-" {
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf)?;
        buf
    } else {
        std::fs::read(input_path)?
    };

    let out_path = match output_path {
        Some(p) => p.to_string(),
        None => {
            if input_path == "-" {
                "-".to_string()
            } else {
                format!("{}.{}", input_path, fmt.ext())
            }
        }
    };

    if out_path == "-" {
        compress(fmt, &data, &mut io::stdout().lock())?;
    } else {
        let mut file = std::fs::File::create(&out_path)?;
        compress(fmt, &data, &mut file)?;
        eprintln!("Compressed to [{out_path}]");
    }

    Ok(())
}

pub fn decompress_cmd(input_path: &str, output_path: Option<&str>) -> io::Result<()> {
    let data = if input_path == "-" {
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf)?;
        buf
    } else {
        std::fs::read(input_path)?
    };

    let fmt = crate::format::check_fmt_lg(&data);
    if !fmt.is_compressed() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Input is not compressed (detected: {fmt})"),
        ));
    }

    let out_path = match output_path {
        Some(p) => p.to_string(),
        None => {
            if input_path == "-" {
                "-".to_string()
            } else {
                // Strip compression extension
                let ext = format!(".{}", fmt.ext());
                if input_path.ends_with(&ext) {
                    input_path[..input_path.len() - ext.len()].to_string()
                } else {
                    format!("{input_path}.raw")
                }
            }
        }
    };

    if out_path == "-" {
        decompress(fmt, &data, &mut io::stdout().lock())?;
    } else {
        let mut file = std::fs::File::create(&out_path)?;
        decompress(fmt, &data, &mut file)?;
        eprintln!("Decompressed to [{out_path}]");
    }

    Ok(())
}
