//! File format detection via magic byte signatures.
//!
//! Ported from magiskboot.hpp and bootimg.cpp in the Magisk source.
//! Detects boot image formats (AOSP, ChromeOS, vendor, DHTB, blob),
//! compression formats (gzip, xz, lzma, bzip2, lz4 variants), and
//! miscellaneous formats (MTK, DTB, zImage).

use std::fmt;

/// All file formats recognized by magiskboot
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Format {
    Unknown,
    // Boot image formats
    ChromeOS,
    Aosp,
    AospVendor,
    Dhtb,
    Blob,
    // Compression formats
    Gzip,
    Zopfli, // write-only; detected as Gzip on read
    Xz,
    Lzma,
    Bzip2,
    Lz4,
    Lz4Legacy,
    Lz4Lg,
    // Unsupported
    Lzop,
    // Misc
    Mtk,
    Dtb,
    ZImage,
}

// Magic byte signatures (from magiskboot.hpp)
pub const BOOT_MAGIC: &[u8] = b"ANDROID!";
pub const VENDOR_BOOT_MAGIC: &[u8] = b"VNDRBOOT";
pub const CHROMEOS_MAGIC: &[u8] = b"CHROMEOS";
pub const GZIP1_MAGIC: &[u8] = &[0x1f, 0x8b];
pub const GZIP2_MAGIC: &[u8] = &[0x1f, 0x9e];
pub const LZOP_MAGIC: &[u8] = &[0x89, 0x4c, 0x5a, 0x4f]; // "\x89LZO"
pub const XZ_MAGIC: &[u8] = &[0xfd, 0x37, 0x7a, 0x58, 0x5a]; // "\xfd7zXZ"
pub const BZIP_MAGIC: &[u8] = b"BZh";
pub const LZ4_LEG_MAGIC: &[u8] = &[0x02, 0x21, 0x4c, 0x18];
pub const LZ41_MAGIC: &[u8] = &[0x03, 0x21, 0x4c, 0x18];
pub const LZ42_MAGIC: &[u8] = &[0x04, 0x22, 0x4d, 0x18];
pub const MTK_MAGIC: &[u8] = &[0x88, 0x16, 0x88, 0x58];
pub const DTB_MAGIC: &[u8] = &[0xd0, 0x0d, 0xfe, 0xed];
pub const DHTB_MAGIC: &[u8] = &[0x44, 0x48, 0x54, 0x42, 0x01, 0x00, 0x00, 0x00];
pub const TEGRABLOB_MAGIC: &[u8] = b"-SIGNED-BY-SIGNBLOB-";
pub const ZIMAGE_MAGIC: &[u8] = &[0x18, 0x28, 0x6f, 0x01];
pub const SEANDROID_MAGIC: &[u8] = b"SEANDROIDENFORCE";
pub const LG_BUMP_MAGIC: &[u8] = &[
    0x41, 0xa9, 0xe4, 0x67, 0x74, 0x4d, 0x1d, 0x1b, 0xa4, 0x29, 0xf2, 0xec, 0xea, 0x65, 0x52,
    0x79,
];
pub const AVB_FOOTER_MAGIC: &[u8] = b"AVBf";
pub const AVB_MAGIC: &[u8] = b"AVB0";

// File names used during unpack/repack
pub const HEADER_FILE: &str = "header";
pub const KERNEL_FILE: &str = "kernel";
pub const RAMDISK_FILE: &str = "ramdisk.cpio";
pub const VND_RAMDISK_DIR: &str = "vendor_ramdisk";
pub const SECOND_FILE: &str = "second";
pub const EXTRA_FILE: &str = "extra";
pub const KER_DTB_FILE: &str = "kernel_dtb";
pub const RECV_DTBO_FILE: &str = "recovery_dtbo";
pub const DTB_FILE: &str = "dtb";
pub const BOOTCONFIG_FILE: &str = "bootconfig";
pub const NEW_BOOT: &str = "new-boot.img";

fn buf_match(buf: &[u8], magic: &[u8]) -> bool {
    buf.len() >= magic.len() && &buf[..magic.len()] == magic
}

/// Heuristic check for LZMA format (no magic, uses header structure)
fn guess_lzma(buf: &[u8]) -> bool {
    if buf.len() <= 13 {
        return false;
    }
    // First byte: (pb * 5 + lp) * 9 + lc, typically 0x5d
    if buf[0] != 0x5d {
        return false;
    }
    // Bytes 1-4: dict size, must be power of 2
    let dict_sz = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if dict_sz == 0 || (dict_sz & (dict_sz - 1)) != 0 {
        return false;
    }
    // Bytes 5-12: all 0xFF (uncompressed size = -1 = unknown)
    buf[5..13] == [0xff; 8]
}

/// Detect file format from the first bytes of a buffer
pub fn check_fmt(buf: &[u8]) -> Format {
    if buf_match(buf, CHROMEOS_MAGIC) {
        Format::ChromeOS
    } else if buf_match(buf, BOOT_MAGIC) {
        Format::Aosp
    } else if buf_match(buf, VENDOR_BOOT_MAGIC) {
        Format::AospVendor
    } else if buf_match(buf, GZIP1_MAGIC) || buf_match(buf, GZIP2_MAGIC) {
        Format::Gzip
    } else if buf_match(buf, LZOP_MAGIC) {
        Format::Lzop
    } else if buf_match(buf, XZ_MAGIC) {
        Format::Xz
    } else if guess_lzma(buf) {
        Format::Lzma
    } else if buf_match(buf, BZIP_MAGIC) {
        Format::Bzip2
    } else if buf_match(buf, LZ41_MAGIC) || buf_match(buf, LZ42_MAGIC) {
        Format::Lz4
    } else if buf_match(buf, LZ4_LEG_MAGIC) {
        Format::Lz4Legacy
    } else if buf_match(buf, MTK_MAGIC) {
        Format::Mtk
    } else if buf_match(buf, DTB_MAGIC) {
        Format::Dtb
    } else if buf_match(buf, DHTB_MAGIC) {
        Format::Dhtb
    } else if buf_match(buf, TEGRABLOB_MAGIC) {
        Format::Blob
    } else if buf.len() >= 0x28 && &buf[0x24..0x28] == ZIMAGE_MAGIC {
        Format::ZImage
    } else {
        Format::Unknown
    }
}

/// Detect format, distinguishing LZ4_Legacy from LZ4_LG
pub fn check_fmt_lg(buf: &[u8]) -> Format {
    let fmt = check_fmt(buf);
    if fmt == Format::Lz4Legacy {
        // Check if it's actually LZ4_LG by walking the blocks
        let mut off: usize = 4;
        while off + 4 <= buf.len() {
            let block_sz =
                u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            off += 4;
            if off + block_sz > buf.len() {
                return Format::Lz4Lg;
            }
            off += block_sz;
        }
    }
    fmt
}

impl Format {
    pub fn ext(&self) -> &'static str {
        match self {
            Self::Gzip | Self::Zopfli => "gz",
            Self::Lzop => "lzo",
            Self::Xz => "xz",
            Self::Lzma => "lzma",
            Self::Bzip2 => "bz2",
            Self::Lz4 | Self::Lz4Legacy | Self::Lz4Lg => "lz4",
            _ => "",
        }
    }

    pub fn is_compressed(&self) -> bool {
        matches!(
            self,
            Self::Gzip
                | Self::Zopfli
                | Self::Xz
                | Self::Lzma
                | Self::Bzip2
                | Self::Lz4
                | Self::Lz4Legacy
                | Self::Lz4Lg
        )
    }

    pub fn is_compressed_any(&self) -> bool {
        self.is_compressed() || matches!(self, Self::Lzop)
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => write!(f, "raw"),
            Self::ChromeOS => write!(f, "chromeos"),
            Self::Aosp => write!(f, "aosp"),
            Self::AospVendor => write!(f, "aosp_vendor"),
            Self::Dhtb => write!(f, "dhtb"),
            Self::Blob => write!(f, "blob"),
            Self::Gzip => write!(f, "gzip"),
            Self::Zopfli => write!(f, "zopfli"),
            Self::Xz => write!(f, "xz"),
            Self::Lzma => write!(f, "lzma"),
            Self::Bzip2 => write!(f, "bzip2"),
            Self::Lz4 => write!(f, "lz4"),
            Self::Lz4Legacy => write!(f, "lz4_legacy"),
            Self::Lz4Lg => write!(f, "lz4_lg"),
            Self::Lzop => write!(f, "lzop"),
            Self::Mtk => write!(f, "mtk"),
            Self::Dtb => write!(f, "dtb"),
            Self::ZImage => write!(f, "zimage"),
        }
    }
}

impl std::str::FromStr for Format {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "gzip" => Ok(Self::Gzip),
            "zopfli" => Ok(Self::Zopfli),
            "xz" => Ok(Self::Xz),
            "lzma" => Ok(Self::Lzma),
            "bzip2" => Ok(Self::Bzip2),
            "lz4" => Ok(Self::Lz4),
            "lz4_legacy" => Ok(Self::Lz4Legacy),
            "lz4_lg" => Ok(Self::Lz4Lg),
            _ => Err(format!("Unknown format: {s}")),
        }
    }
}

pub fn supported_formats() -> &'static str {
    "gzip zopfli xz lzma bzip2 lz4 lz4_legacy lz4_lg"
}
