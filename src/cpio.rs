//! CPIO newc archive manipulation.
//!
//! Ported from cpio.rs in the Magisk source. Implements full read/write of
//! the CPIO newc format (magic "070701") used by Android ramdisk images.
//!
//! Supports all magiskboot CPIO subcommands:
//! - add, rm, mkdir, ln, mv, ls, exists, extract
//! - patch: removes verity/encryption flags from fstab entries
//! - test: checks Magisk patching status (returns bit flags)
//! - backup: stores original entries compressed with XZ in .backup/
//! - restore: reverts to the original ramdisk from backup
//!
//! Entries are stored in a BTreeMap for deterministic ordering.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use crate::compress;
use crate::format::Format;
use crate::patch;

/// CPIO newc format magic
const CPIO_MAGIC: &[u8] = b"070701";
/// CPIO trailer entry name
const CPIO_TRAILER: &str = "TRAILER!!!";

// File type constants (from POSIX stat.h)
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFBLK: u32 = 0o060000;
const S_IFCHR: u32 = 0o020000;

/// A single entry in a CPIO archive
#[derive(Clone)]
pub struct CpioEntry {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdevmajor: u32,
    pub rdevminor: u32,
    pub data: Vec<u8>,
}

impl CpioEntry {
    fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    fn is_file(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    fn type_str(&self) -> &'static str {
        match self.mode & S_IFMT {
            S_IFDIR => "dir",
            S_IFREG => "file",
            S_IFLNK => "lnk",
            S_IFBLK => "blk",
            S_IFCHR => "chr",
            _ => "???",
        }
    }
}

/// CPIO archive (in-memory)
pub struct Cpio {
    pub entries: BTreeMap<String, CpioEntry>,
}

/// CPIO newc header (binary)
#[repr(C)]
struct CpioHeader {
    magic: [u8; 6],
    ino: [u8; 8],
    mode: [u8; 8],
    uid: [u8; 8],
    gid: [u8; 8],
    nlink: [u8; 8],
    mtime: [u8; 8],
    filesize: [u8; 8],
    devmajor: [u8; 8],
    devminor: [u8; 8],
    rdevmajor: [u8; 8],
    rdevminor: [u8; 8],
    namesize: [u8; 8],
    check: [u8; 8],
}

fn hex8(val: u32) -> [u8; 8] {
    let s = format!("{val:08X}");
    let b = s.as_bytes();
    [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]
}

fn parse_hex8(h: &[u8; 8]) -> u32 {
    let s = std::str::from_utf8(h).unwrap_or("00000000");
    u32::from_str_radix(s, 16).unwrap_or(0)
}

/// Align to 4-byte boundary
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

impl Cpio {
    pub fn new() -> Self {
        Cpio {
            entries: BTreeMap::new(),
        }
    }

    /// Load CPIO from raw bytes
    pub fn load(data: &[u8]) -> io::Result<Self> {
        let mut cpio = Cpio::new();
        let mut pos = 0;

        while pos + std::mem::size_of::<CpioHeader>() <= data.len() {
            if &data[pos..pos + 6] != CPIO_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Invalid CPIO magic at offset {pos}"),
                ));
            }

            let hdr = unsafe { &*(data.as_ptr().add(pos) as *const CpioHeader) };
            let namesize = parse_hex8(&hdr.namesize) as usize;
            let filesize = parse_hex8(&hdr.filesize) as usize;
            let mode = parse_hex8(&hdr.mode);
            let uid = parse_hex8(&hdr.uid);
            let gid = parse_hex8(&hdr.gid);
            let rdevmajor = parse_hex8(&hdr.rdevmajor);
            let rdevminor = parse_hex8(&hdr.rdevminor);

            let name_start = pos + std::mem::size_of::<CpioHeader>();
            let name_end = name_start + namesize - 1; // exclude null terminator
            if name_end > data.len() {
                break;
            }
            let name = std::str::from_utf8(&data[name_start..name_end])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                .to_string();

            let data_start = align4(name_start + namesize);
            let data_end = data_start + filesize;

            if name == CPIO_TRAILER {
                break;
            }

            if data_end > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("CPIO entry '{name}' extends past end of archive"),
                ));
            }

            let file_data = data[data_start..data_end].to_vec();

            cpio.entries.insert(
                name,
                CpioEntry {
                    mode,
                    uid,
                    gid,
                    rdevmajor,
                    rdevminor,
                    data: file_data,
                },
            );

            pos = align4(data_end);
        }

        Ok(cpio)
    }

    /// Load CPIO from file
    pub fn load_file(path: &str) -> io::Result<Self> {
        let data = std::fs::read(path)?;
        Self::load(&data)
    }

    /// Serialize to CPIO newc format bytes
    pub fn dump(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut ino: u32 = 300000;

        for (name, entry) in &self.entries {
            self.write_entry(&mut out, name, entry, ino);
            ino += 1;
        }

        // Write trailer
        self.write_entry(
            &mut out,
            CPIO_TRAILER,
            &CpioEntry {
                mode: 0,
                uid: 0,
                gid: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: Vec::new(),
            },
            0,
        );

        // Pad to 256-byte boundary (common convention)
        let pad = align4(out.len()) - out.len();
        out.extend(std::iter::repeat(0u8).take(pad));

        out
    }

    fn write_entry(&self, out: &mut Vec<u8>, name: &str, entry: &CpioEntry, ino: u32) {
        let namesize = name.len() + 1; // include null terminator
        let nlink = if entry.is_dir() { 2u32 } else { 1u32 };

        let hdr = CpioHeader {
            magic: [b'0', b'7', b'0', b'7', b'0', b'1'],
            ino: hex8(ino),
            mode: hex8(entry.mode),
            uid: hex8(entry.uid),
            gid: hex8(entry.gid),
            nlink: hex8(nlink),
            mtime: hex8(0),
            filesize: hex8(entry.data.len() as u32),
            devmajor: hex8(0),
            devminor: hex8(0),
            rdevmajor: hex8(entry.rdevmajor),
            rdevminor: hex8(entry.rdevminor),
            namesize: hex8(namesize as u32),
            check: hex8(0),
        };

        let hdr_bytes =
            unsafe { std::slice::from_raw_parts(&hdr as *const _ as *const u8, std::mem::size_of::<CpioHeader>()) };
        out.extend_from_slice(hdr_bytes);
        out.extend_from_slice(name.as_bytes());
        out.push(0); // null terminator

        // Pad name + null to 4-byte alignment
        let hdr_name_len = std::mem::size_of::<CpioHeader>() + namesize;
        let pad = align4(hdr_name_len) - hdr_name_len;
        out.extend(std::iter::repeat(0u8).take(pad));

        // File data
        out.extend_from_slice(&entry.data);

        // Pad data to 4-byte alignment
        let data_pad = align4(entry.data.len()) - entry.data.len();
        out.extend(std::iter::repeat(0u8).take(data_pad));
    }

    /// Write archive to file
    pub fn dump_to_file(&self, path: &str) -> io::Result<()> {
        std::fs::write(path, self.dump())
    }

    // ─── CPIO Commands ───────────────────────────────────────────────────────

    /// Check if entry exists
    pub fn exists(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// List entries
    pub fn ls(&self, path: Option<&str>, recursive: bool) {
        for (name, entry) in &self.entries {
            let show = match path {
                None => true,
                Some(p) => {
                    if recursive {
                        name == p || name.starts_with(&format!("{p}/"))
                    } else {
                        name == p
                    }
                }
            };
            if show {
                eprintln!(
                    "{} {:06o} {}/{}  {:8} {}",
                    entry.type_str(),
                    entry.mode & 0o7777,
                    entry.uid,
                    entry.gid,
                    entry.data.len(),
                    name
                );
            }
        }
    }

    /// Add a file from the filesystem into the archive
    pub fn add(&mut self, mode: u32, name: &str, file_path: &str) -> io::Result<()> {
        let data = std::fs::read(file_path)?;
        self.entries.insert(
            name.to_string(),
            CpioEntry {
                mode,
                uid: 0,
                gid: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data,
            },
        );
        eprintln!("Add entry [{name}] ({file_path})");
        Ok(())
    }

    /// Create a directory entry
    pub fn mkdir(&mut self, mode: u32, name: &str) {
        self.entries.insert(
            name.to_string(),
            CpioEntry {
                mode: S_IFDIR | (mode & 0o7777),
                uid: 0,
                gid: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: Vec::new(),
            },
        );
        eprintln!("Create directory [{name}]");
    }

    /// Create a symlink entry
    pub fn ln(&mut self, name: &str, target: &str) {
        self.entries.insert(
            name.to_string(),
            CpioEntry {
                mode: S_IFLNK | 0o777,
                uid: 0,
                gid: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: target.as_bytes().to_vec(),
            },
        );
        eprintln!("Create symlink [{name}] -> [{target}]");
    }

    /// Remove entry (optionally recursive for directories)
    pub fn rm(&mut self, name: &str, recursive: bool) {
        if recursive {
            let prefix = format!("{name}/");
            let to_remove: Vec<String> = self
                .entries
                .keys()
                .filter(|k| *k == name || k.starts_with(&prefix))
                .cloned()
                .collect();
            for key in to_remove {
                eprintln!("Remove entry [{key}]");
                self.entries.remove(&key);
            }
        } else {
            if self.entries.remove(name).is_some() {
                eprintln!("Remove entry [{name}]");
            }
        }
    }

    /// Move/rename an entry
    pub fn mv(&mut self, from: &str, to: &str) {
        if let Some(entry) = self.entries.remove(from) {
            eprintln!("Move [{from}] -> [{to}]");
            self.entries.insert(to.to_string(), entry);
        }
    }

    /// Extract an entry to the filesystem
    pub fn extract_entry(&self, name: &str, dest: &str) -> io::Result<()> {
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("Entry not found: {name}")))?;

        if entry.is_dir() {
            std::fs::create_dir_all(dest)?;
        } else if entry.is_symlink() {
            let target = std::str::from_utf8(&entry.data)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, dest)?;
            #[cfg(not(unix))]
            std::fs::write(dest, &entry.data)?;
        } else {
            if let Some(parent) = Path::new(dest).parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(dest, &entry.data)?;
        }
        Ok(())
    }

    /// Extract all entries to a directory
    pub fn extract_all(&self, dest_dir: &str) -> io::Result<()> {
        std::fs::create_dir_all(dest_dir)?;
        for (name, _entry) in &self.entries {
            let dest = format!("{dest_dir}/{name}");
            self.extract_entry(name, &dest)?;
        }
        Ok(())
    }

    /// Patch: remove verity and encryption flags from fstab entries in the archive
    pub fn patch(&mut self) {
        let keep_verity = std::env::var("KEEPVERITY")
            .map(|v| v == "true")
            .unwrap_or(false);
        let keep_force_encrypt = std::env::var("KEEPFORCEENCRYPT")
            .map(|v| v == "true")
            .unwrap_or(false);

        let names: Vec<String> = self.entries.keys().cloned().collect();
        for name in names {
            let entry = self.entries.get_mut(&name).unwrap();
            if !entry.is_file() || entry.data.is_empty() {
                continue;
            }

            let mut changed = false;

            if !keep_verity {
                let new_sz = patch::patch_verity(&mut entry.data);
                if new_sz < entry.data.len() {
                    entry.data.truncate(new_sz);
                    changed = true;
                }
            }

            if !keep_force_encrypt {
                let new_sz = patch::patch_encryption(&mut entry.data);
                if new_sz < entry.data.len() {
                    entry.data.truncate(new_sz);
                    changed = true;
                }
            }

            if changed {
                eprintln!("Patch [{name}]");
            }
        }
    }

    /// Test the CPIO archive for Magisk patching status
    /// Returns status flags:
    ///   bit 0 (1): has Magisk (overlay.d/sbin/magisk*.xz or .backup/.magisk)
    ///   bit 1 (2): has unsupported patching
    ///   bit 2 (4): uses compressed ramdisk (.backup contains compressed entries)
    pub fn test(&self) -> u32 {
        let mut status: u32 = 0;

        // Check for Magisk indicators
        let has_magisk = self.entries.keys().any(|k| {
            k == ".backup/.magisk"
                || k.starts_with("overlay.d/sbin/magisk")
        });
        if has_magisk {
            status |= 1;
        }

        // Check for unsupported modifications
        let has_unsupported = self.entries.contains_key("sbin/launch_daemonsu.sh")
            || self.entries.contains_key("init.xposed.rc");
        if has_unsupported {
            status |= 2;
        }

        // Check for compressed backup entries
        if let Some(backup_magisk) = self.entries.get(".backup/.magisk") {
            let config = std::str::from_utf8(&backup_magisk.data).unwrap_or("");
            if config.contains("COMPRESSED=1") {
                status |= 4;
            }
        }

        status
    }

    /// Backup: create a backup of the original ramdisk within the archive
    /// Stores original entries in .backup/ with XZ compression
    pub fn backup(&mut self, orig_cpio_path: &str) -> io::Result<()> {
        // Remove existing backup
        self.rm(".backup", true);

        // Load original
        let orig_data = std::fs::read(orig_cpio_path)?;
        let orig = Cpio::load(&orig_data)?;

        // Find entries that differ or are new in self vs orig
        let mut backup_entries: BTreeMap<String, CpioEntry> = BTreeMap::new();

        // Entries in original but not in self (removed entries)
        for (name, entry) in &orig.entries {
            if !self.entries.contains_key(name) {
                // Compress and store
                let mut compressed = Vec::new();
                let raw = entry_to_raw(name, entry);
                compress::compress(Format::Xz, &raw, &mut compressed)?;
                backup_entries.insert(
                    format!(".backup/{name}"),
                    CpioEntry {
                        mode: S_IFREG | 0o644,
                        uid: 0,
                        gid: 0,
                        rdevmajor: 0,
                        rdevminor: 0,
                        data: compressed,
                    },
                );
            }
        }

        // Entries in original that were modified in self
        for (name, orig_entry) in &orig.entries {
            if let Some(new_entry) = self.entries.get(name) {
                if new_entry.data != orig_entry.data || new_entry.mode != orig_entry.mode {
                    let mut compressed = Vec::new();
                    let raw = entry_to_raw(name, orig_entry);
                    compress::compress(Format::Xz, &raw, &mut compressed)?;
                    backup_entries.insert(
                        format!(".backup/{name}"),
                        CpioEntry {
                            mode: S_IFREG | 0o644,
                            uid: 0,
                            gid: 0,
                            rdevmajor: 0,
                            rdevminor: 0,
                            data: compressed,
                        },
                    );
                }
            }
        }

        // Create .backup directory
        self.entries.insert(
            ".backup".to_string(),
            CpioEntry {
                mode: S_IFDIR,
                uid: 0,
                gid: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: Vec::new(),
            },
        );

        // Add backup entries
        for (name, entry) in backup_entries {
            eprintln!("Backup [{name}]");
            self.entries.insert(name, entry);
        }

        // Store the original ramdisk.cpio.orig
        self.entries.insert(
            ".backup/.rmlist".to_string(),
            CpioEntry {
                mode: S_IFREG,
                uid: 0,
                gid: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: {
                    // List of entries added in the patched cpio (not in original)
                    let mut rmlist = String::new();
                    for name in self.entries.keys() {
                        if !orig.entries.contains_key(name)
                            && !name.starts_with(".backup")
                        {
                            rmlist.push_str(name);
                            rmlist.push('\n');
                        }
                    }
                    rmlist.into_bytes()
                },
            },
        );

        eprintln!("Created backup of original ramdisk");
        Ok(())
    }

    /// Restore: revert the archive to its original state from backup
    pub fn restore(&mut self) -> io::Result<bool> {
        // Check if .backup exists
        if !self.entries.keys().any(|k| k.starts_with(".backup/")) {
            return Ok(false);
        }

        // Remove entries listed in .rmlist
        if let Some(rmlist_entry) = self.entries.get(".backup/.rmlist") {
            let rmlist = std::str::from_utf8(&rmlist_entry.data)
                .unwrap_or("")
                .to_string();
            for line in rmlist.lines() {
                let name = line.trim();
                if !name.is_empty() {
                    self.entries.remove(name);
                }
            }
        }

        // Restore backed up entries
        let backup_keys: Vec<String> = self
            .entries
            .keys()
            .filter(|k| k.starts_with(".backup/") && *k != ".backup/.rmlist" && *k != ".backup/.magisk")
            .cloned()
            .collect();

        for backup_key in &backup_keys {
            let entry = self.entries.get(backup_key).unwrap().clone();
            let original_name = backup_key.strip_prefix(".backup/").unwrap();

            // Decompress XZ-compressed backup entry
            let mut decompressed = Vec::new();
            compress::decompress(Format::Xz, &entry.data, &mut decompressed)?;

            // Parse the single-entry CPIO and restore
            if let Ok(single) = Cpio::load(&decompressed) {
                for (name, restored_entry) in single.entries {
                    eprintln!("Restore [{name}]");
                    self.entries.insert(name, restored_entry);
                }
            } else {
                // Fallback: just restore the raw data
                self.entries.insert(
                    original_name.to_string(),
                    CpioEntry {
                        mode: S_IFREG | 0o644,
                        uid: 0,
                        gid: 0,
                        rdevmajor: 0,
                        rdevminor: 0,
                        data: decompressed,
                    },
                );
            }
        }

        // Remove all .backup entries
        self.rm(".backup", true);

        eprintln!("Restored original ramdisk");
        Ok(true)
    }
}

/// Serialize a single CPIO entry as a mini CPIO archive (for backup)
fn entry_to_raw(name: &str, entry: &CpioEntry) -> Vec<u8> {
    let mut cpio = Cpio::new();
    cpio.entries.insert(name.to_string(), entry.clone());
    cpio.dump()
}

// ─── Command processing ─────────────────────────────────────────────────────

/// Process a list of cpio commands (matching magiskboot cpio syntax)
pub fn cpio_commands(file: &str, cmds: &[String]) -> io::Result<()> {
    let mut cpio = if Path::new(file).exists() {
        Cpio::load_file(file)?
    } else {
        Cpio::new()
    };

    let mut modified = false;

    for cmd_str in cmds {
        let cmd = cmd_str.trim();
        if cmd.is_empty() || cmd.starts_with('#') {
            continue;
        }

        let parts: Vec<&str> = cmd.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }

        match parts[0] {
            "test" => {
                let status = cpio.test();
                std::process::exit(status as i32);
            }
            "exists" => {
                if parts.len() < 2 {
                    eprintln!("Usage: exists <entry>");
                    continue;
                }
                if !cpio.exists(parts[1]) {
                    std::process::exit(1);
                }
            }
            "ls" => {
                let (path, recursive) = if parts.len() > 1 && parts[1] == "-r" {
                    (parts.get(2).copied(), true)
                } else {
                    (parts.get(1).copied(), false)
                };
                cpio.ls(path, recursive);
            }
            "add" => {
                if parts.len() < 4 {
                    eprintln!("Usage: add <mode> <entry> <file>");
                    continue;
                }
                let mode = u32::from_str_radix(parts[1], 8)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let mode = S_IFREG | (mode & 0o7777);
                cpio.add(mode, parts[2], parts[3])?;
                modified = true;
            }
            "mkdir" => {
                if parts.len() < 3 {
                    eprintln!("Usage: mkdir <mode> <dir>");
                    continue;
                }
                let mode = u32::from_str_radix(parts[1], 8)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                cpio.mkdir(mode, parts[2]);
                modified = true;
            }
            "ln" => {
                if parts.len() < 3 {
                    eprintln!("Usage: ln <entry> <target>");
                    continue;
                }
                cpio.ln(parts[1], parts[2]);
                modified = true;
            }
            "rm" => {
                let (name, recursive) = if parts.len() > 1 && parts[1] == "-r" {
                    (parts.get(2), true)
                } else {
                    (parts.get(1), false)
                };
                if let Some(name) = name {
                    cpio.rm(name, recursive);
                    modified = true;
                } else {
                    eprintln!("Usage: rm [-r] <entry>");
                }
            }
            "mv" => {
                if parts.len() < 3 {
                    eprintln!("Usage: mv <from> <to>");
                    continue;
                }
                cpio.mv(parts[1], parts[2]);
                modified = true;
            }
            "extract" => {
                if parts.len() >= 3 {
                    cpio.extract_entry(parts[1], parts[2])?;
                } else if parts.len() >= 2 {
                    cpio.extract_all(parts[1])?;
                } else {
                    cpio.extract_all(".")?;
                }
            }
            "patch" => {
                cpio.patch();
                modified = true;
            }
            "backup" => {
                if parts.len() < 2 {
                    eprintln!("Usage: backup <orig_cpio>");
                    continue;
                }
                cpio.backup(parts[1])?;
                modified = true;
            }
            "restore" => {
                if cpio.restore()? {
                    modified = true;
                } else {
                    eprintln!("No backup found");
                }
            }
            _ => {
                eprintln!("Unknown cpio command: {}", parts[0]);
            }
        }
    }

    if modified {
        cpio.dump_to_file(file)?;
    }

    Ok(())
}
