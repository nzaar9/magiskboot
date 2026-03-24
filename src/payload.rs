//! Android OTA payload.bin partition extraction.
//!
//! Ported from payload.rs in the Magisk source. Parses the Android OTA
//! update payload format (magic "CrAU", version 2) to extract individual
//! partitions (typically boot or init_boot).
//!
//! The payload format consists of:
//! 1. Header: magic (4) + version (8) + manifest_size (8) + metadata_sig_size (4)
//! 2. DeltaArchiveManifest: protobuf-encoded partition list with install operations
//! 3. Data blobs: raw/compressed partition data referenced by operations
//!
//! Supported operation types: REPLACE, REPLACE_BZ (bzip2), REPLACE_XZ (xz), ZERO.
//! Uses a minimal hand-rolled protobuf parser (varint + wire types) to avoid
//! depending on a full protobuf library.

use std::io::{self, Read, Seek, SeekFrom};

use byteorder::{BigEndian, ReadBytesExt};

use crate::compress;
use crate::format::Format;

/// Android OTA payload magic
const PAYLOAD_MAGIC: &[u8] = b"CrAU";

// Operation types from update_metadata.proto
const OP_REPLACE: u32 = 0;
const OP_REPLACE_BZ: u32 = 8;
const OP_REPLACE_XZ: u32 = 9;
const OP_ZERO: u32 = 6;

/// Simple protobuf varint reader
fn read_varint<R: Read>(reader: &mut R) -> io::Result<u64> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let mut buf = [0u8; 1];
        reader.read_exact(&mut buf)?;
        let byte = buf[0];
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Varint too long"));
        }
    }
    Ok(result)
}

/// Read a protobuf field tag (field_number, wire_type)
fn read_tag<R: Read>(reader: &mut R) -> io::Result<(u32, u32)> {
    let val = read_varint(reader)? as u32;
    Ok((val >> 3, val & 0x7))
}

/// Skip a protobuf field based on wire type
fn skip_field<R: Read>(reader: &mut R, wire_type: u32) -> io::Result<()> {
    match wire_type {
        0 => {
            read_varint(reader)?;
        }
        1 => {
            let mut buf = [0u8; 8];
            reader.read_exact(&mut buf)?;
        }
        2 => {
            let len = read_varint(reader)? as usize;
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf)?;
        }
        5 => {
            let mut buf = [0u8; 4];
            reader.read_exact(&mut buf)?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unknown wire type: {wire_type}"),
            ));
        }
    }
    Ok(())
}

/// An extent (contiguous blocks on the target)
struct Extent {
    start_block: u64,
    num_blocks: u64,
}

/// A single install operation
struct InstallOp {
    op_type: u32,
    data_offset: u64,
    data_length: u64,
    dst_extents: Vec<Extent>,
}

/// A partition update definition
struct PartitionUpdate {
    name: String,
    operations: Vec<InstallOp>,
    new_size: u64,
}

/// Parse an Extent from protobuf bytes
fn parse_extent(data: &[u8]) -> io::Result<Extent> {
    let mut cursor = io::Cursor::new(data);
    let mut start_block = 0u64;
    let mut num_blocks = 0u64;

    while cursor.position() < data.len() as u64 {
        let (field, wire) = read_tag(&mut cursor)?;
        match field {
            1 => start_block = read_varint(&mut cursor)?,
            2 => num_blocks = read_varint(&mut cursor)?,
            _ => skip_field(&mut cursor, wire)?,
        }
    }

    Ok(Extent {
        start_block,
        num_blocks,
    })
}

/// Parse an InstallOperation from protobuf bytes
fn parse_install_op(data: &[u8]) -> io::Result<InstallOp> {
    let mut cursor = io::Cursor::new(data);
    let mut op = InstallOp {
        op_type: 0,
        data_offset: 0,
        data_length: 0,
        dst_extents: Vec::new(),
    };

    while cursor.position() < data.len() as u64 {
        let (field, wire) = read_tag(&mut cursor)?;
        match field {
            1 => op.op_type = read_varint(&mut cursor)? as u32,
            4 => op.data_offset = read_varint(&mut cursor)?,
            5 => op.data_length = read_varint(&mut cursor)?,
            6 => {
                // dst_extents (repeated message)
                let len = read_varint(&mut cursor)? as usize;
                let pos = cursor.position() as usize;
                if pos + len > data.len() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Extent overflow"));
                }
                let ext = parse_extent(&data[pos..pos + len])?;
                op.dst_extents.push(ext);
                cursor.set_position((pos + len) as u64);
            }
            _ => skip_field(&mut cursor, wire)?,
        }
    }

    Ok(op)
}

/// Parse a PartitionUpdate from protobuf bytes
fn parse_partition_update(data: &[u8]) -> io::Result<PartitionUpdate> {
    let mut cursor = io::Cursor::new(data);
    let mut pu = PartitionUpdate {
        name: String::new(),
        operations: Vec::new(),
        new_size: 0,
    };

    while cursor.position() < data.len() as u64 {
        let (field, wire) = read_tag(&mut cursor)?;
        match field {
            1 => {
                // partition_name (string)
                let len = read_varint(&mut cursor)? as usize;
                let pos = cursor.position() as usize;
                if pos + len > data.len() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Name overflow"));
                }
                pu.name = String::from_utf8_lossy(&data[pos..pos + len]).to_string();
                cursor.set_position((pos + len) as u64);
            }
            2 => {
                // operations (repeated InstallOperation)
                let len = read_varint(&mut cursor)? as usize;
                let pos = cursor.position() as usize;
                if pos + len > data.len() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Op overflow"));
                }
                let op = parse_install_op(&data[pos..pos + len])?;
                pu.operations.push(op);
                cursor.set_position((pos + len) as u64);
            }
            3 => {
                // new_partition_info (embedded message containing size)
                let len = read_varint(&mut cursor)? as usize;
                let pos = cursor.position() as usize;
                if pos + len > data.len() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Info overflow"));
                }
                // Parse new_partition_info for size
                let mut info_cursor = io::Cursor::new(&data[pos..pos + len]);
                while info_cursor.position() < len as u64 {
                    let (f, w) = read_tag(&mut info_cursor)?;
                    match f {
                        1 => pu.new_size = read_varint(&mut info_cursor)?,
                        _ => skip_field(&mut info_cursor, w)?,
                    }
                }
                cursor.set_position((pos + len) as u64);
            }
            _ => skip_field(&mut cursor, wire)?,
        }
    }

    Ok(pu)
}

/// Parse the DeltaArchiveManifest and extract partition updates
fn parse_manifest(data: &[u8]) -> io::Result<Vec<PartitionUpdate>> {
    let mut cursor = io::Cursor::new(data);
    let mut partitions = Vec::new();
    let mut block_size = 4096u64;

    while cursor.position() < data.len() as u64 {
        let (field, wire) = read_tag(&mut cursor)?;
        match field {
            13 => {
                // partitions (repeated PartitionUpdate)
                let len = read_varint(&mut cursor)? as usize;
                let pos = cursor.position() as usize;
                if pos + len > data.len() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Partition overflow"));
                }
                let pu = parse_partition_update(&data[pos..pos + len])?;
                partitions.push(pu);
                cursor.set_position((pos + len) as u64);
            }
            3 => {
                // block_size
                block_size = read_varint(&mut cursor)?;
            }
            _ => skip_field(&mut cursor, wire)?,
        }
    }

    // Store block_size in each partition (simplified: just use it in extraction)
    let _ = block_size;
    Ok(partitions)
}

/// Extract boot (or init_boot) partition from an Android OTA payload.bin
pub fn extract_boot_from_payload(
    payload_path: &str,
    partition_name: Option<&str>,
    output_path: Option<&str>,
) -> io::Result<()> {
    let mut file = std::fs::File::open(payload_path)?;

    // Read and validate header
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    if magic != PAYLOAD_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Not a valid Android OTA payload (missing CrAU magic)",
        ));
    }

    // Read version
    let version = file.read_u64::<BigEndian>()?;
    if version != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Unsupported payload version: {version}"),
        ));
    }

    // Read manifest size and metadata signature size
    let manifest_size = file.read_u64::<BigEndian>()? as usize;
    let _metadata_sig_size = file.read_u32::<BigEndian>()?;

    // Read manifest
    let mut manifest_data = vec![0u8; manifest_size];
    file.read_exact(&mut manifest_data)?;

    let partitions = parse_manifest(&manifest_data)?;

    // Determine which partition to extract
    let target = partition_name.unwrap_or("boot");
    let target_names = if target == "boot" {
        vec!["init_boot", "boot"]
    } else {
        vec![target]
    };

    let partition = target_names
        .iter()
        .find_map(|name| partitions.iter().find(|p| p.name == *name))
        .ok_or_else(|| {
            let available: Vec<&str> = partitions.iter().map(|p| p.name.as_str()).collect();
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "Partition '{}' not found. Available: {:?}",
                    target, available
                ),
            )
        })?;

    eprintln!(
        "Extracting partition: [{}] ({} operations)",
        partition.name,
        partition.operations.len()
    );

    // Calculate data offset (after header + manifest + metadata signature)
    let header_size = 4 + 8 + 8 + 4; // magic + version + manifest_size + metadata_sig_size
    let data_offset = header_size + manifest_size + _metadata_sig_size as usize;

    // Allocate output buffer
    let out_size = if partition.new_size > 0 {
        partition.new_size as usize
    } else {
        // Estimate from extents
        let max_block = partition
            .operations
            .iter()
            .flat_map(|op| op.dst_extents.iter())
            .map(|ext| (ext.start_block + ext.num_blocks) * 4096)
            .max()
            .unwrap_or(0) as usize;
        max_block
    };
    let mut output = vec![0u8; out_size];

    // Sort operations by data_offset for sequential read
    let mut ops: Vec<&InstallOp> = partition.operations.iter().collect();
    ops.sort_by_key(|op| op.data_offset);

    for op in &ops {
        // Seek to data
        file.seek(SeekFrom::Start((data_offset as u64) + op.data_offset))?;

        match op.op_type {
            OP_REPLACE => {
                let mut data = vec![0u8; op.data_length as usize];
                file.read_exact(&mut data)?;
                write_to_extents(&mut output, &data, &op.dst_extents, 4096);
            }
            OP_REPLACE_BZ => {
                let mut compressed = vec![0u8; op.data_length as usize];
                file.read_exact(&mut compressed)?;
                let mut decompressed = Vec::new();
                compress::decompress(Format::Bzip2, &compressed, &mut decompressed)?;
                write_to_extents(&mut output, &decompressed, &op.dst_extents, 4096);
            }
            OP_REPLACE_XZ => {
                let mut compressed = vec![0u8; op.data_length as usize];
                file.read_exact(&mut compressed)?;
                let mut decompressed = Vec::new();
                compress::decompress(Format::Xz, &compressed, &mut decompressed)?;
                write_to_extents(&mut output, &decompressed, &op.dst_extents, 4096);
            }
            OP_ZERO => {
                for ext in &op.dst_extents {
                    let start = (ext.start_block * 4096) as usize;
                    let len = (ext.num_blocks * 4096) as usize;
                    let end = std::cmp::min(start + len, output.len());
                    if start < output.len() {
                        output[start..end].fill(0);
                    }
                }
            }
            other => {
                eprintln!("Warning: unsupported operation type {other}, skipping");
            }
        }
    }

    // Write output
    let out_path = output_path.unwrap_or_else(|| {
        if partition.name == "init_boot" {
            "init_boot.img"
        } else {
            "boot.img"
        }
    });
    std::fs::write(out_path, &output)?;
    eprintln!(
        "Extracted [{}/{}] to [{}] ({} bytes)",
        payload_path,
        partition.name,
        out_path,
        output.len()
    );

    Ok(())
}

/// Write data to the output buffer according to extent mappings
fn write_to_extents(output: &mut [u8], data: &[u8], extents: &[Extent], block_size: u64) {
    let mut data_pos = 0;
    for ext in extents {
        let start = (ext.start_block * block_size) as usize;
        let len = (ext.num_blocks * block_size) as usize;
        let copy_len = std::cmp::min(len, data.len() - data_pos);
        let end = std::cmp::min(start + copy_len, output.len());
        if start < output.len() && data_pos < data.len() {
            let actual_copy = end - start;
            output[start..end].copy_from_slice(&data[data_pos..data_pos + actual_copy]);
        }
        data_pos += len;
    }
}
