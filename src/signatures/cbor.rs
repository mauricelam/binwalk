use crate::signatures::common::{CONFIDENCE_HIGH, SignatureError, SignatureResult};

/// Human readable description
pub const DESCRIPTION: &str = "CBOR data";

/// CBOR magic bytes
pub fn cbor_magic() -> Vec<Vec<u8>> {
    // Self-described CBOR (RFC 8949)
    vec![b"\xd9\xd9\xf7".to_vec()]
}

/// Validate a CBOR signature
pub fn cbor_parser(file_data: &[u8], offset: usize) -> Result<SignatureResult, SignatureError> {
    // Success return value
    let mut result = SignatureResult {
        offset,
        description: DESCRIPTION.to_string(),
        confidence: CONFIDENCE_HIGH,
        ..Default::default()
    };

    if let Some(cbor_data) = file_data.get(offset..) {
        if let Ok(cbor_size) = get_cbor_item_size_recursive(cbor_data, 0) {
            result.size = cbor_size;
            result.description = format!("{}, total size: {} bytes", result.description, result.size);
            return Ok(result);
        }
    }

    Err(SignatureError)
}

const MAX_CBOR_RECURSION_DEPTH: usize = 100;

fn get_cbor_item_size_recursive(data: &[u8], depth: usize) -> Result<usize, ()> {
    if depth > MAX_CBOR_RECURSION_DEPTH {
        return Err(());
    }

    if data.is_empty() {
        return Err(());
    }
    let head = data[0];
    let major = head >> 5;
    let info = head & 0x1f;

    let (size, val) = match info {
        0..=23 => (1, info as u64),
        24 => {
            if data.len() < 2 {
                return Err(());
            }
            (2, data[1] as u64)
        }
        25 => {
            if data.len() < 3 {
                return Err(());
            }
            (3, u16::from_be_bytes(data[1..3].try_into().unwrap()) as u64)
        }
        26 => {
            if data.len() < 5 {
                return Err(());
            }
            (5, u32::from_be_bytes(data[1..5].try_into().unwrap()) as u64)
        }
        27 => {
            if data.len() < 9 {
                return Err(());
            }
            (9, u64::from_be_bytes(data[1..9].try_into().unwrap()))
        }
        31 => (1, u64::MAX), // Indefinite length
        _ => return Err(()),  // Reserved
    };

    match major {
        0 | 1 | 7 => {
            if major == 7 && info == 31 {
                return Err(());
            }
            Ok(size)
        }
        2 | 3 => {
            if val == u64::MAX {
                let mut total_offset = 1;
                loop {
                    if total_offset >= data.len() {
                        return Err(());
                    }
                    if data[total_offset] == 0xff {
                        return Ok(total_offset + 1);
                    }

                    let chunk_head = data[total_offset];
                    if chunk_head >> 5 != major {
                        return Err(());
                    }
                    if (chunk_head & 0x1f) == 31 {
                        return Err(());
                    }

                    let chunk_size = get_cbor_item_size_recursive(&data[total_offset..], depth + 1)?;
                    total_offset += chunk_size;
                }
            } else {
                let total_size = size + (val as usize);
                if total_size > data.len() {
                    return Err(());
                }
                Ok(total_size)
            }
        }
        4 => {
            if val == u64::MAX {
                let mut total_offset = 1;
                loop {
                    if total_offset >= data.len() {
                        return Err(());
                    }
                    if data[total_offset] == 0xff {
                        return Ok(total_offset + 1);
                    }
                    let item_size = get_cbor_item_size_recursive(&data[total_offset..], depth + 1)?;
                    total_offset += item_size;
                }
            } else {
                let mut total_offset = size;
                for _ in 0..val {
                    if total_offset >= data.len() {
                        return Err(());
                    }
                    let item_size = get_cbor_item_size_recursive(&data[total_offset..], depth + 1)?;
                    total_offset += item_size;
                }
                Ok(total_offset)
            }
        }
        5 => {
            if val == u64::MAX {
                let mut total_offset = 1;
                loop {
                    if total_offset >= data.len() {
                        return Err(());
                    }
                    if data[total_offset] == 0xff {
                        return Ok(total_offset + 1);
                    }
                    let key_size = get_cbor_item_size_recursive(&data[total_offset..], depth + 1)?;
                    total_offset += key_size;
                    if total_offset >= data.len() {
                        return Err(());
                    }
                    let val_size = get_cbor_item_size_recursive(&data[total_offset..], depth + 1)?;
                    total_offset += val_size;
                }
            } else {
                let mut total_offset = size;
                for _ in 0..val {
                    if total_offset >= data.len() {
                        return Err(());
                    }
                    let key_size = get_cbor_item_size_recursive(&data[total_offset..], depth + 1)?;
                    total_offset += key_size;
                    if total_offset >= data.len() {
                        return Err(());
                    }
                    let val_size = get_cbor_item_size_recursive(&data[total_offset..], depth + 1)?;
                    total_offset += val_size;
                }
                Ok(total_offset)
            }
        }
        6 => {
            if size >= data.len() {
                return Err(());
            }
            let item_size = get_cbor_item_size_recursive(&data[size..], depth + 1)?;
            Ok(size + item_size)
        }
        _ => Err(()),
    }
}
