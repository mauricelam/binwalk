use crate::signatures::common::{CONFIDENCE_HIGH, SignatureError, SignatureResult};

/// Human readable description
pub const DESCRIPTION: &str = "CBOR data";

/// CBOR magic bytes for self-describing CBOR
pub fn cbor_magic() -> Vec<Vec<u8>> {
    // Self-described CBOR (RFC 8949)
    vec![b"\xd9\xd9\xf7".to_vec()]
}

/// CBOR magic bytes for COSE messages
pub fn cose_magic() -> Vec<Vec<u8>> {
    vec![
        b"\xd2\x84".to_vec(), // COSE_Sign1 (Tag 18) + 4-item array
        b"\xd0\x83".to_vec(), // COSE_Encrypt0 (Tag 16) + 3-item array
        b"\xd1\x84".to_vec(), // COSE_Mac0 (Tag 17) + 4-item array
    ]
}

/// Generic CBOR magic bytes (mostly for file-start detection)
pub fn cbor_generic_magic() -> Vec<Vec<u8>> {
    let mut magics = Vec::new();
    // All valid Array starts (Major type 4: 0x80..0x9b, 0x9f)
    for i in 0x80..=0x9b { magics.push(vec![i]); }
    magics.push(vec![0x9f]); // Indefinite array
    // All valid Map starts (Major type 5: 0xa0..0xbb, 0xbf)
    for i in 0xa0..=0xbb { magics.push(vec![i]); }
    magics.push(vec![0xbf]); // Indefinite map
    magics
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
            let type_desc = get_cbor_type_description(cbor_data);
            result.description = format!("{}, total size: {} bytes", type_desc, result.size);
            return Ok(result);
        }
    }

    Err(SignatureError)
}

fn get_cbor_type_description(data: &[u8]) -> String {
    if data.is_empty() { return DESCRIPTION.to_string(); }
    let head = data[0];
    let major = head >> 5;
    let info = head & 0x1f;

    if major == 6 { // Tag
         let (_tag_size, tag_val) = match info {
            0..=23 => (1, info as u64),
            24 => if data.len() >= 2 { (2, data[1] as u64) } else { (1, 0) },
            25 => if data.len() >= 3 { (3, u16::from_be_bytes(data[1..3].try_into().unwrap()) as u64) } else { (1, 0) },
            26 => if data.len() >= 5 { (5, u32::from_be_bytes(data[1..5].try_into().unwrap()) as u64) } else { (1, 0) },
            27 => if data.len() >= 9 { (9, u64::from_be_bytes(data[1..9].try_into().unwrap())) } else { (1, 0) },
            _ => (1, 0),
        };

        match tag_val {
            55799 => return "Self-described CBOR".to_string(),
            18 => return "COSE_Sign1 message".to_string(),
            98 => return "COSE_Sign message".to_string(),
            16 => return "COSE_Encrypt0 message".to_string(),
            96 => return "COSE_Encrypt message".to_string(),
            17 => return "COSE_Mac0 message".to_string(),
            97 => return "COSE_Mac message".to_string(),
            _ => return format!("CBOR data (Tag {})", tag_val),
        }
    }

    match major {
        4 => "CBOR array".to_string(),
        5 => "CBOR map".to_string(),
        2 => "CBOR byte string".to_string(),
        3 => "CBOR text string".to_string(),
        _ => DESCRIPTION.to_string(),
    }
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
