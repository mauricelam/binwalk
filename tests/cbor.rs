mod common;

#[test]
fn test_self_described_cbor() {
    const SIGNATURE_TYPE: &str = "cbor";
    const INPUT_FILE_NAME: &str = "cbor_self_described.bin";
    // Tag 55799 (d9 d9 f7) + Array of 2 (82) + Int 1 (01) + String "foo" (63 66 6f 6f)
    let data = b"\xd9\xd9\xf7\x82\x01\x63foo";
    std::fs::write(format!("tests/inputs/{}", INPUT_FILE_NAME), data).unwrap();

    let expected_signature_offsets: Vec<usize> = vec![0];
    let results = common::run_binwalk(SIGNATURE_TYPE, INPUT_FILE_NAME);
    common::assert_results_ok(results, expected_signature_offsets, vec![]);
}

#[test]
fn test_user_sample_cbor() {
    const SIGNATURE_TYPE: &str = "cbor_generic";
    const INPUT_FILE_NAME: &str = "user_sample.bin";
    // base64 decoded: uQADYTC5AAFiaGljYnllZWhlbGxvZXdvcmxkY2Zvb2NiYXI=
    let data = vec![
        0xb9, 0x00, 0x03, 0x61, 0x30, 0xb9, 0x00, 0x01, 0x62, 0x68, 0x69, 0x63, 0x62, 0x79, 0x65, 0x65,
        0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x65, 0x77, 0x6f, 0x72, 0x6c, 0x64, 0x63, 0x66, 0x6f, 0x6f, 0x63,
        0x62, 0x61, 0x72,
    ];
    std::fs::write(format!("tests/inputs/{}", INPUT_FILE_NAME), data).unwrap();

    let expected_signature_offsets: Vec<usize> = vec![0];
    let results = common::run_binwalk(SIGNATURE_TYPE, INPUT_FILE_NAME);
    common::assert_results_ok(results, expected_signature_offsets, vec![]);
}

#[test]
fn test_generic_cbor() {
    const SIGNATURE_TYPE: &str = "cbor_generic";
    const INPUT_FILE_NAME: &str = "cbor_generic.bin";
    // Array of 2 (82) + Int 1 (01) + Int 2 (02)
    let data = b"\x82\x01\x02";
    std::fs::write(format!("tests/inputs/{}", INPUT_FILE_NAME), data).unwrap();

    let expected_signature_offsets: Vec<usize> = vec![0];
    let results = common::run_binwalk(SIGNATURE_TYPE, INPUT_FILE_NAME);
    common::assert_results_ok(results, expected_signature_offsets, vec![]);
}

#[test]
fn test_cose_sign1() {
    const SIGNATURE_TYPE: &str = "cose";
    const INPUT_FILE_NAME: &str = "cose_sign1.bin";
    // Tag 18 (d2) + Array of 4 (84) + Int 1 (01) + Int 2 (02) + Int 3 (03) + Int 4 (04)
    let data = b"\xd2\x84\x01\x02\x03\x04";
    std::fs::write(format!("tests/inputs/{}", INPUT_FILE_NAME), data).unwrap();

    let expected_signature_offsets: Vec<usize> = vec![0];
    let results = common::run_binwalk(SIGNATURE_TYPE, INPUT_FILE_NAME);
    common::assert_results_ok(results, expected_signature_offsets, vec![]);
}
