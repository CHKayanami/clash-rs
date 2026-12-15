use super::*;

#[test]
fn request_matches_wire_format() {
    let auth = authentication("abc");
    let mut buf = [0; MAX_HEADER_LEN];
    let ip = SocksAddr::try_from(("127.0.0.1", 443)).unwrap();
    let len = encode_request(&mut buf, &auth, &ip, false).unwrap();
    assert_eq!(
        &buf[..len],
        b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7\r\n\
          \x01\x01\x7f\0\0\x01\x01\xbb\r\n",
    );

    let domain = SocksAddr::Domain("x".repeat(255).into(), 53);
    let len = encode_request(&mut buf, &auth, &domain, true).unwrap();
    assert_eq!(len, 320);
    assert_eq!(&buf[AUTH_LEN..AUTH_LEN + 3], b"\x03\x03\xff");
    assert_eq!(&buf[len - 4..], b"\0\x35\r\n");
}

#[test]
fn invalid_domain_is_rejected_before_encoding() {
    for len in [0, 256] {
        let addr = SocksAddr::Domain("x".repeat(len).into(), 53);
        let mut buf = [0; MAX_HEADER_LEN];
        let error = encode_request(&mut buf, &authentication("abc"), &addr, false)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(buf, [0; MAX_HEADER_LEN]);
    }
}
