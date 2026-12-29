// Copyright © 2026 Znewco, Inc. (d/b/a Zcash Open Development Lab)
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of ZODL OHTTP.
//
// ZODL OHTTP is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License,
// version 3 only, as published by the Free Software Foundation.
//
// ZODL OHTTP is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
// Affero General Public License for more details.
//
// Commercial licensing: see COMMERCIAL-LICENSE.md.

// OHTTP (Oblivious HTTP, RFC 9458) inner messages: the Binary HTTP request (RFC 9292) a chunked
// request carries once `ohttp_chunked::open_chunked_request` has opened it, and the inner
// response `chunked_stream::encode_response_stream` seals.

use anyhow::{anyhow, Result};
use bhttp::Message;
use std::io::Cursor;

#[derive(Clone)]
pub struct InnerRequest {
    pub method: String,
    pub path: String,
    /// RFC 9292 :authority — the host the client intended to reach.
    /// The gateway uses this to select the correct backend.
    pub authority: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// The inner header field a synthetic client (a synthetic check, a test tool) sets, with the
/// value `1`, so that the gateway labels the request `traffic="synthetic"` whatever the hops in
/// front of it pass on: it is inside the Encapsulated Request, which no relay can read or change.
/// One bit, no identifier. The gateway removes it before anything else reads the request, so no
/// backend ever receives it.
pub const SYNTHETIC_HEADER: &str = "x-ohttp-synthetic";

impl InnerRequest {
    /// Removes every [`SYNTHETIC_HEADER`] field (any case); true when there was exactly one and
    /// its value is `1`.
    fn take_synthetic_marker(&mut self) -> bool {
        let (mut fields, mut one) = (0usize, false);
        self.headers.retain(|(name, value)| {
            let marker = name.eq_ignore_ascii_case(SYNTHETIC_HEADER);
            if marker {
                fields += 1;
                one = value == "1";
            }
            !marker
        });
        fields == 1 && one
    }

    /// A gRPC call (`content-type: application/grpc...`).
    pub fn is_grpc(&self) -> bool {
        self.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-type")
                && v.to_ascii_lowercase().starts_with("application/grpc")
        })
    }
}

// serde: the library's JSON form (`lwd::fetch_block_range_bytes`); the stored form is `encode`.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct InnerResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Why stored bytes are not an [`InnerResponse`] ([`InnerResponse::decode`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError(&'static str);

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stored response: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

/// The header fields [`InnerResponse::decode`] reserves room for before reading them.
const MAX_RESERVED_FIELDS: usize = 64;

/// Reads the stored form of an [`InnerResponse`] front to back.
struct StoredReader<'a>(&'a [u8]);

impl<'a> StoredReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.0.len() {
            return Err(DecodeError("truncated"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    /// A length or a count: a u64 that must fit the bytes left (`min_item` bytes per item).
    /// Anything longer cannot be complete; it is refused before any allocation.
    fn len(&mut self, min_item: usize) -> Result<usize, DecodeError> {
        let b = self.take(8)?;
        let n = u64::from_le_bytes(b.try_into().expect("8 bytes"));
        match usize::try_from(n) {
            Ok(n) if n.saturating_mul(min_item) <= self.0.len() => Ok(n),
            _ => Err(DecodeError("length beyond the end")),
        }
    }

    fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = self.len(1)?;
        self.take(n)
    }

    fn string(&mut self) -> Result<String, DecodeError> {
        std::str::from_utf8(self.bytes()?)
            .map(str::to_string)
            .map_err(|_| DecodeError("a header is not UTF-8"))
    }
}

impl InnerResponse {
    /// The stored form of the response (cache entries, every tier). All integers are
    /// little-endian: the status (u16), the number of header fields (u64), each field's name and
    /// value as a length (u64) and UTF-8 bytes, then the body as a length (u64) and bytes. This
    /// is the layout of the entries already stored (bincode 1's standard configuration), so they
    /// keep decoding, and gateways of either version read each other's entries (and the copies
    /// replication makes of them, which are the same bytes).
    pub fn encode(&self) -> Vec<u8> {
        let fields: usize = self
            .headers
            .iter()
            .map(|(k, v)| 16 + k.len() + v.len())
            .sum();
        let mut out = Vec::with_capacity(2 + 8 + fields + 8 + self.body.len());
        out.extend_from_slice(&self.status.to_le_bytes());
        out.extend_from_slice(&(self.headers.len() as u64).to_le_bytes());
        for (k, v) in &self.headers {
            for part in [k.as_bytes(), v.as_bytes()] {
                out.extend_from_slice(&(part.len() as u64).to_le_bytes());
                out.extend_from_slice(part);
            }
        }
        out.extend_from_slice(&(self.body.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    /// The response at the start of `bytes` ([`Self::encode`]). It accepts what bincode 1's
    /// `deserialize` accepted, so every stored entry reads as before: bytes after the body are
    /// ignored, as there. Refused: a truncated value, a length beyond the end, a header field
    /// that is not UTF-8.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = StoredReader(bytes);
        let status = r.u16()?;
        // Every field takes at least its two lengths.
        let count = r.len(16)?;
        // Reserved for a few fields only (each takes far more memory than its 16 bytes of
        // input); more grow the vector as they are read.
        let mut headers = Vec::with_capacity(count.min(MAX_RESERVED_FIELDS));
        for _ in 0..count {
            let name = r.string()?;
            let value = r.string()?;
            headers.push((name, value));
        }
        let body = r.bytes()?.to_vec();
        Ok(Self {
            status,
            headers,
            body,
        })
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The inner request of `plaintext`, without any [`SYNTHETIC_HEADER`] field: see
/// [`parse_inner_request_marked`], whose mark this drops.
#[allow(dead_code)] // the library's users (fuzz targets, the client crate's tests); the binary reads the mark
pub fn parse_inner_request(plaintext: &[u8]) -> Result<InnerRequest> {
    parse_inner_request_marked(plaintext).map(|(request, _)| request)
}

/// Parse Binary HTTP request (RFC 9292) from plaintext.
///
/// The message may be followed by zero padding (RFC 9292 §3.8), which clients add to hide the
/// request size; any non-zero byte after the trailer section refuses the request. The field and
/// control data checks of RFC 9292 apply (the `bhttp` crate's), and a pseudo-field in the header
/// section is refused.
///
/// Returns the inner request and whether it was marked synthetic (exactly one
/// [`SYNTHETIC_HEADER`] field, `1`). Every such field is removed here, so no request this module
/// parses carries one, and nothing that reads the request (routing, policies, forwarding) ever
/// sees it.
pub fn parse_inner_request_marked(plaintext: &[u8]) -> Result<(InnerRequest, bool)> {
    let mut cursor = Cursor::new(plaintext);
    let msg = Message::read_bhttp(&mut cursor)
        .map_err(|e| anyhow!("Binary HTTP parse error: {:?}", e))?;
    let end = usize::try_from(cursor.position())?;
    if plaintext[end..].iter().any(|&b| b != 0) {
        return Err(anyhow!(
            "Binary HTTP parse error: non-zero bytes after the message"
        ));
    }

    let control = msg.control();
    let method_bytes = control.method().ok_or_else(|| anyhow!("Missing method"))?;
    let path_bytes = control.path().ok_or_else(|| anyhow!("Missing path"))?;

    // Strict UTF-8 validation (reject invalid, don't repair)
    let method = std::str::from_utf8(method_bytes)
        .map_err(|_| anyhow!("Method contains invalid UTF-8"))?
        .to_string();
    let path = std::str::from_utf8(path_bytes)
        .map_err(|_| anyhow!("Path contains invalid UTF-8"))?
        .to_string();

    let authority = if let Some(auth_bytes) = control.authority() {
        std::str::from_utf8(auth_bytes)
            .map_err(|_| anyhow!("Authority contains invalid UTF-8"))?
            .to_string()
    } else {
        String::new()
    };

    let headers = msg
        .header()
        .iter()
        .map(|field| {
            // RFC 9292 lets a header section start with pseudo-fields that are not control
            // data; no request the gateway serves has one, so none reaches what reads headers.
            if field.name().starts_with(b":") {
                return Err(anyhow!("A pseudo-field in the header section"));
            }
            let name = std::str::from_utf8(field.name())
                .map_err(|_| anyhow!("Header name contains invalid UTF-8"))?
                .to_string();
            let value = std::str::from_utf8(field.value())
                .map_err(|_| anyhow!("Header value contains invalid UTF-8"))?
                .to_string();
            Ok((name, value))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut request = InnerRequest {
        method,
        path,
        authority,
        headers,
        body: msg.content().to_vec(),
    };
    let synthetic = request.take_synthetic_marker();
    Ok((request, synthetic))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parser removes the marker: a parsed request never carries it, and the mark is
    /// reported only by `parse_inner_request_marked`.
    #[test]
    fn a_parsed_request_never_carries_the_synthetic_marker() {
        let mut m = vec![0];
        for field in [&b"GET"[..], b"https", b"api.example.com", b"/v1/status"] {
            m.push(field.len() as u8);
            m.extend_from_slice(field);
        }
        let header = [
            &[6u8][..],
            b"accept",
            &[16],
            b"application/json",
            &[17],
            b"x-ohttp-synthetic",
            &[1],
            b"1",
        ]
        .concat();
        m.push(header.len() as u8);
        m.extend_from_slice(&header);
        m.extend_from_slice(&[0, 0]);
        let (request, synthetic) = parse_inner_request_marked(&m).unwrap();
        assert!(synthetic);
        let accept = vec![("accept".to_string(), "application/json".to_string())];
        assert_eq!(request.headers, accept);
        assert_eq!(parse_inner_request(&m).unwrap().headers, accept);
    }

    /// The synthetic marker is removed in any case and with any value; only exactly one field
    /// with the value `1` marks the request.
    #[test]
    fn the_synthetic_marker_is_taken_out_of_the_request() {
        let request = |headers: &[(&str, &str)]| InnerRequest {
            method: "POST".into(),
            path: "/".into(),
            authority: "a.example".into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: vec![],
        };
        for (headers, synthetic) in [
            (&[("content-type", "application/grpc")][..], false),
            (
                &[
                    ("content-type", "application/grpc"),
                    ("x-ohttp-synthetic", "1"),
                ][..],
                true,
            ),
            (&[("X-OHTTP-Synthetic", "1")][..], true),
            (&[("x-ohttp-synthetic", "0")][..], false),
            (
                &[("x-ohttp-synthetic", "1"), ("x-ohttp-synthetic", "1")][..],
                false,
            ),
            (
                &[("x-ohttp-synthetic", "1"), ("X-OHTTP-Synthetic", "1")][..],
                false,
            ),
            (
                &[("x-ohttp-synthetic", "1"), ("x-ohttp-synthetic", "0")][..],
                false,
            ),
        ] {
            let mut r = request(headers);
            assert_eq!(r.take_synthetic_marker(), synthetic, "{headers:?}");
            assert!(
                r.headers
                    .iter()
                    .all(|(k, _)| !k.eq_ignore_ascii_case(SYNTHETIC_HEADER)),
                "{headers:?}"
            );
            assert_eq!(
                r.headers.len(),
                headers
                    .iter()
                    .filter(|(k, _)| !k.eq_ignore_ascii_case(SYNTHETIC_HEADER))
                    .count()
            );
        }
    }

    /// A known-length Binary HTTP request (RFC 9292 §3.1): `POST https://gw.example/p`, one
    /// header field, a body, an empty trailer section.
    fn message() -> Vec<u8> {
        let mut m = vec![0];
        for field in [&b"POST"[..], b"https", b"gw.example", b"/p"] {
            m.push(field.len() as u8);
            m.extend_from_slice(field);
        }
        let header = [&[2u8][..], b"te", &[8], b"trailers"].concat();
        m.push(header.len() as u8);
        m.extend_from_slice(&header);
        m.extend_from_slice(&[3, 1, 2, 3]);
        m.push(0);
        m
    }

    fn summary(r: &InnerRequest) -> (String, String, String, Vec<(String, String)>, Vec<u8>) {
        (
            r.method.clone(),
            r.authority.clone(),
            r.path.clone(),
            r.headers.clone(),
            r.body.clone(),
        )
    }

    #[test]
    fn zero_padding_after_the_message_is_accepted_and_changes_nothing() {
        let plain = parse_inner_request(&message()).unwrap();
        assert_eq!(plain.method, "POST");
        assert_eq!(plain.authority, "gw.example");
        assert_eq!(plain.body, [1, 2, 3]);
        for pad in [1, 100, 4096 - message().len(), 32 << 10] {
            let mut padded = message();
            padded.resize(padded.len() + pad, 0);
            let parsed = parse_inner_request(&padded).unwrap();
            assert_eq!(summary(&parsed), summary(&plain), "{pad}");
        }
    }

    /// Request control data: method, scheme, authority, path.
    type Control<'a> = [&'a [u8]; 4];
    /// Field lines: name, value.
    type Fields<'a> = &'a [(&'a [u8], &'a [u8])];

    /// A known-length Binary HTTP request with the given control data, header fields and
    /// trailer fields (every part shorter than 64 bytes, so each length is one byte).
    fn message_with(control: Control, fields: Fields, trailer: Fields) -> Vec<u8> {
        fn section(fields: Fields) -> Vec<u8> {
            let mut s = Vec::new();
            for (name, value) in fields {
                s.push(name.len() as u8);
                s.extend_from_slice(name);
                s.push(value.len() as u8);
                s.extend_from_slice(value);
            }
            s
        }
        let mut m = vec![0];
        for part in control {
            m.push(part.len() as u8);
            m.extend_from_slice(part);
        }
        for s in [section(fields), b"ab".to_vec(), section(trailer)] {
            m.push(s.len() as u8);
            m.extend_from_slice(&s);
        }
        m
    }

    /// The parser applies the field and control data checks of RFC 9292: field names are
    /// tokens, values carry no NUL, CR or LF and no white space at either end, the method is a
    /// token, the scheme a URI scheme, the authority and path visible ASCII (no userinfo, no
    /// fragment), the path empty, `*` or rooted, and neither section has a pseudo-field. What
    /// the clients send (any case of field names, empty values, white space inside a value, a
    /// port, a query) still parses as before.
    #[test]
    fn field_and_control_data_follow_rfc_9292() {
        const CONTROL: [&[u8]; 4] = [b"POST", b"https", b"gw.example", b"/p"];
        let accepted: &[(Control, Fields)] = &[
            (CONTROL, &[(b"Content-Type", b"application/grpc")]),
            (
                CONTROL,
                &[(b"grpc-accept-encoding", b"identity, deflate, gzip")],
            ),
            (CONTROL, &[(b"x-empty", b"")]),
            (CONTROL, &[(b"x-utf8", "caf\u{e9}".as_bytes())]),
            (
                [b"GET", b"https", b"gw.example:8443", b"/v1/a?b=1&c=%20"],
                &[],
            ),
            ([b"GET", b"https", b"", b"/"], &[]),
            ([b"OPTIONS", b"https", b"gw.example", b"*"], &[]),
        ];
        for (control, fields) in accepted {
            let request = parse_inner_request(&message_with(*control, fields, &[]))
                .unwrap_or_else(|e| panic!("{control:?} {fields:?}: {e}"));
            assert_eq!(request.method.as_bytes(), control[0]);
            assert_eq!(request.authority.as_bytes(), control[2]);
            assert_eq!(request.path.as_bytes(), control[3]);
            assert_eq!(request.headers.len(), fields.len());
            for ((name, value), (n, v)) in request.headers.iter().zip(fields.iter()) {
                assert_eq!((name.as_bytes(), value.as_bytes()), (*n, *v));
            }
            assert_eq!(request.body, b"ab");
        }
        let refused_fields: Fields = &[
            (b"content type", b"x"),
            (b"x\x00", b"x"),
            (b":path", b"/q"),
            (b":x", b"1"),
            (b"x-a", b"one\r\nx-b: two"),
            (b"x-a", b"a\nb"),
            (b"x-a", b"a\x00b"),
            (b"x-a", b" leading"),
            (b"x-a", b"trailing\t"),
        ];
        for field in refused_fields {
            let bytes = message_with(CONTROL, &[*field], &[]);
            assert!(parse_inner_request(&bytes).is_err(), "{field:?}");
        }
        let refused_control: &[Control] = &[
            [b"", b"https", b"gw.example", b"/p"],
            [b"POST", b"", b"gw.example", b"/p"],
            [b"PO ST", b"https", b"gw.example", b"/p"],
            [b"POST", b"1https", b"gw.example", b"/p"],
            [b"POST", b"https", b"user@gw.example", b"/p"],
            [b"POST", b"https", b"gw example", b"/p"],
            [b"POST", b"https", b"gw.example", b"p"],
            [b"POST", b"https", b"gw.example", b"/p#f"],
            [b"POST", b"https", b"gw.example", b"/a b"],
            [b"POST", b"https", b"gw.example", "/caf\u{e9}".as_bytes()],
        ];
        for control in refused_control {
            let bytes = message_with(*control, &[], &[]);
            assert!(parse_inner_request(&bytes).is_err(), "{control:?}");
        }
        let pseudo_trailer = message_with(CONTROL, &[], &[(b":x", b"1")]);
        assert!(parse_inner_request(&pseudo_trailer).is_err());
        let late_pseudo = message_with(CONTROL, &[(b"accept", b"x"), (b":x", b"1")], &[]);
        assert!(parse_inner_request(&late_pseudo).is_err());
        let bad_trailer = message_with(CONTROL, &[], &[(b"x-a", b"a\r\nb")]);
        assert!(parse_inner_request(&bad_trailer).is_err());
    }

    /// Repeated `cookie` fields are folded into one, `; `-separated; an empty one adds nothing.
    #[test]
    fn cookie_fields_are_folded() {
        let fields: Fields = &[
            (b"cookie", b"a=1"),
            (b"accept", b"x"),
            (b"cookie", b"b=2"),
            (b"cookie", b""),
        ];
        let request = parse_inner_request(&message_with(
            [b"GET", b"https", b"gw.example", b"/"],
            fields,
            &[],
        ))
        .unwrap();
        let cookie = ("cookie".to_string(), "a=1; b=2".to_string());
        let accept = ("accept".to_string(), "x".to_string());
        assert_eq!(request.headers, [cookie, accept]);
    }

    /// Where a request may end (RFC 9292 §3.8): a known-length one after any section (the
    /// example request of RFC 9458 has control data only), an indeterminate-length one after
    /// its control data, its header section or its content; never inside a section.
    #[test]
    fn a_request_may_end_between_sections_only() {
        let control = [&b"GET"[..], b"https", b"gw.example", b"/"]
            .iter()
            .flat_map(|part| [&[part.len() as u8][..], *part].concat())
            .collect::<Vec<u8>>();
        let framed = |framing: u8, rest: &[u8]| [&[framing][..], &control[..], rest].concat();
        // RFC 9458 §A: `GET https://example.com/`, known length, control data only.
        let rfc_9458 = hex::decode("00034745540568747470730b6578616d706c652e636f6d012f").unwrap();
        let request = parse_inner_request(&rfc_9458).unwrap();
        assert_eq!(
            (request.method.as_str(), request.authority.as_str()),
            ("GET", "example.com")
        );
        let field = [&[6u8][..], b"accept", &[1], b"x"].concat();
        let accepted = [
            framed(2, &[]),
            framed(2, &[&field[..], &[0]].concat()),
            framed(2, &[&field[..], &[0, 2], b"ab", &[0]].concat()),
            framed(2, &[&field[..], &[0, 2], b"ab", &[0, 0]].concat()),
        ];
        for bytes in &accepted {
            let request =
                parse_inner_request(bytes).unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
            assert_eq!(
                (request.method.as_str(), request.path.as_str()),
                ("GET", "/")
            );
        }
        let refused = [
            framed(2, &field),
            framed(2, &[&field[..], &[0, 2], b"ab"].concat()),
            framed(2, &[&field[..], &[0, 2], b"a"].concat()),
            framed(0, &[field.len() as u8 + 1]),
        ];
        for bytes in &refused {
            assert!(parse_inner_request(bytes).is_err(), "{bytes:02x?}");
        }
    }

    #[test]
    fn non_zero_bytes_after_the_message_are_refused() {
        for junk in [&[1u8][..], &[0, 0, 0x80], &[0xff; 16]] {
            let mut bytes = message();
            bytes.extend_from_slice(junk);
            assert!(parse_inner_request(&bytes).is_err(), "{junk:?}");
        }
    }

    fn stored_sample() -> InnerResponse {
        InnerResponse {
            status: 200,
            headers: vec![
                ("grpc-status".to_string(), "0".to_string()),
                ("content-type".to_string(), "application/grpc".to_string()),
            ],
            body: vec![0, 0, 0, 0, 2, 0x38, 100],
        }
    }

    /// The bytes of `stored_sample` as the entries already stored hold them (bincode 1's
    /// standard configuration: fixed-width little-endian integers, u64 lengths).
    const STORED_SAMPLE: &[u8] = &[
        0xc8, 0x00, // status 200
        2, 0, 0, 0, 0, 0, 0, 0, // 2 header fields
        11, 0, 0, 0, 0, 0, 0, 0, b'g', b'r', b'p', b'c', b'-', b's', b't', b'a', b't', b'u', b's',
        1, 0, 0, 0, 0, 0, 0, 0, b'0', //
        12, 0, 0, 0, 0, 0, 0, 0, b'c', b'o', b'n', b't', b'e', b'n', b't', b'-', b't', b'y', b'p',
        b'e', //
        16, 0, 0, 0, 0, 0, 0, 0, b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n',
        b'/', b'g', b'r', b'p', b'c', //
        7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x38, 100, // body
    ];

    fn same(a: &InnerResponse, b: &InnerResponse) -> bool {
        a.status == b.status && a.headers == b.headers && a.body == b.body
    }

    #[test]
    fn a_stored_response_round_trips() {
        let r = stored_sample();
        assert!(same(&InnerResponse::decode(&r.encode()).unwrap(), &r));
        let empty = InnerResponse {
            status: 0,
            headers: vec![],
            body: vec![],
        };
        assert_eq!(empty.encode(), [0u8; 18]);
        assert!(same(
            &InnerResponse::decode(&empty.encode()).unwrap(),
            &empty
        ));
        let unicode = InnerResponse {
            status: 503,
            headers: vec![
                ("x".to_string(), "\u{e9}\u{1f600}".to_string()),
                (String::new(), String::new()),
            ],
            body: vec![0xff; 70_000],
        };
        assert!(same(
            &InnerResponse::decode(&unicode.encode()).unwrap(),
            &unicode
        ));
    }

    #[test]
    fn entries_already_stored_decode_and_are_written_alike() {
        // Written by gateways of the previous version: read the same, and written the same, so
        // old and new gateways share every tier during a rolling deploy.
        assert_eq!(stored_sample().encode(), STORED_SAMPLE);
        assert!(same(
            &InnerResponse::decode(STORED_SAMPLE).unwrap(),
            &stored_sample()
        ));
    }

    #[test]
    fn truncated_or_garbage_stored_values_are_never_mis_decoded() {
        for n in 0..STORED_SAMPLE.len() {
            assert!(InnerResponse::decode(&STORED_SAMPLE[..n]).is_err(), "{n}");
        }
        // Bytes after the body are ignored, as bincode 1's `deserialize` ignored them.
        let mut trailing = STORED_SAMPLE.to_vec();
        trailing.extend_from_slice(&[0, 0xff, 7]);
        assert!(same(
            &InnerResponse::decode(&trailing).unwrap(),
            &stored_sample()
        ));
        // A length or a count beyond the end, however large, allocates nothing and fails.
        for count in [3u64, 1 << 40, u64::MAX] {
            let mut v = STORED_SAMPLE.to_vec();
            v[2..10].copy_from_slice(&count.to_le_bytes());
            assert!(InnerResponse::decode(&v).is_err(), "{count}");
        }
        let mut body_len = STORED_SAMPLE.to_vec();
        let at = body_len.len() - 15;
        body_len[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(InnerResponse::decode(&body_len).is_err());
        // A header that is not UTF-8.
        let mut not_utf8 = STORED_SAMPLE.to_vec();
        not_utf8[18] = 0xff;
        assert_eq!(
            InnerResponse::decode(&not_utf8).err(),
            Some(DecodeError("a header is not UTF-8"))
        );
        // Every single-byte change of a valid value: never a panic, and whatever decodes is the
        // value whose encoding starts the input.
        for at in 0..STORED_SAMPLE.len() {
            for byte in [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff] {
                let mut v = STORED_SAMPLE.to_vec();
                v[at] = byte;
                if let Ok(r) = InnerResponse::decode(&v) {
                    let e = r.encode();
                    assert_eq!(&v[..e.len()], &e[..], "{at} {byte}");
                }
            }
        }
    }

    /// The responses of the fixtures in `tests/fixtures/stored-response/` (the generator below
    /// builds the same ones).
    fn fixture_responses() -> Vec<(&'static str, InnerResponse)> {
        let h = |k: &str, v: &str| (k.to_string(), v.to_string());
        vec![
            (
                "empty",
                InnerResponse {
                    status: 0,
                    headers: vec![],
                    body: vec![],
                },
            ),
            (
                "headers",
                InnerResponse {
                    status: 200,
                    headers: vec![
                        h("content-type", "application/grpc"),
                        h("grpc-status", "0"),
                        h("grpc-message", ""),
                        h("", "empty name"),
                    ],
                    body: vec![0, 0, 0, 0, 2, 0x38, 100],
                },
            ),
            (
                "non_ascii",
                InnerResponse {
                    status: 503,
                    headers: vec![h("x-n\u{e4}me", "caf\u{e9} \u{65e5}\u{672c} \u{1f600}")],
                    body: "\u{e9}t\u{e9}".as_bytes().to_vec(),
                },
            ),
            (
                "large_body",
                InnerResponse {
                    status: 200,
                    headers: vec![h("grpc-status", "0")],
                    body: (0..70_000u32).map(|i| (i % 251) as u8).collect(),
                },
            ),
        ]
    }

    /// Fixtures written by bincode 1.3.3 itself (`bincode::serialize`, its standard
    /// configuration), one file per response of `fixture_responses`, plus `trailing.bin`: the
    /// `headers` fixture followed by the bytes `[1, 2, 3]`, which bincode 1.3.3's `deserialize`
    /// reads as that response. Generated once by a scratch crate outside the repository
    /// (`bincode = "=1.3.3"`, `serde` derive on a copy of the struct):
    ///
    /// ```text
    /// for (name, r) in fixture_responses() {
    ///     std::fs::write(format!("{name}.bin"), bincode::serialize(&r).unwrap()).unwrap();
    /// }
    /// let mut t = bincode::serialize(&headers_response).unwrap();
    /// t.extend_from_slice(&[1, 2, 3]);
    /// assert!(same(&bincode::deserialize::<R>(&t).unwrap(), &headers_response));
    /// std::fs::write("trailing.bin", t).unwrap();
    /// ```
    ///
    /// SHA-256 of the files as generated:
    ///
    /// ```text
    /// 60daa3a5f7dbfa200f8c82840ecf5b42640b70f3b7218a4c6bbd67db542e75a4  empty.bin
    /// 439665806a2badee2d7d975d9d66cefdada96c1b8a573772bb60e165996b47a4  headers.bin
    /// 2dbdd6fe8476335c55f4686a81b6f4dc752322cf1b65e29b477907296384ec70  non_ascii.bin
    /// 0c66643662f492ad09fb35f783930e2e7c6fe9df902bb6200375652beaf7ac20  large_body.bin
    /// b8842ec0a195da7f644452521327628ab0d596d64f59375ff6d3974f01b68ca3  trailing.bin
    /// ```
    const BINCODE_FIXTURES: &[(&str, &[u8])] = &[
        (
            "empty",
            include_bytes!("../tests/fixtures/stored-response/empty.bin"),
        ),
        (
            "headers",
            include_bytes!("../tests/fixtures/stored-response/headers.bin"),
        ),
        (
            "non_ascii",
            include_bytes!("../tests/fixtures/stored-response/non_ascii.bin"),
        ),
        (
            "large_body",
            include_bytes!("../tests/fixtures/stored-response/large_body.bin"),
        ),
    ];
    const BINCODE_TRAILING: &[u8] =
        include_bytes!("../tests/fixtures/stored-response/trailing.bin");

    /// The SHA-256 of each fixture as bincode 1.3.3 wrote it. A fixture regenerated with
    /// `InnerResponse::encode` would no longer be an independent check: a changed file fails
    /// here; regenerate only with bincode 1.3.3 (the generator above) and update both.
    const BINCODE_FIXTURE_SHA256: &[(&str, &str)] = &[
        (
            "empty",
            "60daa3a5f7dbfa200f8c82840ecf5b42640b70f3b7218a4c6bbd67db542e75a4",
        ),
        (
            "headers",
            "439665806a2badee2d7d975d9d66cefdada96c1b8a573772bb60e165996b47a4",
        ),
        (
            "non_ascii",
            "2dbdd6fe8476335c55f4686a81b6f4dc752322cf1b65e29b477907296384ec70",
        ),
        (
            "large_body",
            "0c66643662f492ad09fb35f783930e2e7c6fe9df902bb6200375652beaf7ac20",
        ),
        (
            "trailing",
            "b8842ec0a195da7f644452521327628ab0d596d64f59375ff6d3974f01b68ca3",
        ),
    ];

    #[test]
    fn bincode_fixtures_are_the_files_bincode_wrote() {
        use sha2::Digest;
        let files = BINCODE_FIXTURES
            .iter()
            .copied()
            .chain([("trailing", BINCODE_TRAILING)]);
        let mut checked = 0;
        for ((name, bytes), (pinned, sha)) in files.zip(BINCODE_FIXTURE_SHA256) {
            assert_eq!(name, *pinned);
            assert_eq!(
                hex::encode(sha2::Sha256::digest(bytes)),
                *sha,
                "{name}.bin changed"
            );
            checked += 1;
        }
        assert_eq!(checked, BINCODE_FIXTURE_SHA256.len());
    }

    #[test]
    fn bincode_fixtures_decode_and_are_written_alike() {
        let responses = fixture_responses();
        assert_eq!(responses.len(), BINCODE_FIXTURES.len());
        for ((name, response), (file, bytes)) in responses.iter().zip(BINCODE_FIXTURES) {
            assert_eq!(name, file);
            assert_eq!(response.encode(), *bytes, "{name}");
            assert!(
                same(&InnerResponse::decode(bytes).unwrap(), response),
                "{name}"
            );
        }
        let headers = &responses[1].1;
        assert_eq!(BINCODE_TRAILING.len(), headers.encode().len() + 3);
        assert!(same(
            &InnerResponse::decode(BINCODE_TRAILING).unwrap(),
            headers
        ));
    }
}
