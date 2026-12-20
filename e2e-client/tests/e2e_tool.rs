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

//! The `ohttp-e2e` binary run as a subprocess against a local HTTP server that serves a key
//! configuration and plays the relay (always answering 500, so a run that gets as far as the
//! relay fails after one POST). Each test checks what the tool sent: which key-configuration
//! source it used, and that nothing at all is sent when a setting is refused.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest as _, Sha256};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The signing key of the tests' envelopes.
fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

/// An `application/ohttp-keys` document of one configuration of the suite the client speaks
/// (X25519, HKDF-SHA256, AES-128-GCM), its public key the X25519 base point.
fn plain_document() -> Vec<u8> {
    let mut config = vec![1u8];
    config.extend_from_slice(&0x0020u16.to_be_bytes());
    let mut public_key = [0u8; 32];
    public_key[0] = 9;
    config.extend_from_slice(&public_key);
    config.extend_from_slice(&4u16.to_be_bytes());
    config.extend_from_slice(&0x0001u16.to_be_bytes());
    config.extend_from_slice(&0x0001u16.to_be_bytes());
    let mut document = (config.len() as u16).to_be_bytes().to_vec();
    document.extend_from_slice(&config);
    document
}

/// A mainnet envelope of [`plain_document`], valid now, signed by [`signing_key`]; with
/// `tampered`, a byte of the document is changed after signing.
fn envelope(tampered: bool) -> Vec<u8> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (not_before, not_after) = (now - 60, now + 3600);
    let mut document = plain_document();
    let mut message = b"zodl-ohttp-configs-v1".to_vec();
    message.push(0);
    message.extend_from_slice(b"mainnet");
    message.push(0);
    message.extend_from_slice(&not_before.to_be_bytes());
    message.extend_from_slice(&not_after.to_be_bytes());
    message.extend_from_slice(&document);
    let key = signing_key();
    let sig = key.sign(&message);
    if tampered {
        document[10] ^= 1;
    }
    let key_id = hex::encode(&Sha256::digest(key.verifying_key().as_bytes())[..4]);
    format!(
        r#"{{"v":1,"network":"mainnet","configs":"{}","not_before":{not_before},"not_after":{not_after},"key_id":"{key_id}","sig":"{}"}}"#,
        BASE64.encode(&document),
        BASE64.encode(sig.to_bytes()),
    )
    .into_bytes()
}

/// The hybrid suite's key id in [`v2_document`].
const HYBRID_KEY_ID: u8 = 130;

/// The seed of the hybrid key pair of [`v2_document`].
const HYBRID_SEED: [u8; 32] = [0x55; 32];

/// A QUIC variable-length integer (RFC 9000 §16), as Binary HTTP and chunked OHTTP write them.
#[cfg(unix)]
fn varint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=0x3f => out.push(value as u8),
        0x40..=0x3fff => out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes()),
        _ => out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes()),
    }
}

/// A known-length Binary HTTP response (RFC 9292): status 200, `content-type:
/// application/grpc`, an empty gRPC message, and the trailer `grpc-status: <grpc_status>`.
#[cfg(unix)]
fn grpc_answer(grpc_status: &str) -> Vec<u8> {
    let section = |fields: &[(&str, &str)]| {
        let mut section = Vec::new();
        for (name, value) in fields {
            varint(&mut section, name.len() as u64);
            section.extend_from_slice(name.as_bytes());
            varint(&mut section, value.len() as u64);
            section.extend_from_slice(value.as_bytes());
        }
        let mut out = Vec::new();
        varint(&mut out, section.len() as u64);
        out.extend_from_slice(&section);
        out
    };
    let mut answer = vec![1];
    varint(&mut answer, 200);
    answer.extend_from_slice(&section(&[("content-type", "application/grpc")]));
    varint(&mut answer, 5);
    answer.extend_from_slice(&[0; 5]);
    answer.extend_from_slice(&section(&[("grpc-status", grpc_status)]));
    answer
}

/// A stand-in gateway for the hybrid key of [`v2_document`]: it opens a chunked request
/// sealed to it (draft-ietf-ohai-chunked-ohttp-08 §6.1, MLKEM1024-P384, HKDF-SHA384,
/// AES-256-GCM) and seals [`grpc_answer`] as a chunked response (§6.2: the exported secret,
/// `enc || response_nonce` as the salt, one final chunk). `None` for a request it cannot open.
#[cfg(unix)]
fn hybrid_gateway(grpc_status: &'static str) -> Gateway {
    hybrid_gateway_keeping(grpc_status, None)
}

/// [`hybrid_gateway`] that also keeps the plaintext of every request it opens in `opened`.
#[cfg(unix)]
fn hybrid_gateway_keeping(
    grpc_status: &'static str,
    opened: Option<Arc<std::sync::Mutex<Vec<Vec<u8>>>>>,
) -> Gateway {
    use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
    use hpke::{Deserializable as _, Kem as _};
    type Kem = hpke::kem::MlKem1024P384;
    Arc::new(move |body: &[u8]| {
        let (sk, _) = Kem::derive_keypair(&HYBRID_SEED);
        const ENC: usize = 1665;
        let hdr = body.get(..7)?;
        if hdr != [HYBRID_KEY_ID, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02] {
            return None;
        }
        let enc = body.get(7..7 + ENC)?;
        let mut rest = body.get(7 + ENC..)?;
        let encapped = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).ok()?;
        let mut info = b"message/bhttp chunked request".to_vec();
        info.push(0);
        info.extend_from_slice(hdr);
        let mut ctx = hpke::setup_receiver::<hpke::aead::AesGcm256, hpke::kdf::HkdfSha384, Kem>(
            &hpke::OpModeR::Base,
            &sk,
            &encapped,
            &info,
        )
        .ok()?;
        // Every chunk opens, the final one (length 0, then the rest) with the AAD "final".
        let mut plaintext = Vec::new();
        loop {
            let first = *rest.first()?;
            let (len, skip) = match first >> 6 {
                0 => (u64::from(first & 0x3f), 1),
                1 => (
                    u64::from(u16::from_be_bytes([first & 0x3f, *rest.get(1)?])),
                    2,
                ),
                _ => return None,
            };
            rest = &rest[skip..];
            if len == 0 {
                plaintext.extend(ctx.open(rest, b"final").ok()?);
                break;
            }
            let (chunk, after) = rest.split_at_checked(len as usize)?;
            plaintext.extend(ctx.open(chunk, b"").ok()?);
            rest = after;
        }
        if let Some(opened) = &opened {
            opened.lock().unwrap().push(plaintext);
        }
        let mut secret = [0u8; 32];
        ctx.export(b"message/bhttp chunked response", &mut secret)
            .ok()?;
        let response_nonce = [0x66u8; 32];
        let mut salt = enc.to_vec();
        salt.extend_from_slice(&response_nonce);
        let prk = hkdf::Hkdf::<sha2::Sha384>::new(Some(&salt), &secret);
        let (mut key, mut nonce) = ([0u8; 32], [0u8; 12]);
        prk.expand(b"key", &mut key).ok()?;
        prk.expand(b"nonce", &mut nonce).ok()?;
        // The first (and final) chunk: counter 0, so the nonce as derived.
        let sealed = aes_gcm::Aes256Gcm::new_from_slice(&key)
            .ok()?
            .encrypt(
                aes_gcm::Nonce::from_slice(&nonce),
                Payload {
                    msg: &grpc_answer(grpc_status),
                    aad: b"final",
                },
            )
            .ok()?;
        let mut answer = response_nonce.to_vec();
        answer.push(0);
        answer.extend_from_slice(&sealed);
        Some(answer)
    })
}

/// The SLH-DSA-SHA2-256s key of signing generation `generation` (1 or 2) of the tests' version 2
/// envelopes (derived from fixed seeds).
fn slh_dsa_key(generation: u64) -> &'static slh_dsa::SigningKey<slh_dsa::Sha2_256s> {
    type Key = slh_dsa::SigningKey<slh_dsa::Sha2_256s>;
    static KEYS: [std::sync::OnceLock<Key>; 2] =
        [std::sync::OnceLock::new(), std::sync::OnceLock::new()];
    let g = generation as u8;
    KEYS[usize::from(g - 1)]
        .get_or_init(|| Key::slh_keygen_internal(&[0x11 + g; 32], &[0x22 + g; 32], &[0x33 + g; 32]))
}

/// The Ed25519 key of signing generation `generation` (1 or 2) of the tests' envelopes.
fn v2_ed25519_key(generation: u64) -> SigningKey {
    SigningKey::from_bytes(&[0x44 + generation as u8; 32])
}

/// `OHTTP_E2E_ENVELOPE_V2_KEYS_<NET>` for the keys of [`v2_envelope`], signing generation
/// `generation`, written as the gateway's public key list (one entry per line).
fn v2_keys(generation: u64) -> String {
    let slh = slh_dsa_key(generation).as_ref().to_bytes();
    format!(
        "ed25519:{generation}:{}\nslh-dsa-sha2-256s:{generation}:{}",
        hex::encode(v2_ed25519_key(generation).verifying_key().as_bytes()),
        hex::encode(slh.as_slice())
    )
}

/// An `application/ohttp-keys` document of the classic configuration of [`plain_document`]
/// and, with `hybrid`, a configuration of the hybrid suite (MLKEM1024-P384, HKDF-SHA384,
/// AES-256-GCM, key id [`HYBRID_KEY_ID`]) after it, as a gateway lists them.
fn v2_document(hybrid: bool) -> Vec<u8> {
    use hpke::{Kem as _, Serializable as _};
    let mut document = plain_document();
    if hybrid {
        let (_, public_key) = hpke::kem::MlKem1024P384::derive_keypair(&HYBRID_SEED);
        let public_key = public_key.to_bytes();
        let mut config = vec![HYBRID_KEY_ID];
        config.extend_from_slice(&0x0051u16.to_be_bytes());
        config.extend_from_slice(public_key.as_slice());
        config.extend_from_slice(&4u16.to_be_bytes());
        config.extend_from_slice(&0x0002u16.to_be_bytes());
        config.extend_from_slice(&0x0002u16.to_be_bytes());
        document.extend_from_slice(&(config.len() as u16).to_be_bytes());
        document.extend_from_slice(&config);
    }
    document
}

/// What [`V2::build`] damages after signing.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
enum Corrupt {
    Nothing,
    /// A byte of the configurations: both signatures fail.
    Document,
    /// A byte of the Ed25519 signature only.
    Ed25519,
    /// A byte of the SLH-DSA signature only.
    SlhDsa,
}

/// A version 2 envelope, signed with the [`v2_ed25519_key`] and [`slh_dsa_key`] of its signing
/// generation, valid now.
struct V2<'a> {
    network: &'a str,
    document: &'a [u8],
    generation: u64,
    keyset: u64,
    /// 0 none, 1 `pq1`.
    pq_floor: u8,
    /// The relay weights object: empty under policy version 1, any bytes under policy
    /// version 2 (the envelope's signatures cover them; the object is checked on its own).
    weights: &'a [u8],
    corrupt: Corrupt,
    /// How long ago its validity started, in seconds (a later issuance of the same envelope
    /// starts later).
    started_ago: u64,
}

impl<'a> V2<'a> {
    /// A mainnet envelope of `document`, signing generation 1, key set 1, floor `pq1` when the
    /// document lists a hybrid configuration, policy version 1, undamaged.
    fn of(document: &'a [u8]) -> Self {
        V2 {
            network: "mainnet",
            document,
            generation: 1,
            keyset: 1,
            pq_floor: u8::from(document.len() > plain_document().len()),
            weights: &[],
            corrupt: Corrupt::Nothing,
            started_ago: 60,
        }
    }

    fn build(&self) -> Vec<u8> {
        const CONTEXT: &[u8] = b"zodl-ohttp-envelope-v2";
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut t = b"ZOHTTPE2".to_vec();
        t.push(2);
        t.push(self.network.len() as u8);
        t.extend_from_slice(self.network.as_bytes());
        t.extend_from_slice(&self.generation.to_be_bytes());
        t.extend_from_slice(&self.generation.to_be_bytes());
        t.extend_from_slice(&self.keyset.to_be_bytes());
        let policy: u16 = if self.weights.is_empty() { 1 } else { 2 };
        t.extend_from_slice(&policy.to_be_bytes());
        t.push(self.pq_floor);
        t.extend_from_slice(&(now - self.started_ago).to_be_bytes());
        t.extend_from_slice(&(now - self.started_ago + 3600).to_be_bytes());
        t.extend_from_slice(&(self.document.len() as u32).to_be_bytes());
        let document_at = t.len();
        t.extend_from_slice(self.document);
        t.extend_from_slice(&(self.weights.len() as u32).to_be_bytes());
        t.extend_from_slice(self.weights);
        let mut ed_message = CONTEXT.to_vec();
        ed_message.push(0);
        ed_message.extend_from_slice(&t);
        let ed = v2_ed25519_key(self.generation);
        let mut ed_sig = ed.sign(&ed_message).to_bytes();
        let slh = slh_dsa_key(self.generation);
        let mut slh_sig = slh
            .try_sign_with_context(&t, CONTEXT, None)
            .unwrap()
            .to_bytes()
            .to_vec();
        let mut envelope = t;
        match self.corrupt {
            Corrupt::Nothing => {}
            Corrupt::Document => envelope[document_at + 10] ^= 1,
            Corrupt::Ed25519 => ed_sig[5] ^= 1,
            Corrupt::SlhDsa => slh_sig[100] ^= 1,
        }
        envelope.push(0x01);
        envelope.extend_from_slice(&Sha256::digest(ed.verifying_key().as_bytes()));
        envelope.extend_from_slice(&ed_sig);
        envelope.push(0x02);
        envelope.extend_from_slice(&Sha256::digest(slh.as_ref().to_bytes().as_slice()));
        envelope.extend_from_slice(&slh_sig);
        envelope
    }

    /// A local server that serves this envelope as the key configuration.
    fn serve(&self) -> Server {
        Server::start(self.build(), "application/octet-stream")
    }
}

/// The log entry of a connection closed (or timed out) before it sent a byte.
const NO_REQUEST: &str = "<connection without a request>";

/// A local HTTP/1.1 server: `GET /keys` answers `keys` (body, `Content-Type`), any other
/// request 500. Every request line it gets is logged, as soon as the request's head is read; a
/// connection that sends nothing is logged as [`NO_REQUEST`] and not answered.
struct Server {
    base: String,
    log: Arc<Mutex<Vec<String>>>,
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
}

/// What a [`Server`] answers to `POST /relay`: the sealed answer to the request body, or `None`
/// for the 500 of every other request.
type Gateway = Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

impl Server {
    fn start(keys: Vec<u8>, content_type: &'static str) -> Server {
        Self::start_with(keys, content_type, None)
    }

    /// [`Server::start`] whose `POST /relay` is answered by `gateway` (`message/ohttp-chunked-res`).
    fn start_with(keys: Vec<u8>, content_type: &'static str, gateway: Option<Gateway>) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&log);
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let posted = Arc::clone(&bodies);
        // Serves until the test process ends.
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                // A client that stops sending does not hold up the requests after it.
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                if head.is_empty() {
                    seen.lock().unwrap().push(NO_REQUEST.to_string());
                    continue;
                }
                let head = String::from_utf8_lossy(&head).to_string();
                let length: usize = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.trim().parse().ok())
                    .unwrap_or(0);
                // Logged once its head is read, whether or not its body arrives.
                let line = head.lines().next().unwrap_or_default();
                let request: String = line.split(' ').take(2).collect::<Vec<_>>().join(" ");
                seen.lock().unwrap().push(request.clone());
                let mut body = vec![0u8; length];
                let _ = stream.read_exact(&mut body);
                if request.starts_with("POST ") {
                    posted.lock().unwrap().push(body.clone());
                }
                let answered = match &gateway {
                    Some(gateway) if request == "POST /relay" => gateway(&body),
                    _ => None,
                };
                let (status, content_type, body) = if request == "GET /keys" {
                    ("200 OK", content_type, keys.as_slice())
                } else if let Some(answer) = &answered {
                    ("200 OK", "message/ohttp-chunked-res", answer.as_slice())
                } else {
                    ("500 Internal Server Error", "text/plain", &b"no"[..])
                };
                let answer = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes());
                let _ = stream.write_all(body);
            }
        });
        Server { base, log, bodies }
    }

    fn requests(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    /// The bodies of the POST requests, in the order received.
    fn posted(&self) -> Vec<Vec<u8>> {
        self.bodies.lock().unwrap().clone()
    }
}

/// Whether the inherited variable `name` could change what a run of the tool does: its own
/// settings and the proxy variables of its HTTP stack.
fn affects_the_tool(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("OHTTP_E2E_")
        || upper == "NETWORK"
        || ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"].contains(&upper.as_str())
}

/// `ohttp-e2e`, without the inherited variables that [`affect the tool`](affects_the_tool):
/// the rest of the environment (on Windows `SystemRoot`, which sockets need) is kept, so the
/// tests do not depend on what a process does with an empty environment.
fn tool() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ohttp-e2e"));
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_none_or(affects_the_tool) {
            command.env_remove(name);
        }
    }
    command
}

/// How long a run of the tool may take before it is killed and the test fails: longer than
/// the tool's own HTTP timeout, so that a stalled exchange is reported by the tool first.
const DEADLINE: Duration = Duration::from_secs(120);

/// The output of `command` ([`run_captured`] with the [`DEADLINE`], no ready marker and
/// [`COLLECT`]).
fn output_of(command: &mut Command) -> Output {
    run_captured(command, None, DEADLINE, COLLECT)
}

/// How long the output of a command that exited (or was killed) is waited for, both streams
/// together: a descendant that still holds its standard output or error keeps them open.
const COLLECT: Duration = Duration::from_secs(5);

/// A pipe read to its end by a thread of its own. What was read so far stays available, so
/// that a pipe a descendant keeps open can still be shown up to that point.
struct Collected {
    bytes: Arc<Mutex<Vec<u8>>>,
    ended: std::sync::mpsc::Receiver<()>,
}

impl Collected {
    fn new(mut pipe: impl Read + Send + 'static) -> Collected {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let (sender, ended) = std::sync::mpsc::channel();
        let shared = Arc::clone(&bytes);
        std::thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            loop {
                match pipe.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => shared.lock().unwrap().extend_from_slice(&buffer[..n]),
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let _ = sender.send(());
        });
        Collected { bytes, ended }
    }

    /// Everything the pipe carried if it ends by `until`, otherwise what was read until then.
    fn until(&self, until: Instant) -> Result<Vec<u8>, Vec<u8>> {
        let wait = until.saturating_duration_since(Instant::now());
        let ended = !matches!(
            self.ended.recv_timeout(wait),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        let bytes = self.bytes.lock().unwrap().clone();
        if ended {
            Ok(bytes)
        } else {
            Err(bytes)
        }
    }
}

/// The text of a stream for a failure message; a stream that was still open is marked as
/// partial.
fn shown(collected: &Result<Vec<u8>, Vec<u8>>) -> String {
    match collected {
        Ok(bytes) => String::from_utf8_lossy(bytes).to_string(),
        Err(bytes) => format!(
            "{}<still open, a descendant holds it: the output so far>",
            String::from_utf8_lossy(bytes)
        ),
    }
}

/// The output of `command`, run with its standard output and error captured, each read by a
/// thread of its own. A run that has not exited by `deadline` is killed, reaped and fails the
/// test, with what it wrote. After the exit (or the kill) the output is waited for `collect`
/// at most; a stream a descendant still holds open then fails the test too (also when the
/// command itself exited), with the output read up to that point, marked as partial. The
/// test then no longer waits for such a stream; its reader thread ends only when the
/// descendant closes it.
///
/// With `ready`, the deadline counts from when that path exists (so that a test does not race
/// the command's own setup); a command that creates neither it nor exits within [`DEADLINE`]
/// is killed and fails the test.
fn run_captured(
    command: &mut Command,
    ready: Option<&Path>,
    deadline: Duration,
    collect: Duration,
) -> Output {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = Collected::new(child.stdout.take().unwrap());
    let stderr = Collected::new(child.stderr.take().unwrap());
    let spawned = Instant::now();
    let mut started = ready.is_none().then_some(spawned);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.is_none() && ready.is_some_and(Path::exists) {
            started = Some(Instant::now());
        }
        let late = match started {
            Some(started) => started.elapsed() > deadline,
            None => spawned.elapsed() > DEADLINE,
        };
        if late {
            let _ = child.kill();
            let _ = child.wait();
            // What it wrote until then, to tell where it stopped.
            let until = Instant::now() + collect;
            let (stderr, stdout) = (stderr.until(until), stdout.until(until));
            let what = match started {
                Some(_) => format!("did not exit within {deadline:?}"),
                None => format!("neither became ready nor exited within {DEADLINE:?}"),
            };
            panic!(
                "the command {what}: killed\nstderr: {}\nstdout: {}",
                shown(&stderr),
                shown(&stdout)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let until = Instant::now() + collect;
    match (stdout.until(until), stderr.until(until)) {
        (Ok(stdout), Ok(stderr)) => Output {
            status,
            stdout,
            stderr,
        },
        (stdout, stderr) => panic!(
            "the command exited, but a descendant kept its output open for {collect:?}\n\
             stderr: {}\nstdout: {}",
            shown(&stderr),
            shown(&stdout)
        ),
    }
}

/// [`tool`] with `config_url`, the relay at `relay_url`, the mainnet configuration (signed by
/// [`signing_key`]) and the plain-HTTP opt-in.
fn command(config_url: &str, relay_url: &str) -> Command {
    let pubkey = hex::encode(signing_key().verifying_key().as_bytes());
    let mut command = tool();
    command
        .args([
            config_url,
            relay_url,
            "lightwalletd.example",
            "POST",
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock",
        ])
        .env("OHTTP_E2E_GATEWAY_HOST_MAINNET", "ohttp-gateway.example")
        .env("OHTTP_E2E_RELAY_URL_MAINNET", "https://relay.example/relay")
        .env(
            "OHTTP_E2E_KEYS_DNS_NAME_MAINNET",
            "mainnet.ohttp-keys.example",
        )
        .env("OHTTP_E2E_SIGNING_PUBKEY_MAINNET", pubkey)
        .env("OHTTP_E2E_PLAIN_HTTP_RELAY", "1");
    command
}

/// [`command`] run with `env` added.
fn run(config_url: &str, relay_url: &str, env: &[(&str, &str)]) -> Output {
    let mut command = command(config_url, relay_url);
    for (name, value) in env {
        command.env(name, value);
    }
    output_of(&mut command)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).to_string()
}

/// Runs the tool against `server`, returning stdout and stderr; asserts that it failed.
fn run_failing(server: &Server, env: &[(&str, &str)]) -> (String, String) {
    let output = run(
        &format!("{}/keys", server.base),
        &format!("{}/relay", server.base),
        env,
    );
    assert!(!output.status.success());
    (text(&output.stdout), text(&output.stderr))
}

const SIGNED: (&str, &str) = ("OHTTP_E2E_KEY_CONFIG_SOURCE", "signed");
const PLAIN: (&str, &str) = ("OHTTP_E2E_KEY_CONFIG_SOURCE", "plain");
const SIGNED_V2: (&str, &str) = ("OHTTP_E2E_KEY_CONFIG_SOURCE", "signed-v2");

#[test]
fn an_explicit_signed_source_refuses_an_unsigned_answer() {
    let server = Server::start(plain_document(), "application/ohttp-keys");
    let (stdout, stderr) = run_failing(&server, &[SIGNED]);
    assert!(stdout.contains("[1] signed config"), "{stdout}");
    assert!(!stdout.contains("signed-configs: OK"), "{stdout}");
    // Refused for what it is, not for some other failure.
    assert!(stderr.contains("not a signed envelope"), "{stderr}");
    assert!(!stderr.contains("deprecated"), "{stderr}");
    // The relay was never posted to.
    assert_eq!(server.requests(), ["GET /keys"]);
}

#[test]
fn an_explicit_signed_source_refuses_a_tampered_envelope() {
    let server = Server::start(envelope(true), "application/json");
    let (stdout, stderr) = run_failing(&server, &[SIGNED]);
    assert!(stdout.contains("[1] signed config"), "{stdout}");
    assert!(stderr.contains("bad signature"), "{stderr}");
    assert_eq!(server.requests(), ["GET /keys"]);
}

/// The control of the two tests above: the same envelope untampered is accepted, also when
/// the answer is labelled as the unsigned document (the explicit source wins over the label),
/// and the run goes on to the relay.
#[test]
fn an_explicit_signed_source_wins_over_the_answers_content_type() {
    let server = Server::start(envelope(false), "application/ohttp-keys");
    let (stdout, stderr) = run_failing(&server, &[SIGNED]);
    assert!(stdout.contains("signed-configs: OK"), "{stdout}");
    assert!(stderr.contains("relay returned 500"), "{stderr}");
    assert_eq!(server.requests(), ["GET /keys", "POST /relay"]);
}

/// An explicit `plain` is never verified as signed, even when the answer is labelled
/// `application/json`; the guess (deprecated, with its warning) would verify that answer.
#[test]
fn an_explicit_plain_source_wins_over_the_answers_content_type() {
    let server = Server::start(plain_document(), "application/json");
    let (stdout, stderr) = run_failing(&server, &[PLAIN]);
    assert!(stdout.contains("[1] key config"), "{stdout}");
    assert!(!stdout.contains("signed config"), "{stdout}");
    assert!(stderr.contains("relay returned 500"), "{stderr}");
    assert!(!stderr.contains("deprecated"), "{stderr}");
    assert_eq!(server.requests(), ["GET /keys", "POST /relay"]);

    let guessed = Server::start(plain_document(), "application/json");
    let (stdout, stderr) = run_failing(&guessed, &[]);
    assert!(
        stderr.contains("warning: guessing the key-configuration source"),
        "{stderr}"
    );
    assert!(stderr.contains("deprecated"), "{stderr}");
    assert!(stdout.contains("[1] signed config"), "{stdout}");
    assert_eq!(guessed.requests(), ["GET /keys"]);
}

/// The `key selected` line of a run's output.
fn key_selected(stdout: &str) -> &str {
    stdout
        .lines()
        .find(|line| line.trim_start().starts_with("key selected:"))
        .unwrap_or_else(|| panic!("no key selected line: {stdout}"))
}

/// The version 2 source with `OHTTP_E2E_ENVELOPE_V2_KEYS_MAINNET` = `keys`, as `run_failing` takes
/// them.
fn v2_env(keys: &str) -> [(&str, &str); 2] {
    [SIGNED_V2, ("OHTTP_E2E_ENVELOPE_V2_KEYS_MAINNET", keys)]
}

/// The version 2 source seals under the hybrid suite of a verified envelope: the run names the
/// suite (never the key id), and the request the relay gets is a chunked request to the hybrid
/// key (key id, KEM, KDF and AEAD in its header, then the 1665-byte encapsulated key), padded
/// to the length of the classic request of the same size class. A version 1 source keeps its
/// line as it always was.
#[test]
fn the_v2_source_seals_under_the_hybrid_suite() {
    let hybrid = v2_document(true);
    let server = V2::of(&hybrid).serve();
    let keys = v2_keys(1);
    let (stdout, stderr) = run_failing(&server, &v2_env(&keys));
    assert!(stdout.contains("[1] v2 envelope"), "{stdout}");
    assert!(stdout.contains("envelope-v2: OK not_after="), "{stdout}");
    assert!(
        stdout.contains("effective_floor=pq1 state=memory"),
        "{stdout}"
    );
    assert_eq!(
        key_selected(&stdout),
        "    key selected: kem=0x0051 kdf=0x0002 aead=0x0002 suite=mlkem1024p384"
    );
    assert!(stderr.contains("relay returned 500"), "{stderr}");
    assert_eq!(server.requests(), ["GET /keys", "POST /relay"]);
    let posted = server.posted();
    assert_eq!(
        posted[0][..7],
        [HYBRID_KEY_ID, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02]
    );
    assert!(posted[0].len() > 7 + 1665, "{}", posted[0].len());

    // The same envelope with the classic suite only (and no floor): the classic suite.
    let classic_document = v2_document(false);
    let classic = V2::of(&classic_document).serve();
    let (stdout, _) = run_failing(&classic, &v2_env(&keys));
    assert_eq!(
        key_selected(&stdout),
        "    key selected: kem=0x0020 kdf=0x0001 aead=0x0001 suite=x25519"
    );
    let classic_posted = classic.posted();
    assert_eq!(
        classic_posted[0][1..7],
        [0x00, 0x20, 0x00, 0x01, 0x00, 0x01]
    );
    // The padding: the hybrid request is as long as the classic one of the same request.
    assert_eq!(posted[0].len(), classic_posted[0].len());

    // Both suites offered and no floor at all (neither signed nor set): still the hybrid one,
    // the strongest.
    let no_floor = V2 {
        pq_floor: 0,
        ..V2::of(&hybrid)
    }
    .serve();
    let (stdout, _) = run_failing(&no_floor, &v2_env(&keys));
    assert!(
        stdout.contains("effective_floor=none state=memory"),
        "{stdout}"
    );
    assert_eq!(
        key_selected(&stdout),
        "    key selected: kem=0x0051 kdf=0x0002 aead=0x0002 suite=mlkem1024p384"
    );
    assert_eq!(
        no_floor.posted()[0][..7],
        [HYBRID_KEY_ID, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02]
    );

    // A version 1 source: the line it always printed.
    let v1 = Server::start(plain_document(), "application/ohttp-keys");
    let (stdout, _) = run_failing(&v1, &[PLAIN]);
    assert_eq!(
        key_selected(&stdout),
        "    key selected: kem=0x0020 kdf=0x0001 aead=0x0001"
    );
}

/// The whole exchange under the hybrid suite, as a periodic check runs it (`pq1`, a state file,
/// `OHTTP_E2E_EXPECT_OK=1`): a stand-in gateway opens the request with the hybrid key and seals
/// its answer, which the tool opens: inner 200 and `grpc-status: 0` succeed, `grpc-status: 14`
/// fails the run.
#[cfg(unix)]
#[test]
fn a_hybrid_exchange_succeeds_end_to_end() {
    let dir = TempDir::new("v2-exchange");
    let state = dir.path().join("check.state");
    let state = state.to_str().unwrap();
    let keys = v2_keys(1);
    let [source, keys_var] = v2_env(&keys);
    let hybrid = v2_document(true);
    let env = [
        source,
        keys_var,
        ("OHTTP_E2E_PQ_FLOOR", "pq1"),
        ("OHTTP_E2E_ROLLBACK_STATE", state),
        ("OHTTP_E2E_EXPECT_OK", "1"),
    ];
    let run_against = |server: &Server| {
        run(
            &format!("{}/keys", server.base),
            &format!("{}/relay", server.base),
            &env,
        )
    };
    let ok = Server::start_with(
        V2::of(&hybrid).build(),
        "application/octet-stream",
        Some(hybrid_gateway("0")),
    );
    for _ in 0..2 {
        let output = run_against(&ok);
        let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(key_selected(&stdout).contains("kem=0x0051"), "{stdout}");
        assert!(
            stdout.contains("effective_floor=pq1 state=file"),
            "{stdout}"
        );
        assert!(stdout.contains("inner response status=200"), "{stdout}");
        assert!(stdout.contains("(trailer) grpc-status: 0"), "{stdout}");
    }
    let unavailable = Server::start_with(
        V2::of(&hybrid).build(),
        "application/octet-stream",
        Some(hybrid_gateway("14")),
    );
    let output = run_against(&unavailable);
    assert!(!output.status.success());
    assert!(
        text(&output.stderr).contains("grpc-status 14"),
        "{}",
        text(&output.stderr)
    );
}

/// A run with a trace id marks itself as synthetic inside the encapsulated request
/// (`x-ohttp-synthetic: 1`, which no relay can read or drop); a run without one does not.
#[cfg(unix)]
#[test]
fn a_run_with_a_trace_id_marks_the_inner_request_synthetic() {
    let dir = TempDir::new("synthetic-mark");
    let state = dir.path().join("check.state");
    let state = state.to_str().unwrap();
    let keys = v2_keys(1);
    let [source, keys_var] = v2_env(&keys);
    let hybrid = v2_document(true);
    let opened = Arc::new(std::sync::Mutex::new(Vec::new()));
    let server = Server::start_with(
        V2::of(&hybrid).build(),
        "application/octet-stream",
        Some(hybrid_gateway_keeping("0", Some(opened.clone()))),
    );
    for trace in [Some("synthetic-check-1"), None] {
        let mut command = command(
            &format!("{}/keys", server.base),
            &format!("{}/relay", server.base),
        );
        for (name, value) in [
            source,
            keys_var,
            ("OHTTP_E2E_PQ_FLOOR", "pq1"),
            ("OHTTP_E2E_ROLLBACK_STATE", state),
            ("OHTTP_E2E_EXPECT_OK", "1"),
        ] {
            command.env(name, value);
        }
        if let Some(trace) = trace {
            command.arg(trace);
        }
        let output = output_of(&mut command);
        assert!(
            output.status.success(),
            "{}\n{}",
            text(&output.stdout),
            text(&output.stderr)
        );
    }
    let opened = opened.lock().unwrap();
    assert_eq!(opened.len(), 2);
    // The Binary HTTP field as the gateway honours it: name length 17, the name, value length 1,
    // the value `1`; exactly once in the traced run, the name nowhere in the other.
    let count =
        |plain: &[u8], needle: &[u8]| plain.windows(needle.len()).filter(|w| *w == needle).count();
    assert_eq!(
        count(&opened[0], b"\x11x-ohttp-synthetic\x011"),
        1,
        "the traced run is marked once"
    );
    assert_eq!(count(&opened[0], b"x-ohttp-synthetic"), 1);
    assert_eq!(
        count(&opened[1], b"x-ohttp-synthetic"),
        0,
        "the run without a trace id is not"
    );
}

/// An empty `OHTTP_E2E_PQ_FLOOR` or `OHTTP_E2E_ROLLBACK_STATE` counts as unset with the version 2
/// source too: no floor (a classic-only envelope is taken) and a state in memory.
#[test]
fn empty_v2_settings_count_as_unset() {
    let keys = v2_keys(1);
    let [source, keys_var] = v2_env(&keys);
    let classic_document = v2_document(false);
    let classic = V2::of(&classic_document).serve();
    let (stdout, _) = run_failing(
        &classic,
        &[
            source,
            keys_var,
            ("OHTTP_E2E_PQ_FLOOR", ""),
            ("OHTTP_E2E_ROLLBACK_STATE", ""),
        ],
    );
    assert!(
        stdout.contains("effective_floor=none state=memory"),
        "{stdout}"
    );
    assert!(key_selected(&stdout).contains("kem=0x0020"), "{stdout}");
    assert_eq!(classic.requests(), ["GET /keys", "POST /relay"]);
}

/// A `signed` or `plain` run fails before anything is sent on a non-Unicode value of a version
/// 2 setting, naming it, never the value.
#[cfg(unix)]
#[test]
fn a_v1_run_refuses_a_non_unicode_v2_setting() {
    use std::os::unix::ffi::OsStrExt as _;
    let server = Server::start(plain_document(), "application/ohttp-keys");
    let (keys, relay) = (
        format!("{}/keys", server.base),
        format!("{}/relay", server.base),
    );
    for name in [
        "OHTTP_E2E_PQ_FLOOR",
        "OHTTP_E2E_ROLLBACK_STATE",
        "OHTTP_E2E_ENVELOPE_V2_KEYS_MAINNET",
        "OHTTP_E2E_ENVELOPE_V2_KEYS_TESTNET",
    ] {
        for source in [PLAIN, SIGNED] {
            let output = output_of(
                command(&keys, &relay)
                    .env(source.0, source.1)
                    .env(name, std::ffi::OsStr::from_bytes(b"not-shown\xff")),
            );
            assert!(!output.status.success());
            let stderr = text(&output.stderr);
            assert!(
                stderr.contains(&format!("{name} is not valid Unicode")),
                "{stderr}"
            );
            assert!(!stderr.contains("not-shown"), "{stderr}");
            assert!(server.requests().is_empty(), "{name}");
        }
    }
}

/// A guessed run whose config URL is a version 2 envelope URL names the version 2 source on
/// standard error, and is otherwise the guessed run it was.
#[test]
fn a_guessed_v2_url_names_the_v2_source() {
    let server = Server::start(plain_document(), "application/ohttp-keys");
    let output = run(
        &format!("{}/ohttp-configs/signed/v2", server.base),
        &format!("{}/relay", server.base),
        &[],
    );
    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("read with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2"),
        "{stderr}"
    );
    assert!(text(&output.stdout).contains("(signed|plain)"));
    // Not for a version 1 URL.
    let output = run(
        &format!("{}/ohttp-configs/signed", server.base),
        &format!("{}/relay", server.base),
        &[],
    );
    assert!(!text(&output.stderr).contains("signed-v2"));
}

/// A periodic check's settings: `OHTTP_E2E_PQ_FLOOR=pq1` seals under the hybrid suite of an envelope
/// whose own floor is none, and refuses an envelope without a hybrid configuration for the
/// floor before the relay is posted to.
#[test]
fn the_pq1_floor_takes_the_hybrid_suite_or_refuses_the_envelope() {
    let keys = v2_keys(1);
    let floor = ("OHTTP_E2E_PQ_FLOOR", "pq1");
    let hybrid = v2_document(true);
    let server = V2 {
        pq_floor: 0,
        ..V2::of(&hybrid)
    }
    .serve();
    let [source, keys_var] = v2_env(&keys);
    let (stdout, _) = run_failing(&server, &[source, keys_var, floor]);
    assert!(stdout.contains("floor=pq1"), "{stdout}");
    assert!(key_selected(&stdout).contains("kem=0x0051"), "{stdout}");
    assert_eq!(server.requests(), ["GET /keys", "POST /relay"]);

    let classic_document = v2_document(false);
    let classic = V2::of(&classic_document).serve();
    let (stdout, stderr) = run_failing(&classic, &[source, keys_var, floor]);
    assert!(
        stderr.contains("no configuration at or above the post-quantum floor pq1"),
        "{stderr}"
    );
    assert!(!stdout.contains("key selected"), "{stdout}");
    assert_eq!(classic.requests(), ["GET /keys"]);
}

/// A floor refusal is decided by the anti-rollback state before it writes: the state file is
/// left as it was (here: not created).
#[cfg(unix)]
#[test]
fn a_floor_refusal_leaves_the_state_file_as_it_was() {
    let dir = TempDir::new("v2-floor");
    let state = dir.path().join("check.state");
    let state = state.to_str().unwrap();
    let keys = v2_keys(1);
    let [source, keys_var] = v2_env(&keys);
    let classic_document = v2_document(false);
    let classic = V2::of(&classic_document).serve();
    let (_, stderr) = run_failing(
        &classic,
        &[
            source,
            keys_var,
            ("OHTTP_E2E_PQ_FLOOR", "pq1"),
            ("OHTTP_E2E_ROLLBACK_STATE", state),
        ],
    );
    assert!(
        stderr.contains("no configuration at or above the post-quantum floor pq1"),
        "{stderr}"
    );
    assert_eq!(classic.requests(), ["GET /keys"]);
    assert!(!Path::new(state).exists(), "the state was not written");
}

/// The state keeps the floor an envelope signed: after an envelope of floor `pq1` was accepted, a
/// later run on the same file refuses an envelope without a hybrid configuration even without
/// `OHTTP_E2E_PQ_FLOOR`, and leaves the state as it was.
#[cfg(unix)]
#[test]
fn the_state_keeps_a_signed_floor() {
    let dir = TempDir::new("v2-signed-floor");
    let state = dir.path().join("check.state");
    let state = state.to_str().unwrap();
    let keys = v2_keys(1);
    let [source, keys_var] = v2_env(&keys);
    let env = [source, keys_var, ("OHTTP_E2E_ROLLBACK_STATE", state)];
    let hybrid = v2_document(true);
    let signed_floor = V2::of(&hybrid).serve();
    let (stdout, _) = run_failing(&signed_floor, &env);
    assert!(stdout.contains("effective_floor=pq1"), "{stdout}");
    let stored = std::fs::read(state).unwrap();

    let classic_document = v2_document(false);
    let classic = V2 {
        keyset: 2,
        ..V2::of(&classic_document)
    }
    .serve();
    let (stdout, stderr) = run_failing(&classic, &env);
    assert!(stderr.contains("post-quantum floor pq1"), "{stderr}");
    assert!(!stdout.contains("key selected"), "{stdout}");
    assert_eq!(classic.requests(), ["GET /keys"]);
    assert_eq!(std::fs::read(state).unwrap(), stored);
}

/// A refusal by `OHTTP_E2E_PQ_FLOOR` on an existing state file leaves it as it was, and the floor
/// of the variable is not kept: a later run without it takes the classic-only envelope.
#[cfg(unix)]
#[test]
fn the_floor_variable_refuses_on_an_existing_state_and_is_not_kept() {
    let dir = TempDir::new("v2-env-floor");
    let state = dir.path().join("check.state");
    let state = state.to_str().unwrap();
    let keys = v2_keys(1);
    let [source, keys_var] = v2_env(&keys);
    let state_var = ("OHTTP_E2E_ROLLBACK_STATE", state);
    let hybrid = v2_document(true);
    let first = V2 {
        pq_floor: 0,
        ..V2::of(&hybrid)
    }
    .serve();
    let (stdout, _) = run_failing(&first, &[source, keys_var, state_var]);
    assert!(stdout.contains("effective_floor=none"), "{stdout}");
    let stored = std::fs::read(state).unwrap();

    // A later key set (the same one with other configurations would be an equivocation).
    let classic_document = v2_document(false);
    let classic = V2 {
        keyset: 2,
        ..V2::of(&classic_document)
    }
    .serve();
    let (_, stderr) = run_failing(
        &classic,
        &[source, keys_var, state_var, ("OHTTP_E2E_PQ_FLOOR", "pq1")],
    );
    assert!(stderr.contains("post-quantum floor pq1"), "{stderr}");
    assert_eq!(classic.requests(), ["GET /keys"]);
    assert_eq!(std::fs::read(state).unwrap(), stored);
    let (stdout, _) = run_failing(&classic, &[source, keys_var, state_var]);
    assert!(key_selected(&stdout).contains("kem=0x0020"), "{stdout}");
}

/// Nor is it written on an accept: a run with `OHTTP_E2E_PQ_FLOOR=pq1` that takes a hybrid
/// envelope of floor none leaves a state on which a later run without the variable takes a
/// classic-only envelope.
#[cfg(unix)]
#[test]
fn the_floor_variable_is_not_kept_after_an_accept() {
    let dir = TempDir::new("v2-env-floor-accept");
    let state = dir.path().join("check.state");
    let state = state.to_str().unwrap();
    let keys = v2_keys(1);
    let [source, keys_var] = v2_env(&keys);
    let state_var = ("OHTTP_E2E_ROLLBACK_STATE", state);
    let hybrid = v2_document(true);
    let first = V2 {
        pq_floor: 0,
        ..V2::of(&hybrid)
    }
    .serve();
    let (stdout, _) = run_failing(
        &first,
        &[source, keys_var, state_var, ("OHTTP_E2E_PQ_FLOOR", "pq1")],
    );
    assert!(key_selected(&stdout).contains("kem=0x0051"), "{stdout}");
    let classic_document = v2_document(false);
    let classic = V2 {
        keyset: 2,
        ..V2::of(&classic_document)
    }
    .serve();
    let (stdout, _) = run_failing(&classic, &[source, keys_var, state_var]);
    assert!(key_selected(&stdout).contains("kem=0x0020"), "{stdout}");
}

/// A failure of the state file itself (a damaged state, a lock that cannot be taken, a path
/// that names a directory) names the variable, never the path, and nothing is posted.
#[cfg(unix)]
#[test]
fn a_state_file_failure_names_the_variable_not_the_path() {
    let dir = TempDir::new("v2-state-fail-not-shown");
    let keys = v2_keys(1);
    let [source, keys_var] = v2_env(&keys);
    let hybrid = v2_document(true);
    let garbage = dir.path().join("garbage.state");
    std::fs::write(&garbage, b"not a state").unwrap();
    let locked = dir.path().join("locked.state");
    std::fs::create_dir(dir.path().join("locked.state.lock")).unwrap();
    let directory = dir.path().join("a-directory");
    std::fs::create_dir(&directory).unwrap();
    let trailing =
        std::path::PathBuf::from(format!("{}/", dir.path().join("trailing.state").display()));
    // A special file a read could block on or fail (a socket here; a FIFO alike).
    let socket = dir.path().join("socket.state");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    // A last component `.` of a directory that does not exist; a path through a regular file.
    let dot = std::path::PathBuf::from(format!("{}/.", dir.path().join("missing").display()));
    let through_file = garbage.join("x.state");
    for (path, error, sent) in [
        (&garbage, "holds no readable state", 1),
        (
            &locked,
            "OHTTP_E2E_ROLLBACK_STATE: anti-rollback: anti-rollback storage: lock file",
            1,
        ),
        (&directory, "must name a regular file, not a directory", 0),
        (&trailing, "must name a regular file, not a directory", 0),
        (&socket, "must name a regular file, not a directory", 0),
        (&dot, "must name a regular file, not a directory", 0),
        (&through_file, "OHTTP_E2E_ROLLBACK_STATE: ", 0),
    ] {
        let server = V2::of(&hybrid).serve();
        let path = path.to_str().unwrap();
        let (_, stderr) = run_failing(
            &server,
            &[source, keys_var, ("OHTTP_E2E_ROLLBACK_STATE", path)],
        );
        assert!(stderr.contains("OHTTP_E2E_ROLLBACK_STATE: "), "{stderr}");
        assert!(stderr.contains(error), "{error}: {stderr}");
        assert!(!stderr.contains("not-shown"), "{stderr}");
        assert_eq!(server.requests().len(), sent, "{error}");
        assert!(!server.requests().contains(&"POST /relay".to_string()));
    }
    assert_eq!(std::fs::read(&garbage).unwrap(), b"not a state");
}

/// A state file in a directory that does not exist fails the run before anything is sent,
/// naming the variable, never the path.
#[test]
fn a_state_file_without_its_directory_is_refused_before_anything_is_sent() {
    let keys = v2_keys(1);
    let [source, keys_var] = v2_env(&keys);
    let hybrid = v2_document(true);
    let server = V2::of(&hybrid).serve();
    let (_, stderr) = run_failing(
        &server,
        &[
            source,
            keys_var,
            (
                "OHTTP_E2E_ROLLBACK_STATE",
                "/nonexistent-not-shown/dir/check.state",
            ),
        ],
    );
    assert!(
        stderr.contains("OHTTP_E2E_ROLLBACK_STATE: the directory of the state file does not exist"),
        "{stderr}"
    );
    assert!(!stderr.contains("not-shown"), "{stderr}");
    assert!(server.requests().is_empty());
}

/// Both signatures are required: a damaged configuration, a damaged Ed25519 signature alone, a
/// damaged SLH-DSA signature alone, keys of another signing generation and an envelope of the
/// other network are each refused before the relay is posted to, and leave the state file as
/// it was.
#[cfg(unix)]
#[test]
fn the_v2_source_refuses_any_bad_envelope_before_the_relay() {
    let dir = TempDir::new("v2-refused");
    let state = dir.path().join("mainnet.state");
    let state = state.to_str().unwrap();
    let keys = v2_keys(1);
    let hybrid = v2_document(true);
    let [source, keys_var] = v2_env(&keys);
    let with_state = [source, keys_var, ("OHTTP_E2E_ROLLBACK_STATE", state)];
    for (envelope, error) in [
        (
            V2 {
                corrupt: Corrupt::Document,
                ..V2::of(&hybrid)
            },
            "bad signature",
        ),
        (
            V2 {
                corrupt: Corrupt::Ed25519,
                ..V2::of(&hybrid)
            },
            "bad signature",
        ),
        (
            V2 {
                corrupt: Corrupt::SlhDsa,
                ..V2::of(&hybrid)
            },
            "bad signature",
        ),
        (
            V2 {
                generation: 2,
                ..V2::of(&hybrid)
            },
            "signing generation",
        ),
        (
            V2 {
                network: "testnet",
                ..V2::of(&hybrid)
            },
            "for another network",
        ),
        // Its validity ended an hour ago.
        (
            V2 {
                started_ago: 7200,
                ..V2::of(&hybrid)
            },
            "not valid now",
        ),
    ] {
        let server = envelope.serve();
        let (stdout, stderr) = run_failing(&server, &with_state);
        assert!(stderr.contains(error), "{error}: {stderr}");
        assert!(!stdout.contains("envelope-v2: OK"), "{stdout}");
        assert_eq!(server.requests(), ["GET /keys"]);
        assert!(
            !Path::new(state).exists(),
            "{error}: the state was not written"
        );
    }
    // The control: the undamaged envelope is accepted and written to the state.
    let server = V2::of(&hybrid).serve();
    let (stdout, _) = run_failing(&server, &with_state);
    assert!(stdout.contains("envelope-v2: OK"), "{stdout}");
    assert!(Path::new(state).exists());
    // A mainnet state is not taken for testnet, and is left as it was.
    let before = std::fs::read(state).unwrap();
    let testnet = V2 {
        network: "testnet",
        ..V2::of(&hybrid)
    }
    .serve();
    let (_, stderr) = run_failing(
        &testnet,
        &[
            source,
            ("NETWORK", "testnet"),
            ("OHTTP_E2E_ENVELOPE_V2_KEYS_TESTNET", keys.as_str()),
            ("OHTTP_E2E_ROLLBACK_STATE", state),
        ],
    );
    assert!(
        stderr.contains(
            "OHTTP_E2E_ROLLBACK_STATE: anti-rollback: the anti-rollback storage holds the state of another network"
        ),
        "{stderr}"
    );
    assert_eq!(testnet.requests(), ["GET /keys"]);
    assert_eq!(std::fs::read(state).unwrap(), before);
}

/// With the key pairs of two signing generations (current and successor), an envelope of
/// either is taken.
#[test]
fn an_envelope_of_either_configured_generation_is_taken() {
    let both = format!("{}\n{}", v2_keys(1), v2_keys(2));
    let hybrid = v2_document(true);
    for generation in [1, 2] {
        let server = V2 {
            generation,
            ..V2::of(&hybrid)
        }
        .serve();
        let (stdout, _) = run_failing(&server, &v2_env(&both));
        assert!(stdout.contains("envelope-v2: OK"), "{generation}: {stdout}");
        assert_eq!(server.requests(), ["GET /keys", "POST /relay"]);
    }
}

/// An envelope of policy version 2 carries a relay weights object, which this tool does not
/// read (it configures no relay weights key): the envelope and its configurations are taken.
#[test]
fn a_v2_envelope_with_a_relay_weights_object_is_taken() {
    let keys = v2_keys(1);
    let hybrid = v2_document(true);
    let server = V2 {
        weights: b"an object the tool does not read",
        ..V2::of(&hybrid)
    }
    .serve();
    let (stdout, _) = run_failing(&server, &v2_env(&keys));
    assert!(stdout.contains("envelope-v2: OK"), "{stdout}");
    assert!(key_selected(&stdout).contains("kem=0x0051"), "{stdout}");
    assert_eq!(server.requests(), ["GET /keys", "POST /relay"]);
}

/// With `OHTTP_E2E_ROLLBACK_STATE` the anti-rollback state survives the run: after an envelope
/// of key set 2 was accepted, one of key set 1 is refused before the relay is posted to, while
/// a run without the file (a first use) accepts it.
#[cfg(unix)]
#[test]
fn the_v2_state_file_refuses_an_older_key_set() {
    let dir = TempDir::new("v2-state");
    let state = dir.path().join("mainnet.state");
    let state = state.to_str().unwrap();
    let keys = v2_keys(1);
    let [source, keys_var] = v2_env(&keys);
    let env = [source, keys_var, ("OHTTP_E2E_ROLLBACK_STATE", state)];
    let hybrid = v2_document(true);
    let newer = V2 {
        keyset: 2,
        ..V2::of(&hybrid)
    }
    .serve();
    let (stdout, _) = run_failing(&newer, &env);
    assert!(stdout.contains("envelope-v2: OK"), "{stdout}");
    assert_eq!(newer.requests(), ["GET /keys", "POST /relay"]);

    // A periodic check: the same envelope again, then a later issuance of it (same signing
    // generation and key set, a later validity), each accepted on the stored state.
    let (stdout, _) = run_failing(&newer, &env);
    assert!(stdout.contains("envelope-v2: OK"), "{stdout}");
    let reissued = V2 {
        keyset: 2,
        started_ago: 30,
        ..V2::of(&hybrid)
    }
    .serve();
    let (stdout, _) = run_failing(&reissued, &env);
    assert!(stdout.contains("envelope-v2: OK"), "{stdout}");
    assert_eq!(reissued.requests(), ["GET /keys", "POST /relay"]);

    let stored = std::fs::read(state).unwrap();
    let older = V2::of(&hybrid).serve();
    let (stdout, stderr) = run_failing(&older, &env);
    assert!(!stdout.contains("envelope-v2: OK"), "{stdout}");
    assert!(
        stderr.contains("anti-rollback: an older key set than the one accepted"),
        "{stderr}"
    );
    assert_eq!(older.requests(), ["GET /keys"]);
    // The refusal changed nothing: the state is the same, and the newer envelope still goes.
    assert_eq!(std::fs::read(state).unwrap(), stored);
    let (stdout, _) = run_failing(&newer, &env);
    assert!(stdout.contains("envelope-v2: OK"), "{stdout}");

    // Without the file every run is a first use.
    let (stdout, _) = run_failing(&older, &env[..2]);
    assert!(stdout.contains("envelope-v2: OK"), "{stdout}");
}

/// The floor, the state file and the version 2 source are refused by the DNS and split modes,
/// which never read the version 2 envelope: nothing is sent.
#[test]
fn the_v2_settings_are_refused_outside_an_exchange_run() {
    for mode in [
        vec!["--key-config-source", "dns", "mainnet"],
        vec!["--split", "mainnet", "1", "lightwalletd.example", "/"],
    ] {
        for name in ["OHTTP_E2E_PQ_FLOOR", "OHTTP_E2E_ROLLBACK_STATE"] {
            let output = output_of(tool().args(&mode).env(name, "pq1"));
            assert!(!output.status.success());
            let stderr = text(&output.stderr);
            assert!(
                stderr.contains(&format!(
                    "{name} is read only with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2"
                )),
                "{mode:?}: {stderr}"
            );
        }
        // Values these modes do not refuse leave them as they were: they go on to their own
        // check (no OHTTP configuration here) whatever the other sources' values are.
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut unchanged: Vec<(&str, std::ffi::OsString)> = vec![
            ("OHTTP_E2E_PQ_FLOOR", "".into()),
            ("OHTTP_E2E_ROLLBACK_STATE", "".into()),
            ("OHTTP_E2E_KEY_CONFIG_SOURCE", "signed".into()),
            ("OHTTP_E2E_KEY_CONFIG_SOURCE", "plain".into()),
            ("OHTTP_E2E_KEY_CONFIG_SOURCE", "garbage".into()),
        ];
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            // Not Unicode: never read as a source here (a set floor or state file, Unicode or
            // not, is refused above).
            unchanged.push((
                "OHTTP_E2E_KEY_CONFIG_SOURCE",
                std::ffi::OsString::from_vec(b"x\xff".to_vec()),
            ));
        }
        for (name, value) in unchanged {
            let output = output_of(tool().args(&mode).env(name, &value));
            assert!(!output.status.success());
            let stderr = text(&output.stderr);
            assert!(
                stderr.contains("no OHTTP configuration for mainnet"),
                "{mode:?} {name}={value:?}: {stderr}"
            );
            assert!(!stderr.contains("signed-v2"), "{stderr}");
            assert!(!stderr.contains("not valid Unicode"), "{stderr}");
        }
        // A set floor or state file is refused whether or not it is Unicode.
        #[cfg(unix)]
        for name in ["OHTTP_E2E_PQ_FLOOR", "OHTTP_E2E_ROLLBACK_STATE"] {
            use std::os::unix::ffi::OsStringExt as _;
            let value = std::ffi::OsString::from_vec(b"x\xff".to_vec());
            let output = output_of(tool().args(&mode).env(name, value));
            assert!(!output.status.success());
            let stderr = text(&output.stderr);
            assert!(
                stderr.contains(&format!("{name} is read only with")),
                "{mode:?}: {stderr}"
            );
        }
        let output = output_of(tool().args(&mode).env(SIGNED_V2.0, SIGNED_V2.1));
        assert!(!output.status.success());
        let stderr = text(&output.stderr);
        assert!(
            stderr
                .contains("OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2 is read only by an exchange run"),
            "{mode:?}: {stderr}"
        );
    }
}

/// A refused setting fails the run before any request: not even the key configuration is
/// fetched. The error names the setting, never the value.
#[test]
fn nothing_is_sent_when_a_setting_is_refused() {
    let server = Server::start(plain_document(), "application/ohttp-keys");
    let good = format!("{}/relay", server.base);
    let later_bad = format!("{good},,https://replay.example/relay?x=1");
    let later_plain = format!("{good}, HTTP://replay.example/relay");
    for (env, error) in [
        (
            vec![PLAIN, ("OHTTP_E2E_REPLAY_URLS", later_bad.as_str())],
            "OHTTP_E2E_REPLAY_URLS entry 2: ",
        ),
        (
            vec![PLAIN, ("OHTTP_E2E_REPLAY_URLS", later_plain.as_str())],
            "OHTTP_E2E_REPLAY_URLS entry 1: the scheme must be written in lower case",
        ),
        (
            vec![PLAIN, ("OHTTP_E2E_DUMP_HEADERS", "0")],
            "OHTTP_E2E_DUMP_HEADERS must be 1 or unset",
        ),
        (
            vec![PLAIN, ("NETWORK", "regtest")],
            "NETWORK must be mainnet or testnet",
        ),
        (
            vec![PLAIN, ("OHTTP_E2E_EXPECT_OK", "0")],
            "OHTTP_E2E_EXPECT_OK must be 1 or unset",
        ),
        (
            vec![PLAIN, ("OHTTP_E2E_REPLAY", "true")],
            "OHTTP_E2E_REPLAY must be 1 or unset",
        ),
        (
            vec![PLAIN, ("OHTTP_E2E_REPLAY_GAP_MS", "soon")],
            "OHTTP_E2E_REPLAY_GAP_MS must be a number of milliseconds",
        ),
        // The guessed source: the run fails on the setting without warning about the guess.
        (
            vec![("NETWORK", "regtest")],
            "NETWORK must be mainnet or testnet",
        ),
        (
            vec![("OHTTP_E2E_KEY_CONFIG_SOURCE", "dns")],
            "OHTTP_E2E_KEY_CONFIG_SOURCE must be signed, signed-v2 or plain",
        ),
        // The version 2 settings: a floor or a state file without the version 2 source, a
        // floor of no known name, and the version 2 source without its keys.
        (
            vec![PLAIN, ("OHTTP_E2E_PQ_FLOOR", "pq1")],
            "OHTTP_E2E_PQ_FLOOR is read only with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2",
        ),
        (
            vec![SIGNED, ("OHTTP_E2E_ROLLBACK_STATE", "soon")],
            "OHTTP_E2E_ROLLBACK_STATE is read only with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2",
        ),
        // Refused as a setting of another source, whatever its value or path.
        (
            vec![PLAIN, ("OHTTP_E2E_PQ_FLOOR", "soon")],
            "OHTTP_E2E_PQ_FLOOR is read only with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2",
        ),
        (
            vec![SIGNED, ("OHTTP_E2E_ROLLBACK_STATE", "/nonexistent-soon/x.state")],
            "OHTTP_E2E_ROLLBACK_STATE is read only with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2",
        ),
        (
            vec![SIGNED_V2, ("OHTTP_E2E_PQ_FLOOR", "soon")],
            "OHTTP_E2E_PQ_FLOOR must be none or pq1",
        ),
        (
            vec![SIGNED_V2],
            "OHTTP_E2E_ENVELOPE_V2_KEYS_MAINNET is needed with OHTTP_E2E_KEY_CONFIG_SOURCE=signed-v2",
        ),
        (
            vec![SIGNED_V2, ("OHTTP_E2E_ENVELOPE_V2_KEYS_MAINNET", "ed25519:1:soon")],
            "OHTTP_E2E_ENVELOPE_V2_KEYS_MAINNET: each signing generation needs both of its keys",
        ),
    ] {
        let (_, stderr) = run_failing(&server, &env);
        assert!(stderr.contains(error), "{env:?}: {stderr}");
        assert!(!stderr.contains("replay.example"), "{stderr}");
        assert!(!stderr.contains("regtest"), "{stderr}");
        assert!(!stderr.contains("soon"), "{stderr}");
        assert!(!stderr.contains("deprecated"), "{stderr}");
        assert!(server.requests().is_empty(), "{env:?}");
    }
    // The relay URL itself: without the opt-in, an http:// relay URL is refused.
    let keys_url = format!("{}/keys", server.base);
    let output = output_of(tool().env("OHTTP_E2E_KEY_CONFIG_SOURCE", "plain").args([
        keys_url.as_str(),
        good.as_str(),
        "lightwalletd.example",
        "POST",
        "/",
    ]));
    assert!(!output.status.success());
    assert!(text(&output.stderr).contains("OHTTP_E2E_PLAIN_HTTP_RELAY=1"));
    assert!(server.requests().is_empty());
    // The control: the same server does answer a run whose settings are accepted.
    let (_, stderr) = run_failing(&server, &[PLAIN]);
    assert!(stderr.contains("relay returned 500"), "{stderr}");
    assert_eq!(server.requests(), ["GET /keys", "POST /relay"]);
}

/// A per-network variable, `OHTTP_E2E_REQUEST_ID` or `OHTTP_E2E_EXTRA_HEADERS` that is not
/// Unicode fails every run before anything is sent, also one with the unsigned source, which
/// does not use the network's configuration.
#[cfg(unix)]
#[test]
fn nothing_is_sent_when_a_network_variable_is_not_unicode() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    let server = Server::start(plain_document(), "application/ohttp-keys");
    let (keys, relay) = (
        format!("{}/keys", server.base),
        format!("{}/relay", server.base),
    );
    for name in [
        "OHTTP_E2E_KEYS_DNS_NAME_MAINNET",
        "OHTTP_E2E_GATEWAY_HOST_TESTNET",
        "OHTTP_E2E_REQUEST_ID",
        "OHTTP_E2E_EXTRA_HEADERS",
    ] {
        for source in [PLAIN, SIGNED] {
            let output = output_of(
                command(&keys, &relay)
                    .env(source.0, source.1)
                    .env(name, OsStr::from_bytes(b"not-shown\xff")),
            );
            assert!(!output.status.success());
            let stderr = text(&output.stderr);
            assert!(
                stderr.contains(&format!("{name} is not valid Unicode")),
                "{stderr}"
            );
            assert!(!stderr.contains("not-shown"), "{stderr}");
            assert!(server.requests().is_empty(), "{name}");
        }
    }
    // An incomplete, invalid configuration is not checked by a run with the unsigned source.
    let output = output_of(
        command(&keys, &relay)
            .env(PLAIN.0, PLAIN.1)
            .env("OHTTP_E2E_GATEWAY_HOST_TESTNET", "Not A Host"),
    );
    assert!(text(&output.stderr).contains("relay returned 500"));
    assert_eq!(server.requests(), ["GET /keys", "POST /relay"]);
}

/// The header count is printed with `OHTTP_E2E_DUMP_HEADERS=1` only; empty is off.
#[test]
fn the_header_count_is_printed_with_1_only() {
    let server = Server::start(plain_document(), "application/ohttp-keys");
    let (stdout, _) = run_failing(&server, &[PLAIN, ("OHTTP_E2E_DUMP_HEADERS", "1")]);
    assert!(stdout.contains(" response headers"), "{stdout}");
    let (stdout, _) = run_failing(&server, &[PLAIN, ("OHTTP_E2E_DUMP_HEADERS", "")]);
    assert!(!stdout.contains(" response headers"), "{stdout}");
}

/// The server's log tells a connection that sent nothing from a request.
#[test]
fn a_connection_without_a_request_is_logged_as_such() {
    let server = Server::start(plain_document(), "application/ohttp-keys");
    drop(std::net::TcpStream::connect(server.base.trim_start_matches("http://")).unwrap());
    let started = std::time::Instant::now();
    while server.requests().is_empty() && started.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(server.requests(), [NO_REQUEST]);
}

/// A new directory of mode 0700 under the temporary directory, with a name of its own;
/// removed when dropped, so also when a test or its setup fails after creating it.
#[cfg(unix)]
struct TempDir(std::path::PathBuf);

#[cfg(unix)]
impl TempDir {
    fn new(case: &str) -> TempDir {
        use std::os::unix::fs::DirBuilderExt as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "ohttp-e2e-test-{}-{nanos}-{}-{case}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        // Created here, private to this user, and never an existing path: `create` fails if
        // there is one, and nothing is removed first.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("a new private temporary directory");
        TempDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(unix)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The message of the panic `run` ends in.
#[cfg(unix)]
fn panic_message(run: impl FnOnce() -> Output + std::panic::UnwindSafe) -> String {
    let payload = std::panic::catch_unwind(run).unwrap_err();
    payload
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_default()
}

/// `script` run by `sh` with the directory `dir` as its first argument.
#[cfg(unix)]
fn sh(script: &str, dir: &TempDir) -> Command {
    let mut command = Command::new("sh");
    command.args(["-c", script, "sh"]).arg(dir.path());
    command
}

/// Ends, when dropped, the descendant whose pid a script wrote to the file `pid` in a
/// directory: on every path out of a test, also a failing one. Nothing is signalled when the
/// file is missing or does not hold a process id above 1, and no error is reported, so that
/// a failure of the test itself is what is shown.
#[cfg(unix)]
struct Descendant(std::path::PathBuf);

#[cfg(unix)]
impl Descendant {
    fn of(dir: &TempDir) -> Descendant {
        Descendant(dir.path().join("pid"))
    }
}

#[cfg(unix)]
impl Drop for Descendant {
    fn drop(&mut self) {
        let Ok(written) = std::fs::read_to_string(&self.0) else {
            return;
        };
        let Ok(pid) = written.trim().parse::<u32>() else {
            return;
        };
        if pid > 1 {
            let _ = Command::new("kill")
                .arg(pid.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// A [`TempDir`] is removed when a panic unwinds past it, with what was written in it.
#[cfg(unix)]
#[test]
fn a_temporary_directory_is_removed_on_unwinding() {
    let created = Mutex::new(None);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir = TempDir::new("unwinding");
        std::fs::write(dir.path().join("file"), b"content").unwrap();
        assert!(dir.path().join("file").exists());
        *created.lock().unwrap() = Some(dir.path().to_path_buf());
        panic!("a step failing after the directory was created");
    }));
    assert!(result.is_err());
    let path = created.lock().unwrap().take().expect("the directory");
    assert!(!path.exists(), "{} was left behind", path.display());
}

/// A run that does not exit is killed at the deadline, with a message saying so and what
/// the run wrote until then. The deadline counts from when the script has written its
/// output, so a slow start of `sh` does not change the result.
#[cfg(unix)]
#[test]
fn a_run_past_the_deadline_is_killed() {
    let dir = TempDir::new("deadline");
    let started = Instant::now();
    let message = panic_message(|| {
        run_captured(
            &mut sh(r#"echo partial >&2; : > "$1/ready"; exec sleep 60"#, &dir),
            Some(&dir.path().join("ready")),
            Duration::from_millis(100),
            COLLECT,
        )
    });
    assert!(message.contains("did not exit within"), "{message}");
    assert!(message.contains("stderr: partial\n"), "{message}");
    assert!(!message.contains("still open"), "{message}");
    assert!(started.elapsed() < Duration::from_secs(20));
}

/// A descendant that keeps the output open does not make a run wait for it: past the deadline
/// the run fails within the bound with the output read so far on both streams, marked as
/// still open, and a command that exits while its descendant holds the output fails as well,
/// with its output. The shell starts the descendant and writes its pid before the deadline
/// counts or the command exits; the test ends the descendant on every path.
#[cfg(unix)]
#[test]
fn a_descendant_holding_the_output_does_not_block() {
    let collect = Duration::from_secs(1);
    let started = Instant::now();

    {
        let dir = TempDir::new("descendant-killed");
        let _descendant = Descendant::of(&dir);
        let message = panic_message(|| {
            run_captured(
                &mut sh(
                    r#"sleep 60 & echo $! > "$1/pid"; echo out; echo partial >&2; : > "$1/ready"; wait"#,
                    &dir,
                ),
                Some(&dir.path().join("ready")),
                Duration::from_millis(100),
                collect,
            )
        });
        assert!(message.contains("did not exit within"), "{message}");
        assert!(
            message.contains("stderr: partial\n<still open, a descendant holds it"),
            "{message}"
        );
        assert!(
            message.contains("stdout: out\n<still open, a descendant holds it"),
            "{message}"
        );
    }

    {
        let dir = TempDir::new("descendant-exited");
        let _descendant = Descendant::of(&dir);
        let message = panic_message(|| {
            run_captured(
                &mut sh(r#"sleep 60 & echo $! > "$1/pid"; echo done"#, &dir),
                None,
                DEADLINE,
                collect,
            )
        });
        assert!(
            message.contains("a descendant kept its output open"),
            "{message}"
        );
        assert!(
            message.contains("stdout: done\n<still open, a descendant holds it"),
            "{message}"
        );
    }

    // Both well before either `sleep` ends.
    assert!(started.elapsed() < Duration::from_secs(20));
}

/// `scripts/test-e2e.sh`, run with bash in a copy of the repository layout it expects, the
/// e2e client replaced by a fake that records how it was called.
#[cfg(unix)]
mod script {
    use super::{output_of, text, TempDir};
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// The fake e2e client. It appends one line per run to `record` next to itself (the run's
    /// number, the settings the script exports and its arguments) and answers as the step
    /// expects: inner 200 with grpc-status 0, or inner 403 for the unknown authority. With
    /// `FAKE_FAIL=first` or `FAKE_FAIL=neg` it exits non-zero in that step instead.
    const FAKE: &str = r#"#!/bin/sh
dir=$(dirname "$0")
n=$(cat "$dir/count" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$dir/count"
echo "run=$n expect_ok=[${OHTTP_E2E_EXPECT_OK-unset}] plain_http=[${OHTTP_E2E_PLAIN_HTTP_RELAY-unset}] source=[${OHTTP_E2E_KEY_CONFIG_SOURCE-unset}] network=[${NETWORK-unset}] args=$*" >> "$dir/record"
if [ "$3" = evil.example ]; then step=neg; else step=first; fi
if [ "${FAKE_FAIL-}" = "$step" ]; then echo "fake failure"; exit 1; fi
if [ "$step" = first ]; then
  echo "[4] inner response status=200"
  echo "    (trailer) grpc-status: 0"
else
  echo "[4] inner response status=403"
fi
"#;

    /// Whether the variable `name` is kept from the script: one the script, the tool or the
    /// fake reads, one that changes how bash runs the script, or a name that is not Unicode.
    fn cleared(name: &OsStr) -> bool {
        name.to_str().is_none_or(|name| {
            name.starts_with("OHTTP_E2E_")
                || [
                    "NETWORK",
                    "GATEWAY_HOST",
                    "RELAY_URL",
                    "CONFIGS_URL",
                    "RELAY_SIMULATOR",
                    "FAKE_FAIL",
                    // What would change how bash runs the script (a caller's
                    // `SHELLOPTS=xtrace` would trace the URLs).
                    "BASH_ENV",
                    "ENV",
                    "SHELLOPTS",
                    "BASHOPTS",
                    // The prefix of `set -x` lines, run through expansions.
                    "PS4",
                ]
                .contains(&name)
                // Exported functions, which bash imports and could run as commands of the
                // script.
                || name.starts_with("BASH_FUNC_")
        })
    }

    /// The variables that change how bash runs the script are cleared, as are the script's
    /// own; the rest of the environment is inherited.
    #[test]
    fn the_shell_and_script_variables_are_cleared() {
        use std::os::unix::ffi::OsStrExt as _;
        for name in [
            "BASH_ENV",
            "ENV",
            "SHELLOPTS",
            "BASHOPTS",
            "PS4",
            "BASH_FUNC_x%%",
            "BASH_FUNC_echo%%",
            "OHTTP_E2E_EXPECT_OK",
            "NETWORK",
            "RELAY_URL",
        ] {
            assert!(cleared(OsStr::new(name)), "{name}");
        }
        assert!(cleared(OsStr::from_bytes(b"NOT_UNICODE_\xff")));
        for name in [
            "PATH",
            "HOME",
            "BASH",
            "PS1",
            "ENVIRONMENT",
            "MY_BASH_FUNC_x",
        ] {
            assert!(!cleared(OsStr::new(name)), "{name}");
        }
    }

    /// A temporary tree with `scripts/test-e2e.sh` and the fake at
    /// `e2e-client/target/release/ohttp-e2e`, in a [`TempDir`]: removed when dropped, also
    /// when its setup fails after the directory was created.
    struct Tree {
        dir: TempDir,
    }

    impl Tree {
        fn new(case: &str) -> Tree {
            // Owned by the guard from here on: a failing step below removes it on unwinding.
            let dir = TempDir::new(&format!("script-{case}"));
            let root = dir.path();
            let bin_dir = root.join("e2e-client/target/release");
            std::fs::create_dir_all(root.join("scripts")).unwrap();
            std::fs::create_dir_all(&bin_dir).unwrap();
            let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../scripts/test-e2e.sh");
            std::fs::copy(script, root.join("scripts/test-e2e.sh")).unwrap();
            // The executable is written by `cp`, not by this process: a file this process had
            // open for writing could still be open in a child another test is spawning, and
            // executing it would then fail as busy.
            let source = root.join("fake.src");
            std::fs::write(&source, FAKE).unwrap();
            let fake = bin_dir.join("ohttp-e2e");
            let copied = output_of(Command::new("cp").arg(&source).arg(&fake));
            assert!(copied.status.success());
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
            Tree { dir }
        }

        /// The script run with `env` (and none of the variables it, the tool or bash's startup
        /// reads inherited) and the trace id `trace-not-shown`: exit code, stdout, stderr.
        fn run(&self, env: &[(&str, &str)]) -> (Option<i32>, String, String) {
            let mut command = Command::new("bash");
            for (name, _) in std::env::vars_os() {
                let ours = cleared(&name);
                if ours {
                    command.env_remove(name);
                }
            }
            command
                .arg(self.root().join("scripts/test-e2e.sh"))
                .arg("trace-not-shown")
                .env("GATEWAY_HOST", "ohttp-gateway.example");
            for (name, value) in env {
                command.env(name, value);
            }
            let output = output_of(&mut command);
            (
                output.status.code(),
                text(&output.stdout),
                text(&output.stderr),
            )
        }

        fn root(&self) -> &Path {
            self.dir.path()
        }

        /// The fake's record, one line per run; empty when it never ran.
        fn record(&self) -> Vec<String> {
            std::fs::read_to_string(self.root().join("e2e-client/target/release/record"))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }
    }

    /// Whether bash can be run; without it the tests pass with a note, except in CI (the
    /// variable `CI` set and not empty), where they fail: the coverage is not lost silently.
    fn bash() -> bool {
        let found = Command::new("bash").arg("--version").output().is_ok();
        if !found {
            let ci = std::env::var_os("CI").is_some_and(|value| !value.is_empty());
            assert!(
                !ci,
                "bash is not on PATH: scripts/test-e2e.sh cannot be tested"
            );
            eprintln!("note: bash is not on PATH, scripts/test-e2e.sh is not tested");
        }
        found
    }

    const RELAY: (&str, &str) = ("RELAY_URL", "https://relay.example/relay");
    const GET_LATEST_BLOCK: &str = "POST /cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock";

    #[test]
    fn a_passing_run_prints_pass_and_neither_url_nor_the_trace_id() {
        if !bash() {
            return;
        }
        let tree = Tree::new("pass");
        let (code, stdout, stderr) = tree.run(&[RELAY]);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(stdout.trim_end().ends_with("PASS"), "{stdout}");
        for hidden in ["relay.example", "ohttp-configs", "trace-not-shown"] {
            assert!(
                !stdout.contains(hidden) && !stderr.contains(hidden),
                "{stdout}{stderr}"
            );
        }
        // Both steps ran, with the defaults the script exports.
        assert_eq!(
            tree.record(),
            [
                format!(
                    "run=1 expect_ok=[unset] plain_http=[unset] source=[plain] network=[testnet] \
                     args=https://ohttp-gateway.example/ohttp-configs https://relay.example/relay \
                     ohttp-gateway.example {GET_LATEST_BLOCK} trace-not-shown"
                ),
                format!(
                    "run=2 expect_ok=[] plain_http=[unset] source=[plain] network=[testnet] \
                     args=https://ohttp-gateway.example/ohttp-configs https://relay.example/relay \
                     evil.example {GET_LATEST_BLOCK} trace-not-shown-neg"
                ),
            ]
        );
    }

    #[test]
    fn a_failing_e2e_client_prints_a_fail_line_in_either_step() {
        if !bash() {
            return;
        }
        for (step, line, runs) in [
            (
                "first",
                "FAIL: GetLatestBlock (the e2e client exited non-zero)",
                1,
            ),
            (
                "neg",
                "FAIL: unknown authority (the e2e client exited non-zero)",
                2,
            ),
        ] {
            let tree = Tree::new(&format!("fail-{step}"));
            let (code, stdout, stderr) = tree.run(&[RELAY, ("FAKE_FAIL", step)]);
            assert_eq!(code, Some(1), "{stdout}{stderr}");
            assert!(stdout.contains(line), "{stdout}");
            assert!(stdout.contains("fake failure"), "{stdout}");
            assert!(!stdout.contains("PASS"), "{stdout}");
            assert_eq!(tree.record().len(), runs);
        }
    }

    /// The caller's `OHTTP_E2E_EXPECT_OK=1` reaches the first step only: the expected inner
    /// 403 of the second would otherwise fail the e2e client.
    #[test]
    fn expect_ok_is_emptied_for_the_unknown_authority_step() {
        if !bash() {
            return;
        }
        let tree = Tree::new("expect-ok");
        let (code, stdout, stderr) = tree.run(&[RELAY, ("OHTTP_E2E_EXPECT_OK", "1")]);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        let record = tree.record();
        assert_eq!(record.len(), 2);
        assert!(record[0].starts_with("run=1 expect_ok=[1] "), "{record:?}");
        assert!(record[1].starts_with("run=2 expect_ok=[] "), "{record:?}");
    }

    #[test]
    fn a_simulator_relay_url_must_end_in_relay_unless_configs_url_is_set() {
        if !bash() {
            return;
        }
        let other_path = ("RELAY_URL", "http://sim.example:8080/x");
        let tree = Tree::new("simulator-path");
        let (code, stdout, stderr) = tree.run(&[other_path, ("RELAY_SIMULATOR", "1")]);
        assert_eq!(code, Some(2), "{stdout}{stderr}");
        assert!(stderr.contains("must end in /relay"), "{stderr}");
        assert!(!stderr.contains("sim.example"), "{stderr}");
        assert!(tree.record().is_empty());
        let (code, stdout, stderr) = tree.run(&[
            other_path,
            ("RELAY_SIMULATOR", "1"),
            ("CONFIGS_URL", "http://sim.example:8080/keys"),
        ]);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        let record = tree.record();
        assert!(
            record[0].contains(
                " plain_http=[1] source=[plain] network=[testnet] \
                 args=http://sim.example:8080/keys http://sim.example:8080/x "
            ),
            "{record:?}"
        );
    }

    #[test]
    fn the_simulator_is_explicit_or_detected_by_its_name() {
        if !bash() {
            return;
        }
        let named = ("RELAY_URL", "http://relay-simulator.example:8080/relay");
        // Explicitly not a simulator: no plain-HTTP opt-in, the gateway's key configuration.
        let tree = Tree::new("simulator-off");
        let (code, stdout, stderr) = tree.run(&[named, ("RELAY_SIMULATOR", "0")]);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(
            tree.record()[0].contains(
                " plain_http=[unset] source=[plain] network=[testnet] \
                 args=https://ohttp-gateway.example/ohttp-configs http://relay-simulator.example"
            ),
            "{:?}",
            tree.record()
        );
        // Unset, empty and auto: detected by the name; 1: whatever the name.
        for (case, env) in [
            ("unset", vec![named]),
            ("empty", vec![named, ("RELAY_SIMULATOR", "")]),
            ("auto", vec![named, ("RELAY_SIMULATOR", "auto")]),
            (
                "one",
                vec![
                    ("RELAY_URL", "http://sim.example:8080/relay"),
                    ("RELAY_SIMULATOR", "1"),
                ],
            ),
        ] {
            let tree = Tree::new(&format!("simulator-{case}"));
            let (code, stdout, stderr) = tree.run(&env);
            assert_eq!(code, Some(0), "{case}: {stdout}{stderr}");
            let record = tree.record();
            assert!(record[0].contains(" plain_http=[1] "), "{case}: {record:?}");
            assert!(
                record[0].contains(":8080/ohttp-configs http://"),
                "{case}: {record:?}"
            );
        }
        // Without the name and without the variable: not a simulator.
        let tree = Tree::new("simulator-unnamed");
        let (code, _, _) = tree.run(&[RELAY]);
        assert_eq!(code, Some(0));
        assert!(tree.record()[0].contains(" plain_http=[unset] "));
    }

    #[test]
    fn an_unknown_relay_simulator_value_is_refused() {
        if !bash() {
            return;
        }
        let tree = Tree::new("simulator-bogus");
        let (code, stdout, stderr) = tree.run(&[RELAY, ("RELAY_SIMULATOR", "bogus")]);
        assert_eq!(code, Some(2), "{stdout}{stderr}");
        assert!(stderr.contains("RELAY_SIMULATOR must be"), "{stderr}");
        assert!(tree.record().is_empty());
    }
}
