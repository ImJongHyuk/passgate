//! The text code a person pastes into the chat after a Passkey ceremony on the approval page.
//!
//! `PGA1` + base32( length:u16 | body | first 4 bytes of SHA-256(body) )
//! body = kind:u8 | request id:16 bytes | fields, each length:u16 + bytes
//!
//! Base32 has no character that chat formatting eats, and the length lets the reader stop before
//! any text that follows the code. `approval-page/public/page.js` writes the same format.

use sha2::{Digest, Sha256};

pub const ANSWER_PREFIX: &str = "PGA1";
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const CHECKSUM_LEN: usize = 4;
const MAX_BODY: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerKind {
    Approve(Assertion),
    Deny(Assertion),
    Register(Registration),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub client_data_json: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub request: [u8; 16],
    pub kind: AnswerKind,
}

impl Answer {
    pub fn encode(&self) -> String {
        let (kind, fields): (u8, Vec<&[u8]>) = match &self.kind {
            AnswerKind::Approve(a) | AnswerKind::Deny(a) => (
                if matches!(self.kind, AnswerKind::Approve(_)) {
                    1
                } else {
                    2
                },
                vec![
                    &a.credential_id,
                    &a.authenticator_data,
                    &a.client_data_json,
                    &a.signature,
                ],
            ),
            AnswerKind::Register(r) => (
                3,
                vec![&r.credential_id, &r.attestation_object, &r.client_data_json],
            ),
        };
        let mut body = vec![kind];
        body.extend_from_slice(&self.request);
        for f in fields {
            body.extend_from_slice(&(f.len() as u16).to_be_bytes());
            body.extend_from_slice(f);
        }
        let mut data = (body.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&body);
        data.extend_from_slice(&Sha256::digest(&body)[..CHECKSUM_LEN]);
        format!("{ANSWER_PREFIX}{}", base32(&data))
    }

    /// Reads a code out of pasted text. The error text is meant for the person who pasted it.
    pub fn decode(text: &str) -> Result<Self, String> {
        let text = strip_entities(text);
        let start = text
            .to_ascii_uppercase()
            .find(ANSWER_PREFIX)
            .ok_or_else(|| format!("no answer code found: it starts with {ANSWER_PREFIX}"))?;
        let data = unbase32(&text[start + ANSWER_PREFIX.len()..])?;
        let len = usize::from(u16::from_be_bytes([data[0], data[1]]));
        let (body, checksum) = data[2..].split_at(len);
        if checksum != &Sha256::digest(body)[..CHECKSUM_LEN] {
            return Err(damaged());
        }
        Self::parse(body).ok_or_else(damaged)
    }

    fn parse(body: &[u8]) -> Option<Self> {
        let (&kind, rest) = body.split_first()?;
        let (request, mut rest) = rest.split_first_chunk::<16>()?;
        let mut field = || -> Option<Vec<u8>> {
            let (len, tail) = rest.split_first_chunk::<2>()?;
            let (value, tail) = tail.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
            rest = tail;
            Some(value.to_vec())
        };
        let credential_id = field()?;
        let kind = if kind == 3 {
            AnswerKind::Register(Registration {
                credential_id,
                attestation_object: field()?,
                client_data_json: field()?,
            })
        } else {
            let assertion = Assertion {
                credential_id,
                authenticator_data: field()?,
                client_data_json: field()?,
                signature: field()?,
            };
            match kind {
                1 => AnswerKind::Approve(assertion),
                2 => AnswerKind::Deny(assertion),
                _ => return None,
            }
        };
        rest.is_empty().then_some(Self {
            request: *request,
            kind,
        })
    }
}

fn damaged() -> String {
    "the answer code is damaged (its checksum does not match): copy it again from the page".into()
}

/// Some chat APIs hand out `>` and quotes as HTML entities, whose letters would join the code.
fn strip_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let entity = rest.find(';').filter(|&end| {
            end <= 8
                && rest[1..end]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '#')
        });
        match entity {
            Some(end) => {
                out.push(' ');
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn base32(data: &[u8]) -> String {
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[(acc >> bits) as usize & 31]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[(acc << (5 - bits)) as usize & 31]));
    }
    out
}

/// Decodes exactly as many bytes as the code says it has; spaces, line breaks, quotes and other
/// marks in between are skipped, text after the code is not looked at.
fn unbase32(text: &str) -> Result<Vec<u8>, String> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in text.chars().filter(|c| c.is_alphanumeric()) {
        let up = c.to_ascii_uppercase();
        let v = ALPHABET
            .iter()
            .position(|&a| char::from(a) == up)
            .ok_or_else(damaged)?;
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
        if out.len() >= 2 {
            let body = usize::from(u16::from_be_bytes([out[0], out[1]]));
            if body > MAX_BODY {
                return Err(damaged());
            }
            if out.len() == 2 + body + CHECKSUM_LEN {
                return Ok(out);
            }
        }
    }
    Err(
        "the answer code is incomplete: its end is missing, copy the whole code from the page"
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Answer {
        Answer {
            request: [7; 16],
            kind: AnswerKind::Approve(Assertion {
                credential_id: vec![1; 20],
                authenticator_data: vec![2; 37],
                client_data_json: b"{\"type\":\"webauthn.get\"}".to_vec(),
                signature: vec![3; 71],
            }),
        }
    }

    #[test]
    fn round_trip_survives_what_chat_clients_do_to_text() {
        let a = sample();
        let code = a.encode();
        assert_eq!(Answer::decode(&code).unwrap(), a);

        let wrapped: Vec<String> = code
            .as_bytes()
            .chunks(31)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect();
        for text in [
            format!("here you go: \u{201c}{code}\u{201d} thanks, bye"),
            format!("> {}", wrapped.join("\n> ")),
            format!("&gt; {}", wrapped.join("\n&gt; ")),
            format!("```\r\n{}\r\n```", wrapped.join("\r\n")),
            wrapped.join("\u{200b}\u{00a0}"),
            code.to_lowercase(),
        ] {
            assert_eq!(Answer::decode(&text).unwrap(), a, "{text}");
        }
    }

    #[test]
    fn damaged_pastes_get_a_clear_message() {
        let code = sample().encode();
        assert!(Answer::decode("ok, approved")
            .unwrap_err()
            .contains("no answer code"));
        assert!(Answer::decode(&code[..code.len() - 9])
            .unwrap_err()
            .contains("incomplete"));
        let mut other = code.clone().into_bytes();
        other[60] = if other[60] == b'A' { b'B' } else { b'A' };
        let other = String::from_utf8(other).unwrap();
        assert!(Answer::decode(&other).unwrap_err().contains("damaged"));
        assert!(Answer::decode(&code.replacen("PGA1", "PGA1\u{e9}", 1))
            .unwrap_err()
            .contains("damaged"));
        assert!(Answer::decode("PGA1").unwrap_err().contains("incomplete"));
    }
}
