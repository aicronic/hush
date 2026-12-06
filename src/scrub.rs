//! Replace secret values (and their common encodings) with placeholders.

use aho_corasick::{AhoCorasick, MatchKind};
use base64::Engine;

pub struct Scrubber {
    ac: Option<AhoCorasick>,
    needles: Vec<Vec<u8>>,
    /// Replacement for each needle.
    labels: Vec<Vec<u8>>,
    /// Bytes held back because they may be the start of a secret.
    pending: Vec<u8>,
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    let quoted = serde_json::to_string(s).unwrap_or_default();
    quoted[1..quoted.len().saturating_sub(1)].to_string()
}

impl Scrubber {
    pub fn new(secrets: &[(String, String)]) -> Scrubber {
        use base64::engine::general_purpose as b64;
        let mut needles: Vec<Vec<u8>> = Vec::new();
        let mut labels: Vec<Vec<u8>> = Vec::new();
        for (name, value) in secrets {
            // Very short values would match ordinary text everywhere.
            if value.len() < 6 {
                continue;
            }
            let label = crate::vault::placeholder(name).into_bytes();
            let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
            let variants = [
                value.clone(),
                b64::STANDARD.encode(value),
                b64::STANDARD_NO_PAD.encode(value),
                b64::URL_SAFE.encode(value),
                b64::URL_SAFE_NO_PAD.encode(value),
                hex.to_uppercase(),
                hex,
                url_encode(value),
                json_escape(value),
                value.chars().rev().collect(),
            ];
            for v in variants {
                let v = v.into_bytes();
                if !needles.contains(&v) {
                    needles.push(v);
                    labels.push(label.clone());
                }
            }
        }
        let ac = if needles.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&needles)
                    .expect("needles build"),
            )
        };
        Scrubber { ac, needles, labels, pending: Vec::new() }
    }

    /// Scrub a complete buffer.
    pub fn scrub_bytes(&self, data: &[u8]) -> Vec<u8> {
        match &self.ac {
            None => data.to_vec(),
            Some(ac) => {
                let mut out = Vec::with_capacity(data.len());
                let mut pos = 0;
                for m in ac.find_iter(data) {
                    out.extend_from_slice(&data[pos..m.start()]);
                    out.extend_from_slice(&self.labels[m.pattern().as_usize()]);
                    pos = m.end();
                }
                out.extend_from_slice(&data[pos..]);
                out
            }
        }
    }

    pub fn scrub(&self, text: &str) -> String {
        String::from_utf8_lossy(&self.scrub_bytes(text.as_bytes())).into_owned()
    }

    /// Byte ranges of every secret occurrence in `data`.
    pub fn ranges(&self, data: &[u8]) -> Vec<(usize, usize)> {
        match &self.ac {
            None => Vec::new(),
            Some(ac) => ac.find_iter(data).map(|m| (m.start(), m.end())).collect(),
        }
    }

    pub fn contains_secret(&self, text: &str) -> bool {
        self.ac.as_ref().is_some_and(|ac| ac.is_match(text.as_bytes()))
    }

    /// Length of the longest suffix of `data` that is a proper prefix of a
    /// needle, i.e. what could still turn into a secret with more input.
    fn held_back(&self, data: &[u8]) -> usize {
        let mut best = 0;
        for n in &self.needles {
            let max = n.len().saturating_sub(1).min(data.len());
            for k in (best + 1..=max).rev() {
                if data[data.len() - k..] == n[..k] {
                    best = k;
                    break;
                }
            }
        }
        best
    }

    /// Scrub a stream chunk by chunk. Output is only withheld while its tail
    /// could be the beginning of a secret.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        let Some(ac) = &self.ac else { return chunk.to_vec() };
        let mut data = std::mem::take(&mut self.pending);
        data.extend_from_slice(chunk);
        let mut out = Vec::with_capacity(data.len());
        let mut pos = 0;
        for m in ac.find_iter(&data) {
            out.extend_from_slice(&data[pos..m.start()]);
            out.extend_from_slice(&self.labels[m.pattern().as_usize()]);
            pos = m.end();
        }
        let tail = &data[pos..];
        let keep = self.held_back(tail);
        out.extend_from_slice(&tail[..tail.len() - keep]);
        self.pending = tail[tail.len() - keep..].to_vec();
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }
}

/// Scrub every string inside a JSON value, keeping its shape.
pub fn scrub_json(s: &Scrubber, v: &mut serde_json::Value) -> bool {
    use serde_json::Value;
    match v {
        Value::String(text) => {
            if s.contains_secret(text) {
                *text = s.scrub(text);
                true
            } else {
                false
            }
        }
        Value::Array(items) => items.iter_mut().fold(false, |acc, i| scrub_json(s, i) | acc),
        Value::Object(map) => map.values_mut().fold(false, |acc, i| scrub_json(s, i) | acc),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrubber() -> Scrubber {
        Scrubber::new(&[("KEY".into(), "sk_live_abc123XYZ".into())])
    }

    #[test]
    fn plain_and_encoded() {
        let s = scrubber();
        assert_eq!(s.scrub("a sk_live_abc123XYZ b"), "a {{tightlip:KEY}} b");
        let b64 = base64::engine::general_purpose::STANDARD.encode("sk_live_abc123XYZ");
        assert_eq!(s.scrub(&format!("v={b64}")), "v={{tightlip:KEY}}");
        let hex: String = "sk_live_abc123XYZ".bytes().map(|b| format!("{b:02x}")).collect();
        assert_eq!(s.scrub(&hex), "{{tightlip:KEY}}");
        assert_eq!(s.scrub("ZYX321cba_evil_ks"), "{{tightlip:KEY}}");
    }

    #[test]
    fn stream_split_at_every_point() {
        let text = b"before sk_live_abc123XYZ after sk_live_ab not it";
        for cut in 0..text.len() {
            let mut s = scrubber();
            let mut out = s.feed(&text[..cut]);
            out.extend(s.feed(&text[cut..]));
            out.extend(s.finish());
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "before {{tightlip:KEY}} after sk_live_ab not it",
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn stream_does_not_delay_ordinary_output() {
        let mut s = scrubber();
        assert_eq!(s.feed(b"Password: "), b"Password: ");
    }

    #[test]
    fn json_shape_is_kept() {
        let s = scrubber();
        let mut v = serde_json::json!({"stdout": "x sk_live_abc123XYZ", "code": 0, "l": ["sk_live_abc123XYZ"]});
        assert!(scrub_json(&s, &mut v));
        assert_eq!(v, serde_json::json!({"stdout": "x {{tightlip:KEY}}", "code": 0, "l": ["{{tightlip:KEY}}"]}));
    }

    #[test]
    fn short_secrets_are_not_needles() {
        let s = Scrubber::new(&[("PIN".into(), "1234".into())]);
        assert_eq!(s.scrub("port 1234"), "port 1234");
    }
}
