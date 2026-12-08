use anyhow::{Result, anyhow, ensure};
use secrets_scanner::rules::validation::RulesetConfig;
use std::{sync::OnceLock, time::Duration};

mod matcher;
use matcher::{Matcher, Rules};

const WITHHELD: &str = "command output withheld: secret filtering failed";
const LIMIT: &str = "command output withheld: secret filtering output limit exceeded";
const UTF8: &str = "command output withheld: secret filtering requires UTF-8 text";

pub struct Filter {
    streams: Option<Streams>,
    limit: usize,
}

impl Filter {
    pub fn new(limit: usize) -> Self {
        Self {
            streams: None,
            limit,
        }
    }

    pub async fn push(&mut self, stderr: bool, bytes: Vec<u8>) -> Result<Vec<u8>> {
        let streams = self.streams.take();
        let limit = self.limit;
        // Keep compilation and matching off the executor. A cancelled/timed-out
        // worker has no persistence or transport callback and cannot publish data.
        let (streams, output) = tokio::time::timeout(
            Duration::from_secs(60),
            tokio::task::spawn_blocking(move || -> Result<_> {
                let mut streams = match streams {
                    Some(streams) => streams,
                    None => Streams::new(limit)?,
                };
                let output = streams.push(stderr, &bytes)?;
                Ok((streams, output))
            }),
        )
        .await
        .map_err(|_| anyhow!(WITHHELD))?
        .map_err(|_| anyhow!(WITHHELD))??;
        self.streams = Some(streams);
        Ok(output)
    }

    pub fn finish(self) -> Result<[Vec<u8>; 2]> {
        match self.streams {
            Some(mut streams) => streams.finish(),
            None => Ok(Default::default()),
        }
    }
}

struct Stream {
    matcher: Matcher,
    utf8: Vec<u8>,
}

struct Streams {
    rules: &'static Rules,
    streams: [Stream; 2],
    raw: usize,
    emitted: usize,
    limit: usize,
}

impl Streams {
    fn new(limit: usize) -> Result<Self> {
        // Load only the pinned rules. No environment, cache, inline exemptions,
        // entropy thresholds, allowlists or keyword prefilters may suppress a
        // match. Mask complete regex matches, not just their capture groups.
        // This deliberately over-redacts so a future suffix cannot upgrade a
        // previously released low-entropy/partial token into a secret.
        static RULES: OnceLock<Result<Rules, ()>> = OnceLock::new();
        let rules = RULES
            .get_or_init(|| {
                let mut patterns = Vec::new();
                for source in [
                    secrets_scanner::rules::BUNDLED_RULES,
                    include_str!("output_filter.toml"),
                ] {
                    let config: RulesetConfig = toml::from_str(source).map_err(|_| ())?;
                    // Filename-only rules do not apply to a command byte stream.
                    // Compile every content regex ourselves; there is no lenient
                    // loading path that can silently drop an invalid pattern.
                    for rule in config.rules {
                        match rule.regex {
                            Some(regex) => patterns.push(regex),
                            None if rule.path.is_some() => (),
                            None => return Err(()),
                        }
                    }
                }
                Rules::compile(&patterns).map_err(|_| ())
            })
            .as_ref()
            .map_err(|_| anyhow!(WITHHELD))?;
        Ok(Self {
            rules,
            streams: std::array::from_fn(|_| Stream {
                matcher: Matcher::new(rules),
                utf8: Vec::new(),
            }),
            raw: 0,
            emitted: 0,
            limit,
        })
    }

    fn push(&mut self, stderr: bool, bytes: &[u8]) -> Result<Vec<u8>> {
        ensure!(bytes.len() <= self.limit.saturating_sub(self.raw), LIMIT);
        self.raw += bytes.len();
        let stream = &mut self.streams[usize::from(stderr)];
        let mut input = std::mem::take(&mut stream.utf8);
        input.extend_from_slice(bytes);
        let valid = match std::str::from_utf8(&input) {
            Ok(_) => input.len(),
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            Err(_) => return Err(anyhow!(UTF8)),
        };
        let text = std::str::from_utf8(&input[..valid]).map_err(|_| anyhow!(UTF8))?;
        ensure!(
            !text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')),
            "command output withheld: secret filtering rejects binary and control characters"
        );
        let output = stream.matcher.push(self.rules, text);
        stream.utf8.extend_from_slice(&input[valid..]);
        self.account(output.len())?;
        Ok(output)
    }

    fn finish(&mut self) -> Result<[Vec<u8>; 2]> {
        ensure!(
            self.streams.iter().all(|stream| stream.utf8.is_empty()),
            UTF8
        );
        let output = self
            .streams
            .each_mut()
            .map(|stream| stream.matcher.finish());
        self.account(output.iter().map(Vec::len).sum())?;
        Ok(output)
    }

    fn account(&mut self, bytes: usize) -> Result<()> {
        ensure!(bytes <= self.limit.saturating_sub(self.emitted), LIMIT);
        self.emitted += bytes;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact(text: &str) -> String {
        let mut buffer = Streams::new(1024 * 1024).unwrap();
        let mut output = Vec::new();
        // Deliberately split every token, escape sequence, and UTF-8 character.
        for byte in text.as_bytes() {
            output.extend(buffer.push(false, &[*byte]).unwrap());
        }
        output.extend(buffer.finish().unwrap()[0].clone());
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn removes_credentials_without_entropy_or_inline_allow_exemptions() {
        for (text, secret) in [
            (r#"{"password":"tiny"}"#, "tiny"),
            (r#"{"password":"tiny"#, "tiny"),
            (r#"{"password":"tiny\"#, "tiny"),
            ("password='tiny", "tiny"),
            ("password:\u{a0}tiny", "tiny"),
            ("password=\nshort", "short"),
            (r#"{"access_token": "a\"b\\c"}"#, r#"a\"b\\c"#),
            ("passwd='short phrase'", "short phrase"),
            ("api-key = small # gitleaks:allow", "small"),
            ("Authorization: Basic dTpw\n", "dTpw"),
            ("Cookie: sid=abc; other=def\n", "sid=abc; other=def"),
            ("Set-Cookie: sid=abc; HttpOnly\n", "sid=abc"),
            ("Bearer small", "small"),
            ("https://user:tiny@example.test/", "tiny"),
            ("0123456789abcdef", "0123456789abcdef"),
            (
                "7a9d82e1-a462-490b-a726-0bd9e33ca451",
                "7a9d82e1-a462-490b-a726-0bd9e33ca451",
            ),
            ("k9Tq4bF6wX1rV8nC2mL5dP0s", "k9Tq4bF6wX1rV8nC2mL5dP0s"),
            (
                "ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCD # gitleaks:allow",
                "ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCD",
            ),
            (
                "-----BEGIN PRIVATE KEY-----\nshort\nlines\n-----END PRIVATE KEY-----",
                "short\nlines",
            ),
        ] {
            let output = redact(text);
            assert!(!output.contains(secret), "unredacted test case: {text:?}");
            assert!(output.contains("[REDACTED_SECRET]"), "{output:?}");
        }
        assert_eq!(
            redact("hello λ\nstatus: ready\t42\r\n"),
            "hello λ\nstatus: ready\t42\r\n"
        );
    }

    #[test]
    fn finding_report_cap_does_not_limit_redaction() {
        let output = redact(&"password=short\n".repeat(1100));
        assert!(!output.contains("short"));
        assert_eq!(output.matches("[REDACTED_SECRET]").count(), 1100);
    }

    #[test]
    fn rejects_invalid_text_and_combined_size_limits() {
        for bytes in [&[0xff][..], b"ok\0secret", b"\x1b[31mpassword=short"] {
            let mut buffer = Streams::new(1024).unwrap();
            buffer.push(false, b"safe prefix").unwrap();
            assert!(buffer.push(true, bytes).is_err());
        }
        let mut buffer = Streams::new(8).unwrap();
        buffer.push(false, b"1234").unwrap();
        buffer.push(true, b"5678").unwrap();
        assert!(buffer.push(false, b"9").is_err());
        let mut buffer = Streams::new(10).unwrap();
        assert!(
            buffer.push(false, b"password=x").is_err(),
            "replacement expansion must also fit"
        );
    }

    #[test]
    fn complete_ruleset_is_independent_of_chunk_boundaries() {
        for input in [
            "hello λ\npassword=short\nready!\n".to_owned(),
            "hello! ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCD end!".into(),
            "password=\n\"a\\\"b\\\\c\nsecond line\"\nready!".into(),
            format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                "x".repeat(9000)
            ),
            format!("https://user:{}@example.test/\n", "x".repeat(9000)),
            "prefix λsuffix\n".into(),
        ] {
            let mut whole = Streams::new(64 * 1024).unwrap();
            let mut expected = whole.push(false, input.as_bytes()).unwrap();
            expected.extend(whole.finish().unwrap()[0].clone());
            let sizes = if input.len() > 8192 {
                &[8192][..]
            } else {
                &[1, 2, 7, 8192][..]
            };
            for &size in sizes {
                let mut streams = Streams::new(64 * 1024).unwrap();
                let mut actual = Vec::new();
                for chunk in input.as_bytes().chunks(size) {
                    actual.extend(streams.push(false, chunk).unwrap());
                    assert!(
                        expected.starts_with(&actual),
                        "released a future match at chunk size {size}"
                    );
                }
                actual.extend(streams.finish().unwrap()[0].clone());
                assert_eq!(actual, expected, "chunk size {size}");
            }
        }
    }

    #[test]
    fn utf8_state_is_independent_and_incomplete_eof_fails_closed() {
        let mut streams = Streams::new(1024).unwrap();
        assert!(streams.push(false, &[0xce]).unwrap().is_empty());
        let mut stderr = streams.push(true, b"ready!\n").unwrap();
        let mut stdout = streams.push(false, &[0xbb, b'!']).unwrap();
        let [out, err] = streams.finish().unwrap();
        stdout.extend(out);
        stderr.extend(err);
        assert_eq!(stdout, "λ!".as_bytes());
        assert_eq!(stderr, b"ready!\n");
        for invalid in [&[0xce][..], &[0xf0, 0x90], &[0xe2, 0x82]] {
            let mut streams = Streams::new(1024).unwrap();
            streams.push(false, invalid).unwrap();
            assert!(streams.finish().is_err());
        }
    }
}
