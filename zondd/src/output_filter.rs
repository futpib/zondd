use anyhow::{Result, anyhow, ensure};
use secrets_scanner::{ScanConfig, Scanner};
use std::{sync::OnceLock, time::Duration};

const WITHHELD: &str = "command output withheld: secret filtering failed";
const LIMIT: &str = "command output withheld: secret filtering output limit exceeded";

pub struct Buffer {
    streams: [Vec<u8>; 2],
    limit: usize,
}

impl Buffer {
    pub fn new(limit: usize) -> Self {
        Self {
            streams: Default::default(),
            limit,
        }
    }

    pub fn push(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
        let used = self.streams.iter().map(Vec::len).sum::<usize>();
        ensure!(bytes.len() <= self.limit.saturating_sub(used), LIMIT);
        self.streams[usize::from(stderr)].extend_from_slice(bytes);
        Ok(())
    }

    pub async fn finish(self) -> Result<[Vec<u8>; 2]> {
        // Keep synchronous scanning off the executor. A timed-out scan can finish
        // in the blocking pool, but its output can never reach history or a caller.
        tokio::time::timeout(
            Duration::from_secs(60),
            tokio::task::spawn_blocking(move || self.redact()),
        )
        .await
        .map_err(|_| anyhow!(WITHHELD))?
        .map_err(|_| anyhow!(WITHHELD))?
    }

    fn redact(self) -> Result<[Vec<u8>; 2]> {
        if self.streams.iter().all(Vec::is_empty) {
            return Ok(self.streams);
        }
        for stream in &self.streams {
            let text = std::str::from_utf8(stream).map_err(|_| {
                anyhow!("command output withheld: secret filtering requires UTF-8 text")
            })?;
            ensure!(
                !text
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')),
                "command output withheld: secret filtering rejects binary and control characters"
            );
        }
        // Bundled rules are pinned with the dependency. Never read rule overrides
        // from the daemon's environment, cache, or the untrusted output itself.
        static SCANNERS: OnceLock<Result<[Scanner; 2], ()>> = OnceLock::new();
        let scanners = SCANNERS
            .get_or_init(|| {
                Ok([
                    Scanner::from_toml(secrets_scanner::rules::BUNDLED_RULES)
                        .map_err(|_| ())?
                        .with_config(ScanConfig::proxy()),
                    Scanner::from_toml(include_str!("output_filter.toml"))
                        .map_err(|_| ())?
                        .with_config(ScanConfig::proxy()),
                ])
            })
            .as_ref()
            .map_err(|_| anyhow!(WITHHELD))?;
        let mut streams = self.streams;
        for stream in &mut streams {
            for scanner in scanners {
                // Discard findings, including fingerprints. Only the fully
                // redacted bytes may cross the persistence/transport boundary.
                *stream = scanner
                    .scan_proxy(stream)
                    .map_err(|_| anyhow!(WITHHELD))?
                    .redacted;
            }
        }
        ensure!(
            streams.iter().map(Vec::len).sum::<usize>() <= self.limit,
            LIMIT
        );
        Ok(streams)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact(text: &str) -> String {
        let mut buffer = Buffer::new(1024 * 1024);
        // Deliberately split every token, escape sequence, and UTF-8 character.
        for byte in text.as_bytes() {
            buffer.push(false, &[*byte]).unwrap();
        }
        String::from_utf8(buffer.redact().unwrap()[0].clone()).unwrap()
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
    fn rejects_entire_output_on_invalid_text_and_combined_size_limits() {
        for bytes in [&[0xff][..], b"ok\0secret", b"\x1b[31mpassword=short"] {
            let mut buffer = Buffer::new(1024);
            buffer.push(false, b"safe prefix").unwrap();
            buffer.push(true, bytes).unwrap();
            assert!(buffer.redact().is_err());
        }
        let mut buffer = Buffer::new(8);
        buffer.push(false, b"1234").unwrap();
        buffer.push(true, b"5678").unwrap();
        assert!(buffer.push(false, b"9").is_err());
        let mut buffer = Buffer::new(10);
        buffer.push(false, b"password=x").unwrap();
        assert!(
            buffer.redact().is_err(),
            "replacement expansion must also fit"
        );
    }
}
