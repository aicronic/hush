//! Run an agent inside a pseudo-terminal and replace secrets in pasted text
//! with placeholders before the agent receives them.

use crate::vault::{self, Vault};
use anyhow::{anyhow, Context, Result};
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use std::io::{IsTerminal, Read, Write};

const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";
/// Unbracketed input arriving in one read of at least this many bytes is
/// treated as a paste; nobody types this fast.
const BURST: usize = 20;
/// A paste that never ends is passed through once it grows past this.
const MAX_PASTE: usize = 16 * 1024 * 1024;

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Splits terminal input into pasted and typed spans and redacts the pasted
/// ones.
pub struct PasteFilter<F: FnMut(&str) -> Option<String>> {
    in_paste: bool,
    buf: Vec<u8>,
    /// Returns the redacted text, or None when nothing needed to change.
    redact: F,
}

impl<F: FnMut(&str) -> Option<String>> PasteFilter<F> {
    pub fn new(redact: F) -> Self {
        PasteFilter { in_paste: false, buf: Vec::new(), redact }
    }

    fn redact_span(&mut self, span: &[u8]) -> Vec<u8> {
        let Ok(text) = std::str::from_utf8(span) else { return span.to_vec() };
        // Terminals send pasted newlines as carriage returns.
        let uses_cr = text.contains('\r') && !text.contains('\n');
        let normalized = if uses_cr { text.replace('\r', "\n") } else { text.to_string() };
        match (self.redact)(&normalized) {
            None => span.to_vec(),
            Some(out) if uses_cr => out.replace('\n', "\r").into_bytes(),
            Some(out) => out.into_bytes(),
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.buf.extend_from_slice(chunk);
        loop {
            if self.in_paste {
                if let Some(end) = find(&self.buf, PASTE_END) {
                    let span: Vec<u8> = self.buf.drain(..end).collect();
                    self.buf.drain(..PASTE_END.len());
                    out.extend(self.redact_span(&span));
                    out.extend_from_slice(PASTE_END);
                    self.in_paste = false;
                } else if self.buf.len() > MAX_PASTE {
                    out.append(&mut self.buf);
                    break;
                } else {
                    // Wait for the rest of the paste.
                    break;
                }
            } else if let Some(start) = find(&self.buf, PASTE_START) {
                let typed: Vec<u8> = self.buf.drain(..start).collect();
                self.buf.drain(..PASTE_START.len());
                out.extend(typed);
                out.extend_from_slice(PASTE_START);
                self.in_paste = true;
            } else {
                let typed = std::mem::take(&mut self.buf);
                if typed.len() >= BURST && !typed.contains(&0x1b) {
                    out.extend(self.redact_span(&typed));
                } else {
                    out.extend(typed);
                }
                break;
            }
        }
        out
    }
}

/// Redact against the real vault. If the vault cannot be used the secret is
/// still removed, so a storage failure never lets a value through.
fn vault_redact(text: &str) -> Option<String> {
    let attempt = Vault::open().and_then(|mut v| vault::redact_text(&mut v, text, crate::config::paste_mode()));
    match attempt {
        Ok((_, names)) if names.is_empty() => None,
        Ok((out, _)) => Some(out),
        Err(_) => {
            let findings = crate::detect::find(text, crate::config::paste_mode());
            if findings.is_empty() {
                return None;
            }
            let mut out = String::new();
            let mut pos = 0;
            for f in findings {
                out.push_str(&text[pos..f.start]);
                out.push_str("[tightlip could not store this secret; run `tightlip add NAME`]");
                pos = f.end;
            }
            out.push_str(&text[pos..]);
            Some(out)
        }
    }
}

fn term_size() -> PtySize {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) } == 0;
    if ok && ws.ws_row > 0 && ws.ws_col > 0 {
        PtySize { rows: ws.ws_row, cols: ws.ws_col, pixel_width: ws.ws_xpixel, pixel_height: ws.ws_ypixel }
    } else {
        PtySize { rows: 24, cols: 80, pixel_width: 0, pixel_height: 0 }
    }
}

/// Puts the terminal in raw mode and restores it when dropped.
struct RawMode(Option<libc::termios>);

impl RawMode {
    fn enter() -> RawMode {
        if !std::io::stdin().is_terminal() {
            return RawMode(None);
        }
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut t) != 0 {
                return RawMode(None);
            }
            let saved = t;
            libc::cfmakeraw(&mut t);
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &t);
            RawMode(Some(saved))
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        if let Some(t) = self.0 {
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &t) };
        }
    }
}

pub fn wrap(command: Vec<String>) -> Result<i32> {
    let mut command = command;
    crate::install::wrap_args(&mut command);

    let pair = native_pty_system().openpty(term_size()).map_err(|e| anyhow!("opening pty: {e}"))?;
    let mut cmd = CommandBuilder::new(&command[0]);
    cmd.args(&command[1..]);
    cmd.cwd(std::env::current_dir()?);
    cmd.env("TIGHTLIP_WRAPPED", "1");
    let mut child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| anyhow!("{e}"))
        .with_context(|| format!("could not start '{}'", command[0]))?;
    drop(pair.slave);

    let mut reader = pair.master.try_clone_reader().map_err(|e| anyhow!("{e}"))?;
    let mut writer = pair.master.take_writer().map_err(|e| anyhow!("{e}"))?;
    let raw = RawMode::enter();

    let output = std::thread::spawn(move || {
        let mut stdout = std::io::stdout();
        let mut buf = [0u8; 16384];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdout.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let _ = stdout.flush();
                }
            }
        }
    });

    // Detached: it blocks on stdin and ends with the process.
    std::thread::spawn(move || {
        let mut filter = PasteFilter::new(vault_redact);
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 16384];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let data = filter.feed(&buf[..n]);
                    if writer.write_all(&data).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
            }
        }
    });

    let master = pair.master;
    std::thread::spawn(move || {
        if let Ok(mut signals) = signal_hook::iterator::Signals::new([signal_hook::consts::SIGWINCH]) {
            for _ in signals.forever() {
                let _ = master.resize(term_size());
            }
        }
    });

    let status = child.wait()?;
    let _ = output.join();
    drop(raw);
    Ok(status.exit_code() as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter() -> PasteFilter<impl FnMut(&str) -> Option<String>> {
        PasteFilter::new(|t: &str| t.contains("SECRET").then(|| t.replace("SECRET", "{{tightlip:X}}")))
    }

    #[test]
    fn typed_keys_pass_through_untouched() {
        let mut f = filter();
        assert_eq!(f.feed(b"h"), b"h");
        assert_eq!(f.feed(b"\x1b"), b"\x1b");
        assert_eq!(f.feed(b"\x1b[A"), b"\x1b[A");
    }

    #[test]
    fn bracketed_paste_is_redacted() {
        let mut f = filter();
        let out = f.feed(b"\x1b[200~key SECRET here\x1b[201~x");
        assert_eq!(out, b"\x1b[200~key {{tightlip:X}} here\x1b[201~x");
    }

    #[test]
    fn paste_split_across_reads_is_held_until_complete() {
        let mut f = filter();
        assert_eq!(f.feed(b"a\x1b[200~key SEC"), b"a\x1b[200~");
        assert_eq!(f.feed(b"RET tail\x1b[2"), b"");
        assert_eq!(f.feed(b"01~"), b"key {{tightlip:X}} tail\x1b[201~");
    }

    #[test]
    fn carriage_returns_survive() {
        let mut f = filter();
        let out = f.feed(b"\x1b[200~a\rSECRET\rb\x1b[201~");
        assert_eq!(out, b"\x1b[200~a\r{{tightlip:X}}\rb\x1b[201~");
    }

    #[test]
    fn unbracketed_burst_is_redacted() {
        let mut f = filter();
        assert_eq!(f.feed(b"export TOKEN=SECRET and more"), b"export TOKEN={{tightlip:X}} and more");
        assert_eq!(f.feed(b"SECRET"), b"SECRET", "short input is typing, not a paste");
    }

    #[test]
    fn real_vault_redaction_in_a_paste() {
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("TIGHTLIP_HOME", dir.path());
        std::env::set_var("TIGHTLIP_BACKEND", "file");
        let key = format!("sk_live_{}", "a1B2c3D4e5F6g7H8i9J0k1L2");
        let mut f = PasteFilter::new(vault_redact);
        let out = f.feed(format!("\x1b[200~STRIPE_KEY={key}\x1b[201~").as_bytes());
        assert_eq!(out, b"\x1b[200~STRIPE_KEY={{tightlip:STRIPE_KEY}}\x1b[201~");
        assert_eq!(Vault::open().unwrap().get("STRIPE_KEY").unwrap().unwrap(), key);
    }
}
