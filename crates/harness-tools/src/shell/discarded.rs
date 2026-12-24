//! Keeping the errors a command throws away.
//!
//! Models add `2>/dev/null` to nearly everything. When such a command breaks,
//! all they see is a blank, and a blank reads as "there is nothing here", so a
//! query naming a column that doesn't exist looks like a query with no rows.
//! The exit code rarely gives it away, since `; echo` and `| head` hide it.
//!
//! Discarding errors gains a command nothing over writing them to a file, so
//! that is what happens here. The result shows the first few and names the file.

use std::io::Read;
use std::ops::Range;
use std::path::{Path, PathBuf};

use tree_sitter::{Node, Parser};

const DISCARDS: [&str; 4] = [
    "2>/dev/null",
    "2> /dev/null",
    "2>>/dev/null",
    "2>> /dev/null",
];
const MAX_LINES: usize = 5;
const MAX_LINE_CHARS: usize = 240;
/// Searching a disk can discard a line per folder, and only the first few are shown.
const MAX_READ_BYTES: u64 = 64 * 1024;

/// The file one command's discarded errors go to.
pub struct Discarded {
    path: PathBuf,
    command: String,
}

impl Discarded {
    /// A file for `command`'s discarded errors, or `None` when it discards none.
    pub fn new(command: &str) -> Option<Self> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        if cfg!(windows) || !command.contains("/dev/null") {
            return None;
        }
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "oxen-harness-errors-{}-{n}.txt",
            std::process::id()
        ));
        let command = redirect(command, &path)?;
        create_private(&path).ok()?;
        Some(Self { path, command })
    }

    /// The command to run in place of the one the model wrote.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Where the errors will be, for a command whose result isn't in yet.
    pub fn pending(&self) -> String {
        format!(
            "\n[errors it sends to /dev/null are kept in {}]",
            self.path.display()
        )
    }

    /// What to add to the finished command's result. Removes the file when
    /// nothing was written to it.
    pub fn report(&self) -> Option<String> {
        let report = read_report(&self.path);
        if report.is_none() {
            let _ = std::fs::remove_file(&self.path);
        }
        report
    }
}

/// Error text can quote a credential, and a temp folder may be shared.
fn create_private(path: &Path) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).map(drop)
}

/// `command` with everything it discards from stderr sent to `path`.
fn redirect(command: &str, path: &Path) -> Option<String> {
    let path = path.to_str()?;
    // The path also goes inside quoted commands, where it can't be quoted again.
    if !path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
    {
        return None;
    }
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .ok()?;
    let tree = parser.parse(command, None)?;
    if tree.root_node().has_error() {
        return None;
    }
    let mut edits = Vec::new();
    collect(tree.root_node(), command, &format!("2>>{path}"), &mut edits);
    if edits.is_empty() {
        return None;
    }
    edits.sort_by_key(|(span, _)| span.start);
    let mut out = command.to_string();
    for (span, text) in edits.into_iter().rev() {
        out.replace_range(span, &text);
    }
    Some(out)
}

fn collect(node: Node, src: &str, keep: &str, edits: &mut Vec<(Range<usize>, String)>) {
    match node.kind() {
        "redirected_statement" => collect_redirects(node, src, keep, edits),
        "command" => collect_nested(node, src, keep, edits),
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect(child, src, keep, edits);
    }
}

fn collect_redirects(node: Node, src: &str, keep: &str, edits: &mut Vec<(Range<usize>, String)>) {
    let mut output_discarded = false;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() != "file_redirect" {
            continue;
        }
        let compact: String = node_text(child, src).split_whitespace().collect();
        match compact.as_str() {
            "2>/dev/null" | "2>>/dev/null" => edits.push((child.byte_range(), keep.into())),
            ">/dev/null" | "1>/dev/null" | ">>/dev/null" => output_discarded = true,
            "2>&1" if output_discarded => edits.push((child.byte_range(), keep.into())),
            "&>/dev/null" => edits.push((child.byte_range(), format!(">/dev/null {keep}"))),
            _ => {}
        }
    }
}

/// Commands handed to another shell as text. One on this machine can write to
/// the file itself. One sent over ssh can't, so its errors are let through and
/// collected from ssh here.
fn collect_nested(node: Node, src: &str, keep: &str, edits: &mut Vec<(Range<usize>, String)>) {
    let name = node
        .child_by_field_name("name")
        .map(|name| node_text(name, src))
        .unwrap_or_default();
    let remote = name == "ssh";
    if !remote && !matches!(name, "sh" | "bash" | "zsh") {
        return;
    }
    let mut found = false;
    let mut cursor = node.walk();
    for arg in node.children_by_field_name("argument", &mut cursor) {
        if !matches!(arg.kind(), "string" | "raw_string" | "concatenation") {
            continue;
        }
        let mut run_here = Vec::new();
        substitutions(arg, &mut run_here);
        let text = node_text(arg, src);
        for discard in DISCARDS {
            for (at, _) in text.match_indices(discard) {
                let start = arg.start_byte() + at;
                if run_here.iter().any(|span| span.contains(&start)) {
                    continue;
                }
                let inner = if remote { String::new() } else { keep.into() };
                edits.push((start..start + discard.len(), inner));
                found = true;
            }
        }
    }
    if found && remote {
        edits.push((node.end_byte()..node.end_byte(), format!(" {keep}")));
    }
}

/// The `$(…)` parts of an argument. This shell runs them before the command
/// they sit in, so their redirects are ordinary local ones.
fn substitutions(node: Node, spans: &mut Vec<Range<usize>>) {
    if node.kind() == "command_substitution" {
        spans.push(node.byte_range());
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        substitutions(child, spans);
    }
}

fn node_text<'a>(node: Node, src: &'a str) -> &'a str {
    src.get(node.byte_range()).unwrap_or_default()
}

fn read_report(path: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_READ_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return None;
    }
    let mut out = String::from("\n--- errors it sent to /dev/null ---");
    for line in lines.iter().take(MAX_LINES) {
        let line = harness_core::text::truncate_with_marker(line, MAX_LINE_CHARS, "…");
        out.push_str(&format!("\n{line}"));
    }
    let more = match lines.len().saturating_sub(MAX_LINES) {
        _ if bytes.len() as u64 == MAX_READ_BYTES => "many more, ".to_string(),
        0 => String::new(),
        n => format!("{n} more, "),
    };
    out.push_str(&format!("\n[{more}all kept in {}]", path.display()));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discarded_errors_go_to_the_file() {
        for (command, expected) in [
            ("ls a 2>/dev/null", Some("ls a 2>>/tmp/e")),
            (
                "a 2> /dev/null | head; b 2>/dev/null || c",
                Some("a 2>>/tmp/e | head; b 2>>/tmp/e || c"),
            ),
            (
                "echo \"$(git log 2>/dev/null)\"",
                Some("echo \"$(git log 2>>/tmp/e)\""),
            ),
            ("a >/dev/null 2>&1 &", Some("a >/dev/null 2>>/tmp/e &")),
            ("a &>/dev/null", Some("a >/dev/null 2>>/tmp/e")),
            ("sh -c 'ls a 2>/dev/null'", Some("sh -c 'ls a 2>>/tmp/e'")),
            (
                "ssh box \"ls a 2>/dev/null; pwd\" | head",
                Some("ssh box \"ls a ; pwd\" 2>>/tmp/e | head"),
            ),
            (
                "ssh box 'ls a 2>/dev/null' 2>/dev/null",
                Some("ssh box 'ls a ' 2>>/tmp/e 2>>/tmp/e"),
            ),
            (
                "ssh box \"cat \"$f\" 2>/dev/null\"",
                Some("ssh box \"cat \"$f\" \" 2>>/tmp/e"),
            ),
            (
                "ssh box \"echo $(id 2>/dev/null); ls 2>/dev/null\"",
                Some("ssh box \"echo $(id 2>>/tmp/e); ls \" 2>>/tmp/e"),
            ),
            ("ls a", None),
            ("ls a >/dev/null", None),
            ("ls a 2>&1 >/dev/null", None),
            ("echo '2>/dev/null'", None),
        ] {
            let kept = redirect(command, Path::new("/tmp/e"));
            assert_eq!(kept.as_deref(), expected, "{command}");
        }
    }

    #[test]
    fn a_flood_of_errors_is_shown_as_a_few_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("errors");
        let lines: Vec<String> = (0..40).map(|n| format!("find: /{n}: denied")).collect();
        std::fs::write(&path, lines.join("\n")).unwrap();
        let shown = read_report(&path).unwrap();
        assert!(shown.contains("find: /0: denied"), "{shown}");
        assert!(!shown.contains("find: /5: denied"), "{shown}");
        assert!(shown.contains("[35 more, all kept in "), "{shown}");
    }
}
