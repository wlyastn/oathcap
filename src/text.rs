//! Readable text of a page and line diffs between versions

use similar::{ChangeTag, TextDiff};

/// Line width the text is wrapped to, kept fixed so diffs stay stable
const WIDTH: usize = 100;

/// The text a reader sees: HTML rendered without markup, scripts or styles,
/// anything else as UTF-8
pub fn readable(body: &[u8], content_type: Option<&str>) -> String {
    if is_html(body, content_type)
        && let Ok(text) = html2text::config::plain_no_decorate().string_from_read(body, WIDTH)
    {
        return text;
    }
    String::from_utf8_lossy(body).into_owned()
}

fn is_html(body: &[u8], content_type: Option<&str>) -> bool {
    if let Some(content_type) = content_type {
        return content_type.to_ascii_lowercase().contains("html");
    }
    let start = String::from_utf8_lossy(&body[..body.len().min(256)]).to_ascii_lowercase();
    let start = start.trim_start();
    start.starts_with("<!doctype html") || start.starts_with("<html")
}

/// Lines added and removed between two texts
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Changes {
    pub added: usize,
    pub removed: usize,
}

impl Changes {
    pub fn is_empty(self) -> bool {
        self.added == 0 && self.removed == 0
    }
}

pub fn changes(old: &str, new: &str) -> Changes {
    TextDiff::from_lines(old, new)
        .iter_all_changes()
        .fold(Changes::default(), |mut c, change| {
            match change.tag() {
                ChangeTag::Insert => c.added += 1,
                ChangeTag::Delete => c.removed += 1,
                ChangeTag::Equal => {}
            }
            c
        })
}

/// Unified diff with three lines of context, empty when the texts match
pub fn unified(old: &str, new: &str, old_label: &str, new_label: &str) -> String {
    TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header(old_label, new_label)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "<!DOCTYPE html><html><head><title>T</title>\
        <style>body { color: red }</style><script>var token = 'abc123';</script></head>\
        <body><h1>Policy</h1><p>Applications close on 1 March.</p>\
        <a href=\"/apply?utm=x\">Apply</a></body></html>";

    #[test]
    fn html_renders_to_visible_text() {
        let text = readable(PAGE.as_bytes(), Some("text/html; charset=utf-8"));
        assert!(text.contains("Policy"));
        assert!(text.contains("Applications close on 1 March."));
        assert!(text.contains("Apply"));
        assert!(!text.contains("abc123"), "script leaked: {text}");
        assert!(!text.contains("color: red"), "style leaked: {text}");
        assert!(!text.contains("utm"), "link target leaked: {text}");
    }

    #[test]
    fn sniffs_html_without_a_content_type() {
        assert!(!readable(PAGE.as_bytes(), None).contains("abc123"));
    }

    #[test]
    fn other_content_is_left_as_text() {
        let json = br#"{"policy": "<b>open</b>"}"#;
        assert_eq!(
            readable(json, Some("application/json")),
            r#"{"policy": "<b>open</b>"}"#
        );
    }

    #[test]
    fn script_only_changes_do_not_count() {
        let rotated = PAGE.replace("abc123", "zzz999");
        let (a, b) = (
            readable(PAGE.as_bytes(), Some("text/html")),
            readable(rotated.as_bytes(), Some("text/html")),
        );
        assert!(changes(&a, &b).is_empty());
        assert_eq!(unified(&a, &b, "a", "b"), "");
    }

    #[test]
    fn reports_an_edited_line() {
        let edited = PAGE.replace("1 March", "1 February");
        let (a, b) = (
            readable(PAGE.as_bytes(), Some("text/html")),
            readable(edited.as_bytes(), Some("text/html")),
        );
        assert_eq!(
            changes(&a, &b),
            Changes {
                added: 1,
                removed: 1
            }
        );
        let diff = unified(&a, &b, "old", "new");
        assert!(diff.contains("-Applications close on 1 March."), "{diff}");
        assert!(
            diff.contains("+Applications close on 1 February."),
            "{diff}"
        );
        assert!(diff.starts_with("--- old\n+++ new\n"), "{diff}");
    }
}
