// SPDX-License-Identifier: AGPL-3.0-or-later

//! The explicit close-keyword contract a governed pull-request body must satisfy.
//!
//! Forgejo closes an issue only when the merged pull request carries a native
//! closing keyword immediately before the reference: `Closes #N`, `Fixes #N`,
//! `Resolves #N`, after an optional colon and one literal space. The rule is
//! Forgejo's `makeKeywordsPat` / `findActionKeywords`: the keyword must not carry
//! across a list, a tab, two spaces, or intervening prose, and it never applies
//! to a URL or a markdown link. A pull request that names an issue without that
//! keyword leaves the issue open after merge.
//!
//! The protected `pull request close keyword` CI lane is the backstop, but it
//! reads the body only after the pull request exists and binds its failure to
//! that head; a body repaired afterwards does not re-run the lane, so the
//! failure stays on the old head. This module runs the same text rules in the
//! gateway's `create_pull_request` handler, before the pull request is written,
//! so a refused body never creates the pull request or a head-bound failing
//! context.
//!
//! A body names issues that are complete (`Closes #N`) and issues that are only
//! referenced (`Part of #N`, `Related to #N`, `Refs #N`, …). Every open issue a
//! body names must carry one of them; a bare `#N` is refused with both remedies
//! named. A URL or markdown link to a same-repository issue is a cross-reference
//! Forgejo never applies a closing keyword to, so it is classified as unmarked
//! and needs the same informational marker as a bare `#N`. A title's `(#N)`
//! suffix is a completion claim, so the body must close that issue, including
//! when the body is omitted. Closed issues, pull requests and absent issues need
//! no marker, because merging cannot close them. Issue facts are read by the
//! caller and supplied to [`enforce`], so the rule is testable without a forge.
//!
//! The body is untrusted input: code fences, inline code and HTML comments are
//! prose about the rule, not a statement in it, so they do not count.

use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Upper bound on distinct issues classified from one body.
const MAX_REFERENCES: usize = 256;

/// Sentinel around a link reference that Forgejo can cross-reference but never
/// close. The characters are private-use code points, so prose cannot supply
/// them accidentally; input copies are blanked before normalisation.
const LINK_START: char = '\u{E000}';
const LINK_END: char = '\u{E001}';

/// Forgejo's keyword prefix ending at the reference; the trailing space is literal.
fn closing_prefix() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"(?i)(?:\s|^|\(|\[)(?:close[sd]?|fix(?:es|ed)?|resolve[sd]?):? $")
            .expect("static closing-keyword expression")
    })
}

/// Phrases that say the reference is informational, not a delivery.
fn reference_marker() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:refs?|references?|referencing|referenced\s+by|follow[-\s]?ups?(?:\s+(?:to|from))?|part\s+of|related(?:\s+to)?|relates?\s+to|supersedes?|superseded\s+by|see|se\s+også|del\s+av|oppfølging\s+(?:av|fra)|relatert\s+til|referer(?:er|es)?\s+til|sporet\s+i|følger\s+opp|workaround\s+for|blocked\s+(?:on|by)|blocks?|depends\s+on|tracked\s+in)\b",
        )
        .expect("static reference-marker expression")
    })
}

/// "PR #N" and "pull request #N" name a pull request, which is never closed as an issue.
fn pull_request_marker() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"(?i)\b(?:PRs?|pull\s+requests?|merge\s+requests?)\s*$")
            .expect("static pull-request-marker expression")
    })
}

/// A pull-request title's `(#N)` suffix names the issue the change completes.
fn title_issue() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"\(#([1-9][0-9]*)\)").expect("static title-issue expression"))
}

/// A same-repository `owner/repository#N` is the same reference; another repository is dropped.
fn qualified_reference() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)#([1-9][0-9]*)")
            .expect("static qualified-reference expression")
    })
}

/// A markdown link whose target is an absolute HTTP URL; the label is not read.
fn markdown_link() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"(?i)\[([^\]]*)\]\((<?https?://[^)\s>]+>?)\)")
            .expect("static markdown-link expression")
    })
}

/// A Forgejo issue or pull-request URL: `(host, owner, repository, kind, number)`.
fn issue_url() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r"(?i)<?https?://([^/\s>]+)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/(issues|pulls)/([1-9][0-9]*)",
        )
        .expect("static issue-URL expression")
    })
}

/// A normalised link reference Forgejo never closes.
fn link_reference() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(&format!("{LINK_START}([1-9][0-9]*){LINK_END}"))
            .expect("static link-reference expression")
    })
}

fn html_comment() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"(?s)<!--.*?-->").expect("static HTML-comment expression"))
}

fn inline_code() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"`[^`\n]*`").expect("static inline-code expression"))
}

fn url_reference() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"<?https?://[^\s<>()]+>?").expect("static URL expression"))
}

fn sentence_end() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"\n|[.!?](?:\s|$)").expect("static sentence-end expression"))
}

/// Whether one body reference completes the issue, references it, or does neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceKind {
    /// A native closing keyword governs the reference.
    Closing,
    /// A reference marker or a pull-request spelling governs the reference.
    Informational,
    /// Neither marker governs the reference.
    Unmarked,
}

/// The classifications one title and body produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestBody {
    /// Every named issue and its strongest marker, in ascending issue order.
    pub references: BTreeMap<u64, ReferenceKind>,
    /// Issues the title names as completed in `(#N)` form.
    pub title_issues: Vec<u64>,
}

impl PullRequestBody {
    /// Issues the body completes with a native closing keyword.
    #[cfg(test)]
    pub fn closing(&self) -> Vec<u64> {
        self.by_kind(ReferenceKind::Closing)
    }

    /// Issues the body marks as informational.
    #[cfg(test)]
    pub fn informational(&self) -> Vec<u64> {
        self.by_kind(ReferenceKind::Informational)
    }

    /// Issues the body names with neither marker.
    pub fn unmarked(&self) -> Vec<u64> {
        self.by_kind(ReferenceKind::Unmarked)
    }

    /// Title issues the body does not close.
    pub fn unclosed_title_issues(&self) -> Vec<u64> {
        self.title_issues
            .iter()
            .copied()
            .filter(|number| self.references.get(number) != Some(&ReferenceKind::Closing))
            .collect()
    }

    fn by_kind(&self, kind: ReferenceKind) -> Vec<u64> {
        self.references
            .iter()
            .filter(|(_, found)| **found == kind)
            .map(|(number, _)| *number)
            .collect()
    }
}

/// The facts the decision needs about one issue or pull request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssueFacts {
    /// Whether the issue is open. A closed issue needs no marker.
    pub open: bool,
    /// Whether the number belongs to a pull request, which merging never closes.
    pub is_pull_request: bool,
}

impl IssueFacts {
    /// Whether merging the pull request can close this number.
    pub fn closeable(self) -> bool {
        self.open && !self.is_pull_request
    }
}

/// Remove the regions where a keyword is prose rather than a statement: fenced
/// code blocks, inline code and HTML comments. A markdown link is not prose
/// here; [`normalize_references`] turns it into a link reference that can never
/// be a completion.
fn strip_literal_regions(body: &str) -> String {
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    let mut kept = String::with_capacity(normalized.len());
    let mut fence: Option<&'static str> = None;
    for line in normalized.split('\n') {
        let trimmed = line.trim_start();
        match fence {
            Some(open) => {
                if trimmed.starts_with(open) {
                    fence = None;
                }
                kept.push('\n');
            }
            None if trimmed.starts_with("```") => {
                fence = Some("```");
                kept.push('\n');
            }
            None if trimmed.starts_with("~~~") => {
                fence = Some("~~~");
                kept.push('\n');
            }
            None => {
                kept.push_str(line);
                kept.push('\n');
            }
        }
    }
    let stripped = html_comment().replace_all(&kept, " ");
    inline_code().replace_all(&stripped, " ").into_owned()
}

/// The same-repository check for an issue URL, case-insensitive as Forgejo's
/// owner and repository names are.
fn issue_url_parts(url: &str) -> Option<(&str, &str, &str, u64)> {
    let captures = issue_url().captures(url)?;
    Some((
        captures.get(2)?.as_str(),
        captures.get(3)?.as_str(),
        captures.get(4)?.as_str(),
        captures.get(5)?.as_str().parse().ok()?,
    ))
}

/// Normalise issue references for the governed repository. A bare `#N` and a
/// same-repository `owner/repository#N` stay `#N`; a URL or markdown link to a
/// same-repository issue becomes a link reference, because Forgejo never applies
/// a closing keyword to one. References to another repository are dropped.
fn normalize_references(body: &str, repository: Option<&str>) -> String {
    let cleaned = body.replace(LINK_START, " ").replace(LINK_END, " ");
    let linked = markdown_link()
        .replace_all(&cleaned, |captures: &regex::Captures| {
            let Some((url_owner, url_name, kind, number)) = captures
                .get(2)
                .and_then(|target| issue_url_parts(target.as_str()))
            else {
                return captures
                    .get(0)
                    .map_or(String::new(), |whole| whole.as_str().to_string());
            };
            if kind.eq_ignore_ascii_case("pulls") {
                return format!(" PR #{number} ");
            }
            let Some(repository) = repository else {
                return " ".to_string();
            };
            let (owner, name) = repository.split_once('/').unwrap_or((repository, ""));
            if url_owner.eq_ignore_ascii_case(owner) && url_name.eq_ignore_ascii_case(name) {
                format!(" {LINK_START}{number}{LINK_END} ")
            } else {
                " ".to_string()
            }
        })
        .into_owned();
    let Some(repository) = repository else {
        return linked;
    };
    let (owner, name) = repository.split_once('/').unwrap_or((repository, ""));
    let body = issue_url()
        .replace_all(&linked, |captures: &regex::Captures| {
            let Some(kind) = captures.get(4) else {
                return " ".to_string();
            };
            let Some(number) = captures.get(5) else {
                return " ".to_string();
            };
            if !kind.as_str().eq_ignore_ascii_case("issues") {
                return " ".to_string();
            }
            let same_owner = captures
                .get(2)
                .is_some_and(|value| value.as_str().eq_ignore_ascii_case(owner));
            let same_name = captures
                .get(3)
                .is_some_and(|value| value.as_str().eq_ignore_ascii_case(name));
            if same_owner && same_name {
                format!(" {LINK_START}{}{LINK_END} ", number.as_str())
            } else {
                " ".to_string()
            }
        })
        .into_owned();
    let mut output = String::with_capacity(body.len());
    let mut cursor = 0;
    for captures in qualified_reference().captures_iter(&body) {
        let Some(whole) = captures.get(0) else {
            continue;
        };
        let next = body[whole.end()..].chars().next();
        if next.is_some_and(|value| value.is_ascii_alphanumeric() || value == '_') {
            continue;
        }
        output.push_str(&body[cursor..whole.start()]);
        let same_owner = captures
            .get(1)
            .is_some_and(|value| value.as_str().eq_ignore_ascii_case(owner));
        let same_name = captures
            .get(2)
            .is_some_and(|value| value.as_str().eq_ignore_ascii_case(name));
        if same_owner && same_name {
            output.push('#');
            output.push_str(captures.get(3).map_or("", |value| value.as_str()));
        } else {
            output.push(' ');
        }
        cursor = whole.end();
    }
    output.push_str(&body[cursor..]);
    url_reference().replace_all(&output, " ").into_owned()
}

/// Classify every issue a title and body name.
///
/// A closing keyword must sit immediately before a bare reference, exactly as
/// Forgejo requires. A reference marker reaches later references in its own
/// sentence or list. A URL or markdown link is never a close, so it can only be
/// informational with a marker or unmarked. The verdict is per issue: a close
/// anywhere marks it completed, a marker anywhere marks it informational, and
/// only an issue with neither stays unmarked.
///
/// # Arguments
///
/// * `title` - Pull-request title.
/// * `body` - Raw pull-request body.
/// * `repository` - Governed `owner/repository`, when the target names one.
///
/// # Returns
///
/// The per-issue classifications and the title's completion claims.
pub fn classify(title: &str, body: &str, repository: Option<&str>) -> PullRequestBody {
    let source = normalize_references(&strip_literal_regions(body), repository);
    let mut markers: Vec<(usize, usize)> = reference_marker()
        .find_iter(&source)
        .map(|found| (found.start(), found.end()))
        .collect();
    markers.sort_unstable();

    let mut tokens: Vec<(usize, u64, bool)> = Vec::new();
    for found in link_reference().captures_iter(&source) {
        let (Some(whole), Some(number)) = (found.get(0), found.get(1)) else {
            continue;
        };
        if let Ok(number) = number.as_str().parse::<u64>() {
            tokens.push((whole.start(), number, true));
        }
        if tokens.len() >= MAX_REFERENCES {
            break;
        }
    }
    let bytes = source.as_bytes();
    let mut at = 0;
    while let Some(offset) = source[at..].find('#') {
        let position = at + offset;
        at = position + 1;
        let boundary = position == 0
            || matches!(
                bytes[position - 1],
                b' ' | b'\t' | b'\n' | b'\r' | b'(' | b'['
            );
        if !boundary {
            continue;
        }
        let digits = source[position + 1..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        if digits == 0 || bytes[position + 1] == b'0' {
            continue;
        }
        let after = position + 1 + digits;
        if source[after..]
            .bytes()
            .next()
            .is_some_and(|value| value.is_ascii_alphanumeric() || value == b'_')
        {
            continue;
        }
        if let Ok(number) = source[position + 1..after].parse::<u64>() {
            tokens.push((position, number, false));
        }
        if tokens.len() >= MAX_REFERENCES {
            break;
        }
    }
    tokens.sort_unstable_by_key(|(position, _, _)| *position);

    let mut references: BTreeMap<u64, ReferenceKind> = BTreeMap::new();
    let mut marker: Option<(usize, usize)> = None;
    let mut cursor = 0;
    for (position, number, link) in tokens {
        while cursor < markers.len() && markers[cursor].0 < position {
            marker = Some(markers[cursor]);
            cursor += 1;
        }
        let closing = !link && closing_prefix().is_match(&source[..position]);
        let marked =
            marker.is_some_and(|(_, end)| !sentence_end().is_match(&source[end..position]));
        let pull_request = !link && {
            let start = source[..position]
                .char_indices()
                .rev()
                .nth(23)
                .map_or(0, |(index, _)| index);
            pull_request_marker().is_match(&source[start..position])
        };
        let kind = if closing {
            ReferenceKind::Closing
        } else if marked || pull_request {
            ReferenceKind::Informational
        } else {
            ReferenceKind::Unmarked
        };
        references
            .entry(number)
            .and_modify(|previous| {
                if rank(kind) > rank(*previous) {
                    *previous = kind;
                }
            })
            .or_insert(kind);
    }

    let mut title_issues: Vec<u64> = Vec::new();
    for captures in title_issue().captures_iter(title) {
        if let Some(number) = captures
            .get(1)
            .and_then(|value| value.as_str().parse::<u64>().ok())
            && !title_issues.contains(&number)
        {
            title_issues.push(number);
        }
    }
    PullRequestBody {
        references,
        title_issues,
    }
}

fn rank(kind: ReferenceKind) -> u8 {
    match kind {
        ReferenceKind::Unmarked => 0,
        ReferenceKind::Informational => 1,
        ReferenceKind::Closing => 2,
    }
}

fn numbers(list: &[u64]) -> String {
    list.iter()
        .map(|number| format!("#{number}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Decide whether one classified body is explicit, given the facts of every
/// issue it needs to resolve.
///
/// A title's `(#N)` completion claim must be closed by the body. Every other
/// named issue must be closed or marked informational, unless it is closed,
/// missing or a pull request, where merging cannot close it.
///
/// # Arguments
///
/// * `parsed` - The classification for the title and body.
/// * `facts` - Facts for each number the classification needs; an absent entry
///   means the forge reports no such issue.
///
/// # Returns
///
/// `Ok(())` when the body is explicit, or a refusal naming both remedies.
pub fn enforce(parsed: &PullRequestBody, facts: &BTreeMap<u64, IssueFacts>) -> Result<(), String> {
    let closeable = |number: u64| facts.get(&number).is_some_and(|found| found.closeable());
    let unclosed_title: Vec<u64> = parsed
        .unclosed_title_issues()
        .into_iter()
        .filter(|number| closeable(*number))
        .collect();
    if let Some(first) = unclosed_title.first() {
        let plural = if unclosed_title.len() == 1 {
            "it"
        } else {
            "them"
        };
        return Err(format!(
            "the title names {} as completed but the body does not close {plural}; write `Closes #{first}` in the body",
            numbers(&unclosed_title)
        ));
    }
    let unmarked: Vec<u64> = parsed
        .unmarked()
        .into_iter()
        .filter(|number| closeable(*number))
        .collect();
    if let Some(first) = unmarked.first() {
        let plural = if unmarked.len() == 1 { "it" } else { "them" };
        return Err(format!(
            "the body names {} with neither a closing keyword nor a reference marker; write `Closes #{first}` to complete {plural}, or `Part of #{first}` / `Related to #{first}` to reference {plural}",
            numbers(&unmarked)
        ));
    }
    Ok(())
}

/// The issue numbers [`classify`] must resolve to decide the body.
///
/// Every unmarked reference and every unclosed title claim can only be decided
/// with the issue's state, so this is the exact read set.
pub fn issues_to_resolve(parsed: &PullRequestBody) -> Vec<u64> {
    let mut numbers = parsed.unclosed_title_issues();
    numbers.extend(parsed.unmarked());
    numbers.sort_unstable();
    numbers.dedup();
    numbers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> IssueFacts {
        IssueFacts {
            open: true,
            is_pull_request: false,
        }
    }

    fn closed() -> IssueFacts {
        IssueFacts {
            open: false,
            is_pull_request: false,
        }
    }

    fn pull_request() -> IssueFacts {
        IssueFacts {
            open: true,
            is_pull_request: true,
        }
    }

    #[test]
    fn a_title_completion_claim_requires_a_closing_keyword() {
        let parsed = classify(
            "fix(fleet): read the approval marker once more (#1587)",
            "Part of #1587 — the register stays open.",
            Some("Rawholding/Punch"),
        );
        assert_eq!(parsed.title_issues, vec![1587]);
        assert_eq!(parsed.informational(), vec![1587]);
        assert_eq!(parsed.unclosed_title_issues(), vec![1587]);
        let facts = BTreeMap::from([(1587, open())]);
        let refusal = enforce(&parsed, &facts).expect_err("an open title issue must be closed");
        assert!(
            refusal.contains("the title names #1587 as completed"),
            "{refusal}"
        );
        assert!(refusal.contains("Closes #1587"), "{refusal}");
    }

    #[test]
    fn a_closing_keyword_satisfies_the_title_claim() {
        let parsed = classify(
            "fix(fleet): read the approval marker once more (#1587)",
            "Closes #1587. Changed the re-read bound.",
            Some("Rawholding/Punch"),
        );
        assert_eq!(parsed.closing(), vec![1587]);
        assert_eq!(parsed.unclosed_title_issues(), Vec::<u64>::new());
        assert_eq!(enforce(&parsed, &BTreeMap::from([(1587, open())])), Ok(()));
    }

    #[test]
    fn a_closed_issue_or_pull_request_needs_no_marker() {
        let parsed = classify(
            "",
            "Part of #1587 and Related to #1705",
            Some("Rawholding/Punch"),
        );
        let facts = BTreeMap::from([(1587, closed()), (1705, pull_request())]);
        assert_eq!(enforce(&parsed, &facts), Ok(()));
    }

    #[test]
    fn a_bare_reference_to_an_open_issue_is_refused_with_both_remedies() {
        let parsed = classify(
            "fix(fleet): x",
            "The earlier attempt failed in #1587.",
            Some("Rawholding/Punch"),
        );
        assert_eq!(parsed.unmarked(), vec![1587]);
        let refusal = enforce(&parsed, &BTreeMap::from([(1587, open())]))
            .expect_err("an open unmarked issue must be refused");
        assert!(refusal.contains("Part of #1587"), "{refusal}");
        assert!(refusal.contains("Related to #1587"), "{refusal}");
        assert!(refusal.contains("Closes #1587"), "{refusal}");
    }

    #[test]
    fn a_missing_issue_needs_no_marker() {
        let parsed = classify(
            "",
            "The earlier attempt failed in #9999.",
            Some("Rawholding/Punch"),
        );
        assert_eq!(parsed.unmarked(), vec![9999]);
        assert_eq!(enforce(&parsed, &BTreeMap::new()), Ok(()));
    }

    #[test]
    fn reference_markers_and_pull_request_spellings_are_informational() {
        for body in [
            "Related to #1587",
            "Part of #1587",
            "PR #1587 carries the review.",
        ] {
            let parsed = classify("", body, Some("Rawholding/Punch"));
            assert_eq!(parsed.informational(), vec![1587], "{body}");
        }
    }

    #[test]
    fn code_and_comments_do_not_name_an_issue() {
        for body in [
            "```\nPart of #1587\n```",
            "<!-- Closes #1587 -->",
            "`Closes #1587`",
        ] {
            let parsed = classify("", body, Some("Rawholding/Punch"));
            assert!(parsed.closing().is_empty(), "{body}");
            assert!(parsed.informational().is_empty(), "{body}");
            assert!(parsed.unmarked().is_empty(), "{body}");
        }
    }

    #[test]
    fn a_url_or_markdown_link_to_an_open_issue_is_unmarked() {
        // Forgejo creates a cross-reference for a URL or markdown link but never
        // applies a closing keyword to it, so the issue stays open after merge.
        for body in [
            "Closes https://forgejo.lan/Rawholding/Punch/issues/1321",
            "Closes [#1321](https://forgejo.lan/Rawholding/Punch/issues/1321)",
            "Closes [the register](https://forgejo.lan/Rawholding/Punch/issues/1321)",
        ] {
            let parsed = classify("", body, Some("Rawholding/Punch"));
            assert!(parsed.closing().is_empty(), "{body}");
            assert_eq!(parsed.unmarked(), vec![1321], "{body}");
            let refusal = enforce(&parsed, &BTreeMap::from([(1321, open())]))
                .expect_err("a link cannot close an open issue");
            assert!(refusal.contains("Closes #1321"), "{refusal}");
        }
    }

    #[test]
    fn a_reference_marker_before_a_link_makes_it_informational() {
        let parsed = classify(
            "",
            "Related to https://forgejo.lan/Rawholding/Punch/issues/1321 and [#1322](https://forgejo.lan/Rawholding/Punch/issues/1322).",
            Some("Rawholding/Punch"),
        );
        assert_eq!(parsed.informational(), vec![1321, 1322]);
        assert!(parsed.unmarked().is_empty());
        assert_eq!(
            enforce(&parsed, &BTreeMap::from([(1321, open()), (1322, open())])),
            Ok(())
        );
    }

    #[test]
    fn a_qualified_same_repository_close_keeps_one_literal_space() {
        let parsed = classify(
            "",
            "Closes Rawholding/Punch#1321. Related to Rawholding/Punch#1322.",
            Some("Rawholding/Punch"),
        );
        assert_eq!(parsed.closing(), vec![1321]);
        assert_eq!(parsed.informational(), vec![1322]);
        assert_eq!(
            enforce(&parsed, &BTreeMap::from([(1321, open()), (1322, open())])),
            Ok(())
        );
    }

    #[test]
    fn a_marker_reaches_only_its_own_sentence() {
        let parsed = classify(
            "",
            "Part of #1587. Unrelated work in #1590.",
            Some("Rawholding/Punch"),
        );
        assert_eq!(parsed.informational(), vec![1587]);
        assert_eq!(parsed.unmarked(), vec![1590]);
    }

    #[test]
    fn forgejo_requires_one_literal_space_after_the_keyword() {
        assert_eq!(
            classify("", "Closes  #1587", None).closing(),
            Vec::<u64>::new()
        );
        assert_eq!(classify("", "Closes #1587", None).closing(), vec![1587]);
        assert_eq!(classify("", "Closes: #1587", None).closing(), vec![1587]);
    }

    #[test]
    fn a_same_repository_qualified_reference_counts_and_another_repository_does_not() {
        let parsed = classify(
            "",
            "Part of Rawholding/Punch#1587, Related to other/repo#7",
            Some("Rawholding/Punch"),
        );
        assert_eq!(parsed.informational(), vec![1587]);
        assert_eq!(parsed.references.len(), 1);
    }

    #[test]
    fn the_read_set_is_the_unclosed_title_claims_and_unmarked_references() {
        let parsed = classify(
            "fix: x (#1587)",
            "Part of #1587. Names #1590 and Closes #1591.",
            Some("Rawholding/Punch"),
        );
        assert_eq!(issues_to_resolve(&parsed), vec![1587, 1590]);
    }
}
