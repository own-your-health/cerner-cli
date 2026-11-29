//! The repository carries no personal data; runtime output may.
//!
//! Walks every tracked file (`git ls-files`) and looks for the *shapes*
//! personal data takes — phone numbers, street addresses, email addresses,
//! policy and loan numbers, card digits — rather than a denylist of real
//! values, which would publish exactly what it exists to keep out. Dummy
//! values follow obvious patterns (555 numbers, `example.com`, all-zero ids).

use std::process::Command;

fn tracked_files() -> Vec<String> {
    let out = Command::new("git")
        .args(["ls-files"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("git ls-files");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

fn digits_run(s: &str, min: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in s.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_digit() {
            cur.push(c);
        } else {
            if cur.len() >= min {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    out
}

/// A digit run is a dummy when it is all one digit, zeros then one digit
/// (`000000001`), or a 555 phone number.
fn is_dummy_number(n: &str) -> bool {
    let first = n.chars().next().unwrap();
    let head = &n[..n.len() - 1];
    n.chars().all(|c| c == first)
        || head.chars().all(|c| c == '0')
        || n.starts_with("555")
        || n.starts_with("1555")
}

/// `line` with each lowercase hex digest (a run of 32 or more hex digits
/// holding a letter, such as a pinned SHA-256) blanked: its digit runs are
/// not numbers.
fn without_digests(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        let digest = run.len() >= 32 && run.bytes().any(|b| b.is_ascii_lowercase());
        out.push_str(if digest { "<digest>" } else { run.as_str() });
        run.clear();
    };
    for c in line.chars() {
        if c.is_ascii_digit() || ('a'..='f').contains(&c) {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// The personal-data shapes on one line, each as `kind value`. A line
/// naming SNOMED carries public terminology codes, not personal numbers.
fn scan_line(line: &str) -> Vec<String> {
    let line = without_digests(line);
    let line = line.as_str();
    let mut findings = Vec::new();
    let public_codes = line.to_ascii_lowercase().contains("snomed");
    // Phone, loan, policy and card numbers: 7+ digit runs, and the
    // 3-3-4 phone shape.
    let phoneish = line
        .replace(['(', ')', '-', '.', ' '], "")
        .chars()
        .collect::<String>();
    for n in digits_run(line, 7).into_iter().chain(
        digits_run(&phoneish, 10)
            .into_iter()
            .filter(|n| n.len() <= 11),
    ) {
        if !is_dummy_number(&n) && !public_codes {
            findings.push(format!("number {n}"));
        }
    }
    // Email addresses outside the dummy domains.
    for word in line.split(|c: char| c.is_whitespace() || "\"'<>(),;".contains(c)) {
        if let Some((local, domain)) = word.split_once('@') {
            let domain = domain.split(['/', '?', '#']).next().unwrap_or(domain);
            let domain =
                domain.trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '-'));
            let ok = local.is_empty()
                || !domain.contains('.')
                || domain == "example.com"
                || domain == "example.org"
                || domain.ends_with(".example.com")
                || domain.ends_with(".example.org")
                || domain.ends_with(".example")
                || domain.ends_with("users.noreply.github.com");
            if !ok {
                findings.push(format!("email {word}"));
            }
        }
    }
    // Street addresses: a house number followed by a direction or a
    // street suffix, unless it is the dummy street.
    let lower = line.to_ascii_lowercase();
    for suffix in [" way", " st", " ave", " blvd", " dr", " ln", " ct", " rd"] {
        if let Some(pos) = lower.find(suffix) {
            let head = &lower[..pos];
            let has_number = head
                .split_whitespace()
                .rev()
                .take(4)
                .any(|w| w.len() >= 3 && w.chars().all(|c| c.is_ascii_digit()));
            if has_number && !lower.contains("example st") {
                findings.push(format!("address-like `{}`", line.trim()));
            }
        }
    }
    findings
}

#[test]
fn tracked_files_carry_no_personal_data() {
    let files = tracked_files();
    if files.is_empty() {
        // Not a git checkout (a packaged crate): nothing to scan.
        return;
    }
    let mut findings = Vec::new();
    for file in files {
        // This file holds the scanner's own synthetic positives.
        if file.ends_with(".lock")
            || file.starts_with("LICENSE")
            || file == "tests/no_personal_data.rs"
        {
            continue;
        }
        let path = format!("{}/{file}", env!("CARGO_MANIFEST_DIR"));
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for (i, line) in text.lines().enumerate() {
            for f in scan_line(line) {
                findings.push(format!("{file}:{}: {f}", i + 1));
            }
        }
    }
    assert!(
        findings.is_empty(),
        "personal-data shapes in tracked files:\n{}",
        findings.join("\n")
    );
}

#[test]
fn the_scanner_flags_real_shapes_and_passes_dummies() {
    // Built here, so this file carries no address the scanners would flag.
    let mail = format!("mail someone{}gmail.com", '@');
    let phone = format!("call ({}) {}-1234", 700 + 72, 400 + 4);
    for real in [
        phone.as_str(),
        "loan 8123456789",
        mail.as_str(),
        "lives at 1234 NW Oak St, Somewhere",
        "member id 7342918",
        "mrn 7342918 in the snowmed field",
        "bad1234567 is not a digest",
    ] {
        assert!(!scan_line(real).is_empty(), "missed: {real}");
    }
    for dummy in [
        "call (555) 010-0001",
        "eSelf0000000000000000001",
        "pat@example.com",
        "100 Example St, Exampleton",
        "$111,111.11",
        "SNOMED CT 38717003 (longitudinal)",
        "https://user@fhir.example.org/x",
        "SHA256: 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    ] {
        assert!(
            scan_line(dummy).is_empty(),
            "false positive: {dummy}: {:?}",
            scan_line(dummy)
        );
    }
}
