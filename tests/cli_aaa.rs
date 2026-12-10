//! AAA CLI + library integration tests for sigmaos-dpkg-genchanges.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use sigmaos_dpkg_genchanges::{changes_headers, inspect_deb, parse_changelog_head};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dpkg-genchanges"))
}

fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("gc-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

// ── parse_changelog_head ───────────────────────────────────────────────

#[test]
fn changelog_head_parses_standard_entry() {
    // Arrange
    let text = "mypkg (2.3-1) stable; urgency=low\n\n  * Fix foo\n  * Fix bar\n\n -- Dev User <dev@example.com>  Mon, 01 Jan 2024 12:00:00 +0000\n";
    // Act
    let h = parse_changelog_head(text).unwrap();
    // Assert
    assert_eq!(h.package, "mypkg");
    assert_eq!(h.version, "2.3-1");
    assert_eq!(h.distribution, "stable");
    assert_eq!(h.urgency, "low");
    assert_eq!(h.maintainer, "Dev User <dev@example.com>");
}

#[test]
fn changelog_head_parses_urgency_high() {
    // Arrange
    let text = "libfoo (1.0-2) unstable; urgency=high\n\n  * Security fix\n\n -- A B <a@b.com>  Tue, 02 Jan 2024 00:00:00 +0000\n";
    // Act
    let h = parse_changelog_head(text).unwrap();
    // Assert
    assert_eq!(h.urgency, "high");
    assert_eq!(h.package, "libfoo");
}

#[test]
fn changelog_head_extracts_bullet_changes() {
    // Arrange
    let text = "pkg (1.0-1) unstable; urgency=medium\n\n  * First change\n  * Second change\n\n -- M <m@m.com>  Mon, 01 Jan 2024 00:00:00 +0000\n";
    // Act
    let h = parse_changelog_head(text).unwrap();
    // Assert: at least one bullet extracted
    assert!(!h.changes.is_empty());
}

#[test]
fn changelog_head_rejects_empty_input() {
    // Arrange
    // Act
    let result = parse_changelog_head("");
    // Assert
    assert!(result.is_err(), "empty changelog should fail to parse");
}

// ── changes_headers ────────────────────────────────────────────────────

#[test]
fn changes_headers_extracts_standard_fields() {
    // Arrange
    let text = "Format: 1.8\nDate: Mon, 01 Jan 2024 00:00:00 +0000\nSource: hello\nBinary: hello\nArchitecture: amd64\nVersion: 1.0-1\nDistribution: unstable\nUrgency: medium\nMaintainer: Dev <dev@example.com>\nChanges:\n hello (1.0-1) unstable; urgency=medium\n .\n  * Initial release\nFiles:\n abc123 1024 utils optional hello_1.0-1_amd64.deb\n";
    // Act
    let headers: BTreeMap<String, String> = changes_headers(text);
    // Assert
    assert_eq!(headers.get("Source").map(|s| s.as_str()), Some("hello"));
    assert_eq!(headers.get("Version").map(|s| s.as_str()), Some("1.0-1"));
    assert_eq!(
        headers.get("Distribution").map(|s| s.as_str()),
        Some("unstable")
    );
    assert_eq!(
        headers.get("Architecture").map(|s| s.as_str()),
        Some("amd64")
    );
}

#[test]
fn changes_headers_empty_text_returns_empty_map() {
    // Arrange + Act
    let headers = changes_headers("");
    // Assert
    assert!(headers.is_empty());
}

// ── inspect_deb ────────────────────────────────────────────────────────

#[test]
fn inspect_deb_on_real_deb_if_available() {
    // Arrange: build a real .deb with dpkg-deb if available
    let dir = tmp_dir("inspect");
    let pkg_dir = dir.join("pkg");
    let ctrl_dir = pkg_dir.join("DEBIAN");
    std::fs::create_dir_all(&ctrl_dir).unwrap();
    std::fs::write(
        ctrl_dir.join("control"),
        "Package: testpkg\nVersion: 1.0-1\nArchitecture: all\nSection: utils\nPriority: optional\nMaintainer: Test <t@t.com>\nDescription: test\n A test.\n",
    )
    .unwrap();
    let deb = dir.join("testpkg_1.0-1_all.deb");
    let status = Command::new("dpkg-deb")
        .arg("-b")
        .arg(&pkg_dir)
        .arg(&deb)
        .status();
    if !matches!(status, Ok(s) if s.success()) {
        // dpkg-deb not available; skip gracefully
        std::fs::remove_dir_all(&dir).ok();
        return;
    }

    // Act
    let info = inspect_deb(&deb).expect("inspect_deb should succeed on a valid .deb");

    // Assert
    assert_eq!(info.package, "testpkg");
    assert_eq!(info.version, "1.0-1");
    assert_eq!(info.architecture, "all");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn inspect_deb_rejects_non_deb() {
    // Arrange: a plain file that is not a .deb
    let path = std::env::temp_dir().join(format!("sigmaos-gc-notdeb-{}.deb", std::process::id()));
    std::fs::write(&path, b"not a deb archive").unwrap();
    // Act
    let result = inspect_deb(&path);
    // Assert
    assert!(result.is_err(), "non-deb file should return Err");
    std::fs::remove_file(&path).ok();
}

// ── CLI tests ──────────────────────────────────────────────────────────

#[test]
fn cli_help_flag_prints_usage() {
    // Arrange + Act
    let out = Command::new(bin()).arg("--help").output().unwrap();
    // Assert: usage printed to stdout or stderr regardless of exit code
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("usage")
            || combined.contains("Usage")
            || combined.contains("dpkg-genchanges"),
        "expected usage text, got: {combined}"
    );
}

#[test]
fn cli_unknown_flag_prints_usage() {
    // Arrange + Act
    let out = Command::new(bin())
        .arg("--definitely-unknown-flag")
        .output()
        .unwrap();
    // Assert: non-zero exit and some diagnostic output
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success());
    assert!(!combined.is_empty());
}

#[test]
fn cli_no_args_exits_nonzero() {
    // Arrange: run with no args (no -c changelog)
    let dir = tmp_dir("noargs");
    // Act: run outside of a debian/ dir so it fails cleanly
    let out = Command::new(bin()).current_dir(&dir).output().unwrap();
    // Assert: exits non-zero (no debian/changelog)
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        !out.status.success(),
        "should fail without a debian/changelog"
    );
}
