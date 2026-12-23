#![forbid(unsafe_code)]
//! SigmaOS-dpkg-genchanges: faithful port of `dpkg-genchanges`
//! (dpkg 1.22.x) `.changes` file generator.
//!
//! Pipeline mirrors the reference: option parse → changelog_parse
//! (current + previous entry) → control info → source `.dsc`
//! checksum harvest → `debian/files` distribution scan → binary
//! stanza merge → canonical field order output. Diagnostics use
//! `basename($0)`; raw perl warnings embed the full `$0` path.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;

use sigmaos_dpkg_parsechangelog::{
    build_output_controls, parse_changelog_range, select_entries, RangeOptions,
};
use sigmaos_dpkg_shlibs::{debug, error, syserr, warning};

// ---------- build types (Dpkg::BuildTypes) ----------

pub const BUILD_DEFAULT: u32 = 1;
pub const BUILD_SOURCE: u32 = 2;
pub const BUILD_ARCH_DEP: u32 = 4;
pub const BUILD_ARCH_INDEP: u32 = 8;
pub const BUILD_BINARY: u32 = BUILD_ARCH_DEP | BUILD_ARCH_INDEP;
pub const BUILD_FULL: u32 = BUILD_BINARY | BUILD_SOURCE;

fn build_has_any(t: u32, bits: u32) -> bool {
    t & bits != 0
}
fn build_has_none(t: u32, bits: u32) -> bool {
    t & bits == 0
}
fn build_is(t: u32, bits: u32) -> bool {
    t == bits
}

// ---------- options ----------

/// Parsed `dpkg-genchanges` command line (perl variable names kept
/// for traceability).
#[derive(Debug)]
pub struct GenChangesOpts {
    pub controlfile: String,
    pub changelogfile: String,
    pub changelogformat: Option<String>,
    pub fileslistfile: String,
    /// `-O` target; `None` means stdout (`$outputfile = '-'`).
    pub outputfile: Option<String>,
    pub uploadfilesdir: String,
    /// `-s{i,a,d}` source style; default 'i'.
    pub sourcestyle: u8,
    pub quiet: bool,
    pub build_type: u32,
    /// Last build option spelling, for "cannot combine" errors.
    pub build_option: Option<String>,
    pub since: Option<String>,
    pub changesdescription: Option<String>,
    pub forcemaint: Option<String>,
    pub forcechangedby: Option<String>,
    /// `-D field=value` overrides.
    pub overrides: Vec<(String, String)>,
    /// `-U field` removals.
    pub removes: Vec<String>,
    /// `-T`/`-V` operations in argv order (`-T` loads at parse time).
    pub substvars_ops: Vec<SubstOp>,
    /// `$0` as invoked — perl `warn` diagnostics embed it verbatim.
    pub prog0: String,
}

impl Default for GenChangesOpts {
    fn default() -> Self {
        Self {
            controlfile: "debian/control".into(),
            changelogfile: "debian/changelog".into(),
            changelogformat: None,
            fileslistfile: "debian/files".into(),
            outputfile: None,
            uploadfilesdir: "..".into(),
            sourcestyle: b'i',
            quiet: false,
            build_type: BUILD_FULL | BUILD_DEFAULT,
            build_option: None,
            since: None,
            changesdescription: None,
            forcemaint: None,
            forcechangedby: None,
            overrides: Vec::new(),
            removes: Vec::new(),
            substvars_ops: Vec::new(),
            prog0: "dpkg-genchanges".into(),
        }
    }
}

/// `-T`/`-V` argv-order substitution operations.
#[derive(Debug)]
pub enum SubstOp {
    /// `-T<file>` — `substvars->load($1) if -e $1`; also sets
    /// `$substvars_loaded` (skips `debian/substvars`) even when the
    /// file is missing.
    File(String),
    /// `-V<name>=<value>`.
    Set(String, String),
}

/// `set_build_type` — last option wins; differing types while a build
/// type was already chosen is a usage error.
pub fn set_build_type(opts: &mut GenChangesOpts, t: u32, option: &str) -> Result<(), String> {
    if build_has_none(opts.build_type, BUILD_DEFAULT) && opts.build_type != t {
        return Err(format!(
            "cannot combine {} and {}",
            opts.build_option.clone().unwrap_or_default(),
            option
        ));
    }
    opts.build_type = t;
    opts.build_option = Some(option.to_string());
    Ok(())
}

/// `set_build_type_from_options` — comma-separated `--build=` list.
pub fn set_build_type_from_options(
    opts: &mut GenChangesOpts,
    parts: &str,
    option: &str,
) -> Result<(), String> {
    let mut t = 0u32;
    for p in parts.split(',') {
        t |= match p {
            "full" => BUILD_FULL,
            "source" => BUILD_SOURCE,
            "binary" => BUILD_BINARY,
            "any" => BUILD_ARCH_DEP,
            "all" => BUILD_ARCH_INDEP,
            "clean" => BUILD_SOURCE,
            "build" => BUILD_BINARY,
            "build-arch" | "binary-arch" => BUILD_ARCH_DEP,
            "build-indep" | "binary-indep" => BUILD_ARCH_INDEP,
            _ => return Err(format!("unknown build type {p}")),
        };
    }
    set_build_type(opts, t, option)
}

// ---------- deb822 fields ----------

/// Ordered `(name, value)` pairs of one stanza; continuation lines
/// join with `\n` after stripping one leading whitespace char.
#[derive(Debug, Default, Clone)]
pub struct Fields {
    pub items: Vec<(String, String)>,
}

impl Fields {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.items
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    /// `$fields->{$f} = $v` — replace existing or append (name is
    /// canonicalized like `field_capitalize`).
    pub fn set(&mut self, name: &str, value: &str) {
        let canon = capitalize_field(name);
        if let Some(e) = self
            .items
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(&canon))
        {
            e.0 = canon;
            e.1 = value.to_string();
        } else {
            self.items.push((canon, value.to_string()));
        }
    }
    pub fn remove(&mut self, name: &str) {
        self.items.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.items.iter().map(|(k, _)| k.as_str())
    }
    pub fn value(&self, name: &str) -> &str {
        self.get(name).unwrap_or("")
    }
}

/// `field_capitalize`: lowercase everything, then ucfirst each
/// `-`-separated part (`Checksums-Sha256`, `X-Custom-Field`).
pub fn capitalize_field(name: &str) -> String {
    name.to_lowercase()
        .split('-')
        .map(|p| {
            let mut c = p.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// Split deb822 text into stanzas of ordered fields.
pub fn parse_stanzas(text: &str) -> Vec<Fields> {
    let mut stanzas: Vec<Fields> = Vec::new();
    let mut cur = Fields::default();
    let mut last: Option<usize> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            if !cur.items.is_empty() {
                stanzas.push(std::mem::take(&mut cur));
                last = None;
            }
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(i) = last {
                cur.items[i].1.push('\n');
                let cont = line
                    .strip_prefix(' ')
                    .or_else(|| line.strip_prefix('\t'))
                    .unwrap_or(line);
                cur.items[i].1.push_str(cont);
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            cur.items.push((k.trim().to_string(), v.trim().to_string()));
            last = Some(cur.items.len() - 1);
        }
    }
    if !cur.items.is_empty() {
        stanzas.push(cur);
    }
    stanzas
}

// ---------- field transfer (Dpkg::Control::Fields) ----------

/// Field names (lowercase) allowed in each control type, extracted
/// from `Dpkg::Control::FieldsCore` `%FIELDS` allowed masks.
const ALLOWED_SRC: &[&str] = &[
    "bugs",
    "build-conflicts",
    "build-conflicts-arch",
    "build-conflicts-indep",
    "build-depends",
    "build-depends-arch",
    "build-depends-indep",
    "description",
    "homepage",
    "maintainer",
    "origin",
    "priority",
    "rules-requires-root",
    "section",
    "source",
    "standards-version",
    "testsuite",
    "testsuite-triggers",
    "uploaders",
    "vcs-arch",
    "vcs-browser",
    "vcs-bzr",
    "vcs-cvs",
    "vcs-darcs",
    "vcs-git",
    "vcs-hg",
    "vcs-mtn",
    "vcs-svn",
];
const ALLOWED_PKG: &[&str] = &[
    "architecture",
    "breaks",
    "build-essential",
    "build-profiles",
    "built-for-profiles",
    "built-using",
    "conflicts",
    "depends",
    "description",
    "enhances",
    "essential",
    "homepage",
    "installer-menu-item",
    "kernel-version",
    "multi-arch",
    "package",
    "package-type",
    "pre-depends",
    "priority",
    "protected",
    "provides",
    "recommends",
    "replaces",
    "section",
    "static-built-using",
    "subarchitecture",
    "suggests",
    "tag",
    "task",
];
const ALLOWED_CL: &[&str] = &[
    "binary-only",
    "changes",
    "closes",
    "date",
    "distribution",
    "maintainer",
    "source",
    "timestamp",
    "urgency",
    "version",
];
/// Fields allowed in BOTH the source type and CTRL_FILE_CHANGES
/// (Source/Description/Maintainer special-cased by callers).
const COPY_SRC: &[&str] = &["maintainer"];
/// CTRL_TMPL_PKG ∩ CTRL_FILE_CHANGES.
const COPY_PKG: &[&str] = &["built-for-profiles", "maintainer"];
/// CTRL_CHANGELOG ∩ CTRL_FILE_CHANGES.
const COPY_CL: &[&str] = &[
    "binary-only",
    "changes",
    "closes",
    "date",
    "distribution",
    "urgency",
    "version",
];

#[derive(Clone, Copy, PartialEq)]
pub enum FromType {
    Src,
    Pkg,
    Changelog,
}

impl FromType {
    fn allowed(self) -> &'static [&'static str] {
        match self {
            Self::Src => ALLOWED_SRC,
            Self::Pkg => ALLOWED_PKG,
            Self::Changelog => ALLOWED_CL,
        }
    }
    fn copyable(self) -> &'static [&'static str] {
        match self {
            Self::Src => COPY_SRC,
            Self::Pkg => COPY_PKG,
            Self::Changelog => COPY_CL,
        }
    }
}

/// `^X([SBC]*)-` on the capitalized field name → the SBC tag letters.
fn x_field_tag(canon: &str) -> Option<String> {
    let b = canon.as_bytes();
    if b.first() != Some(&b'X') {
        return None;
    }
    let mut i = 1;
    while i < b.len() && matches!(b[i].to_ascii_lowercase(), b's' | b'b' | b'c') {
        i += 1;
    }
    if i < b.len() && b[i] == b'-' {
        Some(canon[1..i].to_string())
    } else {
        None
    }
}

/// `field_transfer_single($from, $to /* CTRL_FILE_CHANGES */, $field)`.
/// Copies into `to` when allowed; emits the "unknown information
/// field" warning otherwise. Returns the new field name when copied.
pub fn field_transfer(
    fields: &Fields,
    to: &mut Fields,
    field: &str,
    from_type: FromType,
) -> Option<String> {
    let canon = capitalize_field(field);
    let lower = canon.to_lowercase();
    if from_type.copyable().contains(&lower.as_str()) {
        if let Some(v) = fields.get(field) {
            to.set(&canon, v);
        }
        return Some(canon);
    }
    if let Some(tag) = x_field_tag(&canon) {
        // Custom field: only X..C-.. lands in a .changes file.
        if tag.to_lowercase().contains('c') {
            // $new =~ s/^X([SBC]*)-//i — strip the X<tag>- prefix.
            let bytes = canon.as_bytes();
            let mut i = 1;
            while i < bytes.len() && matches!(bytes[i].to_ascii_lowercase(), b's' | b'b' | b'c') {
                i += 1;
            }
            let newname = canon[i + 1..].to_string();
            if let Some(v) = fields.get(field) {
                to.set(&newname, v);
            }
            return Some(newname);
        }
        return None;
    }
    if !from_type.allowed().contains(&lower.as_str()) {
        warning(&format!(
            "unknown information field '{canon}' in input data in control information"
        ));
    }
    None
}

// ---------- Dpkg::Control::Info ----------

#[derive(Debug)]
pub struct ControlInfo {
    pub source: Fields,
    pub packages: Vec<Fields>,
}

impl ControlInfo {
    /// `Dpkg::Control::Info->new($file)` — first stanza is the source
    /// stanza (must have `Source`), the rest are binary packages
    /// (must have `Package` and `Architecture`).
    pub fn load(path: &str) -> Self {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                sigmaos_dpkg_shlibs::set_errno(&e);
                syserr(&format!("cannot read {path}"));
            }
        };
        let stanzas = parse_stanzas(&text);
        note_read_ok();
        let mut it = stanzas.into_iter();
        let source = it.next().unwrap_or_default();
        if source.get("Source").is_none() {
            error(&format!("first stanza lacks a 'Source' field in {path}"));
        }
        let packages: Vec<Fields> = it.collect();
        for p in &packages {
            if p.get("Package").is_none() {
                error(&format!("stanza lacks the 'Package' field in {path}"));
            }
            if p.get("Architecture").is_none() {
                error(&format!("stanza lacks the 'Architecture' field in {path}"));
            }
        }
        Self { source, packages }
    }
    pub fn get_pkg_by_name(&self, name: &str) -> Option<&Fields> {
        self.packages
            .iter()
            .find(|p| p.get("Package") == Some(name))
    }
}

/// `pkg_name_is_illegal` — returns the reason string or None.
fn pkg_name_is_illegal(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("may not be empty string".to_string());
    }
    for c in name.chars() {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '+' | '.')) {
            return Some(format!("character '{c}' not allowed"));
        }
    }
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Some("must start with an alphanumeric character".to_string());
    }
    None
}

/// `set_source_name` — first value wins; a differing second value is
/// a fatal conflict; illegal names are rejected.
fn set_source_name(slot: &mut String, name: &str) {
    if let Some(err) = pkg_name_is_illegal(name) {
        error(&format!("source package name '{name}' is illegal: {err}"));
    }
    if slot.is_empty() {
        *slot = name.to_string();
    } else if *slot != name {
        error(&format!(
            "source package has two conflicting values - {slot} and {name}"
        ));
    }
}

/// perl `$!` mirrors the last syscall's errno and is cleared by a
/// successful open/read/close sequence; reset it after each completed
/// file read so `die` exit statuses match the reference.
fn note_read_ok() {
    sigmaos_dpkg_shlibs::set_errno(&std::io::Error::from_raw_os_error(0));
}

// ---------- changelog_parse ----------

/// Read a changelog file; `compression` mirrors the reference's
/// `$options{compression} //= $file ne 'debian/changelog'`.
fn read_changelog_file(path: &str) -> String {
    let compression = path != "debian/changelog";
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            sigmaos_dpkg_shlibs::set_errno(&e);
            syserr(&format!("cannot open file {path}"));
        }
    };
    if compression {
        let s = decompress_any(path, &data);
        note_read_ok();
        s
    } else {
        note_read_ok();
        String::from_utf8_lossy(&data).to_string()
    }
}

fn decompress_any(name: &str, data: &[u8]) -> String {
    let out = if name.ends_with(".gz") {
        let mut v = Vec::new();
        match flate2::read::GzDecoder::new(data).read_to_end(&mut v) {
            Ok(_) => v,
            Err(e) => {
                sigmaos_dpkg_shlibs::set_errno(&e);
                syserr(&format!("cannot decompress {name}"));
            }
        }
    } else if name.ends_with(".xz") {
        let mut v = Vec::new();
        match xz2::read::XzDecoder::new(data).read_to_end(&mut v) {
            Ok(_) => v,
            Err(e) => {
                sigmaos_dpkg_shlibs::set_errno(&e);
                syserr(&format!("cannot decompress {name}"));
            }
        }
    } else if name.ends_with(".zst") {
        match zstd::stream::decode_all(data) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{name}: zstd: {e}");
                std::process::exit(2);
            }
        }
    } else {
        data.to_vec()
    };
    String::from_utf8_lossy(&out).to_string()
}

// ---------- changelog format resolution (Dpkg::Changelog::Parse) ----------
// `changelog_parse(%options)` scalar-context result as a field list.
// Emits the reference's parse/selection/transfer warnings in order.

/// perl's `@INC` on the reference platform (dpkg 1.22.6, perl 5.38).
const PERL_INC: &[&str] = &[
    "/etc/perl",
    "/usr/local/lib/x86_64-linux-gnu/perl/5.38.2",
    "/usr/local/share/perl/5.38.2",
    "/usr/lib/x86_64-linux-gnu/perl5/5.38",
    "/usr/share/perl5",
    "/usr/lib/x86_64-linux-gnu/perl-base",
    "/usr/lib/x86_64-linux-gnu/perl/5.38",
    "/usr/share/perl/5.38",
    "/usr/local/lib/site_perl",
];

/// `ucfirst lc $format`.
fn ucfirst_lc(s: &str) -> String {
    let lower = s.to_lowercase();
    let mut c = lower.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// `_changelog_detect_format` — scan the last 4096 bytes of the file
/// for `\schangelog-format:\s+([0-9a-z]+)\W`; the last match wins.
/// Returns 'debian' when nothing matches (or the file is '-').
fn detect_changelog_format(path: &str) -> String {
    if path == "-" {
        return "debian".to_string();
    }
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            sigmaos_dpkg_shlibs::set_errno(&e);
            syserr(&format!("cannot open file {path}"));
        }
    };
    let start = data.len().saturating_sub(4096);
    let window = &data[start..];
    let text = String::from_utf8_lossy(window);
    let mut format = "debian".to_string();
    for line in text.lines() {
        // m/\schangelog-format:\s+([0-9a-z]+)\W/ — \s before the keyword,
        // \s+ after the colon, then [0-9a-z]+ followed by a non-word
        // char (end-of-line counts since the line's \n is \W).
        if let Some(idx) = find_trailer(line) {
            format = idx;
        }
    }
    format
}

/// Extract `changelog-format:` value from one line, or None.
fn find_trailer(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // `\schangelog-format:` — whitespace immediately before 'c'.
        if bytes[i].is_ascii_whitespace() && line[i + 1..].starts_with("changelog-format:") {
            let mut j = i + 1 + "changelog-format:".len();
            // \s+ — at least one whitespace after the colon.
            let ws_start = j;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j == ws_start {
                i += 1;
                continue;
            }
            let val_start = j;
            while j < bytes.len() && (bytes[j].is_ascii_lowercase() || bytes[j].is_ascii_digit()) {
                j += 1;
            }
            // [0-9a-z]+ requires at least one char.
            if j == val_start {
                i += 1;
                continue;
            }
            // \W — next char must be non-word (or EOL).
            if j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                i += 1;
                continue;
            }
            return Some(line[val_start..j].to_string());
        }
        i += 1;
    }
    None
}

/// `changelog_parse`'s format resolution: `$options{changelogformat}
/// //= _changelog_detect_format($options{file})`, then
/// `ucfirst lc` + `require Dpkg::Changelog::<fmt>` checks.
fn resolve_changelog_format(opts: &GenChangesOpts, eval_no: u32) {
    let raw = opts
        .changelogformat
        .clone()
        .unwrap_or_else(|| detect_changelog_format(&opts.changelogfile));
    let format = ucfirst_lc(&raw);
    // Only formats whose Dpkg::Changelog::<fmt> module exists on the
    // reference platform resolve; among them only Debian.pm is a
    // Dpkg::Changelog subclass.
    let module = format!("Dpkg/Changelog/{format}.pm");
    let found = PERL_INC.iter().any(|d| Path::new(d).join(&module).exists());
    if !found {
        let inc = PERL_INC.join(" ");
        error(&format!(
            "changelog format {format} is unknown: Can't locate {module} in @INC \
             (you may need to install the Dpkg::Changelog::{format} module) \
             (@INC entries checked: {inc}) at (eval {eval_no}) line 2.\n"
        ));
    }
    // Dpkg::Changelog::Parse ships no `new` — the eval'd
    // `->new()` call fails inside the same eval block.
    if format == "Parse" {
        error(&format!(
            "changelog format {format} is unknown: Can't locate object method \"new\" \
             via package \"Dpkg::Changelog::{format}\" at (eval {eval_no}) line 3.\n"
        ));
    }
    // Entry.pm has `new` but is not a Dpkg::Changelog subclass; Debian
    // is the only shipped changelog format.
    if format != "Debian" {
        error(&format!(
            "changelog format {format} is not a Dpkg::Changelog class"
        ));
    }
}

fn changelog_parse(opts: &GenChangesOpts, range: &RangeOptions) -> Fields {
    let label = &opts.changelogfile;
    let text = read_changelog_file(label);
    let parsed = parse_changelog_range(&text, range);

    // parse_error warnings in order; in-loop warnings each followed
    // by another readline which resets $!.
    let mut raws = parsed.raw_warnings.iter().peekable();
    for (i, w) in parsed.warnings.iter().enumerate() {
        while raws.peek().is_some_and(|r| r.0 <= i) {
            eprintln!("{}", raws.next().unwrap().1);
        }
        let mut msg = format!("{:>20}(l{}): {}", label, w.line, w.message);
        if let Some(t) = &w.line_text {
            if !t.is_empty() {
                msg.push_str(&format!("\nLINE: {}", t));
            }
        }
        warning(&msg);
        if i < parsed.pre_eof_warnings {
            // read_op() resets $! — LAST_ERRNO cleared.
            sigmaos_dpkg_shlibs::set_errno(&std::io::Error::from_raw_os_error(0));
        }
    }
    for r in raws {
        eprintln!("{}", r.1);
    }

    let sel = select_entries(&parsed.entries, range);
    for w in &sel.warnings {
        warning(w);
    }
    if let Some(f) = &sel.fatal {
        error(f);
    }
    for w in &sel.raw_warnings {
        eprintln!("{w}");
    }

    let controls = build_output_controls(&sel.entries, false);
    let mut transfer_warnings = Vec::new();
    for c in &controls {
        for w in &c.warnings {
            transfer_warnings.push(w.clone());
        }
    }
    for w in &transfer_warnings {
        warning(w);
    }

    // Scalar context: first control or undef → empty field set.
    let mut fields = Fields::default();
    if let Some(c) = controls.into_iter().next() {
        for (k, v) in c.fields {
            fields.items.push((k, v));
        }
    }
    fields
}

/// `changelog_parse()` invoked with no options — the
/// dpkg-buildpackage usage: first entry of `debian/changelog`,
/// format auto-detected, no compression, count=1.
pub fn changelog_parse_head() -> Fields {
    let opts = GenChangesOpts::default();
    resolve_changelog_format(&opts, 9);
    let range = RangeOptions {
        count: Some(1),
        ..RangeOptions::default()
    };
    changelog_parse(&opts, &range)
}

/// `changelog_parse(file => $f, changelogformat => $fmt)` in scalar
/// context — the dpkg-source usage: first entry of an arbitrary
/// changelog file with an optional forced format. When no range
/// options are given the reference defaults to `count => 1`.
pub fn changelog_parse_fields(
    changelogfile: &str,
    changelogformat: Option<&str>,
    eval_no: u32,
) -> Fields {
    let opts = GenChangesOpts {
        changelogfile: changelogfile.to_string(),
        changelogformat: changelogformat.map(|s| s.to_string()),
        ..GenChangesOpts::default()
    };
    resolve_changelog_format(&opts, eval_no);
    let range = RangeOptions {
        count: Some(1),
        ..RangeOptions::default()
    };
    changelog_parse(&opts, &range)
}

// ---------- Dpkg::Substvars (subset) ----------

#[derive(Debug, Default)]
pub struct Substvars {
    vars: BTreeMap<String, String>,
}

impl Substvars {
    fn set(&mut self, key: &str, value: &str) {
        self.vars.insert(key.to_string(), value.to_string());
    }
    fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(|s| s.as_str())
    }
    /// `substvars($v)` — `${name}` expansion; undefined → warning and
    /// removal. DEEP recursion beyond $maxsubsts dies.
    fn substvars(&mut self, v: &str) -> String {
        let mut out = v.to_string();
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        loop {
            // First ${...} occurrence.
            let bytes = out.as_bytes();
            let mut i = 0;
            let mut found: Option<(usize, usize, String)> = None;
            while i + 1 < bytes.len() {
                if bytes[i] == b'$' && bytes[i + 1] == b'{' {
                    if let Some(end) = out[i + 2..].find('}') {
                        let name = &out[i + 2..i + 2 + end];
                        if !name.is_empty()
                            && name
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '_'))
                        {
                            // perl regex: \$\{([-:0-9a-z]+)\} case-insensitive
                            found = Some((i, i + 2 + end + 1, name.to_string()));
                            break;
                        }
                    }
                }
                i += 1;
            }
            let Some((s, e, name)) = found else { break };
            if let Some(val) = self.vars.get(&name).cloned() {
                out.replace_range(s..e, &val);
                *seen.entry(name.clone()).or_default() += 1;
                if seen[&name] >= 32 {
                    // $maxsubsts — recursive substitution guard.
                    error(&format!(
                        "too many ${{{name}}} substitutions (recursive?) in '{out}'"
                    ));
                }
                if name == "Source-Version" {
                    error(&format!("obsolete substitution variable ${{{name}}}"));
                }
            } else {
                warning(&format!(
                    "substitution variable ${{{name}}} used, but is not defined"
                ));
                out.replace_range(s..e, "");
            }
        }
        out
    }
}

/// `Dpkg::Version->new($v, check => 1)` validity + upstream part
/// (no epoch, no revision).
fn version_upstream(v: &str) -> Option<String> {
    if !version_check(v) {
        return None;
    }
    let no_epoch = v.split_once(':').map(|(_, r)| r).unwrap_or(v);
    Some(
        no_epoch
            .rsplit_once('-')
            .map(|(a, _)| a)
            .unwrap_or(no_epoch)
            .to_string(),
    )
}

/// `version_check` approximation — non-empty, epoch digits-only.
fn version_check(v: &str) -> bool {
    if v.is_empty() {
        return false;
    }
    if let Some((e, _)) = v.split_once(':') {
        if e.is_empty() || !e.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    true
}

/// `as_string(omit_revision => 1)` — epoch kept unless absent.
fn version_as_no_revision(v: &str) -> String {
    if let Some((e, _)) = v.split_once(':') {
        if !e.is_empty() && e.chars().all(|c| c.is_ascii_digit()) {
            let up = version_upstream(v).unwrap_or_default();
            return format!("{e}:{up}");
        }
    }
    version_upstream(v).unwrap_or_else(|| v.to_string())
}

// ---------- architecture ----------

/// `debarch_eq('all', $a)` — plain string equality for our purposes.
fn debarch_eq_all(a: &str) -> bool {
    a == "all"
}

/// `debarch_is($host, $alias)` — exact match or 'any'.
fn debarch_is(host: &str, alias: &str) -> bool {
    alias == host || alias == "any"
}

/// `debarch_list_parse($list, positive => 1)` — split on whitespace,
/// each token must match `^[a-zA-Z0-9][a-zA-Z0-9-]*$` or it is a
/// fatal error naming the token and the whole list.
fn debarch_list_parse(arch_field: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in arch_field.split_whitespace() {
        let legal = tok
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
            && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !legal {
            error(&format!(
                "'{tok}' is not a legal architecture in list '{arch_field}'"
            ));
        }
        out.push(tok.to_string());
    }
    out
}

/// `any { debarch_is($host, $_) } debarch_list_parse($a, positive=>1)`.
fn arch_covers_host(host: &str, arch_field: &str) -> bool {
    debarch_list_parse(arch_field)
        .iter()
        .any(|a| debarch_is(host, a))
}

// ---------- build profiles ----------

/// `get_build_profiles` — DEB_BUILD_PROFILES split on spaces, then
/// the vendor `update-buildprofiles` hook (Ubuntu prepends `noudeb`
/// unless a noudeb profile is already present).
fn build_profiles() -> Vec<String> {
    let mut v: Vec<String> = std::env::var("DEB_BUILD_PROFILES")
        .map(|s| s.split_whitespace().map(|x| x.to_string()).collect())
        .unwrap_or_default();
    if current_vendor_is_ubuntu() {
        if !v.iter().any(|p| p == "noudeb" || p == "!noudeb") {
            v.insert(0, "noudeb".to_string());
        } else {
            v.retain(|p| p != "!noudeb");
        }
    }
    v
}

/// Vendor resolution: DEB_VENDOR → origins file Vendor field →
/// 'Debian'. Mirrors `get_current_vendor` closely enough for the
/// hooks genchanges uses.
fn current_vendor() -> String {
    let origins_dir =
        std::env::var("DPKG_ORIGINS_DIR").unwrap_or_else(|_| "/etc/dpkg/origins".to_string());
    if let Ok(v) = std::env::var("DEB_VENDOR") {
        // get_vendor_info($v) — file lookup; on miss fall through to
        // the default file like the reference's `return $f->{'Vendor'}`
        // guard does not fire and it proceeds to default.
        if let Some(vendor) = vendor_from_origins(&origins_dir, &v) {
            return vendor;
        }
    }
    vendor_from_origins(&origins_dir, "default").unwrap_or_else(|| "Debian".into())
}

fn vendor_from_origins(dir: &str, name: &str) -> Option<String> {
    // Filename derivation: non-alnum runs → '-', try lowercase first.
    let mut fname = String::new();
    let mut last_dash = true;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            fname.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            fname.push('-');
            last_dash = true;
        }
    }
    let fname = fname.trim_end_matches('-');
    for cand in [fname.to_string()] {
        let path = format!("{dir}/{cand}");
        if let Ok(text) = fs::read_to_string(&path) {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("Vendor:") {
                    let v = rest.trim();
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

fn current_vendor_is_ubuntu() -> bool {
    current_vendor().eq_ignore_ascii_case("ubuntu")
}

/// `parse_build_profiles($bp)` + `evaluate_restriction_formula` —
/// returns true when the Build-Profiles restriction is satisfied by
/// the active profile set. `bp` is the raw field value.
fn build_profiles_allows(field: &str, profiles: &[String]) -> bool {
    // parse_build_profiles yields alternatives of space-separated
    // terms; '<...>' stage markers and '!' negations handled by the
    // evaluator. Approximation: comma = alternative separator.
    field.split(',').any(|alt| {
        alt.split_whitespace().all(|term| {
            if let Some(rest) = term.strip_prefix('!') {
                !profiles.iter().any(|p| p == rest)
            } else if term.starts_with('<') {
                true
            } else {
                profiles.iter().any(|p| p == term)
            }
        })
    })
}

// ---------- format_desc ----------

/// `format_desc($pkg, $type, $desc)` — `%-10s - %-.65s` + ` (type)`.
fn format_desc(pkg: &str, pkg_type: &str, desc: &str) -> String {
    let first = desc.lines().next().unwrap_or("");
    let mut name = pkg.to_string();
    while name.chars().count() < 10 {
        name.push(' ');
    }
    let mut d: String = first.chars().take(65).collect();
    while d.chars().count() < 65 {
        d.push(' ');
    }
    let mut line = format!("{name} - {d}");
    if pkg_type != "deb" {
        line.push_str(&format!(" ({pkg_type})"));
    }
    line
}

// ---------- Dpkg::Dist::Files ----------

#[derive(Debug, Clone, Default)]
pub struct DistFile {
    pub filename: String,
    pub package: Option<String>,
    pub version: Option<String>,
    pub arch: Option<String>,
    pub package_type: Option<String>,
    pub section: String,
    pub priority: String,
    /// `key=value` attrs from the files-list line.
    pub attrs: BTreeMap<String, String>,
}

/// `parse_filename` — `<name>_<version>_<arch>.<type>` or a bare
/// artifact name, using the reference's exact charsets.
pub fn parse_dist_filename(fn_: &str) -> Option<DistFile> {
    if let Some(f) = parse_artifact_filename(fn_) {
        return Some(f);
    }
    // ^([-+:.,_0-9a-zA-Z~]+)$
    if !fn_.is_empty()
        && fn_.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | ':' | '.' | ',' | '_' | '~')
        })
    {
        return Some(DistFile {
            filename: fn_.to_string(),
            ..Default::default()
        });
    }
    None
}

/// `^(([-+:.0-9a-z]+)_([^_]+)_([-\w]+)\.([a-z0-9.]+))$`
fn parse_artifact_filename(fn_: &str) -> Option<DistFile> {
    let b = fn_.as_bytes();
    // name: [-+:.0-9a-z]+ — no '_' or uppercase; ends at first '_'.
    let us1 = fn_.find('_')?;
    let name = &fn_[..us1];
    if name.is_empty()
        || !name.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '+' | ':' | '.')
        })
    {
        return None;
    }
    let rest = &fn_[us1 + 1..];
    // version: [^_]+ — up to the next '_'.
    let us2_rel = rest.find('_')?;
    let version = &rest[..us2_rel];
    if version.is_empty() {
        return None;
    }
    let rest2 = &rest[us2_rel + 1..];
    // arch: [-\w]+ then literal '.' then type [a-z0-9.]+ to end.
    // arch cannot contain '.' or '_', so it ends at the first '.'.
    let dot = rest2.find('.')?;
    let arch = &rest2[..dot];
    if arch.is_empty()
        || !arch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    let ptype = &rest2[dot + 1..];
    if ptype.is_empty()
        || !ptype
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.')
    {
        return None;
    }
    // The whole string must be consumed: name_version_arch.type —
    // rest2 after arch+dot is ptype; ensure no extra '_' was inside
    // version region beyond us2 (version [^_] can't contain '_', and
    // us2_rel was the FIRST '_' in rest — but version is greedy [^_]+
    // which stops at first '_' anyway ✓). However arch could also have
    // stopped earlier if rest2 contained '_' before '.' — check.
    if rest2[..dot].contains('_') {
        return None;
    }
    let _ = b;
    Some(DistFile {
        filename: fn_.to_string(),
        package: Some(name.to_string()),
        version: Some(version.to_string()),
        arch: Some(arch.to_string()),
        package_type: Some(ptype.to_string()),
        ..Default::default()
    })
}

#[derive(Debug, Default)]
pub struct DistFiles {
    /// Sorted-by-filename map (`get_files` returns `sort keys`).
    pub files: BTreeMap<String, DistFile>,
}

impl DistFiles {
    /// `Dpkg::Dist::Files::parse` — `name section priority [k=v...]`.
    pub fn parse(&mut self, text: &str) -> Result<usize, String> {
        let mut count = 0usize;
        for (i, line) in text.lines().enumerate() {
            let lineno = i + 1;
            // ^(\S+) (\S+) (\S+)((?:\s+[0-9a-z-]+=\S+)*)$ — literal
            // single spaces between the first three fields.
            let (name, sec, pri, attrs_str) = match split_files_line(line) {
                Some(t) => t,
                None => {
                    return Err(format!(
                        "badly formed line in files list file, line {lineno}"
                    ))
                }
            };
            let mut file = parse_dist_filename(name).ok_or_else(|| {
                format!("badly formed file name in files list file, line {lineno}")
            })?;
            let mut attrs = BTreeMap::new();
            for t in attrs_str.split_whitespace() {
                // key: [0-9a-z-]+ ; value: \S+ ; `split /=/` semantics —
                // first '=' splits, extra '=' stay in value? perl
                // split /=/ (no limit) drops trailing empties and a
                // third field would create a dangling key — replicate
                // the common k=v case.
                match t.split_once('=') {
                    Some((k, v))
                        if !k.is_empty()
                            && k.chars().all(|c| {
                                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'
                            })
                            && !v.is_empty() =>
                    {
                        attrs.insert(k.to_string(), v.to_string());
                    }
                    _ => {
                        return Err(format!(
                            "badly formed line in files list file, line {lineno}"
                        ))
                    }
                }
            }
            file.section = sec.to_string();
            file.priority = pri.to_string();
            file.attrs = attrs;
            if self.files.contains_key(&file.filename) {
                warning(&format!(
                    "duplicate files list entry for file {} (line {lineno})",
                    file.filename
                ));
            } else {
                count += 1;
                self.files.insert(file.filename.clone(), file);
            }
        }
        Ok(count)
    }

    /// `load($file)` — parse when the file exists.
    pub fn load(&mut self, path: &str) -> bool {
        if !Path::new(path).exists() {
            return false;
        }
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                sigmaos_dpkg_shlibs::set_errno(&e);
                syserr(&format!("cannot read {path}"));
            }
        };
        match self.parse(&text) {
            Ok(_) => {
                note_read_ok();
                true
            }
            Err(m) => error(&m),
        }
    }

    /// `get_files` — `sort keys` order.
    pub fn get_files(&self) -> Vec<&DistFile> {
        self.files.values().collect()
    }
    pub fn get_file(&self, name: &str) -> Option<&DistFile> {
        self.files.get(name)
    }
    /// `add_file` — used for source artifacts harvested from the .dsc.
    pub fn add_file(&mut self, filename: &str, section: &str, priority: &str) {
        match parse_dist_filename(filename) {
            Some(mut f) => {
                f.section = section.to_string();
                f.priority = priority.to_string();
                self.files.insert(filename.to_string(), f);
            }
            None => error(&format!("invalid filename {filename}")),
        }
    }
}

/// Split a `debian/files` line into (name, section, priority,
/// attrs-remainder) per `^(\S+) (\S+) (\S+)((?:\s+[0-9a-z-]+=\S+)*)$`.
fn split_files_line(line: &str) -> Option<(&str, &str, &str, &str)> {
    // Literal single spaces separate name/section/priority.
    let (name, rest) = line.split_once(' ')?;
    if name.is_empty() {
        return None;
    }
    let (sec, rest) = rest.split_once(' ')?;
    if sec.is_empty() {
        return None;
    }
    // rest = "priority" + optional attr run. priority is \S+ — take
    // up to the first whitespace.
    let pri_end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
    let pri = &rest[..pri_end];
    if pri.is_empty() {
        return None;
    }
    let attrs = &rest[pri_end..];
    if attrs.is_empty() {
        return Some((name, sec, pri, ""));
    }
    // attrs must be `\s+tok(\s+tok)*` where tok=[0-9a-z-]+=\S+ and the
    // whole remainder is consumed. `\S+` values may contain '='.
    let mut any = false;
    for t in attrs.split_whitespace() {
        any = true;
        let ok = t.split_once('=').is_some_and(|(k, v)| {
            !k.is_empty()
                && !v.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        });
        if !ok {
            return None;
        }
    }
    if !any {
        return None;
    }
    Some((name, sec, pri, attrs))
}

// ---------- Dpkg::Checksums ----------

#[derive(Debug, Default)]
pub struct Checksums {
    /// Insertion order — `get_files` order.
    pub files: Vec<String>,
    sizes: BTreeMap<String, u64>,
    sums: BTreeMap<(String, String), String>, // (file, alg) -> hex
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const ALG_LIST: [&str; 3] = ["md5", "sha1", "sha256"];

impl Checksums {
    /// `add_from_file($file, key => $key)`.
    pub fn add_from_file(&mut self, path: &str, key: &str) {
        if !self.sizes.contains_key(key) {
            self.files.push(key.to_string());
        }
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) => {
                sigmaos_dpkg_shlibs::set_errno(&e);
                syserr(&format!("cannot fstat file {path}"));
            }
        };
        let size = meta.len();
        if let Some(&old) = self.sizes.get(key) {
            if old != size {
                error(&format!(
                    "file {path} has size {size} instead of expected {old}"
                ));
            }
        }
        self.sizes.insert(key.to_string(), size);
        let data = match fs::read(path) {
            Ok(d) => {
                note_read_ok();
                d
            }
            Err(e) => {
                sigmaos_dpkg_shlibs::set_errno(&e);
                syserr(&format!("cannot open file {path}"));
            }
        };
        for alg in ALG_LIST {
            let sum = match alg {
                "md5" => {
                    let mut h = Md5::new();
                    h.update(&data);
                    hex_lower(&h.finalize())
                }
                "sha1" => {
                    let mut h = Sha1::new();
                    h.update(&data);
                    hex_lower(&h.finalize())
                }
                _ => {
                    let mut h = Sha256::new();
                    h.update(&data);
                    hex_lower(&h.finalize())
                }
            };
            let k = (key.to_string(), alg.to_string());
            if let Some(old) = self.sums.get(&k) {
                if old != &sum {
                    error(&format!(
                        "file {path} has checksum {sum} instead of expected {old} (algorithm {alg})"
                    ));
                }
            }
            self.sums.insert(k, sum);
        }
    }

    /// `add_from_string($alg, $fieldtext)` — "sum size filename" lines.
    fn add_from_string(&mut self, alg: &str, fieldtext: &str) {
        let want = match alg {
            "md5" => 32,
            "sha1" => 40,
            "sha256" => 64,
            _ => return,
        };
        // split /\n */ — newline then optional spaces.
        for raw in fieldtext.split('\n') {
            // perl split /\n */ removes ONE optional space run
            // after each newline; emulate by trimming leading
            // spaces of each piece.
            let piece = raw.trim_start_matches(' ');
            if piece.is_empty() {
                continue;
            }
            // ^($regex)\s+(\d+)\s+($rx_fname)$
            let mut it = piece.split_whitespace();
            let (Some(sum), Some(size_s), Some(file)) = (it.next(), it.next(), it.next()) else {
                error(&format!("invalid line in {alg} checksums string: {piece}"));
            };
            let fname_ok = file.len() >= 2
                && file
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                && file.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '-' | '+' | ':' | '.' | ',' | '=' | '_' | '~')
                });
            let sum_ok = sum.len() == want
                && sum
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
            let size_ok = size_s.chars().all(|c| c.is_ascii_digit()) && !size_s.is_empty();
            if !fname_ok || !sum_ok || !size_ok || it.next().is_some() {
                error(&format!("invalid line in {alg} checksums string: {piece}"));
            }
            let size: u64 = size_s.parse().unwrap_or(u64::MAX);
            let key = (file.to_string(), alg.to_string());
            if let Some(old) = self.sums.get(&key) {
                if old != sum {
                    error(&format!(
                        "conflicting checksums '{old}' and '{sum}' for file '{file}'"
                    ));
                }
            }
            if let Some(&old) = self.sizes.get(file) {
                if old != size {
                    error(&format!(
                        "conflicting file sizes '{old}' and '{size}' for file '{file}'"
                    ));
                }
            }
            if !self.sizes.contains_key(file) {
                self.files.push(file.to_string());
            }
            self.sums.insert(key, sum.to_string());
            self.sizes.insert(file.to_string(), size);
        }
    }

    /// `add_from_control($dsc_fields, use_files_for_md5 => 1)`.
    pub fn add_from_control(&mut self, dsc: &Fields) {
        for alg in ALG_LIST {
            let key = if alg == "md5" {
                "Files"
            } else {
                "Checksums-Sha1"
            };
            let key = if alg == "sha256" {
                "Checksums-Sha256"
            } else {
                key
            };
            if let Some(v) = dsc.get(key) {
                self.add_from_string(alg, v);
            }
        }
    }

    pub fn get_checksum(&self, file: &str, alg: &str) -> Option<&str> {
        self.sums
            .get(&(file.to_string(), alg.to_string()))
            .map(|s| s.as_str())
    }
    pub fn get_size(&self, file: &str) -> Option<u64> {
        self.sizes.get(file).copied()
    }
    pub fn remove_file(&mut self, file: &str) {
        if !self.sizes.contains_key(file) {
            return;
        }
        self.files.retain(|f| f != file);
        self.sizes.remove(file);
        self.sums.retain(|(f, _), _| f != file);
    }
    /// `export_to_string($alg)` — "\nsum size file" per file having it.
    pub fn export_to_string(&self, alg: &str) -> String {
        let mut res = String::new();
        for f in &self.files {
            if let (Some(sum), Some(size)) = (self.get_checksum(f, alg), self.get_size(f)) {
                res.push_str(&format!("\n{sum} {size} {f}"));
            }
        }
        res
    }
    /// `export_to_control($fields)` — sets Checksums-{Md5,Sha1,Sha256}.
    pub fn export_to_control(&self, fields: &mut Fields) {
        for alg in ALG_LIST {
            let key = capitalize_field(&format!("checksums-{alg}"));
            fields.set(&key, &self.export_to_string(alg));
        }
    }
    /// `export_to_control($fields, use_files_for_md5 => 1)` — the
    /// md5 sums go to the `Files` field instead of `Checksums-Md5`.
    pub fn export_to_control_files_md5(&self, fields: &mut Fields) {
        for alg in ALG_LIST {
            let key = if alg == "md5" {
                "Files".to_string()
            } else {
                capitalize_field(&format!("checksums-{alg}"))
            };
            fields.set(&key, &self.export_to_string(alg));
        }
    }
    /// `$ck->has_file($file)`.
    pub fn has_file(&self, file: &str) -> bool {
        self.sizes.contains_key(file)
    }
    /// `$ck->has_strong_checksums($file)` — only sha256 is 'strong'
    /// in the reference's %CHECKSUMS table.
    pub fn has_strong_checksums(&self, file: &str) -> bool {
        self.get_checksum(file, "sha256").is_some()
    }
    pub fn get_files(&self) -> &[String] {
        &self.files
    }
}

// ---------- compression extension regex ----------

/// `compression_get_file_extension_regex()` = `(?:gz|bz2|lzma|xz)`.
/// Strip a trailing `.<ext>`; returns the stem when matched.
fn strip_comp_ext(name: &str) -> Option<&str> {
    for ext in ["gz", "bz2", "lzma", "xz"] {
        let suf = format!(".{ext}");
        if let Some(s) = name.strip_suffix(&suf) {
            return Some(s);
        }
    }
    None
}

/// `m/\.(?:debian\.tar|diff)\.(?:gz|bz2|lzma|xz)$/`
fn is_debian_tar_or_diff(name: &str) -> bool {
    match strip_comp_ext(name) {
        Some(stem) => stem.ends_with(".debian.tar") || stem.ends_with(".diff"),
        None => false,
    }
}

// ---------- main generation ----------

/// Run `dpkg-genchanges`; returns the exit code. `$0`-relative
/// diagnostics and the .changes document are emitted inside.
pub fn run(opts: &GenChangesOpts) -> i32 {
    let prog = opts
        .prog0
        .rsplit('/')
        .next()
        .unwrap_or(&opts.prog0)
        .to_string();
    sigmaos_dpkg_shlibs::set_progname(&prog);
    sigmaos_dpkg_shlibs::set_quiet_warnings(opts.quiet);

    // Do not pollute STDOUT with info messages if the .changes file
    // goes there: outputfile undef → info_fh = STDERR, then '-'.
    if opts.outputfile.is_none() {
        sigmaos_dpkg_shlibs::set_info_stderr(true);
    } else {
        sigmaos_dpkg_shlibs::set_info_stderr(false);
    }

    // changelog_parse — current entry, then previous (count=1,
    // offset=1, since removed). The changelog format is resolved inside
    // changelog_parse: -F wins, else detected from a `changelog-format:`
    // trailer in the last 4096 bytes of the file.
    resolve_changelog_format(opts, 9);

    let cur_range = RangeOptions {
        since: opts.since.clone(),
        ..RangeOptions::default()
    };
    let changelog = changelog_parse(opts, &cur_range);

    let prev_range = RangeOptions {
        count: Some(1),
        offset: Some(1),
        count_raw: Some("1".into()),
        offset_raw: Some("1".into()),
        ..RangeOptions::default()
    };
    let prev_changelog = changelog_parse(opts, &prev_range);

    let changelog_version = changelog.value("Version").to_string();
    let changelog_source = changelog.value("Source").to_string();
    let binary_only = changelog
        .get("Binary-Only")
        .map(|v| !v.is_empty() && v != "0")
        .unwrap_or(false);
    let prev_version = prev_changelog.value("Version").to_string();

    let sourceversion = if binary_only {
        prev_version.clone()
    } else {
        changelog_version.clone()
    };
    let binaryversion = changelog_version.clone();

    // $control = Dpkg::Control::Info->new($controlfile) — dies on
    // malformed control info before substvars are set up.
    let control = ControlInfo::load(&opts.controlfile);

    // Substitution variables.
    let mut substvars = Substvars::default();
    substvars.set("Format", "1.8"); // set_as_auto
                                    // Argv-order -T/-V operations (the reference performs them during
                                    // option parsing, before the version/vendor/arch substvars).
    let mut substvars_loaded = false;
    for op in &opts.substvars_ops {
        match op {
            SubstOp::File(p) => {
                substvars_loaded = true;
                if Path::new(p).exists() {
                    substvars_load(&mut substvars, p);
                }
            }
            SubstOp::Set(k, v) => substvars.set(k, v),
        }
    }
    // set_version_substvars — sourceversion gets +bN stripped and is
    // validated; upstream = as_string(omit_revision).
    let sourceversion_clean = {
        let mut s = sourceversion.clone();
        if let Some(pos) = s.rfind("+b") {
            let tail = &s[pos + 2..];
            if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
                s.truncate(pos);
            }
        }
        s
    };
    if version_check(&sourceversion_clean) {
        substvars.set("binary:Version", &binaryversion);
        substvars.set("source:Version", &sourceversion_clean);
        substvars.set(
            "source:Upstream-Version",
            &version_as_no_revision(&sourceversion_clean),
        );
        substvars.set("Source-Version", &binaryversion);
    } else {
        error(&format!("invalid source version {sourceversion_clean}"));
    }
    // set_vendor_substvars / set_arch_substvars.
    let vendor = current_vendor();
    substvars.set("vendor:Name", &vendor);
    substvars.set("vendor:Id", &vendor.to_lowercase());
    substvars.set("Arch", &sigmaos_dpkg_architecture::get_host_arch());
    // debian/substvars — skipped when -T was given (even if missing).
    if !substvars_loaded && Path::new("debian/substvars").exists() {
        substvars_load(&mut substvars, "debian/substvars");
    }

    // version_compare_relation($cur, REL_LT, $prev) warning — skipped
    // for backports (vendor hook returns qr/^$/ → never matches).
    if !prev_changelog.items.is_empty()
        && version_check(&changelog_version)
        && version_check(&prev_version)
        && sigmaos_dpkg_shlibs::version_compare(&changelog_version, &prev_version)
            == std::cmp::Ordering::Less
    {
        warning(&format!(
            "the current version ({changelog_version}) is earlier than the previous one ({prev_version})"
        ));
    }

    let src_fields = &control.source;

    let mut fields = Fields::default();
    let mut sourcedefault: BTreeMap<String, String> = BTreeMap::new();
    let mut source_name = String::new();

    // Scan control info of source package.
    for (k, _) in &src_fields.items {
        let f = k.to_lowercase();
        let v = src_fields.value(k);
        if f == "source" {
            set_source_name(&mut source_name, v);
        } else if f == "section" || f == "priority" {
            sourcedefault.insert(f, v.to_string());
        } else if f == "description" {
            // set_desc_substvars — only feeds ${source:Synopsis}
            // style vars; store them.
            let mut it = v.splitn(2, '\n');
            substvars.set("source:Synopsis", it.next().unwrap_or(""));
            substvars.set("source:Extended-Description", it.next().unwrap_or(""));
        } else {
            field_transfer(src_fields, &mut fields, k, FromType::Src);
        }
    }

    let mut dist = DistFiles::default();
    let mut checksums = Checksums::default();
    let mut archvalues: Vec<String> = Vec::new();
    let mut archadded: BTreeSet<String> = BTreeSet::new();
    let profiles = build_profiles();
    let host_arch = sigmaos_dpkg_architecture::get_host_arch();

    let origsrcmsg;
    if build_has_any(opts.build_type, BUILD_SOURCE) {
        let sec = sourcedefault
            .get("section")
            .cloned()
            .unwrap_or_else(|| "-".into());
        let pri = sourcedefault
            .get("priority")
            .cloned()
            .unwrap_or_else(|| "-".into());
        if sec == "-" {
            warning("missing Section for source files");
        }
        if pri == "-" {
            warning("missing Priority for source files");
        }

        // get_source_name() — only the control stanza's Source has
        // been registered at this point (the changelog scan runs later).
        let spackage = source_name.clone();
        // ${source:Version} minus epoch.
        let sversion_full = substvars.get("source:Version").unwrap_or("").to_string();
        let sversion = sversion_full
            .split_once(':')
            .map(|(_, r)| r.to_string())
            .unwrap_or(sversion_full);
        let dsc = format!("{spackage}_{sversion}.dsc");
        let dsc_pathname = format!("{}/{}", opts.uploadfilesdir, dsc);
        let dsc_text = match fs::read_to_string(&dsc_pathname) {
            Ok(t) => {
                note_read_ok();
                t
            }
            Err(e) => {
                sigmaos_dpkg_shlibs::set_errno(&e);
                error(&format!(
                    "cannot read {dsc_pathname}: {}",
                    sigmaos_dpkg_shlibs::errno_string()
                ))
            }
        };
        if dsc_text.is_empty() {
            error(&format!("{dsc_pathname} is empty"));
        }
        let dsc_stanzas = parse_stanzas(&dsc_text);
        let dsc_fields = dsc_stanzas.into_iter().next().unwrap_or_default();
        checksums.add_from_file(&dsc_pathname, &dsc);
        checksums.add_from_control(&dsc_fields);

        // include_tarball: upstream version or source name changed.
        let include_tarball = if prev_changelog.items.is_empty() {
            true
        } else {
            version_upstream(&changelog_version) != version_upstream(&prev_version)
                || changelog_source != prev_changelog.value("Source")
        };

        // has_debian_or_diff / orig matching per the reference regexes
        // `\.(?:debian\.tar|diff)\.(?:gz|bz2|lzma|xz)$` and
        // `\.orig(-.+)?\.tar\.(?:gz|bz2|lzma|xz)$`.
        let has_debian_or_diff = checksums
            .get_files()
            .iter()
            .any(|f| is_debian_tar_or_diff(f));
        let remove_orig =
            (opts.sourcestyle == b'i' && !include_tarball) || opts.sourcestyle == b'd';
        if remove_orig && has_debian_or_diff {
            origsrcmsg = "not including original source code in upload".to_string();
            // grep { m/\.orig(-.+)?\.tar\.$ext$/ }
            let to_remove: Vec<String> = checksums
                .get_files()
                .iter()
                .filter(|f| is_orig_tarball(f))
                .cloned()
                .collect();
            for f in to_remove {
                checksums.remove_file(&f);
                let asc = format!("{f}.asc");
                checksums.remove_file(&asc);
            }
        } else {
            if opts.sourcestyle == b'd' && !has_debian_or_diff {
                warning("ignoring -sd option for native Debian package");
            }
            origsrcmsg = "including full source code in upload".to_string();
        }

        archvalues.push("source".to_string());
        // archadded gets 'source'? perl does NOT mark archadded for
        // 'source' — only @archvalues push. Keep parity: no insert.

        // Only add attributes for files being distributed.
        let names: Vec<String> = checksums.get_files().to_vec();
        for fn_ in &names {
            dist.add_file(fn_, &sec, &pri);
        }
    } else if build_is(opts.build_type, BUILD_ARCH_DEP) {
        origsrcmsg =
            "binary-only arch-specific upload (source code and arch-indep packages not included)"
                .to_string();
    } else if build_is(opts.build_type, BUILD_ARCH_INDEP) {
        origsrcmsg =
            "binary-only arch-indep upload (source code and arch-specific packages not included)"
                .to_string();
    } else {
        origsrcmsg = "binary-only upload (no source code included)".to_string();
    }

    // debian/files distribution list.
    dist.load(&opts.fileslistfile);

    let mut pkg2file: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut dist_binaries = 0usize;

    for file in dist.get_files() {
        let fn_ = file.filename.clone();
        let p = file.package.clone();
        let a = file.arch.clone();

        if p.is_some() && file.package_type.as_deref() == Some("buildinfo") {
            // We always distribute the .buildinfo file.
            let path = format!("{}/{}", opts.uploadfilesdir, fn_);
            checksums.add_from_file(&path, &fn_);
            continue;
        }

        // If this is a source-only upload, ignore any other artifacts.
        if build_has_none(opts.build_type, BUILD_BINARY) {
            continue;
        }

        if let Some(arch) = &a {
            let arch_all = debarch_eq_all(arch);
            if build_has_none(opts.build_type, BUILD_ARCH_INDEP) && arch_all {
                continue;
            }
            if build_has_none(opts.build_type, BUILD_ARCH_DEP) && !arch_all {
                continue;
            }
            if archadded.insert(arch.clone()) {
                archvalues.push(arch.clone());
            }
        }
        if let Some(pkg) = &p {
            if matches!(file.package_type.as_deref(), Some("deb") | Some("udeb")) {
                pkg2file.entry(pkg.clone()).or_default().push(fn_.clone());
            }
        }
        let path = format!("{}/{}", opts.uploadfilesdir, fn_);
        checksums.add_from_file(&path, &fn_);
        dist_binaries += 1;
    }

    if build_has_any(opts.build_type, BUILD_BINARY) && dist_binaries == 0 {
        error("binary build with no binary artifacts found; cannot distribute");
    }

    // Scan control info of all binary packages.
    let mut file2ctrlsec: BTreeMap<String, String> = BTreeMap::new();
    let mut file2ctrlpri: BTreeMap<String, String> = BTreeMap::new();
    let mut descriptions: Vec<String> = Vec::new();

    for pkg in &control.packages {
        let p = pkg.value("Package").to_string();
        let a = pkg.value("Architecture").to_string();
        let bp = pkg.get("Build-Profiles").map(|s| s.to_string());
        let d_full = pkg.value("Description");
        let d = if d_full.is_empty() {
            "no description available".to_string()
        } else {
            d_full.lines().next().unwrap_or("").to_string()
        };
        let pkg_type = pkg
            .get("Package-Type")
            .map(|s| s.to_string())
            .unwrap_or_else(|| "deb".to_string());

        // @restrictions empty when no Build-Profiles; evaluate → allowed.
        let restrictions_ok = bp
            .as_deref()
            .map(|b| build_profiles_allows(b, &profiles))
            .unwrap_or(true);

        if !pkg2file.contains_key(&p) {
            let arch_match = (build_has_any(opts.build_type, BUILD_ARCH_INDEP)
                && debarch_eq_all(&a))
                || (build_has_any(opts.build_type, BUILD_ARCH_DEP)
                    && arch_covers_host(&host_arch, &a));
            if arch_match && restrictions_ok {
                warning(&format!(
                    "package {p} in control file but not in files list"
                ));
            }
            continue;
        }

        // $d = $substvars->substvars($d)
        let d_subst = substvars.substvars(&d);
        descriptions.push(format_desc(&p, &pkg_type, &d_subst));

        let files = pkg2file.get(&p).cloned().unwrap_or_default();
        for (k, _) in &pkg.items {
            let f = k.to_lowercase();
            let v = pkg.value(k);
            if f == "section" {
                for fn_ in &files {
                    file2ctrlsec.insert(fn_.clone(), v.to_string());
                }
            } else if f == "priority" {
                for fn_ in &files {
                    file2ctrlpri.insert(fn_.clone(), v.to_string());
                }
            } else if f == "architecture" {
                // `if (ARCH_DEP and any{debarch_is} list_parse) v=host;
                //  elsif (!debarch_eq('all',v)) v=''` — list_parse runs
                //  (and can die) whenever ARCH_DEP is in the build.
                let v2 = if build_has_any(opts.build_type, BUILD_ARCH_DEP)
                    && arch_covers_host(&host_arch, v)
                {
                    host_arch.clone()
                } else if !debarch_eq_all(v) {
                    String::new()
                } else {
                    v.to_string()
                };
                if !v2.is_empty() && archadded.insert(v2.clone()) {
                    archvalues.push(v2);
                }
            } else if f == "description" {
                // computed — skip
            } else {
                field_transfer(pkg, &mut fields, k, FromType::Pkg);
            }
        }
    }

    // Scan fields of the changelog entry.
    for k in changelog.keys() {
        let f = k.to_lowercase();
        let v = changelog.value(k);
        if f == "source" {
            set_source_name(&mut source_name, v);
        } else if f == "maintainer" {
            fields.set("Changed-By", v);
        } else {
            field_transfer(&changelog, &mut fields, k, FromType::Changelog);
        }
    }

    if let Some(cd) = &opts.changesdescription {
        let text = match fs::read_to_string(cd) {
            Ok(t) => {
                note_read_ok();
                t
            }
            Err(e) => {
                sigmaos_dpkg_shlibs::set_errno(&e);
                syserr(&format!("cannot read {cd}"));
            }
        };
        fields.set("Changes", &format!("\n{text}"));
    }

    // Packages with files but no control stanza.
    for (p, files) in &pkg2file {
        if control.get_pkg_by_name(p).is_none() {
            // `next if all { $file->{attrs}->{automatic} eq 'yes' }
            //  @{$pkg2file{$p}}` — short-circuits at the first file
            //  whose automatic attr is not 'yes'; an absent attr is
            //  undef and triggers a perl uninitialized warning.
            let mut all_auto = true;
            for fn_ in files {
                let auto = dist.get_file(fn_).and_then(|f| f.attrs.get("automatic"));
                match auto {
                    Some(v) if v == "yes" => {}
                    Some(_) => {
                        all_auto = false;
                        break;
                    }
                    None => {
                        sigmaos_dpkg_shlibs::perl_warn(
                            "Use of uninitialized value in string eq",
                            &opts.prog0,
                            456,
                        );
                        all_auto = false;
                        break;
                    }
                }
            }
            if all_auto {
                continue;
            }
            warning(&format!(
                "package {p} listed in files list but not in control info"
            ));
            continue;
        }
        for fn_ in files {
            let file = dist.get_file(fn_);
            let file_sec = file.map(|f| f.section.clone()).unwrap_or_default();
            let file_pri = file.map(|f| f.priority.clone()).unwrap_or_default();
            let sec = file2ctrlsec
                .get(fn_)
                .cloned()
                .or_else(|| sourcedefault.get("section").cloned())
                .unwrap_or_else(|| "-".into());
            if sec == "-" {
                warning(&format!(
                    "missing Section for binary package {p}; using '-'"
                ));
            }
            if sec != file_sec {
                error(&format!(
                    "package {p} has section {sec} in control file but {file_sec} in files list"
                ));
            }
            let pri = file2ctrlpri
                .get(fn_)
                .cloned()
                .or_else(|| sourcedefault.get("priority").cloned())
                .unwrap_or_else(|| "-".into());
            if pri == "-" {
                warning(&format!(
                    "missing Priority for binary package {p}; using '-'"
                ));
            }
            if pri != file_pri {
                error(&format!(
                    "package {p} has priority {pri} in control file but {file_pri} in files list"
                ));
            }
        }
    }

    info_msg(&origsrcmsg);

    fields.set("Format", substvars.get("Format").unwrap_or("1.8"));

    if fields.value("Date").is_empty() {
        fields.set("Date", &local_datetime());
    }

    // Binary: sorted package names, wrapped at 980 chars.
    let bin_names: Vec<&str> = pkg2file.keys().map(|s| s.as_str()).collect();
    let binary_val = bin_names.join(" ");
    let binary_val = if binary_val.len() > 980 {
        // s/(.{0,980}) /$1\n/g — greedy chunks up to 980 ending at a
        // space; the space is replaced by newline.
        let mut out = String::new();
        let mut rest = binary_val.as_str();
        while rest.len() > 980 {
            // find last space within first 981 chars (.{0,980} then ' ')
            let window = &rest[..=980.min(rest.len() - 1)];
            let cut = window.rfind(' ').map(|i| i + 1).unwrap_or(980);
            out.push_str(&rest[..cut - 1]);
            out.push('\n');
            rest = &rest[cut..];
        }
        out.push_str(rest);
        out
    } else {
        binary_val
    };
    fields.set("Binary", &binary_val);

    fields.set("Architecture", &archvalues.join(" "));

    fields.set("Built-For-Profiles", &profiles.join(" "));

    let mut desc_val = String::from("\n");
    let mut sorted_desc = descriptions.clone();
    sorted_desc.sort();
    desc_val.push_str(&sorted_desc.join("\n"));
    fields.set("Description", &desc_val);

    // Files: md5 size section priority filename.
    let mut files_val = String::new();
    for fn_ in checksums.get_files() {
        let file = dist.get_file(fn_);
        let (sec, pri) = file
            .map(|f| (f.section.clone(), f.priority.clone()))
            .unwrap_or_default();
        let md5 = checksums.get_checksum(fn_, "md5").unwrap_or("");
        let size = checksums.get_size(fn_).unwrap_or(0);
        files_val.push_str(&format!("\n{md5} {size} {sec} {pri} {fn_}"));
    }
    fields.set("Files", &files_val);
    checksums.export_to_control(&mut fields);
    // redundant with the Files field
    fields.remove("Checksums-Md5");

    // Source (+ " (version)" when it differs from source:Version).
    let mut src_out = if source_name.is_empty() {
        // get_source_name() falls back to changelog Source already;
        // empty only when neither provided one.
        changelog_source.clone()
    } else {
        source_name.clone()
    };
    let src_version = substvars.get("source:Version").unwrap_or("");
    if fields.value("Version") != src_version {
        src_out.push_str(&format!(" ({src_version})"));
    }
    fields.set("Source", &src_out);

    if let Some(m) = &opts.forcemaint {
        fields.set("Maintainer", m);
    }
    if let Some(m) = &opts.forcechangedby {
        fields.set("Changed-By", m);
    }

    // Critical field checks.
    for f in ["Version", "Distribution", "Maintainer", "Changes"] {
        if !fields.contains(f) {
            error(&format!(
                "missing information for critical output field {f}"
            ));
        }
    }
    // Urgency is the only non-critical warned field.
    if !fields.contains("Urgency") {
        warning("missing information for output field Urgency");
    }

    for (k, v) in &opts.overrides {
        fields.set(k, v);
    }
    for k in &opts.removes {
        fields.remove(k);
    }

    let text = render_changes(&fields);
    write_output(opts, &text);
    0
}

/// `m/\.orig(-.+)?\.tar\.(?:gz|bz2|lzma|xz)$/` — orig tarball check.
fn is_orig_tarball(name: &str) -> bool {
    let Some(stem) = strip_comp_ext(name) else {
        return false;
    };
    let Some(pre) = stem.strip_suffix(".tar") else {
        return false;
    };
    if pre.ends_with(".orig") {
        return true;
    }
    // `.orig-<one-or-more-chars>` immediately before `.tar`.
    pre.rfind(".orig-")
        .is_some_and(|i| i + ".orig-".len() < pre.len())
}

/// `substvars->load($file)` — `key=value` / `key?=value` lines.
fn substvars_load(sv: &mut Substvars, path: &str) {
    let text = match fs::read_to_string(path) {
        Ok(t) => {
            note_read_ok();
            t
        }
        Err(e) => {
            sigmaos_dpkg_shlibs::set_errno(&e);
            syserr(&format!("cannot read {path}"));
        }
    };
    for (i, line) in text.lines().enumerate() {
        let lineno = i + 1;
        let t = line.strip_suffix('\n').unwrap_or(line);
        if t.trim_start().starts_with('#') || !t.chars().any(|c| !c.is_whitespace()) {
            continue;
        }
        // ^(\w[-:0-9A-Za-z]*)(\?)?\=(.*)$
        let bytes = t.as_bytes();
        let mut j = 0;
        if j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
            j += 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || bytes[j] == b'-'
                    || bytes[j] == b':'
                    || bytes[j] == b'_')
            {
                j += 1;
            }
        } else {
            error(&format!(
                "bad line in substvars file {path} at line {lineno}"
            ));
        }
        let key = &t[..j];
        let mut rest = &t[j..];
        if let Some(r) = rest.strip_prefix('?') {
            rest = r;
        }
        let Some(value) = rest.strip_prefix('=') else {
            error(&format!(
                "bad line in substvars file {path} at line {lineno}"
            ));
        };
        sv.set(key, value);
    }
}

/// `info()` — green report to info_fh (stdout, or stderr when the
/// .changes document itself goes to stdout).
fn info_msg(msg: &str) {
    if !sigmaos_dpkg_shlibs::quiet_warnings() {
        sigmaos_dpkg_shlibs::info(msg);
    }
}

/// `POSIX::strftime('%a, %d %b %Y %T %z', localtime)` in C locale.
fn local_datetime() -> String {
    let now = chrono::Local::now();
    now.format("%a, %d %b %Y %H:%M:%S %z").to_string()
}

/// `Dpkg::Control::output` for CTRL_FILE_CHANGES: canonical field
/// order for known fields, alphabetical for the rest; whitespace-only
/// values dropped; multiline values get ` .`/space-prefixed lines.
const CHANGES_ORDER: &[&str] = &[
    "Format",
    "Date",
    "Source",
    "Binary",
    "Binary-Only",
    "Built-For-Profiles",
    "Architecture",
    "Version",
    "Distribution",
    "Urgency",
    "Maintainer",
    "Changed-By",
    "Description",
    "Closes",
    "Changes",
    "Checksums-Md5",
    "Checksums-Sha1",
    "Checksums-Sha256",
    "Files",
];

pub fn render_changes(fields: &Fields) -> String {
    let mut keys: Vec<&str> = fields.items.iter().map(|(k, _)| k.as_str()).collect();
    keys.sort_by(|a, b| {
        let ia = CHANGES_ORDER.iter().position(|k| k.eq_ignore_ascii_case(a));
        let ib = CHANGES_ORDER.iter().position(|k| k.eq_ignore_ascii_case(b));
        match (ia, ib) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.to_lowercase().cmp(&b.to_lowercase()),
        }
    });
    let mut out = String::new();
    for k in keys {
        let Some((_, value)) = fields.items.iter().find(|(kk, _)| kk == k) else {
            continue;
        };
        // drop_empty: whitespace-only fields skipped; trailing blank
        // lines are dropped by the control writer.
        let value = value.trim_end();
        if !value.chars().any(|c| !c.is_whitespace()) {
            continue;
        }
        let mut parts = value.split('\n');
        let first = parts.next().unwrap_or("");
        let mut kv = format!("{k}:");
        if !first.is_empty() {
            kv.push(' ');
            kv.push_str(first);
        }
        kv.push('\n');
        for line in parts {
            // Trailing whitespace stripped before the empty/dot check.
            let line = line.trim_end();
            if line.is_empty() || line.chars().all(|c| c == '.') {
                kv.push_str(" .");
                kv.push_str(line);
                kv.push('\n');
            } else {
                kv.push(' ');
                kv.push_str(line);
                kv.push('\n');
            }
        }
        out.push_str(&kv);
    }
    out
}

fn write_output(opts: &GenChangesOpts, text: &str) {
    match opts.outputfile.as_deref() {
        None | Some("-") => print!("{text}"),
        Some(path) => {
            debug(1, &format!("writing {path}"));
            if let Err(e) = fs::write(path, text) {
                sigmaos_dpkg_shlibs::set_errno(&e);
                syserr(&format!("cannot write {path}"));
            }
        }
    }
}

// ---------- legacy helpers kept for API/tests ----------

#[derive(Debug)]
pub struct ChangesInput {
    pub source_dir: PathBuf,
    pub changelog: PathBuf,
    pub control: PathBuf,
    pub distribution: String,
    pub date: String,
    pub arch_all: String,
    pub binary: Vec<PathBuf>,
    pub build_type: BuildType,
    pub include_source: bool,
    pub files_list: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BuildType {
    #[default]
    Full,
    Source,
    Binary,
    Any,
    All,
}

impl BuildType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Source => "source",
            Self::Binary => "binary",
            Self::Any => "any",
            Self::All => "all",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "full" => Some(Self::Full),
            "source" => Some(Self::Source),
            "binary" => Some(Self::Binary),
            "any" => Some(Self::Any),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

impl Default for ChangesInput {
    fn default() -> Self {
        Self {
            source_dir: PathBuf::from("."),
            changelog: PathBuf::from("debian/changelog"),
            control: PathBuf::from("debian/control"),
            distribution: String::new(),
            date: String::new(),
            arch_all: String::new(),
            binary: Vec::new(),
            build_type: BuildType::Full,
            include_source: false,
            files_list: PathBuf::from("debian/files"),
        }
    }
}

// ---------- .deb inspection (kept for tests/tools) ----------

use flate2::read::GzDecoder;
use xz2::read::XzDecoder;

struct ArMember<'a> {
    name: String,
    data: &'a [u8],
}

fn ar_members(data: &[u8]) -> Result<Vec<ArMember<'_>>, String> {
    if data.len() < 8 || &data[..8] != b"!<arch>\n" {
        return Err("not an ar archive".into());
    }
    let mut out = Vec::new();
    let mut off = 8usize;
    while off + 60 <= data.len() {
        let hdr = &data[off..off + 60];
        let name_raw = std::str::from_utf8(&hdr[0..16])
            .map_err(|_| "ar: bad name".to_string())?
            .trim()
            .to_string();
        let size: usize = std::str::from_utf8(&hdr[48..58])
            .map_err(|_| "ar: bad size".to_string())?
            .trim()
            .parse()
            .map_err(|_| "ar: bad size".to_string())?;
        let body_start = off + 60;
        if body_start + size > data.len() {
            return Err("ar: truncated member".into());
        }
        let name = if name_raw == "//" || name_raw == "/" || name_raw.starts_with('/') {
            String::new()
        } else {
            name_raw.trim_end_matches('/').to_string()
        };
        out.push(ArMember {
            name,
            data: &data[body_start..body_start + size],
        });
        off = body_start + size + (size & 1);
    }
    Ok(out)
}

fn tar_files(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 512 <= data.len() {
        let hdr = &data[off..off + 512];
        if hdr.iter().all(|b| *b == 0) {
            break;
        }
        let name = cstr(&hdr[0..100]);
        let size = parse_octal(&hdr[124..136])? as usize;
        let typeflag = hdr[156];
        let prefix = cstr(&hdr[345..500]);
        let full = if prefix.is_empty() {
            name
        } else {
            format!("{}/{}", prefix, name)
        };
        let body_start = off + 512;
        let body_end = body_start + size;
        if body_end > data.len() {
            return Err("tar: truncated file".into());
        }
        if typeflag == b'0' || typeflag == 0 || typeflag == b'\0' {
            out.push((full, data[body_start..body_end].to_vec()));
        }
        off = body_start + size + ((512 - (size % 512)) % 512);
    }
    Ok(out)
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).to_string()
}

fn parse_octal(b: &[u8]) -> Result<u64, String> {
    let s = cstr(b).trim().to_string();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s.trim_start_matches('0').max("0"), 8)
        .or_else(|_| u64::from_str_radix(&s, 8))
        .map_err(|_| "tar: bad octal".to_string())
}

fn decompress(name: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match name {
        n if n.ends_with(".gz") => {
            GzDecoder::new(data)
                .read_to_end(&mut out)
                .map_err(|e| format!("gzip: {}", e))?;
        }
        n if n.ends_with(".zst") => {
            out = zstd::stream::decode_all(data).map_err(|e| format!("zstd: {}", e))?;
        }
        n if n.ends_with(".xz") => {
            XzDecoder::new(data)
                .read_to_end(&mut out)
                .map_err(|e| format!("xz: {}", e))?;
        }
        _ => out = data.to_vec(),
    }
    Ok(out)
}

/// deb822 first-stanza parser kept for `inspect_deb`/`parse_changelog_head`.
fn parse_deb822(text: &str) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut last: Option<usize> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(i) = last {
                fields[i].1.push('\n');
                let cont = line
                    .strip_prefix(' ')
                    .or_else(|| line.strip_prefix('\t'))
                    .unwrap_or(line);
                fields[i].1.push_str(cont);
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            fields.push((k.trim().to_string(), v.trim().to_string()));
            last = Some(fields.len() - 1);
        }
    }
    fields
}

fn get<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

#[derive(Debug, Clone, Default)]
pub struct DebInfo {
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub section: String,
    pub priority: String,
    pub installed_size: u64,
    pub depends: String,
    pub description: String,
}

/// Extract control metadata from a `.deb` file.
pub fn inspect_deb(path: &Path) -> Result<DebInfo, String> {
    let data = fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let members = ar_members(&data)?;
    let control = members
        .iter()
        .find(|m| m.name.starts_with("control.tar"))
        .ok_or("no control.tar member")?;
    let tar = decompress(&control.name, control.data)?;
    let files = tar_files(&tar)?;
    let control_file = files
        .iter()
        .find(|(n, _)| n == "control" || n.ends_with("/control"))
        .map(|(_, d)| d.clone())
        .ok_or("control.tar has no ./control")?;
    let text = String::from_utf8_lossy(&control_file);
    let fields = parse_deb822(&text);
    let description = get(&fields, "Description").unwrap_or("").to_string();
    Ok(DebInfo {
        package: get(&fields, "Package").unwrap_or("").to_string(),
        version: get(&fields, "Version").unwrap_or("").to_string(),
        architecture: get(&fields, "Architecture").unwrap_or("").to_string(),
        section: get(&fields, "Section").unwrap_or("").to_string(),
        priority: get(&fields, "Priority").unwrap_or("").to_string(),
        installed_size: get(&fields, "Installed-Size")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        depends: get(&fields, "Depends").unwrap_or("").to_string(),
        description,
    })
}

#[derive(Debug, Clone, Default)]
pub struct ChangelogHead {
    pub package: String,
    pub version: String,
    pub distribution: String,
    pub urgency: String,
    pub maintainer: String,
    pub date: String,
    pub changes: Vec<String>,
    pub entry_lines: Vec<String>,
}

/// Parse just the first entry of debian/changelog.
pub fn parse_changelog_head(text: &str) -> Result<ChangelogHead, String> {
    let mut lines = text.lines();
    let header = loop {
        match lines.next() {
            Some(l) if l.trim().is_empty() || l.starts_with('#') => continue,
            Some(l) => break l.trim().to_string(),
            None => return Err("empty changelog".into()),
        }
    };
    let open = header.find('(').ok_or("bad changelog header")?;
    let close = header[open..].find(')').ok_or("bad changelog header")? + open;
    let package = header[..open].trim().to_string();
    let version = header[open + 1..close].trim().to_string();
    let rest = header[close + 1..].trim();
    let (dist, fields) = match rest.split_once(';') {
        Some((d, f)) => (d.trim().to_string(), f),
        None => (rest.to_string(), ""),
    };
    let mut urgency = String::new();
    for kv in fields.split(';') {
        if let Some((k, v)) = kv.split_once('=') {
            if k.trim() == "urgency" {
                urgency = v.trim().to_string();
            }
        }
    }
    let mut maintainer = String::new();
    let mut date = String::new();
    let mut changes = Vec::new();
    let mut entry_lines = vec![header.clone()];
    for line in lines {
        let t = line.trim_end();
        if !t.starts_with(' ')
            && !t.starts_with('\t')
            && !t.trim().is_empty()
            && t.contains('(')
            && !t.starts_with('*')
            && !t.trim_start().starts_with("-- ")
        {
            break;
        }
        entry_lines.push(t.to_string());
        if let Some(rest) = t.trim_start().strip_prefix("-- ") {
            let parts: Vec<&str> = rest.splitn(2, "  ").collect();
            maintainer = parts.first().unwrap_or(&"").trim().to_string();
            date = parts.get(1).unwrap_or(&"").trim().to_string();
            continue;
        }
        if let Some(b) = t.trim_start().strip_prefix("* ") {
            changes.push(b.trim().to_string());
        }
    }
    Ok(ChangelogHead {
        package,
        version,
        distribution: dist,
        urgency,
        maintainer,
        date,
        changes,
        entry_lines,
    })
}

/// `changes_filename` helper kept for API compat.
pub fn changes_filename(input: &ChangesInput) -> Result<String, String> {
    let head =
        parse_changelog_head(&fs::read_to_string(&input.changelog).map_err(|e| e.to_string())?)?;
    Ok(format!(
        "{}_{}_{}.changes",
        head.package, head.version, input.arch_all
    ))
}

/// Parse key headers from a .changes file (round-trip check helper).
pub fn changes_headers(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(": ") {
            if !k.starts_with(' ') {
                m.insert(k.to_string(), v.to_string());
            }
        }
        if line.starts_with("Checksums-Sha256:") || line.starts_with("Changes:") {
            break;
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrange_changelog_act_parse_assert_head() {
        let t = "hello (1.0-1) unstable; urgency=medium\n\n  * initial release\n\n -- Jane <j@x>  Mon, 01 Jan 2024 00:00:00 +0000\n";
        let h = parse_changelog_head(t).unwrap();
        assert_eq!(h.package, "hello");
        assert_eq!(h.version, "1.0-1");
        assert_eq!(h.distribution, "unstable");
        assert_eq!(h.urgency, "medium");
        assert_eq!(h.maintainer, "Jane <j@x>");
        assert_eq!(h.changes, vec!["initial release"]);
    }

    #[test]
    fn arrange_distfiles_act_parse_assert_fields() {
        let mut d = DistFiles::default();
        d.parse("foo_1.0-1_amd64.deb utils optional\n").unwrap();
        let f = d.get_file("foo_1.0-1_amd64.deb").unwrap();
        assert_eq!(f.package.as_deref(), Some("foo"));
        assert_eq!(f.version.as_deref(), Some("1.0-1"));
        assert_eq!(f.arch.as_deref(), Some("amd64"));
        assert_eq!(f.package_type.as_deref(), Some("deb"));
        assert_eq!(f.section, "utils");
    }

    #[test]
    fn arrange_render_act_order_assert_canonical() {
        let mut f = Fields::default();
        f.set("Version", "1.0-1");
        f.set("Format", "1.8");
        f.set("Files", "\nabc 1 utils optional x.deb");
        let out = render_changes(&f);
        let fi = out.find("Format:").unwrap();
        let vi = out.find("Version:").unwrap();
        let li = out.find("Files:").unwrap();
        assert!(fi < vi && vi < li);
    }

    #[test]
    fn arrange_fields_act_capitalize_assert() {
        assert_eq!(capitalize_field("checksums-sha256"), "Checksums-Sha256");
        assert_eq!(capitalize_field("X-custom-field"), "X-Custom-Field");
        assert_eq!(capitalize_field("md5sum"), "Md5sum");
    }

    #[test]
    fn arrange_transfer_act_xfield_assert() {
        let mut from = Fields::default();
        from.set("XC-Custom-Note", "hello");
        from.set("XS-Other", "nope");
        let mut to = Fields::default();
        assert_eq!(
            field_transfer(&from, &mut to, "XC-Custom-Note", FromType::Src),
            Some("Custom-Note".to_string())
        );
        assert_eq!(
            field_transfer(&from, &mut to, "XS-Other", FromType::Src),
            None
        );
        assert_eq!(to.value("Custom-Note"), "hello");
    }

    #[test]
    fn arrange_checksums_act_roundtrip_assert() {
        let dir = std::env::temp_dir().join(format!("gcs-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.deb");
        fs::write(&f, b"data").unwrap();
        let mut c = Checksums::default();
        c.add_from_file(f.to_str().unwrap(), "a.deb");
        assert_eq!(c.get_files(), &["a.deb".to_string()]);
        assert_eq!(c.get_size("a.deb"), Some(4));
        assert!(c.get_checksum("a.deb", "md5").is_some());
        let _ = fs::remove_dir_all(&dir);
    }
}
