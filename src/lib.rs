#![forbid(unsafe_code)]
//! SigmaOS-dpkg-genchanges: `dpkg-genchanges`-compatible `.changes`
//! file generator. Scans `.deb` files, extracts control metadata,
//! computes checksums, and emits a Debian `.changes` deb822 document.

use flate2::read::GzDecoder;
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

// ---------- ar archive ----------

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
        // Extended name table `//` and symbol table `/` skipped.
        let name = if name_raw == "//" || name_raw == "/" || name_raw.starts_with('/') {
            String::new()
        } else {
            name_raw.trim_end_matches('/').to_string()
        };
        out.push(ArMember {
            name,
            data: &data[body_start..body_start + size],
        });
        off = body_start + size + (size & 1); // members 2-byte aligned
    }
    Ok(out)
}

// ---------- tar (ustar subset) ----------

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

// ---------- decompression ----------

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
            xz2::read::XzDecoder::new(data)
                .read_to_end(&mut out)
                .map_err(|e| format!("xz: {}", e))?;
        }
        _ => out = data.to_vec(),
    }
    Ok(out)
}

// ---------- deb822 ----------

fn parse_deb822(text: &str) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut last: Option<usize> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            break; // first stanza only
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(i) = last {
                fields[i].1.push('\n');
                // strip exactly one leading whitespace — the deb822
                // continuation marker — preserving any deeper
                // indentation (matters for Description extended text)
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

// ---------- .deb inspection ----------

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

// ---------- changelog (first entry) ----------

#[derive(Debug, Clone, Default)]
pub struct ChangelogHead {
    pub package: String,
    pub version: String,
    pub distribution: String,
    pub urgency: String,
    pub maintainer: String,
    pub date: String,
    pub changes: Vec<String>,
    /// Raw lines of the first changelog entry (header through trailer),
    /// for the `Changes:` field of a `.changes` file.
    pub entry_lines: Vec<String>,
}

/// Parse just the first entry of debian/changelog.
pub fn parse_changelog_head(text: &str) -> Result<ChangelogHead, String> {
    let mut lines = text.lines();
    // Skip comments/blanks.
    let header = loop {
        match lines.next() {
            Some(l) if l.trim().is_empty() || l.starts_with('#') => continue,
            Some(l) => break l.trim().to_string(),
            None => return Err("empty changelog".into()),
        }
    };
    // pkg (version) dist; urgency=x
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
    // Trailer line ` -- Name <email>  Date` and `* ` bullets.
    let mut maintainer = String::new();
    let mut date = String::new();
    let mut changes = Vec::new();
    let mut entry_lines = vec![header.clone()];
    for line in lines {
        let t = line.trim_end();
        // Stop at next entry header (non-indented `pkg (`) — checked
        // before recording so the boundary line stays out of the entry.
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

// ---------- .changes generation ----------

/// dpkg-genchanges `--build` type (deb-changes(5) / dpkg-genchanges(1)).
/// Controls which binary packages are included; `include_source`
/// separately controls whether source artifacts (.dsc/.orig.tar.*/
/// -debian.tar.*) are checksummed into the upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BuildType {
    /// Source + all binary packages (dpkg-buildpackage default).
    #[default]
    Full,
    /// Source artifacts only (-S).
    Source,
    /// All binary packages, no source (-b).
    Binary,
    /// Architecture-specific binaries only (-B).
    Any,
    /// Architecture-independent binaries only (-A).
    All,
}

impl BuildType {
    /// debs eligible under this build type.
    fn wants_deb(self, arch: &str) -> bool {
        match self {
            Self::Full | Self::Binary => true,
            Self::Source => false,
            Self::Any => arch != "all",
            Self::All => arch == "all",
        }
    }
    /// Whether source artifacts belong in this .changes.
    fn wants_source(self) -> bool {
        matches!(self, Self::Full | Self::Source)
    }
    /// dpkg-genchanges CLI spelling.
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

#[derive(Debug)]
pub struct ChangesInput {
    pub source_dir: PathBuf, // dir scanned for .deb/.dsc/.tar.* (-u dir)
    pub changelog: PathBuf,  // debian/changelog (-l)
    pub control: PathBuf,    // debian/control (-c); source stanza gives
    // Section/Priority for source-file entries
    pub distribution: String,  // overrides changelog dist if non-empty
    pub date: String,          // RFC 2822 date; empty = changelog's
    pub arch_all: String,      // reserved
    pub binary: Vec<PathBuf>,  // explicit .deb paths; empty = scan dir
    pub build_type: BuildType, // --build filter
    pub include_source: bool,  // -g/-G style: add source artifacts
    /// debian/files (-f): authoritative upload list `name section priority`.
    pub files_list: PathBuf,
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

fn md5_hex(data: &[u8]) -> String {
    let mut h = Md5::new();
    h.update(data);
    hex(&h.finalize())
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

fn sha1_hex(data: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(data);
    hex(&h.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// One file listed in a .changes Files:/Checksums-* field.
struct UploadFile {
    file: String,
    size: u64,
    md5: String,
    sha1: String,
    sha256: String,
    section: String,
    priority: String,
}

fn checksums_of(path: &Path) -> Result<(u64, String, String, String), String> {
    let data = fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    Ok((
        data.len() as u64,
        md5_hex(&data),
        sha1_hex(&data),
        sha256_hex(&data),
    ))
}

/// Debian source artifacts belonging in a .changes upload:
/// `<src>_<ver>.dsc`, `<src>_<ver>.orig.tar.*`, `<src>_<ver>-debian.tar.*`.
fn is_source_artifact(name: &str, pkg: &str) -> bool {
    name.starts_with(&format!("{}_", pkg))
        && (name.ends_with(".dsc") || name.contains(".orig.tar.") || name.contains("-debian.tar."))
}

/// One line of debian/files: `<name> <section> <priority>`.
#[derive(Debug)]
struct FilesEntry {
    name: String,
    section: String,
    priority: String,
}

/// Parse debian/files — the authoritative upload list written by
/// dh_builddeb/dpkg-genbuildinfo (`-f` overrides the path).
fn read_files_list(path: &Path) -> Vec<FilesEntry> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let name = it.next()?.to_string();
            let section = it.next().unwrap_or("").to_string();
            let priority = it.next().unwrap_or("").to_string();
            Some(FilesEntry {
                name,
                section,
                priority,
            })
        })
        .collect()
}

/// Section/Priority for auto-added source files: the source stanza of
/// debian/control (deb-changes(5) Files: requires them per file).
fn control_source_sec_prio(control: &Path) -> (String, String) {
    fs::read_to_string(control)
        .ok()
        .map(|t| {
            // First stanza of a deb822 control file is the source stanza.
            let first = t.split("\n\n").next().unwrap_or("");
            parse_deb822(first)
        })
        .map(|st| {
            (
                get(&st, "Section").unwrap_or("misc").to_string(),
                get(&st, "Priority").unwrap_or("optional").to_string(),
            )
        })
        .unwrap_or_else(|| ("misc".to_string(), "optional".to_string()))
}

/// Scan -u dir for this package's source artifacts. When a `.dsc` is
/// present its `Files:` field is authoritative (it lists exactly the
/// upstream/debian tarballs); otherwise fall back to name patterns —
/// native packages ship `<pkg>_<ver>.tar.<ext>` with no .orig/.debian
/// infix.
fn scan_source_artifacts(dir: &Path, pkg: &str) -> Vec<(String, PathBuf)> {
    // Prefer the .dsc's own file list.
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            let is_dsc = p
                .file_name()
                .map(|n| {
                    let n = n.to_string_lossy();
                    n.starts_with(&format!("{}_", pkg)) && n.ends_with(".dsc")
                })
                .unwrap_or(false);
            if !is_dsc || !p.is_file() {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&p) {
                // Files: multiline field — last token of each line is the
                // filename (md5 size filename).
                let mut names = Vec::new();
                let mut in_files = false;
                for line in text.lines() {
                    if line.starts_with("Files:") {
                        in_files = true;
                        continue;
                    }
                    if in_files {
                        if line.starts_with(' ') || line.starts_with('\t') {
                            if let Some(n) = line.split_whitespace().last() {
                                names.push(n.to_string());
                            }
                        } else {
                            break;
                        }
                    }
                }
                if !names.is_empty() {
                    let dsc_name = p
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let mut out: Vec<(String, PathBuf)> = names
                        .iter()
                        .map(|n| (n.clone(), dir.join(n)))
                        .chain(std::iter::once((dsc_name, p.clone())))
                        .filter(|(_, p)| p.is_file())
                        .collect();
                    out.sort();
                    out.dedup_by(|a, b| a.0 == b.0);
                    return out;
                }
            }
        }
    }
    // Fallback: name-pattern scan.
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .filter(|p| {
                    p.file_name()
                        .map(|n| {
                            let n = n.to_string_lossy();
                            n.starts_with(&format!("{}_", pkg))
                                && (n.ends_with(".dsc")
                                    || n.contains(".orig.tar.")
                                    || n.contains("-debian.tar.")
                                    || n.contains(".tar."))
                        })
                        .unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v.into_iter()
        .map(|p| {
            let n = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            (n, p)
        })
        .collect()
}

/// Build an UploadFile for `path`, displayed under `display` name with
/// the given section/priority.
fn upload_file(
    path: &Path,
    display: &str,
    section: &str,
    priority: &str,
) -> Result<UploadFile, String> {
    let (size, md5, sha1, sha256) = checksums_of(path)?;
    Ok(UploadFile {
        file: display.to_string(),
        size,
        md5,
        sha1,
        sha256,
        section: section.to_string(),
        priority: priority.to_string(),
    })
}

/// Generate the `.changes` document text.
pub fn genchanges(input: &ChangesInput) -> Result<String, String> {
    // Parse changelog first — source artifact names need the package name.
    let cl_text = fs::read_to_string(&input.changelog)
        .map_err(|e| format!("{}: {}", input.changelog.display(), e))?;
    let head = parse_changelog_head(&cl_text)?;

    // ---- collect the upload set ----
    // debian/files (-f) is the authoritative list when present
    // (dh_builddeb/dpkg-genbuildinfo write it); otherwise scan -u dir.
    let want_src = input.build_type.wants_source() || input.include_source;
    let want_bin = input.build_type != BuildType::Source;

    struct Bin {
        path: PathBuf,
        info: DebInfo,
        list_sec: String,
        list_prio: String,
    }
    let mut bins: Vec<Bin> = Vec::new();
    let mut files: Vec<UploadFile> = Vec::new();
    let mut src_count = 0usize;

    let listed = read_files_list(&input.files_list);
    if !listed.is_empty() {
        let mut listed_names = std::collections::BTreeSet::new();
        for e in &listed {
            listed_names.insert(e.name.clone());
            let p = input.source_dir.join(&e.name);
            if e.name.ends_with(".deb") {
                if !want_bin {
                    continue;
                }
                let info = inspect_deb(&p)
                    .map_err(|err| format!("cannot fstat file {}: {}", p.display(), err))?;
                if !input.build_type.wants_deb(&info.architecture) {
                    continue;
                }
                if !head.version.is_empty() && info.version != head.version {
                    return Err(format!(
                        "{}: version {} != changelog {}",
                        e.name, info.version, head.version
                    ));
                }
                bins.push(Bin {
                    path: p,
                    info,
                    list_sec: e.section.clone(),
                    list_prio: e.priority.clone(),
                });
            } else {
                let is_src = is_source_artifact(&e.name, &head.package);
                if is_src && !want_src {
                    continue;
                }
                if e.name.ends_with(".buildinfo") && !want_bin {
                    continue;
                }
                if is_src {
                    src_count += 1;
                }
                files.push(upload_file(&p, &e.name, &e.section, &e.priority)?);
            }
        }
        // Source artifacts never appear in debian/files — genchanges adds
        // them itself on source-carrying builds.
        if want_src {
            let (sec, prio) = control_source_sec_prio(&input.control);
            for (n, p) in scan_source_artifacts(&input.source_dir, &head.package) {
                if listed_names.contains(&n) {
                    continue;
                }
                files.push(upload_file(&p, &n, &sec, &prio)?);
                src_count += 1;
            }
        }
    } else {
        // No debian/files — scan -u dir for .deb + source artifacts.
        let deb_paths: Vec<PathBuf> = if input.binary.is_empty() {
            let mut v: Vec<PathBuf> = fs::read_dir(&input.source_dir)
                .map_err(|e| format!("{}: {}", input.source_dir.display(), e))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().map(|x| x == "deb").unwrap_or(false))
                .collect();
            v.sort();
            v
        } else {
            input.binary.clone()
        };
        for p in &deb_paths {
            let info = inspect_deb(p)?;
            if input.build_type.wants_deb(&info.architecture) {
                bins.push(Bin {
                    path: p.clone(),
                    info,
                    list_sec: String::new(),
                    list_prio: String::new(),
                });
            }
        }
        for b in &bins {
            if !head.version.is_empty() && b.info.version != head.version {
                return Err(format!(
                    "{}: version {} != changelog {}",
                    b.path.display(),
                    b.info.version,
                    head.version
                ));
            }
        }
        if want_src {
            let (sec, prio) = control_source_sec_prio(&input.control);
            for (n, p) in scan_source_artifacts(&input.source_dir, &head.package) {
                files.push(upload_file(&p, &n, &sec, &prio)?);
                src_count += 1;
            }
        }
    }

    // .deb entries become UploadFiles — files-list section/priority wins,
    // then the deb's own control fields.
    for b in &bins {
        let section = if !b.list_sec.is_empty() {
            b.list_sec.clone()
        } else if b.info.section.is_empty() {
            "unknown".into()
        } else {
            b.info.section.clone()
        };
        let priority = if !b.list_prio.is_empty() {
            b.list_prio.clone()
        } else if b.info.priority.is_empty() {
            "optional".into()
        } else {
            b.info.priority.clone()
        };
        let n = b
            .path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        files.push(upload_file(&b.path, &n, &section, &priority)?);
    }
    files.sort_by(|a, b| a.file.cmp(&b.file));

    if bins.is_empty() && files.is_empty() {
        return Err("no .deb files found".into());
    }
    let has_source = src_count > 0;
    let bin_names: Vec<&str> = bins.iter().map(|b| b.info.package.as_str()).collect();
    let mut arches: Vec<&str> = bins.iter().map(|b| b.info.architecture.as_str()).collect();
    arches.sort();
    arches.dedup();

    let dist = if input.distribution.is_empty() {
        head.distribution.clone()
    } else {
        input.distribution.clone()
    };
    let date = if input.date.is_empty() {
        head.date.clone()
    } else {
        input.date.clone()
    };

    let mut out = String::new();
    out.push_str("Format: 1.8\n");
    if !date.is_empty() {
        out.push_str(&format!("Date: {}\n", date));
    }
    out.push_str(&format!("Source: {}\n", head.package));
    // Binary and Description are omitted for source-only uploads
    // (deb-changes(5); dpkg >= 1.19.3).
    if !bins.is_empty() {
        out.push_str(&format!("Binary: {}\n", bin_names.join(" ")));
    }
    // Architecture: "source" first (real dpkg-genchanges ordering),
    // then unique deb arches.
    if has_source {
        arches.insert(0, "source");
    }
    if !arches.is_empty() {
        out.push_str(&format!("Architecture: {}\n", arches.join(" ")));
    }
    out.push_str(&format!("Version: {}\n", head.version));
    if !dist.is_empty() {
        out.push_str(&format!("Distribution: {}\n", dist));
    }
    if !head.urgency.is_empty() {
        out.push_str(&format!("Urgency: {}\n", head.urgency));
    }
    if !head.maintainer.is_empty() {
        out.push_str(&format!("Maintainer: {}\n", head.maintainer));
    }
    // Description: "name - summary" per binary (deb-changes(5)).
    if !bins.is_empty() {
        out.push_str("Description:\n");
        for b in &bins {
            let synopsis = b.info.description.lines().next().unwrap_or("");
            out.push_str(&format!(" {} - {}\n", b.info.package, synopsis));
        }
    }
    // Changes: the first changelog entry verbatim — multiline field,
    // blank lines become ".", every line indented one space (deb-changes(5))
    out.push_str("Changes:\n");
    for l in &head.entry_lines {
        if l.trim().is_empty() {
            out.push_str(" .\n");
        } else {
            out.push(' ');
            out.push_str(l.trim_end());
            out.push('\n');
        }
    }
    // Files: md5sum size section priority filename (required, all files).
    out.push_str("Files:\n");
    for f in &files {
        out.push_str(&format!(
            " {} {} {} {} {}\n",
            f.md5, f.size, f.section, f.priority, f.file
        ));
    }
    // Checksums-Sha1 / Checksums-Sha256: checksum size filename
    out.push_str("Checksums-Sha1:\n");
    for f in &files {
        out.push_str(&format!(" {} {} {}\n", f.sha1, f.size, f.file));
    }
    out.push_str("Checksums-Sha256:\n");
    for f in &files {
        out.push_str(&format!(" {} {} {}\n", f.sha256, f.size, f.file));
    }
    Ok(out)
}

/// Convenience for tests/callers that already have paths.
pub fn genchanges_simple(debs: &[PathBuf], changelog: &Path) -> Result<String, String> {
    genchanges(&ChangesInput {
        source_dir: PathBuf::new(),
        changelog: changelog.to_path_buf(),
        control: PathBuf::new(),
        binary: debs.to_vec(),
        ..ChangesInput::default()
    })
}

/// Compute the default .changes filename per dpkg-genchanges(1):
/// `<src>_<ver>_source.changes` for source-only, `_all.changes` for
/// arch-independent-only, `<src>_<ver>_<arch>.changes` otherwise.
pub fn changes_filename(input: &ChangesInput) -> Result<String, String> {
    let cl_text = fs::read_to_string(&input.changelog)
        .map_err(|e| format!("{}: {}", input.changelog.display(), e))?;
    let head = parse_changelog_head(&cl_text)?;
    let arch = match input.build_type {
        BuildType::Source => "source".to_string(),
        BuildType::All => "all".to_string(),
        _ => {
            // First non-"all" arch among eligible debs; "all" when the
            // upload is arch-independent only.
            let deb_paths: Vec<PathBuf> = if input.binary.is_empty() {
                let mut v: Vec<PathBuf> = fs::read_dir(&input.source_dir)
                    .map_err(|e| format!("{}: {}", input.source_dir.display(), e))?
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().map(|x| x == "deb").unwrap_or(false))
                    .collect();
                v.sort();
                v
            } else {
                input.binary.clone()
            };
            let mut arches: Vec<String> = deb_paths
                .iter()
                .filter_map(|p| inspect_deb(p).ok())
                .filter(|i| input.build_type.wants_deb(&i.architecture))
                .map(|i| i.architecture)
                .filter(|a| a != "all")
                .collect();
            arches.sort();
            arches.dedup();
            arches
                .into_iter()
                .next()
                .unwrap_or_else(|| "all".to_string())
        }
    };
    Ok(format!(
        "{}_{}_{}.changes",
        head.package, head.version, arch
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
    fn arrange_changes_act_gen_assert_headers() {
        // Build a real .deb using system dpkg-deb if available, else skip.
        let dir = std::env::temp_dir().join(format!("gc-{}", std::process::id()));
        let deb_dir = dir.join("pkg");
        let ctrl = deb_dir.join("DEBIAN");
        fs::create_dir_all(&ctrl).unwrap();
        fs::write(
            ctrl.join("control"),
            "Package: hello\nVersion: 1.0-1\nArchitecture: amd64\nSection: utils\nPriority: optional\nInstalled-Size: 10\nDepends: libc6 (>= 2.34)\nDescription: hello world\n A test package.\n More detail.\n",
        )
        .unwrap();
        fs::write(deb_dir.join("hello"), b"#!/bin/sh\necho hi\n").unwrap();
        let deb = dir.join("hello_1.0-1_amd64.deb");
        let st = std::process::Command::new("dpkg-deb")
            .arg("-b")
            .arg(&deb_dir)
            .arg(&deb)
            .status();
        if !matches!(st, Ok(s) if s.success()) {
            let _ = fs::remove_dir_all(&dir);
            return; // no dpkg-deb on host — skip gracefully
        }
        let cl = dir.join("changelog");
        fs::write(
            &cl,
            "hello (1.0-1) unstable; urgency=medium\n\n  * initial release\n\n -- Jane <j@x>  Mon, 01 Jan 2024 00:00:00 +0000\n",
        )
        .unwrap();
        let out = genchanges_simple(&[deb], &cl).unwrap();
        assert!(out.contains("Format: 1.8"));
        assert!(out.contains("Source: hello"));
        assert!(out.contains("Binary: hello"));
        assert!(out.contains("Version: 1.0-1"));
        assert!(out.contains("Urgency: medium"));
        assert!(out.contains("Checksums-Sha256:"));
        assert!(out.contains("hello_1.0-1_amd64.deb"));
        assert!(out.contains("Maintainer: Jane <j@x>"));
        let h = changes_headers(&out);
        assert_eq!(h.get("Source").map(String::as_str), Some("hello"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arrange_deb822_act_parse_assert_fields() {
        let f = parse_deb822("Package: x\nVersion: 1:2.0-1\nDepends: a,\n b\n");
        assert_eq!(get(&f, "Depends"), Some("a,\nb"));
        assert_eq!(get(&f, "Version"), Some("1:2.0-1"));
    }
}
