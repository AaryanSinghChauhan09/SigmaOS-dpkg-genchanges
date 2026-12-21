//! dpkg-genchanges — faithful port of the reference CLI.
//!
//! Option dispatch mirrors the perl `while (@ARGV)` regex chain
//! exactly: joined short options, `--build=`, `-D`/`-U`/`-V` field
//! forms, `-O[<filename>]`, `-?`/`--help`, `--version`.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

use sigmaos_dpkg_genchanges::{
    run, set_build_type, set_build_type_from_options, GenChangesOpts, SubstOp,
};

const PROGVERSION: &str = "1.22.6";

const USAGE: &str = r#"Usage: %s [<option>…]

Options:
  --build=<type>[,…]     specify the build <type>: full, source, binary,
                             any, all (default is 'full').
  -g                       source and arch-indep build.
  -G                       source and arch-specific build.
  -b                       binary-only, no source files.
  -B                       binary-only, only arch-specific files.
  -A                       binary-only, only arch-indep files.
  -S                       source-only, no binary files.
  -c<control-file>         get control info from this file.
  -l<changelog-file>       get per-version info from this file.
  -f<files-list-file>      get .deb files list from this file.
  -v<since-version>        include all changes later than version.
  -C<changes-description>  use change description from this file.
  -m<maintainer>           override control's maintainer value.
  -e<maintainer>           override changelog's maintainer value.
  -u<upload-files-dir>     directory with files (default is '..').
  -si                      source includes orig, if new upstream (default).
  -sa                      source includes orig, always.
  -sd                      source is diff and .dsc only.
  -q                       quiet - no informational messages on stderr.
  -F<changelog-format>     force changelog format.
  -V<name>=<value>         set a substitution variable.
  -T<substvars-file>       read variables here, not debian/substvars.
  -D<field>=<value>        override or add a field and value.
  -U<field>                remove a field.
  -O[<filename>]           write to stdout (default) or <filename>.
  -?, --help               show this help message.
      --version            show the version.
"#;

fn progname0(arg0: &OsString) -> String {
    let bytes = arg0.as_bytes();
    let base = bytes
        .iter()
        .rposition(|b| *b == b'/')
        .map(|i| &bytes[i + 1..])
        .unwrap_or(bytes);
    String::from_utf8_lossy(base).to_string()
}

fn usage(prog: &str) -> ! {
    print!("{}", USAGE.replace("%s", prog));
    std::process::exit(0);
}

fn version(prog: &str) -> ! {
    println!("Debian {prog} version {PROGVERSION}.");
    println!(
        "\nThis is free software; see the GNU General Public License version 2 or\n\
         later for copying conditions. There is NO warranty."
    );
    std::process::exit(0);
}

/// `usageerr($msg)` — report + blank line + hint, exit 2.
fn usageerr(prog: &str, msg: &str) -> ! {
    eprintln!("{prog}: error: {msg}");
    eprintln!("\nUse --help for program usage information.");
    std::process::exit(2);
}

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().collect();
    let prog0 = argv
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from("dpkg-genchanges"));
    let prog = progname0(&prog0);
    sigmaos_dpkg_shlibs::set_progname(&prog);

    let mut opts = GenChangesOpts {
        prog0: prog0.to_string_lossy().into_owned(),
        ..GenChangesOpts::default()
    };

    let mut i = 1;
    while i < argv.len() {
        let arg = argv[i].to_string_lossy().into_owned();
        let a = arg.as_str();
        // The perl chain is ordered; first match wins.
        if let Some(v) = a.strip_prefix("--build=") {
            if let Err(m) = set_build_type_from_options(&mut opts, v, a) {
                usageerr(&prog, &m);
            }
        } else if a == "-b" {
            if let Err(m) = set_build_type(&mut opts, sigmaos_dpkg_genchanges::BUILD_BINARY, a) {
                usageerr(&prog, &m);
            }
        } else if a == "-B" {
            if let Err(m) = set_build_type(&mut opts, sigmaos_dpkg_genchanges::BUILD_ARCH_DEP, a) {
                usageerr(&prog, &m);
            }
        } else if a == "-A" {
            if let Err(m) = set_build_type(&mut opts, sigmaos_dpkg_genchanges::BUILD_ARCH_INDEP, a)
            {
                usageerr(&prog, &m);
            }
        } else if a == "-S" {
            if let Err(m) = set_build_type(&mut opts, sigmaos_dpkg_genchanges::BUILD_SOURCE, a) {
                usageerr(&prog, &m);
            }
        } else if a == "-G" {
            if let Err(m) = set_build_type(
                &mut opts,
                sigmaos_dpkg_genchanges::BUILD_SOURCE | sigmaos_dpkg_genchanges::BUILD_ARCH_DEP,
                a,
            ) {
                usageerr(&prog, &m);
            }
        } else if a == "-g" {
            if let Err(m) = set_build_type(
                &mut opts,
                sigmaos_dpkg_genchanges::BUILD_SOURCE | sigmaos_dpkg_genchanges::BUILD_ARCH_INDEP,
                a,
            ) {
                usageerr(&prog, &m);
            }
        } else if let Some(v) = a.strip_prefix("-s") {
            if v.len() == 1 && matches!(v.as_bytes()[0], b'i' | b'a' | b'd') {
                opts.sourcestyle = v.as_bytes()[0];
            } else {
                usageerr(&prog, &format!("unknown option '{a}'"));
            }
        } else if a == "-q" {
            opts.quiet = true;
        } else if let Some(v) = a.strip_prefix("-c") {
            opts.controlfile = v.to_string();
        } else if let Some(v) = a.strip_prefix("-C") {
            opts.changesdescription = Some(v.to_string());
        } else if let Some(v) = a.strip_prefix("-l") {
            opts.changelogfile = v.to_string();
        } else if let Some(v) = a.strip_prefix("-f") {
            opts.fileslistfile = v.to_string();
        } else if let Some(v) = a.strip_prefix("-v") {
            opts.since = Some(v.to_string());
        } else if let Some(v) = a.strip_prefix("-T") {
            opts.substvars_ops.push(SubstOp::File(v.to_string()));
        } else if let Some(v) = a.strip_prefix("-m") {
            opts.forcemaint = Some(v.to_string());
        } else if let Some(v) = a.strip_prefix("-e") {
            opts.forcechangedby = Some(v.to_string());
        } else if let Some(v) = a.strip_prefix("-F") {
            if !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            {
                opts.changelogformat = Some(v.to_string());
            } else {
                usageerr(&prog, &format!("unknown option '{a}'"));
            }
        } else if let Some(rest) = a.strip_prefix("-D") {
            // ^-D([^\=:]+)[=:](.*)$
            match split_kv_field(rest) {
                Some((k, v)) => opts.overrides.push((k, v)),
                None => usageerr(&prog, &format!("unknown option '{a}'")),
            }
        } else if let Some(v) = a.strip_prefix("-u") {
            opts.uploadfilesdir = v.to_string();
        } else if let Some(v) = a.strip_prefix("-U") {
            // ^-U([^\=:]+)$
            if !v.is_empty() && !v.contains('=') && !v.contains(':') {
                opts.removes.push(v.to_string());
            } else {
                usageerr(&prog, &format!("unknown option '{a}'"));
            }
        } else if let Some(rest) = a.strip_prefix("-V") {
            // ^-V(\w[-:0-9A-Za-z]*)[=:](.*)$
            match split_kv_field(rest) {
                Some((k, v)) if valid_substvar_name(&k) => {
                    opts.substvars_ops.push(SubstOp::Set(k, v))
                }
                _ => usageerr(&prog, &format!("unknown option '{a}'")),
            }
        } else if let Some(v) = a.strip_prefix("-O") {
            opts.outputfile = Some(v.to_string());
        } else if a == "-?" || a == "--help" {
            usage(&prog);
        } else if a == "--version" {
            version(&prog);
        } else {
            usageerr(&prog, &format!("unknown option '{a}'"));
        }
        i += 1;
    }

    let code = run(&opts);
    ExitCode::from(code as u8)
}

/// Split `name<sep>value` where sep is the first `=` or `:` and the
/// name contains no `=`/`:` (`-D`/`-V` argument forms).
fn split_kv_field(s: &str) -> Option<(String, String)> {
    let pos = s.find(['=', ':'])?;
    let (k, v) = s.split_at(pos);
    if k.is_empty() || k.contains('=') || k.contains(':') {
        return None;
    }
    Some((k.to_string(), v[1..].to_string()))
}

/// `\w[-:0-9A-Za-z]*` — word char then word/dash/colon chars.
fn valid_substvar_name(k: &str) -> bool {
    let mut c = k.chars();
    match c.next() {
        Some(f) if f.is_ascii_alphanumeric() || f == '_' => {}
        _ => return false,
    }
    c.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ':' || c == '_')
}
