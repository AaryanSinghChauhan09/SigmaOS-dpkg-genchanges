//! dpkg-genchanges — generate a `.changes` file for a set of `.deb`s.
//!
//! Compatible subset of `dpkg-genchanges(1)`:
//!   --build=TYPE        full|source|binary|any|all (default: full)
//!   -b                  binary-only, all arches
//!   -B                  binary-only, arch-specific only
//!   -A                  binary-only, arch-independent (all) only
//!   -S                  source-only
//!   -g                  source + arch-independent binaries
//!   -G                  source + arch-specific binaries
//!   -u DIR, --upload-files-dir DIR   dir with .deb/.dsc/.tar.* (default: ..)
//!   -c FILE             debian/control path (default: debian/control)
//!   -l FILE             debian/changelog path (default: debian/changelog)
//!   -f FILE             debian/files upload list (default: debian/files)
//!   --distribution DIST distribution override (default: changelog's)
//!   --date DATE         RFC 2822 date override (default: changelog's)
//!   -o, --output PATH   write here
//!   -O[PATH]            write PATH, or stdout when bare
//!   --deb PATH          .deb to include (repeatable)
//!                       (default output: <src>_<ver>_<arch>.changes)

use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_dpkg_genchanges::{changes_filename, genchanges, BuildType, ChangesInput};

const USAGE: &str = "usage: dpkg-genchanges [options]\n\
         \n\
         options:\n\
         \x20 --build=TYPE          full|source|binary|any|all (default: full)\n\
         \x20 -b -B -A -S -g -G     build-type shorthands\n\
         \x20 -u DIR                upload files dir (default: ..)\n\
         \x20 -c FILE               control file (default: debian/control)\n\
         \x20 -l FILE               changelog file (default: debian/changelog)\n\
         \x20 -f FILE               files list (default: debian/files)\n\
         \x20 --distribution DIST   distribution override\n\
         \x20 --date DATE           RFC 2822 date override\n\
         \x20 -o, --output PATH     output file\n\
         \x20 -O[PATH]              output file, or stdout when bare\n\
         \x20 --deb PATH            .deb to include (repeatable)";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        help();
    }
    let mut input = ChangesInput {
        source_dir: PathBuf::from(".."),
        ..ChangesInput::default()
    };
    let mut output: Option<PathBuf> = None;
    let mut stdout = false;
    let mut explicit_output_name: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        // Long options.
        if let Some(v) = a.strip_prefix("--build=") {
            match BuildType::parse(v) {
                Some(t) => input.build_type = t,
                None => {
                    eprintln!("dpkg-genchanges: invalid --build '{v}'");
                    usage();
                }
            }
        } else if a == "--build" {
            i += 1;
            let v = args.get(i).cloned().unwrap_or_else(|| usage());
            match BuildType::parse(&v) {
                Some(t) => input.build_type = t,
                None => {
                    eprintln!("dpkg-genchanges: invalid --build '{v}'");
                    usage();
                }
            }
        } else if let Some(v) = a.strip_prefix("--upload-files-dir=") {
            input.source_dir = PathBuf::from(v);
        } else if a == "--upload-files-dir" || a == "-u" {
            i += 1;
            input.source_dir = PathBuf::from(args.get(i).cloned().unwrap_or_else(|| usage()));
        } else if let Some(v) = a.strip_prefix("--distribution=") {
            input.distribution = v.to_string();
        } else if a == "--distribution" {
            i += 1;
            input.distribution = args.get(i).cloned().unwrap_or_else(|| usage());
        } else if let Some(v) = a.strip_prefix("--date=") {
            input.date = v.to_string();
        } else if a == "--date" {
            i += 1;
            input.date = args.get(i).cloned().unwrap_or_else(|| usage());
        } else if let Some(v) = a.strip_prefix("--changelog=") {
            input.changelog = PathBuf::from(v);
        } else if a == "--changelog" {
            i += 1;
            input.changelog = PathBuf::from(args.get(i).cloned().unwrap_or_else(|| usage()));
        } else if let Some(v) = a.strip_prefix("--control=") {
            input.control = PathBuf::from(v);
        } else if a == "--control" {
            i += 1;
            input.control = PathBuf::from(args.get(i).cloned().unwrap_or_else(|| usage()));
        } else if a == "--files-list" {
            i += 1;
            input.files_list = PathBuf::from(args.get(i).cloned().unwrap_or_else(|| usage()));
        } else if let Some(v) = a.strip_prefix("--files-list=") {
            input.files_list = PathBuf::from(v);
        } else if let Some(v) = a.strip_prefix("--deb=") {
            input.binary.push(PathBuf::from(v));
        } else if a == "--deb" {
            i += 1;
            input.binary.push(PathBuf::from(
                args.get(i).cloned().unwrap_or_else(|| usage()),
            ));
        } else if let Some(v) = a.strip_prefix("--output=") {
            output = Some(PathBuf::from(v));
        } else if a == "--output" || a == "-o" {
            i += 1;
            output = Some(PathBuf::from(
                args.get(i).cloned().unwrap_or_else(|| usage()),
            ));
        }
        // Build-type shorthands.
        else if a == "-b" {
            input.build_type = BuildType::Binary;
        } else if a == "-B" {
            input.build_type = BuildType::Any;
        } else if a == "-A" {
            input.build_type = BuildType::All;
        } else if a == "-S" {
            input.build_type = BuildType::Source;
        } else if a == "-g" {
            input.build_type = BuildType::All;
            input.include_source = true;
        } else if a == "-G" {
            input.build_type = BuildType::Any;
            input.include_source = true;
        }
        // Joined/short real-tool options: -uDIR -cFILE -lFILE -O[PATH].
        else if let Some(v) = a.strip_prefix("-u") {
            if !v.is_empty() {
                input.source_dir = PathBuf::from(v);
            }
        } else if let Some(v) = a.strip_prefix("-c") {
            if a == "-c" {
                i += 1;
                input.control = PathBuf::from(args.get(i).cloned().unwrap_or_else(|| usage()));
            } else {
                input.control = PathBuf::from(v);
            }
        } else if let Some(v) = a.strip_prefix("-f") {
            if a == "-f" {
                i += 1;
                input.files_list = PathBuf::from(args.get(i).cloned().unwrap_or_else(|| usage()));
            } else {
                input.files_list = PathBuf::from(v);
            }
        } else if let Some(v) = a.strip_prefix("-l") {
            if a == "-l" {
                i += 1;
                input.changelog = PathBuf::from(args.get(i).cloned().unwrap_or_else(|| usage()));
            } else {
                input.changelog = PathBuf::from(v);
            }
        } else if a == "-O" {
            // -O[PATH]: joined path, a following non-flag arg, or stdout.
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') {
                    explicit_output_name = Some(next.clone());
                    i += 1;
                } else {
                    stdout = true;
                }
            } else {
                stdout = true;
            }
        } else if let Some(v) = a.strip_prefix("-O") {
            explicit_output_name = Some(v.to_string());
        } else {
            eprintln!("dpkg-genchanges: unknown argument '{a}'");
            usage();
        }
        i += 1;
    }

    if stdout {
        output = None;
    } else if let Some(name) = explicit_output_name {
        output = Some(PathBuf::from(name));
    }

    // Default output: real dpkg-genchanges writes <src>_<ver>_<arch>.changes.
    let default_name = changes_filename(&input).ok();

    match genchanges(&input) {
        Ok(text) => {
            let dest = if stdout {
                None
            } else {
                output.or_else(|| default_name.map(PathBuf::from))
            };
            match dest {
                Some(path) => {
                    if let Err(e) = std::fs::write(&path, &text) {
                        eprintln!("dpkg-genchanges: cannot write {}: {e}", path.display());
                        return ExitCode::FAILURE;
                    }
                    println!("{}", path.display());
                }
                None => print!("{text}"),
            }
        }
        Err(e) => {
            eprintln!("dpkg-genchanges: {e}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
