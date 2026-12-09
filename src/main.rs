//! dpkg-genchanges — generate a `.changes` file for a set of `.deb`s.
//!
//! `dpkg-genchanges [options] [--deb FILE]...`
//!   --changelog PATH    changelog file (default: debian/changelog)
//!   --distribution DIST distribution override (default: changelog's)
//!   --date DATE         RFC 2822 date override (default: changelog's)
//!   --deb PATH          .deb to include (repeatable; default: *.deb in cwd)
//!   -o, --output PATH   write here (default: stdout)

use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_dpkg_genchanges::{genchanges, ChangesInput};

fn usage() -> ! {
    eprintln!(
        "usage: dpkg-genchanges [options]\n\
         \n\
         options:\n\
         \x20 --changelog PATH    changelog file (default: debian/changelog)\n\
         \x20 --distribution DIST distribution override\n\
         \x20 --date DATE         RFC 2822 date override\n\
         \x20 --deb PATH          .deb to include (repeatable; default: *.deb in cwd)\n\
         \x20 -o, --output PATH   output file (default: stdout)"
    );
    std::process::exit(2);
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        usage();
    }
    let mut changelog = PathBuf::from("debian/changelog");
    let mut distribution = String::new();
    let mut date = String::new();
    let mut output: Option<PathBuf> = None;
    let mut debs: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--changelog" => {
                i += 1;
                match args.get(i) {
                    Some(p) => changelog = PathBuf::from(p),
                    None => usage(),
                }
            }
            "--distribution" => {
                i += 1;
                match args.get(i) {
                    Some(d) => distribution = d.clone(),
                    None => usage(),
                }
            }
            "--date" => {
                i += 1;
                match args.get(i) {
                    Some(d) => date = d.clone(),
                    None => usage(),
                }
            }
            "--deb" => {
                i += 1;
                match args.get(i) {
                    Some(p) => debs.push(PathBuf::from(p)),
                    None => usage(),
                }
            }
            "-o" | "--output" => {
                i += 1;
                match args.get(i) {
                    Some(p) => output = Some(PathBuf::from(p)),
                    None => usage(),
                }
            }
            other => {
                eprintln!("dpkg-genchanges: unknown argument '{other}'");
                usage();
            }
        }
        i += 1;
    }

    let input = ChangesInput {
        source_dir: PathBuf::from("."),
        changelog,
        distribution,
        date,
        arch_all: String::new(),
        binary: debs,
    };
    match genchanges(&input) {
        Ok(text) => match &output {
            Some(path) => {
                if let Err(e) = std::fs::write(path, &text) {
                    eprintln!("dpkg-genchanges: cannot write {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            }
            None => print!("{text}"),
        },
        Err(e) => {
            eprintln!("dpkg-genchanges: {e}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
