//! chaingen: generate X.509 certificate chains from `.chain` test cases.

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use chaingen::output::{self, pem, Json};
use chaingen::{build, dsl, keys, time};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const AFTER_HELP: &str = "\
Output per chain (in <OUT>/<case-name>/):
  NN-id.key.pem      private key of each certificate (00 is the shared root)
  NN-id.cert.pem     each certificate, in declaration order (leaf last)
  chain.pem          leaf first, then intermediates, excluding the trust anchor
  trust-anchor.pem   the shared root
  all.pem            every certificate in declaration order
  metadata.json      name, expected, description, references, notes, files

Output at <OUT>:
  trust-anchor.pem, trust-anchor.key.pem   the root shared by every chain

Keys, serials and ECDSA signatures are deterministic (RSA too), so a corpus
regenerates byte-for-byte.";

#[derive(Parser)]
#[command(version, about = "Generate X.509 certificate chains from the chain DSL", after_help = AFTER_HELP)]
struct Cli {
    /// .chain files, or directories searched recursively for them
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// Output directory
    #[arg(long, default_value = "out")]
    out: PathBuf,
    /// Replace existing per-chain output directories
    #[arg(long)]
    force: bool,
    /// Generate only the named case (repeatable)
    #[arg(long, value_name = "CASE")]
    only: Vec<String>,
    /// Parse and build every case, but write nothing
    #[arg(long)]
    check: bool,
    /// Default notBefore, midnight UTC
    #[arg(long, value_name = "YYYY-MM-DD", default_value = "2026-01-01")]
    start_date: String,
    /// Default lifetime in days
    #[arg(long, value_name = "DAYS", default_value_t = 3650)]
    duration: i64,
    /// Default key type: ecdsa or rsa
    #[arg(long, default_value = "ecdsa")]
    key_type: String,
    /// Default RSA modulus size
    #[arg(long, default_value_t = 2048)]
    rsa_bits: usize,
    /// Default EC curve: p-256, p-384 or p-521
    #[arg(long, default_value = "p-256")]
    curve: String,
    /// Signature hash: sha256, sha384 or sha512
    #[arg(long, default_value = "sha256")]
    hash: String,
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn settings(cli: &Cli) -> Result<build::Settings> {
    let curve = keys::Curve::parse(&cli.curve).ok_or_else(|| anyhow!("unsupported curve {:?}", cli.curve))?;
    let key = match cli.key_type.as_str() {
        "ecdsa" | "ec" => keys::KeySpec::Ecdsa(curve),
        "rsa" => keys::KeySpec::Rsa(cli.rsa_bits),
        other => bail!("unsupported key type {other:?} (ecdsa, rsa)"),
    };
    if cli.rsa_bits < 2048 {
        bail!("--rsa-bits must be at least 2048");
    }
    if cli.duration <= 0 {
        bail!("--duration must be positive");
    }
    Ok(build::Settings {
        start: time::parse_date(&cli.start_date).map_err(|e| anyhow!("--start-date: {e}"))?,
        days: cli.duration,
        key,
        curve,
        rsa_bits: cli.rsa_bits,
        hash: keys::Hash::parse(&cli.hash).ok_or_else(|| anyhow!("unsupported hash {:?}", cli.hash))?,
    })
}

fn discover(inputs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
            let path = entry?.path();
            if path.is_dir() {
                walk(&path, out)?;
            } else if path.extension().is_some_and(|e| e == "chain") {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    for input in inputs {
        if input.is_dir() {
            let mut found = Vec::new();
            walk(input, &mut found)?;
            if found.is_empty() {
                bail!("no .chain files under {}", input.display());
            }
            found.sort();
            files.extend(found);
        } else if input.is_file() {
            files.push(input.clone());
        } else {
            bail!("{} does not exist", input.display());
        }
    }
    Ok(files)
}

/// Same mapping the Python generator used for directory and file names.
fn safe_filename(value: &str) -> Result<String> {
    let mut out = String::new();
    for c in value.trim().chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
            out.push(c);
        } else if !out.ends_with('-') || out.is_empty() {
            out.push('-');
        }
    }
    let out = out.trim_matches(['.', '-']).to_string();
    if out.is_empty() {
        bail!("cannot turn {value:?} into a file name");
    }
    Ok(out)
}

fn run(cli: Cli) -> Result<()> {
    let settings = settings(&cli)?;
    let files = discover(&cli.inputs)?;

    let mut cases = Vec::new();
    let mut failures = 0;
    let mut seen = BTreeSet::new();
    for path in &files {
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("bad file name {}", path.display()))?
            .to_string();
        if !seen.insert(name.clone()) {
            bail!("duplicate case name {name} ({})", path.display());
        }
        if !cli.only.is_empty() && !cli.only.contains(&name) {
            continue;
        }
        let src = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        match dsl::parse(&name, &src) {
            Ok(case) => cases.push(case),
            Err(e) => {
                eprintln!("{}:{}: {}", path.display(), e.pos, e.msg);
                failures += 1;
            }
        }
    }
    let missing: Vec<&String> = cli.only.iter().filter(|n| !seen.contains(*n)).collect();
    if !missing.is_empty() {
        bail!("unknown case(s) for --only: {}", missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "));
    }
    if failures > 0 {
        bail!("{failures} file(s) failed to parse");
    }

    let anchor = build::trust_anchor(&settings)?;
    let mut built = Vec::new();
    for case in &cases {
        let certs = build::chain(case, &settings, &anchor).with_context(|| format!("case {}", case.name))?;
        built.push((case, certs));
    }
    if cli.check {
        println!("ok: {} case(s)", built.len());
        return Ok(());
    }

    fs::create_dir_all(&cli.out)?;
    fs::write(cli.out.join("trust-anchor.pem"), pem("CERTIFICATE", &anchor.der))?;
    fs::write(cli.out.join("trust-anchor.key.pem"), anchor.key.to_pem()?)?;
    for (case, certs) in built {
        let dir = cli.out.join(safe_filename(&case.name)?);
        write_chain(&dir, case, &certs, cli.force)?;
        println!("generated {}: {}", case.name, dir.display());
    }
    Ok(())
}

fn write_chain(dir: &Path, case: &dsl::TestCase, certs: &[build::Generated], force: bool) -> Result<()> {
    if dir.exists() {
        if !force {
            bail!("output directory already exists: {} (use --force)", dir.display());
        }
        fs::remove_dir_all(dir)?;
    }
    fs::create_dir_all(dir)?;
    let mut files = Vec::new();
    for (i, g) in certs.iter().enumerate() {
        let prefix = format!("{i:02}-{}", safe_filename(&g.id)?);
        let (key_file, cert_file) = (format!("{prefix}.key.pem"), format!("{prefix}.cert.pem"));
        fs::write(dir.join(&key_file), g.key.to_pem()?)?;
        fs::write(dir.join(&cert_file), pem("CERTIFICATE", &g.der))?;
        files.push(Json::Obj(vec![
            ("id".into(), Json::Str(g.id.clone())),
            ("key".into(), Json::Str(key_file)),
            ("cert".into(), Json::Str(cert_file)),
        ]));
    }
    let bundle = |items: &mut dyn Iterator<Item = &build::Generated>| {
        items.map(|g| pem("CERTIFICATE", &g.der)).collect::<String>()
    };
    fs::write(dir.join("all.pem"), bundle(&mut certs.iter()))?;
    // Leaf first, then intermediates; the trust anchor is left out.
    let chain = if certs.len() < 2 { bundle(&mut certs.iter().rev().take(1)) } else { bundle(&mut certs[1..].iter().rev()) };
    fs::write(dir.join("chain.pem"), chain)?;
    fs::write(dir.join("trust-anchor.pem"), pem("CERTIFICATE", &certs[0].der))?;
    let strs = |v: &[String]| Json::Arr(v.iter().cloned().map(Json::Str).collect());
    let meta = Json::Obj(vec![
        ("name".into(), Json::Str(case.name.clone())),
        ("expected".into(), Json::Str(case.expected.clone())),
        ("description".into(), case.description.clone().map_or(Json::Null, Json::Str)),
        ("references".into(), strs(&case.references)),
        ("notes".into(), strs(&case.notes)),
        ("files".into(), Json::Arr(files)),
    ]);
    fs::write(dir.join("metadata.json"), output::to_json(&meta))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn safe_filename() {
        assert_eq!(super::safe_filename("a b//c").unwrap(), "a-b-c");
        assert_eq!(super::safe_filename(".-x-.").unwrap(), "x");
        assert!(super::safe_filename("...").is_err());
    }
}
