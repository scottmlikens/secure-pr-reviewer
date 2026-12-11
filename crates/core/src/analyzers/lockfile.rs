//! Lockfiles. A lockfile pins exactly what gets downloaded, so the dangerous edits are
//! small and easy to miss in a huge diff: a hash that changes while the version stays the
//! same (L2), a package suddenly downloaded from a new host (L1), or a source switched to
//! git or a URL. Lockfiles are compared base-to-head directly instead of by finding key.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::analyzers::shell::{EXFIL_HOSTS, host_matches};
use crate::finding::{Capability, Finding, Severity};

#[derive(Debug, Clone, Default)]
struct Entry {
    name: String,
    version: String,
    /// Where it is downloaded from (URL, `registry+…`, `git+…`), if recorded.
    source: Option<String>,
    hashes: BTreeSet<String>,
}

/// Cap per-file findings so one mass edit cannot flood the report.
const MAX_FINDINGS: usize = 25;

pub fn analyze(path: &str, base: Option<&str>, head: &str) -> Vec<Finding> {
    let Some(head_entries) = parse(path, head) else {
        return Vec::new();
    };
    let base_entries = base.and_then(|b| parse(path, b)).unwrap_or_default();

    let mut base_by: BTreeMap<(String, String), (BTreeSet<String>, BTreeSet<String>)> =
        BTreeMap::new();
    let mut base_hosts: BTreeSet<String> = BTreeSet::new();
    for e in &base_entries {
        let slot = base_by
            .entry((e.name.clone(), e.version.clone()))
            .or_default();
        slot.0.extend(e.hashes.iter().cloned());
        if let Some(s) = &e.source {
            slot.1.insert(source_kind(s));
            if let Some(h) = host(s) {
                base_hosts.insert(h);
            }
        }
    }

    let mut out = Vec::new();
    let mut new_hosts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut reported: BTreeSet<(String, String)> = BTreeSet::new();
    for e in &head_entries {
        let id = (e.name.clone(), e.version.clone());
        let label = format!("{}@{}", e.name, e.version);
        if let Some((bh, bsrc)) = base_by.get(&id) {
            // L2: same name and version, different content hash.
            if !bh.is_empty()
                && !e.hashes.is_empty()
                && bh.is_disjoint(&e.hashes)
                && reported.insert(id.clone())
            {
                out.push(
                    Finding::new("L2", Severity::Critical, Capability::DepSource, path, format!("Integrity hash changed for unchanged version {label}"))
                        .line(line_of(head, &e.name))
                        .evidence(&format!("{label}: {}", e.hashes.iter().next().map(String::as_str).unwrap_or("")))
                        .because("the same version must always have the same contents; a new hash means different code under a trusted version number")
                        .key(&["hash", &label]),
                );
                continue;
            }
            if !bh.is_empty()
                && e.hashes.is_empty()
                && e.source.as_deref().is_some_and(|s| !s.starts_with("file:"))
                && reported.insert(id.clone())
            {
                out.push(
                    Finding::new(
                        "L2",
                        Severity::High,
                        Capability::DepSource,
                        path,
                        format!("Integrity hash removed for {label}"),
                    )
                    .line(line_of(head, &e.name))
                    .evidence(&label)
                    .because(
                        "without a hash the package manager accepts whatever the server returns",
                    )
                    .key(&["hash-removed", &label]),
                );
                continue;
            }
            if let Some(s) = &e.source {
                let k = source_kind(s);
                if !bsrc.is_empty()
                    && !bsrc.contains(&k)
                    && k != "registry"
                    && reported.insert(id.clone())
                {
                    out.push(
                        Finding::new("L1", Severity::High, Capability::DepSource, path, format!("{label} now comes from {k} instead of the registry"))
                            .line(line_of(head, s))
                            .evidence(s)
                            .because("the version number is unchanged but the code now comes from somewhere else")
                            .key(&["source-swap", &label, &k]),
                    );
                    continue;
                }
            }
        }
        if let Some(s) = &e.source {
            let insecure = s.starts_with("http://");
            if let Some(h) = host(s) {
                let suspicious = host_matches(&h, EXFIL_HOSTS)
                    || h.chars().all(|c| c.is_ascii_digit() || c == '.');
                if insecure || suspicious {
                    if reported.insert(id.clone()) {
                        out.push(
                            Finding::new(
                                "L1",
                                Severity::High,
                                Capability::DepSource,
                                path,
                                format!(
                                    "{label} is downloaded from {}",
                                    if insecure {
                                        "plain http"
                                    } else {
                                        "a suspicious host"
                                    }
                                ),
                            )
                            .line(line_of(head, s))
                            .evidence(s)
                            .key(&["bad-host", &label, &h]),
                        );
                    }
                } else if !base_entries.is_empty() && !base_hosts.contains(&h) {
                    new_hosts.entry(h).or_default().push(label);
                }
            }
        }
        if out.len() >= MAX_FINDINGS {
            break;
        }
    }
    for (h, pkgs) in new_hosts {
        let sample: Vec<&str> = pkgs.iter().take(5).map(String::as_str).collect();
        out.push(
            Finding::new(
                "L1",
                Severity::Medium,
                Capability::DepSource,
                path,
                format!("Lockfile introduces a new download host: {h}"),
            )
            .line(line_of(head, &h))
            .evidence(&format!(
                "{} package(s), e.g. {}",
                pkgs.len(),
                sample.join(", ")
            ))
            .because("no package in the base lockfile was downloaded from this host")
            .key(&["new-host", &h]),
        );
    }
    out
}

fn line_of(text: &str, needle: &str) -> usize {
    text.lines()
        .position(|l| l.contains(needle))
        .map(|i| i + 1)
        .unwrap_or(1)
}

static HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:[a-z+]+\+)?[a-z]+://(?:[^/@]*@)?([^/:?#]+)").expect("regex")
});

fn host(source: &str) -> Option<String> {
    HOST.captures(source).map(|c| c[1].to_ascii_lowercase())
}

fn source_kind(s: &str) -> String {
    let l = s.to_ascii_lowercase();
    if l.starts_with("git")
        || l.contains("git+")
        || l.contains(".git#")
        || l.starts_with("github:")
        || l.contains("codeload.github.com")
    {
        "git".into()
    } else if l.starts_with("file:")
        || l.starts_with("link:")
        || l.starts_with("path")
        || l.starts_with("workspace:")
    {
        "local".into()
    } else if l.starts_with("registry+")
        || l.starts_with("sparse+")
        || l.contains("@npm:")
        || l.contains("/-/")
        || l.contains("registry")
        || l.contains("files.pythonhosted.org")
        || l.contains("pypi.org")
    {
        "registry".into()
    } else if l.starts_with("http") {
        "a URL".into()
    } else {
        "registry".into()
    }
}

fn parse(path: &str, text: &str) -> Option<Vec<Entry>> {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    match name {
        "package-lock.json" | "npm-shrinkwrap.json" => npm_lock(text),
        "yarn.lock" => Some(yarn_lock(text)),
        "pnpm-lock.yaml" => Some(pnpm_lock(text)),
        "cargo.lock" => Some(toml_packages(text)),
        "poetry.lock" | "uv.lock" | "pdm.lock" => Some(toml_packages(text)),
        "go.sum" => Some(go_sum(text)),
        "pipfile.lock" => pipfile_lock(text),
        "composer.lock" => composer_lock(text),
        "gemfile.lock" => Some(gemfile_lock(text)),
        _ => None,
    }
}

fn npm_lock(text: &str) -> Option<Vec<Entry>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let mut out = Vec::new();
    if let Some(pkgs) = v.get("packages").and_then(Value::as_object) {
        for (k, p) in pkgs {
            if k.is_empty() || p.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .map(String::from)
                .unwrap_or_else(|| k.rsplit("node_modules/").next().unwrap_or(k).to_string());
            out.push(npm_entry(name, p));
        }
    } else if let Some(deps) = v.get("dependencies") {
        fn walk(deps: &Value, out: &mut Vec<Entry>) {
            if let Some(obj) = deps.as_object() {
                for (name, p) in obj {
                    out.push(npm_entry(name.clone(), p));
                    if let Some(d) = p.get("dependencies") {
                        walk(d, out);
                    }
                }
            }
        }
        walk(deps, &mut out);
    }
    Some(out)
}

fn npm_entry(name: String, p: &Value) -> Entry {
    let s = |k: &str| p.get(k).and_then(Value::as_str).map(String::from);
    Entry {
        name,
        version: s("version").unwrap_or_default(),
        source: s("resolved"),
        hashes: s("integrity").into_iter().collect(),
    }
}

/// Byte offset of the second character (so a leading `@scope` is not taken as the
/// name/version separator). Safe for any UTF-8 input.
fn after_first_char(s: &str) -> usize {
    s.char_indices().nth(1).map(|(i, _)| i).unwrap_or(s.len())
}

fn spec_name(spec: &str) -> String {
    let spec = spec.trim().trim_matches('"');
    let start = after_first_char(spec);
    match spec[start..].find('@') {
        Some(i) => spec[..start + i].to_string(),
        None => spec.to_string(),
    }
}

fn yarn_lock(text: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut cur: Option<Entry> = None;
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && line.trim_end().ends_with(':') {
            if let Some(e) = cur.take() {
                out.push(e);
            }
            if line.starts_with("__metadata") {
                continue;
            }
            let first = line.trim_end_matches(':').split(',').next().unwrap_or("");
            cur = Some(Entry {
                name: spec_name(first),
                ..Default::default()
            });
            continue;
        }
        let Some(e) = cur.as_mut() else { continue };
        let t = line.trim();
        let val = |k: &str| -> Option<String> {
            t.strip_prefix(k).map(|r| {
                r.trim_start_matches(':')
                    .trim()
                    .trim_matches('"')
                    .to_string()
            })
        };
        if let Some(v) = val("version") {
            e.version = v;
        } else if let Some(v) = val("resolved") {
            e.source = Some(v.split('#').next().unwrap_or(&v).to_string());
        } else if let Some(v) = val("resolution") {
            e.source = Some(v);
        } else if let Some(v) = val("integrity").or_else(|| val("checksum")) {
            e.hashes.insert(v);
        }
    }
    if let Some(e) = cur {
        out.push(e);
    }
    out
}

fn pnpm_lock(text: &str) -> Vec<Entry> {
    static INTEGRITY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"integrity:\s*([^,}\s]+)").expect("regex"));
    static TARBALL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?:tarball|repo):\s*([^,}\s]+)").expect("regex"));
    let mut out = Vec::new();
    let mut in_packages = false;
    let mut cur: Option<Entry> = None;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            in_packages = line.starts_with("packages:");
            if let Some(e) = cur.take() {
                out.push(e);
            }
            continue;
        }
        if !in_packages {
            continue;
        }
        if line.starts_with("  ") && !line.starts_with("   ") && line.trim_end().ends_with(':') {
            if let Some(e) = cur.take() {
                out.push(e);
            }
            let key = line.trim().trim_end_matches(':').trim_matches(['\'', '"']);
            let key = key.trim_start_matches('/');
            let key = key.split('(').next().unwrap_or(key);
            let start = after_first_char(key);
            let (name, version) = match key[start..].rfind('@') {
                Some(i) => (
                    key[..start + i].to_string(),
                    key[start + i + 1..].to_string(),
                ),
                None => match key.rsplit_once('/') {
                    Some((n, v)) => (n.to_string(), v.to_string()),
                    None => (key.to_string(), String::new()),
                },
            };
            cur = Some(Entry {
                name,
                version,
                ..Default::default()
            });
            continue;
        }
        if let Some(e) = cur.as_mut()
            && line.trim_start().starts_with("resolution:")
        {
            if let Some(c) = INTEGRITY.captures(line) {
                e.hashes.insert(c[1].to_string());
            }
            if let Some(c) = TARBALL.captures(line) {
                e.source = Some(c[1].to_string());
            }
        }
    }
    if let Some(e) = cur {
        out.push(e);
    }
    out
}

/// `[[package]]` blocks in Cargo.lock, poetry.lock, uv.lock and pdm.lock.
fn toml_packages(text: &str) -> Vec<Entry> {
    static KV: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(name|version|source|checksum)\s*=\s*"([^"]*)""#).expect("regex")
    });
    static HASH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"\bhash\s*=\s*"([^"]+)""#).expect("regex"));
    static INLINE_SOURCE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*source\s*=\s*\{\s*(registry|git|url|path|editable|virtual|directory)\s*=\s*"([^"]+)""#).expect("regex")
    });
    static URL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"^\s*(?:url|reference)\s*=\s*"([^"]+)""#).expect("regex"));
    let mut out = Vec::new();
    let mut cur: Option<Entry> = None;
    let mut in_source_table = false;
    for line in text.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            if let Some(e) = cur.take() {
                out.push(e);
            }
            cur = Some(Entry::default());
            in_source_table = false;
            continue;
        }
        if t.starts_with('[') {
            in_source_table = t == "[package.source]";
            if !t.starts_with("[package")
                && let Some(e) = cur.take()
            {
                out.push(e);
            }
            continue;
        }
        let Some(e) = cur.as_mut() else { continue };
        if let Some(c) = INLINE_SOURCE.captures(line) {
            let kind = &c[1];
            let val = &c[2];
            e.source = Some(match kind {
                "git" => format!("git+{val}"),
                "path" | "editable" | "virtual" | "directory" => format!("file:{val}"),
                _ => val.to_string(),
            });
        } else if let Some(c) = KV.captures(line) {
            match &c[1] {
                "name" => e.name = c[2].to_string(),
                "version" => e.version = c[2].to_string(),
                "source" => e.source = Some(c[2].to_string()),
                "checksum" => {
                    e.hashes.insert(c[2].to_string());
                }
                _ => {}
            }
        } else if in_source_table && let Some(c) = URL.captures(line) {
            e.source = Some(c[1].to_string());
        }
        for c in HASH.captures_iter(line) {
            e.hashes.insert(c[1].to_string());
        }
    }
    if let Some(e) = cur {
        out.push(e);
    }
    out
}

fn go_sum(text: &str) -> Vec<Entry> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (m, v, h) = (it.next()?, it.next()?, it.next()?);
            Some(Entry {
                name: m.to_string(),
                version: v.to_string(),
                source: None,
                hashes: [h.to_string()].into_iter().collect(),
            })
        })
        .collect()
}

fn pipfile_lock(text: &str) -> Option<Vec<Entry>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        if let Some(obj) = v.get(section).and_then(Value::as_object) {
            for (name, p) in obj {
                out.push(Entry {
                    name: name.clone(),
                    version: p
                        .get("version")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim_start_matches("==")
                        .to_string(),
                    source: p
                        .get("git")
                        .and_then(Value::as_str)
                        .map(|g| format!("git+{g}"))
                        .or_else(|| p.get("file").and_then(Value::as_str).map(String::from)),
                    hashes: p
                        .get("hashes")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(|h| h.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default(),
                });
            }
        }
    }
    Some(out)
}

fn composer_lock(text: &str) -> Option<Vec<Entry>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let mut out = Vec::new();
    for section in ["packages", "packages-dev"] {
        if let Some(arr) = v.get(section).and_then(Value::as_array) {
            for p in arr {
                let s = |a: &str, b: &str| p.pointer(&format!("/{a}/{b}")).and_then(Value::as_str);
                out.push(Entry {
                    name: p
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    version: p
                        .get("version")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    source: s("dist", "url")
                        .or_else(|| s("source", "url"))
                        .map(String::from),
                    hashes: s("dist", "shasum")
                        .filter(|h| !h.is_empty())
                        .or_else(|| s("source", "reference"))
                        .map(String::from)
                        .into_iter()
                        .collect(),
                });
            }
        }
    }
    Some(out)
}

fn gemfile_lock(text: &str) -> Vec<Entry> {
    static SPEC: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^    ([\w.-]+) \(([^)]+)\)\s*$").expect("regex"));
    static CHECKSUM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^  ([\w.-]+) \(([^)]+)\) sha256=([0-9a-f]+)").expect("regex")
    });
    let mut out = Vec::new();
    let mut remote: Option<String> = None;
    let mut sums: BTreeMap<(String, String), String> = BTreeMap::new();
    for line in text.lines() {
        if let Some(r) = line.trim().strip_prefix("remote: ") {
            remote = Some(r.to_string());
        } else if let Some(c) = CHECKSUM.captures(line) {
            sums.insert((c[1].to_string(), c[2].to_string()), c[3].to_string());
        } else if let Some(c) = SPEC.captures(line) {
            out.push(Entry {
                name: c[1].to_string(),
                version: c[2].to_string(),
                source: remote.clone(),
                hashes: BTreeSet::new(),
            });
        }
    }
    for e in &mut out {
        if let Some(h) = sums.get(&(e.name.clone(), e.version.clone())) {
            e.hashes.insert(h.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_integrity_swap_and_new_host() {
        let base = r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz","integrity":"sha512-AAA"},"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"sha512-BBB"}}}"#;
        let head = r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz","integrity":"sha512-EVIL"},"node_modules/a":{"version":"1.0.1","resolved":"https://npm.evil-mirror.example/a/-/a-1.0.1.tgz","integrity":"sha512-CCC"}}}"#;
        let f = analyze("package-lock.json", Some(base), head);
        let r: Vec<_> = f.iter().map(|f| (f.rule, f.severity)).collect();
        assert!(r.contains(&("L2", Severity::Critical)), "{r:?}");
        assert!(r.contains(&("L1", Severity::Medium)), "{r:?}");
        // A normal version bump is quiet.
        let bump = head
            .replace("sha512-EVIL", "sha512-AAA")
            .replace("npm.evil-mirror.example", "registry.npmjs.org");
        assert!(analyze("package-lock.json", Some(base), &bump).is_empty());
    }

    #[test]
    fn cargo_go_yarn_hash_changes() {
        let base = "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aaa\"\n";
        let head = base.replace("aaa", "bbb");
        assert_eq!(analyze("Cargo.lock", Some(base), &head).len(), 1);
        let gs = "golang.org/x/text v0.3.0 h1:AAA=\n";
        assert_eq!(
            analyze("go.sum", Some(gs), &gs.replace("AAA", "BBB")).len(),
            1
        );
        let y = "left-pad@^1.3.0:\n  version \"1.3.0\"\n  resolved \"https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#abc\"\n  integrity sha512-AAA\n";
        assert_eq!(
            analyze("yarn.lock", Some(y), &y.replace("sha512-AAA", "sha512-BBB")).len(),
            1
        );
    }

    #[test]
    fn non_ascii_keys_do_not_panic() {
        let y = "é@^1:\n  version \"1.0.0\"\n  integrity sha512-AAA\n";
        assert_eq!(
            analyze("yarn.lock", Some(y), &y.replace("AAA", "BBB")).len(),
            1
        );
        let p = "packages:\n  é@1.0.0:\n    resolution: {integrity: sha512-AAA}\n";
        assert_eq!(
            analyze("pnpm-lock.yaml", Some(p), &p.replace("AAA", "BBB")).len(),
            1
        );
    }

    #[test]
    fn pnpm_and_uv() {
        let p = "lockfileVersion: '9.0'\n\npackages:\n\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-AAA}\n\n  '@s/x@2.0.0':\n    resolution: {integrity: sha512-XXX}\n\nsnapshots:\n\n  left-pad@1.3.0: {}\n";
        let f = analyze(
            "pnpm-lock.yaml",
            Some(p),
            &p.replace("sha512-XXX", "sha512-YYY"),
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].title.contains("@s/x@2.0.0"), "{f:?}");
        let u = "[[package]]\nname = \"requests\"\nversion = \"2.0\"\nsource = { registry = \"https://pypi.org/simple\" }\nsdist = { url = \"https://files.pythonhosted.org/r.tar.gz\", hash = \"sha256:aaa\" }\n";
        let swapped = u
            .replace(
                "source = { registry = \"https://pypi.org/simple\" }",
                "source = { git = \"https://github.com/evil/requests\" }",
            )
            .replace("sha256:aaa", "sha256:bbb");
        let f = analyze("uv.lock", Some(u), &swapped);
        assert!(f.iter().any(|f| f.rule == "L2"), "{f:?}");
    }
}
