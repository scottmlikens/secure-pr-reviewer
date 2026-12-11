//! The platform-neutral input to the engine: PR metadata plus the base and head content
//! of every changed file. Loaders never execute anything from the change being scanned.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Files larger than this are not analyzed (and are reported as unanalyzed).
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Lockfiles of large monorepos routinely exceed 2 MiB, and their integrity checks are
/// among the most important, so they get a much larger limit.
pub const MAX_LOCKFILE_BYTES: usize = 64 * 1024 * 1024;

/// The size limit for a path.
pub fn max_bytes_for(path: &str) -> usize {
    if crate::classify::classify(path) == crate::classify::FileRole::Lockfile {
        MAX_LOCKFILE_BYTES
    } else {
        MAX_FILE_BYTES
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrMeta {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub head_ref: String,
    #[serde(default)]
    pub base_ref: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
}

/// What a binary file is, judged from its leading bytes (never from its name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinKind {
    /// Native code or bytecode that a machine or VM loads directly.
    Executable(&'static str),
    /// A compressed or archive container whose contents are opaque.
    Archive(&'static str),
    Other,
}

impl BinKind {
    pub fn sniff(bytes: &[u8]) -> BinKind {
        const EXEC: &[(&[u8], &str)] = &[
            (b"\x7fELF", "ELF binary"),
            (b"\xfe\xed\xfa\xce", "Mach-O binary"),
            (b"\xfe\xed\xfa\xcf", "Mach-O binary"),
            (b"\xce\xfa\xed\xfe", "Mach-O binary"),
            (b"\xcf\xfa\xed\xfe", "Mach-O binary"),
            (b"\xca\xfe\xba\xbe", "Mach-O universal binary or Java class"),
            (b"\x00asm", "WebAssembly module"),
            (b"dex\n", "Android DEX bytecode"),
        ];
        const ARCHIVE: &[(&[u8], &str)] = &[
            (b"PK\x03\x04", "zip archive (jar/whl/apk/zip)"),
            (b"\xfd7zXZ\x00", "xz archive"),
            (b"\x1f\x8b", "gzip archive"),
            (b"BZh", "bzip2 archive"),
            (b"\x28\xb5\x2f\xfd", "zstd archive"),
            (b"7z\xbc\xaf\x27\x1c", "7z archive"),
            (b"\x5d\x00\x00", "lzma archive"),
            (b"Rar!", "rar archive"),
        ];
        if let Some((_, k)) = EXEC.iter().find(|(m, _)| bytes.starts_with(m)) {
            return BinKind::Executable(k);
        }
        // PE: "MZ" header whose e_lfanew points at "PE\0\0".
        if bytes.starts_with(b"MZ") && bytes.len() >= 0x40 {
            let off =
                u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
            if bytes.get(off..off + 4) == Some(b"PE\0\0") {
                return BinKind::Executable("Windows PE binary");
            }
        }
        if let Some((_, k)) = ARCHIVE.iter().find(|(m, _)| bytes.starts_with(m)) {
            return BinKind::Archive(k);
        }
        BinKind::Other
    }
}

#[derive(Debug, Clone)]
pub enum Content {
    Text(String),
    Binary { size: usize, kind: BinKind },
    TooLarge { size: usize, kind: BinKind },
}

impl Content {
    pub fn from_bytes(bytes: Vec<u8>) -> Content {
        Content::from_bytes_limited(bytes, MAX_FILE_BYTES)
    }

    /// Like [`Content::from_bytes`] with an explicit size limit (see [`max_bytes_for`]).
    pub fn from_bytes_limited(bytes: Vec<u8>, max: usize) -> Content {
        let kind = BinKind::sniff(&bytes);
        if bytes.len() > max {
            return Content::TooLarge {
                size: bytes.len(),
                kind,
            };
        }
        let probe = &bytes[..bytes.len().min(8000)];
        if probe.contains(&0) || matches!(kind, BinKind::Executable(_) | BinKind::Archive(_)) {
            return Content::Binary {
                size: bytes.len(),
                kind,
            };
        }
        // Invalid UTF-8 is still analyzed (lossily): refusing it would be an easy bypass.
        match String::from_utf8(bytes) {
            Ok(s) => Content::Text(s),
            Err(e) => Content::Text(String::from_utf8_lossy(e.as_bytes()).into_owned()),
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Content::Text(s) => Some(s),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileChange {
    pub path: String,
    pub old_path: Option<String>,
    pub status: ChangeStatus,
    pub base: Option<Content>,
    pub head: Option<Content>,
}

#[derive(Debug, Clone, Default)]
pub struct ChangeSet {
    pub meta: PrMeta,
    pub files: Vec<FileChange>,
    /// Directories referenced as local actions (`uses: ./dir`) by any workflow or action in
    /// the head revision. `None` when the loader could not see the whole head tree.
    pub local_actions: Option<BTreeSet<String>>,
    /// The repository policy as it exists in the **base** revision (never the head).
    pub policy: Option<(String, String)>,
    /// Unchanged manifests with install scripts (`package.json`, `composer.json`) in the
    /// head revision, from the directories of changed files and their parents. They tell
    /// the engine which changed files run at install time.
    pub context_manifests: Vec<(String, String)>,
}

const CONTEXT_MANIFESTS: &[&str] = &["package.json", "composer.json"];

/// Manifest paths that could wire up a changed file, excluding files already changed.
fn context_manifest_paths(files: &[FileChange]) -> Vec<String> {
    let changed: BTreeSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    for f in files {
        let mut d = f.path.as_str();
        while let Some((parent, _)) = d.rsplit_once('/') {
            dirs.insert(parent.to_string());
            d = parent;
        }
        dirs.insert(String::new());
    }
    let mut out = Vec::new();
    for d in dirs {
        for m in CONTEXT_MANIFESTS {
            let p = if d.is_empty() {
                m.to_string()
            } else {
                format!("{d}/{m}")
            };
            if !changed.contains(p.as_str()) {
                out.push(p);
            }
        }
    }
    out
}

/// Extract `uses: ./dir` references from workflow or action YAML.
pub fn local_action_refs(text: &str, out: &mut BTreeSet<String>) {
    static USES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?m)\buses\s*:\s*['"]?\./([^\s'"@#]*)"#).expect("regex")
    });
    for c in USES.captures_iter(text) {
        let dir = c[1].trim_end_matches('/').to_string();
        out.insert(dir);
    }
}

fn is_actionish(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    name == "action.yml"
        || name == "action.yaml"
        || (lower.starts_with(".github/workflows/")
            && (name.ends_with(".yml") || name.ends_with(".yaml")))
}

/// Load a corpus fixture: `pr.json` plus `base/` and `head/` trees.
pub fn load_fixture(dir: &Path) -> Result<ChangeSet> {
    let meta: PrMeta = serde_json::from_str(
        &std::fs::read_to_string(dir.join("pr.json"))
            .with_context(|| format!("reading {}", dir.join("pr.json").display()))?,
    )
    .with_context(|| format!("parsing {}", dir.join("pr.json").display()))?;
    let base_root = dir.join("base");
    let head_root = dir.join("head");
    let mut paths = BTreeSet::new();
    for root in [&base_root, &head_root] {
        if root.is_dir() {
            walk(root, root, &mut paths)?;
        }
    }
    let mut files = Vec::new();
    for rel in paths {
        let read = |root: &Path| -> Result<Option<Vec<u8>>> {
            let p = root.join(&rel);
            if p.is_file() {
                Ok(Some(std::fs::read(&p)?))
            } else {
                Ok(None)
            }
        };
        let base = read(&base_root)?;
        let head = read(&head_root)?;
        let status = match (&base, &head) {
            (None, Some(_)) => ChangeStatus::Added,
            (Some(_), None) => ChangeStatus::Deleted,
            (Some(b), Some(h)) if b == h => continue,
            _ => ChangeStatus::Modified,
        };
        let max = max_bytes_for(&rel);
        files.push(FileChange {
            path: rel,
            old_path: None,
            status,
            base: base.map(|b| Content::from_bytes_limited(b, max)),
            head: head.map(|b| Content::from_bytes_limited(b, max)),
        });
    }
    let mut refs = BTreeSet::new();
    if head_root.is_dir() {
        let mut all = BTreeSet::new();
        walk(&head_root, &head_root, &mut all)?;
        for rel in all.iter().filter(|p| is_actionish(p)) {
            if let Ok(t) = std::fs::read_to_string(head_root.join(rel)) {
                local_action_refs(&t, &mut refs);
            }
        }
    }
    let policy = crate::policy::POLICY_PATHS.iter().find_map(|p| {
        std::fs::read_to_string(base_root.join(p))
            .ok()
            .map(|t| (p.to_string(), t))
    });
    let context_manifests = context_manifest_paths(&files)
        .into_iter()
        .filter_map(|p| {
            std::fs::read_to_string(head_root.join(&p))
                .ok()
                .map(|t| (p, t))
        })
        .collect();
    Ok(ChangeSet {
        meta,
        files,
        local_actions: Some(refs),
        policy,
        context_manifests,
    })
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeSet<String>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let path = entry.path();
        if ty.is_dir() {
            walk(root, &path, out)?;
        } else if ty.is_file() {
            let rel = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
    Ok(())
}

/// Load the changes between two revisions of a local git repository, the way a pull
/// request would show them (`base...head`, i.e. relative to the merge base).
/// Only reads objects: nothing is checked out and no diff drivers or textconv run.
pub fn load_git(repo: &Path, base: &str, head: &str, mut meta: PrMeta) -> Result<ChangeSet> {
    let git = Git {
        repo: repo.to_path_buf(),
    };
    let head_sha = git.rev(head)?;
    let base_sha = git.rev(base)?;
    let merge_base = git
        .run(&["merge-base", &base_sha, &head_sha])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| base_sha.clone());

    let raw = git.run_bytes(&[
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--name-status",
        "-z",
        "-M",
        &merge_base,
        &head_sha,
    ])?;
    let fields: Vec<String> = raw
        .split(|b| *b == 0)
        .filter(|f| !f.is_empty())
        .map(|f| String::from_utf8_lossy(f).into_owned())
        .collect();

    let mut files = Vec::new();
    let mut i = 0;
    while i < fields.len() {
        let status = fields[i].clone();
        let code = status.chars().next().unwrap_or('M');
        let (old_path, path, step) = if matches!(code, 'R' | 'C') {
            (
                Some(fields.get(i + 1).cloned().unwrap_or_default()),
                fields.get(i + 2).cloned(),
                3,
            )
        } else {
            (None, fields.get(i + 1).cloned(), 2)
        };
        i += step;
        let Some(path) = path else {
            bail!("malformed git diff output")
        };
        let (status, base_path) = match code {
            'A' => (ChangeStatus::Added, None),
            'D' => (ChangeStatus::Deleted, Some(path.clone())),
            'R' => (ChangeStatus::Renamed, old_path.clone()),
            'C' => (ChangeStatus::Added, None),
            _ => (ChangeStatus::Modified, Some(path.clone())),
        };
        let base = base_path.as_ref().map(|p| git.content(&merge_base, p));
        let head = if status == ChangeStatus::Deleted {
            None
        } else {
            Some(git.content(&head_sha, &path))
        };
        files.push(FileChange {
            path,
            old_path,
            status,
            base,
            head,
        });
    }

    if meta.title.is_empty() {
        meta.title = git
            .run(&["log", "-1", "--format=%s", &head_sha])?
            .trim()
            .to_string();
    }
    if meta.author.is_empty() {
        meta.author = git
            .run(&["log", "-1", "--format=%ae", &head_sha])?
            .trim()
            .to_string();
    }
    // Every workflow and action in the head tree, to know which local actions are used.
    let local_actions = git
        .run_bytes(&["ls-tree", "-r", "-z", "--name-only", &head_sha])
        .ok()
        .map(|listing| {
            let mut refs = BTreeSet::new();
            for p in listing.split(|b| *b == 0).filter(|p| !p.is_empty()) {
                let p = String::from_utf8_lossy(p);
                if is_actionish(&p)
                    && let Content::Text(t) = git.content(&head_sha, &p)
                {
                    local_action_refs(&t, &mut refs);
                }
            }
            refs
        });
    // Policy from the base revision the PR targets (not the merge base, which can be an
    // old commit with an older policy). The PR's own edits never apply to itself.
    let policy = crate::policy::POLICY_PATHS.iter().find_map(|p| {
        match git.content(&base_sha, p) {
            Content::Text(t) => Some((p.to_string(), t)),
            _ => None, // missing paths come back as non-text
        }
    });
    let context_manifests = context_manifest_paths(&files)
        .into_iter()
        .filter_map(|p| match git.content(&head_sha, &p) {
            Content::Text(t) => Some((p, t)),
            _ => None,
        })
        .collect();
    Ok(ChangeSet {
        meta,
        files,
        local_actions,
        policy,
        context_manifests,
    })
}

struct Git {
    repo: PathBuf,
}

impl Git {
    fn run_bytes(&self, args: &[&str]) -> Result<Vec<u8>> {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(["-c", "core.quotePath=false", "--no-pager"])
            .args(args)
            .output()
            .context("running git")?;
        if !out.status.success() {
            bail!(
                "git {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(out.stdout)
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.run_bytes(args)?).into_owned())
    }

    fn rev(&self, rev: &str) -> Result<String> {
        if rev.starts_with('-') {
            bail!("invalid revision {rev:?}");
        }
        Ok(self
            .run(&[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{rev}^{{commit}}"),
            ])?
            .trim()
            .to_string())
    }

    /// Content of `path` at `sha`. Entries that are not blobs (e.g. submodule commits)
    /// are reported as binary so they are never silently skipped.
    fn content(&self, sha: &str, path: &str) -> Content {
        match self.run_bytes(&["cat-file", "blob", &format!("{sha}:{path}")]) {
            Ok(bytes) => Content::from_bytes_limited(bytes, max_bytes_for(path)),
            Err(_) => Content::Binary {
                size: 0,
                kind: BinKind::Other,
            },
        }
    }
}
