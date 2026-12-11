//! The platform-neutral input to the engine: PR metadata plus the base and head content
//! of every changed file. Loaders never execute anything from the change being scanned.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Files larger than this are not analyzed (and are reported as unanalyzed).
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;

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

#[derive(Debug, Clone)]
pub enum Content {
    Text(String),
    Binary { size: usize },
    TooLarge { size: usize },
}

impl Content {
    pub fn from_bytes(bytes: Vec<u8>) -> Content {
        if bytes.len() > MAX_FILE_BYTES {
            return Content::TooLarge { size: bytes.len() };
        }
        let probe = &bytes[..bytes.len().min(8000)];
        if probe.contains(&0) {
            return Content::Binary { size: bytes.len() };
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
        files.push(FileChange {
            path: rel,
            old_path: None,
            status,
            base: base.map(Content::from_bytes),
            head: head.map(Content::from_bytes),
        });
    }
    Ok(ChangeSet { meta, files })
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
        .unwrap_or(base_sha);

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
    Ok(ChangeSet { meta, files })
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
            Ok(bytes) => Content::from_bytes(bytes),
            Err(_) => Content::Binary { size: 0 },
        }
    }
}
