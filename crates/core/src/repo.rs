//! One revision of the repository, as far as its scripts are concerned: the files that CI
//! starts from and what they run. Lets an analyzer follow `./scripts/build.sh`,
//! `make tools` or `npm run build` into the file that has the commands.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::analyzers::hooks::{MakeRule, make_rules};
use crate::changeset::{ChangeSet, Content};

/// Most recipes of a makefile that one `make` command is followed into.
const MAX_RULES: usize = 200;

#[derive(Debug, Default)]
pub struct RepoView {
    files: HashMap<String, String>,
    by_name: HashMap<String, Vec<String>>,
    /// Addresses each file downloads and runs on its own (see [`RepoView::remember`]).
    alone: Mutex<HashMap<String, Arc<HashSet<String>>>>,
}

/// Commands found in a file, with the line each starts on.
pub type Commands = Vec<(usize, String)>;

impl RepoView {
    pub fn new(files: HashMap<String, String>) -> Self {
        let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
        for path in files.keys() {
            by_name
                .entry(file_name(path).to_string())
                .or_default()
                .push(path.clone());
        }
        RepoView {
            files,
            by_name,
            alone: Mutex::default(),
        }
    }

    /// The repository before and after the change.
    pub fn both(cs: &ChangeSet) -> (Arc<RepoView>, Arc<RepoView>) {
        let side = |head: bool| {
            let mut files: HashMap<String, String> = cs
                .context_scripts
                .iter()
                .map(|(p, t)| (p.clone(), t.clone()))
                .collect();
            for f in &cs.files {
                let (path, content) = if head {
                    (&f.path, &f.head)
                } else {
                    (f.old_path.as_ref().unwrap_or(&f.path), &f.base)
                };
                if let Some(t) = content.as_ref().and_then(Content::text) {
                    files.insert(path.clone(), t.to_string());
                }
            }
            Arc::new(RepoView::new(files))
        };
        (side(false), side(true))
    }

    pub fn paths(&self) -> impl Iterator<Item = &String> {
        self.files.keys()
    }

    pub fn get(&self, path: &str) -> Option<&str> {
        self.files.get(path).map(String::as_str)
    }

    /// The repository file that `path`, as written in a script, most likely is. `near` is
    /// the directory of that script. The place a script runs in is often unknown
    /// (`$ROOT/ci/run.sh`, `/work/ci/run.sh` in a container), so the end of the path counts.
    pub fn resolve(&self, path: &str, near: &str) -> Option<&str> {
        let exact = |p: &str| self.files.get_key_value(p).map(|(k, _)| k.as_str());
        if path.is_empty() || path.contains("://") {
            return None;
        }
        if let Some(p) = exact(path) {
            return Some(p);
        }
        // Programs of the system, not files of the repository with the same name.
        const SYSTEM: &[&str] = &[
            "/usr/", "/bin/", "/sbin/", "/opt/", "/etc/", "/snap/", "~/.",
        ];
        if SYSTEM.iter().any(|s| path.starts_with(s)) {
            return None;
        }
        if !near.is_empty()
            && let Some(p) = exact(&format!("{near}/{path}"))
        {
            return Some(p);
        }
        let mut rest = path;
        while let Some((_, tail)) = rest.split_once('/') {
            rest = tail;
            if rest.contains('/')
                && let Some(p) = exact(rest)
            {
                return Some(p);
            }
        }
        match self.by_name.get(file_name(path)).map(Vec::as_slice) {
            Some([only]) => Some(only),
            _ => None,
        }
    }

    /// What `npm run NAME` runs in `dir`: the manifest, and the script with its `pre` and
    /// `post` scripts.
    pub fn npm_script(&self, dir: &str, name: &str) -> Option<(&str, Commands)> {
        let (path, text) = self.nearest(dir, &["package.json"])?;
        let manifest: Value = serde_json::from_str(text).ok()?;
        let scripts = manifest.get("scripts")?.as_object()?;
        let line = |key: &str| {
            let quoted = format!("\"{key}\"");
            text.lines()
                .position(|l| l.contains(&quoted))
                .map_or(1, |i| i + 1)
        };
        let found: Commands = [
            format!("pre{name}"),
            name.to_string(),
            format!("post{name}"),
        ]
        .iter()
        .filter_map(|k| Some((line(k), scripts.get(k)?.as_str()?.to_string())))
        .collect();
        (!found.is_empty()).then_some((path, found))
    }

    /// Every script of a `package.json`.
    pub fn npm_commands(&self, path: &str) -> Vec<String> {
        let manifest: Option<Value> = self.get(path).and_then(|t| serde_json::from_str(t).ok());
        let scripts = manifest
            .as_ref()
            .and_then(|m| m.get("scripts")?.as_object());
        let commands = scripts.into_iter().flat_map(|s| s.values());
        commands
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    }

    /// What `make -C DIR -f FILE TARGETS…` runs, dependencies first.
    pub fn make(
        &self,
        dir: &str,
        file: Option<&str>,
        targets: &[&str],
        variables: &HashMap<String, String>,
    ) -> Option<(&str, Commands)> {
        let (path, text) = match file {
            Some(f) => {
                let path = self.resolve(&join(dir, f), dir)?;
                (path, self.get(path)?)
            }
            None => ["GNUmakefile", "makefile", "Makefile"]
                .iter()
                .find_map(|n| self.files.get_key_value(&join(dir, n)))
                .map(|(k, v)| (k.as_str(), v.as_str()))?,
        };
        let (rules, _) = make_rules(text, variables);
        let first = rules
            .iter()
            .flat_map(|r| &r.names)
            .find(|n| !n.starts_with('.'));
        let wanted: Vec<&str> = if targets.is_empty() {
            first.map(String::as_str).into_iter().collect()
        } else {
            targets.to_vec()
        };
        let mut out = Commands::new();
        let mut seen = HashSet::new();
        for t in wanted {
            collect_recipes(&rules, t, &mut seen, &mut out);
        }
        Some((path, out))
    }

    /// `dir` or the closest directory above it that has one of these files.
    fn nearest(&self, dir: &str, names: &[&str]) -> Option<(&str, &str)> {
        let mut dir = dir;
        loop {
            for n in names {
                if let Some((k, v)) = self.files.get_key_value(&join(dir, n)) {
                    return Some((k, v));
                }
            }
            if dir.is_empty() {
                return None;
            }
            dir = dir.rsplit_once('/').map_or("", |(d, _)| d);
        }
    }

    /// The addresses that `file` downloads and runs whoever calls it, computed once.
    pub fn remember(
        &self,
        file: &str,
        compute: impl FnOnce() -> HashSet<String>,
    ) -> Arc<HashSet<String>> {
        if let Some(known) = self.lock().get(file) {
            return known.clone();
        }
        // Scripts can call each other in a circle; the inner one then finds this.
        self.lock().insert(file.to_string(), Arc::default());
        let found = Arc::new(compute());
        self.lock().insert(file.to_string(), found.clone());
        found
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<HashSet<String>>>> {
        self.alone.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn collect_recipes(
    rules: &[MakeRule],
    target: &str,
    seen: &mut HashSet<String>,
    out: &mut Commands,
) {
    if seen.len() >= MAX_RULES || !seen.insert(target.to_string()) {
        return;
    }
    for r in rules.iter().filter(|r| r.names.iter().any(|n| n == target)) {
        for d in &r.deps {
            collect_recipes(rules, d, seen, out);
        }
        out.extend(r.recipes.iter().cloned());
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(files: &[(&str, &str)]) -> RepoView {
        RepoView::new(
            files
                .iter()
                .map(|(p, t)| (p.to_string(), t.to_string()))
                .collect(),
        )
    }

    #[test]
    fn paths_resolve_to_repository_files() {
        let r = repo(&[
            ("ci/run.sh", ""),
            ("ci/lib/a.sh", ""),
            ("x/same", ""),
            ("y/same", ""),
        ]);
        assert_eq!(r.resolve("ci/run.sh", ""), Some("ci/run.sh"));
        assert_eq!(r.resolve("lib/a.sh", "ci"), Some("ci/lib/a.sh"));
        assert_eq!(r.resolve("$ROOT/ci/run.sh", ""), Some("ci/run.sh"));
        assert_eq!(r.resolve("/work/ci/run.sh", ""), Some("ci/run.sh"));
        assert_eq!(r.resolve("run.sh", "other"), Some("ci/run.sh"));
        assert_eq!(r.resolve("same", ""), None, "two files have this name");
        assert_eq!(r.resolve("/usr/bin/run.sh", ""), None);
        assert_eq!(r.resolve("https://x.example/ci/run.sh", ""), None);
    }

    #[test]
    fn npm_and_make_commands() {
        let r = repo(&[
            (
                "package.json",
                "{\"scripts\": {\n\"prebuild\": \"a\",\n\"build\": \"b\"}}",
            ),
            (
                "Makefile",
                "URL ?= https://a.example\nall: tool\n\techo all\ntool: ; \ntool other:\n\tcurl $(URL)\n",
            ),
        ]);
        let (path, found) = r
            .npm_script("packages/web", "build")
            .expect("nearest manifest");
        assert_eq!(path, "package.json");
        assert_eq!(found, [(2, "a".to_string()), (3, "b".to_string())]);
        assert!(r.npm_script("", "missing").is_none());
        let none = HashMap::new();
        let (_, found) = r.make("", None, &[], &none).expect("makefile");
        let texts: Vec<&str> = found.iter().map(|(_, c)| c.as_str()).collect();
        assert_eq!(texts, ["curl https://a.example", "echo all"]);
        let set = HashMap::from([("URL".to_string(), "https://b.example".to_string())]);
        let (_, found) = r.make("", None, &["other"], &set).expect("makefile");
        assert_eq!(found[0].1, "curl https://b.example");
    }
}
