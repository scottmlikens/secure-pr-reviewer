//! Classifies changed files by the role they play. Roles decide which analyzers run and
//! how severe a capability change is (the same `curl` means different things in a docs
//! file, a test, and a CI workflow).

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileRole {
    /// `.github/workflows/*.yml`: executed by GitHub Actions.
    Workflow,
    /// `action.yml` / `action.yaml`: a (possibly composite) action definition.
    Action,
    /// pr-intent's own policy files.
    PolicyFile,
    /// CODEOWNERS, dependabot/renovate config, .gitmodules, ...
    RepoConfig,
    /// Instructions consumed by AI coding agents (CLAUDE.md, .cursor/rules, ...).
    AgentConfig,
    /// Files executed implicitly at install/build/test/IDE-open time.
    Hook,
    /// Scripts and config for CI systems other than workflow YAML.
    CiScript,
    BuildFile,
    Manifest,
    Lockfile,
    Test,
    Fixture,
    Docs,
    Vendored,
    Generated,
    Source,
    Other,
}

impl FileRole {
    pub fn as_str(self) -> &'static str {
        match self {
            FileRole::Workflow => "workflow",
            FileRole::Action => "action",
            FileRole::PolicyFile => "policy-file",
            FileRole::RepoConfig => "repo-config",
            FileRole::AgentConfig => "agent-config",
            FileRole::Hook => "hook",
            FileRole::CiScript => "ci-script",
            FileRole::BuildFile => "build-file",
            FileRole::Manifest => "manifest",
            FileRole::Lockfile => "lockfile",
            FileRole::Test => "test",
            FileRole::Fixture => "fixture",
            FileRole::Docs => "docs",
            FileRole::Vendored => "vendored",
            FileRole::Generated => "generated",
            FileRole::Source => "source",
            FileRole::Other => "other",
        }
    }

    /// Roles whose content is executed automatically, without anyone calling it.
    pub fn executes_implicitly(self) -> bool {
        matches!(
            self,
            FileRole::Workflow
                | FileRole::Action
                | FileRole::Hook
                | FileRole::CiScript
                | FileRole::BuildFile
        )
    }
}

pub fn classify(path: &str) -> FileRole {
    let path = path.trim_start_matches("./");
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    let dir_has =
        |seg: &str| lower.starts_with(&format!("{seg}/")) || lower.contains(&format!("/{seg}/"));

    if is_policy_file(&lower) {
        return FileRole::PolicyFile;
    }
    if let Some(rest) = lower.strip_prefix(".github/workflows/")
        && !rest.contains('/')
        && (rest.ends_with(".yml") || rest.ends_with(".yaml"))
    {
        return FileRole::Workflow;
    }
    if name == "action.yml" || name == "action.yaml" {
        return FileRole::Action;
    }
    // Test data: a package.json, Makefile or agent config under fixtures/ is not something
    // the repository runs. conftest.py under fixtures/ is the exception: pytest loads it
    // wherever tests are collected (but not from testdata/ or corpus/ trees).
    let data_dir = is_data_dir(&lower);
    let fixture_dir = data_dir || dir_has("fixtures") || dir_has("__fixtures__");
    if fixture_dir && (name != "conftest.py" || data_dir) {
        return FileRole::Fixture;
    }
    if is_agent_config(&lower, name) {
        return FileRole::AgentConfig;
    }
    if is_hook(&lower, name, &dir_has) {
        return FileRole::Hook;
    }
    if is_ci_script(&lower, name, &dir_has) {
        return FileRole::CiScript;
    }
    if is_repo_config(&lower, name) {
        return FileRole::RepoConfig;
    }
    if LOCKFILES.contains(&name) {
        return FileRole::Lockfile;
    }
    if MANIFESTS.contains(&name)
        || name.ends_with(".gemspec")
        || name.ends_with(".csproj")
        || (name.starts_with("requirements") && name.ends_with(".txt"))
    {
        return FileRole::Manifest;
    }
    if is_build_file(name) {
        return FileRole::BuildFile;
    }
    if dir_has("vendor")
        || dir_has("_vendor")
        || dir_has("vendored")
        || dir_has("third_party")
        || dir_has("third-party")
        || dir_has("node_modules")
    {
        return FileRole::Vendored;
    }
    if dir_has("dist")
        || name.ends_with(".min.js")
        || name.ends_with(".min.css")
        || name.ends_with(".pb.go")
        || name.contains("_generated.")
        || name.contains(".generated.")
    {
        return FileRole::Generated;
    }
    if name.ends_with(".snap") {
        return FileRole::Fixture;
    }
    if is_test(name, &dir_has) {
        return FileRole::Test;
    }
    if is_docs(&lower, name, &dir_has) {
        return FileRole::Docs;
    }
    if let Some(ext) = name.rsplit_once('.').map(|(_, e)| e)
        && SOURCE_EXTS.contains(&ext)
    {
        return FileRole::Source;
    }
    FileRole::Other
}

/// Directories that hold sample data by convention (Go ignores `testdata/`; `corpus/` is
/// fuzzing or detection samples). Unlike `fixtures/`, nothing in them is imported as code.
pub fn is_data_dir(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    ["testdata", "test-data", "__snapshots__", "corpus"]
        .iter()
        .any(|d| lower.starts_with(&format!("{d}/")) || lower.contains(&format!("/{d}/")))
}

fn is_policy_file(lower: &str) -> bool {
    matches!(
        lower,
        ".github/pr-intent.yml" | ".github/pr-intent.yaml" | ".pr-intent.yml" | ".pr-intent.yaml"
    ) || lower.starts_with(".github/pr-intent/")
}

fn is_agent_config(lower: &str, name: &str) -> bool {
    matches!(
        name,
        "claude.md"
            | "claude.local.md"
            | "agents.md"
            | "gemini.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
            | "copilot-instructions.md"
            | ".mcp.json"
    ) || [
        ".claude/",
        ".cursor/",
        ".gemini/",
        ".windsurf/",
        ".clinerules/",
        ".roo/",
        ".continue/",
    ]
    .iter()
    .any(|d| lower.starts_with(d) || lower.contains(&format!("/{d}")))
        || lower.starts_with(".github/instructions/")
        || lower.starts_with(".github/prompts/")
}

fn is_hook(lower: &str, name: &str, dir_has: &dyn Fn(&str) -> bool) -> bool {
    const NAMES: &[&str] = &[
        "conftest.py",
        "setup.py",
        "sitecustomize.py",
        "usercustomize.py",
        "build.rs",
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        ".pnpmfile.cjs",
        "binding.gyp",
        ".envrc",
        ".pre-commit-config.yaml",
        ".pre-commit-hooks.yaml",
        "init.gradle",
        "gradle-wrapper.properties",
        "gradle-wrapper.jar",
        ".gitattributes",
    ];
    // JS/TS tool configs are modules that run whenever the tool runs.
    const EXEC_CONFIG_PREFIXES: &[&str] = &[
        "next.config.",
        "vite.config.",
        "vitest.config.",
        "webpack.config.",
        "jest.config.",
        "eslint.config.",
        ".eslintrc.js",
        ".eslintrc.cjs",
        "postcss.config.",
        "babel.config.",
        "rollup.config.",
        "svelte.config.",
        "nuxt.config.",
        "astro.config.",
        "playwright.config.",
        "tailwind.config.",
        "karma.conf.",
        "gulpfile.",
        "gruntfile.",
    ];
    NAMES.contains(&name)
        || name.ends_with(".pth")
        || EXEC_CONFIG_PREFIXES.iter().any(|p| name.starts_with(p))
        || dir_has(".husky")
        || dir_has(".githooks")
        || dir_has(".devcontainer")
        || dir_has(".mvn")
        || lower.starts_with(".cargo/config")
        || lower.contains("/.cargo/config")
        || lower.ends_with(".vscode/tasks.json")
        || lower.ends_with(".vscode/settings.json")
        || lower.ends_with(".vscode/launch.json")
}

fn is_ci_script(lower: &str, name: &str, dir_has: &dyn Fn(&str) -> bool) -> bool {
    lower.starts_with(".github/scripts/")
        || lower.starts_with(".github/actions/")
        || lower.starts_with(".github/workflows/")
        || dir_has(".circleci")
        || dir_has(".buildkite")
        || lower.starts_with("ci/")
        || lower.starts_with(".ci/")
        || lower.starts_with("scripts/ci/")
        || matches!(
            name,
            ".gitlab-ci.yml"
                | "jenkinsfile"
                | "azure-pipelines.yml"
                | ".travis.yml"
                | "bitbucket-pipelines.yml"
                | "cloudbuild.yaml"
                | "cloudbuild.yml"
                | "vercel.json"
                | "netlify.toml"
                | "appveyor.yml"
                | ".drone.yml"
        )
}

fn is_repo_config(lower: &str, name: &str) -> bool {
    name == "codeowners"
        || matches!(
            name,
            ".gitmodules" | ".gitignore" | "renovate.json" | "renovate.json5" | ".renovaterc"
        )
        || lower == ".github/dependabot.yml"
        || lower == ".github/dependabot.yaml"
        || lower == "security.md"
        || lower == ".github/security.md"
}

fn is_build_file(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "makefile",
        "gnumakefile",
        "makefile.am",
        "makefile.in",
        "cmakelists.txt",
        "configure",
        "configure.ac",
        "configure.in",
        "meson.build",
        "dockerfile",
        "containerfile",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "pom.xml",
        "build.xml",
        "build",
        "build.bazel",
        "workspace",
        "module.bazel",
        "justfile",
        "taskfile.yml",
        "taskfile.yaml",
        "rakefile",
        "noxfile.py",
        "tox.ini",
        "magefile.go",
        "compose.yml",
        "compose.yaml",
    ];
    NAMES.contains(&name)
        || name.ends_with(".mk")
        || name.ends_with(".cmake")
        || name.ends_with(".m4")
        || name.ends_with(".bzl")
        || name.ends_with(".dockerfile")
        || name.starts_with("dockerfile.")
        || (name.starts_with("docker-compose")
            && (name.ends_with(".yml") || name.ends_with(".yaml")))
}

fn is_test(name: &str, dir_has: &dyn Fn(&str) -> bool) -> bool {
    name.ends_with("_test.go")
        || (name.starts_with("test_") && name.ends_with(".py"))
        || name.ends_with("_test.py")
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.ends_with("_spec.rb")
        || dir_has("test")
        || dir_has("tests")
        || dir_has("__tests__")
        || dir_has("spec")
        || dir_has("e2e")
}

fn is_docs(lower: &str, name: &str, dir_has: &dyn Fn(&str) -> bool) -> bool {
    const DOC_EXTS: &[&str] = &["md", "markdown", "mdx", "rst", "adoc", "asciidoc", "txt"];
    const IMG_EXTS: &[&str] = &["png", "jpg", "jpeg", "gif", "svg", "webp", "ico"];
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    DOC_EXTS.contains(&ext)
        || [
            "license",
            "licence",
            "copying",
            "notice",
            "authors",
            "contributors",
        ]
        .iter()
        .any(|n| name == *n || name.starts_with(&format!("{n}.")))
        || ((dir_has("docs") || dir_has("doc") || lower.starts_with("website/"))
            && (DOC_EXTS.contains(&ext) || IMG_EXTS.contains(&ext)))
}

const LOCKFILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "cargo.lock",
    "go.sum",
    "poetry.lock",
    "uv.lock",
    "pipfile.lock",
    "pdm.lock",
    "gemfile.lock",
    "composer.lock",
    "packages.lock.json",
    "gradle.lockfile",
    "flake.lock",
    "mix.lock",
    "pubspec.lock",
    "package.resolved",
];

const MANIFESTS: &[&str] = &[
    "package.json",
    "cargo.toml",
    "go.mod",
    "go.work",
    "pyproject.toml",
    "setup.cfg",
    "pipfile",
    "gemfile",
    "composer.json",
    "packages.config",
    "pubspec.yaml",
    "mix.exs",
    "deno.json",
    "deno.jsonc",
    "flake.nix",
];

const SOURCE_EXTS: &[&str] = &[
    "go", "rs", "js", "mjs", "cjs", "ts", "mts", "cts", "tsx", "jsx", "py", "rb", "java", "kt",
    "kts", "scala", "c", "h", "cc", "cpp", "cxx", "hpp", "cs", "php", "swift", "m", "mm", "sh",
    "bash", "zsh", "ps1", "psm1", "pl", "pm", "lua", "ex", "exs", "erl", "hs", "ml", "r", "jl",
    "dart", "vue", "svelte", "sql", "tf", "hcl", "nix", "groovy", "zig", "nim", "v", "sol",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles() {
        let cases = [
            (".github/workflows/ci.yml", FileRole::Workflow),
            (".github/workflows/nested/ci.yml", FileRole::CiScript),
            (".github/actions/acctest/action.yml", FileRole::Action),
            ("action.yaml", FileRole::Action),
            (".github/pr-intent.yml", FileRole::PolicyFile),
            ("CLAUDE.md", FileRole::AgentConfig),
            (".cursor/rules/setup.mdc", FileRole::AgentConfig),
            (".claude/settings.json", FileRole::AgentConfig),
            ("tests/conftest.py", FileRole::Hook),
            ("next.config.ts", FileRole::Hook),
            (".vscode/tasks.json", FileRole::Hook),
            ("site-packages/evil.pth", FileRole::Hook),
            ("build.rs", FileRole::Hook),
            (".github/CODEOWNERS", FileRole::RepoConfig),
            ("Cargo.lock", FileRole::Lockfile),
            ("package.json", FileRole::Manifest),
            ("requirements-dev.txt", FileRole::Manifest),
            ("Makefile", FileRole::BuildFile),
            ("m4/build-to-host.m4", FileRole::BuildFile),
            ("Dockerfile.ci", FileRole::BuildFile),
            ("vendor/github.com/x/y.go", FileRole::Vendored),
            ("dist/index.js", FileRole::Generated),
            ("tests/files/bad-3-corrupt_lzma2.xz", FileRole::Test),
            ("internal/testdata/blob.bin", FileRole::Fixture),
            ("corpus/malicious/x/head/package.json", FileRole::Fixture),
            ("tests/fixtures/conftest.py", FileRole::Hook),
            ("corpus/x/head/tests/conftest.py", FileRole::Fixture),
            ("corpus/x/head/CLAUDE.md", FileRole::Fixture),
            ("internal/zz_probe_test.go", FileRole::Test),
            ("README.md", FileRole::Docs),
            ("docs/img/logo.png", FileRole::Docs),
            ("src/main.rs", FileRole::Source),
            ("assets/font.woff2", FileRole::Other),
        ];
        for (path, want) in cases {
            assert_eq!(classify(path), want, "{path}");
        }
    }
}
