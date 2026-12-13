//! The AI review adapters in `action/llm/`, run against a fake provider on this machine.
//! They need `bash`, `curl` and `jq`, which GitHub's runners have.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

#[derive(Debug, Clone)]
struct Request {
    path: String,
    headers: Vec<String>,
    body: Value,
}

impl Request {
    fn has_header(&self, h: &str) -> bool {
        self.headers.iter().any(|x| x.eq_ignore_ascii_case(h))
    }
}

/// Gives these answers (status, headers, body) in order and keeps the requests.
fn provider(answers: Vec<(u16, &'static str, Value)>) -> (String, Arc<Mutex<Vec<Request>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for (status, headers, body) in answers {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let mut reader = BufReader::new(stream);
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).expect("request");
                if line.trim().is_empty() {
                    break;
                }
                lines.push(line.trim().to_string());
            }
            let length = lines.iter().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())?
            });
            let mut content = vec![0; length.unwrap_or(0)];
            reader.read_exact(&mut content).expect("body");
            let path = lines[0].split(' ').nth(1).unwrap_or("").to_string();
            log.lock().expect("log").push(Request {
                path,
                headers: lines.split_off(1),
                body: serde_json::from_slice(&content).expect("JSON body"),
            });
            let body = body.to_string();
            let reply = format!(
                "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            reader.get_mut().write_all(reply.as_bytes()).expect("reply");
        }
    });
    (url, seen)
}

fn adapter(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../action/llm")
        .join(name)
}

struct Answer {
    ok: bool,
    out: String,
    err: String,
}

fn ask(name: &str, env: &[(&str, &str)]) -> Answer {
    let prompt = json!({
        "system": "Review.",
        "user": "+1 | eval(x)",
        "schema": {"type": "object", "additionalProperties": false, "required": ["b", "a"],
            "properties": {"b": {"type": "string", "maxLength": 300}, "a": {"type": "boolean"}}},
    });
    let mut child = Command::new(adapter(name))
        .env_remove("PR_INTENT_LLM_MODEL")
        .env("PR_INTENT_LLM_API_KEY", "test-key")
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the adapter");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin
        .write_all(prompt.to_string().as_bytes())
        .expect("write");
    drop(stdin);
    let o = child.wait_with_output().expect("wait");
    Answer {
        ok: o.status.success(),
        out: String::from_utf8_lossy(&o.stdout).trim().to_string(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn claude(stop: &str, text: &str) -> Value {
    json!({"stop_reason": stop, "content": [
        {"type": "thinking", "thinking": ""}, {"type": "text", "text": text}]})
}

fn gpt(text: Value) -> Value {
    json!({"choices": [{"finish_reason": "stop", "message": {"content": text, "refusal": null}}]})
}

/// Run an adapter with a `curl` that only records its request, for what depends on the
/// provider's real address.
fn recorded(name: &str, env: &[(&str, &str)], reply: &Value) -> (Answer, Value, String) {
    let dir = std::env::temp_dir().join(format!(
        "pr-intent-adapter-{}-{name}-{}",
        std::process::id(),
        env.len()
    ));
    std::fs::create_dir_all(&dir).expect("directory");
    let curl = "#!/bin/bash\nwhile (($#)); do case $1 in\n  -o) out=$2 ;;\n  -H) [[ $2 == @* ]] && cp \"${2#@}\" \"$RECORD/headers\" ;;\n  --data-binary) cp \"${2#@}\" \"$RECORD/body\" ;;\n  http*) echo \"$1\" >\"$RECORD/url\" ;;\nesac; shift; done\ncp \"$RECORD/reply\" \"$out\"; printf 200\n";
    std::fs::write(dir.join("curl"), curl).expect("curl");
    std::fs::write(dir.join("reply"), reply.to_string()).expect("reply");
    let chmod = Command::new("chmod")
        .arg("+x")
        .arg(dir.join("curl"))
        .status();
    assert!(chmod.expect("chmod").success());
    let path = format!("{}:{}", dir.display(), std::env::var("PATH").expect("PATH"));
    let record = dir.display().to_string();
    let mut all = vec![("PATH", path.as_str()), ("RECORD", record.as_str())];
    all.extend(env);
    let answer = ask(name, &all);
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
    let body = serde_json::from_str(&read("body")).unwrap_or(Value::Null);
    let sent = format!("{}{}", read("url"), read("headers"));
    std::fs::remove_dir_all(&dir).ok();
    (answer, body, sent)
}

#[test]
fn anthropic_request_and_answer() {
    let (url, seen) = provider(vec![(200, "", claude("end_turn", "{\"b\":\"x\"}"))]);
    let env = [
        ("PR_INTENT_LLM_BASE_URL", url.as_str()),
        ("PR_INTENT_LLM_MODEL", "claude-haiku-5-5"),
        ("PR_INTENT_LLM_REASONING_EFFORT", "low"),
    ];
    let a = ask("anthropic.sh", &env);
    assert!(a.ok, "{}", a.err);
    assert_eq!(a.out, "{\"b\":\"x\"}");
    let r = seen.lock().expect("log")[0].clone();
    assert_eq!(r.path, "/v1/messages");
    assert!(r.has_header("x-api-key: test-key"), "{:?}", r.headers);
    assert!(r.has_header("anthropic-version: 2026-10-21"));
    assert_eq!(r.body["system"], "Review.");
    assert_eq!(
        r.body["messages"],
        json!([{"role": "user", "content": "+1 | eval(x)"}])
    );
    assert_eq!(r.body["output_config"]["effort"], "low");
    let format = &r.body["output_config"]["format"];
    assert_eq!(format["type"], "json_schema");
    // The API rejects length limits. Nothing else is taken out.
    assert_eq!(
        format["schema"]["properties"]["b"],
        json!({"type": "string"})
    );
    assert_eq!(format["schema"]["required"], json!(["b", "a"]));
    assert!(r.body.get("fallbacks").is_none(), "not for a gateway");
    assert!(r.body.get("tools").is_none() && r.body.get("temperature").is_none());
}

#[test]
fn anthropic_defaults_at_the_real_address() {
    let reply = claude("end_turn", "{}");
    let (a, body, sent) = recorded("anthropic.sh", &[], &reply);
    assert!(a.ok, "{}", a.err);
    assert!(
        sent.starts_with("https://api.anthropic.com/v1/messages\n"),
        "{sent}"
    );
    assert!(sent.contains("anthropic-beta: server-side-fallback-2026-07-01"));
    assert_eq!(body["model"], "claude-opus-5-5");
    assert_eq!(body["fallbacks"], "default");
    assert!(body["output_config"].get("effort").is_none());
    // Haiku has no fallback model.
    let haiku = [("PR_INTENT_LLM_MODEL", "claude-haiku-5-5")];
    let (_, body, sent) = recorded("anthropic.sh", &haiku, &reply);
    assert!(body.get("fallbacks").is_none() && !sent.contains("anthropic-beta"));
}

#[test]
fn anthropic_never_passes_off_a_failure_as_an_answer() {
    let error = |kind: &str| json!({"type": "error", "error": {"type": kind, "message": format!("about {kind}\nand more")}});
    let refused = json!({"stop_reason": "refusal", "content": []});
    let cases = [
        (vec![(200, "", refused)], "refusal"),
        (
            vec![(200, "", claude("max_tokens", "{\"b\":"))],
            "max_tokens",
        ),
        (
            vec![(401, "", error("authentication_error"))],
            "401: about authentication_error and more",
        ),
        (
            vec![(429, "retry-after: 86400\r\n", error("rate_limit_error"))],
            "429",
        ),
        (
            vec![(500, "x-should-retry: false\r\n", error("api_error"))],
            "500",
        ),
        (vec![(200, "", json!("not a message"))], ""),
    ];
    for (answers, want) in cases {
        let (url, seen) = provider(answers);
        let a = ask("anthropic.sh", &[("PR_INTENT_LLM_BASE_URL", &url)]);
        assert!(!a.ok && a.out.is_empty(), "{want}: {:?}", a.out);
        assert!(a.err.contains(want), "{want}: {}", a.err);
        assert!(!a.err.contains("test-key"));
        assert_eq!(seen.lock().expect("log").len(), 1, "{want}: not retried");
    }
}

#[test]
fn a_busy_provider_is_asked_again() {
    let busy = || {
        (
            529,
            "retry-after: 0\r\n",
            json!({"error": {"message": "overloaded"}}),
        )
    };
    let (url, seen) = provider(vec![busy(), busy(), (200, "", claude("end_turn", "{}"))]);
    let a = ask(
        "anthropic.sh",
        &[("PR_INTENT_LLM_BASE_URL", &format!("{url}/v1/"))],
    );
    assert!(a.ok, "{}", a.err);
    let seen = seen.lock().expect("log");
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[2].path, "/v1/messages", "`/v1` is not doubled");
}

#[test]
fn openai_itself_gets_no_temperature() {
    // Current OpenAI models reject it.
    let (a, body, sent) = recorded("openai.sh", &[], &gpt(json!("{\"b\":1}")));
    assert!(a.ok, "{}", a.err);
    assert_eq!(a.out, "{\"b\":1}");
    assert!(
        sent.starts_with("https://api.openai.com/v1/chat/completions\n"),
        "{sent}"
    );
    assert!(sent.contains("Authorization: Bearer test-key"));
    assert!(
        body["model"]
            .as_str()
            .is_some_and(|m| m.starts_with("gpt-"))
    );
    assert!(body.get("temperature").is_none());
    assert_eq!(body["response_format"]["json_schema"]["strict"], true);
}

#[test]
fn other_servers_are_asked_in_the_way_they_accept() {
    let no = |m: &str| (400, "", json!({"error": {"message": m}}));
    let (url, seen) = provider(vec![
        no("json_schema is not supported"),
        no("temperature is not supported"),
        no("json_schema is not supported"),
        (200, "", gpt(json!("{}"))),
    ]);
    let env = [
        ("PR_INTENT_LLM_BASE_URL", url.as_str()),
        ("PR_INTENT_LLM_MODEL", "m"),
    ];
    let a = ask("openai.sh", &env);
    assert!(a.ok, "{}", a.err);
    let seen = seen.lock().expect("log");
    let tried: Vec<(&str, bool)> = seen
        .iter()
        .map(|r| {
            (
                r.body["response_format"]["type"].as_str().unwrap_or(""),
                r.body.get("temperature").is_some(),
            )
        })
        .collect();
    assert_eq!(
        tried,
        [
            ("json_schema", true),
            ("json_object", true),
            ("json_schema", false),
            ("json_object", false)
        ]
    );
}

#[test]
fn openai_failures_are_not_answers() {
    let declined = json!({"choices": [{"finish_reason": "stop", "message": {"content": null, "refusal": "I can't help"}}]});
    for (answer, want) in [
        ((200, "", declined), "declined"),
        (
            (401, "", json!({"error": {"message": "Incorrect API key"}})),
            "401: Incorrect API key",
        ),
        ((200, "", gpt(Value::Null)), "no answer"),
    ] {
        let (url, seen) = provider(vec![answer]);
        let env = [
            ("PR_INTENT_LLM_BASE_URL", url.as_str()),
            ("PR_INTENT_LLM_MODEL", "m"),
        ];
        let a = ask("openai.sh", &env);
        assert!(!a.ok && a.out.is_empty(), "{want}: {:?}", a.out);
        assert!(a.err.contains(want), "{want}: {}", a.err);
        assert_eq!(seen.lock().expect("log").len(), 1, "{want}");
    }
    // Another server needs a model name; guessing one would be wrong.
    let a = ask(
        "openai.sh",
        &[("PR_INTENT_LLM_BASE_URL", "http://127.0.0.1:9")],
    );
    assert!(!a.ok && a.err.contains("llm-model"), "{}", a.err);
}
