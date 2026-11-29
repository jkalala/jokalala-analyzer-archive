//! `--diff-base` fails closed when a changed file is unparsed or too large.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

fn http_response(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn content_length(headers: &str) -> usize {
    headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
}

fn serve(listener: TcpListener) {
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else { continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 8192];
        let mut headers = String::new();
        loop {
            let Ok(n) = stream.read(&mut tmp) else { break };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(end) = header_end(&buf) {
                headers = String::from_utf8_lossy(&buf[..end]).into_owned();
                let need = content_length(&headers);
                let mut body_len = buf.len().saturating_sub(end + 4);
                while body_len < need {
                    let Ok(n) = stream.read(&mut tmp) else { break };
                    if n == 0 {
                        break;
                    }
                    body_len += n;
                }
                break;
            }
            if buf.len() > 1_000_000 {
                break;
            }
        }
        let body = if headers.starts_with("GET /health") {
            r#"{"status":"healthy","analyzerAvailable":true}"#
        } else {
            r#"{"success":true,"securityIssues":[],"qualityIssues":[],"metadata":{"parseFailed":true,"parseError":"tree-sitter reported 1 ERROR or MISSING node(s)","language":"java"}}"#
        };
        let _ = stream.write_all(&http_response("200 OK", body));
    }
}

fn start_stub() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub analyzer");
    let port = listener.local_addr().expect("stub port").port();
    thread::spawn(move || serve(listener));
    format!("http://127.0.0.1:{port}")
}

fn git(repo: &Path, args: &[&str]) -> std::process::Output {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_AUTHOR_NAME", "coverage-test")
        .env("GIT_AUTHOR_EMAIL", "coverage@example.com")
        .env("GIT_COMMITTER_NAME", "coverage-test")
        .env("GIT_COMMITTER_EMAIL", "coverage@example.com")
        .output()
        .expect("git");
    assert!(
        output.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn repo_with(initial: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    git(dir.path(), &["init"]);
    std::fs::write(dir.path().join("App.java"), initial).expect("write");
    git(dir.path(), &["add", "App.java"]);
    git(
        dir.path(),
        &[
            "-c",
            "user.name=coverage-test",
            "-c",
            "user.email=coverage@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "base",
        ],
    );
    dir
}

fn scan(repo: &Path, url: &str, extra: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_jokalala"));
    command
        .current_dir(repo)
        .arg("scan")
        .arg("App.java")
        .arg("--diff-base")
        .arg("HEAD")
        .arg("--backend")
        .arg("local")
        .arg("--no-llm")
        .arg("--output")
        .arg("json")
        .args(extra)
        .env("JOKALALA_ANALYZER_URL", url)
        .env("JOKALALA_AUTO_ENGINE", "0")
        .env_remove("JOKALALA_API_KEY")
        .env_remove("CI")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITLAB_CI")
        .env_remove("CIRCLECI")
        .env_remove("JENKINS_URL")
        .env_remove("BUILDKITE")
        .env_remove("TF_BUILD");
    command.output().expect("run jokalala")
}

#[test]
fn diff_base_syntax_error_exits_1_unless_coverage_is_allowed() {
    let url = start_stub();
    let repo = repo_with("public class App { void ok() {} }\n");
    std::fs::write(
        repo.path().join("App.java"),
        "public class App { void broken() { int x = ; } }\n",
    )
    .expect("syntax error");

    let blocked = scan(repo.path(), &url, &[]);
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert_eq!(
        blocked.status.code(),
        Some(1),
        "stderr:\n{stderr}\nstdout:\n{}",
        String::from_utf8_lossy(&blocked.stdout)
    );
    assert!(
        stderr.contains("Incomplete coverage") && stderr.contains("App.java"),
        "{stderr}"
    );

    let allowed = scan(repo.path(), &url, &["--allow-incomplete-coverage"]);
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "stderr:\n{}\nstdout:\n{}",
        String::from_utf8_lossy(&allowed.stderr),
        String::from_utf8_lossy(&allowed.stdout)
    );
}

#[test]
fn diff_base_oversized_file_exits_1_unless_coverage_is_allowed() {
    let url = start_stub();
    let repo = repo_with("public class App { void ok() {} }\n");
    let mut huge = String::from("public class App {\n");
    huge.push_str(&"x".repeat(512 * 1024 + 8));
    huge.push_str("\n}\n");
    std::fs::write(repo.path().join("App.java"), huge).expect("huge");

    let blocked = scan(repo.path(), &url, &[]);
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert_eq!(
        blocked.status.code(),
        Some(1),
        "stderr:\n{stderr}\nstdout:\n{}",
        String::from_utf8_lossy(&blocked.stdout)
    );
    assert!(stderr.contains("512KB") || stderr.contains("Incomplete coverage"), "{stderr}");

    let allowed = scan(repo.path(), &url, &["--allow-incomplete-coverage"]);
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "stderr:\n{}\nstdout:\n{}",
        String::from_utf8_lossy(&allowed.stderr),
        String::from_utf8_lossy(&allowed.stdout)
    );
}
