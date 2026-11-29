//! Auto-spawn and manage the local analyzer engine process.

use anyhow::{Context, Result};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

static ENGINE_CHILD: Mutex<Option<Child>> = Mutex::new(None);

/// Try to start `@jokalala/analyzer-engine` or monorepo analyzer-service,
/// then wait until `/health` reports a real analyzer.
pub async fn ensure_local_engine(client: &super::client::AnalyzerClient) -> Result<bool> {
    if std::env::var("JOKALALA_AUTO_ENGINE").as_deref() == Ok("0") {
        return Ok(false);
    }

    if client.health_check().await.unwrap_or(false) {
        return Ok(true);
    }

    spawn_engine_process()?;

    let timeout = Duration::from_secs(45);
    match client.wait_for_service(timeout).await {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

fn spawn_engine_process() -> Result<()> {
    let mut guard = ENGINE_CHILD
        .lock()
        .map_err(|_| anyhow::anyhow!("engine lock poisoned"))?;

    // Reap exited children so a killed analyzer can be restarted.
    if let Some(ref mut child) = guard.as_mut() {
        match child.try_wait() {
            Ok(Some(_status)) => {
                *guard = None;
            }
            Ok(None) => {
                // Still running according to OS — but /health may be down.
                // Leave it; caller will time out and fall back.
                return Ok(());
            }
            Err(_) => {
                *guard = None;
            }
        }
    }

    let repo_root = discover_repo_root();
    let port = std::env::var("JOKALALA_ANALYZER_PORT").unwrap_or_else(|_| "3847".into());

    if let Ok(cmd) = std::env::var("JOKALALA_ENGINE_CMD") {
        let mut c = Command::new(&cmd);
        c.env("PORT", &port)
            .env("HOST", "127.0.0.1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(ref root) = repo_root {
            c.env("JOKALALA_REPO_ROOT", root);
        }
        let child = c
            .spawn()
            .with_context(|| format!("Failed to spawn JOKALALA_ENGINE_CMD={cmd}"))?;
        *guard = Some(child);
        eprintln!("Started local analyzer via JOKALALA_ENGINE_CMD");
        return Ok(());
    }

    // 2) Monorepo analyzer-service (dev)
    if let Some(ref root) = repo_root {
        let service = root.join("cli-rust").join("analyzer-service");
        let server_ts = service.join("src").join("server.ts");
        if server_ts.exists() {
            let mut spawn = if cfg!(windows) {
                Command::new("npx.cmd")
            } else {
                Command::new("npx")
            };
            spawn
                .args(["tsx", "src/server.ts"])
                .current_dir(&service)
                .env("PORT", &port)
                .env("HOST", "127.0.0.1")
                .env("JOKALALA_REPO_ROOT", root)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let child = spawn
                .spawn()
                .or_else(|_| {
                    Command::new("npx")
                        .args(["tsx", "src/server.ts"])
                        .current_dir(&service)
                        .env("PORT", &port)
                        .env("HOST", "127.0.0.1")
                        .env("JOKALALA_REPO_ROOT", root)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                })
                .context("Failed to spawn monorepo analyzer-service")?;
            *guard = Some(child);
            eprintln!(
                "Started local analyzer-service (monorepo) on 127.0.0.1:{}",
                port
            );
            return Ok(());
        }
    }

    let mut cmd = if cfg!(windows) {
        // On Windows, `Command::new("npx")` often fails with "program not found"
        // because the shim is `npx.cmd` and CreateProcess does not apply PATHEXT.
        Command::new("npx.cmd")
    } else {
        Command::new("npx")
    };
    cmd.args(["--yes", "@jokalala/analyzer-engine"])
        .env("PORT", &port)
        .env("HOST", "127.0.0.1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(ref root) = repo_root {
        cmd.env("JOKALALA_REPO_ROOT", root);
    }
    let child = cmd.spawn().or_else(|e| {
        if cfg!(windows) {
            // Fallback if npx.cmd is missing from PATH for some reason
            let mut fallback = Command::new("npx");
            fallback
                .args(["--yes", "@jokalala/analyzer-engine"])
                .env("PORT", &port)
                .env("HOST", "127.0.0.1")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Some(ref root) = repo_root {
                fallback.env("JOKALALA_REPO_ROOT", root);
            }
            fallback.spawn().map_err(|_| e)
        } else {
            Err(e)
        }
    });

    match child {
        Ok(c) => {
            *guard = Some(c);
            eprintln!(
                "Started @jokalala/analyzer-engine on 127.0.0.1:{} (auto)",
                port
            );
            Ok(())
        }
        Err(e) => {
            eprintln!(
                "Warning: could not auto-start analyzer engine ({e}). \
                 Set JOKALALA_API_KEY for cloud analysis, start the local analyzer, \
                 or use --offline."
            );
            Ok(())
        }
    }
}

fn discover_repo_root() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("JOKALALA_REPO_ROOT") {
        let pb = PathBuf::from(p);
        if pb.join("lib").join("services").join("static-analyzer").exists() {
            return Some(pb);
        }
    }
    let cwd = std::env::current_dir().ok()?;
    let mut dir = cwd.clone();
    for _ in 0..8 {
        if dir
            .join("lib")
            .join("services")
            .join("static-analyzer")
            .exists()
        {
            return Some(dir);
        }
        if !dir.pop() {
            break;
        }
    }
    None
}
