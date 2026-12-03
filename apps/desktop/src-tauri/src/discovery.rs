use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredTarget {
    pub id: String,
    pub label: String,
    pub target_type: String,
    pub model: String,
    pub api_base: String,
    pub model_path: String,
    pub source: String,
    pub size_mb: Option<u64>,
}

fn http_get_json(port: u16, path: &str, timeout_ms: u64) -> Option<Value> {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let timeout = Duration::from_millis(timeout_ms);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw);
    let (_, body) = text.split_once("\r\n\r\n")?;
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(trimmed).ok()
}

fn probe_ollama(out: &mut Vec<DiscoveredTarget>) {
    let Some(json) = http_get_json(11434, "/api/tags", 250) else {
        return;
    };
    let Some(models) = json.get("models").and_then(|v| v.as_array()) else {
        return;
    };
    for m in models {
        let Some(name) = m.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let size_mb = m
            .get("size")
            .and_then(|v| v.as_u64())
            .map(|b| b / (1024 * 1024));
        out.push(DiscoveredTarget {
            id: format!("ollama:{name}"),
            label: name.to_string(),
            target_type: "ollama".to_string(),
            model: name.to_string(),
            api_base: "http://127.0.0.1:11434".to_string(),
            model_path: String::new(),
            source: "ollama".to_string(),
            size_mb,
        });
    }
}

fn probe_openai_local(out: &mut Vec<DiscoveredTarget>) {
    for port in [18080u16, 1234, 8000] {
        let Some(json) = http_get_json(port, "/v1/models", 200) else {
            continue;
        };
        let Some(models) = json.get("data").and_then(|v| v.as_array()) else {
            continue;
        };
        for m in models {
            let Some(id) = m.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            out.push(DiscoveredTarget {
                id: format!("openai:{port}:{id}"),
                label: format!("{id} (:{port})"),
                target_type: "openai".to_string(),
                model: id.to_string(),
                api_base: format!("http://127.0.0.1:{port}/v1"),
                model_path: String::new(),
                source: format!("openai:{port}"),
                size_mb: None,
            });
        }
    }
}

fn scan_gguf_dir(
    dir: &Path,
    workspace: &Path,
    depth: usize,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredTarget>,
) {
    if depth > 3 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            scan_gguf_dir(&path, workspace, depth + 1, seen, out);
            continue;
        }
        let is_gguf = path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("gguf"));
        if !is_gguf {
            continue;
        }
        let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !seen.insert(canonical.clone()) {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("model.gguf")
            .to_string();
        let display_path = path
            .strip_prefix(workspace)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| canonical.display().to_string());
        let size_mb = fs::metadata(&path).ok().map(|m| m.len() / (1024 * 1024));
        out.push(DiscoveredTarget {
            id: format!("gguf:{display_path}"),
            label: file_name.clone(),
            target_type: "gguf".to_string(),
            model: file_name,
            api_base: String::new(),
            model_path: display_path,
            source: "gguf".to_string(),
            size_mb,
        });
    }
}

pub fn discover_local_targets(workspace: &Path) -> Vec<DiscoveredTarget> {
    let mut results = Vec::new();
    probe_ollama(&mut results);
    probe_openai_local(&mut results);

    let mut seen_gguf = HashSet::new();
    scan_gguf_dir(&workspace.join("models"), workspace, 0, &mut seen_gguf, &mut results);
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let home_models = PathBuf::from(home).join("models");
        scan_gguf_dir(&home_models, workspace, 0, &mut seen_gguf, &mut results);
    }

    results
}
