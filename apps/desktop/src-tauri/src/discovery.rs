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

fn probe_ollama(seen: &mut HashSet<String>, out: &mut Vec<DiscoveredTarget>) {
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
        if !seen.insert(name.to_string()) {
            continue;
        }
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

fn parse_manifest_size_mb(path: &Path) -> Option<u64> {
    let raw = fs::read_to_string(path).ok()?;
    let json: Value = serde_json::from_str(&raw).ok()?;
    let layers = json.get("layers")?.as_array()?;
    let total_bytes: u64 = layers
        .iter()
        .filter_map(|layer| layer.get("size").and_then(|v| v.as_u64()))
        .sum();
    if total_bytes > 0 {
        Some(total_bytes / (1024 * 1024))
    } else {
        None
    }
}

fn walk_ollama_manifests(
    root: &Path,
    dir: &Path,
    depth: usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<DiscoveredTarget>,
) {
    if depth > 5 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            walk_ollama_manifests(root, &path, depth + 1, seen, out);
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let parts: Vec<String> = rel
            .components()
            .filter_map(|c| c.as_os_str().to_str().map(ToString::to_string))
            .collect();
        if parts.len() < 4 {
            continue;
        }
        let tag = &parts[parts.len() - 1];
        let model = &parts[parts.len() - 2];
        let namespace = &parts[parts.len() - 3];
        if tag.starts_with('.') || model.starts_with('.') {
            continue;
        }
        let name = if namespace == "library" {
            format!("{model}:{tag}")
        } else {
            format!("{namespace}/{model}:{tag}")
        };
        if !seen.insert(name.clone()) {
            continue;
        }
        let size_mb = parse_manifest_size_mb(&path);
        out.push(DiscoveredTarget {
            id: format!("ollama:{name}"),
            label: name.clone(),
            target_type: "ollama".to_string(),
            model: name,
            api_base: "http://127.0.0.1:11434".to_string(),
            model_path: String::new(),
            source: "ollama-local".to_string(),
            size_mb,
        });
    }
}

fn scan_ollama_manifests(seen: &mut HashSet<String>, out: &mut Vec<DiscoveredTarget>) {
    let mut manifest_roots = Vec::new();
    if let Some(custom_dir) = std::env::var_os("OLLAMA_MODELS") {
        manifest_roots.push(PathBuf::from(custom_dir).join("manifests"));
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        manifest_roots.push(
            PathBuf::from(home)
                .join(".ollama")
                .join("models")
                .join("manifests"),
        );
    }
    manifest_roots.push(PathBuf::from("/usr/share/ollama/.ollama/models/manifests"));
    manifest_roots.push(PathBuf::from("/var/lib/ollama/.ollama/models/manifests"));

    for root in manifest_roots {
        if root.is_dir() {
            walk_ollama_manifests(&root, &root, 0, seen, out);
        }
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
    if depth > 5 || !dir.is_dir() {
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
    let mut seen_ollama = HashSet::new();
    probe_ollama(&mut seen_ollama, &mut results);
    scan_ollama_manifests(&mut seen_ollama, &mut results);
    probe_openai_local(&mut results);

    let mut gguf_dirs = vec![workspace.join("models")];
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let home_dir = PathBuf::from(home);
        gguf_dirs.push(home_dir.join("models"));
        gguf_dirs.push(home_dir.join(".cache").join("lm-studio").join("models"));
        gguf_dirs.push(home_dir.join(".lmstudio").join("models"));
        gguf_dirs.push(home_dir.join(".cache").join("huggingface").join("hub"));
        gguf_dirs.push(home_dir.join(".cache").join("llama.cpp"));
        gguf_dirs.push(home_dir.join(".cache").join("gpt4all"));
        gguf_dirs.push(
            home_dir
                .join(".local")
                .join("share")
                .join("nomic.ai")
                .join("GPT4All"),
        );
        gguf_dirs.push(
            home_dir
                .join("Library")
                .join("Application Support")
                .join("LM Studio")
                .join("models"),
        );
    }

    let mut seen_gguf = HashSet::new();
    for dir in gguf_dirs {
        scan_gguf_dir(&dir, workspace, 0, &mut seen_gguf, &mut results);
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_walk_ollama_manifests_parses_library_and_custom_namespace() {
        let base = std::env::temp_dir().join(format!("aifuzzer_disc_{}", uuid::Uuid::new_v4()));
        let lib_manifest = base
            .join("registry.ollama.ai")
            .join("library")
            .join("qwen2.5")
            .join("7b");
        let custom_manifest = base
            .join("registry.ollama.ai")
            .join("customorg")
            .join("llama3.2")
            .join("3b");
        fs::create_dir_all(lib_manifest.parent().unwrap()).unwrap();
        fs::create_dir_all(custom_manifest.parent().unwrap()).unwrap();

        fs::write(
            &lib_manifest,
            r#"{"layers":[{"size":104857600},{"size":209715200}]}"#,
        )
        .unwrap();
        fs::write(&custom_manifest, r#"{"layers":[{"size":52428800}]}"#).unwrap();

        let mut seen = HashSet::new();
        let mut out = Vec::new();
        walk_ollama_manifests(&base, &base, 0, &mut seen, &mut out);
        let _ = fs::remove_dir_all(&base);

        assert_eq!(out.len(), 2);
        let qwen = out.iter().find(|t| t.model == "qwen2.5:7b").unwrap();
        assert_eq!(qwen.size_mb, Some(300));
        assert_eq!(qwen.source, "ollama-local");

        let llama = out
            .iter()
            .find(|t| t.model == "customorg/llama3.2:3b")
            .unwrap();
        assert_eq!(llama.size_mb, Some(50));
    }
}
