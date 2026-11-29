//! P4c / P5d: build a multi-file map of relative JS/TS imports for cloud analyze.
//!
//! Mirrors Stage-1 cross-file resolution (`./` / `../` only, no `node_modules`).
//! P5d: BFS multi-hop (default depth 2). Caps match `POST /api/analyze` (≤50 files).

use regex::Regex;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Hard cap aligned with cloud API `MAX_FILE_MAP_ENTRIES`.
pub const MAX_FILE_MAP_ENTRIES: usize = 50;

/// Skip any single sibling larger than this. Mirrors the analyzer's own
/// 512 KB limit on `code` — a file it would reject as an entry is not worth
/// shipping as context either.
pub const MAX_FILE_MAP_FILE_BYTES: usize = 512 * 1024;

/// Total byte budget for one request's file map. Without this, 50 large
/// siblings can build a request far beyond the service's body limit, and the
/// whole file fails to analyze (HTTP 413).
pub const MAX_FILE_MAP_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// Default BFS depth beyond the entry file (P5d).
pub const DEFAULT_IMPORT_DEPTH: usize = 2;

const EXT_CANDIDATES: &[&str] = &[
    "",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    "/index.js",
    "/index.jsx",
    "/index.ts",
    "/index.tsx",
];

fn normalize_key(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn esm_from_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // import … from './x'  /  export … from './x'
    RE.get_or_init(|| {
        Regex::new(r#"(?:import|export)\s+[\s\S]*?\s+from\s*['"](\.[^'"]+)['"]"#)
            .expect("esm from regex")
    })
}

fn esm_named_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"import\s*\{[^}]+\}\s*from\s*['"](\.[^'"]+)['"]"#).expect("esm named regex")
    })
}

fn cjs_require_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"require\s*\(\s*['"](\.[^'"]+)['"]\s*\)"#).expect("cjs regex")
    })
}

/// Collect relative import specifiers (`./` / `../`) from JS/TS source.
pub fn collect_relative_specifiers(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for re in [esm_from_re(), esm_named_re(), cjs_require_re()] {
        for caps in re.captures_iter(code) {
            if let Some(m) = caps.get(1) {
                let spec = m.as_str().to_string();
                if seen.insert(spec.clone()) {
                    out.push(spec);
                }
            }
            if out.len() >= 30 {
                return out;
            }
        }
    }
    out
}

fn scan_root_for(entry: &Path) -> PathBuf {
    if let Ok(repo) = git2::Repository::discover(entry) {
        if let Some(dir) = repo.workdir() {
            return dir.to_path_buf();
        }
    }
    entry
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn path_within_root(path: &Path, root: &Path) -> bool {
    let Ok(path) = path.canonicalize() else {
        return false;
    };
    let Ok(root) = root.canonicalize() else {
        return false;
    };
    path.starts_with(&root)
}

/// Implicit cross-file reads must not follow links or pull secret material
/// the user did not name on the command line.
fn sibling_readable(path: &Path, root: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    if looks_like_secret_file(path) {
        return false;
    }
    path_within_root(path, root)
}

fn looks_like_secret_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name == ".env"
        || name.starts_with(".env.")
        || name == ".npmrc"
        || name == ".pypirc"
        || name == "id_rsa"
        || name == "id_dsa"
        || name == "id_ed25519"
        || name == "credentials.json"
        || name == "secrets.json"
    {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "pem" | "key" | "p12" | "pfx" | "kdbx"
    )
}

/// Resolve a relative specifier against the filesystem (same ext candidates as TS).
pub fn resolve_relative_on_disk(from_file: &Path, specifier: &str) -> Option<PathBuf> {
    if !specifier.starts_with("./") && !specifier.starts_with("../") {
        return None;
    }
    let base_dir = from_file.parent().unwrap_or_else(|| Path::new("."));
    let joined = base_dir.join(specifier);
    for ext in EXT_CANDIDATES {
        let candidate = PathBuf::from(format!("{}{}", joined.display(), ext));
        if candidate.is_file() {
            let norm = candidate.to_string_lossy();
            if norm.contains("node_modules") {
                return None;
            }
            return Some(candidate);
        }
    }
    None
}

fn is_js_ts_language(language: Option<&str>, entry_path: &Path) -> bool {
    if let Some(lang) = language {
        let l = lang.to_lowercase();
        if matches!(
            l.as_str(),
            "javascript" | "js" | "jsx" | "typescript" | "ts" | "tsx"
        ) {
            return true;
        }
        if l != "unknown" && l != "auto" {
            return false;
        }
    }
    matches!(
        entry_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase()
            .as_str(),
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs"
    )
}

fn is_java_language(language: Option<&str>, entry_path: &Path) -> bool {
    if let Some(lang) = language {
        let l = lang.to_lowercase();
        if l == "java" {
            return true;
        }
        if l != "unknown" && l != "auto" {
            return false;
        }
    }
    entry_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .eq_ignore_ascii_case("java")
}

/// Build `fileMap` for Java: entry + every other `.java` file in the same
/// directory. Java has no relative-import syntax to BFS through like JS/TS,
/// but the server's own cross-file resolver (`java-cwe-checks.ts`
/// `findJavaCrossFileIssues`) already does a text search for `class Y`
/// across whatever fileMap it is given — it only needs plausible candidate
/// files, not precisely resolved ones. Same-directory is the common case for
/// real Java projects (one package per directory: WebGoat's
/// `pathtraversal/ProfileUpload.java` + `ProfileUploadBase.java`, AltoroJ's
/// flat single-package `src/`) and keeps this bounded without needing a
/// project-root-detecting `import a.b.C;` resolver.
fn build_java_sibling_map(
    entry_path: &Path,
    entry_code: &str,
) -> Option<BTreeMap<String, String>> {
    let dir = entry_path.parent()?;
    let root = scan_root_for(entry_path);
    let entry_key = normalize_key(entry_path);
    let mut map = BTreeMap::new();
    map.insert(entry_key.clone(), entry_code.to_string());
    let mut total_bytes = entry_code.len();

    let mut siblings: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("java"))
        })
        .collect();
    siblings.sort();

    for path in siblings {
        if map.len() >= MAX_FILE_MAP_ENTRIES || total_bytes >= MAX_FILE_MAP_TOTAL_BYTES {
            break;
        }
        let key = normalize_key(&path);
        if key == entry_key || !sibling_readable(&path, &root) {
            continue;
        }
        match std::fs::read_to_string(&path) {
            Ok(src) => {
                if src.len() > MAX_FILE_MAP_FILE_BYTES
                    || total_bytes + src.len() > MAX_FILE_MAP_TOTAL_BYTES
                {
                    continue;
                }
                total_bytes += src.len();
                map.insert(key, src);
            }
            Err(_) => continue,
        }
    }

    // `.properties` resources: the Java source often shows only a fallback
    // literal (`getProperty("hashAlg", "SHA-256")`); the value that runs lives
    // here. Same directory plus the Maven/Gradle `src/main/resources` of the
    // enclosing source root, top level only, small files only.
    for path in java_properties_files(dir, &root) {
        if map.len() >= MAX_FILE_MAP_ENTRIES || total_bytes >= MAX_FILE_MAP_TOTAL_BYTES {
            break;
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            if text.len() <= MAX_FILE_MAP_FILE_BYTES
                && total_bytes + text.len() <= MAX_FILE_MAP_TOTAL_BYTES
            {
                total_bytes += text.len();
                map.insert(normalize_key(&path), text);
            }
        }
    }

    if map.len() <= 1 {
        None
    } else {
        Some(map)
    }
}

/// `*.properties` files beside `dir` and in `<src>/main/resources` when `dir`
/// sits under `<src>/main/java`.
fn java_properties_files(dir: &Path, root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = vec![dir.to_path_buf()];
    for anc in dir.ancestors() {
        let is_java_root = anc.file_name().is_some_and(|n| n == "java")
            && anc
                .parent()
                .and_then(|p| p.file_name())
                .is_some_and(|n| n == "main");
        if is_java_root {
            if let Some(main) = anc.parent() {
                dirs.push(main.join("resources"));
            }
            break;
        }
    }
    let mut out = Vec::new();
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        let mut files: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("properties"))
                    && sibling_readable(p, root)
            })
            .collect();
        files.sort();
        out.extend(files);
    }
    out
}

fn is_python_language(language: Option<&str>, entry_path: &Path) -> bool {
    if let Some(lang) = language {
        let l = lang.to_lowercase();
        if l == "python" || l == "py" {
            return true;
        }
        if l != "unknown" && l != "auto" {
            return false;
        }
    }
    entry_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("py") || e.eq_ignore_ascii_case("pyi"))
}

/// One `import` / `from … import …` statement.
#[derive(Debug, PartialEq)]
struct PyImportRef {
    /// dotted module path ("" for `from . import x`)
    module: String,
    /// number of leading dots of a relative import
    level: usize,
    /// names after `from module import` (each may itself be a submodule)
    names: Vec<String>,
}

fn py_import_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*import\s+(.+)$").expect("py import regex"))
}

fn py_from_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*from\s+(\.*)([\w.]*)\s+import\s+(.+)$").expect("py from regex")
    })
}

fn is_dotted_ident(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '.')
}

/// Collect Python imports (absolute and relative) from source text.
fn collect_python_imports(code: &str) -> Vec<PyImportRef> {
    let mut out = Vec::new();
    for line in code.lines() {
        if let Some(c) = py_import_re().captures(line) {
            for part in c[1].split(',') {
                let module = part.split(" as ").next().unwrap_or("").trim();
                if is_dotted_ident(module) {
                    out.push(PyImportRef {
                        module: module.to_string(),
                        level: 0,
                        names: Vec::new(),
                    });
                }
            }
        } else if let Some(c) = py_from_re().captures(line) {
            let names = c[3]
                .replace(['(', ')'], "")
                .split(',')
                .map(|s| s.split(" as ").next().unwrap_or("").trim().to_string())
                .filter(|s| !s.is_empty() && s != "*" && s.chars().all(|ch| ch.is_alphanumeric() || ch == '_'))
                .collect();
            out.push(PyImportRef {
                module: c[2].to_string(),
                level: c[1].len(),
                names,
            });
        }
    }
    out
}

/// Files a Python import could name, as seen from `from_file`. The source root is unknown, so an
/// absolute import is tried from the importing file's directory and each ancestor (like the
/// TypeScript twin, `utils/python-file-map.ts`); a relative import is anchored at the file.
fn python_candidate_paths(from_file: &Path, r: &PyImportRef) -> Vec<PathBuf> {
    let base = r.module.replace('.', "/");
    let mut rels: Vec<String> = Vec::new();
    let mut add = |rel: &str| {
        if rel.is_empty() {
            rels.push("__init__.py".to_string());
        } else {
            rels.push(format!("{rel}.py"));
            rels.push(format!("{rel}/__init__.py"));
        }
    };
    add(&base);
    for n in &r.names {
        // `from pkg import submodule`
        let sub = if base.is_empty() { n.clone() } else { format!("{base}/{n}") };
        add(&sub);
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut dir = from_file.parent().map(Path::to_path_buf).unwrap_or_default();
    if r.level > 0 {
        for _ in 1..r.level {
            dir = dir.parent().map(Path::to_path_buf).unwrap_or_default();
        }
        roots.push(dir);
    } else {
        for _ in 0..8 {
            roots.push(dir.clone());
            match dir.parent() {
                Some(p) if p != dir => dir = p.to_path_buf(),
                _ => break,
            }
        }
    }
    let mut out = Vec::new();
    for root in &roots {
        for rel in &rels {
            out.push(root.join(rel));
        }
    }
    out
}

/// Files whose presence marks the top of a Python project.
const PYTHON_ROOT_MARKERS: &[&str] = &[
    ".git",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "Pipfile",
    "manage.py",
];

/// Nearest ancestor of `entry` that looks like a project root, else the generic scan root.
/// Python helpers usually sit in a sibling package (`helpers/` next to `app/`), so unlike the
/// JS/TS map (entry directory only) the readable area is the whole project — but never beyond it.
fn python_project_root(entry: &Path) -> PathBuf {
    let mut dir = entry.parent().map(Path::to_path_buf).unwrap_or_default();
    for _ in 0..8 {
        if PYTHON_ROOT_MARKERS.iter().any(|m| dir.join(m).exists()) {
            return dir;
        }
        match dir.parent() {
            Some(p) if p != dir && !p.as_os_str().is_empty() => dir = p.to_path_buf(),
            _ => break,
        }
    }
    scan_root_for(entry)
}

/// Entry + the project-local modules it imports (BFS, same caps as the JS/TS and Java maps), so
/// the analyzer can summarise helper functions/classes defined in other files. Third-party and
/// stdlib imports don't resolve to a file under the scan root and are simply skipped.
fn build_python_import_map(
    entry_path: &Path,
    entry_code: &str,
    max_depth: usize,
) -> Option<BTreeMap<String, String>> {
    let entry_key = normalize_key(entry_path);
    let root = python_project_root(entry_path);
    let mut map = BTreeMap::new();
    map.insert(entry_key.clone(), entry_code.to_string());
    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(entry_key);
    let mut total_bytes = entry_code.len();
    let mut queue: VecDeque<(PathBuf, String, usize)> = VecDeque::new();
    queue.push_back((entry_path.to_path_buf(), entry_code.to_string(), 0));

    'bfs: while let Some((from, code, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        for r in collect_python_imports(&code) {
            for cand in python_candidate_paths(&from, &r) {
                let key = normalize_key(&cand);
                if visited.contains(&key) || !sibling_readable(&cand, &root) {
                    continue;
                }
                visited.insert(key.clone());
                let Ok(src) = std::fs::read_to_string(&cand) else {
                    continue;
                };
                if src.len() > MAX_FILE_MAP_FILE_BYTES
                    || total_bytes + src.len() > MAX_FILE_MAP_TOTAL_BYTES
                {
                    continue;
                }
                if map.len() >= MAX_FILE_MAP_ENTRIES {
                    break 'bfs;
                }
                total_bytes += src.len();
                map.insert(key, src.clone());
                queue.push_back((cand, src, depth + 1));
            }
        }
    }

    add_python_templates(entry_path, &root, &mut map, total_bytes);

    if map.len() <= 1 {
        None
    } else {
        Some(map)
    }
}

fn py_template_name_res() -> &'static Vec<Regex> {
    static RES: OnceLock<Vec<Regex>> = OnceLock::new();
    RES.get_or_init(|| {
        [
            r#"\brender\s*\(\s*(?:request|self\.request|req)\s*,\s*['"]([^'"{}]+)['"]"#,
            r#"\brender_to_string\s*\(\s*['"]([^'"{}]+)['"]"#,
            r#"\brender_template\s*\(\s*['"]([^'"{}]+)['"]"#,
            r#"\bTemplateResponse\s*\(\s*[\w.]+\s*,\s*['"]([^'"{}]+)['"]"#,
            r#"\bget_template\s*\(\s*['"]([^'"{}]+)['"]"#,
            r#"\btemplate_name\s*=\s*['"]([^'"{}]+)['"]"#,
        ]
        .iter()
        .map(|p| Regex::new(p).expect("template name regex"))
        .collect()
    })
}

fn template_ref_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\{%-?\s*(?:extends|include)\s+['"]([^'"]+)['"]"#).expect("template ref regex")
    })
}

/// Template names a Python source renders with a literal name (Django, Flask, Jinja2).
fn collect_template_names(code: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for re in py_template_name_res() {
        for c in re.captures_iter(code) {
            let name = c[1].to_string();
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out
}

/// Templates rendered by the map's Python files (plus what they `{% extends %}`/`{% include %}`,
/// two levels deep). Looked up under `<dir>/templates/` for each ancestor `dir` of the entry up to
/// the project root, and for each child directory of those (Django `<app>/templates/`). The flow
/// pass uses them to see which context variables a template renders unescaped. Twin of
/// `utils/python-file-map.ts::addTemplates` — keep the two in step.
fn add_python_templates(
    entry_path: &Path,
    root: &Path,
    map: &mut BTreeMap<String, String>,
    total_in: usize,
) {
    let mut names: Vec<String> = Vec::new();
    for (k, code) in map.iter() {
        if k.ends_with(".py") {
            for n in collect_template_names(code) {
                if !names.contains(&n) {
                    names.push(n);
                }
            }
        }
    }
    if names.is_empty() {
        return;
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut dir = entry_path.parent().map(Path::to_path_buf).unwrap_or_default();
    for _ in 0..8 {
        dirs.push(dir.clone());
        if dir == root {
            break;
        }
        match dir.parent() {
            Some(p) if p != dir && !p.as_os_str().is_empty() => dir = p.to_path_buf(),
            _ => break,
        }
    }
    let skip = |n: &str| {
        n.starts_with('.')
            || matches!(
                n,
                "node_modules" | "venv" | "env" | "__pycache__" | "site-packages" | "dist" | "build"
            )
    };
    let find = |name: &str| -> Option<PathBuf> {
        for d in &dirs {
            let direct = d.join("templates").join(name);
            if sibling_readable(&direct, root) {
                return Some(direct);
            }
            let Ok(rd) = std::fs::read_dir(d) else {
                continue;
            };
            let mut kids: Vec<PathBuf> = rd
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .filter(|e| !skip(&e.file_name().to_string_lossy()))
                .map(|e| e.path())
                .collect();
            kids.sort();
            for k in kids {
                let cand = k.join("templates").join(name);
                if sibling_readable(&cand, root) {
                    return Some(cand);
                }
            }
        }
        None
    };

    // Read every template reachable from the views (bounded), then ship only the RELEVANT ones: a
    // template that can render something unescaped, or that extends/includes one that can. The map
    // is capped at 50 files and a Django views.py easily renders 70 templates.
    struct Tpl {
        key: String,
        src: String,
        refs: Vec<String>,
    }
    let mut found: BTreeMap<String, Tpl> = BTreeMap::new();
    let mut queue: VecDeque<(String, usize)> = names.into_iter().map(|n| (n, 0)).collect();
    while let Some((name, depth)) = queue.pop_front() {
        if found.contains_key(&name) || found.len() >= 300 {
            continue;
        }
        let Some(file) = find(&name) else {
            continue;
        };
        let Ok(src) = std::fs::read_to_string(&file) else {
            continue;
        };
        let refs: Vec<String> = template_ref_re()
            .captures_iter(&src)
            .map(|c| c[1].to_string())
            .collect();
        if depth < 2 {
            for r in &refs {
                queue.push_back((r.clone(), depth + 1));
            }
        }
        found.insert(
            name,
            Tpl {
                key: normalize_key(&file),
                src,
                refs,
            },
        );
    }

    fn relevant(
        name: &str,
        found: &BTreeMap<String, Tpl>,
        memo: &mut BTreeMap<String, bool>,
        guard: &mut HashSet<String>,
    ) -> bool {
        if let Some(v) = memo.get(name) {
            return *v;
        }
        let Some(t) = found.get(name) else {
            return false;
        };
        if !guard.insert(name.to_string()) {
            return false;
        }
        let r = template_has_unsafe_marker(&t.src)
            || t.refs.iter().any(|x| relevant(x, found, memo, guard));
        memo.insert(name.to_string(), r);
        r
    }

    let mut memo: BTreeMap<String, bool> = BTreeMap::new();
    let mut total = total_in;
    for (name, t) in &found {
        if !relevant(name, &found, &mut memo, &mut HashSet::new()) || map.contains_key(&t.key) {
            continue;
        }
        if t.src.len() > MAX_FILE_MAP_FILE_BYTES
            || total + t.src.len() > MAX_FILE_MAP_TOTAL_BYTES
            || map.len() >= MAX_FILE_MAP_ENTRIES
        {
            continue;
        }
        total += t.src.len();
        map.insert(t.key.clone(), t.src.clone());
    }
}

/// Cheap superset of what the TS template scanner (`utils/python-template.ts`) reports as an
/// unescaped output: `|safe`, `{% autoescape off %}`, or a `{{ }}` inside a `<script>` block.
fn template_has_unsafe_marker(src: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?is)\|\s*(?:safe|safeseq)\b|\{%-?\s*autoescape\s+(?:off|false)\b|<script\b[^>]*>.*?\{\{.*?</script",
        )
        .expect("template marker regex")
    })
    .is_match(src)
}

/// Build `fileMap` for cloud: entry + relative imports up to `max_depth` hops (P5d).
///
/// Returns `None` when there are no resolvable deps (or the language has no resolver).
pub fn build_cross_file_map(
    entry_path: &Path,
    entry_code: &str,
    language: Option<&str>,
) -> Option<BTreeMap<String, String>> {
    if is_java_language(language, entry_path) {
        return build_java_sibling_map(entry_path, entry_code);
    }
    if is_python_language(language, entry_path) {
        return build_python_import_map(entry_path, entry_code, DEFAULT_IMPORT_DEPTH);
    }
    build_cross_file_map_with_depth(entry_path, entry_code, language, DEFAULT_IMPORT_DEPTH)
}

/// Same as [`build_cross_file_map`] with an explicit BFS depth limit.
pub fn build_cross_file_map_with_depth(
    entry_path: &Path,
    entry_code: &str,
    language: Option<&str>,
    max_depth: usize,
) -> Option<BTreeMap<String, String>> {
    if !is_js_ts_language(language, entry_path) {
        return None;
    }

    let entry_key = normalize_key(entry_path);
    let root = scan_root_for(entry_path);
    let mut map = BTreeMap::new();
    map.insert(entry_key.clone(), entry_code.to_string());

    // Queue: (absolute path, source, depth from entry)
    let mut queue: VecDeque<(PathBuf, String, usize)> = VecDeque::new();
    queue.push_back((entry_path.to_path_buf(), entry_code.to_string(), 0));
    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(entry_key);

    let mut total_bytes = entry_code.len();

    'bfs: while let Some((from_path, code, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        for spec in collect_relative_specifiers(&code) {
            if map.len() >= MAX_FILE_MAP_ENTRIES || total_bytes >= MAX_FILE_MAP_TOTAL_BYTES {
                break 'bfs;
            }
            let Some(dep_path) = resolve_relative_on_disk(&from_path, &spec) else {
                continue;
            };
            let key = normalize_key(&dep_path);
            if !visited.insert(key.clone()) || !sibling_readable(&dep_path, &root) {
                continue;
            }
            match std::fs::read_to_string(&dep_path) {
                Ok(src) => {
                    // Oversized siblings are skipped individually so one huge
                    // file cannot starve the rest of the map.
                    if src.len() > MAX_FILE_MAP_FILE_BYTES
                        || total_bytes + src.len() > MAX_FILE_MAP_TOTAL_BYTES
                    {
                        continue;
                    }
                    total_bytes += src.len();
                    map.insert(key, src.clone());
                    queue.push_back((dep_path, src, depth + 1));
                }
                Err(_) => continue,
            }
        }
    }

    if map.len() <= 1 {
        None
    } else {
        Some(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn collects_esm_and_cjs_specifiers() {
        let code = r#"
import { getComment } from './helpers';
import x from '../lib/util';
const y = require('./legacy');
"#;
        let specs = collect_relative_specifiers(code);
        assert!(specs.contains(&"./helpers".into()));
        assert!(specs.contains(&"../lib/util".into()));
        assert!(specs.contains(&"./legacy".into()));
    }

    #[test]
    fn builds_file_map_with_sibling() {
        let dir = tempdir().unwrap();
        let app = dir.path().join("app.js");
        let helpers = dir.path().join("helpers.js");
        fs::write(
            &app,
            "import { getComment } from './helpers';\ngetComment();\n",
        )
        .unwrap();
        fs::write(
            &helpers,
            "export function getComment(req) { return req.body.comment; }\n",
        )
        .unwrap();

        let code = fs::read_to_string(&app).unwrap();
        let map = build_cross_file_map(&app, &code, Some("javascript")).expect("map");
        assert_eq!(map.len(), 2);
        let keys: Vec<_> = map.keys().cloned().collect();
        assert!(keys.iter().any(|k| k.ends_with("app.js")));
        assert!(keys.iter().any(|k| k.ends_with("helpers.js")));
    }

    #[test]
    fn bfs_collects_second_hop_imports() {
        let dir = tempdir().unwrap();
        let app = dir.path().join("app.js");
        let mid = dir.path().join("mid.js");
        let leaf = dir.path().join("leaf.js");
        fs::write(&app, "import { mid } from './mid';\nmid();\n").unwrap();
        fs::write(
            &mid,
            "import { leaf } from './leaf';\nexport function mid() { return leaf(); }\n",
        )
        .unwrap();
        fs::write(&leaf, "export function leaf() { return 1; }\n").unwrap();

        let code = fs::read_to_string(&app).unwrap();
        let depth1 =
            build_cross_file_map_with_depth(&app, &code, Some("javascript"), 1).expect("d1");
        assert_eq!(depth1.len(), 2); // app + mid only
        assert!(!depth1.keys().any(|k| k.ends_with("leaf.js")));

        let depth2 =
            build_cross_file_map_with_depth(&app, &code, Some("javascript"), 2).expect("d2");
        assert_eq!(depth2.len(), 3); // app + mid + leaf
        assert!(depth2.keys().any(|k| k.ends_with("leaf.js")));

        let default_map = build_cross_file_map(&app, &code, Some("javascript")).expect("default");
        assert_eq!(default_map.len(), 3);
    }

    #[test]
    fn skips_oversized_siblings_and_respects_byte_budget() {
        let dir = tempdir().unwrap();
        let app = dir.path().join("app.ts");
        let big = dir.path().join("big.ts");
        let small = dir.path().join("small.ts");
        fs::write(
            &app,
            "import a from './big';\nimport b from './small';\n",
        )
        .unwrap();
        // Just over the per-file cap.
        fs::write(&big, "x".repeat(MAX_FILE_MAP_FILE_BYTES + 1)).unwrap();
        fs::write(&small, "export const b = 1;\n").unwrap();

        let code = fs::read_to_string(&app).unwrap();
        let map = build_cross_file_map(&app, &code, Some("typescript")).expect("map");
        assert!(
            !map.keys().any(|k| k.ends_with("big.ts")),
            "oversized sibling must be skipped"
        );
        assert!(
            map.keys().any(|k| k.ends_with("small.ts")),
            "normal sibling must still be included"
        );
        let total: usize = map.values().map(|v| v.len()).sum();
        assert!(total <= MAX_FILE_MAP_TOTAL_BYTES);
    }

    #[test]
    fn does_not_attach_files_outside_the_entry_directory() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("proj");
        fs::create_dir(&proj).unwrap();
        let outside = dir.path().join("outside.js");
        let app = proj.join("app.js");
        fs::write(&outside, "export const secret = 1;\n").unwrap();
        fs::write(&app, "import { secret } from '../outside';\nsecret;\n").unwrap();
        let code = fs::read_to_string(&app).unwrap();
        let map = build_cross_file_map(&app, &code, Some("javascript"));
        let joined = map
            .as_ref()
            .map(|m| m.keys().cloned().collect::<Vec<_>>().join("\n"))
            .unwrap_or_default();
        assert!(
            !joined.contains("outside.js"),
            "sibling outside the scan root was attached: {joined}"
        );
    }

    #[test]
    fn does_not_attach_env_files() {
        let dir = tempdir().unwrap();
        let app = dir.path().join("app.js");
        let env = dir.path().join(".env");
        fs::write(&app, "import secret from './.env';\nsecret;\n").unwrap();
        fs::write(&env, "API_TOKEN=super-secret\n").unwrap();
        let code = fs::read_to_string(&app).unwrap();
        let map = build_cross_file_map(&app, &code, Some("javascript"));
        let joined = map
            .as_ref()
            .map(|m| m.values().cloned().collect::<Vec<_>>().join("\n"))
            .unwrap_or_default();
        assert!(!joined.contains("super-secret"));
    }

    #[test]
    fn skips_when_no_relative_deps() {
        let dir = tempdir().unwrap();
        let app = dir.path().join("solo.js");
        fs::write(&app, "console.log(1);\n").unwrap();
        let code = fs::read_to_string(&app).unwrap();
        assert!(build_cross_file_map(&app, &code, Some("javascript")).is_none());
    }

    #[test]
    fn skips_non_js_languages() {
        let dir = tempdir().unwrap();
        let py = dir.path().join("app.py");
        fs::write(&py, "from .helpers import x\n").unwrap();
        let code = fs::read_to_string(&py).unwrap();
        assert!(build_cross_file_map(&py, &code, Some("python")).is_none());
    }

    #[test]
    fn resolves_ts_extension() {
        let dir = tempdir().unwrap();
        let app = dir.path().join("app.ts");
        let helpers = dir.path().join("helpers.ts");
        fs::write(&app, "import { foo } from './helpers';\n").unwrap();
        fs::write(&helpers, "export function foo() { return 1; }\n").unwrap();
        assert!(resolve_relative_on_disk(&app, "./helpers")
            .unwrap()
            .ends_with("helpers.ts"));
    }

    #[test]
    fn java_includes_same_directory_siblings() {
        let dir = tempdir().unwrap();
        let entry = dir.path().join("ProfileUpload.java");
        let base = dir.path().join("ProfileUploadBase.java");
        fs::write(
            &entry,
            "class ProfileUpload extends ProfileUploadBase {\n  void go() { super.execute(f); }\n}\n",
        )
        .unwrap();
        fs::write(
            &base,
            "class ProfileUploadBase {\n  void execute(File f) { }\n}\n",
        )
        .unwrap();

        let code = fs::read_to_string(&entry).unwrap();
        let map = build_cross_file_map(&entry, &code, Some("java")).expect("map");
        assert_eq!(map.len(), 2);
        assert!(map.keys().any(|k| k.ends_with("ProfileUpload.java")));
        assert!(map.keys().any(|k| k.ends_with("ProfileUploadBase.java")));
    }

    #[test]
    fn java_skips_when_no_siblings() {
        let dir = tempdir().unwrap();
        let entry = dir.path().join("Solo.java");
        fs::write(&entry, "class Solo {}\n").unwrap();
        let code = fs::read_to_string(&entry).unwrap();
        assert!(build_cross_file_map(&entry, &code, Some("java")).is_none());
    }

    #[test]
    fn java_detected_by_extension_when_language_unknown() {
        let dir = tempdir().unwrap();
        let entry = dir.path().join("A.java");
        let sibling = dir.path().join("B.java");
        fs::write(&entry, "class A { B b; }\n").unwrap();
        fs::write(&sibling, "class B {}\n").unwrap();
        let code = fs::read_to_string(&entry).unwrap();
        assert!(build_cross_file_map(&entry, &code, None).is_some());
    }

    #[test]
    fn parses_python_imports() {
        let code = "import os, helpers.utils as u\nfrom .rel import a, b as c\nfrom pkg.mod import (x, y)\nfrom . import sub\n";
        let refs = collect_python_imports(code);
        assert!(refs.contains(&PyImportRef { module: "os".into(), level: 0, names: vec![] }));
        assert!(refs.contains(&PyImportRef { module: "helpers.utils".into(), level: 0, names: vec![] }));
        assert!(refs.contains(&PyImportRef { module: "rel".into(), level: 1, names: vec!["a".into(), "b".into()] }));
        assert!(refs.contains(&PyImportRef { module: "pkg.mod".into(), level: 0, names: vec!["x".into(), "y".into()] }));
        assert!(refs.contains(&PyImportRef { module: "".into(), level: 1, names: vec!["sub".into()] }));
    }

    #[test]
    fn python_map_resolves_helpers_from_ancestor_directories_and_skips_third_party() {
        // layout: <root>/helpers/{__init__,util}.py, <root>/app/views.py (like the OWASP Benchmark)
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("helpers")).unwrap();
        fs::create_dir_all(dir.path().join("app")).unwrap();
        fs::write(dir.path().join("requirements.txt"), "flask\n").unwrap(); // project root marker
        fs::write(dir.path().join("helpers/__init__.py"), "").unwrap();
        fs::write(dir.path().join("helpers/util.py"), "import helpers.deep\n").unwrap();
        fs::write(dir.path().join("helpers/deep.py"), "def f(x):\n    return x\n").unwrap();
        let entry = dir.path().join("app/views.py");
        let code = "import flask\nimport helpers.util\nimport requests\n";
        fs::write(&entry, code).unwrap();
        let map = build_cross_file_map(&entry, code, Some("python")).expect("map");
        let keys: Vec<String> = map.keys().cloned().collect();
        assert!(keys.iter().any(|k| k.ends_with("app/views.py")));
        assert!(keys.iter().any(|k| k.ends_with("helpers/util.py")));
        assert!(keys.iter().any(|k| k.ends_with("helpers/deep.py")), "transitive import (depth 2)");
        assert!(!keys.iter().any(|k| k.contains("flask") || k.contains("requests")));
    }

    #[test]
    fn python_relative_import_and_none_without_local_deps() {
        let dir = tempdir().unwrap();
        let entry = dir.path().join("views.py");
        let sibling = dir.path().join("util.py");
        fs::write(&sibling, "x = 1\n").unwrap();
        let code = "from .util import x\n";
        fs::write(&entry, code).unwrap();
        assert!(build_cross_file_map(&entry, code, Some("python")).is_some());
        let lone = dir.path().join("lone.py");
        fs::write(&lone, "import os\n").unwrap();
        assert!(build_cross_file_map(&lone, "import os\n", Some("python")).is_none());
    }

    #[test]
    fn collects_literal_template_names() {
        let code = "render(request, 'a/b.html', ctx)\nrender_template(\"i.html\")\nrender(request, f\"dyn/{x}.html\")\n";
        let names = collect_template_names(code);
        assert!(names.contains(&"a/b.html".to_string()));
        assert!(names.contains(&"i.html".to_string()));
        assert_eq!(names.len(), 2, "f-string template names are dynamic and skipped");
    }

    #[test]
    fn python_map_ships_only_relevant_templates_with_their_bases() {
        // Django layout: <root>/app/views.py, <root>/app/templates/{leaf,plain,base}.html
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("requirements.txt"), "django\n").unwrap();
        fs::create_dir_all(dir.path().join("app/templates")).unwrap();
        let t = |n: &str, s: &str| fs::write(dir.path().join("app/templates").join(n), s).unwrap();
        t("unsafe.html", "<p>{{ q|safe }}</p>");
        t("plain.html", "<p>{{ q }}</p>");
        t("leaf.html", "{% extends 'base.html' %}");
        t("base.html", "<div>{{ v|safe }}</div>");
        t("scripted.html", "<script>\n {{ code }}\n</script>");
        let entry = dir.path().join("app/views.py");
        let code = "def a(request):\n    render(request, 'unsafe.html', {})\n    render(request, 'plain.html', {})\n    render(request, 'leaf.html', {})\n    render(request, 'scripted.html', {})\n    render(request, 'missing.html', {})\n";
        fs::write(&entry, code).unwrap();
        let map = build_cross_file_map(&entry, code, Some("python")).expect("map");
        let has = |n: &str| map.keys().any(|k| k.ends_with(&format!("templates/{n}")));
        assert!(has("unsafe.html"), "|safe output");
        assert!(has("scripted.html"), "{{ }} inside <script>");
        assert!(has("leaf.html") && has("base.html"), "leaf is relevant through its unsafe base");
        assert!(!has("plain.html"), "autoescaped-only templates are not shipped");
    }

    #[test]
    fn python_templates_are_not_read_outside_the_project_root() {
        // <tmp>/outside/templates/x.html must not be picked up for <tmp>/proj/app/views.py
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("proj/app")).unwrap();
        fs::create_dir_all(dir.path().join("outside/templates")).unwrap();
        fs::write(dir.path().join("proj/requirements.txt"), "x\n").unwrap();
        fs::write(dir.path().join("outside/templates/x.html"), "{{ a|safe }}").unwrap();
        let entry = dir.path().join("proj/app/views.py");
        let code = "render(request, 'x.html', {})\n";
        fs::write(&entry, code).unwrap();
        assert!(build_cross_file_map(&entry, code, Some("python")).is_none());
    }
}
