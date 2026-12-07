//! Client-side JavaScript analysis.
//!
//! Single-page apps leak their API surface in the bundle: `fetch()` targets,
//! Axios calls, and base-URL constants. Reading the JS the site already shipped
//! to our browser is passive with respect to the *API* — we only download
//! static assets the page told us to load — yet it routinely reveals routes
//! that never appear in the rendered HTML.

use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use std::sync::OnceLock;

use crate::http::{SafeHTTPClient, Transport};
use crate::models::{provenance, version_from_path, Endpoint, RunState};
use crate::pyurl;

// The brace body of a fetch/axios options object, allowing one level of nesting
// (so `{ headers: {...}, method: 'POST' }` is still matched past the inner object).
const OPTS: &str = r"\{(?:[^{}]|\{[^{}]*\})*?";

/// Which pattern fired, and the verb it implies. "axios"/"fetch-verb" carry an
/// explicit method; "fetch" (no options) and "literal" are GET-by-default and
/// only become a GET endpoint if no call site gave that same path an explicit
/// verb.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    FetchVerb,
    Fetch,
    Axios,
    AxiosConfig,
    Literal,
}

struct Pattern {
    kind: Kind,
    re: Regex,
}

fn patterns() -> &'static Vec<Pattern> {
    static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            // fetch('/x', { ...opts..., method: 'POST' }) — capture the declared
            // method. The key may be quoted or bare.
            Pattern { kind: Kind::FetchVerb, re: Regex::new(&format!(r#"(?i)fetch\(\s*[`'"]([^`'"]+)[`'"]\s*,\s*{OPTS}["']?method["']?\s*:\s*[`'"](get|post|put|delete|patch)[`'"]"#)).unwrap() },
            Pattern { kind: Kind::Fetch, re: Regex::new(r#"(?i)fetch\(\s*[`'"]([^`'"]+)[`'"]"#).unwrap() },
            Pattern {
                kind: Kind::Axios,
                re: Regex::new(r#"(?i)axios\s*\.\s*(get|post|put|delete|patch|request)\(\s*[`'"]([^`'"]+)[`'"]"#).unwrap(),
            },
            // axios({url, method}) / axios.request({url, method}) — a config-object call.
            Pattern { kind: Kind::AxiosConfig, re: Regex::new(r#"(?i)axios\s*(?:\.\s*request\s*)?\(\s*(\{(?:[^{}]|\{[^{}]*\})*\})"#).unwrap() },
            Pattern {
                kind: Kind::Literal,
                re: Regex::new(r#"(?i)["']?(?:url|baseURL|endpoint|apiUrl|path)["']?\s*[:=]\s*[`'"]([^`'"]+)[`'"]"#).unwrap(),
            },
            Pattern {
                kind: Kind::Literal,
                re: Regex::new(r#"[`'"](/(?:api|rest|graphql|v\d)[A-Za-z0-9_\-./{}:%]*)[`'"]"#).unwrap(),
            },
        ]
    })
}

fn api_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^/(?:api|rest|graphql|v\d|auth|admin|internal|users?|accounts?|transactions?|transfer|balance|login|logout|register|profile|payments?|cards?|statements?|loans?)\b",
        )
        .unwrap()
    })
}

fn static_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\.(?:js|css|png|jpe?g|svg|gif|ico|woff2?|map)(?:$|\?)").unwrap())
}

fn config_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)["']?\burl\b["']?\s*:\s*[`'"]([^`'"]+)[`'"]"#).unwrap())
}

fn config_method_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)["']?\bmethod\b["']?\s*:\s*[`'"](get|post|put|delete|patch)[`'"]"#).unwrap())
}

fn api_relative_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(?:api|rest|graphql|v\d+)/").unwrap())
}

/// Extract API paths from JS bundles and any inline scripts; returns the number
/// of endpoints newly discovered.
pub fn analyze<T: Transport>(
    client: &mut SafeHTTPClient<T>,
    state: &mut RunState,
    inline_sources: &[&str],
    max_bundles: usize,
) -> usize {
    let before = state.endpoints.len();

    // (origin label, source text)
    let mut texts: Vec<(String, String)> = Vec::new();
    // Inline <script> bodies the crawler collected, plus any passed directly.
    for text in state.inline_scripts.iter().map(String::as_str).chain(inline_sources.iter().copied()) {
        if !text.is_empty() {
            texts.push(("inline <script>".to_string(), text.to_string()));
        }
    }

    for url in state.get_artifacts("js").iter().take(max_bundles) {
        if client.budget_remaining() <= 0 {
            break;
        }
        let resp = client.get(url);
        if resp.ok() && !resp.body.is_empty() {
            let path = pyurl::split(url).path;
            texts.push((if path.is_empty() { url.clone() } else { path }, resp.body.clone()));
        }
    }

    // call site -> origin of the first sighting
    let mut explicit: IndexMap<(String, String), String> = IndexMap::new();
    // bare-URL GET-by-default path -> origin of the first sighting
    let mut inferred_get: IndexMap<String, String> = IndexMap::new();
    for (origin, text) in &texts {
        let (exp, inf) = harvest_raw(text, &client.host);
        for mp in exp {
            explicit.entry(mp).or_insert_with(|| origin.clone());
        }
        for path in inf {
            inferred_get.entry(path).or_insert_with(|| origin.clone());
        }
    }

    let verbed: IndexSet<String> = explicit
        .keys()
        .filter(|(m, _)| m != "GET")
        .map(|(_, p)| p.clone())
        .collect();
    let explicit_get_paths: IndexSet<String> = explicit
        .keys()
        .filter(|(m, _)| m == "GET")
        .map(|(_, p)| p.clone())
        .collect();

    let mut recorded = 0;
    let cap_note = "javascript: candidate cap (80) reached; extraction truncated";

    // 1) Explicit call-site verbs — including an explicit GET (axios.get) — are
    //    real operations and are always recorded. GET /items and POST /items
    //    co-exist. Writes come first, each group in first-seen order.
    let mut ordered: Vec<(&(String, String), String)> = explicit.iter().map(|(k, v)| (k, v.clone())).collect();
    ordered.sort_by(|a, b| (a.0.0 == "GET").cmp(&(b.0.0 == "GET")));
    for ((method, path), origin) in ordered {
        if recorded >= 80 {
            state.note(cap_note);
            break;
        }
        record(state, method, &path, &origin, method);
        recorded += 1;
    }

    // 2) Bare-URL GET-by-default references. If the same path already has an
    //    explicit verb it's covered; otherwise a GET reference to a known write
    //    route is the client hitting it by URL (attach provenance there), and
    //    anything else is a genuine GET endpoint.
    for (path, origin) in &inferred_get {
        if recorded >= 80 {
            break;
        }
        if verbed.contains(path) || explicit_get_paths.contains(path) {
            continue;
        }
        let write_key = state
            .endpoints
            .iter()
            .find(|(_, e)| e.path == *path && !crate::http::SAFE_METHODS.contains(&e.effective_method()))
            .map(|(k, _)| k.clone());
        if let Some(key) = write_key {
            if let Some(write_ep) = state.endpoints.get_mut(&key) {
                write_ep.mark("javascript", Some(provenance::CLIENT_DISCOVERED));
                write_ep.add_evidence(&format!("referenced in client JS ({origin}, as a bare URL)"));
            }
            continue;
        }
        record(state, "GET", path, origin, "bare URL");
        recorded += 1;
    }

    let gained = state.endpoints.len() as i64 - before as i64;
    state.stats.borrow_mut().channel_yield("javascript", gained);
    gained.max(0) as usize
}

fn record(state: &mut RunState, method: &str, path: &str, origin: &str, note: &str) {
    let mut ep = Endpoint::new(Some(method), path);
    ep.category = if api_path_re().is_match(path) { "rest-api" } else { "unknown" }.into();
    ep.confidence = 0.55;
    ep.api_version = version_from_path(path);
    ep.mark("javascript", Some(provenance::CLIENT_DISCOVERED));
    ep.add_evidence(&format!("referenced in client JS ({origin}, {note})"));
    state.add(ep);
}

/// Split a JS text's references into two sets: explicit `(method, path)` pairs
/// where the call site names a verb, and paths that only *default* to GET.
pub fn harvest_raw(text: &str, host: &str) -> (IndexSet<(String, String)>, IndexSet<String>) {
    let mut explicit: IndexSet<(String, String)> = IndexSet::new();
    let mut inferred_get: IndexSet<String> = IndexSet::new();
    for pattern in patterns() {
        for captures in pattern.re.captures_iter(text) {
            let (method, raw, explicit_verb) = match pattern.kind {
                Kind::Axios => (captures[1].to_uppercase(), captures[2].to_string(), true),
                Kind::FetchVerb => (captures[2].to_uppercase(), captures[1].to_string(), true),
                Kind::AxiosConfig => {
                    let obj = &captures[1];
                    let Some(url_match) = config_url_re().captures(obj) else { continue };
                    let raw = url_match[1].to_string();
                    match config_method_re().captures(obj) {
                        Some(m) => (m[1].to_uppercase(), raw, true),
                        None => ("GET".to_string(), raw, false),
                    }
                }
                Kind::Fetch | Kind::Literal => ("GET".to_string(), captures[1].to_string(), false),
            };
            let Some(path) = to_path(&raw, host) else { continue };
            if !keep(&path) {
                continue;
            }
            if explicit_verb {
                explicit.insert((method, path));
            } else {
                inferred_get.insert(path);
            }
        }
    }
    (explicit, inferred_get)
}

/// The resolved `(method, path)` set: explicit verbs plus each inferred GET that
/// no call site gave a write verb (a bare GET twin of a POST is dropped).
pub fn harvest(text: &str, host: &str) -> IndexSet<(String, String)> {
    let (explicit, inferred_get) = harvest_raw(text, host);
    let verbed: std::collections::HashSet<String> = explicit.iter().filter(|(m, _)| m != "GET").map(|(_, p)| p.clone()).collect();
    let mut out: IndexSet<(String, String)> = explicit.clone();
    out.extend(inferred_get.iter().filter(|p| !verbed.contains(p.as_str())).map(|p| ("GET".to_string(), p.clone())));
    out
}

/// Turn a raw string literal from a call site into a same-origin route path.
pub fn to_path(raw: &str, host: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || ["data:", "blob:", "mailto:", "tel:", "#"].iter().any(|p| raw.starts_with(p)) {
        return None;
    }
    // Absolute or protocol-relative ("//host/path") — resolve the host and keep
    // the path only if it's same-origin.
    if raw.starts_with("http://") || raw.starts_with("https://") || raw.starts_with("//") {
        let absolute = if raw.starts_with("http") { raw.to_string() } else { format!("https:{raw}") };
        let parts = pyurl::split(&absolute);
        let h = pyurl::hostname(&absolute);
        // Same host, or its www<->apex canonical variant (both are in scope).
        let variant = match h.strip_prefix("www.") {
            Some(rest) => rest.to_string(),
            None => format!("www.{h}"),
        };
        if h != host && variant != host {
            return None; // third-party API (analytics, CDNs) — out of scope
        }
        if parts.query.is_empty() {
            Some(parts.path)
        } else {
            Some(format!("{}?{}", parts.path, parts.query))
        }
    } else if raw.starts_with('/') {
        Some(raw.split('#').next().unwrap_or("").to_string())
    } else if api_relative_re().is_match(raw) {
        // A bare, browser-relative API call (fetch('api/accounts')) resolves
        // same-origin; treat an api-shaped relative path as root-relative.
        Some(format!("/{}", raw.split('#').next().unwrap_or("")))
    } else {
        None
    }
}

/// Is a candidate path an application/API route rather than a static asset or
/// a template fragment?
pub fn keep(path: &str) -> bool {
    if static_re().is_match(path) {
        return false;
    }
    if path.chars().count() < 2 || path == "/" || path == "/#" {
        return false;
    }
    // Keep obvious API routes, or anything with a path parameter placeholder.
    api_path_re().is_match(path) || path.contains('{') || path.contains(':') || path.to_lowercase().contains("/api")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harvests_verbs_and_defaults() {
        let (explicit, inferred) = harvest_raw(
            "fetch('/api/transfer', { method: 'POST' }); fetch('/api/profile'); axios.get('/api/items'); axios.post('/api/items'); \
             axios.request({ url: '/api/cfg', method: 'put' }); const u = '/api/v1/payments/{id}'; fetch('//evil.example/x'); fetch('api/accounts');",
            "h.test",
        );
        let pairs: Vec<(String, String)> = explicit.clone().into_iter().collect();
        assert!(pairs.contains(&("POST".to_string(), "/api/transfer".to_string())));
        assert!(pairs.contains(&("GET".to_string(), "/api/items".to_string())));
        assert!(pairs.contains(&("PUT".to_string(), "/api/cfg".to_string())));
        assert_eq!(pairs.len(), 4);
        assert!(inferred.contains("/api/profile"));
        assert!(inferred.contains("/api/v1/payments/{id}"));
        assert!(inferred.contains("/api/accounts"));
        assert!(!inferred.contains("//evil.example/x"));
        let resolved = harvest("fetch('/api/items'); axios.post('/api/items');", "h.test");
        assert_eq!(resolved.len(), 1);
        assert_eq!(to_path("https://www.h.test/x?q=1", "h.test").as_deref(), Some("/x?q=1"));
        assert_eq!(to_path("https://elsewhere.test/x", "h.test"), None);
        assert!(!keep("/app.js"));
        assert!(!keep("/x"));
        assert!(keep("/api/anything"));
    }
}
