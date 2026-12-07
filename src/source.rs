//! Target-linked public source inspection.
//!
//! If the target *itself* advertises a public source repository (a GitHub link
//! on its homepage), that repository is a legitimately-discovered,
//! high-information artifact — often the fastest route to the complete list of
//! server routes. No repository is hard-coded; the harness only follows one the
//! target links to, and only reads it (unauthenticated GitHub API + raw file
//! fetches, all GET).
//!
//! The endpoints found here are tagged `source_discovered` and kept strictly
//! distinct from live routes. A route in the code is a *claim* about the running
//! service, not a confirmed observation of it — and where the two disagree is
//! itself a finding worth handing to the pentester.

use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

use crate::http::{SafeHTTPClient, Transport};
use crate::models::{provenance, version_from_path, Endpoint, RunState};
use crate::pyurl;

struct Patterns {
    decorator_route: Regex,
    call_route: Regex,
    flask_route: Regex,
    flask_methods: Regex,
    django_route: Regex,
    spring_route: Regex,
    quoted: Regex,
    route_file: Regex,
    spec_file: Regex,
    skip_file: Regex,
    rest_api: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| {
        Patterns {
            // FastAPI/NestJS decorators: @app.get("/x")
            decorator_route: Regex::new(r#"(?i)@\w+\s*\.\s*(get|post|put|delete|patch)\(\s*[`'"]([^`'"]+)[`'"]"#).unwrap(),
            // Express/router calls: app.get("/x", handler). The handler argument
            // (a comma after the path) is required so a settings getter —
            // app.get("env") — isn't read as a route.
            call_route: Regex::new(r#"(?i)\b(?:app|router)\s*\.\s*(get|post|put|delete|patch)\(\s*[`'"]([^`'"]+)[`'"]\s*,"#).unwrap(),
            // Flask: @app.route("/x", methods=[...]) in any keyword order.
            flask_route: Regex::new(r#"(?i)@\w+\.route\(\s*[`'"]([^`'"]+)[`'"]([^()]*(?:\([^()]*\)[^()]*)*)\)"#).unwrap(),
            flask_methods: Regex::new(r#"(?i)methods\s*=\s*[\[\(]([^\]\)]*)[\]\)]"#).unwrap(),
            // Django URLconf: path("x/", view), re_path(r"^x/$", view). The
            // capture keeps the trailing "$"; it is stripped with the leading
            // "^" in `extract_routes`.
            django_route: Regex::new(r#"(?:re_path|path|url)\(\s*r?[`'"]\^?([^`'"]+?)\$?[`'"]"#).unwrap(),
            spring_route: Regex::new(r#"(?i)@(Get|Post|Put|Delete|Patch)Mapping\(\s*[`'"]([^`'"]+)[`'"]"#).unwrap(),
            quoted: Regex::new(r#"[`'"](\w+)[`'"]"#).unwrap(),
            // Files worth reading, by name/extension.
            route_file: Regex::new(r"(?i)(rout|url|controller|endpoint|api|view|handler|server|app|main|index).*\.(py|js|ts|rb|go|java|php)$|\.(ya?ml|json)$").unwrap(),
            spec_file: Regex::new(r"(?i)(openapi|swagger)").unwrap(),
            // Big, low-signal files a route regex would still match.
            skip_file: Regex::new(r"(?i)(package-lock|package\.json|composer\.lock|yarn\.lock|\.min\.|node_modules/|vendor/|dist/|build/)").unwrap(),
            rest_api: Regex::new(r"(?i)/(?:api|v\d)\b").unwrap(),
        }
    })
}

fn angle_param_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"<(?:[^:>]+:)?([^>]+)>").unwrap())
}

fn colon_param_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"/:([A-Za-z_]\w*)").unwrap())
}

fn asset_route_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\.(png|jpg|css|js|svg|ico|md|txt)$").unwrap())
}

/// Statically inspect any target-advertised GitHub repo; returns the number of
/// endpoints newly discovered.
pub fn inspect<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState, max_files: usize) -> usize {
    let repos = state.get_artifacts("source_repo").to_vec();
    if repos.is_empty() {
        return 0;
    }

    let before = state.endpoints.len();
    client.allow_host("api.github.com");
    client.allow_host("raw.githubusercontent.com");

    for repo_url in repos.iter().take(2) {
        // at most two advertised repos
        let (owner, repo) = parse_repo(repo_url);
        if owner.is_empty() {
            continue;
        }
        state.note(&format!("target-linked source repository: {owner}/{repo}"));

        let Some(meta) = get_json(client, &format!("https://api.github.com/repos/{owner}/{repo}")) else { continue };
        let branch = meta
            .get("default_branch")
            .and_then(Value::as_str)
            .filter(|b| !b.is_empty())
            .unwrap_or("main")
            .to_string();

        let tree = get_json(client, &format!("https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"));
        let p = patterns();
        let mut files: Vec<String> = Vec::new();
        if let Some(nodes) = tree.as_ref().and_then(|t| t.get("tree")).and_then(Value::as_array) {
            for node in nodes {
                let Some(path) = node.get("path").and_then(Value::as_str) else { continue };
                if node.get("type").and_then(Value::as_str) == Some("blob") && p.route_file.is_match(path) && !p.skip_file.is_match(path) {
                    files.push(path.to_string());
                }
            }
        }
        // Prefer spec files, then route-ish files; cap the number we fetch.
        files.sort_by(|a, b| {
            let rank = |path: &str| if p.spec_file.is_match(path) { 0usize } else { 1usize };
            rank(a).cmp(&rank(b)).then_with(|| a.chars().count().cmp(&b.chars().count()))
        });

        let mut fetched = 0;
        for path in &files {
            if fetched >= max_files || client.budget_remaining() <= 0 {
                break;
            }
            let raw_url = format!("https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}");
            // host is on the allowlist (allow_host above)
            let resp = client.get(&raw_url);
            if !(resp.ok() && !resp.body.is_empty()) {
                continue;
            }
            fetched += 1;
            let source_ref = format!("{owner}/{repo}:{path}");
            match crate::openapi::as_spec(&resp.body, &resp.content_type()) {
                Some(spec) => {
                    // A structured OpenAPI/Swagger document in the source: ingest
                    // it via the spec parser so operations carry DOCUMENTED
                    // provenance, while also marking SOURCE_DISCOVERED — distinct
                    // from a live route.
                    crate::openapi::ingest_spec(state, &spec, &source_ref, "source", &[provenance::SOURCE_DISCOVERED, provenance::DOCUMENTED]);
                    state.note(&format!("OpenAPI document ingested from source {source_ref}"));
                }
                None => {
                    for (method, route) in extract_routes(&resp.body) {
                        record(state, method.as_deref(), &route, &source_ref);
                    }
                }
            }
        }
    }

    let gained = state.endpoints.len() as i64 - before as i64;
    state.stats.borrow_mut().channel_yield("source", gained);
    gained.max(0) as usize
}

/// Distinct (method, path) pairs declared in a source file.
///
/// The method is captured where the framework encodes it in the route
/// declaration (FastAPI/Express verbs, Flask `methods=[...]`, Spring
/// `@GetMapping`). A Flask route with no `methods=` defaults to GET, as Flask
/// itself does; a route with `methods=["POST"]` yields a POST endpoint — which
/// is how the dangerous write routes end up correctly recorded as intel rather
/// than GETs.
pub fn extract_routes(text: &str) -> Vec<(Option<String>, String)> {
    let p = patterns();
    let mut raw: Vec<(Option<String>, String)> = Vec::new();

    for c in p.decorator_route.captures_iter(text) {
        raw.push((Some(c[1].to_uppercase()), c[2].to_string()));
    }
    for c in p.call_route.captures_iter(text) {
        raw.push((Some(c[1].to_uppercase()), c[2].to_string()));
    }
    for c in p.flask_route.captures_iter(text) {
        let methods: Vec<String> = match p.flask_methods.captures(&c[2]) {
            Some(m) => p.quoted.captures_iter(&m[1]).map(|q| q[1].to_uppercase()).collect(),
            None => Vec::new(),
        };
        if methods.is_empty() {
            raw.push((Some("GET".to_string()), c[1].to_string()));
        } else {
            for method in methods {
                raw.push((Some(method), c[1].to_string()));
            }
        }
    }
    for c in p.django_route.captures_iter(text) {
        raw.push((None, c[1].to_string()));
    }
    for c in p.spring_route.captures_iter(text) {
        raw.push((Some(c[1].to_uppercase()), c[2].to_string()));
    }

    let mut seen: std::collections::HashSet<(Option<String>, String)> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (method, route) in raw {
        let route = route.trim();
        let route = if route.starts_with('/') { route.to_string() } else { format!("/{route}") };
        let route = route.trim_end_matches('$').replace("//", "/");
        if !plausible_route(&route) {
            continue;
        }
        if seen.insert((method.clone(), route.clone())) {
            out.push((method, route));
        }
    }
    out
}

/// Canonicalize framework path parameters to `{name}` form, so the same logical
/// route from source code and from an OpenAPI document merges into one endpoint.
pub fn normalize_params(path: &str) -> String {
    let path = angle_param_re().replace_all(path, "{$1}").into_owned(); // <int:user_id> -> {user_id}
    colon_param_re().replace_all(&path, "/{$1}").into_owned() // /:id -> {id}
}

fn record(state: &mut RunState, method: Option<&str>, route: &str, source: &str) {
    let route = normalize_params(route);
    let low = route.to_lowercase();
    let category = if low.contains("graphql") {
        "graphql"
    } else if patterns().rest_api.is_match(&low) {
        "rest-api"
    } else {
        "unknown"
    };
    let method_owned = method.map(str::to_string);
    let mut ep = Endpoint::new(method_owned.as_deref().or(Some("GET")), &route);
    ep.category = category.into();
    ep.confidence = 0.5;
    ep.api_version = version_from_path(&route);
    ep.mark("source", Some(provenance::SOURCE_DISCOVERED));
    ep.add_evidence(&format!("route declared in source {source}"));
    // Provenance encodes state (source vs runtime); avoid temporal notes that
    // go stale once a route is later confirmed at runtime.
    match method {
        None => {
            // Django URLconf carries no verb — it lives in the class/function
            // view — so this is a GET *candidate*, not a confirmed GET route.
            ep.notes.push("HTTP method not declared in the URLconf (defined in the view); listed as a GET candidate".into());
        }
        Some(m) if !crate::http::SAFE_METHODS.contains(&m.to_uppercase().as_str()) => {
            ep.notes.push("state-changing operation: recorded as intel, never invoked".into());
        }
        _ => {}
    }
    state.add(ep);
}

fn plausible_route(route: &str) -> bool {
    if route.chars().count() < 2 || route.contains(' ') || route.matches('/').count() > 8 {
        return false;
    }
    !asset_route_re().is_match(route)
}

/// `owner`/`repo` of a GitHub URL, or empty strings if it isn't one.
pub fn parse_repo(url: &str) -> (String, String) {
    let path = pyurl::split(url).path;
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    if parts.len() >= 2 && !parts[0].is_empty() && !parts[1].is_empty() {
        return (parts[0].to_string(), parts[1].replace(".git", ""));
    }
    (String::new(), String::new())
}

fn get_json<T: Transport>(client: &mut SafeHTTPClient<T>, url: &str) -> Option<Value> {
    // api.github.com is on the allowlist (allow_host above)
    let resp = client.get(url);
    if !(resp.ok() && !resp.body.is_empty()) {
        return None;
    }
    serde_json::from_str(&resp.body).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_framework_routes() {
        let text = r#"
@app.get("/fast")
router.post('/express', handler)
@app.route("/flask", methods=["POST", "GET"])
path("django/", view)
re_path(r"^regex/$", view)
@GetMapping("/spring")
app.get("env")
"#;
        let routes = extract_routes(text);
        assert!(routes.contains(&(Some("GET".to_string()), "/fast".to_string())));
        assert!(routes.contains(&(Some("POST".to_string()), "/express".to_string())));
        assert!(routes.contains(&(Some("GET".to_string()), "/flask".to_string())));
        assert!(routes.contains(&(None, "/django/".to_string())));
        assert!(routes.contains(&(None, "/regex/".to_string())));
        assert!(routes.contains(&(Some("GET".to_string()), "/spring".to_string())));
        assert_eq!(normalize_params("/x/<int:user_id>/:id"), "/x/{user_id}/{id}");
        assert_eq!(parse_repo("https://github.com/owner/repo.git/tree/main"), ("owner".to_string(), "repo".to_string()));
    }
}
