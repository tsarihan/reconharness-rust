//! OpenAPI / Swagger discovery and parsing, plus lightweight GraphQL detection.
//!
//! A machine-readable API description is the single highest-value artifact a recon
//! run can find: it hands us paths, methods, parameters and — crucially — the
//! declared authentication requirements, all without guessing. Spec links
//! surfaced by other channels are followed first; only a *small*, conventional
//! set of well-known spec locations is probed as a fallback.
//!
//! Write operations declared in a spec (POST/PUT/DELETE/PATCH) are recorded as
//! attack-surface intelligence. They are never invoked: knowing an operation
//! exists is not permission to execute it.

use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

use crate::http::{SafeHTTPClient, Transport};
use crate::models::{has_object_id_segment, provenance, version_from_path, Endpoint, RunState};
use crate::pyurl;

/// Conventional spec locations. Deliberately short — this is a fallback, not a
/// wordlist, and it only runs when no spec was surfaced from crawling/JS.
pub const WELL_KNOWN_SPECS: [&str; 7] = [
    "/openapi.json",
    "/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
    "/api-docs",
    "/swagger/v1/swagger.json",
];

const HTTP_METHODS: [&str; 7] = ["get", "post", "put", "delete", "patch", "options", "head"];

/// Conventional Swagger-UI / Redoc pages. These are HTML that *embeds* the
/// spec URL in its JavaScript, so we fetch them and read the inline config.
pub const DOC_UI_PAGES: [&str; 7] = ["/api/docs/", "/api/docs", "/docs", "/docs/", "/swagger", "/swagger-ui/", "/redoc"];

fn url_ref_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)["']?\burl["']?\s*[:=]\s*["']([^"']+\.(?:json|ya?ml))["']"#).unwrap())
}

fn redoc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)Redoc\.init\s*\(\s*["']([^"']+)["']"#).unwrap())
}

fn spec_url_attr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)spec[-_]?url\s*=\s*["']([^"']+)["']"#).unwrap())
}

fn spec_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)["'](/[^"']*(?:api-docs|swagger[^"']*\.json|openapi[^"']*\.(?:json|ya?ml)))["']"#).unwrap()
    })
}

fn dedupe(items: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// Find spec URLs referenced by inline Swagger-UI / Redoc initialisation.
///
/// Applications advertise their spec inside the docs page's JavaScript, not as
/// a link or script `src`. This covers the common forms, including quoted-key
/// config objects such as `var user_config = { "url": "/static/openapi.json" }`
/// and `SwaggerUIBundle({ url: "/openapi.json" })`.
pub fn spec_refs_in_html(html: &str) -> Vec<String> {
    let mut refs = Vec::new();
    for re in [url_ref_re(), redoc_re(), spec_url_attr_re(), spec_path_re()] {
        refs.extend(re.captures_iter(html).map(|c| c[1].to_string()));
    }
    dedupe(refs)
}

/// Find and parse an OpenAPI document; return the number of endpoints newly discovered.
pub fn discover_and_parse<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState) -> usize {
    let before = state.endpoints.len();

    // 0) Read Swagger/Redoc UI pages for a spec URL advertised only in their
    //    inline JS. No link or script src exposes it, so this is the
    //    evidence-derived pivot the plain URL-hint scan misses. Crawled docs
    //    pages are cache hits here.
    for doc in DOC_UI_PAGES {
        if client.budget_remaining() <= 0 {
            break;
        }
        let resp = client.get(doc);
        if resp.ok() && resp.content_type().contains("html") && !resp.body.is_empty() {
            let base = resp.final_url.clone().unwrap_or_else(|| resp.url.clone());
            for reference in spec_refs_in_html(&resp.body) {
                // Resolve a relative ref against the docs page URL, as a browser
                // would — not against the site root.
                let full = client.normalize(&pyurl::join(&base, &reference));
                if state.artifact("spec_hint", &full) {
                    state.note(&format!("OpenAPI spec URL {reference} extracted from {doc} Swagger config"));
                }
            }
        }
    }

    // Work a growing list: evidence-derived hints first, then a few conventional
    // locations. A spec URL surfaced *while* processing is handled in this same
    // pass, not dropped.
    let mut worklist: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut hint_urls: std::collections::HashSet<String> = std::collections::HashSet::new();
    let enqueue = |url: &str, worklist: &mut Vec<String>, seen: &mut std::collections::HashSet<String>| {
        if !url.is_empty() && seen.insert(url.to_string()) {
            worklist.push(url.to_string());
        }
    };
    for hint in state.get_artifacts("spec_hint") {
        enqueue(hint, &mut worklist, &mut seen);
        hint_urls.insert(hint.clone());
    }
    for path in WELL_KNOWN_SPECS {
        enqueue(&client.normalize(path), &mut worklist, &mut seen);
    }

    let mut parsed_any = false;
    let mut i = 0;
    while i < worklist.len() {
        let url = worklist[i].clone();
        i += 1;
        if client.budget_remaining() <= 0 {
            break;
        }
        // Once a spec is parsed, stop probing the speculative well-known list
        // (evidence-derived hints are still all followed).
        if parsed_any && !hint_urls.contains(&url) {
            break;
        }
        let resp = client.get(&url);
        let spec = if resp.ok() { as_spec(&resp.body, &resp.content_type()) } else { None };
        if spec.is_none() {
            // A Swagger-UI/Redoc HTML page points at the real spec — chase it,
            // resolving relative refs against the page URL, and follow it this pass.
            if resp.ok() && resp.content_type().contains("html") && !resp.body.is_empty() {
                let base = resp.final_url.clone().unwrap_or_else(|| resp.url.clone());
                for reference in spec_refs_in_html(&resp.body) {
                    let full = client.normalize(&pyurl::join(&base, &reference));
                    if state.artifact("spec_hint", &full) {
                        enqueue(&full, &mut worklist, &mut seen);
                        hint_urls.insert(full);
                    }
                }
            }
            continue;
        }
        ingest_spec(state, spec.as_ref().unwrap(), &url, "openapi", &[provenance::DOCUMENTED]);
        parsed_any = true;
    }

    let gained = state.endpoints.len() as i64 - before as i64;
    state.stats.borrow_mut().channel_yield("openapi", gained);
    gained.max(0) as usize
}

/// Note a GraphQL surface if one responds, without issuing any query.
pub fn detect_graphql<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState) -> usize {
    let before = state.endpoints.len();
    for path in ["/graphql", "/api/graphql", "/v1/graphql"] {
        if client.budget_remaining() <= 0 {
            break;
        }
        let resp = client.get(path); // a bare GET; we never send a query/mutation
        let body = resp.body.to_lowercase();
        // A 404/miss (or a transient throttle) means nothing is served here —
        // even if its "not found" body happens to contain the word "graphql".
        // Require a routed response before trusting any GraphQL signal.
        let routed = resp.status.is_some_and(|s| ![404, 429, 500, 502, 503, 504].contains(&s));
        let looks_graphql = body.contains("graphql")
            || body.contains("graphiql")
            // A GET on a GraphQL POST endpoint typically 400/405s asking for a query.
            || (resp.status == Some(400) || resp.status == Some(405)) && body.contains("query");
        if routed && (looks_graphql || resp.header("content-type").contains("graphql")) {
            // The GET response confirms a GraphQL *surface* exists, but that
            // status is a GET observation — not the POST route's own status,
            // which we never issue. Record it as evidence and leave the route's
            // status unset.
            let mut ep = Endpoint::new(Some("POST"), path);
            ep.category = "graphql".into();
            ep.confidence = 0.7;
            ep.mark("graphql", Some(provenance::RUNTIME_CONFIRMED));
            if resp.status == Some(401) || resp.status == Some(403) {
                ep.auth = "likely-authenticated".into();
            }
            ep.add_evidence(&format!(
                "GraphQL surface present: GET {path} -> {} (POST method status not observed)",
                status_text(resp.status)
            ));
            ep.notes.push("introspection not attempted (recon-only)".into());
            state.add(ep);
        }
    }
    let gained = state.endpoints.len() as i64 - before as i64;
    state.stats.borrow_mut().channel_yield("graphql", gained);
    gained.max(0) as usize
}

// ---------------------------------------------------------------------------
// spec ingestion
// ---------------------------------------------------------------------------

/// Parse a response body into a spec object if it plausibly is one. YAML specs
/// are supported, so the result is a JSON-shaped value.
pub fn as_spec(body: &str, content_type: &str) -> Option<Value> {
    if body.is_empty() {
        return None;
    }
    let text = body.trim();
    let looks_json = text.starts_with('{') || text.starts_with('[');
    let mut data: Option<Value> = None;
    if looks_json {
        data = serde_json::from_str(text).ok();
    }
    if data.is_none() && (content_type.contains("yaml") || !looks_json) {
        data = yaml_to_json(serde_yaml::from_str::<serde_yaml::Value>(text).ok()?);
    }
    let Value::Object(map) = data? else { return None };
    if (map.contains_key("openapi") || map.contains_key("swagger")) && map.contains_key("paths") {
        Some(Value::Object(map))
    } else {
        None
    }
}

/// Convert a parsed YAML document into the JSON value model the rest of the
/// spec reader works with.
fn yaml_to_json(value: serde_yaml::Value) -> Option<Value> {
    match value {
        serde_yaml::Value::Null => Some(Value::Null),
        serde_yaml::Value::Bool(b) => Some(Value::Bool(b)),
        serde_yaml::Value::Number(n) => Some(match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => Value::from(i),
            (None, Some(u), _) => Value::from(u),
            _ => Value::from(n.as_f64().unwrap_or(0.0)),
        }),
        serde_yaml::Value::String(s) => Some(Value::String(s)),
        serde_yaml::Value::Sequence(items) => {
            let array = items.into_iter().filter_map(yaml_to_json).collect::<Vec<_>>();
            Some(Value::Array(array))
        }
        serde_yaml::Value::Tagged(tagged) => yaml_to_json(tagged.value),
        serde_yaml::Value::Mapping(mapping) => {
            let mut map = Map::new();
            for (key, value) in mapping {
                let key = yaml_scalar_key(&yaml_to_json(key)?)?;
                map.insert(key, yaml_to_json(value)?);
            }
            Some(Value::Object(map))
        }
    }
}

fn yaml_scalar_key(key: &Value) -> Option<String> {
    match key {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn status_text(status: Option<i64>) -> String {
    match status {
        Some(s) => s.to_string(),
        None => "None".to_string(),
    }
}

pub fn ingest_spec(
    state: &mut RunState,
    spec: &Value,
    source_url: &str,
    channel: &str,
    provenances: &[&str],
) {
    let Some(map) = spec.as_object() else { return };
    let version_label = python_str(&non_empty_str(map.get("openapi")).or(non_empty_str(map.get("swagger"))).unwrap_or(Value::String("unknown".into())));
    let info = match map.get("info") {
        Some(info @ Value::Object(_)) => info.clone(),
        _ => Value::Object(Map::new()),
    };
    // This is the *document* version (e.g. "1.0.0"), NOT a per-route API version.
    // Only path segments like /v1/ mark a route as versioned, so it is not
    // assigned to every operation (that would falsely flag 39 routes).
    let doc_version = info.get("version").filter(|v| !v.is_null() && !matches!(v, Value::Bool(false)) && python_str(v) != "");

    let base_path = server_base_path(spec);
    // A runtime-fetched spec whose server points at a *different* host is
    // describing another service — flag those operations so they aren't taken
    // as target routes. (Source specs carry dev-placeholder servers, so skip
    // the check.)
    let server_host = server_host(spec);
    let target_variants = [state.host.clone(), www_variant(&state.host)];
    let external_host = channel != "source" && !server_host.is_empty() && !target_variants.contains(&server_host);
    let global_security = map.get("security");
    let version_note = match &doc_version {
        Some(v) => format!(" (doc v{})", python_str(v)),
        None => String::new(),
    };
    state.note(&format!("OpenAPI {version_label} document parsed from {source_url}{version_note}"));

    let Some(Value::Object(paths)) = map.get("paths") else { return };
    for (raw_path, item) in paths {
        let Some(item) = item.as_object() else { continue };
        let full_path = join(&base_path, raw_path);
        let shared_params = item.get("parameters");
        for method in HTTP_METHODS {
            let Some(operation) = item.get(method).and_then(Value::as_object) else { continue };
            let security = operation.get("security").or(global_security);
            let requires_auth = requires_auth(security);
            let params = [param_names(shared_params), param_names(operation.get("parameters"))].concat();
            // Use the same object-id segment test as the classifier so a
            // versioned template like /v{version}/ is not mislabelled IDOR-shaped.
            let has_id = has_object_id_segment(&full_path)
                || params.iter().any(|p| ["id", "account", "accountid", "userid"].contains(&p.to_ascii_lowercase().as_str()));

            let mut ep = Endpoint::new(Some(method.to_uppercase().as_str()), &full_path);
            ep.category = if full_path.to_lowercase().contains("graphql") { "graphql" } else { "rest-api" }.into();
            ep.auth = if requires_auth { "likely-authenticated" } else { "unauthenticated" }.into();
            ep.confidence = 0.85;
            ep.api_version = version_from_path(&full_path);
            for prov in provenances {
                ep.mark(channel, Some(prov));
            }
            let summary = operation
                .get("summary")
                .or_else(|| operation.get("operationId"))
                .map(python_str)
                .unwrap_or_default();
            let mut evidence = format!("declared in OpenAPI ({} {})", method.to_uppercase(), full_path);
            if !summary.is_empty() {
                evidence += &format!(": {}", summary.chars().take(80).collect::<String>());
            }
            ep.add_evidence(&evidence);
            if requires_auth {
                ep.add_evidence(&format!("security: {}", describe_security(security)));
            }
            if !params.is_empty() {
                ep.notes.push(format!("params: {}", params.iter().take(10).cloned().collect::<Vec<_>>().join(", ")));
            }
            if has_id {
                ep.notes.push("object identifier in path/params".into());
            }
            if !crate::http::SAFE_METHODS.contains(&method.to_uppercase().as_str()) {
                ep.notes.push("state-changing operation: recorded as intel, never invoked".into());
            }
            if external_host {
                ep.notes.push(format!(
                    "declared for host {server_host} (external to target {}); not a route on the scanned host",
                    state.host
                ));
            }
            state.add(ep);
        }
    }
}

fn non_empty_str(value: Option<&Value>) -> Option<Value> {
    match value {
        Some(Value::String(s)) if !s.is_empty() => Some(Value::String(s.clone())),
        Some(Value::Number(n)) => Some(Value::Number(n.clone())),
        _ => None,
    }
}

fn www_variant(host: &str) -> String {
    match host.strip_prefix("www.") {
        Some(rest) => rest.to_string(),
        None => format!("www.{host}"),
    }
}

fn server_host(spec: &Value) -> String {
    if let Some(server) = spec.get("servers").and_then(Value::as_array).and_then(|s| s.first()).and_then(Value::as_object) {
        let url = server.get("url").map(python_str).unwrap_or_default();
        return pyurl::hostname(&url);
    }
    // Swagger 2.0 declares the host separately from basePath.
    python_str(&spec.get("host").unwrap_or(&Value::Null)).split(':').next().unwrap_or("").to_ascii_lowercase()
}

fn server_base_path(spec: &Value) -> String {
    if let Some(server) = spec.get("servers").and_then(Value::as_array).and_then(|s| s.first()).and_then(Value::as_object) {
        let mut url = server.get("url").map(python_str).unwrap_or_default();
        // Substitute server-variable defaults, e.g. url "https://x/api/{version}"
        // with variables.version.default "v1" -> ".../api/v1". OpenAPI requires
        // the default to be used when no value is supplied; leaving "{version}"
        // literal would emit an un-callable templated base path.
        if let Some(Value::Object(vars)) = server.get("variables") {
            for (name, var) in vars {
                if let Some(default) = var.get("default").filter(|d| !d.is_null()) {
                    url = url.replace(&format!("{{{name}}}"), &python_str(default));
                }
            }
        }
        let path = pyurl::split(&url).path;
        return path;
    }
    // Swagger 2.0
    spec.get("basePath").map(python_str).unwrap_or_default()
}

fn join(base: &str, path: &str) -> String {
    if base.is_empty() {
        return if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
    }
    format!("{}/{}", base.trim_end_matches('/'), path.trim_start_matches('/')).replace("//", "/")
}

fn param_names(params: Option<&Value>) -> Vec<String> {
    let Some(Value::Array(list)) = params else { return Vec::new() };
    list.iter()
        .filter_map(|p| p.as_object()?.get("name").map(python_str))
        .filter(|p| !p.is_empty())
        .collect()
}

/// Does this operation actually require authentication?
///
/// Per the OpenAPI spec, an *empty* Security Requirement Object `{}` in the
/// list permits anonymous access, so `[{}, {"BearerAuth": []}]` means auth is
/// optional — not required.
fn requires_auth(security: Option<&Value>) -> bool {
    let Some(security) = security else { return false };
    match security {
        Value::Array(list) => !list.iter().any(|req| req.as_object().is_some_and(Map::is_empty)),
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Number(n) => n.as_f64().unwrap_or(0.0) != 0.0,
        Value::Object(map) => !map.is_empty(),
    }
}

fn describe_security(security: Option<&Value>) -> String {
    let mut names: Vec<String> = Vec::new();
    if let Some(Value::Array(list)) = security {
        for req in list {
            if let Value::Object(map) = req {
                for key in map.keys() {
                    if !names.contains(key) {
                        names.push(key.clone());
                    }
                }
            }
        }
    }
    names.sort();
    if names.is_empty() { "required".to_string() } else { names.join(", ") }
}

/// Render a JSON value the way Python's f-string renders the equivalent object.
pub fn python_str(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_json_and_yaml_specs() {
        let json = r#"{"openapi":"3.0.0","info":{"version":"1.0.0"},"paths":{"/a":{"get":{"summary":"A"}}}}"#;
        assert!(as_spec(json, "application/json").is_some());
        let yaml = "openapi: 3.0.0\ninfo:\n  version: '2.0'\npaths:\n  /x:\n    get:\n      summary: X\n";
        let spec = as_spec(yaml, "application/yaml").unwrap();
        assert_eq!(python_str(spec.get("openapi").unwrap()), "3.0.0");
        assert!(as_spec("<html>not a spec</html>", "text/html").is_none());
        assert_eq!(spec_refs_in_html("var c = { \"url\": \"/static/openapi.json\" }; Redoc.init('/a.yaml')").len(), 2);
    }

    #[test]
    fn security_and_paths() {
        assert!(!requires_auth(None));
        assert!(!requires_auth(Some(&serde_json::json!([{}, {"Bearer": []}]))));
        assert!(requires_auth(Some(&serde_json::json!([{"Bearer": []}]))));
        assert_eq!(describe_security(Some(&serde_json::json!([{"T": []}, {"Bearer": []}]))), "Bearer, T");
        assert_eq!(join("/api", "/v1/x"), "/api/v1/x");
        assert_eq!(join("", "v1/x"), "/v1/x");
    }
}
