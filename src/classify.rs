//! Deterministic classification.
//!
//! This runs *before* the LLM and does all the work that rules do reliably:
//! category from URL shape and content type, auth state from observed status
//! codes and declared security. The LLM is then asked about — and only about —
//! the residue: endpoints whose *semantics* are genuinely ambiguous from their
//! shape alone (e.g. `/check_balance/123` or `/getStatement`).
//!
//! Keeping this boundary sharp is the whole point. Facts (status, provenance,
//! scope) are decided here; judgement calls are delegated, never the other
//! way around.

use regex::Regex;
use std::sync::OnceLock;

use crate::http::SAFE_METHODS;
use crate::models::{version_from_path, Endpoint, RunState, id_segment_re_cached};

fn static_ext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\.(?:png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|map|mp4|webm|pdf|zip|txt)(?:$|\?)").unwrap())
}

fn doc_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(swagger|redoc|api-docs|/docs(?:/|$)|openapi)").unwrap())
}

fn api_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(^/api(?:/|$)|/v\d+(?:/|$)|/rest(?:/|$))").unwrap())
}

// Banking/business nouns worth calling out as object-oriented operations. The
// boundaries are letter-only lookarounds (not \b) so an underscore-joined route
// like /request_loan still matches "loan" while /balancer won't match "balance".
pub fn business_re() -> &'static fancy_regex::Regex {
    static RE: OnceLock<fancy_regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        fancy_regex::Regex::new(
            r"(?i)(?<![A-Za-z])(account|accounts|transaction|transactions|transfer|balance|statement|loan|loans|card|cards|payment|payments|customer|profile|invoice|beneficiary)(?![A-Za-z])",
        )
        .unwrap()
    })
}

// Action-shaped route segments that read like RPC rather than a page: an action
// verb at a word boundary followed by another word char, so camelCase,
// snake_case and run-on names all register.
fn action_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(get|check|list|create|update|delete|send|make|fetch)[A-Za-z_]").unwrap())
}

// Markers that make a *page*-looking route worth a second opinion: a path that
// renders like a page but is named for admin/debug/internal machinery is often
// a JSON/diagnostic endpoint the shape rules can't tell apart from an HTML page.
fn sensitive_marker_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(debug|internal|admin|secret|sudo|backup|dump|export|config|metrics|status|health|diagnostic)").unwrap()
    })
}

/// Classify every endpoint deterministically; return the keys of the ambiguous residue.
pub fn classify_all(state: &mut RunState) -> Vec<String> {
    let mut ambiguous: Vec<String> = Vec::new();
    let keys: Vec<String> = state.keys();
    for key in keys {
        let needs_help = {
            let ep = state.endpoints.get_mut(&key).expect("key came from the map");
            classify_one(ep);
            state.stats.borrow_mut().classified += 1;
            needs_semantic_help(ep)
        };
        if needs_help {
            ambiguous.push(key);
        }
    }
    ambiguous
}

pub fn classify_one(ep: &mut Endpoint) {
    let path = ep.path.clone();

    // -- category -----------------------------------------------------------
    // Respect a category a discovery channel was confident about (forms,
    // graphql). Otherwise decide from URL shape / observed content type.
    if ep.category == "unknown" || ep.category == "page" {
        let ctype = ep.content_type.as_deref().unwrap_or("").to_lowercase();
        if static_ext_re().is_match(&path) {
            ep.category = "static-asset".into();
        } else if doc_path_re().is_match(&path) {
            ep.category = "documentation".into();
        } else if path.to_lowercase().contains("graphql") {
            ep.category = "graphql".into();
        } else if ctype.contains("json") && !ctype.contains("html") {
            // An observed JSON response body is a data API, whatever the path
            // shape looks like — content-type analysis, not just URL guessing.
            ep.category = "rest-api".into();
            ep.add_evidence(&format!("content-type {} indicates a data API", ep.content_type.clone().unwrap_or_default()));
        } else if api_path_re().is_match(&path) {
            ep.category = "rest-api".into();
        } else if SAFE_METHODS.contains(&ep.effective_method()) && looks_like_page(ep) {
            ep.category = "page".into(); // a page is a GET-able content resource
        }
    }

    // -- api version --------------------------------------------------------
    if ep.api_version.is_none() {
        ep.api_version = version_from_path(&path);
    }

    // -- auth state ---------------------------------------------------------
    // Observed runtime status is the strongest signal and wins over guesses.
    if ep.status == Some(401) || ep.status == Some(403) {
        ep.auth = "likely-authenticated".into();
        ep.add_evidence(&format!("auth boundary: HTTP {}", ep.status.unwrap_or_default()));
    } else if ep.status.is_some_and(|s| (200..300).contains(&s)) && SAFE_METHODS.contains(&ep.effective_method()) {
        // Only conclude anything from a method we actually exercised safely. A
        // 2xx from an OPTIONS existence-probe on a write route says nothing
        // about whether the write itself is authenticated.
        if ep.auth == "unknown" {
            ep.auth = "unauthenticated".into();
        } else if ep.auth == "likely-authenticated" {
            // Documented/inferred as authenticated, yet reachable anonymously — a
            // conflict worth surfacing (possible broken access control), not hiding.
            ep.auth = "mixed".into();
            ep.add_evidence(&format!(
                "documented/inferred as authenticated but returned HTTP {} anonymously — possible broken auth",
                ep.status.unwrap_or_default()
            ));
        }
    }

    // Object-identifier note helps the prioritiser spot IDOR-shaped routes.
    if id_segment_re_cached().is_match(&path) && !ep.notes.iter().any(|n| n == "object identifier in path/params") {
        ep.notes.push("object identifier in path/params".into());
    }
}

fn looks_like_page(ep: &Endpoint) -> bool {
    // Root, or a short human-looking path with no API markers, most likely a page.
    ep.path.is_empty() || ep.path == "/" || (ep.path.matches('/').count() <= 2 && !api_path_re().is_match(&ep.path))
}

/// True only for endpoints whose *meaning* rules can't settle.
///
/// The set is deliberately kept small so LLM calls stay few and cheap:
/// genuinely unclassified routes that aren't static assets, and object-style
/// operations (an identifier + a business noun / action) where "is this a data
/// API or just a page?" is a real judgement call.
pub fn needs_semantic_help(ep: &Endpoint) -> bool {
    if ep.category == "static-asset" {
        return false;
    }
    if ep.category == "unknown" {
        return true;
    }
    // A "page" named for admin/debug/internal machinery is the "is this a real
    // data endpoint or just an HTML page?" call the model resolves well — but
    // only when the page-ness is a guess. An *observed* HTML content-type is a
    // fact, so the model isn't allowed to second-guess it into a rest-api.
    let observed_html = ep.content_type.as_deref().is_some_and(|c| c.to_lowercase().contains("html"));
    if ep.category == "page" && sensitive_marker_re().is_match(&ep.path) && ep.business_object.is_none() && !observed_html {
        return true;
    }
    let has_id = id_segment_re_cached().is_match(&ep.path);
    let business_or_action = business_re().is_match(&ep.path).unwrap_or(false) || action_re().is_match(&ep.path);
    has_id && business_or_action && ep.business_object.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(method: Option<&str>, path: &str) -> Endpoint {
        Endpoint::new(method, path)
    }

    #[test]
    fn classifies_by_shape() {
        let mut e = ep(Some("GET"), "/logo.png");
        classify_one(&mut e);
        assert_eq!(e.category, "static-asset");
        let mut e = ep(Some("GET"), "/api/docs/");
        classify_one(&mut e);
        assert_eq!(e.category, "documentation");
        let mut e = ep(Some("GET"), "/v2/users");
        assert_eq!(e.category, "unknown");
        classify_one(&mut e);
        assert_eq!(e.category, "rest-api");
        assert_eq!(e.api_version.as_deref(), Some("v2"));
        let mut e = ep(Some("GET"), "/about");
        classify_one(&mut e);
        assert_eq!(e.category, "page");
        let mut e = ep(Some("POST"), "/about");
        classify_one(&mut e);
        assert_eq!(e.category, "unknown");
        let mut e = ep(Some("GET"), "/x/y");
        e.status = Some(401);
        classify_one(&mut e);
        assert_eq!(e.auth, "likely-authenticated");
    }

    #[test]
    fn flags_the_ambiguous_residue() {
        assert!(needs_semantic_help(&ep(Some("GET"), "/whatever")));
        let mut asset = ep(Some("GET"), "/logo.png");
        classify_one(&mut asset);
        assert!(!needs_semantic_help(&asset));
        let mut e = ep(Some("GET"), "/check_balance/123");
        classify_one(&mut e);
        assert!(needs_semantic_help(&e));
        let mut e = ep(Some("GET"), "/admin/debug");
        classify_one(&mut e);
        assert!(needs_semantic_help(&e));
        assert!(business_re().is_match("/request_loan").unwrap());
        assert!(!business_re().is_match("/balancer").unwrap());
    }
}
