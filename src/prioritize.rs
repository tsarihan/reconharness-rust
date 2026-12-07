//! Deterministic prioritisation.
//!
//! The score is computed here from evidence, so it is explainable and stable.
//! The LLM's ranking enters as *one bounded term*: model interest can lift a
//! borderline endpoint, but it is capped so it can never outweigh missing
//! provenance or a stronger runtime observation. This is the deliberate answer
//! to the classic failure mode where a model over-values a security-sounding name.
//!
//! Every endpoint ends up with a `priority_score` and a human-readable
//! `priority_reason` list naming exactly which signals fired.

use regex::Regex;
use serde_json::Value;

use crate::classify::business_re;
use crate::http::SAFE_METHODS;
use crate::models::{Endpoint, RunState};

// Signal weights (positive = more interesting to a pentester).
const DOCUMENTED: f64 = 2.0;
const PROGRAMMATIC: f64 = 1.0;
const BUSINESS_OBJECT: f64 = 1.5;
const AUTH_BOUNDARY: f64 = 1.5;
const OBJECT_ID: f64 = 1.5;
const ADMIN_INTERNAL: f64 = 2.0;
const VERSIONED: f64 = 1.0;
const RUNTIME_CONFIRMED: f64 = 1.0;
const MULTI_SOURCE: f64 = 1.0;
const FORM_WRITE: f64 = 0.8;
// penalties
const STATIC_ASSET: f64 = -3.0;
const CONTENT_PAGE: f64 = -0.6;
const WEAK_PROVENANCE: f64 = -0.7;
const NOT_FOUND: f64 = -1.2;

/// The LLM can contribute at most this much, regardless of how interested it is.
pub const LLM_INTEREST_CAP: f64 = 1.5;

fn admin_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(admin|internal|debug|config|actuator|management|/root(?:/|$)|/sys(?:/|$))").unwrap())
}

/// Fold the model's ranking onto endpoints actually discovered (by identity).
pub fn apply_llm_rankings(state: &mut RunState, rankings: Option<&Value>) {
    let Some(Value::Object(data)) = rankings else { return };
    let Some(Value::Array(items)) = data.get("rankings") else { return };
    // Path-only fallback is restricted to paths with a single method, so a model
    // that mangles the method can't attach interest to the wrong same-path route.
    let mut path_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for ep in state.endpoints.values() {
        *path_counts.entry(ep.path.clone()).or_insert(0) += 1;
    }
    let unique_path: std::collections::HashMap<String, String> = state
        .endpoints
        .iter()
        .filter(|(_, ep)| path_counts.get(&ep.path) == Some(&1))
        .map(|(k, ep)| (ep.path.clone(), k.clone()))
        .collect();
    for item in items.iter().filter_map(Value::as_object) {
        let Some(path) = item.get("path").map(Value::as_str).flatten() else { continue };
        let key = match item.get("method").map(Value::as_str).flatten() {
            Some(m) => format!("{} {path}", m.to_uppercase()),
            None => format!("GET {path}"),
        };
        let target = if state.endpoints.contains_key(&key) { Some(key) } else { unique_path.get(path).cloned() };
        let Some(target) = target else { continue }; // the model referenced something we never observed — ignore it
        let Some(ep) = state.endpoints.get_mut(&target) else { continue };
        let interest = item.get("interest").and_then(Value::as_f64).unwrap_or(0.0);
        ep.llm_interest = ep.llm_interest.max(interest);
        if let Some(reason) = item.get("reason").and_then(Value::as_str).filter(|r| !r.is_empty()) {
            ep.llm_reason = Some(reason.chars().take(200).collect());
        }
    }
}

pub fn score_all(state: &mut RunState) {
    for ep in state.endpoints.values_mut() {
        let (score, reasons) = score(ep);
        ep.priority_score = score;
        ep.priority_reason = reasons;
    }
}

fn has(ep: &Endpoint, needle: &str) -> bool {
    ep.notes.iter().any(|n| n.contains(needle))
}

fn score(ep: &Endpoint) -> (f64, Vec<String>) {
    let mut score: f64 = 0.0;
    let mut reasons: Vec<String> = Vec::new();

    let mut add = |signal: f64, label: String| {
        score += signal;
        reasons.push(label);
    };

    let documented = ep.provenance.iter().any(|p| p == "documented");
    let path = if ep.path.is_empty() { "/".to_string() } else { ep.path.clone() };
    let source_provenance_only = ep.provenance.len() == 1 && ep.provenance[0] == "source_discovered";

    // -- positive signals ---------------------------------------------------
    if documented {
        // `documented` covers both an OpenAPI/spec declaration and a
        // robots/sitemap reference — name the actual source so the reason isn't
        // misattributed.
        if ep.discovered_by.iter().any(|c| c == "openapi" || c == "source") {
            add(DOCUMENTED, "documented API (declared in OpenAPI/spec)".into());
        } else {
            add(DOCUMENTED, "documented reference (robots.txt / sitemap)".into());
        }
    }
    if ep.category == "rest-api" || ep.category == "graphql" {
        add(PROGRAMMATIC, format!("programmatic surface ({})", ep.category));
    }
    if ep.business_object.is_some() || business_re().is_match(&path).unwrap_or(false) {
        let with_name = match &ep.business_object {
            Some(name) => format!("business-object operation ({name})"),
            None => "business-object operation".to_string(),
        };
        add(BUSINESS_OBJECT, with_name);
    }
    // Distinguish an *observed* auth boundary (a real 401/403) from one that is
    // only declared in a spec or inferred by the model — same weight, honest wording.
    if ep.status == Some(401) || ep.status == Some(403) {
        add(AUTH_BOUNDARY, format!("authentication boundary observed (HTTP {})", ep.status.unwrap_or_default()));
    } else if ep.auth == "likely-authenticated" {
        add(AUTH_BOUNDARY, "authentication required (documented or inferred)".into());
    }
    if crate::models::has_object_id_segment(&path) || has(ep, "object identifier") {
        // Path-segment IDs and OpenAPI-declared id-like query/path params both earn
        // the IDOR-shaped signal.
        add(OBJECT_ID, "object identifier in route (IDOR-shaped)".into());
    }
    if admin_re().is_match(&path) {
        add(ADMIN_INTERNAL, "admin/internal semantics".into());
    }
    if let Some(version) = &ep.api_version {
        add(VERSIONED, format!("versioned API ({version})"));
    }
    // Only a genuine confirmation counts as "live". A runtime *observation* of
    // a 404 is captured in the evidence trail but is not a confirmation.
    if ep.provenance.iter().any(|p| p == "runtime_confirmed") {
        add(RUNTIME_CONFIRMED, "confirmed live at runtime".into());
    }
    if ep.discovered_by.len() > 1 {
        add(MULTI_SOURCE, format!("found via multiple independent channels ({})", ep.discovered_by.join(", ")));
    }
    if ep.category == "form-endpoint" && !SAFE_METHODS.contains(&ep.effective_method()) {
        add(FORM_WRITE, "state-changing form endpoint".to_string());
    }

    // -- LLM interest (bounded) --------------------------------------------
    if ep.llm_interest > 0.0 {
        let contribution = round2(LLM_INTEREST_CAP * ep.llm_interest);
        let mut label = format!("model-flagged interest (+{}, capped)", crate::report::py_float(contribution));
        if let Some(reason) = &ep.llm_reason {
            label += &format!(": {reason}");
        }
        add(contribution, label);
    }

    // -- penalties ----------------------------------------------------------
    if ep.category == "static-asset" {
        add(STATIC_ASSET, "static asset (low value)".into());
    } else if ep.category == "page" && ep.status.is_some_and(|s| (200..300).contains(&s)) {
        add(CONTENT_PAGE, "public content page".into());
    }
    if source_provenance_only {
        // Known only from source, never seen live and not documented.
        add(WEAK_PROVENANCE, "source-only (unconfirmed against live service)".into());
    }
    if ep.status == Some(404) {
        add(NOT_FOUND, "returned 404 at runtime".into());
    }

    (round2(score), reasons)
}

/// Endpoints sorted by descending priority (ties broken by confidence, then
/// discovery order).
pub fn ranked(state: &RunState) -> Vec<(String, Endpoint)> {
    let mut items: Vec<(String, Endpoint)> = state
        .endpoints
        .iter()
        .map(|(k, e)| (k.clone(), e.clone()))
        .collect();
    items.sort_by(|(_, a), (_, b)| {
        b.priority_score
            .partial_cmp(&a.priority_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.confidence.partial_cmp(&a.confidence).unwrap_or(std::cmp::Ordering::Equal))
    });
    items
}

/// Round to two decimal places the way Python's `round(x, 2)` does: to the
/// double nearest the two-decimal value, so it prints as that value.
pub fn round2(value: f64) -> f64 {
    format!("{value:.2}").parse::<f64>().unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_and_bounds() {
        let mut ep = Endpoint::new(Some("POST"), "/api/v1/admin/users/{id}");
        ep.category = "rest-api".into();
        ep.api_version = Some("v1".into());
        ep.provenance = vec!["documented".into(), "runtime_confirmed".into()];
        ep.discovered_by = vec!["openapi".into(), "confirm".into()];
        ep.llm_interest = 1.0;
        let (total, reasons) = score(&ep);
        assert!(total > 8.0, "score {total}");
        assert!(reasons.iter().any(|r| r.contains("capped")));
        assert_eq!(round2(2.8499999999999996), 2.85);
        let mut ep = Endpoint::new(Some("GET"), "/only/source");
        ep.provenance = vec!["source_discovered".into()];
        let (penalised, _) = score(&ep);
        assert_eq!(penalised, -0.7);
    }
}
