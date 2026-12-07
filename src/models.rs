//! Core data model for the Recon Harness.
//!
//! Everything the harness learns about a target is one of two things: an
//! [`Endpoint`] record, or a piece of run-level bookkeeping ([`RunStats`] /
//! [`RunState`]). The model is deliberately flat and JSON-serialisable — the
//! deliverable is an auditable, evidence-backed handoff, not a clever object
//! graph.
//!
//! The one idea worth internalising here is **provenance**. *How* we learned
//! about a route is kept strictly separate from *what a live request
//! returned*. A path that appears in source code or an OpenAPI document is a
//! claim; a path we actually issued a request against is an observation.

use indexmap::IndexMap;
use serde::Serialize;
use std::cell::RefCell;
use std::rc::Rc;

/// A value shared between the run state and the HTTP client it hands out.
pub type Shared<T> = Rc<RefCell<T>>;

// A versioned route segment: numeric (/v1/), templated (/v{version}/), or a
// framework converter (/v<int:version>/). Recognising all three keeps the
// "this route is versioned" signal from silently dropping documented but
// parameterised versions. Shared so every channel extracts versions identically.
fn version_re() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"(?i)/v(\d+|\{[^}]+\}|<[^>]+>)(?:/|$)").unwrap())
}

// An object-identifier path segment: a numeric id, a templated {id}, or a :id.
// A *version* template like "/v{version}/" is deliberately NOT matched (the
// segment is "v{version}", not a bare "{…}"), so every channel agrees on what
// is IDOR-shaped.
fn id_segment_re() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"/(?:\d+|\{[^}]+\}|:[a-zA-Z_]+)(?:/|$)").unwrap())
}

pub fn version_from_path(path: &str) -> Option<String> {
    version_re().captures(path).map(|c| format!("v{}", &c[1]))
}

pub fn has_object_id_segment(path: &str) -> bool {
    id_segment_re().is_match(path)
}

pub(crate) fn id_segment_re_cached() -> &'static regex::Regex {
    id_segment_re()
}

/// How we came to know that an endpoint exists. Kept as plain strings because
/// they are serialised straight into the handoff.
pub mod provenance {
    /// We issued a request but it was a miss (404/…).
    pub const RUNTIME_OBSERVED: &str = "runtime_observed";
    /// Declared in an OpenAPI/Swagger document.
    pub const DOCUMENTED: &str = "documented";
    /// Referenced by the front-end JavaScript.
    pub const CLIENT_DISCOVERED: &str = "client_discovered";
    /// Found in target-linked public source code.
    pub const SOURCE_DISCOVERED: &str = "source_discovered";
    /// A routed response proved the route exists.
    pub const RUNTIME_CONFIRMED: &str = "runtime_confirmed";
}

/// Map an observed HTTP status to runtime provenance, consistently everywhere.
///
/// A *routed* response confirms the route exists (2xx/3xx, or 401/403/405 — an
/// auth boundary or method mismatch on a real resource). A 404 or a transport
/// miss is only a runtime *observation*, never a confirmation.
pub fn runtime_provenance_for(status: Option<i64>) -> &'static str {
    match status {
        Some(s) if (200..400).contains(&s) || [401, 403, 405].contains(&s) => {
            provenance::RUNTIME_CONFIRMED
        }
        _ => provenance::RUNTIME_OBSERVED,
    }
}

/// Classification vocabulary. Plain strings so a model-proposed refinement can
/// round-trip through JSON without ceremony.
pub const CATEGORIES: [&str; 7] = [
    "rest-api",
    "graphql",
    "form-endpoint",
    "static-asset",
    "page",
    "documentation",
    "unknown",
];

/// A single discovered surface. Merged in place when re-discovered.
#[derive(Clone, Debug, Serialize)]
pub struct Endpoint {
    pub method: Option<String>,
    pub path: String,
    pub category: String,
    pub auth: String,
    pub status: Option<i64>,
    /// Observed response Content-Type, when fetched.
    pub content_type: Option<String>,

    /// Free-form provenance markers. `discovered_by` names the *channel*
    /// (crawl, openapi, javascript, source, ...); `provenance` names the
    /// semantic class. Both accumulate across channels.
    pub discovered_by: Vec<String>,
    pub provenance: Vec<String>,
    pub evidence: Vec<String>,

    pub confidence: f64,
    pub api_version: Option<String>,
    pub notes: Vec<String>,

    /// Advisory fields written by the LLM semantic pass. They can *raise*
    /// priority but never override a deterministic fact (status/provenance).
    pub business_object: Option<String>,
    pub llm_interest: f64,
    pub llm_reason: Option<String>,

    pub priority_score: f64,
    pub priority_reason: Vec<String>,
}

impl Endpoint {
    pub fn new(method: Option<&str>, path: &str) -> Endpoint {
        Endpoint {
            method: method.map(str::to_string),
            path: path.to_string(),
            category: "unknown".into(),
            auth: "unknown".into(),
            status: None,
            content_type: None,
            discovered_by: Vec::new(),
            provenance: Vec::new(),
            evidence: Vec::new(),
            confidence: 0.5,
            api_version: None,
            notes: Vec::new(),
            business_object: None,
            llm_interest: 0.0,
            llm_reason: None,
            priority_score: 0.0,
            priority_reason: Vec::new(),
        }
    }

    /// Identity used for dedupe/merge: normalised method + path.
    pub fn key(&self) -> String {
        let method = self.method.as_deref().unwrap_or("GET");
        format!("{} {}", method.to_uppercase(), self.path)
    }

    pub fn effective_method(&self) -> &str {
        self.method.as_deref().unwrap_or("GET")
    }

    pub fn add_evidence(&mut self, note: &str) {
        if !note.is_empty() && !self.evidence.iter().any(|e| e == note) {
            self.evidence.push(note.to_string());
        }
    }

    pub fn add_note(&mut self, note: &str) {
        if !self.notes.iter().any(|n| n == note) {
            self.notes.push(note.to_string());
        }
    }

    pub fn mark(&mut self, channel: &str, provenance: Option<&str>) {
        if !channel.is_empty() && !self.discovered_by.iter().any(|c| c == channel) {
            self.discovered_by.push(channel.to_string());
        }
        if let Some(value) = provenance {
            if !self.provenance.iter().any(|p| p == value) {
                self.provenance.push(value.to_string());
            }
        }
    }

    /// Fold another observation of the same (method, path) into this one.
    ///
    /// Lists are unioned so multi-source discovery is preserved (an endpoint
    /// seen in both the OpenAPI spec *and* the client JS is a stronger signal
    /// than either alone). A concrete runtime status always wins over `None`.
    pub fn merge(&mut self, other: &Endpoint) {
        for chan in &other.discovered_by {
            if !self.discovered_by.iter().any(|c| c == chan) {
                self.discovered_by.push(chan.clone());
            }
        }
        for prov in &other.provenance {
            if !self.provenance.iter().any(|p| p == prov) {
                self.provenance.push(prov.clone());
            }
        }
        for ev in &other.evidence {
            self.add_evidence(ev);
        }
        for note in &other.notes {
            self.add_note(note);
        }

        // A real observation beats an unobserved claim.
        if other.status.is_some() && self.status.is_none() {
            self.status = other.status;
        }
        if self.content_type.as_deref().unwrap_or("").is_empty() {
            if let Some(ct) = &other.content_type {
                if !ct.is_empty() {
                    self.content_type = Some(ct.clone());
                }
            }
        }
        // Fill blanks, but never downgrade a decided classification to unknown.
        if self.category == "unknown" && other.category != "unknown" {
            self.category = other.category.clone();
        }
        let blank = |a: &str| a == "unknown";
        if blank(&self.auth) && !blank(&other.auth) {
            self.auth = other.auth.clone();
        } else if !blank(&self.auth) && self.auth != "mixed" && !blank(&other.auth) && self.auth != other.auth {
            // Two channels disagree (e.g. source says public, live spec requires
            // auth) — record the conflict rather than letting discovery order decide.
            self.auth = "mixed".into();
        }
        if self.api_version.is_none() {
            if let Some(v) = &other.api_version {
                self.api_version = Some(v.clone());
            }
        }
        if self.business_object.is_none() {
            if let Some(b) = &other.business_object {
                self.business_object = Some(b.clone());
            }
        }
        self.confidence = self.confidence.max(other.confidence);
        self.llm_interest = self.llm_interest.max(other.llm_interest);
    }
}

/// Counters that make the run auditable and drive adaptive backoff.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RunStats {
    pub requests: i64,
    pub cache_hits: i64,
    pub timeouts: i64,
    pub rate_limits: i64,
    pub redirects: i64,
    pub errors: i64,
    pub discovered: i64,
    pub classified: i64,
    pub llm_calls: i64,
    pub unsafe_refused: i64,
    #[serde(default)]
    pub discovery_channels: IndexMap<String, i64>,
}

impl RunStats {
    pub fn channel_yield(&mut self, channel: &str, n: i64) {
        if n != 0 {
            *self.discovery_channels.entry(channel.to_string()).or_insert(0) += n;
        }
    }
}

/// One prompt-injection-shaped string found on the target, with its provenance.
#[derive(Clone, Debug, Serialize)]
pub struct Injection {
    pub source: String,
    pub method: String,
    pub status: Option<i64>,
    pub snippet: String,
}

/// Everything the controller accumulates over a single run.
#[derive(Debug, Default)]
pub struct RunState {
    /// Normalised base URL of the target.
    pub target: String,
    /// Bare host of the target to scan.
    pub host: String,
    /// Insertion-ordered so the handoff lists routes in discovery order before ranking.
    pub endpoints: IndexMap<String, Endpoint>,
    pub stats: Shared<RunStats>,
    /// Artifacts surfaced by one channel and consumed by another: discovered
    /// spec URLs, JS bundle URLs, advertised source repositories, etc.
    pub artifacts: IndexMap<String, Vec<String>>,
    pub fingerprint: serde_json::Map<String, serde_json::Value>,
    pub started_at: Option<String>,
    pub duration_seconds: f64,
    pub notes: Vec<String>,
    pub injections: Vec<Injection>,
    /// Inline `<script>` bodies collected during the crawl, analysed by the JS
    /// channel (bounded). Kept off the serialised report.
    pub inline_scripts: Vec<String>,
}

impl RunState {
    pub fn new(target: &str, host: &str) -> RunState {
        RunState {
            target: target.to_string(),
            host: host.to_string(),
            ..RunState::default()
        }
    }

    /// Insert or merge an endpoint by identity; returns the key it is stored under.
    pub fn add(&mut self, endpoint: Endpoint) -> String {
        let key = endpoint.key();
        if let Some(existing) = self.endpoints.get_mut(&key) {
            existing.merge(&endpoint);
            return key;
        }
        self.endpoints.insert(key.clone(), endpoint);
        self.stats.borrow_mut().discovered += 1;
        key
    }

    /// Record a cross-channel artifact. Returns `true` if it was new.
    pub fn artifact(&mut self, kind: &str, value: &str) -> bool {
        let bucket = self.artifacts.entry(kind.to_string()).or_default();
        if bucket.iter().any(|v| v == value) {
            return false;
        }
        bucket.push(value.to_string());
        true
    }

    pub fn get_artifacts(&self, kind: &str) -> &[String] {
        self.artifacts.get(kind).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Keep a bounded, de-duplicated set of inline `<script>` bodies.
    pub fn add_inline_script(&mut self, body: &str, cap: usize) {
        if !body.is_empty() && !self.inline_scripts.iter().any(|s| s == body) && self.inline_scripts.len() < cap {
            self.inline_scripts.push(body.to_string());
        }
    }

    pub fn note(&mut self, message: &str) {
        if !message.is_empty() && !self.notes.iter().any(|n| n == message) {
            self.notes.push(message.to_string());
        }
    }

    /// The keys of every endpoint, in discovery order.
    pub fn keys(&self) -> Vec<String> {
        self.endpoints.keys().cloned().collect()
    }

    pub fn get(&self, key: &str) -> Option<&Endpoint> {
        self.endpoints.get(key)
    }
}
