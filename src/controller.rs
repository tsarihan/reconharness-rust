//! The adaptive reconnaissance controller.
//!
//! This is the part that makes the tool a *harness* rather than a scanner with
//! an LLM bolted on. The flow is:
//!
//! ```text
//! fingerprint -> build evidence (well-known + crawl)
//!             -> repeatedly pick the highest-value discovery channel
//!                given what we now know, re-planning as new artifacts appear
//!             -> selectively confirm high-value candidates (read-only)
//!             -> classify deterministically
//!             -> ask the LLM to resolve genuine semantic ambiguity (Job A)
//!             -> ask the LLM to advise prioritisation (Job B)
//!             -> score deterministically and render the handoff
//! ```
//!
//! Channel choice is driven by evidence: a discovered OpenAPI spec, JS bundle,
//! or target-linked source repo jumps ahead of continued blind probing, because
//! those have far greater expected information value.

use std::collections::HashSet;
use std::rc::Rc;
use std::sync::OnceLock;

use serde_json::{json, Map, Value};

use crate::classify;
use crate::discovery;
use crate::http::{Clock, SafeHTTPClient, Transport};
use crate::javascript;
use crate::llm::LlmClient;
use crate::models::{provenance, runtime_provenance_for, Endpoint, RunState};
use crate::openapi;
use crate::prioritize;
use crate::pyurl;
use crate::report;
use crate::source;

/// Everything a run needs besides the target itself.
#[derive(Clone, Debug)]
pub struct Options {
    pub budget: i64,
    pub delay: f64,
    pub timeout: f64,
    pub max_pages: usize,
    pub max_depth: usize,
    pub max_confirm: usize,
    /// Effectively "all ambiguous"; a runaway ceiling.
    pub max_semantic: usize,
    /// Endpoints per batched LLM classification call.
    pub llm_chunk: usize,
    pub outdir: String,
    pub cache_dir: Option<String>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            budget: 150,
            delay: 0.7,
            timeout: 10.0,
            max_pages: 30,
            max_depth: 3,
            max_confirm: 12,
            max_semantic: 200,
            llm_chunk: 10,
            outdir: "output".to_string(),
            cache_dir: None,
        }
    }
}

fn channel_source<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState) -> usize {
    source::inspect(client, state, 8)
}

fn channel_openapi<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState) -> usize {
    openapi::discover_and_parse(client, state)
}

fn channel_javascript<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState) -> usize {
    javascript::analyze(client, state, &[], 6)
}

fn channel_graphql<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState) -> usize {
    openapi::detect_graphql(client, state)
}

/// Run a full reconnaissance pass and write the handoff.
pub fn run_recon<T: Transport + Clone>(
    raw_target: &str,
    llm: &mut LlmClient,
    options: &Options,
    transport: T,
    clock: Rc<dyn Clock>,
    log: &mut dyn FnMut(&str),
) -> Result<RunState, String> {
    let (mut base_url, host) = normalize_target(raw_target)?;
    let mut state = RunState::new(&base_url, &host);
    state.started_at = Some(now_iso());

    let started = clock.now();
    let stats = state.stats.clone();

    let make_client = |url: &str| -> SafeHTTPClient<T> {
        let client = SafeHTTPClient::new(url, &host, stats.clone(), transport.clone(), clock.clone());
        let client = client
            .with_budget(options.budget)
            .with_delay(options.delay)
            .with_timeout(options.timeout);
        match &options.cache_dir {
            Some(dir) => client.with_cache_dir(Some(dir)),
            None => client.with_cache_dir(None),
        }
    };
    let mut client = make_client(&base_url);

    log(&format!("[*] Target: {base_url}  (budget={}, delay={}s)", options.budget, options.delay));

    // -- 1. fingerprint -----------------------------------------------------
    let mut seed = discovery::fingerprint(&mut client, &mut state);
    // A domain-only target may be HTTP-only: if HTTPS didn't respond, retry
    // once over http:// before giving up so the run isn't silently empty.
    if seed.status.is_none() && base_url.starts_with("https://") {
        log("[*] HTTPS did not respond; retrying once over http:// …");
        base_url = format!("http://{host}");
        state.target = base_url.clone();
        client = make_client(&base_url);
        seed = discovery::fingerprint(&mut client, &mut state);
    }
    let hints: Vec<String> = state
        .fingerprint
        .get("hints")
        .and_then(Value::as_array)
        .map(|h| h.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    let hints_text = if hints.is_empty() { "none".to_string() } else { hints.join(", ") };
    log(&format!(
        "[*] Fingerprint: HTTP {} · {hints_text}",
        state.fingerprint.get("status").map(value_as_text).unwrap_or_else(|| "None".to_string())
    ));

    // -- 2. build evidence: cheap metadata, then a bounded crawl ------------
    discovery::well_known(&mut client, &mut state);
    discovery::crawl(&mut client, &mut state, &seed, options.max_pages, options.max_depth);
    log(&format!(
        "[*] Evidence built: {} endpoints; artifacts: {}",
        state.endpoints.len(),
        summarize_artifacts(&state)
    ));

    // -- 3. adaptive channel loop ------------------------------------------
    discovery_loop(&mut client, &mut state, log);

    // -- 4. selective safe confirmation ------------------------------------
    let confirmed = confirm_candidates(&mut client, &mut state, options.max_confirm);
    if confirmed > 0 {
        log(&format!("[*] Confirmed {confirmed} high-value candidate(s) with read-only requests"));
    }

    // -- 5. deterministic classification -----------------------------------
    let ambiguous = classify::classify_all(&mut state);
    log(&format!(
        "[*] Classified {} endpoints; {} semantically ambiguous",
        state.stats.borrow().classified,
        ambiguous.len()
    ));

    // -- 6. LLM Job A: semantic classification of ALL ambiguous findings ----
    let llm_available = llm.available();
    if llm_available && !ambiguous.is_empty() {
        let changes = semantic_pass(llm, &mut state, &ambiguous[..ambiguous.len().min(options.max_semantic)], options.llm_chunk, log);
        if changes > 0 {
            log(&format!("[*] LLM refined {changes} ambiguous endpoint(s)"));
        }
    } else if !ambiguous.is_empty() && !llm_available {
        log("[!] LLM unavailable — proceeding deterministic-only");
    }

    // -- 7. LLM Job B: strategic prioritisation ----------------------------
    let mut focus_questions: Vec<String> = Vec::new();
    if llm_available {
        log(&format!(
            "[*] LLM prioritisation pass via {} — ranks the whole surface in one call; on a local model this may take a few minutes …",
            llm.model
        ));
        let t0 = clock.now();
        let priorities = llm.prioritize(&sanitized_surface(&state));
        log(&format!("    - prioritisation returned in {:.0}s", clock.now() - t0));
        if let Some(priorities) = priorities {
            let ranked_count = priorities.get("rankings").and_then(Value::as_array).map(Vec::len).unwrap_or(0);
            focus_questions = priorities
                .get("focus_questions")
                .and_then(Value::as_array)
                .map(|q| q.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            prioritize::apply_llm_rankings(&mut state, Some(&priorities));
            log(&format!(
                "[*] LLM prioritisation applied ({ranked_count} ranked, {} questions for the next testing phase)",
                focus_questions.len()
            ));
        }
    }

    // -- 8. collect prompt-injection findings, score, and report -----------
    collect_injections(&client, &mut state, log);
    state.stats.borrow_mut().llm_calls = llm.calls;
    prioritize::score_all(&mut state);
    state.duration_seconds = clock.now() - started;

    let run = report::write_all(&state, &options.outdir, &llm.model, Some(&focus_questions))
        .map_err(|e| format!("could not write {}: {e}", options.outdir))?;
    log(&format!(
        "[*] Done in {}s · {} requests · {} LLM calls · wrote {}/",
        value_as_text(run.get("duration_seconds").unwrap_or(&Value::Null)),
        value_as_text(run.get("requests").unwrap_or(&Value::Null)),
        value_as_text(run.get("llm_calls").unwrap_or(&Value::Null)),
        options.outdir
    ));
    safety_summary(&state, log);
    Ok(state)
}

fn value_as_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => "None".to_string(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// adaptive channel selection
// ---------------------------------------------------------------------------

/// Run discovery channels highest-value-first, re-planning as evidence grows.
pub fn discovery_loop<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState, log: &mut dyn FnMut(&str)) {
    let mut ran: HashSet<&'static str> = HashSet::new();
    while client.budget_remaining() > 0 {
    let plan = plan_channels(state, &ran);
    let Some((score, name)) = plan.into_iter().next() else { break };
    let gain = match name {
        "source" => channel_source(client, state),
        "openapi" => channel_openapi(client, state),
        "javascript" => channel_javascript(client, state),
        _ => channel_graphql(client, state),
    };
    ran.insert(name);
    log(&format!(
        "    - channel {name}: +{gain} endpoints (evidence-score {score}, budget left {})",
        client.budget_remaining()
    ));
}
}

/// Score the not-yet-run channels by expected information value *now*.
///
/// Evidence promotes a channel: a surfaced spec/JS/source artifact makes that
/// channel high-value; without evidence, speculative channels are skipped.
/// Re-evaluated each iteration, so an artifact surfaced by one channel can
/// promote another. Returned in run order as `(score, name)`.
pub fn plan_channels(state: &RunState, ran: &HashSet<&'static str>) -> Vec<(i64, &'static str)> {
    let have_spec = !state.get_artifacts("spec_hint").is_empty();
    let have_js = !state.get_artifacts("js").is_empty() || !state.inline_scripts.is_empty();
    let have_src = !state.get_artifacts("source_repo").is_empty();

    let candidates: [(i64, &'static str); 4] = [
        (if have_src { 3 } else { 0 }, "source"),
        // always a bounded try
        (if have_spec { 3 } else { 1 }, "openapi"),
        (if have_js { 2 } else { 0 }, "javascript"),
        (1, "graphql"),
    ];
    let mut plan: Vec<(i64, &'static str)> = candidates
        .into_iter()
        .filter(|(score, name)| *score > 0 && !ran.contains(name))
        .collect();
    // Stable, descending by score: equal scores keep the listed order.
    plan.sort_by(|a, b| b.0.cmp(&a.0));
    plan
}

// ---------------------------------------------------------------------------
// selective safe confirmation
// ---------------------------------------------------------------------------

fn param_template_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"<[^>]+>|\{[^}]+\}|(?:^|/):[A-Za-z_]").unwrap())
}

/// Does the path still contain an unresolved framework parameter?
pub fn is_parameterized(path: &str) -> bool {
    param_template_re().is_match(path)
}

/// Describe a non-confirming runtime status honestly. A 429/503 means the
/// target throttled us — the route's existence is unknown, not disproven.
fn observation_note(status: Option<i64>) -> String {
    match status {
        Some(429) => "rate-limited; existence unknown".to_string(),
        Some(503) => "server unavailable; existence unknown".to_string(),
        Some(404) => "not present at this path".to_string(),
        Some(s) => format!("observed HTTP {s}"),
        None => "observed HTTP None".to_string(),
    }
}

#[derive(Clone, PartialEq)]
struct ConfirmPriority {
    documented: bool,
    business: bool,
    has_id: bool,
    confidence: f64,
}

impl PartialOrd for ConfirmPriority {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(ordinal(self, other))
    }
}

fn ordinal(a: &ConfirmPriority, b: &ConfirmPriority) -> std::cmp::Ordering {
    // Boolean fields compare as False < True, as Python tuples do.
    b.documented
        .cmp(&a.documented)
        .then_with(|| b.business.cmp(&a.business))
        .then_with(|| b.has_id.cmp(&a.has_id))
        .then_with(|| b.confidence.partial_cmp(&a.confidence).unwrap_or(std::cmp::Ordering::Equal))
}

fn confirm_priority(ep: &Endpoint) -> ConfirmPriority {
    let lower = ep.path.to_lowercase();
    let business = ["account", "transaction", "transfer", "balance", "admin", "user"].iter().any(|w| lower.contains(w));
    let has_id = ep.path.contains('{') || ep.path.split('/').any(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()));
    ConfirmPriority { documented: ep.provenance.iter().any(|p| p == "documented"), business, has_id, confidence: ep.confidence }
}

/// Confirm top unconfirmed candidates with read-only requests only. Returns the
/// number of actual confirmations.
///
/// Two safe passes, and unresolved parameterized templates are never probed:
/// 1. GET the highest-value readable *concrete* routes. 2xx/3xx/401/403/405
///    confirms the route exists; a 404 is recorded as a runtime observation of
///    a miss, not a confirmation.
/// 2. OPTIONS the highest-value *write* routes. OPTIONS is side-effect-free and,
///    on many frameworks, returns the `Allow` methods — so a POST/DELETE route
///    can be confirmed to exist without ever issuing the write.
pub fn confirm_candidates<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState, limit: usize) -> usize {
    let mut confirmed = 0usize;

    // Pass 1 — readable concrete routes, checked with GET.
    let mut readable: Vec<(String, ConfirmPriority)> = state
        .endpoints
        .iter()
        .filter(|(_, ep)| {
            ep.status.is_none()
                && matches!(ep.effective_method(), "GET" | "HEAD" | "OPTIONS")
                && ["rest-api", "graphql", "unknown", "documentation"].contains(&ep.category.as_str())
                && !is_parameterized(&ep.path)
        })
        .map(|(k, ep)| (k.clone(), confirm_priority(ep)))
        .collect();
    readable.sort_by(|(_, a), (_, b)| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    for key in readable.iter().take(limit).map(|(k, _)| k.clone()) {
        if client.budget_remaining() <= 0 {
            break;
        }
        let (method, path) = {
            let ep = &state.endpoints[&key];
            (ep.effective_method().to_uppercase(), ep.path.clone())
        };
        // Probe with the endpoint's OWN safe method — a HEAD route confirmed via
        // GET would be stored with GET's status, which may differ.
        let resp = match method.as_str() {
            "HEAD" => client.head(&path),
            "OPTIONS" => client.options(&path),
            _ => client.get(&path),
        };
        let ep = state.endpoints.get_mut(&key).expect("key came from the map");
        if resp.status.is_none() {
            continue;
        }
        if resp.status == Some(429) || resp.status == Some(503) {
            // A throttle is not the route's real state; leave `status` unobserved
            // so a transient 429 can't masquerade as this endpoint's response.
            ep.add_evidence(&format!(
                "runtime observation: {} {path} -> {} ({})",
                method,
                resp.status.unwrap_or_default(),
                observation_note(resp.status)
            ));
            continue;
        }
        let redirected = resp
            .final_url
            .as_deref()
            .is_some_and(|f| client.normalize(f) != client.normalize(&ep.path));
        if redirected {
            // The probe redirected elsewhere: the final status is the
            // destination's, not this route's. Record it as present but leave
            // its own status unobserved, and read a redirect to login as an
            // auth boundary — so a protected route can't be mistaken for a
            // public 200.
            let dest = discovery::path_of(resp.final_url.as_deref().unwrap_or(""));
            ep.mark("confirm", Some(provenance::RUNTIME_CONFIRMED));
            ep.add_evidence(&format!(
                "read-only confirmation: {} {path} -> redirect to {dest} (route's own status not observed)",
                method
            ));
            ep.notes.push(format!("redirects to {dest}"));
            if discovery::login_path_re().is_match(&dest) {
                ep.auth = "likely-authenticated".into();
            }
            ep.confidence = f64::min(1.0, ep.confidence + 0.1);
            confirmed += 1;
            continue;
        }
        ep.status = resp.status;
        let ct = resp.content_type();
        if !ct.is_empty() {
            ep.content_type = Some(ct);
        }
        let prov = runtime_provenance_for(resp.status);
        ep.mark("confirm", Some(prov));
        if prov == provenance::RUNTIME_CONFIRMED {
            ep.add_evidence(&format!("read-only confirmation: {} {path} -> {}", method, resp.status.unwrap_or_default()));
            ep.confidence = f64::min(1.0, ep.confidence + 0.1);
            confirmed += 1; // count only actual confirmations, not 404 misses
        } else {
            ep.add_evidence(&format!(
                "runtime observation: {} {path} -> {} ({})",
                method,
                resp.status.unwrap_or_default(),
                observation_note(resp.status)
            ));
        }
    }

    // Pass 2 — concrete write routes, existence probed with OPTIONS (never invoked).
    let mut writes: Vec<(String, ConfirmPriority)> = state
        .endpoints
        .iter()
        .filter(|(_, ep)| ep.status.is_none() && !matches!(ep.effective_method(), "GET" | "HEAD" | "OPTIONS") && !is_parameterized(&ep.path))
        .map(|(k, ep)| (k.clone(), confirm_priority(ep)))
        .collect();
    writes.sort_by(|(_, a), (_, b)| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    for key in writes.iter().take(limit / 2).map(|(k, _)| k.clone()) {
        if client.budget_remaining() <= 0 {
            break;
        }
        let path = state.endpoints[&key].path.clone();
        let resp = client.options(&path);
        let ep = state.endpoints.get_mut(&key).expect("key came from the map");
        if resp.status.is_none() {
            continue;
        }
        if resp.status == Some(429) || resp.status == Some(503) {
            ep.add_evidence(&format!(
                "OPTIONS {path} -> {} ({})",
                resp.status.unwrap_or_default(),
                observation_note(resp.status)
            ));
            continue;
        }
        let redirected = resp
            .final_url
            .as_deref()
            .is_some_and(|f| client.normalize(f) != client.normalize(&ep.path));
        if redirected {
            // OPTIONS redirected elsewhere (e.g. to /login): the Allow header now
            // belongs to the destination, not this route, so it can't confirm
            // the write route exists.
            let dest = discovery::path_of(resp.final_url.as_deref().unwrap_or(""));
            ep.add_evidence(&format!("OPTIONS {path} -> redirect to {dest} (route's own existence not confirmed)"));
            ep.notes.push(format!("redirects to {dest}"));
            if discovery::login_path_re().is_match(&dest) && ep.auth == "unknown" {
                ep.auth = "likely-authenticated".into();
            }
            continue;
        }
        // Existence is probed with OPTIONS and the write method is NEVER issued,
        // so the OPTIONS status is NOT this route's own status. Keep the route's
        // `status` unobserved; capture the OPTIONS result as evidence.
        let prov = runtime_provenance_for(resp.status);
        let allow = resp.header("allow").to_string();
        // Token-compare against Allow (not substring: "POST" must not match "POSTING").
        let allow_tokens: HashSet<String> = if allow.is_empty() { HashSet::new() } else { allow.split(',').map(|t| t.trim().to_uppercase()).collect() };
        let method = ep.effective_method().to_uppercase();
        let detail = format!("OPTIONS {path} -> {}", resp.status.unwrap_or_default())
            + (&if allow.is_empty() { String::new() } else { format!("; Allow: {allow}") });
        if prov == provenance::RUNTIME_CONFIRMED && allow_tokens.contains(&method) {
            // Confirmed: OPTIONS routed AND its Allow header explicitly lists this
            // method — the strongest existence signal OPTIONS can give without
            // ever issuing the write.
            ep.mark("confirm", Some(prov));
            ep.add_evidence(&format!(
                "existence confirmed via OPTIONS Allow (write method never sent): {detail}"
            ));
            ep.notes.push(format!(
                "{} route confirmed present via OPTIONS (Allow lists {method}); write method never sent",
                ep.method.clone().unwrap_or_default()
            ));
            ep.confidence = f64::min(1.0, ep.confidence + 0.05);
            confirmed += 1; // count only actual confirmations
        } else if !allow_tokens.is_empty() && !allow_tokens.contains(&method) {
            // The path responds to OPTIONS but Allow omits this method, so the
            // write route is NOT confirmed live.
            ep.add_evidence(&format!("existence probed via OPTIONS: {detail}"));
            ep.notes.push(format!(
                "OPTIONS Allow omits {method}: path exists but this method is not offered here (not runtime-confirmed)"
            ));
        } else if prov == provenance::RUNTIME_CONFIRMED {
            // OPTIONS responded but sent no Allow header. Generic/CORS handlers
            // answer OPTIONS for any path, so this does NOT prove the write
            // route exists.
            ep.add_evidence(&format!(
                "OPTIONS responded without an Allow header — existence unconfirmed (write method never sent): {detail}"
            ));
            ep.notes.push("OPTIONS returned no Allow header; route existence unconfirmed".into());
        } else {
            ep.mark("confirm", Some(prov));
            ep.add_evidence(&format!(
                "runtime observation via OPTIONS ({}): {detail}",
                observation_note(resp.status)
            ));
        }
    }

    confirmed
}

// ---------------------------------------------------------------------------
// LLM Job A helper
// ---------------------------------------------------------------------------

/// Classify ALL ambiguous findings, batched to keep round-trips low. Returns
/// the number of endpoints the model refined.
///
/// The model sees each endpoint's sanitised evidence plus a shared sample of
/// known paths for context. Batching (default 10/call) means a target with 40
/// ambiguous routes needs ~4 calls, not 40 — important for a slow local model —
/// while staying far inside the context window.
pub fn semantic_pass(
    llm: &mut LlmClient,
    state: &mut RunState,
    ambiguous: &[String],
    chunk_size: usize,
    log: &mut dyn FnMut(&str),
) -> usize {
    let all_paths: Vec<String> = state.endpoints.values().map(|e| e.path.clone()).collect();
    let total = ambiguous.len();
    let chunks: Vec<&[String]> = ambiguous.chunks(chunk_size.max(1)).collect();
    log(&format!(
        "[*] LLM semantic pass: {total} ambiguous endpoint(s) in {} batch(es) of <={chunk_size} via {} — a local model is slow, so each batch may take a few minutes (progress below)",
        chunks.len(),
        llm.model
    ));
    let mut changes = 0;
    let clock = std::time::Instant::now();
    for (ci, chunk) in chunks.iter().enumerate() {
        log(&format!("    - batch {}/{}: classifying {} endpoint(s) …", ci + 1, chunks.len(), chunk.len()));
        let t0 = clock.elapsed().as_secs_f64();
        let refs: Vec<&Endpoint> = chunk.iter().filter_map(|k| state.endpoints.get(k)).collect();
        let results = llm.classify_semantics_batch(&refs, &all_paths);
        let dt = clock.elapsed().as_secs_f64() - t0;
        let mut refined = 0;
        for key in chunk.iter() {
            let Some(result) = results.get(key).and_then(Value::as_object) else { continue };
            let ep = state.endpoints.get_mut(key).expect("key came from the map");
            if result.get("injection_filtered").and_then(Value::as_bool) == Some(true) {
                let note = "evidence contained possible prompt-injection content; filtered before LLM";
                if !ep.notes.iter().any(|n| n == note) {
                    ep.notes.push(note.to_string());
                }
            }
            if apply_semantic_result(ep, result) {
                refined += 1;
            }
        }
        changes += refined;
        log(&format!(
            "      batch {}/{} done in {:.0}s — {}/{} classified, {refined} refined",
            ci + 1,
            chunks.len(),
            dt,
            results.len(),
            chunk.len()
        ));
    }
    changes
}

/// Apply one validated LLM result. Category is a semantic call the model may
/// refine (only away from unknown/page); deterministic facts always stand.
pub fn apply_semantic_result(ep: &mut Endpoint, result: &Map<String, Value>) -> bool {
    let conf = match result.get("confidence") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_f64().unwrap_or(0.0)),
    };
    // An explicit low confidence means the suggestion is noise — change nothing.
    if conf.is_some_and(|c| c < 0.25) {
        return false;
    }
    let mut changed = false;
    let mut reclassified = false;
    let category = result.get("category").and_then(Value::as_str).filter(|c| !c.is_empty());
    let reason = result.get("reason").and_then(Value::as_str).unwrap_or("");
    if let Some(new_category) = category {
        if new_category != ep.category && (ep.category == "unknown" || ep.category == "page") {
            ep.notes.push(format!("LLM reclassified {} -> {new_category}: {reason}", ep.category));
            ep.category = new_category.to_string();
            changed = true;
            reclassified = true;
        }
    }
    let business = result
        .get("business_object")
        .and_then(Value::as_str)
        .filter(|b| !b.is_empty());
    if let Some(business) = business {
        if ep.business_object.is_none() {
            ep.business_object = Some(business.to_string());
            changed = true;
        }
    }
    // Auth: only *fill a blank*, never override an observed boundary.
    let likely_auth = result.get("likely_auth_boundary").and_then(Value::as_bool).unwrap_or(false);
    if likely_auth && ep.auth == "unknown" && ep.status.is_none() {
        ep.auth = "likely-authenticated".into();
        ep.add_evidence("auth boundary inferred by LLM (no runtime confirmation)");
        changed = true;
    }
    if let Some(Value::Array(props)) = result.get("interesting_properties") {
        for prop in props {
            let note = format!("LLM: {}", prop.as_str().unwrap_or_default());
            if !ep.notes.iter().any(|n| n == &note) {
                ep.notes.push(note);
            }
        }
    }
    // Reflect the model's confidence only when it actually *reclassified* the
    // category — that's when the endpoint's old (deterministic) confidence was
    // for the wrong category.
    if reclassified {
        if let Some(conf) = conf {
            ep.confidence = conf;
        }
    }
    changed
}

/// The fact-only view handed to the LLM for Job B — never any response bodies.
pub fn sanitized_surface(state: &RunState) -> Vec<Value> {
    state
        .endpoints
        .values()
        .filter(|ep| ep.category != "static-asset")
        .map(|ep| {
            json!({
                "method": ep.method.clone().unwrap_or_else(|| "GET".to_string()),
                "path": ep.path,
                "category": ep.category,
                "auth": ep.auth,
                "status": ep.status,
                "provenance": ep.provenance,
                "discovered_by": ep.discovered_by,
                "api_version": ep.api_version,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// misc
// ---------------------------------------------------------------------------

/// Validate a target and return `(base URL, bare host)`.
pub fn normalize_target(raw: &str) -> Result<(String, String), String> {
    let mut raw = raw.trim().to_string();
    if !raw.starts_with("http://") && !raw.starts_with("https://") {
        raw = format!("https://{raw}");
    }
    let parsed = pyurl::split(&raw);
    // `hostname` strips any userinfo/port safely. A bare scheme ("https://") or
    // a host with no dot ("localhost" aside) isn't a usable target — reject it
    // loudly instead of running an empty scan and exiting 0.
    let host = pyurl::hostname(&raw);
    if host.is_empty() || (!host.contains('.') && host != "localhost") {
        return Err(format!("invalid target {}: expected the domain of the target to scan", python_repr(raw.trim())));
    }
    Ok((format!("{}://{}", parsed.scheme, parsed.netloc), host))
}

/// Render a string the way Python's `repr` does for the error message.
fn python_repr(s: &str) -> String {
    if s.contains('\'') && !s.contains('"') {
        format!("\"{s}\"")
    } else {
        format!("'{}'", s.replace('\'', "\\'"))
    }
}

fn summarize_artifacts(state: &RunState) -> String {
    let mut parts: Vec<String> = Vec::new();
    for kind in ["spec_hint", "js", "source_repo", "sitemap_url"] {
        let n = state.get_artifacts(kind).len();
        if n > 0 {
            parts.push(format!("{kind}={n}"));
        }
    }
    if parts.is_empty() { "none".to_string() } else { parts.join(", ") }
}

/// Record prompt-injection findings observed on the target, with provenance.
///
/// Detection happens in the HTTP layer (every fetched body is scanned once);
/// here each finding is logged, stored on the run, and the endpoint it lives
/// at is tagged so the pentester sees *where* the injection-shaped content is.
pub fn collect_injections<T: Transport>(client: &SafeHTTPClient<T>, state: &mut RunState, log: &mut dyn FnMut(&str)) {
    for finding in &client.injections {
        log(&format!(
            "[!] Prompt-injection content at {} (HTTP {}): {}",
            finding.source,
            finding.status.map(|s| s.to_string()).unwrap_or_else(|| "None".to_string()),
            finding.snippet.chars().take(80).collect::<String>()
        ));
        let path = {
            let p = pyurl::split(&finding.source).path;
            if p.is_empty() { "/".to_string() } else { p }
        };
        let snippet: String = finding.snippet.chars().take(120).collect();
        for ep in state.endpoints.values_mut() {
            if ep.path == path {
                let note = "prompt-injection-shaped content present at this URL";
                if !ep.notes.iter().any(|n| n == note) {
                    ep.notes.push(note.to_string());
                    ep.add_evidence(&format!("prompt-injection content observed: {snippet}"));
                }
            }
        }
        state.injections.push(finding.clone());
    }
    if !state.injections.is_empty() {
        log(&format!("[!] {} prompt-injection finding(s) recorded", state.injections.len()));
    }
}

fn safety_summary(state: &RunState, log: &mut dyn FnMut(&str)) {
    let writes = state
        .endpoints
        .values()
        .filter(|e| !crate::http::SAFE_METHODS.contains(&e.effective_method()))
        .count();
    log(&format!(
        "[*] Safety: read-only methods only; {} unsafe refused; {writes} state-changing operation(s) recorded as intel, none invoked",
        state.stats.borrow().unsafe_refused
    ));
}

/// The current UTC time in Python's `datetime.isoformat(timespec="seconds")` form.
fn now_iso() -> String {
    let secs = SystemUnix::now();
    // Civil-from-days algorithm by Howard Hinnant, for UTC.
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        y,
        m,
        d,
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

struct SystemUnix;

impl SystemUnix {
    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_targets() {
        assert_eq!(normalize_target("h.test").unwrap(), ("https://h.test".to_string(), "h.test".to_string()));
        assert_eq!(normalize_target("http://localhost:8888").unwrap(), ("http://localhost:8888".to_string(), "localhost".to_string()));
        assert_eq!(normalize_target("https://").unwrap_err(), "invalid target 'https://': expected the domain of the target to scan");
        assert_eq!(normalize_target("http://nohost").unwrap_err().contains("nohost"), true);
        assert!(is_parameterized("/x/<int:id>"));
        assert!(is_parameterized("/x/{id}"));
        assert!(is_parameterized("/:id"));
        assert!(!is_parameterized("/x/123"));
    }

    #[test]
    fn applies_model_results_cautiously() {
        let mut ep = Endpoint::new(Some("GET"), "/x");
        let result = json!({"category": "rest-api", "confidence": 0.7, "reason": "json api", "business_object": "thing", "likely_auth_boundary": true, "interesting_properties": ["a"]});
        assert!(apply_semantic_result(&mut ep, result.as_object().unwrap()));
        assert_eq!(ep.category, "rest-api");
        assert_eq!(ep.confidence, 0.7);
        assert_eq!(ep.auth, "likely-authenticated");
        let mut ep = Endpoint::new(Some("GET"), "/y");
        ep.category = "page".into();
        let low = json!({"category": "rest-api", "confidence": 0.1});
        assert!(!apply_semantic_result(&mut ep, low.as_object().unwrap()));
        assert_eq!(ep.category, "page");
    }
}
