//! Render the three deliverables from run state.
//!
//! * `run.json` — machine-readable run metadata + counters (auditable).
//! * `endpoints.json` — the full endpoint inventory, priority-sorted.
//! * `attack_surface.md` — the human handoff: what to hit first and why.
//!
//! The Markdown is intentionally plain. The value is in the evidence and the
//! explicit reasons, not the formatting.

use indexmap::IndexMap;
use serde_json::{json, Value};

use crate::models::{Endpoint, RunState};
use crate::prioritize::ranked;

/// "Hit first" should be a shortlist. P1 is the top [`P1_MAX`] endpoints by
/// score that also clear [`P2_FLOOR`]; everything else above the floor is P2;
/// the rest is P3.
const P1_MAX: usize = 12;
const P2_FLOOR: f64 = 3.0;

/// Legend entries in the order the Markdown report lists them.
const PROVENANCE_LEGEND: [(&str, &str); 5] = [
    ("runtime_observed", "Observed — we issued a request and saw this response"),
    ("runtime_confirmed", "Confirmed — a claimed route we verified is live"),
    ("documented", "Documented — declared in an OpenAPI/Swagger spec, or referenced in robots.txt / sitemap.xml"),
    ("client_discovered", "Client — referenced by the site's own JavaScript/HTML"),
    ("source_discovered", "Source — found in target-linked public source code"),
];

/// Write the three deliverables and return the run summary that was written.
pub fn write_all(state: &RunState, outdir: &str, model: &str, focus_questions: Option<&[String]>) -> std::io::Result<Value> {
    std::fs::create_dir_all(outdir)?;
    let run = run_summary(state, model, focus_questions);

    std::fs::write(
        outdir.to_string() + "/run.json",
        serde_json::to_string_pretty(&run).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?,
    )?;

    let endpoints: Vec<Value> = ranked(state).into_iter().map(|(_, e)| endpoint_dict(&e)).collect();
    std::fs::write(
        outdir.to_string() + "/endpoints.json",
        serde_json::to_string_pretty(&endpoints).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?,
    )?;

    let questions: Vec<String> = focus_questions.map(|q| q.to_vec()).unwrap_or_default();
    let markdown = render_markdown(state, &run, &questions);
    std::fs::write(outdir.to_string() + "/attack_surface.md", markdown)?;

    Ok(run)
}

/// The endpoint record as the handoff serialises it.
pub fn endpoint_dict(ep: &Endpoint) -> Value {
    // Built explicitly so the field order matches the reference implementation.
    json!({
        "method": ep.method,
        "path": ep.path,
        "category": ep.category,
        "auth": ep.auth,
        "status": ep.status,
        "content_type": ep.content_type,
        "discovered_by": ep.discovered_by,
        "provenance": ep.provenance,
        "evidence": ep.evidence,
        "confidence": ep.confidence,
        "api_version": ep.api_version,
        "notes": ep.notes,
        "business_object": ep.business_object,
        "llm_interest": ep.llm_interest,
        "llm_reason": ep.llm_reason,
        "priority_score": ep.priority_score,
        "priority_reason": ep.priority_reason,
    })
}

fn run_summary(state: &RunState, model: &str, focus_questions: Option<&[String]>) -> Value {
    let s = state.stats.borrow();
    let endpoints: Vec<&Endpoint> = state.endpoints.values().collect();
    let writes = endpoints.iter().filter(|e| !crate::http::SAFE_METHODS.contains(&e.effective_method())).count();
    let questions: Vec<String> = focus_questions.map(|q| q.to_vec()).unwrap_or_default();
    json!({
        "target": state.host,
        "base_url": state.target,
        "started_at": state.started_at,
        "duration_seconds": round1(state.duration_seconds),
        "llm_model": model,
        "requests": s.requests,
        "cache_hits": s.cache_hits,
        "timeouts": s.timeouts,
        "rate_limits": s.rate_limits,
        "redirects": s.redirects,
        "errors": s.errors,
        "unsafe_refused": s.unsafe_refused,
        "discovered": state.endpoints.len(),
        "classified": s.classified,
        "llm_calls": s.llm_calls,
        // Recon-only safety, made explicit in the machine-readable output.
        "state_changing_operations_recorded": writes,
        "state_changing_operations_invoked": 0,
        // Evidence quality of the inventory at a glance.
        "provenance_counts": provenance_counts(&endpoints),
        "discovery_channels": s.discovery_channels,
        "fingerprint": Value::Object(state.fingerprint.clone()),
        "notes": state.notes,
        "prompt_injection_findings": state.injections,
        "focus_questions": questions,
    })
}

fn provenance_counts(endpoints: &[&Endpoint]) -> Value {
    let mut counts = IndexMap::new();
    for key in ["runtime_confirmed", "runtime_observed", "documented", "source_only", "client_only", "multi_source"] {
        counts.insert(key, 0i64);
    }
    for e in endpoints {
        let has = |p: &str| e.provenance.iter().any(|x| x == p);
        if has("runtime_confirmed") {
            counts["runtime_confirmed"] += 1;
        }
        if has("runtime_observed") {
            counts["runtime_observed"] += 1;
        }
        if has("documented") {
            counts["documented"] += 1;
        }
        if e.provenance.len() == 1 && e.provenance[0] == "source_discovered" {
            counts["source_only"] += 1;
        }
        if e.provenance.len() == 1 && e.provenance[0] == "client_discovered" {
            counts["client_only"] += 1;
        }
        if e.discovered_by.len() > 1 {
            counts["multi_source"] += 1;
        }
    }
    json!(counts)
}

/// Render the human handoff.
pub fn render_markdown(state: &RunState, run: &Value, focus_questions: &[String]) -> String {
    let mut lines: Vec<String> = Vec::new();
    let get = |key: &str| run.get(key).cloned().unwrap_or(Value::Null);
    let text = |value: &Value| match value {
        Value::String(s) => s.clone(),
        Value::Null => "None".to_string(),
        other => other.to_string(),
    };
    let fingerprint = &state.fingerprint;

    lines.push(format!("# Attack Surface — {}", state.host));
    lines.push(String::new());
    lines.push(
        "> Evidence-driven API reconnaissance handoff. Recon only: every endpoint below was discovered with \
         read-only requests. State-changing operations are recorded as intel and were never invoked."
            .to_string(),
    );
    lines.push(String::new());

    // -- target snapshot ----------------------------------------------------
    lines.push("## Target".into());
    lines.push(String::new());
    lines.push(format!("- **Base URL:** {}", state.target));
    if let Some(title) = fingerprint.get("title").and_then(Value::as_str).filter(|t| !t.is_empty()) {
        lines.push(format!("- **Title:** {title}"));
    }
    if let Some(server) = fingerprint.get("server").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        lines.push(format!("- **Server:** {server}"));
    }
    if let Some(hints) = fingerprint.get("hints").and_then(Value::as_array).filter(|h| !h.is_empty()) {
        let joined = hints.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
        lines.push(format!("- **Stack hints:** {joined}"));
    }
    lines.push(format!(
        "- **Discovered endpoints:** {}  ·  **Requests:** {}  ·  **Cache hits:** {}  ·  **Rate-limits:** {}  ·  **Timeouts:** {}",
        state.endpoints.len(),
        text(&get("requests")),
        text(&get("cache_hits")),
        text(&get("rate_limits")),
        text(&get("timeouts"))
    ));
    let channels: Vec<String> = state
        .stats
        .borrow()
        .discovery_channels
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if !channels.is_empty() {
        lines.push(format!("- **Yield by channel:** {}", channels.join(", ")));
    }
    lines.push(format!("- **LLM:** {} · {} call(s)", text(&get("llm_model")), text(&get("llm_calls"))));
    lines.push(String::new());

    // -- prompt-injection findings (with provenance) ------------------------
    if !state.injections.is_empty() {
        lines.push(format!("## ⚠ Prompt-injection content detected  ({})", state.injections.len()));
        lines.push(String::new());
        lines.push(
            "Instruction-shaped content was observed on the target. It is a vector against any downstream \
             LLM/agent that ingests these pages, and it was filtered before this tool's own model ever saw it."
                .to_string(),
        );
        lines.push(String::new());
        for f in &state.injections {
            lines.push(format!(
                "- `{} {}` (HTTP {}) — `{}`",
                f.method,
                f.source,
                match f.status {
                    Some(s) => s.to_string(),
                    None => "None".to_string(),
                },
                f.snippet
            ));
        }
        lines.push(String::new());
    }

    // -- priority tiers -----------------------------------------------------
    // Rank-based so "hit first" is a focused shortlist rather than every
    // documented route: the top P1_MAX by score (that clear a value floor) are
    // P1, the rest of the meaningful surface is P2, low-value/noise is P3.
    let endpoints = ranked(state);
    let mut tiers: [Vec<&Endpoint>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for (i, (_, ep)) in endpoints.iter().enumerate() {
        if ep.priority_score < P2_FLOOR {
            tiers[2].push(ep);
        } else if i < P1_MAX {
            tiers[0].push(ep);
        } else {
            tiers[1].push(ep);
        }
    }

    let titles = [
        "Priority 1 — hit first",
        "Priority 2 — worth testing",
        "Priority 3 — lower value / noise",
    ];
    for tier in 0..3 {
        let bucket = &tiers[tier];
        if bucket.is_empty() {
            continue;
        }
        lines.push(format!("## {}  ({})", titles[tier], bucket.len()));
        lines.push(String::new());
        if tier == 2 {
            lines.extend(compact_table(bucket));
        } else {
            for ep in bucket {
                lines.extend(endpoint_block(ep));
            }
        }
        lines.push(String::new());
    }

    // -- write operations recorded as intel ---------------------------------
    let writes: Vec<&Endpoint> = endpoints
        .iter()
        .map(|(_, e)| e)
        .filter(|e| !crate::http::SAFE_METHODS.contains(&e.effective_method()))
        .collect();
    if !writes.is_empty() {
        lines.push("## State-changing operations (recorded, NOT invoked)".into());
        lines.push(String::new());
        lines.push(
            "Knowledge of an operation is not permission to execute it. These were discovered via \
             docs/source/forms and left untouched."
                .to_string(),
        );
        lines.push(String::new());
        for ep in &writes {
            lines.push(format!("- `{} {}` — {}; via {}", ep.effective_method(), ep.path, ep.category, ep.discovered_by.join(", ")));
        }
        lines.push(String::new());
    }

    // -- open questions from the LLM ----------------------------------------
    let questions: Vec<String> = if focus_questions.is_empty() {
        run.get("focus_questions")
            .and_then(Value::as_array)
            .map(|q| q.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default()
    } else {
        focus_questions.to_vec()
    };
    if !questions.is_empty() {
        lines.push("## Questions for the next authorized testing phase (LLM-suggested)".into());
        lines.push(String::new());
        for q in &questions {
            lines.push(format!("- {q}"));
        }
        lines.push(String::new());
    }

    // -- provenance legend --------------------------------------------------
    let mut seen: Vec<&str> = Vec::new();
    for (_, ep) in &endpoints {
        for p in &ep.provenance {
            if !seen.contains(&p.as_str()) {
                seen.push(p);
            }
        }
    }
    if !seen.is_empty() {
        lines.push("## Provenance legend".into());
        lines.push(String::new());
        for (key, desc) in PROVENANCE_LEGEND {
            if seen.contains(&key) {
                lines.push(format!("- **{key}** — {desc}"));
            }
        }
        lines.push(String::new());
    }

    lines.push("---".into());
    lines.push(format!(
        "_Generated by Recon Harness in {}s starting from only the domain `{}`._",
        py_float(round1(state.duration_seconds)),
        state.host
    ));
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn endpoint_block(ep: &Endpoint) -> Vec<String> {
    let mut out = vec![
        format!("### `{} {}`  — score {}", ep.effective_method(), ep.path, py_float(ep.priority_score)),
        String::new(),
    ];
    let mut meta = vec![
        format!("**category:** {}", ep.category),
        format!("**auth:** {}", ep.auth),
    ];
    if let Some(status) = ep.status {
        meta.push(format!("**status:** {status}"));
    }
    if let Some(version) = &ep.api_version {
        meta.push(format!("**version:** {version}"));
    }
    let provenance = if ep.provenance.is_empty() { "n/a".to_string() } else { ep.provenance.join(", ") };
    meta.push(format!("**provenance:** {provenance}"));
    out.push(meta.join(" · "));
    out.push(String::new());
    if !ep.priority_reason.is_empty() {
        out.push("**Why it ranks here:**".into());
        for reason in &ep.priority_reason {
            out.push(format!("- {reason}"));
        }
        out.push(String::new());
    }
    if !ep.evidence.is_empty() {
        out.push("**Evidence:**".into());
        for ev in ep.evidence.iter().take(6) {
            out.push(format!("- {ev}"));
        }
        out.push(String::new());
    }
    if !ep.notes.is_empty() {
        out.push(format!("**Notes:** {}", ep.notes.iter().take(6).cloned().collect::<Vec<_>>().join("; ")));
        out.push(String::new());
    }
    out
}

/// Make a value safe inside a Markdown table cell: a literal pipe or newline in
/// a path would otherwise add columns or break the row.
fn md_cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn compact_table(bucket: &[&Endpoint]) -> Vec<String> {
    let mut rows = vec![
        "| Endpoint | category | auth | status | score |".to_string(),
        "|---|---|---|---|---|".to_string(),
    ];
    for ep in bucket.iter().take(40) {
        let status = match ep.status {
            Some(s) => s.to_string(),
            None => "—".to_string(),
        };
        rows.push(format!(
            "| `{}` | {} | {} | {} | {} |",
            md_cell(&format!("{} {}", ep.effective_method(), ep.path)),
            ep.category,
            ep.auth,
            status,
            py_float(ep.priority_score)
        ));
    }
    if bucket.len() > 40 {
        rows.push(format!("| _…and {} more_ | | | | |", bucket.len() - 40));
    }
    rows
}

/// Render a float the way Python's `str()` does: an integer-valued float keeps
/// its trailing `.0`.
pub fn py_float(value: f64) -> String {
    if value.is_finite() && value == value.trunc() && value.abs() < 1e15 {
        format!("{value:.1}")
    } else {
        value.to_string()
    }
}

fn round1(value: f64) -> f64 {
    format!("{value:.1}").parse::<f64>().unwrap_or(value)
}
