# Recon Harness (Rust)

**Recon Harness is an evidence-driven autonomous API reconnaissance controller.**
Starting from only a domain, it builds a prioritized map of the application's API
attack surface using deterministic fingerprinting, bounded crawling, client/schema
analysis, and target-linked public artifacts. An LLM is used selectively for
ambiguous semantic classification and strategic prioritization; request policy,
scope, evidence, and reconnaissance-only constraints remain deterministic.

This is the Rust implementation. It is a port of the Python reference
implementation and produces the same three output files from the same target.

## Quick start

```bash
# Build the command-line tool (needs a recent Rust toolchain):
cargo build --release

# Defaults to a LOCAL Ollama endpoint (http://localhost:11434/v1, gemma4:26b).
# Pull the model first: `ollama pull gemma4:26b`. A local model is slow, so the
# LLM steps take a few minutes; the run prints progress so it's clearly not frozen.
# Scan a deliberately vulnerable app that you run yourself; crAPI's default
# address is shown here.
target/release/recon-harness http://localhost:8888

# Deterministic-only (no LLM), smaller budget, gentler pacing:
target/release/recon-harness http://localhost:8888 --no-llm --budget 60 --delay 1.0

# Point at any other OpenAI-compatible endpoint / model:
target/release/recon-harness http://localhost:8888 --llm-base-url http://localhost:11434/v1 --model gemma4:26b
```

Outputs are written to `output/`:

| File | Purpose |
|---|---|
| `run.json` | Machine-readable run metadata + counters (requests, cache hits, rate-limits, channel yields, LLM calls). |
| `endpoints.json` | The full endpoint inventory, priority-sorted, with evidence and provenance. |
| `attack_surface.md` | The pentester handoff: ranked surfaces with explicit reasons. |

LLM configuration (all optional; CLI flags override env):
`LLM_BASE_URL` (default `http://localhost:11434/v1`), `LLM_MODEL` (default `gemma4:26b`),
`LLM_API_KEY` (only if your endpoint requires one). Only structured recon evidence
is ever sent to the model — never raw page bodies — and it passes through a
prompt-injection filter first.

## Try it on a vulnerable target

Recon Harness is meant for deliberately vulnerable applications that expose an
API. A good place to find one is the OWASP Vulnerable Web Applications
Directory ([project page](https://owasp.org/www-project-vulnerable-web-applications-directory/),
[directory](https://vwad.owasp.org)), "a comprehensive registry of known
vulnerable web and mobile applications for legal security testing and training".
Its **Containerized** and **Offline** collections can be run on your own machine;
[crAPI](https://vwad.owasp.org/app/crapi/) (an intentionally vulnerable API) is
a natural fit for this harness.

Only run the harness against a target you own or have permission to test. It
sends `GET`/`HEAD`/`OPTIONS` requests only, but even read-only traffic should be
authorized.

## Architecture

Reconnaissance is treated as an **evidence-driven planning problem**, not URL
enumeration. Deterministic code owns HTTP behavior, scope, provenance, safety,
and factual parsing; the model is used only where semantics or prioritization
benefit from reasoning. Every new observation can change which discovery channel
is most valuable next.

```
domain ──▶ fingerprint ──▶ build evidence (well-known + bounded crawl)
                              │
                              ▼
                 pick highest-value channel  ◀─┐  (re-plan as new
                   openapi · javascript ·      │   artifacts appear)
                   source · graphql            │
                              │ extract ────────┘
                              ▼
              selective safe confirmation (GET / OPTIONS, read-only)
                              ▼
          deterministic classification ──▶ LLM Job A: semantic residue
                              ▼
              LLM Job B: prioritization advice (bounded, capped)
                              ▼
          deterministic scoring ──▶ ranked, evidence-backed handoff
```

Modules (in `src/`): `http` (safety/cache/budget/backoff), `discovery`
(fingerprint + crawl + robots/sitemap), `openapi`, `javascript`, `source`
(target-linked GitHub), `classify`, `llm`, `prioritize`, `report`, and
`controller` (the adaptive loop) — small, single-purpose modules, walkable end
to end. `pyurl` holds the URL splitting and joining rules the harness relies on.

## Reconnaissance only — safety by construction

This tool **discovers**; it does not exploit. The guarantee is enforced in code,
not documentation:

- Only the HTTP methods defined as *safe* by RFC 9110 — `GET`/`HEAD`/`OPTIONS` —
  ever leave the process (`src/http.rs`); any state-changing method is refused
  with an `UnsafeMethodError` before a request is built. (A server *can* attach side effects to a GET, so this is
  the safe-method contract, not a guarantee about a hostile server's behaviour.)
- Discovered write operations (`POST /transfer`, `DELETE /account`, …) are
  recorded as attack-surface **intelligence** and never invoked — *knowledge of
  an operation is not permission to execute it*.
- A hard global request budget, per-request delay, adaptive backoff on `429`,
  a response-size cap, dedupe, and an on-disk cache keep volume respectful.
- Requests are scope-locked to the target host; the only off-host access is
  read-only inspection of a source repository the target itself advertises, if any.

## Operator Edition (Preview)

An operator web interface (**Recon Harness Plus**, private) builds on the
Python version of this CLI engine with live safety-governor controls, fault
injection, provenance tracking, and scale simulation:

### Overview & Independent Safety Governor
![Recon Harness Operator Overview](docs/images/operator-overview.png)

### Policy Enforcement & Action Frontier
![Plan and Frontier — Write Probes Rejected](docs/images/operator-plan-frontier.png)

### Scale Bottleneck Simulation (500 Targets)
![500-Target Scheduler Simulation](docs/images/operator-scale-sim.png)

## Tests

```bash
cargo test
```

The suite runs without network access. It covers HTTP safety (read-only methods,
scope, budget, retries and backoff, redirect handling, the on-disk cache),
discovery (fingerprinting, crawling, robots and sitemap files, the OpenAPI
reader, GraphQL detection, client JavaScript analysis, source inspection),
classification, prioritization, reporting and one complete run against a
scripted target.

## Disclaimer

Recon Harness is a security research tool. Use it only on systems you own or
have explicit permission to test, such as your own applications or the
deliberately vulnerable targets listed above. Scanning a system without
authorization may be unlawful. That applies even though this harness only ever
sends `GET`, `HEAD` and `OPTIONS` requests. The author is not liable for any
misuse of the tool or for any damage it causes, and you are responsible for
complying with the laws that apply where you use it and with the rules of any
target you scan.

## License

Released under the [MIT License](LICENSE).
