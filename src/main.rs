//! Recon Harness — CLI entrypoint.
//!
//! ```text
//! recon-harness http://localhost:8888
//! recon-harness http://localhost:8888 --budget 80 --delay 1.0
//! recon-harness http://localhost:8888 --no-llm            # deterministic only
//! recon-harness http://localhost:8888 --model gemma4:26b --llm-base-url http://localhost:11434/v1
//! ```
//!
//! The LLM defaults to a local Ollama endpoint. A local model is slow, so the
//! semantic and prioritisation steps can take several minutes; the run prints
//! progress so a long call is clearly not a freeze.

use std::rc::Rc;

use clap::Parser;

use reconharness::controller::{Options, run_recon};
use reconharness::http::{ReqwestTransport, SystemClock};
use reconharness::llm::{LlmClient, DEFAULT_BASE_URL, DEFAULT_MODEL};

/// Evidence-driven autonomous API reconnaissance (recon only).
#[derive(Parser, Debug)]
#[command(name = "recon-harness", version, about)]
struct Args {
    /// Domain or URL of the target to scan, e.g. http://localhost:8888
    #[arg(value_name = "TARGET")]
    target: String,

    /// Hard cap on total HTTP requests to the target
    #[arg(long, default_value_t = 150)]
    budget: i64,

    /// Politeness delay in seconds between requests
    #[arg(long, default_value_t = 0.7)]
    delay: f64,

    /// Per-request timeout in seconds
    #[arg(long, default_value_t = 10.0)]
    timeout: f64,

    /// Crawl page cap
    #[arg(long, default_value_t = 30)]
    max_pages: usize,

    /// Crawl depth cap
    #[arg(long, default_value_t = 3)]
    max_depth: usize,

    /// Endpoints per batched LLM classification call
    #[arg(long, default_value_t = 10)]
    llm_chunk: usize,

    /// Max read-only confirmation probes per pass
    #[arg(long, default_value_t = 12)]
    max_confirm: usize,

    /// Max ambiguous endpoints sent to the LLM
    #[arg(long, default_value_t = 200)]
    max_semantic: usize,

    /// Output directory
    #[arg(long, default_value = "output")]
    out: String,

    /// On-disk response cache directory ("" to disable)
    #[arg(long, default_value = ".cache")]
    cache_dir: String,

    /// Disable the LLM entirely; run deterministic-only
    #[arg(long)]
    no_llm: bool,

    /// LLM model name
    #[arg(long, help = format!("LLM model name (default {DEFAULT_MODEL} or $LLM_MODEL)"))]
    #[arg(long)]
    model: Option<String>,

    /// OpenAI-compatible base URL
    #[arg(long, help = format!("OpenAI-compatible base URL (default {DEFAULT_BASE_URL} or $LLM_BASE_URL)"))]
    #[arg(long)]
    llm_base_url: Option<String>,
}

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args = Args::parse();

    println!("[*] Use only on a target you own or are authorized to test.");

    // Clamp numeric options to sane minimums so a stray 0/negative can't crash the run.
    let options = Options {
        budget: args.budget.max(1),
        delay: args.delay.max(0.0),
        timeout: args.timeout.max(0.5),
        max_pages: args.max_pages.max(1),
        max_depth: args.max_depth,
        max_confirm: args.max_confirm,
        max_semantic: args.max_semantic,
        llm_chunk: args.llm_chunk.max(1),
        outdir: args.out.clone(),
        cache_dir: if args.cache_dir.is_empty() { None } else { Some(args.cache_dir.clone()) },
    };

    let mut llm = LlmClient::new(args.llm_base_url.as_deref(), args.model.as_deref(), !args.no_llm);
    if !args.no_llm {
        if llm.available() {
            println!(
                "[*] LLM: {} @ {} — available. A local model is slow; semantic + prioritisation steps \
                 may take several minutes each (timeout {}/call). Progress is printed as it runs.",
                llm.model, llm.base_url, llm.timeout as i64
            );
        } else {
            println!(
                "[*] LLM: {} @ {} — UNREACHABLE; running deterministic-only. Start Ollama or pass \
                 --llm-base-url/--no-llm.",
                llm.model, llm.base_url
            );
        }
    }

    match run_recon(
        &args.target,
        &mut llm,
        &options,
        ReqwestTransport::new(),
        Rc::new(SystemClock::new()),
        &mut |line| println!("{line}"),
    ) {
        Ok(_) => 0,
        Err(message) => {
            println!("[!] {message}");
            2
        }
    }
}

