//! Deterministic, safety-first HTTP layer.
//!
//! This module is where the recon-only guarantee lives *in code* rather than in
//! a comment, and where all the real-world messiness (timeouts, redirects,
//! WAF-like rate limiting) is handled in one auditable place. Nothing above
//! this layer is allowed to touch the network directly.
//!
//! Design rules encoded here:
//!
//! * **Read-only, always.** Only GET/HEAD/OPTIONS ever leave the process. Any
//!   attempt to issue a state-changing method returns [`UnsafeMethodError`] —
//!   the boundary is enforced, not merely documented.
//! * **Bounded and polite.** A hard global request budget, a per-request delay,
//!   a body-size cap, and adaptive backoff when the target pushes back (429).
//! * **In scope.** Requests (including redirect targets) must stay on the
//!   target host; the only exception is an explicitly allow-listed off-site
//!   host used for read-only inspection of a target-advertised source
//!   repository.
//! * **Deterministic and cheap to re-run.** Every observation is deduped in
//!   memory and cached to disk. Crucially, the cache preserves the *observed*
//!   status: a cached 404 is returned as a 404 observation, never silently
//!   normalised into a 200.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::injection::find_injection;
use crate::models::{Injection, RunStats, Shared};
use crate::pyurl;

/// The only methods that may ever be sent.
pub const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// Raised when something asks the client to issue a state-changing request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeMethodError(pub String);

impl std::fmt::Display for UnsafeMethodError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A normalised, cache-friendly view of one HTTP exchange.
#[derive(Clone, Debug)]
pub struct Response {
    pub url: String,
    pub method: String,
    pub status: Option<i64>,
    pub headers: IndexMap<String, String>,
    pub body: String,
    pub elapsed: f64,
    pub from_cache: bool,
    pub error: Option<String>,
    /// Set when redirects were followed.
    pub final_url: Option<String>,
}

impl Response {
    pub fn new(url: &str, method: &str, status: Option<i64>) -> Response {
        Response {
            url: url.to_string(),
            method: method.to_string(),
            status,
            headers: IndexMap::new(),
            body: String::new(),
            elapsed: 0.0,
            from_cache: false,
            error: None,
            final_url: None,
        }
    }

    /// A response that never produced a status, with the reason why.
    pub fn failed(url: &str, method: &str, error: &str) -> Response {
        let mut r = Response::new(url, method, None);
        r.error = Some(error.to_string());
        r
    }

    pub fn ok(&self) -> bool {
        self.status.is_some_and(|s| (200..400).contains(&s))
    }

    pub fn content_type(&self) -> String {
        self.header("content-type").split(';').next().unwrap_or("").trim().to_ascii_lowercase()
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map(String::as_str).unwrap_or("")
    }
}

/// The on-disk cache entry. Field names match the JSON the Python harness
/// writes, so a cache directory is shared between the two.
#[derive(Serialize, Deserialize)]
struct Stored {
    url: String,
    method: String,
    #[serde(default)]
    status: Option<i64>,
    #[serde(default)]
    headers: IndexMap<String, String>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    elapsed: f64,
    from_cache: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    final_url: Option<String>,
}

/// One network exchange, before the client normalises it.
#[derive(Clone, Debug)]
pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    Timeout,
    Other(String),
}

/// Whatever can perform a single HTTP request. The production implementation
/// talks to the network; tests supply a scripted one.
pub trait Transport {
    /// Send one request without following redirects, reading at most
    /// `max_body + 1` bytes of the body.
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        timeout: f64,
        max_body: usize,
    ) -> Result<RawResponse, TransportError>;
}

/// The real network transport.
#[derive(Clone)]
pub struct ReqwestTransport {
    agent: reqwest::blocking::Client,
}

impl Default for ReqwestTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestTransport {
    pub fn new() -> ReqwestTransport {
        let agent = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("build HTTP client");
        ReqwestTransport { agent }
    }
}

impl Transport for ReqwestTransport {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        timeout: f64,
        max_body: usize,
    ) -> Result<RawResponse, TransportError> {
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| TransportError::Other("InvalidMethod".into()))?;
        let mut request = self.agent.request(method, url).timeout(Duration::from_secs_f64(timeout.max(0.001)));
        for (name, value) in headers {
            request = request.header(name.as_str(), value.as_str());
        }
        let mut response = request.send().map_err(transport_error)?;
        let mut body = Vec::new();
        let mut limited = (&mut response).take(max_body as u64 + 1);
        // A read that fails mid-body keeps whatever arrived, mirroring the
        // Python client's fallback rather than propagating the failure.
        if let Err(e) = limited.read_to_end(&mut body) {
            if body.is_empty() {
                return Err(if e.kind() == std::io::ErrorKind::TimedOut { TransportError::Timeout } else { TransportError::Other("ReadError".into()) });
            }
        }
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_ascii_lowercase(),
                    v.to_str().map(str::to_string).unwrap_or_else(|_| String::from_utf8_lossy(v.as_bytes()).into_owned()),
                )
            })
            .collect();
        Ok(RawResponse { status, headers, body })
    }
}

fn transport_error(e: reqwest::Error) -> TransportError {
    if e.is_timeout() {
        TransportError::Timeout
    } else if e.is_connect() {
        TransportError::Other("ConnectionError".into())
    } else if e.is_builder() || e.is_request() {
        TransportError::Other("RequestError".into())
    } else {
        TransportError::Other("RequestException".into())
    }
}

/// Time source and sleeping, injectable so tests run without real delays.
pub trait Clock {
    /// Seconds on a monotonic clock.
    fn now(&self) -> f64;
    /// Unix wall-clock seconds.
    fn wall(&self) -> f64;
    fn sleep(&self, secs: f64);
}

pub struct SystemClock {
    start: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    pub fn new() -> SystemClock {
        SystemClock { start: Instant::now() }
    }
}

impl Clock for SystemClock {
    fn now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    fn wall(&self) -> f64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
    }

    fn sleep(&self, secs: f64) {
        if secs > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(secs));
        }
    }
}

/// The single choke point for all network access.
pub struct SafeHTTPClient<T: Transport> {
    pub base_url: String,
    pub host: String,
    pub stats: Shared<RunStats>,
    pub budget: i64,
    /// Current politeness delay; rises on rate limiting and decays back to `min_delay`.
    pub delay: f64,
    pub min_delay: f64,
    pub max_delay: f64,
    pub timeout: f64,
    pub max_retries: i64,
    pub max_redirects: i64,
    pub max_body: usize,
    pub backoff_base: f64,
    /// A cached observation older than this is treated as a miss and re-fetched.
    pub cache_ttl: Option<f64>,
    /// The target host plus its www<->apex canonical variant, plus permitted hosts.
    pub allowed_hosts: HashSet<String>,
    pub cache_dir: Option<String>,
    /// Prompt-injection-shaped content observed on the target, with provenance.
    pub injections: Vec<Injection>,
    transport: T,
    clock: Rc<dyn Clock>,
    seen: HashMap<String, Response>,
    last_request_ts: f64,
    request_headers: Vec<(String, String)>,
}

impl<T: Transport> SafeHTTPClient<T> {
    /// A client with the harness defaults. Fields are public; the `with_*`
    /// builders cover the ones whose change affects derived limits.
    pub fn new(base_url: &str, host: &str, stats: Shared<RunStats>, transport: T, clock: Rc<dyn Clock>) -> Self {
        let base_url = base_url.trim_end_matches('/').to_string();
        let host = host.to_ascii_lowercase();
        let variant = canonical_variant(&host);
        SafeHTTPClient {
            budget: 120,
            delay: 0.7,
            min_delay: 0.7,
            max_delay: f64::max(0.7 * 16.0, 8.0),
            timeout: 10.0,
            max_retries: 2,
            max_redirects: 5,
            max_body: 500_000,
            backoff_base: 0.8,
            cache_ttl: Some(6.0 * 3600.0),
            cache_dir: None,
            allowed_hosts: HashSet::from([host.clone(), variant]),
            injections: Vec::new(),
            transport,
            clock,
            seen: HashMap::new(),
            last_request_ts: 0.0,
            request_headers: vec![
                ("User-Agent".into(), "recon-harness/1.0 (+recon-only)".into()),
                ("Accept".into(), "*/*".into()),
            ],
            base_url,
            host,
            stats,
        }
    }

    pub fn with_budget(mut self, budget: i64) -> Self {
        self.budget = budget;
        self
    }

    pub fn with_delay(mut self, delay: f64) -> Self {
        self.delay = delay;
        self.min_delay = delay;
        self.max_delay = f64::max(delay * 16.0, 8.0);
        self
    }

    pub fn with_timeout(mut self, timeout: f64) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_cache_dir(mut self, dir: Option<&str>) -> Self {
        self.cache_dir = dir.map(str::to_string);
        if let Some(dir) = &self.cache_dir {
            let _ = std::fs::create_dir_all(dir);
        }
        self
    }

    pub fn with_extra_hosts(mut self, hosts: &[&str]) -> Self {
        self.allowed_hosts.extend(hosts.iter().map(|h| h.to_ascii_lowercase()));
        self
    }

    pub fn with_max_body(mut self, n: usize) -> Self {
        self.max_body = n;
        self
    }

    pub fn with_max_retries(mut self, n: i64) -> Self {
        self.max_retries = n;
        self
    }

    pub fn with_max_redirects(mut self, n: i64) -> Self {
        self.max_redirects = n;
        self
    }

    pub fn with_user_agent(mut self, ua: &str) -> Self {
        self.request_headers[0].1 = ua.to_string();
        self
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn clock(&self) -> Rc<dyn Clock> {
        self.clock.clone()
    }

    // -- scope / normalisation ------------------------------------------------

    /// Resolve relative URLs against the base and strip fragments.
    pub fn normalize(&self, url: &str) -> String {
        let absolute = pyurl::join(&format!("{}/", self.base_url), url);
        let mut parts = pyurl::split(&absolute);
        // Drop fragments; keep query. Collapse duplicate slashes in the path.
        parts.fragment = String::new();
        while parts.path.contains("//") {
            parts.path = parts.path.replace("//", "/");
        }
        pyurl::unsplit(&parts)
    }

    /// Permit read-only requests to an additional host.
    pub fn allow_host(&mut self, host: &str) {
        self.allowed_hosts.insert(host.to_ascii_lowercase());
    }

    pub fn in_scope(&self, url: &str) -> bool {
        // Use the hostname (never a raw netloc split): a URL that smuggles the
        // target host in as userinfo has a netloc starting with the target
        // host, but its real host is the other one.
        self.allowed_hosts.contains(&pyurl::hostname(url))
    }

    // -- public request API ---------------------------------------------------

    #[track_caller]
    pub fn get(&mut self, url: &str) -> Response {
        self.request("GET", url).expect("GET is a safe method")
    }

    #[track_caller]
    pub fn head(&mut self, url: &str) -> Response {
        self.request("HEAD", url).expect("HEAD is a safe method")
    }

    #[track_caller]
    pub fn options(&mut self, url: &str) -> Response {
        self.request("OPTIONS", url).expect("OPTIONS is a safe method")
    }

    pub fn budget_remaining(&self) -> i64 {
        (self.budget - self.stats.borrow().requests).max(0)
    }

    pub fn request(&mut self, method: &str, url: &str) -> Result<Response, UnsafeMethodError> {
        let method = method.to_uppercase();
        if !SAFE_METHODS.contains(&method.as_str()) {
            // This should never fire in normal operation — the discovery code
            // records write operations as intel instead of issuing them — but
            // the guard makes the boundary real.
            self.stats.borrow_mut().unsafe_refused += 1;
            return Err(UnsafeMethodError(format!("refused {method} {url}: reconnaissance is read-only")));
        }

        let url = self.normalize(url);
        // Every request is scope-locked to the allowlisted hosts. There is no
        // bypass flag — off-allowlist requests never go out.
        if !self.in_scope(&url) {
            return Ok(Response::failed(&url, &method, "out-of-scope"));
        }

        let key = self.cache_key(&method, &url);

        // 1) in-memory dedupe: never issue the same request twice in one run.
        if let Some(seen) = self.seen.get(&key) {
            self.stats.borrow_mut().cache_hits += 1;
            return Ok(seen.clone());
        }

        // 2) disk cache: cheap, deterministic re-runs. Observed status preserved.
        if let Some(cached) = self.load_cache(&key) {
            self.stats.borrow_mut().cache_hits += 1;
            self.seen.insert(key.clone(), cached.clone());
            // Re-scan the cached body: a cached re-run must still report the same
            // prompt-injection findings, not silently drop them.
            self.scan_for_injection(&url, &method, &cached);
            return Ok(cached);
        }

        // 3) budget: stop hammering once we've spent our allowance.
        if self.stats.borrow().requests >= self.budget {
            return Ok(Response::failed(&url, &method, "budget-exhausted"));
        }

        let resp = self.request_with_retries(&method, &url);
        // Remember and persist only STABLE observations. A transient throttle or
        // server error (429/503/5xx) — or a transport failure — must not be
        // remembered, or a later reference to the same URL would replay the
        // stale "rate-limited" from memory instead of re-observing the route.
        let stable = resp.status.is_some_and(|s| s != 429 && s < 500);
        if stable {
            self.seen.insert(key.clone(), resp.clone());
            self.store_cache(&key, &resp);
        }
        self.scan_for_injection(&url, &method, &resp);
        Ok(resp)
    }

    /// Flag prompt-injection-shaped content on the target (once per URL).
    fn scan_for_injection(&mut self, url: &str, method: &str, resp: &Response) {
        if resp.body.is_empty() || self.injections.iter().any(|f| f.source == url) {
            return;
        }
        if let Some(snippet) = find_injection(&resp.body, 40) {
            self.injections.push(Injection {
                source: url.to_string(),
                method: method.to_string(),
                status: resp.status,
                snippet,
            });
        }
    }

    // -- the messy part: retries, backoff, redirects --------------------------

    fn request_with_retries(&mut self, method: &str, url: &str) -> Response {
        let mut current = url.to_string();
        let mut hops: i64 = 0;
        let mut attempt: i64 = 0;
        let mut backoff = self.backoff_base;
        // Did this request hit a 429/503 during its retries?
        let mut throttled = false;

        loop {
            // Count every network attempt against the budget — including retries
            // and redirect hops — so a timeout or 429 storm can never push total
            // requests past the cap.
            if self.stats.borrow().requests >= self.budget {
                return Response::failed(url, method, "budget-exhausted");
            }
            self.pace();
            self.stats.borrow_mut().requests += 1;
            let started = self.clock.now();
            let raw = match self
                .transport
                .send(method, &current, &self.request_headers, self.timeout, self.max_body)
            {
                Err(TransportError::Timeout) => {
                    self.stats.borrow_mut().timeouts += 1;
                    if attempt >= self.max_retries {
                        return Response::failed(&current, method, "timeout");
                    }
                    attempt += 1;
                    self.clock.sleep(backoff);
                    backoff *= 2.0;
                    continue;
                }
                Err(TransportError::Other(name)) => {
                    self.stats.borrow_mut().errors += 1;
                    if attempt >= self.max_retries {
                        return Response::failed(&current, method, &name);
                    }
                    attempt += 1;
                    self.clock.sleep(backoff);
                    backoff *= 2.0;
                    continue;
                }
                Ok(raw) => raw,
            };

            let elapsed = self.clock.now() - started;
            let mut headers: IndexMap<String, String> = IndexMap::new();
            for (k, v) in &raw.headers {
                // Later duplicates of a header win, as a dict comprehension does.
                headers.insert(k.to_ascii_lowercase(), v.clone());
            }
            let status = i64::from(raw.status);
            let body = self.decode_body(&raw.body, headers.get("content-type").map(String::as_str).unwrap_or(""));

            // Rate limiting / WAF-like pushback: slow down and retry a bounded
            // number of times, honouring Retry-After when present.
            if let Some(block) = soft_block_reason(Some(status), &headers, Some(&body)) {
                if block == "rate-limited" {
                    self.stats.borrow_mut().rate_limits += 1;
                }
                self.throttle_up();
                throttled = true;
                let asked = self.retry_after_seconds(&headers);
                let give_up = attempt >= self.max_retries || asked.is_some_and(|a| a > self.max_delay);
                if give_up {
                    let final_status = if status == 403 { None } else { Some(status) };
                    let mut r = Response::new(&current, method, final_status);
                    r.headers = headers;
                    r.body = body;
                    r.elapsed = elapsed;
                    r.error = Some(block.to_string());
                    return r;
                }
                attempt += 1;
                let wait = match asked {
                    Some(secs) => secs.min(self.max_delay),
                    None => backoff,
                };
                self.clock.sleep(wait);
                backoff *= 2.0;
                continue;
            }

            // Redirects: follow manually so we can count hops and re-check scope
            // on every hop. An off-scope redirect is recorded but not followed.
            if REDIRECT_CODES.contains(&status) {
                let location = headers.get("location").cloned();
                if let Some(location) = location {
                    self.stats.borrow_mut().redirects += 1;
                    let nxt = self.normalize(&pyurl::join(&current, &location));
                    if hops >= self.max_redirects {
                        return redirect_response(url, method, headers, body, status, elapsed, "too-many-redirects", &nxt);
                    }
                    if !self.in_scope(&nxt) {
                        return redirect_response(url, method, headers, body, status, elapsed, "redirect-out-of-scope", &nxt);
                    }
                    hops += 1;
                    attempt = 0;
                    current = nxt;
                    continue;
                }
            }

            // A request that completed without ever being throttled means the
            // target is healthy; decay any earlier 429-induced slowdown one
            // step back toward the base delay.
            if !throttled && status < 500 {
                self.delay = f64::max(self.min_delay, self.delay * 0.5);
            }
            let mut r = Response::new(url, method, Some(status));
            r.headers = headers;
            r.body = body;
            r.elapsed = elapsed;
            if current != url {
                r.final_url = Some(current);
            }
            return r;
        }
    }

    fn pace(&mut self) {
        let now = self.clock.now();
        // Leave the borrow open only for the comparison, then re-take it.
        let wait = self.delay - (now - self.last_request_ts);
        if wait > 0.0 {
            self.clock.sleep(wait);
        }
        self.last_request_ts = self.clock.now();
    }

    /// Adaptive slow-down: back off globally when the target rate-limits us.
    /// A floor ensures a 429 introduces real pacing even when the base delay is 0.
    fn throttle_up(&mut self) {
        self.delay = f64::min(f64::max(self.delay * 2.0, 0.5), self.max_delay);
    }

    /// The server's requested wait, in seconds, from Retry-After in either
    /// RFC 9110 form (delta-seconds or HTTP-date).
    fn retry_after_seconds(&self, headers: &IndexMap<String, String>) -> Option<f64> {
        let raw = headers.get("retry-after")?;
        if raw.is_empty() {
            return None;
        }
        if let Ok(secs) = raw.trim().parse::<f64>() {
            return Some(f64::max(0.0, secs));
        }
        match httpdate::parse_http_date(raw.trim()) {
            Ok(when) => {
                let now = SystemTime::UNIX_EPOCH + Duration::from_secs_f64(self.clock.wall());
                let delta = when.duration_since(now).map(|d| d.as_secs_f64()).unwrap_or(0.0);
                Some(delta)
            }
            Err(_) => None,
        }
    }

    /// Decode at most `max_body` bytes using the response's declared charset.
    fn decode_body(&self, raw: &[u8], content_type: &str) -> String {
        let raw = if raw.len() > self.max_body { &raw[..self.max_body] } else { raw };
        let (media, params) = parse_content_type(content_type);
        let charset = params.get("charset").map(|c| c.trim_matches(['\'', '"']).to_ascii_lowercase());
        let encoding = match charset {
            Some(name) => encoding_rs::Encoding::for_label(name.as_bytes()),
            None if media.starts_with("text/") => Some(encoding_rs::WINDOWS_1252),
            None => None,
        }
        .unwrap_or(encoding_rs::UTF_8);
        let (text, _, _) = encoding.decode(raw);
        text.into_owned()
    }

    // -- cache ----------------------------------------------------------------

    fn cache_key(&self, method: &str, url: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(format!("{method} {url}").as_bytes());
        format!("{:x}", hasher.finalize())
    }

    fn cache_file(&self, key: &str) -> Option<std::path::PathBuf> {
        self.cache_dir.as_ref().map(|dir| std::path::Path::new(dir).join(format!("{key}.json")))
    }

    fn load_cache(&self, key: &str) -> Option<Response> {
        let path = self.cache_file(key)?;
        let meta = std::fs::metadata(&path).ok()?;
        // Past its TTL a cached observation may no longer reflect the live
        // target, so treat a stale entry as a miss and re-observe rather than
        // replay it.
        if let Some(ttl) = self.cache_ttl {
            let modified = meta.modified().ok()?;
            let modified_unix = modified.duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
            if self.clock.wall() - modified_unix > ttl {
                return None;
            }
        }
        let text = std::fs::read_to_string(path).ok()?;
        let stored: Stored = serde_json::from_str(&text).ok()?;
        let mut r = Response::new(&stored.url, &stored.method, stored.status);
        r.headers = stored.headers;
        r.body = stored.body;
        r.elapsed = stored.elapsed;
        r.from_cache = true;
        r.error = stored.error;
        r.final_url = stored.final_url;
        Some(r)
    }

    fn store_cache(&self, key: &str, resp: &Response) {
        if let Some(path) = self.cache_file(key) {
            let stored = Stored {
                url: resp.url.clone(),
                method: resp.method.clone(),
                status: resp.status,
                headers: resp.headers.clone(),
                body: resp.body.clone(),
                elapsed: resp.elapsed,
                from_cache: true,
                error: resp.error.clone(),
                final_url: resp.final_url.clone(),
            };
            if let Ok(json) = serde_json::to_string(&stored) {
                let _ = std::fs::write(path, json);
            }
        }
    }
}

fn redirect_response(
    url: &str,
    method: &str,
    headers: IndexMap<String, String>,
    body: String,
    status: i64,
    elapsed: f64,
    error: &str,
    final_url: &str,
) -> Response {
    let mut r = Response::new(url, method, Some(status));
    r.headers = headers;
    r.body = body;
    r.elapsed = elapsed;
    r.error = Some(error.to_string());
    r.final_url = Some(final_url.to_string());
    r
}

/// Split a Content-Type header into its media type and lowercased parameters.
fn parse_content_type(header: &str) -> (String, HashMap<String, String>) {
    let mut parts = header.split(';');
    let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let mut params = HashMap::new();
    for part in parts {
        if let Some((k, v)) = part.split_once('=') {
            params.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (media, params)
}

/// The www<->apex counterpart of a host (www.<host> <-> <host>).
fn canonical_variant(host: &str) -> String {
    match host.strip_prefix("www.") {
        Some(rest) => rest.to_string(),
        None => format!("www.{host}"),
    }
}

pub fn canonical_host_variant(host: &str) -> String {
    canonical_variant(host)
}

/// Classify a response as transient pushback rather than a real observation.
///
/// 429/503 are always rate-limiting. A 403 is only pushback when it is a
/// Cloudflare challenge or an API rate-limit (`x-ratelimit-remaining: 0`); a
/// plain 403 is a genuine auth boundary and is left alone.
pub fn soft_block_reason(status: Option<i64>, headers: &IndexMap<String, String>, body: Option<&str>) -> Option<&'static str> {
    let status = status?;
    if status == 429 {
        return Some("rate-limited");
    }
    if status == 503 {
        return Some("unavailable");
    }
    if status != 403 {
        return None;
    }
    if headers.get("cf-mitigated").is_some_and(|v| v.to_ascii_lowercase().contains("challenge")) {
        return Some("cf-challenge");
    }
    if headers.get("x-ratelimit-remaining").is_some_and(|v| v.trim() == "0") {
        return Some("rate-limited");
    }
    let low = body.unwrap_or("").to_lowercase();
    let cloudflare = headers.contains_key("cf-ray")
        || headers.get("server").is_some_and(|s| s.to_ascii_lowercase().contains("cloudflare"));
    if cloudflare && ["just a moment", "cf-chl", "challenge-platform", "attention required"].iter().any(|s| low.contains(s)) {
        return Some("cf-challenge");
    }
    None
}

const REDIRECT_CODES: [i64; 5] = [301, 302, 303, 307, 308];
