//! Passive/active discovery from the live target.
//!
//! These are the deterministic, high-information channels we reach for *before*
//! anything resembling a wordlist: fingerprint the homepage, follow the links
//! and scripts it actually gives us, and read the handful of conventional
//! metadata files a well-behaved server publishes (robots, sitemap,
//! security.txt).
//!
//! Everything here only ever issues GET/HEAD through [`SafeHTTPClient`], and
//! every endpoint it records carries the evidence that produced it.

use regex::Regex;
use scraper::{Html, Selector};
use serde_json::Value;
use std::sync::OnceLock;

use crate::http::{Response, SafeHTTPClient, Transport};
use crate::models::{provenance, Endpoint, RunState, runtime_provenance_for};
use crate::pyurl;

// Cookie-name -> stack hint. A cheap, reliable fingerprinting signal.
const COOKIE_HINTS: [(&str, &str); 11] = [
    ("phpsessid", "PHP"),
    ("laravel_session", "Laravel (PHP)"),
    ("ci_session", "CodeIgniter (PHP)"),
    ("connect.sid", "Express/Node.js"),
    ("sessionid", "Django (Python)"),
    ("csrftoken", "Django (Python)"),
    ("jsessionid", "Java (servlet)"),
    ("asp.net_sessionid", "ASP.NET"),
    ("_rails_session", "Ruby on Rails"),
    ("flask", "Flask (Python)"),
    ("session", "generic-session"),
];

fn static_ext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\.(?:png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|map|mp4|webm|pdf|zip)(?:$|\?)").unwrap())
}

fn js_ext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\.js(?:$|\?)").unwrap())
}

// Anything that smells like an API/spec reference we want to chase later.
fn spec_hints_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(swagger|openapi|api-docs|redoc|graphql|\.well-known)").unwrap())
}

pub fn login_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)/(login|signin|sign-in|auth|sso|account/login)\b").unwrap())
}

/// GET the homepage and derive a technology fingerprint from the response.
pub fn fingerprint<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState) -> Response {
    let resp = client.get("/");
    let mut fp = serde_json::Map::new();
    fp.insert("status".into(), json_status(resp.status));
    fp.insert("final_url".into(), opt_string(resp.final_url.clone()));
    fp.insert("server".into(), Value::String(resp.header("server").to_string()));
    fp.insert("x_powered_by".into(), Value::String(resp.header("x-powered-by").to_string()));
    fp.insert("content_type".into(), Value::String(resp.content_type()));
    fp.insert("hints".into(), Value::Array(Vec::new()));
    fp.insert("title".into(), Value::Null);

    let mut hints: Vec<String> = Vec::new();
    if !resp.header("server").is_empty() {
        hints.push(format!("Server: {}", resp.header("server")));
    }
    if !resp.header("x-powered-by").is_empty() {
        hints.push(format!("X-Powered-By: {}", resp.header("x-powered-by")));
    }

    // Set-Cookie names are a strong, low-cost framework tell.
    let set_cookie = resp.header("set-cookie").to_ascii_lowercase();
    for (needle, tech) in COOKIE_HINTS {
        if set_cookie.contains(needle) {
            hints.push(tech.to_string());
        }
    }

    // Common security / proxy headers worth noting for the pentester.
    for h in ["via", "cf-ray", "x-amz-cf-id", "x-cache", "x-frame-options"] {
        if !resp.header(h).is_empty() {
            let notable = fp.entry("notable_headers".to_string()).or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Value::Object(map) = notable {
                map.insert(h.to_string(), Value::String(resp.header(h).to_string()));
            }
        }
    }
    if resp.headers.contains_key("cf-ray") || resp.header("server").to_ascii_lowercase().contains("cloudflare") {
        hints.push("Cloudflare (CDN/WAF)".to_string());
    }

    if !resp.body.is_empty() && resp.content_type().contains("html") {
        let document = Html::parse_document(&resp.body);
        if let Some(title) = document.select(&selector("title")).next() {
            if let Some(text) = single_text(&title) {
                fp.insert("title".into(), Value::String(text.trim().chars().take(200).collect()));
            }
        }
        if let Some(generator) = document.select(&selector("meta[name=generator]")).next() {
            if let Some(content) = generator.value().attr("content") {
                if !content.is_empty() {
                    hints.push(format!("generator: {content}"));
                }
            }
        }
    }

    hints = dedupe(hints);
    fp.insert("hints".into(), Value::Array(hints.iter().map(|h| Value::String(h.clone())).collect()));
    let hint_ev = hints.iter().take(4).cloned().collect::<Vec<_>>().join("; ");
    state.fingerprint = fp;

    // The homepage itself is an endpoint (and our first runtime observation).
    let mut home = Endpoint::new(Some("GET"), &path_of(&resp.url));
    home.category = "page".into();
    home.confidence = 0.9;
    let home_redirected = resp
        .final_url
        .as_deref()
        .is_some_and(|final_url| client.normalize(final_url) != client.normalize(&resp.url));
    if home_redirected {
        // "/" redirected: the final status is the destination's, not the
        // homepage's. Record "/" as present but don't claim that 200, and read a
        // login redirect as an auth boundary.
        let dest = path_of(resp.final_url.as_deref().unwrap_or(""));
        home.mark("fingerprint", Some(provenance::RUNTIME_CONFIRMED));
        home.add_evidence(&format!("GET / -> redirect to {dest} (home's own status not observed); {hint_ev}"));
        home.notes.push(format!("redirects to {dest}"));
        if login_path_re().is_match(&dest) {
            home.auth = "likely-authenticated".into();
        }
    } else if resp.status == Some(429) || resp.status == Some(503) {
        // Transient throttle/unavailable — don't fix it as the homepage's status.
        home.add_evidence(&format!(
            "GET / -> {} (transient; home's own status not observed); {hint_ev}",
            status_text(resp.status)
        ));
    } else {
        home.status = resp.status;
        home.content_type = non_empty(resp.content_type());
        home.mark("fingerprint", Some(runtime_provenance_for(resp.status)));
        home.add_evidence(&format!("GET / -> {}; {hint_ev}", status_text(resp.status)));
    }
    state.add(home);
    resp
}

/// Bounded, same-scope BFS. Records links/forms/scripts as endpoints and
/// artifacts. Returns the number of endpoints newly discovered by this channel.
pub fn crawl<T: Transport>(
    client: &mut SafeHTTPClient<T>,
    state: &mut RunState,
    seed: &Response,
    max_pages: usize,
    max_depth: usize,
) -> usize {
    let before = state.endpoints.len();
    let mut seen_pages: std::collections::HashSet<String> = std::collections::HashSet::new();
    // (url, html, depth)
    let mut queue: std::collections::VecDeque<(String, String, usize)> = std::collections::VecDeque::new();

    if seed.ok() && seed.content_type().contains("html") && !seed.body.is_empty() {
        seen_pages.insert(client.normalize(&seed.url));
        // Resolve relative links against where the body actually came from —
        // the final URL after any redirects — not the originally requested one.
        queue.push_back((
            seed.final_url.clone().unwrap_or_else(|| seed.url.clone()),
            seed.body.clone(),
            0,
        ));
    }

    let mut pages_fetched = 0usize;
    // Drain the queue fully — extraction of an already-fetched page costs
    // nothing, so even the last page is still parsed for links. New fetches
    // below are bounded by both caps.
    while let Some((url, html, depth)) = queue.pop_front() {
        let (links, forms, scripts) = extract(client, state, &url, &html);

        // A form action or script src can point off-origin (a third-party POST
        // collector, a CDN bundle); only record same-scope ones as target
        // endpoints.
        for form in &forms {
            if client.in_scope(&client.normalize(&form.action)) {
                record_form(state, form);
            }
        }
        for script in &scripts {
            if client.in_scope(&client.normalize(script)) {
                record_script(state, script);
            }
        }

        for link in &links {
            let norm = client.normalize(link);
            // An off-site link (an advertised GitHub repo, a social profile) is
            // surfaced as an artifact by `extract`, not recorded as a local route.
            if !client.in_scope(&norm) {
                continue;
            }
            // Record the *normalized* URL so a "/api//x" href keys the same
            // route as "/api/x" from another channel, instead of a duplicate.
            let key = record_link(state, &norm);
            // Decide whether to descend: HTML-ish, unseen, within depth.
            if depth < max_depth
                && !seen_pages.contains(&norm)
                && !static_ext_re().is_match(&norm)
                && !js_ext_re().is_match(&norm)
                // Bound by pages actually fetched. A queued page is already
                // counted in pages_fetched, so adding queue length would
                // double-count and halve the real crawl breadth.
                && pages_fetched < max_pages
                && client.budget_remaining() > 0
            {
                seen_pages.insert(norm.clone());
                let resp = client.get(&norm);
                pages_fetched += 1;
                record_crawl_result(client, state, &key, &norm, &resp);
                if resp.ok() && resp.content_type().contains("html") && !resp.body.is_empty() {
                    queue.push_back((resp.final_url.clone().unwrap_or_else(|| resp.url.clone()), resp.body.clone(), depth + 1));
                }
            }
        }
    }

    let gained = state.endpoints.len() as i64 - before as i64;
    state.stats.borrow_mut().channel_yield("crawl", gained);
    gained.max(0) as usize
}

/// Read robots.txt, sitemap.xml and security.txt — cheap, high-signal metadata.
pub fn well_known<T: Transport>(client: &mut SafeHTTPClient<T>, state: &mut RunState) -> usize {
    let before = state.endpoints.len();

    let robots = client.get("/robots.txt");
    if robots.ok() && !robots.body.is_empty() && !robots.content_type().contains("html") {
        state.note("robots.txt present");
        for (path, kind) in parse_robots(&robots.body) {
            if kind == "sitemap" {
                state.artifact("sitemap_url", &client.normalize(&path));
                continue;
            }
            let mut ep = Endpoint::new(Some("GET"), &path_of(&client.normalize(&path)));
            ep.confidence = 0.6;
            ep.mark("robots", Some(provenance::DOCUMENTED));
            ep.add_evidence(&format!("referenced in robots.txt ({kind})"));
            state.add(ep);
        }
    }

    // Sitemaps: the advertised one(s), then the conventional location.
    let mut sitemaps: Vec<String> = state.get_artifacts("sitemap_url").to_vec();
    if sitemaps.is_empty() {
        sitemaps.push(client.normalize("/sitemap.xml"));
    }
    for sm in sitemaps.iter().take(2) {
        let resp = client.get(sm);
        if resp.ok() && !resp.body.is_empty() && (resp.content_type().contains("xml") || resp.body.contains("<urlset")) {
            for loc in parse_sitemap(&resp.body) {
                if !client.in_scope(&client.normalize(&loc)) {
                    continue;
                }
                let mut ep = Endpoint::new(Some("GET"), &path_of(&client.normalize(&loc)));
                ep.confidence = 0.6;
                ep.mark("sitemap", Some(provenance::DOCUMENTED));
                ep.add_evidence("listed in sitemap.xml");
                state.add(ep);
            }
        }
    }

    let sec = client.get("/.well-known/security.txt");
    if sec.ok() && !sec.body.is_empty() && !sec.content_type().contains("html") {
        state.note(&format!("security.txt present: {}", first_line(&sec.body)));
    }

    let gained = state.endpoints.len() as i64 - before as i64;
    state.stats.borrow_mut().channel_yield("well_known", gained);
    gained.max(0) as usize
}

// ---------------------------------------------------------------------------
// HTML extraction helpers
// ---------------------------------------------------------------------------

/// Attach a crawl observation to its endpoint, honestly handling redirects.
///
/// If the request redirected elsewhere, the final status belongs to the
/// *destination*, not to this path — assigning a login page's 200 to a protected
/// route would misclassify it as a public page. So the route is recorded as
/// present (it responded, then redirected) but its own status is left
/// unobserved, and a redirect to a login path is read as an auth boundary.
pub fn record_crawl_result<T: Transport>(
    client: &SafeHTTPClient<T>,
    state: &mut RunState,
    key: &str,
    requested: &str,
    resp: &Response,
) {
    let Some(ep) = state.endpoints.get_mut(key) else { return };
    let redirected = resp.final_url.as_deref().is_some_and(|f| client.normalize(f) != requested);
    if redirected {
        let dest = path_of(resp.final_url.as_deref().unwrap_or(""));
        ep.mark("crawl", Some(provenance::RUNTIME_CONFIRMED)); // it exists; it responded with a redirect
        ep.add_evidence(&format!("crawled -> redirect to {dest} (route's own status not observed)"));
        ep.notes.push(format!("redirects to {dest}"));
        if login_path_re().is_match(&dest) {
            ep.auth = "likely-authenticated".into();
            ep.add_evidence("redirects to a login/auth path: authentication boundary");
        }
    } else if resp.status == Some(429) || resp.status == Some(503) {
        // A throttle/unavailable is not the route's real state — leave `status`
        // unobserved so the route isn't reported with a transient 429/503.
        ep.add_evidence(&format!(
            "crawled -> {} (transient; route's own status not observed)",
            status_text(resp.status)
        ));
    } else {
        ep.status = resp.status;
        if ep.content_type.as_deref().unwrap_or("").is_empty() {
            ep.content_type = non_empty(resp.content_type());
        }
        ep.mark("crawl", Some(runtime_provenance_for(resp.status)));
        ep.add_evidence(&format!("crawled -> {}", status_text(resp.status)));
    }
}

#[derive(Clone, Debug)]
pub struct Form {
    pub action: String,
    pub method: String,
    pub inputs: Vec<String>,
}

/// Pull (links, forms, scripts) out of one HTML document.
///
/// Inline `<script>` bodies are captured onto `state` for the JS channel to
/// analyse — SPAs often call `fetch()`/`axios` from inline scripts, not only
/// from external bundles, so ignoring them misses that part of the API surface.
fn extract<T: Transport>(
    client: &SafeHTTPClient<T>,
    state: &mut RunState,
    base_url: &str,
    html: &str,
) -> (Vec<String>, Vec<Form>, Vec<String>) {
    let document = Html::parse_document(html);
    let mut links = Vec::new();
    let mut forms = Vec::new();
    let mut scripts = Vec::new();

    for a in document.select(&selector("a[href]")) {
        let href = a.value().attr("href").unwrap_or("").trim();
        if !href.is_empty() && !["mailto:", "tel:", "javascript:", "#"].iter().any(|p| href.starts_with(p)) {
            links.push(pyurl::join(base_url, href));
        }
    }

    for form in document.select(&selector("form")) {
        let raw_action = form.value().attr("action").unwrap_or("").trim();
        let action = pyurl::join(base_url, if raw_action.is_empty() { base_url } else { raw_action });
        let method = form
            .value()
            .attr("method")
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or("GET")
            .to_uppercase();
        let inputs = form
            .select(&selector("input, select, textarea"))
            .filter_map(|i| i.value().attr("name").map(str::to_string))
            .filter(|n| !n.is_empty())
            .collect();
        forms.push(Form { action, method, inputs });
    }

    for script in document.select(&selector("script")) {
        match script.value().attr("src") {
            Some(src) if !src.trim().is_empty() => scripts.push(pyurl::join(base_url, src.trim())),
            _ => {
                if let Some(body) = single_text(&script) {
                    state.add_inline_script(&body, 12);
                }
            }
        }
    }

    // Surface API/spec-looking links as artifacts and record source repos.
    for url in links.iter().chain(scripts.iter()) {
        surface_artifact(client, state, url);
    }

    (links, forms, scripts)
}

/// Record cross-channel artifacts a link hints at: an advertised GitHub repo, a
/// spec URL, or a JS bundle.
pub fn surface_artifact<T: Transport>(client: &SafeHTTPClient<T>, state: &mut RunState, url: &str) {
    let host = pyurl::hostname(url);
    if (host == "github.com" || host.ends_with(".github.com")) && url.matches('/').count() >= 4 {
        // A target-advertised source repository — a high-value artifact. Match
        // the host exactly so a look-alike host isn't followed.
        state.artifact("source_repo", url);
    }
    if spec_hints_re().is_match(url) {
        state.artifact("spec_hint", &client.normalize(url));
    }
    if js_ext_re().is_match(url) && client.in_scope(&client.normalize(url)) {
        state.artifact("js", &client.normalize(url));
    }
}

fn record_link(state: &mut RunState, url: &str) -> String {
    let parts = pyurl::split(url);
    let mut path = parts.path.clone();
    if !parts.query.is_empty() {
        path.push('?');
        path.push_str(&parts.query);
    }
    let category = if static_ext_re().is_match(url) { "static-asset" } else { "unknown" };
    let mut ep = Endpoint::new(Some("GET"), &path);
    ep.category = category.into();
    ep.confidence = 0.5;
    ep.mark("crawl", Some(provenance::CLIENT_DISCOVERED));
    ep.add_evidence("linked from crawled HTML");
    state.add(ep)
}

fn record_form(state: &mut RunState, form: &Form) {
    let parts = pyurl::split(&form.action);
    let mut path = if parts.path.is_empty() { "/".to_string() } else { parts.path.clone() };
    if !parts.query.is_empty() {
        path.push('?');
        path.push_str(&parts.query);
    }
    let mut ep = Endpoint::new(Some(form.method.as_str()), &path);
    ep.category = "form-endpoint".into();
    ep.confidence = 0.7;
    ep.mark("crawl", Some(provenance::CLIENT_DISCOVERED));
    let mut detail = format!("HTML form ({})", form.method);
    if !form.inputs.is_empty() {
        detail += &format!("; fields: {}", form.inputs.iter().take(8).cloned().collect::<Vec<_>>().join(", "));
    }
    ep.add_evidence(&detail);
    if !crate::http::SAFE_METHODS.contains(&form.method.as_str()) {
        ep.notes.push("state-changing form: recorded as intel, never submitted".into());
    }
    state.add(ep);
}

fn record_script(state: &mut RunState, url: &str) {
    let path = pyurl::split(url).path;
    if path.is_empty() {
        return;
    }
    let mut ep = Endpoint::new(Some("GET"), &path);
    ep.category = "static-asset".into();
    ep.confidence = 0.6;
    ep.mark("crawl", Some(provenance::CLIENT_DISCOVERED));
    ep.add_evidence("script referenced by page");
    state.add(ep);
}

// ---------------------------------------------------------------------------
// metadata-file parsing
// ---------------------------------------------------------------------------

/// The (value, kind) pairs declared by a robots.txt body.
pub fn parse_robots(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else { continue };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if key == "disallow" || key == "allow" {
            out.push((value.to_string(), key));
        } else if key == "sitemap" {
            out.push((value.to_string(), "sitemap".to_string()));
        }
    }
    out
}

fn loc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)<loc>\s*([^<\s]+)\s*</loc>").unwrap())
}

pub fn parse_sitemap(text: &str) -> Vec<String> {
    loc_re().captures_iter(text).map(|c| c[1].to_string()).collect()
}

// ---------------------------------------------------------------------------
// small utilities
// ---------------------------------------------------------------------------

/// Path plus query string: the harness's identity for a route.
pub fn path_of(url: &str) -> String {
    let parts = pyurl::split(url);
    let mut path = if parts.path.is_empty() { "/".to_string() } else { parts.path };
    if !parts.query.is_empty() {
        path.push('?');
        path.push_str(&parts.query);
    }
    path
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

fn first_line(text: &str) -> String {
    for line in text.lines() {
        let line = line.trim();
        if !line.is_empty() && !line.starts_with('#') {
            return line.chars().take(120).collect();
        }
    }
    String::new()
}

/// The text of an element that has exactly one text child, which is what
/// "the element's string" means in a lenient HTML parser.
fn single_text(element: &scraper::ElementRef<'_>) -> Option<String> {
    let mut children = element.children();
    let first = children.next()?;
    if children.next().is_some() {
        return None;
    }
    match first.value() {
        scraper::node::Node::Text(text) => Some(text.to_string()),
        _ => None,
    }
}

fn selector(expr: &str) -> Selector {
    Selector::parse(expr).expect("valid CSS selector")
}

fn json_status(status: Option<i64>) -> Value {
    match status {
        Some(s) => Value::from(s),
        None => Value::Null,
    }
}

fn opt_string(value: Option<String>) -> Value {
    match value {
        Some(v) => Value::String(v),
        None => Value::Null,
    }
}

fn non_empty(value: String) -> Option<String> {
    if value.is_empty() { None } else { Some(value) }
}

/// Render a status the way a Python f-string renders `None`.
fn status_text(status: Option<i64>) -> String {
    match status {
        Some(s) => s.to_string(),
        None => "None".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_metadata_files() {
        let robots = "User-agent: *\nDisallow: /admin\n# comment\nSitemap: https://h.test/sitemap.xml\n";
        let pairs = parse_robots(robots);
        assert_eq!(pairs, vec![("/admin".to_string(), "disallow".to_string()), ("https://h.test/sitemap.xml".to_string(), "sitemap".to_string())]);
        let xml = "<urlset><url><loc>\n https://h.test/a \n</loc></url><loc>https://h.test/b</loc></urlset>";
        assert_eq!(parse_sitemap(xml), vec!["https://h.test/a", "https://h.test/b"]);
        assert_eq!(path_of("https://h.test/p?x=1"), "/p?x=1");
        assert_eq!(path_of("https://h.test"), "/");
    }
}
