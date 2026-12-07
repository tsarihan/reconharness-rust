//! The discovery channels: fingerprinting, crawling, well-known metadata, the
//! OpenAPI reader, client JavaScript analysis and target-linked source
//! inspection, all driven against a scripted target.

mod common;

use common::{FakeTransport, TestClock, client, state};
#[allow(unused_imports)]
use common::client as _client;
use reconharness::discovery;
use reconharness::javascript;
use reconharness::models::{provenance, RunState};
use reconharness::openapi;
use reconharness::source;

const H: &str = "https://target.test";
const T: &str = "target.test";
const HTML: &str = "text/html";

fn with_state(transport: FakeTransport) -> (reconharness::http::SafeHTTPClient<FakeTransport>, RunState) {
    let state = state();
    let stats = state.stats.clone();
    let client = reconharness::http::SafeHTTPClient::new(H, T, stats, transport, TestClock::shared()).with_delay(0.0).with_budget(50);
    (client, state)
}

fn ep<'a>(state: &'a RunState, key: &str) -> &'a reconharness::models::Endpoint {
    state.get(key).unwrap_or_else(|| panic!("{key} was not recorded; have {:?}", state.keys()))
}

#[test]
fn fingerprint_records_the_homepage_and_stack_hints() {
    let page = "<html><head><title>  Demo Bank  </title><meta name=\"generator\" content=\"Flask\"></head><body>x</body></html>";
    let transport = FakeTransport::new(&[("GET https://target.test/", 200, vec![("content-type", HTML), ("server", "Werkzeug/2.0.1"), ("set-cookie", "session=abc; Path=/")], page)]);
    let (mut client, mut state) = with_state(transport);
    let resp = discovery::fingerprint(&mut client, &mut state);
    assert_eq!(resp.status, Some(200));
    let hints: Vec<String> = state.fingerprint["hints"].as_array().unwrap().iter().map(|h| h.as_str().unwrap().to_string()).collect();
    // A cookie literally named "session" is the generic tell; the "flask" tell needs a cookie holding that name.
    assert_eq!(hints, vec!["Server: Werkzeug/2.0.1", "generic-session", "generator: Flask"]);
    assert_eq!(state.fingerprint["title"], "Demo Bank");
    assert_eq!(state.fingerprint["server"], "Werkzeug/2.0.1");
    let home = ep(&state, "GET /");
    assert_eq!(home.status, Some(200));
    assert_eq!(home.category, "page");
    assert_eq!(home.provenance, vec!["runtime_confirmed"]);
    assert_eq!(home.evidence, vec!["GET / -> 200; Server: Werkzeug/2.0.1; generic-session; generator: Flask"]);
}

#[test]
fn homepage_redirect_to_login_is_an_auth_boundary_not_a_public_page() {
    let transport = FakeTransport::new(&[
        ("GET https://target.test/", 302, vec![("location", "/login")], ""),
        ("GET https://target.test/login", 200, vec![("content-type", HTML)], "<html>login</html>"),
    ]);
    let (mut client, mut state) = with_state(transport);
    discovery::fingerprint(&mut client, &mut state);
    let home = ep(&state, "GET /");
    assert_eq!(home.status, None, "the login page's 200 must not be assigned to /");
    assert_eq!(home.auth, "likely-authenticated");
    assert!(home.provenance.contains(&provenance::RUNTIME_CONFIRMED.to_string()));
    assert_eq!(home.notes, vec!["redirects to /login"]);
    assert!(home.evidence[0].starts_with("GET / -> redirect to /login"));
}

#[test]
fn a_throttled_homepage_is_not_fixed_as_its_status() {
    let transport = FakeTransport::new(&[("GET https://target.test/", 429, vec![("retry-after", "0")], "")]);
    let (mut client, mut state) = with_state(transport);
    discovery::fingerprint(&mut client, &mut state);
    let home = ep(&state, "GET /");
    assert_eq!(home.status, None);
    assert!(home.evidence[0].contains("transient"));
}

const CRAWL_PAGE: &str = r##"<html>
<head><script src="/static/app.js"></script><script>fetch('/api/inline')</script></head>
<body>
<a href="/about">About</a><a href="/api//x">dup</a><a href="/logo.png"><a href="https://github.com/someone/demo-app">code</a>
<a href="/api/docs/redoc">docs</a><a href="mailto:x@y.test">mail</a><a href="#top">top</a>
<form action="/transfer" method="POST"><input name="to"><input name="amount"><select name="type"></select></form>
<form action="search"><input name="q"></form>
</body></html>"##;

#[test]
fn crawl_records_links_forms_scripts_and_artifacts() {
    let transport = FakeTransport::new(&[
        ("GET https://target.test/", 200, vec![("content-type", HTML)], CRAWL_PAGE),
        ("GET https://target.test/about", 200, vec![("content-type", HTML)], "<html><a href=\"/deep/link\">d</a></html>"),
        ("GET https://target.test/deep/link", 404, vec![], ""),
    ]);
    let (mut client, mut state) = with_state(transport);
    let seed = discovery::fingerprint(&mut client, &mut state);
    let gained = discovery::crawl(&mut client, &mut state, &seed, 5, 1);
    assert!(gained >= 6, "crawl should discover routes, gained {gained}");
    assert_eq!(state.stats.borrow().discovery_channels["crawl"] as i64, gained as i64);

    let about = ep(&state, "GET /about");
    assert_eq!(about.status, Some(200));
    assert_eq!(about.category, "unknown", "the crawl records a route; classification is a separate step");
    assert_eq!(about.evidence, vec!["linked from crawled HTML", "crawled -> 200"]);
    // A page past the depth cap still has its links recorded; they are just not fetched.
    assert!(state.get("GET /deep/link").is_some());
    assert!(!client_sent(&client).iter().any(|u| u.ends_with("/deep/link")));

    // A "/api//x" href keys the same route as "/api/x" from another channel.
    assert!(state.get("GET /api/x").is_some());
    assert!(!state.keys().iter().any(|k| k.contains("//")));

    let asset = ep(&state, "GET /logo.png");
    assert_eq!(asset.category, "static-asset");
    let script = ep(&state, "GET /static/app.js");
    assert_eq!(script.category, "static-asset");
    assert_eq!(script.evidence, vec!["script referenced by page"]);

    let transfer = ep(&state, "POST /transfer");
    assert_eq!(transfer.category, "form-endpoint");
    assert_eq!(transfer.evidence, vec!["HTML form (POST); fields: to, amount, type"]);
    assert_eq!(transfer.notes, vec!["state-changing form: recorded as intel, never submitted"]);
    let search = ep(&state, "GET /search");
    assert_eq!(search.evidence, vec!["HTML form (GET); fields: q"]);

    // Cross-channel artifacts.
    assert_eq!(state.get_artifacts("source_repo"), &["https://github.com/someone/demo-app".to_string()]);
    assert_eq!(state.get_artifacts("spec_hint"), &["https://target.test/api/docs/redoc".to_string()]);
    assert_eq!(state.get_artifacts("js"), &["https://target.test/static/app.js".to_string()]);
    assert_eq!(state.inline_scripts, vec!["fetch('/api/inline')".to_string()]);
    // A mail link or a bare fragment is not a route, and the GitHub link is not a local route.
    assert!(!state.keys().iter().any(|k| k.contains("github") || k.contains("mailto")));
    // Only same-scope forms and scripts are recorded as endpoints.
    assert_eq!(client_sent(&client).iter().filter(|u| u.ends_with("/about")).count(), 1);
}

fn client_sent(c: &reconharness::http::SafeHTTPClient<FakeTransport>) -> Vec<String> {
    c.transport().sent()
}

#[test]
fn crawl_respects_the_page_cap_and_off_scope_links() {
    let transport = FakeTransport::new(&[
        ("GET https://target.test/", 200, vec![("content-type", HTML)], r#"<a href="/p1">1</a><a href="/p2">2</a><a href="/p3">3</a>"#),
        ("GET https://target.test/p1", 200, vec![], "1"),
        ("GET https://target.test/p2", 200, vec![], "2"),
    ]);
    let (mut client, mut state) = with_state(transport);
    let seed = discovery::fingerprint(&mut client, &mut state);
    discovery::crawl(&mut client, &mut state, &seed, 2, 3);
    let fetched = client_sent(&client);
    assert_eq!(fetched.iter().filter(|u| u.starts_with("GET https://target.test/p")).count(), 2, "requests: {fetched:?}");
    assert!(state.get("GET /p3").is_some(), "the link is recorded even when not fetched");
}

#[test]
fn well_known_reads_robots_sitemap_and_security_txt() {
    let transport = FakeTransport::new(&[
        ("GET https://target.test/robots.txt", 200, vec![("content-type", "text/plain")], "User-agent: *\nDisallow: /admin\nSitemap: https://target.test/sitemap.xml\n"),
        ("GET https://target.test/sitemap.xml", 200, vec![("content-type", "application/xml")], "<urlset><url><loc>https://target.test/from-sitemap</loc></url></urlset>"),
        ("GET https://target.test/.well-known/security.txt", 200, vec![("content-type", "text/plain")], "# hi\nContact: mailto:security@target.test\n"),
    ]);
    let (mut client, mut state) = with_state(transport);
    let gained = discovery::well_known(&mut client, &mut state);
    assert_eq!(gained, 2);
    let admin = ep(&state, "GET /admin");
    assert_eq!(admin.provenance, vec!["documented"]);
    assert_eq!(admin.evidence, vec!["referenced in robots.txt (disallow)"]);
    let listed = ep(&state, "GET /from-sitemap");
    assert_eq!(listed.evidence, vec!["listed in sitemap.xml"]);
    assert!(state.notes.iter().any(|n| n == "robots.txt present"));
    assert!(state.notes.iter().any(|n| n.starts_with("security.txt present: Contact:")));
}

const SPEC: &str = r#"{"openapi":"3.0.0","info":{"version":"1.0.0"},"servers":[{"url":"https://target.test/api/{version}","variables":{"version":{"default":"v1"}}}],
"paths":{"/accounts/{id}":{"get":{"summary":"Read account","security":[{"BearerAuth":[]}],"parameters":[{"name":"id","in":"path"}]}},
"/public":{"get":{"security":[{},{"BearerAuth":[]}]},"post":{}}}}"#;

#[test]
fn openapi_is_discovered_from_a_docs_page_and_parsed() {
    let docs = "<html><script>var user_config = { \"url\": \"/static/openapi.json\" };</script></html>";
    let transport = FakeTransport::new(&[
        ("GET https://target.test/api/docs/", 200, vec![("content-type", HTML)], docs),
        ("GET https://target.test/static/openapi.json", 200, vec![("content-type", "application/json")], SPEC),
    ]);
    let (mut client, mut state) = with_state(transport);
    let gained = openapi::discover_and_parse(&mut client, &mut state);
    assert_eq!(gained, 3);

    let read = ep(&state, "GET /api/v1/accounts/{id}");
    assert_eq!(read.provenance, vec!["documented"]);
    assert_eq!(read.category, "rest-api");
    assert_eq!(read.auth, "likely-authenticated");
    assert_eq!(read.api_version, Some("v1".to_string()));
    assert_eq!(read.confidence, 0.85);
    assert_eq!(read.evidence, vec!["declared in OpenAPI (GET /api/v1/accounts/{id}): Read account", "security: BearerAuth"]);
    assert_eq!(read.notes, vec!["params: id", "object identifier in path/params"]);

    // An empty requirement object in the list means auth is optional, not required.
    let public = ep(&state, "GET /api/v1/public");
    assert_eq!(public.auth, "unauthenticated");
    let write = ep(&state, "POST /api/v1/public");
    assert_eq!(write.notes, vec!["state-changing operation: recorded as intel, never invoked"]);
    assert_eq!(write.provenance, vec!["documented"]); // declared, never invoked

    assert!(state.notes.iter().any(|n| n == "OpenAPI spec URL /static/openapi.json extracted from /api/docs/ Swagger config"));
    assert!(state.notes.iter().any(|n| n == "OpenAPI 3.0.0 document parsed from https://target.test/static/openapi.json (doc v1.0.0)"));
    // Only the evidence-derived spec was fetched; the well-known list stays unprobed.
    assert!(!client_sent(&client).iter().any(|u| u.ends_with("/openapi.json") && !u.ends_with("static/openapi.json")));
}

#[test]
fn a_spec_declared_for_another_host_is_flagged() {
    let spec = r#"{"openapi":"3.0.0","servers":[{"url":"https://other-service.test/api"}],"paths":{"/x":{"get":{}}}}"#;
    let transport = FakeTransport::new(&[("GET https://target.test/openapi.json", 200, vec![], spec)]);
    let (mut client, mut state) = with_state(transport);
    openapi::discover_and_parse(&mut client, &mut state);
    let x = ep(&state, "GET /api/x");
    assert_eq!(x.notes, vec!["declared for host other-service.test (external to target target.test); not a route on the scanned host"]);
}

#[test]
fn graphql_is_detected_without_a_query_and_only_when_routed() {
    let transport = FakeTransport::new(&[
        ("GET https://target.test/graphql", 405, vec![("content-type", "application/json")], "{\"errors\":[{\"message\":\"Must provide query string\"}]}"),
        ("GET https://target.test/api/graphql", 404, vec![], "graphql not found"),
        ("GET https://target.test/v1/graphql", 200, vec![("content-type", "text/html")], "<html>ok</html>"),
    ]);
    let (mut client, mut state) = with_state(transport);
    assert_eq!(openapi::detect_graphql(&mut client, &mut state), 1);
    let g = ep(&state, "POST /graphql");
    assert_eq!(g.category, "graphql");
    assert_eq!(g.status, None, "a GET observation is not the POST route's own status");
    assert!(g.evidence[0].starts_with("GraphQL surface present: GET /graphql -> 405"));
    assert!(g.notes.contains(&"introspection not attempted (recon-only)".to_string()));
    assert!(state.get("POST /api/graphql").is_none(), "a 404 with the word graphql in its body is not a surface");
}

#[test]
fn javascript_harvests_bundles_and_inline_scripts() {
    let bundle = "fetch('/api/items', { method: 'POST' }); axios.get('/api/items'); const base = '/api/v1/payments/{id}'; fetch('https://cdn.other.test/x');";
    let transport = FakeTransport::new(&[("GET https://target.test/static/app.js", 200, vec![("content-type", "application/javascript")], bundle)]);
    let (mut client, mut state) = with_state(transport);
    state.artifact("js", "https://target.test/static/app.js");
    state.add_inline_script("fetch('/transfer')", 12);
    // A write route the client references by bare URL.
    state.add({
        let mut ep = reconharness::models::Endpoint::new(Some("POST"), "/transfer");
        ep.category = "rest-api".into();
        ep
    });
    let before = state.endpoints.len();
    let gained = javascript::analyze(&mut client, &mut state, &[], 6);
    assert_eq!(gained as usize, state.endpoints.len() - before);
    let post = ep(&state, "POST /api/items");
    assert_eq!(post.evidence, vec!["referenced in client JS (/static/app.js, POST)"]);
    // An explicit GET (axios.get) coexists with the POST on the same path.
    assert_eq!(ep(&state, "GET /api/items").evidence, vec!["referenced in client JS (/static/app.js, GET)"]);
    assert_eq!(ep(&state, "GET /api/v1/payments/{id}").evidence, vec!["referenced in client JS (/static/app.js, bare URL)"]);
    assert_eq!(ep(&state, "GET /api/items").api_version, None);
    assert_eq!(ep(&state, "GET /api/v1/payments/{id}").category, "rest-api");
    // A third-party URL in the bundle is out of scope and never recorded.
    assert!(!state.keys().iter().any(|k| k.contains("other.test")));
    // The bare reference to a known write route attaches to that route instead of inventing a GET.
    let transfer = ep(&state, "POST /transfer");
    assert!(transfer.discovered_by.contains(&"javascript".to_string()));
    assert!(transfer.evidence.contains(&"referenced in client JS (inline <script>, as a bare URL)".to_string()));
    assert!(state.get("GET /transfer").is_none());
}

#[test]
fn source_inspection_reads_a_target_advertised_repository() {
    let tree = r#"{"tree":[{"path":"static/openapi.json","type":"blob"},{"path":"app.py","type":"blob"},{"path":"package.json","type":"blob"},{"path":"node_modules/x.js","type":"blob"}]}"#;
    let app = "@app.get('/fast')\n@app.route('/flask', methods=['POST'])\npath('django/', view)\n";
    let transport = FakeTransport::new(&[
        ("GET https://api.github.com/repos/someone/demo-app", 200, vec![], r#"{"default_branch":"main"}"#),
        ("GET https://api.github.com/repos/someone/demo-app/git/trees/main?recursive=1", 200, vec![], tree),
        ("GET https://raw.githubusercontent.com/someone/demo-app/main/static/openapi.json", 200, vec![], SPEC),
        ("GET https://raw.githubusercontent.com/someone/demo-app/main/app.py", 200, vec![], app),
    ]);
    let (mut client, mut state) = with_state(transport);
    state.artifact("source_repo", "https://github.com/someone/demo-app");
    let gained = source::inspect(&mut client, &mut state, 8);
    assert_eq!(gained, 6);
    assert!(state.notes.contains(&"target-linked source repository: someone/demo-app".to_string()));
    // Spec operations carry both DOCUMENTED and SOURCE_DISCOVERED provenance.
    let read = ep(&state, "GET /api/v1/accounts/{id}");
    assert_eq!(read.provenance, vec!["source_discovered", "documented"]);
    assert_eq!(read.discovered_by, vec!["source"]);
    let fast = ep(&state, "GET /fast");
    assert_eq!(fast.evidence, vec!["route declared in source someone/demo-app:app.py"]);
    assert_eq!(ep(&state, "POST /flask").notes, vec!["state-changing operation: recorded as intel, never invoked"]);
    assert_eq!(ep(&state, "GET /django/").notes, vec!["HTTP method not declared in the URLconf (defined in the view); listed as a GET candidate"]);
    // Only route-relevant files are fetched: the dependency manifest and vendored file are skipped.
    let sent = client_sent(&client);
    assert!(!sent.iter().any(|u| u.contains("package.json") || u.contains("node_modules")));
    // Every off-target request stayed on the two allowlisted GitHub hosts.
    assert!(sent.iter().all(|u| u.contains("target.test/") || u.contains("api.github.com/") || u.contains("raw.githubusercontent.com/")));
}

#[test]
fn source_inspection_does_nothing_without_an_advertised_repo() {
    let (mut client, mut state) = with_state(FakeTransport::empty());
    assert_eq!(source::inspect(&mut client, &mut state, 8), 0);
    assert!(!client.allowed_hosts.contains("api.github.com"));
    assert_eq!(client_sent(&client).len(), 0);
}

#[test]
fn robots_and_sitemap_parsers_keep_declaration_order() {
    assert_eq!(discovery::parse_robots("allow: /a\nBOGUS: x\nDISALLOW: /b\n"), vec![("/a".to_string(), "allow".to_string()), ("/b".to_string(), "disallow".to_string())]);
    assert_eq!(discovery::parse_sitemap("<loc>a</loc>"), vec!["a"]);
    assert_eq!(discovery::path_of("https://target.test/p?q=1"), "/p?q=1");
    assert_eq!(discovery::path_of("https://target.test"), "/");
}

#[test]
fn parameterised_paths_are_never_probed() {
    for path in ["/x/<int:id>", "/x/{id}", "/x/:id", "/v1/x/:id"] {
        assert!(reconharness::controller::is_parameterized(path), "{path}");
    }
    for path in ["/x/123", "/v1/x", "/x"] {
        assert!(!reconharness::controller::is_parameterized(path), "{path}");
    }
}
