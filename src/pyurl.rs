//! URL splitting, joining and host extraction that behave like the Python
//! standard library's `urllib.parse` functions the harness was first written
//! against. The WHATWG URL parsers in most Rust crates normalise paths and
//! percent-encode differently, which would change how requests are keyed.

/// The five components of a URL after splitting. `params` is deliberately
/// absent: it is only populated for URLs without an authority, which the
/// harness never works with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Split {
    pub scheme: String,
    pub netloc: String,
    pub path: String,
    pub query: String,
    pub fragment: String,
}

fn clean(url: &str) -> String {
    let stripped: String = url.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    stripped.trim_matches(|c: char| (c as u32) <= 0x20).to_string()
}

/// Split a URL into its components, like `urllib.parse.urlsplit`.
pub fn split(url: &str) -> Split {
    let url = clean(url);
    let mut out = Split::default();
    let mut rest = url.as_str();

    if let Some(i) = rest.find(':') {
        let head = &rest[..i];
        let is_scheme = !head.is_empty()
            && head.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && head.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
        if is_scheme {
            out.scheme = head.to_ascii_lowercase();
            rest = &rest[i + 1..];
        }
    }

    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        out.netloc = after[..end].to_string();
        rest = &after[end..];
    }

    if let Some(i) = rest.find('#') {
        out.fragment = rest[i + 1..].to_string();
        rest = &rest[..i];
    }
    if let Some(i) = rest.find('?') {
        out.query = rest[i + 1..].to_string();
        rest = &rest[..i];
    }
    out.path = rest.to_string();
    out
}

/// Put the components back together, like `urllib.parse.urlunsplit`.
pub fn unsplit(parts: &Split) -> String {
    let mut url = format!("//{}{}", parts.netloc, parts.path);
    if !parts.query.is_empty() {
        url.push('?');
        url.push_str(&parts.query);
    }
    if !parts.fragment.is_empty() {
        url.push('#');
        url.push_str(&parts.fragment);
    }
    if !parts.scheme.is_empty() {
        url = format!("{}:{}", parts.scheme, url);
    }
    url
}

/// The host of a URL with userinfo and port removed, lowercased, like
/// `urlsplit(url).hostname`.
pub fn hostname(url: &str) -> String {
    let netloc = split(url).netloc;
    let hostport = match netloc.rfind('@') {
        Some(i) => &netloc[i + 1..],
        None => netloc.as_str(),
    };
    if hostport.starts_with('[') {
        if let Some(end) = hostport.find(']') {
            return hostport[1..end].to_ascii_lowercase();
        }
    }
    let host = match hostport.find(':') {
        Some(i) => &hostport[..i],
        None => hostport,
    };
    host.to_ascii_lowercase()
}

/// Resolve a URL against a base, like `urllib.parse.urljoin`.
pub fn join(base: &str, url: &str) -> String {
    if base.is_empty() {
        return url.to_string();
    }
    if url.is_empty() {
        return base.to_string();
    }
    let b = split(base);
    let mut r = split(url);
    if r.scheme.is_empty() {
        r.scheme = b.scheme.clone();
    }
    if r.scheme != b.scheme {
        return url.to_string();
    }
    if !r.netloc.is_empty() {
        return unsplit(&r);
    }
    r.netloc = b.netloc.clone();

    if r.path.is_empty() && r.query.is_empty() {
        r.path = b.path.clone();
        return unsplit(&r);
    }
    if r.path.is_empty() {
        r.path = b.path.clone();
        return unsplit(&r);
    }
    if r.path.starts_with('/') {
        return unsplit(&r);
    }

    // Everything below is a relative path: merge it with the base path's
    // directory, then remove dot segments as RFC 3986 section 5.2.4 describes.
    let base_dir: &str = match b.path.rfind('/') {
        Some(i) => &b.path[..=i],
        None => "",
    };
    r.path = remove_dot_segments(&format!("{}{}", base_dir, r.path));
    unsplit(&r)
}

/// Remove the last path segment and its preceding slash from the output
/// buffer, as the RFC's "remove dot segments" algorithm does for a "/.." prefix.
fn pop_segment(out: &str) -> String {
    match out.rfind('/') {
        Some(i) => out[..i].to_string(),
        None => String::new(),
    }
}

/// RFC 3986 section 5.2.4: resolve every "." and ".." in an absolute path.
fn remove_dot_segments(input: &str) -> String {
    let mut out = String::new();
    let mut p: String = input.to_string();
    while !p.is_empty() {
        if let Some(rest) = p.strip_prefix("/./") {
            p = format!("/{rest}");
        } else if p == "/." {
            p = "/".to_string();
        } else if let Some(rest) = p.strip_prefix("/../") {
            out = pop_segment(&out);
            p = format!("/{rest}");
        } else if p == "/.." {
            out = pop_segment(&out);
            p = "/".to_string();
        } else {
            // Move the first path segment (with its leading slash) to the output.
            let start = usize::from(p.starts_with('/'));
            let len = p[start..].find('/').map_or(p.len(), |i| i + start);
            out.push_str(&p[..len]);
            p.drain(..len);
        }
    }
    out
}

/// Path plus query string, which is the harness's identity for a route.
pub fn path_with_query(url: &str) -> String {
    let parts = split(url);
    if parts.query.is_empty() {
        parts.path
    } else {
        format!("{}?{}", parts.path, parts.query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_and_hosts() {
        let s = split("https://User:pw@Target.TEST:8443/a/b?x=1#frag");
        assert_eq!(s.scheme, "https");
        assert_eq!(s.netloc, "User:pw@Target.TEST:8443");
        assert_eq!(s.path, "/a/b");
        assert_eq!(s.query, "x=1");
        assert_eq!(s.fragment, "frag");
        assert_eq!(hostname("https://User:pw@Target.TEST:8443/a"), "target.test");
        assert_eq!(hostname("https://target.test:443@evil.example/x"), "evil.example");
        assert_eq!(hostname("https://[::1]:8080/"), "::1");
        assert_eq!(hostname("relative/path"), "");
    }

    #[test]
    fn joins_like_python() {
        assert_eq!(join("http://h/base/", "x"), "http://h/base/x");
        assert_eq!(join("http://h/base/dir/page", "../up"), "http://h/base/up");
        assert_eq!(join("http://h/base/dir/page", "../../up"), "http://h/up");
        assert_eq!(join("http://h/base/dir/page", ".."), "http://h/base/");
        assert_eq!(join("http://h/base/dir/page", "."), "http://h/base/dir/");
        assert_eq!(join("http://h/base/dir/page", "x/../y"), "http://h/base/dir/y");
        assert_eq!(join("http://h/base/dir/page", "a/b/../../../../c"), "http://h/c");
        assert_eq!(join("http://h/a?b=1", "?y=2"), "http://h/a?y=2");
        assert_eq!(join("http://h/base/dir/page", "a/./b"), "http://h/base/dir/a/b");
        assert_eq!(join("http://h/base/dir/page", "./x"), "http://h/base/dir/x");
        assert_eq!(join("http://h/a", "/rooted"), "http://h/rooted");
        assert_eq!(join("http://h/a/b?x=1", "?y=2"), "http://h/a/b?y=2");
        assert_eq!(join("http://h/", "//other/p"), "http://other/p");
        assert_eq!(join("http://h/", "https://elsewhere/p"), "https://elsewhere/p");
        assert_eq!(join("http://h/a", "#f"), "http://h/a#f");
        assert_eq!(path_with_query("http://h/p/q?k=v"), "/p/q?k=v");
    }
}
