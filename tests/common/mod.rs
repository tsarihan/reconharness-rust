// Helpers are shared by every integration test file; not all of them use all of these.
#![allow(dead_code)]

//! Shared helpers for the integration tests: a scripted HTTP transport that
//! never touches the network, and a clock that passes time without sleeping.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use reconharness::http::{Clock, RawResponse, Transport, TransportError};

/// One scripted answer: `(status, headers, body)`.
pub type Answer = (u16, Vec<(&'static str, &'static str)>, &'static str);

/// A transport that answers from a scripted table keyed by `"METHOD URL"`.
///
/// A key may be listed more than once: its answers are returned in order and
/// the last one repeats. A request with no entry fails at the transport level,
/// as an unresolvable host would.
#[derive(Clone)]
pub struct FakeTransport {
    script: Rc<RefCell<HashMap<String, Vec<Answer>>>>,
    cursor: Rc<RefCell<HashMap<String, usize>>>,
    /// Every request attempted, in order.
    sent: Rc<RefCell<Vec<String>>>,
    timeouts: Rc<RefCell<Vec<String>>>,
}

impl FakeTransport {
    pub fn new(script: &[(&str, u16, Vec<(&'static str, &'static str)>, &'static str)]) -> FakeTransport {
        let mut table: HashMap<String, Vec<Answer>> = HashMap::new();
        for (key, status, headers, body) in script {
            table.entry(key.to_string()).or_default().push((*status, headers.clone(), *body));
        }
        FakeTransport {
            script: Rc::new(RefCell::new(table)),
            cursor: Rc::new(RefCell::new(HashMap::new())),
            sent: Rc::new(RefCell::new(Vec::new())),
            timeouts: Rc::new(RefCell::new(Vec::new())),
        }
    }

    /// An empty script: every request fails at the transport level.
    pub fn empty() -> FakeTransport {
        FakeTransport::new(&[])
    }

    /// Queue a transport timeout for the next `count` requests to `url`.
    pub fn time_out(&self, url: &str, count: usize) {
        let mut timeouts = self.timeouts.borrow_mut();
        for _ in 0..count {
            timeouts.push(url.to_string());
        }
    }

    pub fn requests(&self) -> usize {
        self.sent.borrow().len()
    }

    pub fn sent(&self) -> Vec<String> {
        self.sent.borrow().clone()
    }

    fn take_timeout(&self, url: &str) -> bool {
        let mut timeouts = self.timeouts.borrow_mut();
        match timeouts.iter().position(|u| u == url) {
            Some(i) => {
                timeouts.remove(i);
                true
            }
            None => false,
        }
    }
}

impl Transport for FakeTransport {
    fn send(
        &self,
        method: &str,
        url: &str,
        _headers: &[(String, String)],
        _timeout: f64,
        _max_body: usize,
    ) -> Result<RawResponse, TransportError> {
        self.sent.borrow_mut().push(format!("{method} {url}"));
        if self.take_timeout(url) {
            return Err(TransportError::Timeout);
        }
        let key = format!("{method} {url}");
        let answer = {
            let script = self.script.borrow();
            let Some(answers) = script.get(&key) else {
                return Err(TransportError::Other("ConnectionError".into()));
            };
            let mut cursor = self.cursor.borrow_mut();
            let index = cursor.entry(key).or_insert(0);
            let answer = answers[(*index).min(answers.len() - 1)].clone();
            if *index < answers.len() - 1 {
                *index += 1;
            }
            answer
        };
        let (status, headers, body) = answer;
        Ok(RawResponse {
            status,
            headers: headers.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: body.as_bytes().to_vec(),
        })
    }
}

/// A clock whose time only moves when `sleep` is called.
pub struct TestClock {
    now: RefCell<f64>,
    pub slept: RefCell<Vec<f64>>,
}

impl TestClock {
    pub fn shared() -> Rc<TestClock> {
        Rc::new(TestClock { now: RefCell::new(100.0), slept: RefCell::new(Vec::new()) })
    }

    pub fn total_sleep(&self) -> f64 {
        self.slept.borrow().iter().sum()
    }
}

impl Clock for TestClock {
    fn now(&self) -> f64 {
        *self.now.borrow()
    }

    fn wall(&self) -> f64 {
        // A fixed recent timestamp: cache files written "now" are always fresh.
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    }

    fn sleep(&self, secs: f64) {
        self.slept.borrow_mut().push(secs);
        *self.now.borrow_mut() += secs;
    }
}

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A fresh, unique temporary directory. The caller is responsible for its
/// contents; tests leave it under the system temp folder.
pub fn temp_dir(label: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("reconharness-tests-{}-{label}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// A client for tests: the harness defaults plus a fake transport and clock.
pub fn client(base_url: &str, host: &str, transport: FakeTransport, clock: Rc<TestClock>) -> reconharness::http::SafeHTTPClient<FakeTransport> {
    reconharness::http::SafeHTTPClient::new(
        base_url,
        host,
        std::rc::Rc::new(std::cell::RefCell::new(reconharness::models::RunStats::default())),
        transport,
        clock,
    )
    .with_delay(0.0)
    .with_budget(50)
}

/// A run state wired to its own stats.
pub fn state() -> reconharness::models::RunState {
    reconharness::models::RunState::new("https://target.test", "target.test")
}

pub fn ep(method: Option<&str>, path: &str) -> reconharness::models::Endpoint {
    reconharness::models::Endpoint::new(method, path)
}
