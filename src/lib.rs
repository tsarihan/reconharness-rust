//! Recon Harness — an evidence-driven autonomous API reconnaissance controller.
//!
//! Starting from only a domain, the harness discovers and classifies an
//! application's API attack surface using read-only requests, and writes an
//! evidence-backed, prioritised handoff. An LLM is used selectively for
//! ambiguous semantic classification and strategic prioritisation; request
//! policy, scope, evidence, and reconnaissance-only constraints stay
//! deterministic.
//!
//! The crate mirrors the modules of the reference implementation one to one:
//! [`http`] is the single choke point for network access, [`models`] holds the
//! flat, serialisable data model, [`controller`] drives the adaptive loop, and
//! the discovery channels sit in [`discovery`], [`openapi`], [`javascript`] and
//! [`source`].

pub mod classify;
pub mod controller;
pub mod discovery;
pub mod http;
pub mod injection;
pub mod javascript;
pub mod llm;
pub mod models;
pub mod openapi;
pub mod prioritize;
pub mod pyurl;
pub mod report;
pub mod source;
