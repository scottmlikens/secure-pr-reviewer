//! pr-intent core: decides whether a pull request does what it says, and nothing more.
//!
//! The engine is deterministic. It extracts the security-relevant capabilities a change
//! *adds* (network uploads, secret access, OIDC token minting, decode-and-execute, new
//! privileged CI triggers, …), compares them with what the PR claims to be, and produces
//! a verdict. Nothing from the change being scanned is ever executed.

pub mod analyzers;
pub mod changeset;
pub mod classify;
pub mod corpus;
pub mod engine;
pub mod finding;
pub mod intent;
pub mod llm;
pub mod policy;
pub mod repo;
pub mod report;

pub use engine::{Options, Report, Verdict, analyze};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
