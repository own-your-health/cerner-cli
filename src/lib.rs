//! `cerner`: a household member's own health records from any health system
//! running Oracle Health (Cerner) Millennium, through its patient-access
//! SMART on FHIR API.
//!
//! The binary is `src/main.rs`; this library holds everything it runs, so
//! the tests reach it without a network or a Keychain.

pub mod browser;
pub mod cli;
pub mod commands;
pub mod config;
pub mod export;
pub mod fhir;
pub mod fsutil;
pub mod oracle;
pub mod orgs;
pub mod registration;
pub mod session;
pub mod vault;
