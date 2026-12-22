//! chaingen: X.509 certificate chains from the whats-my-name chain DSL.
//!
//! The binary (`src/main.rs`) is the user interface; the library exists so
//! the der-ascii evaluator and DSL can be exercised from tests and examples.

pub mod ascii;
pub mod build;
pub mod der;
pub mod dsl;
pub mod keys;
pub mod lexer;
pub mod names;
pub mod output;
pub mod time;
