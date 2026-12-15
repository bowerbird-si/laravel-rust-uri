#![no_main]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Fuzz entry point for the matching corpus replay function.

use libfuzzer_sys::fuzz_target;

#[path = "../support/parse_url_pattern.rs"]
mod input;

fuzz_target!(|data: &[u8]| input::exercise(data));
