//! Replays the committed libFuzzer seeds in the standard test suite.

use std::{fs, path::Path};

#[path = "../../../fuzz/support/parse_host.rs"]
mod parse_host;
#[path = "../../../fuzz/support/parse_template.rs"]
mod parse_template;
#[path = "../../../fuzz/support/parse_uri.rs"]
mod parse_uri;
#[path = "../../../fuzz/support/parse_url_pattern.rs"]
mod parse_url_pattern;

fn replay(target: &str, exercise: fn(&[u8])) -> std::io::Result<()> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let mut seeds = 0;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            exercise(&fs::read(entry.path())?);
            seeds += 1;
        }
    }
    assert!(seeds > 0, "missing seeds for {target}");
    Ok(())
}

#[test]
fn uri_corpus() -> std::io::Result<()> {
    replay("parse_uri", parse_uri::exercise)
}

#[test]
fn host_corpus() -> std::io::Result<()> {
    replay("parse_host", parse_host::exercise)
}

#[test]
fn template_corpus() -> std::io::Result<()> {
    replay("parse_template", parse_template::exercise)
}

#[test]
fn url_pattern_corpus() -> std::io::Result<()> {
    replay("parse_url_pattern", parse_url_pattern::exercise)
}
