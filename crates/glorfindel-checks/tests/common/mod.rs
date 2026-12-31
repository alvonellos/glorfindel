//! Fake command runner shared by the tests. 2026-12-31 (Claude).
use glorfindel_checks::runner::CommandRunner;
use std::cell::RefCell;

/// Answers a command when its joined command line contains the key.
#[derive(Default)]
pub struct Fake {
    pub replies: Vec<(&'static str, Result<String, String>)>,
    pub calls: RefCell<Vec<String>>,
}

impl Fake {
    pub fn new(replies: &[(&'static str, Result<&str, &str>)]) -> Self {
        Fake {
            replies: replies
                .iter()
                .map(|(k, v)| (*k, v.map(String::from).map_err(String::from)))
                .collect(),
            calls: RefCell::default(),
        }
    }
}

impl CommandRunner for Fake {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        let line = format!("{program} {}", args.join(" "));
        self.calls.borrow_mut().push(line.clone());
        self.replies
            .iter()
            .find(|(key, _)| line.contains(key))
            .map(|(_, reply)| reply.clone())
            .unwrap_or_else(|| Err(format!("{program}: not faked")))
    }
}

/// An empty directory unique to one test.
pub fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("glorfindel-checks-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
