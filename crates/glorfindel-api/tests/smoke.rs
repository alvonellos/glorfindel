//! Starts the real demo binary and talks to it, as a user would.
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
};

use glorfindel_api::{Token, client::Client};

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn demo_binary_serves_with_a_fresh_token_file() {
    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("api.token");
    let child = Command::new(env!("CARGO_BIN_EXE_glorfindel-api-demo"))
        .arg(&token_file)
        .args(["127.0.0.1:0", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Kill(child);
    let mut lines = BufReader::new(child.0.stdout.take().unwrap()).lines();
    let line = lines.next().unwrap().unwrap();
    let addr = line.strip_prefix("http ").unwrap().parse().unwrap();
    let client = Client::new(addr, Token::load(&token_file).unwrap());
    assert_eq!(client.nodes().await.unwrap().len(), 1);
}

#[test]
fn demo_binary_explains_itself_and_refuses_the_network() {
    let demo = env!("CARGO_BIN_EXE_glorfindel-api-demo");
    let out = Command::new(demo).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage"));

    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(demo)
        .arg(dir.path().join("t"))
        .args(["0.0.0.0:0", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("loopback"));
}
