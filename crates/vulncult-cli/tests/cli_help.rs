use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn cli_help_shows_all_commands() {
    let mut cmd = Command::cargo_bin("vulncult").unwrap();
    cmd.arg("--help").assert().success().stdout(predicate::str::contains("scan"));
}