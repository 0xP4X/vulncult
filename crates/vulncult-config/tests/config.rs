use std::path::PathBuf;

use vulncult_config::{CliOverrides, Config, Profile};

#[test]
fn config_loads_defaults_when_no_file() {
    let config = Config::load(CliOverrides::default()).unwrap();
    assert_eq!(config.scan.profile, Profile::Full);
    assert_eq!(config.scan.max_file_size, vulncult_config::ByteSize::mb(1));
}

#[test]
fn config_overrides_apply_above_env() {
    std::env::set_var("VULNCULT_OUTPUT__FORMAT", "json");
    let config = Config::load(CliOverrides {
        format: Some(vulncult_config::OutputFormat::Sarif),
        config_file: None,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(config.output.format, vulncult_config::OutputFormat::Sarif);
    std::env::remove_var("VULNCULT_OUTPUT__FORMAT");
}

#[test]
fn config_file_overrides_defaults() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        tmp.path(),
        "scan.profile = \"quick\"\nscan.max_file_size = \"2MB\"\n",
    )
    .unwrap();

    let config = Config::load(CliOverrides {
        config_file: Some(PathBuf::from(tmp.path())),
        ..Default::default()
    })
    .unwrap();

    assert_eq!(config.scan.profile, Profile::Quick);
    assert_eq!(config.scan.max_file_size, vulncult_config::ByteSize::mb(2));
}

#[test]
fn config_env_overrides_defaults() {
    std::env::set_var("VULNCULT_SCAN__PROFILE", "secrets");
    std::env::set_var("VULNCULT_API__ENDPOINT", "https://example.test");
    let config = Config::load(CliOverrides::default()).unwrap();
    assert_eq!(config.scan.profile, Profile::Secrets);
    assert_eq!(config.api.endpoint, "https://example.test");
    std::env::remove_var("VULNCULT_SCAN__PROFILE");
    std::env::remove_var("VULNCULT_API__ENDPOINT");
}