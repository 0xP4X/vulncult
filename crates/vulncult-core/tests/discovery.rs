use vulncult_core::discovery::{discover_files, Language};
use vulncult_config::Config;
use tempfile::tempdir;

#[test]
fn discovers_rust_and_js_files_respects_gitignore() {
    let dir = tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::create_dir_all(dir.path().join("target")).unwrap();
    std::fs::write(dir.path().join("src/main.rs"), "fn main() {}").unwrap();
    std::fs::write(dir.path().join("app.js"), "console.log(1)").unwrap();
    std::fs::write(dir.path().join("target/ignored.rs"), "// ignored").unwrap();
    std::fs::write(dir.path().join(".gitignore"), "target/").unwrap();

    let config = Config::default();
    let files = discover_files(&config, dir.path()).unwrap();
    assert_eq!(files.len(), 2);
    assert!(files.iter().any(|f| f.language == Language::Rust));
    assert!(files.iter().any(|f| f.language == Language::JavaScript));
}

#[test]
fn respects_max_file_size() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("small.rs"), "fn main() {}").unwrap();
    std::fs::write(dir.path().join("large.rs"), "x".repeat(2_000_000)).unwrap();

    let mut config = Config::default();
    config.scan.max_file_size = vulncult_config::ByteSize::mb(1);

    let files = discover_files(&config, dir.path()).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path.file_name().unwrap(), "small.rs");
}

#[test]
fn respects_include_patterns() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("main.rs"), "fn main() {}").unwrap();
    std::fs::write(dir.path().join("other.py"), "print('hi')").unwrap();

    let mut config = Config::default();
    config.scan.include = vec!["**/*.rs".to_string()];

    let files = discover_files(&config, dir.path()).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].language, Language::Rust);
}