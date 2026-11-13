use vulncult_api::auth::AuthClient;

#[test]
fn auth_save_and_load_key() {
    let client = AuthClient::new().unwrap();
    client.save_key("test-key-123").unwrap();
    let loaded = client.load_key().unwrap();
    assert_eq!(loaded, Some("test-key-123".to_string()));
    client.delete_key().unwrap();
    assert!(client.load_key().unwrap().is_none());
}