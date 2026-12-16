use axiom_worker::bootstrap::check_models;
use serde_json::json;
#[test]
fn model_inventory_rejects_unlisted_files_tampering_and_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let models = dir.path().join("models");
    std::fs::create_dir(&models).unwrap();
    let file = models.join("config.json");
    std::fs::write(&file, b"{}").unwrap();
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest,serde_json::to_vec(&json!({"schema_version":1,"files":[{"path":"config.json","bytes":2,"sha256":axiom_pool_protocol::sha256(b"{}")}]})).unwrap()).unwrap();
    assert!(check_models(&models, &manifest).is_ok());
    let hidden = models.join(".injected");
    std::fs::write(&hidden, b"unlisted").unwrap();
    assert!(check_models(&models, &manifest).is_err());
    std::fs::remove_file(hidden).unwrap();
    std::fs::write(&file, b"[]").unwrap();
    assert!(check_models(&models, &manifest).is_err());
    std::fs::write(&file, b"{}").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&file, models.join("alias")).unwrap();
        assert!(check_models(&models, &manifest).is_err());
    }
}
