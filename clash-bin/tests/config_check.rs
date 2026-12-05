use std::{
    env, fs,
    process::{self, Command},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn checks_vless_uuid_before_connecting() {
    let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let config = env::temp_dir().join(format!("clash-rs-config-{}-{unique}.yaml", process::id()));

    for (uuid, valid) in [
        ("b831381d-6324-4d53-ad4f-8cda48b30811", true),
        ("b831381d63244d53ad4f8cda48b30811", true),
        ("not-a-valid-value", false),
    ] {
        fs::write(&config, format!(
            "proxies:\n  - name: test-vless\n    type: vless\n    server: 127.0.0.1\n    port: 1\n    uuid: '{uuid}'\n",
        )).unwrap();

        let result = Command::new(env!("CARGO_BIN_EXE_clash-rs"))
            .args(["-t", "-c"]).arg(&config).output();
        fs::remove_file(&config).unwrap();
        let output = result.unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), valid, "{stderr}");
        if !valid {
            assert!(stderr.to_ascii_lowercase().contains("uuid"), "{stderr}");
        }
    }
}
