#![cfg(all(feature = "server", feature = "cli"))]

use std::{path::Path, process::Stdio, time::Duration};

use anyhow::Context;
use siguldry::server::{Config, db};
use siguldry_test::{InstanceBuilder, keys};
use tokio::{
    io::AsyncWriteExt,
    process::{Child, Command},
    time::{sleep, timeout},
};

async fn enter_pin(
    config: &Config,
    runtime_directory: &Path,
    pin: &str,
) -> anyhow::Result<(Child, String)> {
    let config_path = runtime_directory.join("pin-server.toml");
    std::fs::write(&config_path, toml::to_string(config)?)?;
    let mut server = Command::new(assert_cmd::cargo::cargo_bin!("siguldry-server"))
        .arg("--config")
        .arg(&config_path)
        .args(["listen", "--credentials-directory"])
        .arg(runtime_directory)
        .env("RUNTIME_DIRECTORY", runtime_directory)
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let socket_path = runtime_directory.join("pin-entry.socket");
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(status) = server.try_wait()? {
                anyhow::bail!("Server exited before opening the PIN socket: {status}");
            }
            if socket_path.try_exists()? {
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("Timed out waiting for the PIN entry socket")??;

    let mut pin_entry = Command::new(assert_cmd::cargo::cargo_bin!("siguldry-server"))
        .arg("--config")
        .arg(&config_path)
        .args(["enter-pin", "--socket"])
        .arg(&socket_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    pin_entry
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{pin}\n").as_bytes())
        .await?;
    let output = pin_entry.wait_with_output().await?;
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout)?;
    let (prompt, response) = stdout
        .split_once('\n')
        .context("PIN entry command did not print a prompt")?;
    let private_key = config
        .pkcs11_bindings
        .first()
        .unwrap()
        .private_key
        .as_ref()
        .unwrap();
    assert_eq!(prompt, format!("Please enter the PIN for {private_key}:"));

    Ok((server, response.to_string()))
}

#[tokio::test]
async fn pin_entry_unbinds_successfully() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_pkcs11_binding().build().await?;
    let (mut server, response) = enter_pin(
        &instance.server_config,
        instance.state_dir.path(),
        keys::HSM_PIN,
    )
    .await?;

    assert_eq!(response, "PKCS#11 token unbound successfully\n");
    assert!(server.try_wait()?.is_none());
    server.kill().await?;
    instance.halt().await?;
    Ok(())
}

#[tokio::test]
async fn pin_entry_fails_to_unbind() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_pkcs11_binding().build().await?;
    let (server, response) = enter_pin(
        &instance.server_config,
        instance.state_dir.path(),
        "not-the-pin",
    )
    .await?;

    assert!(
        response.starts_with("Failed to unbind secrets: Binding PIN validation failed:"),
        "{response}"
    );
    let output = timeout(Duration::from_secs(5), server.wait_with_output()).await??;
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Binding PIN validation failed"),
        "{output:?}"
    );

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
async fn pkcs11_list_no_tokens() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().build().await?;

    assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("siguldry-server"))
        .arg("--config")
        .arg(instance.state_dir.path().join("server.toml"))
        .args(["manage", "pkcs11", "list"])
        .assert()
        .success()
        .stdout("No PKCS#11 tokens registered\n");

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
async fn pkcs11_unregister_requires_remove_key_accesses() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_hsm_rsa_key()
        .with_hsm_ec_key()
        .build()
        .await?;
    let pool = db::pool(instance.server_config.database().to_str().unwrap(), true).await?;
    let mut conn = pool.acquire().await?;
    let token = db::Pkcs11Token::list(&mut conn).await?.pop().unwrap();
    let token_keys = db::Key::get_token_keys(&mut conn, &token).await?;

    let result = assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("siguldry-server"))
        .arg("--config")
        .arg(instance.state_dir.path().join("server.toml"))
        .args(["manage", "pkcs11", "unregister", &token.serial_number])
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&result.get_output().stderr);
    assert!(
        stderr.contains(
            format!(
                "Error: Failed to unregister PKCS#11 token {}. \
            If users still have access to its keys, pass --remove-key-accesses \
            to remove their access records, or revoke access first.",
                token.serial_number,
            )
            .as_str()
        ),
        "{stderr:?}"
    );
    assert_eq!(db::Pkcs11Token::list(&mut conn).await?, vec![token.clone()]);
    assert_eq!(
        db::Key::get_token_keys(&mut conn, &token).await?,
        token_keys
    );

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
async fn pkcs11_unregister_removes_key_accesses() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_hsm_rsa_key()
        .with_hsm_ec_key()
        .build()
        .await?;
    let pool = db::pool(instance.server_config.database().to_str().unwrap(), true).await?;
    let mut conn = pool.acquire().await?;
    let token = db::Pkcs11Token::list(&mut conn).await?.pop().unwrap();
    let token_keys = db::Key::get_token_keys(&mut conn, &token).await?;
    assert_eq!(token_keys.len(), 2);

    assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("siguldry-server"))
        .arg("--config")
        .arg(instance.state_dir.path().join("server.toml"))
        .args([
            "manage",
            "pkcs11",
            "unregister",
            &token.serial_number,
            "--remove-key-accesses",
        ])
        .assert()
        .success()
        .stdout(format!("Unregistered token {}\n", token.serial_number));

    assert!(db::Pkcs11Token::list(&mut conn).await?.is_empty());
    for key in token_keys {
        assert!(matches!(
            db::Key::get(&mut conn, &key.name).await,
            Err(sqlx::Error::RowNotFound)
        ));
    }

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
async fn pkcs11_unregister_empty_token() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().build().await?;
    let pool = db::pool(instance.server_config.database().to_str().unwrap(), false).await?;
    let mut conn = pool.acquire().await?;
    db::Pkcs11Token::create(
        &mut conn,
        "/unavailable/pkcs11.so".into(),
        "empty-token".to_string(),
        None,
        None,
        "abc123".to_string(),
        None,
    )
    .await?;

    assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("siguldry-server"))
        .arg("--config")
        .arg(instance.state_dir.path().join("server.toml"))
        .args(["manage", "pkcs11", "unregister", "abc123"])
        .assert()
        .success()
        .stdout("Unregistered token abc123\n");

    assert!(db::Pkcs11Token::list(&mut conn).await?.is_empty());
    instance.halt().await?;
    Ok(())
}

#[tokio::test]
async fn pkcs11_unregister_nonexistent_token() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().build().await?;

    let result = assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("siguldry-server"))
        .arg("--config")
        .arg(instance.state_dir.path().join("server.toml"))
        .args(["manage", "pkcs11", "unregister", "nonexistent"])
        .assert()
        .failure();
    assert!(
        String::from_utf8_lossy(&result.get_output().stderr)
            .contains("No registered PKCS#11 token has the specified serial number")
    );

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
async fn pkcs11_list_token() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_hsm_rsa_key()
        .with_hsm_ec_key()
        .build()
        .await?;
    let pool = db::pool(instance.server_config.database().to_str().unwrap(), true).await?;
    let mut conn = pool.acquire().await?;
    let tokens = db::Pkcs11Token::list(&mut conn).await?;
    assert_eq!(tokens.len(), 1);

    assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("siguldry-server"))
        .arg("--config")
        .arg(instance.state_dir.path().join("server.toml"))
        .args(["manage", "pkcs11", "list"])
        .assert()
        .success()
        .stdout(predicates::str::is_match(format!(
            r#"Token: siguldry-test-token
  Serial number: {}
  Manufacturer: Kryoptic Project
  Model: [^\n]*
  Module: /usr/lib64/pkcs11/libkryoptic_pkcs11\.so
  Concurrent requests: Unlimited
  Keys: 2
    "{}" \(P256 key\) \(PKCS#11 ID: 2a\)
    "{}" \(rsa4k key\) \(PKCS#11 ID: 01\)\n"#,
            tokens.first().unwrap().serial_number,
            keys::HSM_EC_KEY_NAME,
            keys::HSM_RSA_KEY_NAME,
        ))?);

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
async fn pkcs11_list_empty_token() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().build().await?;
    let pool = db::pool(instance.server_config.database().to_str().unwrap(), false).await?;
    let mut conn = pool.acquire().await?;
    db::Pkcs11Token::create(
        &mut conn,
        "/some/pkcs11.so".into(),
        "token-with-no-keys".to_string(),
        None,
        None,
        "abc123".to_string(),
        None,
    )
    .await?;

    assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("siguldry-server"))
        .arg("--config")
        .arg(instance.state_dir.path().join("server.toml"))
        .args(["manage", "pkcs11", "list"])
        .assert()
        .success()
        .stdout(concat!(
            "Token: token-with-no-keys\n",
            "  Serial number: abc123\n",
            "  Manufacturer: Unknown\n",
            "  Model: Unknown\n",
            "  Module: /some/pkcs11.so\n",
            "  Concurrent requests: Unlimited\n",
            "  Keys: 0\n",
        ));

    instance.halt().await?;
    Ok(())
}
