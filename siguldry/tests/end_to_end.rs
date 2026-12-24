// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.

#![cfg(feature = "server")]

use std::time::Duration;

use openssl::hash::MessageDigest;
use siguldry::{
    client::{self, ProxyClient},
    error::{ClientError, ConnectionError, ProtocolError, ServerError},
    protocol::DigestAlgorithm,
    server::service::Server,
};

use siguldry_test::{InstanceBuilder, create_credentials, keys};

// If the bridge presents a certificate signed by a different CA, the client should reject it.
#[tokio::test]
#[tracing_test::traced_test]
async fn client_rejects_bridge_cert() -> anyhow::Result<()> {
    let bridge_hostname = "localhost";
    let server_hostname = "siguldry-server";
    let client_name = "siguldry-client";
    let instance = InstanceBuilder::new().build().await?;

    let tempdir = tempfile::TempDir::new()?;
    let creds = create_credentials(
        tempdir.path(),
        bridge_hostname,
        server_hostname,
        &[client_name],
    )
    .await?;
    let client_config = client::Config {
        server_hostname: server_hostname.to_string(),
        bridge_hostname: bridge_hostname.to_string(),
        bridge_port: instance.bridge.client_port(),
        credentials: creds.client,
        ..Default::default()
    };
    let client = client::Client::new(client_config)?;

    let username = client.who_am_i().await;
    match username {
        Ok(_) => panic!("The request should not succeed"),
        Err(ClientError::CertificateVerifyFailed) => {
            assert!(logs_contain("certificate verify failed"));
        }
        Err(other) => panic!("Incorrect error variant returned: {other:?}"),
    }

    drop(client);
    instance.halt().await?;
    Ok(())
}

// If the client presents a certificate signed by a different CA, the bridge should reject it.
#[tokio::test]
#[tracing_test::traced_test]
async fn bridge_rejects_client_cert() -> anyhow::Result<()> {
    let bridge_hostname = "localhost";
    let server_hostname = "siguldry-server";
    let client_name = "siguldry-client";
    let instance = InstanceBuilder::new().build().await?;

    let tempdir = tempfile::TempDir::new()?;
    let mut creds = create_credentials(
        tempdir.path(),
        bridge_hostname,
        server_hostname,
        &[client_name],
    )
    .await?;
    creds.client.ca_certificate = instance.creds.client.ca_certificate.clone();
    let client_config = client::Config {
        server_hostname: server_hostname.to_string(),
        bridge_hostname: bridge_hostname.to_string(),
        bridge_port: instance.bridge.client_port(),
        credentials: creds.client,
        ..Default::default()
    };
    let client = client::Client::new(client_config)?;

    let username = client.who_am_i().await;
    match username {
        Ok(_) => panic!("The request should not succeed"),
        Err(ClientError::InvalidClientCertificate) => {
            assert!(logs_contain("Failed to accept new client connection"));
            assert!(logs_contain("client_certificate:certificate verify failed"));
        }
        Err(other) => panic!("Incorrect error variant returned: {other:?}"),
    }

    drop(client);
    instance.halt().await?;
    Ok(())
}

// If the client presents a certificate with an empty common name, the bridge should reject it.
#[tokio::test]
#[tracing_test::traced_test]
async fn bridge_rejects_client_cert_empty_common_name() -> anyhow::Result<()> {
    let tempdir = tempfile::TempDir::new()?;
    let creds = create_credentials(tempdir.path(), "localhost", "siguldry-server", &[""]).await?;
    let instance = InstanceBuilder::new().with_creds(creds).build().await?;

    let username = instance.client.who_am_i().await;
    match username {
        Ok(name) => panic!("The request should not succeed, but server responded with {name}"),
        Err(ClientError::Connection(ConnectionError::Protocol(error))) => {
            assert_eq!(error, ProtocolError::MissingCommonName);
        }
        Err(other) => panic!("Incorrect error variant returned: {other:?}"),
    }

    instance.halt().await?;
    Ok(())
}

// Assert that the bridge doesn't use stale server connections when bridging
#[tokio::test]
#[tracing_test::traced_test]
async fn bridge_discards_connections_from_restarted_server() -> anyhow::Result<()> {
    let mut instance = InstanceBuilder::new().build().await?;

    // Not ideal, but we need to wait a bit for the server to start connecting to the bridge.
    tokio::time::sleep(Duration::from_secs(1)).await;

    instance.server.halt().await?;
    instance.server = Server::new(instance.server_config.clone()).await?.run();

    assert_eq!(instance.client.who_am_i().await?, "siguldry-client");

    instance.halt().await?;

    assert!(
        logs_contain("Pending connection closed")
            || logs_contain("Pending connection disconnected")
    );
    assert!(!logs_contain("Connection to server failed"));
    assert!(!logs_contain("early eof"));

    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn unlock_gpg_key() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_pgp_key().build().await?;

    instance
        .client
        .unlock(
            keys::PGP_KEY_NAME.to_string(),
            keys::PGP_KEY_PASSWORD.to_string(),
        )
        .await?;

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn client_proxy_unlock_gpg_key() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_pgp_key()
        .with_client_proxy()
        .build()
        .await?;
    let mut client_proxy = ProxyClient::new(instance.client_proxy_socket())?;

    tokio::task::spawn_blocking(move || {
        client_proxy.unlock(
            keys::PGP_KEY_NAME.to_string(),
            keys::PGP_KEY_PASSWORD.to_string(),
        )
    })
    .await??;

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn wrong_gpg_password() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_pgp_key().build().await?;

    let result = instance
        .client
        .unlock(keys::PGP_KEY_NAME.to_string(), "🪿🪿🦆".to_string())
        .await;
    // TODO: split out server-side errors from client request errors
    assert!(result.is_err_and(|err| matches!(err, ClientError::Server(ServerError::Internal))));

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn unlock_key_doesnt_exist() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().build().await?;

    let result = instance
        .client
        .unlock(
            "not-a-real-key".to_string(),
            "a boring password".to_string(),
        )
        .await;
    // TODO: split out server-side errors from client request errors
    assert!(result.is_err_and(|err| matches!(err, ClientError::Server(ServerError::Internal))));

    instance.halt().await?;
    Ok(())
}

/// List keys available
#[tokio::test]
#[tracing_test::traced_test]
async fn list_keys() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_all_keys().build().await?;

    let keys = instance.client.list_keys().await?;
    assert_eq!(12, keys.len());

    instance.halt().await?;
    Ok(())
}

/// List keys through the client proxy
#[tokio::test]
#[tracing_test::traced_test]
async fn client_proxy_list_keys() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_all_keys()
        .with_client_proxy()
        .build()
        .await?;
    let mut client_proxy = ProxyClient::new(instance.client_proxy_socket())?;

    let keys = tokio::task::spawn_blocking(move || client_proxy.list_keys()).await??;
    assert_eq!(12, keys.len());

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn check_x509_certs() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_codesigning_key()
        .build()
        .await?;

    let ca_key = instance
        .client
        .get_key(keys::CA_KEY_NAME.to_string())
        .await?;
    let codesigning_key = instance
        .client
        .get_key(keys::CODESIGNING_KEY_NAME.to_string())
        .await?;
    let ca_cert = ca_key.x509_certificates().pop().unwrap();
    let codesigning_cert = codesigning_key.x509_certificates().pop().unwrap();
    let ca_path = instance.state_dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_cert.certificate)?;
    let codesigning_path = instance.state_dir.path().join("codesigning.pem");
    std::fs::write(&codesigning_path, &codesigning_cert.certificate)?;
    // The CA should be self-signed
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("verify")
        .arg("-CAfile")
        .arg(&ca_path)
        .arg(&ca_path)
        .output()
        .await?;
    assert!(output.status.success());

    // The CA has signed the codesigning certificate
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("verify")
        .arg("-CAfile")
        .arg(&ca_path)
        .arg(&codesigning_path)
        .output()
        .await?;
    assert!(output.status.success());

    // And the CA isn't signed by codesigning
    let mut invalid_verify = tokio::process::Command::new("openssl");
    let output = invalid_verify
        .arg("verify")
        .arg("-CAfile")
        .arg(&codesigning_path)
        .arg(&ca_path)
        .output()
        .await?;
    assert!(!output.status.success());

    instance.halt().await?;
    Ok(())
}

/// Get a signature that digests the data prior to signing.
#[tokio::test]
#[tracing_test::traced_test]
async fn digest_signature() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_codesigning_key()
        .build()
        .await?;
    let data = "🦡🦡🦡🦡🍄🍄".as_bytes();

    instance
        .client
        .unlock(
            keys::CODESIGNING_KEY_NAME.to_string(),
            keys::CODESIGNING_KEY_PASSWORD.to_string(),
        )
        .await?;
    let key = instance
        .client
        .get_key(keys::CODESIGNING_KEY_NAME.to_string())
        .await?;

    let hash = openssl::hash::hash(MessageDigest::sha256(), data)?;
    let digest = hex::encode(hash);
    let signature = instance
        .client
        .sign(
            keys::CODESIGNING_KEY_NAME.to_string(),
            DigestAlgorithm::Sha256,
            digest,
        )
        .await?;

    let pubkey_path = instance.state_dir.path().join("codesigning-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("dgst")
        .arg("-verify")
        .arg(pubkey_path)
        .arg("-signature")
        .arg(sig_path)
        .arg(data_path)
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert_eq!("Verified OK\n", stdout);

    instance.halt().await?;
    Ok(())
}

/// Get an EC signature on pre-hashed data.
#[tokio::test]
#[tracing_test::traced_test]
async fn ec_prehashed_signature() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_ec_key().build().await?;
    let data = "🦡🦡🦡🦡🍄🍄".as_bytes();
    let data_sum = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)?.to_vec();
    let data_hex = hex::encode(&data_sum);

    instance
        .client
        .unlock(
            keys::EC_KEY_NAME.to_string(),
            keys::EC_KEY_PASSWORD.to_string(),
        )
        .await?;
    let key = instance
        .client
        .get_key(keys::EC_KEY_NAME.to_string())
        .await?;
    let signature = instance
        .client
        .sign_all(
            keys::EC_KEY_NAME.to_string(),
            vec![(DigestAlgorithm::Sha256, data_hex)],
        )
        .await?
        .pop()
        .unwrap();

    let pubkey_path = instance.state_dir.path().join("ec-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    // Check the key is the expected format
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("ec")
        .arg("-pubin")
        .arg("-in")
        .arg(&pubkey_path)
        .arg("-text")
        .arg("-noout")
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("NIST CURVE: P-256"));

    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("dgst")
        .arg("-verify")
        .arg(pubkey_path)
        .arg("-signature")
        .arg(sig_path)
        .arg(data_path)
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert_eq!("Verified OK\n", stdout);

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn client_proxy_prehashed_signature() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_ec_key()
        .with_client_proxy()
        .build()
        .await?;
    let mut client_proxy = ProxyClient::new(instance.client_proxy_socket())?;
    let data = "🦡🦡🦡🦡🍄🍄".as_bytes();
    let data_sum = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)?.to_vec();
    let data_hex = hex::encode(&data_sum);
    let key = instance
        .client
        .get_key(keys::EC_KEY_NAME.to_string())
        .await?;

    let signature = tokio::task::spawn_blocking(move || {
        client_proxy.unlock(
            keys::EC_KEY_NAME.to_string(),
            keys::EC_KEY_PASSWORD.to_string(),
        )?;
        let signature = client_proxy.sign(
            keys::EC_KEY_NAME.to_string(),
            DigestAlgorithm::Sha256,
            data_hex,
        )?;
        Ok::<_, anyhow::Error>(signature)
    })
    .await??;

    let pubkey_path = instance.state_dir.path().join("ec-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    // Check the key is the expected format
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("ec")
        .arg("-pubin")
        .arg("-in")
        .arg(&pubkey_path)
        .arg("-text")
        .arg("-noout")
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("NIST CURVE: P-256"));

    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("dgst")
        .arg("-verify")
        .arg(pubkey_path)
        .arg("-signature")
        .arg(sig_path)
        .arg(data_path)
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert_eq!("Verified OK\n", stdout);

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn hsm_ec_prehashed_signature() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_hsm_ec_key().build().await?;
    let data = "🦡🦡🦡🦡🍄🍄".as_bytes();
    let data_sum = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)?.to_vec();
    let data_hex = hex::encode(&data_sum);

    instance
        .client
        .unlock(
            keys::HSM_EC_KEY_NAME.to_string(),
            keys::HSM_ACCESS_PASSWORD.to_string(),
        )
        .await?;
    let key = instance
        .client
        .get_key(keys::HSM_EC_KEY_NAME.to_string())
        .await?;
    let signature = instance
        .client
        .sign_all(
            keys::HSM_EC_KEY_NAME.to_string(),
            vec![(DigestAlgorithm::Sha256, data_hex)],
        )
        .await?
        .pop()
        .unwrap();

    let pubkey_path = instance.state_dir.path().join("ec-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    // Check the key is the expected format
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("ec")
        .arg("-pubin")
        .arg("-in")
        .arg(&pubkey_path)
        .arg("-text")
        .arg("-noout")
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("NIST CURVE: P-256"));

    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("dgst")
        .arg("-verify")
        .arg(pubkey_path)
        .arg("-signature")
        .arg(sig_path)
        .arg(data_path)
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert_eq!("Verified OK\n", stdout);

    instance.halt().await?;
    Ok(())
}

/// Get a signature on pre-hashed data.
#[tokio::test]
#[tracing_test::traced_test]
async fn prehashed_signature() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_codesigning_key()
        .build()
        .await?;
    let data = "🦡🦡🦡🦡🍄🍄".as_bytes();
    let data_sum = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)?.to_vec();
    let data_hex = hex::encode(&data_sum);

    instance
        .client
        .unlock(
            keys::CODESIGNING_KEY_NAME.to_string(),
            keys::CODESIGNING_KEY_PASSWORD.to_string(),
        )
        .await?;
    let key = instance
        .client
        .get_key(keys::CODESIGNING_KEY_NAME.to_string())
        .await?;
    let signature = instance
        .client
        .sign_all(
            keys::CODESIGNING_KEY_NAME.to_string(),
            vec![(DigestAlgorithm::Sha256, data_hex)],
        )
        .await?
        .pop()
        .unwrap();

    let pubkey_path = instance.state_dir.path().join("codesigning-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("dgst")
        .arg("-verify")
        .arg(pubkey_path)
        .arg("-signature")
        .arg(sig_path)
        .arg(data_path)
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert_eq!("Verified OK\n", stdout);

    instance.halt().await?;
    Ok(())
}

/// Get a signature on pre-hashed data.
#[tokio::test]
#[tracing_test::traced_test]
async fn hsm_rsa_prehashed_signature() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_hsm_rsa_key().build().await?;
    let data = "🦡🦡🦡🦡🍄🍄".as_bytes();
    let data_sum = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)?.to_vec();
    let data_hex = hex::encode(&data_sum);

    instance
        .client
        .unlock(
            keys::HSM_RSA_KEY_NAME.to_string(),
            keys::HSM_ACCESS_PASSWORD.to_string(),
        )
        .await?;
    let key = instance
        .client
        .get_key(keys::HSM_RSA_KEY_NAME.to_string())
        .await?;
    let signature = instance
        .client
        .sign_all(
            keys::HSM_RSA_KEY_NAME.to_string(),
            vec![(DigestAlgorithm::Sha256, data_hex)],
        )
        .await?
        .pop()
        .unwrap();

    let pubkey_path = instance.state_dir.path().join("hsm-rsa-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("dgst")
        .arg("-verify")
        .arg(pubkey_path)
        .arg("-signature")
        .arg(sig_path)
        .arg(data_path)
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert_eq!("Verified OK\n", stdout);

    instance.halt().await?;
    Ok(())
}

/// Get a digest signature with an RSA key whose password is bound by a PKCS#11 token.
#[tokio::test]
#[tracing_test::traced_test]
async fn hsm_rsa_prehashed_signature_with_pkcs11_binding() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_hsm_rsa_key()
        .with_pkcs11_binding()
        .build()
        .await?;
    let data = "🦡🦡🦡🦡🍄🍄".as_bytes();

    instance
        .client
        .unlock(
            keys::HSM_RSA_KEY_NAME.to_string(),
            keys::HSM_ACCESS_PASSWORD.to_string(),
        )
        .await?;
    let key = instance
        .client
        .get_key(keys::HSM_RSA_KEY_NAME.to_string())
        .await?;

    let hash = openssl::hash::hash(MessageDigest::sha256(), data)?;
    let digest = hex::encode(hash);

    let signature = instance
        .client
        .sign(
            keys::HSM_RSA_KEY_NAME.to_string(),
            DigestAlgorithm::Sha256,
            digest,
        )
        .await?;

    let pubkey_path = instance.state_dir.path().join("hsm-rsa-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("dgst")
        .arg("-verify")
        .arg(pubkey_path)
        .arg("-signature")
        .arg(sig_path)
        .arg(data_path)
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert_eq!("Verified OK\n", stdout);

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn ed25519_signature() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_ed25519_key().build().await?;
    let data = "🦡🍄🍄🦡🦡🦡".as_bytes();

    instance
        .client
        .unlock(
            keys::ED25519_KEY_NAME.to_string(),
            keys::ED25519_KEY_PASSWORD.to_string(),
        )
        .await?;
    let key = instance
        .client
        .get_key(keys::ED25519_KEY_NAME.to_string())
        .await?;

    let hash = openssl::hash::hash(MessageDigest::sha3_512(), data)?;
    let digest = hex::encode(hash);

    let signature = instance
        .client
        .sign(
            keys::ED25519_KEY_NAME.to_string(),
            DigestAlgorithm::Sha3_512,
            digest,
        )
        .await?;
    assert_eq!(signature.value().len(), 64);

    let cert =
        openssl::x509::X509::from_pem(key.certificates.first().unwrap().certificate.as_bytes())?;
    assert!(cert.public_key()?.is_a(openssl::pkey::KeyType::ED25519));

    let pubkey_path = instance.state_dir.path().join("ed25519-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    // pkeyutl with Ed25519 only supports "pure" signatures
    std::fs::write(&data_path, hash)?;
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("pkeyutl")
        .arg("-verify")
        .arg("-in")
        .arg(data_path)
        .arg("-pubin")
        .arg("-inkey")
        .arg(pubkey_path)
        .arg("-sigfile")
        .arg(sig_path)
        .output()
        .await?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!("Signature Verified Successfully\n", stdout);
    assert_eq!("", stderr);
    assert!(output.status.success());

    instance.halt().await?;

    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn ed448_signature() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_ed448_key().build().await?;
    let data = "🦡🍄🦡🦡🍄🦡".as_bytes();

    instance
        .client
        .unlock(
            keys::ED448_KEY_NAME.to_string(),
            keys::ED448_KEY_PASSWORD.to_string(),
        )
        .await?;
    let key = instance
        .client
        .get_key(keys::ED448_KEY_NAME.to_string())
        .await?;

    let hash = openssl::hash::hash(MessageDigest::sha3_512(), data)?;
    let digest = hex::encode(hash);

    let signature = instance
        .client
        .sign(
            keys::ED448_KEY_NAME.to_string(),
            DigestAlgorithm::Sha3_512,
            digest,
        )
        .await?;
    assert_eq!(signature.value().len(), 114);

    let cert =
        openssl::x509::X509::from_pem(key.certificates.first().unwrap().certificate.as_bytes())?;
    assert!(cert.public_key()?.is_a(openssl::pkey::KeyType::ED448));

    let pubkey_path = instance.state_dir.path().join("ed448-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    // pkeyutl with Ed448 only supports "pure" signatures
    std::fs::write(&data_path, hash)?;
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("pkeyutl")
        .arg("-verify")
        .arg("-in")
        .arg(data_path)
        .arg("-pubin")
        .arg("-inkey")
        .arg(pubkey_path)
        .arg("-sigfile")
        .arg(sig_path)
        .output()
        .await?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!("Signature Verified Successfully\n", stdout);
    assert_eq!("", stderr);
    assert!(output.status.success());

    instance.halt().await?;

    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn mldsa65_signature() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_mldsa65_key().build().await?;
    let data = "🦡🦡🦡🦡🍄🍄".as_bytes();

    instance
        .client
        .unlock(
            keys::MLDSA65_KEY_NAME.to_string(),
            keys::MLDSA65_KEY_PASSWORD.to_string(),
        )
        .await?;
    let key = instance
        .client
        .get_key(keys::MLDSA65_KEY_NAME.to_string())
        .await?;

    let public_key = openssl::pkey::PKey::public_key_from_pem(key.public_key.as_bytes())?;
    let mu_digest = siguldry::calculate_mu(&public_key, data, None)?;
    let digest = hex::encode(mu_digest);

    let signature = instance
        .client
        .sign(
            keys::MLDSA65_KEY_NAME.to_string(),
            DigestAlgorithm::MldsaMu,
            digest,
        )
        .await?;
    assert_eq!(signature.value().len(), 3309);

    let cert =
        openssl::x509::X509::from_pem(key.certificates.first().unwrap().certificate.as_bytes())?;
    assert!(cert.public_key()?.is_a(openssl::pkey::KeyType::ML_DSA_65));

    let pubkey_path = instance.state_dir.path().join("mldsa65-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("pkeyutl")
        .arg("-verify")
        .arg("-rawin")
        .arg("-in")
        .arg(data_path)
        .arg("-pubin")
        .arg("-inkey")
        .arg(pubkey_path)
        .arg("-sigfile")
        .arg(sig_path)
        .output()
        .await?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!("Signature Verified Successfully\n", stdout);
    assert_eq!("", stderr);
    assert!(output.status.success());

    instance.halt().await?;

    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn mldsa87_signature() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_mldsa87_key().build().await?;
    let data = "🍄🦡🍄🦡🦡🦡".as_bytes();

    instance
        .client
        .unlock(
            keys::MLDSA87_KEY_NAME.to_string(),
            keys::MLDSA87_KEY_PASSWORD.to_string(),
        )
        .await?;
    let key = instance
        .client
        .get_key(keys::MLDSA87_KEY_NAME.to_string())
        .await?;

    let public_key = openssl::pkey::PKey::public_key_from_pem(key.public_key.as_bytes())?;
    let mu_digest = siguldry::calculate_mu(&public_key, data, None)?;
    let digest = hex::encode(mu_digest);

    let signature = instance
        .client
        .sign(
            keys::MLDSA87_KEY_NAME.to_string(),
            DigestAlgorithm::MldsaMu,
            digest,
        )
        .await?;
    assert_eq!(signature.value().len(), 4627);

    let cert =
        openssl::x509::X509::from_pem(key.certificates.first().unwrap().certificate.as_bytes())?;
    assert!(cert.public_key()?.is_a(openssl::pkey::KeyType::ML_DSA_87));

    let pubkey_path = instance.state_dir.path().join("mldsa87-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("pkeyutl")
        .arg("-verify")
        .arg("-rawin")
        .arg("-in")
        .arg(data_path)
        .arg("-pubin")
        .arg("-inkey")
        .arg(pubkey_path)
        .arg("-sigfile")
        .arg(sig_path)
        .output()
        .await?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!("Signature Verified Successfully\n", stdout);
    assert_eq!("", stderr);
    assert!(output.status.success());

    instance.halt().await?;

    Ok(())
}

/// Import data from a sigul database, but only import the siguldry-user user and no keys.
///
/// This test requires you to run `cargo xtask generate-sigul-data` and have softhsm2
#[tokio::test]
#[tracing_test::traced_test]
async fn import_sigul_just_a_user() -> anyhow::Result<()> {
    // Skip sigul-user and autosigner, import siguldry-user and no keys
    let import_just_siguldry_user = Some(
        "n\n\
         n\n\
         y\n\
         n\n"
        .to_string(),
    );
    let instance = InstanceBuilder::new()
        .with_sigul_import(import_just_siguldry_user)
        .build()
        .await?;
    let keys = instance.client.list_keys().await?;
    assert_eq!(keys.len(), 0);
    let user = instance.client.who_am_i().await?;
    assert_eq!("siguldry-client", &user);

    instance.halt().await?;
    Ok(())
}

/// Import data from a sigul database and verify certificate names are correct.
///
/// This test requires you to run `cargo xtask generate-sigul-data` and have softhsm2
#[tokio::test]
#[tracing_test::traced_test]
async fn import_sigul_certificate_names_match() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_sigul_import(None)
        .build()
        .await?;

    let ca_key = instance
        .client
        .get_key(keys::SIGUL_CA_KEY_NAME.to_string())
        .await?;
    let ca_cert = ca_key
        .x509_certificates()
        .into_iter()
        .find(|c| c.name == keys::SIGUL_CA_CERT_NAME);
    assert!(ca_cert.is_some());

    let rsa_key = instance
        .client
        .get_key(keys::SIGUL_RSA_KEY_NAME.to_string())
        .await?;
    let rsa_cert = rsa_key
        .x509_certificates()
        .into_iter()
        .find(|c| c.name == keys::SIGUL_RSA_CERT_NAME);
    assert!(rsa_cert.is_some());

    instance.halt().await?;
    Ok(())
}

// Test that a user can be granted access to a key and sign with it.
#[tokio::test]
#[tracing_test::traced_test]
async fn grant_user_key_access() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_codesigning_key()
        .with_additional_user("user-with-access", true)
        .build()
        .await?;
    let data = "🦡🦡🦡🦡🍄🍄".as_bytes();
    let data_sum = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)?.to_vec();
    let data_hex = hex::encode(&data_sum);

    let client = instance.additional_users.get("user-with-access").unwrap();
    client
        .unlock(
            keys::CODESIGNING_KEY_NAME.to_string(),
            keys::CODESIGNING_KEY_PASSWORD.to_string(),
        )
        .await?;
    let key = client
        .get_key(keys::CODESIGNING_KEY_NAME.to_string())
        .await?;
    let signature = client
        .sign_all(
            keys::CODESIGNING_KEY_NAME.to_string(),
            vec![(DigestAlgorithm::Sha256, data_hex)],
        )
        .await?
        .pop()
        .unwrap();

    let pubkey_path = instance.state_dir.path().join("codesigning-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("dgst")
        .arg("-verify")
        .arg(pubkey_path)
        .arg("-signature")
        .arg(sig_path)
        .arg(data_path)
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert_eq!("Verified OK\n", stdout);

    instance.halt().await?;
    Ok(())
}

// Test that a user can be granted access to a key bound with pkcs11 and sign with it.
#[tokio::test]
#[tracing_test::traced_test]
async fn grant_user_pkcs11_bound_key_access() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_pkcs11_binding()
        .with_codesigning_key()
        .with_additional_user("user-with-access", true)
        .build()
        .await?;
    let data = "🦡🦡🦡🦡🍄🍄".as_bytes();
    let data_sum = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)?.to_vec();
    let data_hex = hex::encode(&data_sum);

    let client = instance.additional_users.get("user-with-access").unwrap();
    client
        .unlock(
            keys::CODESIGNING_KEY_NAME.to_string(),
            keys::CODESIGNING_KEY_PASSWORD.to_string(),
        )
        .await?;
    let key = client
        .get_key(keys::CODESIGNING_KEY_NAME.to_string())
        .await?;
    let signature = client
        .sign_all(
            keys::CODESIGNING_KEY_NAME.to_string(),
            vec![(DigestAlgorithm::Sha256, data_hex)],
        )
        .await?
        .pop()
        .unwrap();

    let pubkey_path = instance.state_dir.path().join("codesigning-pubkey.pem");
    std::fs::write(&pubkey_path, &key.public_key)?;
    let sig_path = instance.state_dir.path().join("data.sig");
    std::fs::write(&sig_path, signature.value())?;
    let data_path = instance.state_dir.path().join("data");
    std::fs::write(&data_path, data)?;
    let mut command = tokio::process::Command::new("openssl");
    let output = command
        .arg("dgst")
        .arg("-verify")
        .arg(pubkey_path)
        .arg("-signature")
        .arg(sig_path)
        .arg(data_path)
        .output()
        .await?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert_eq!("Verified OK\n", stdout);

    instance.halt().await?;
    Ok(())
}

// Test that a user without key access can't sign or see keys
#[tokio::test]
#[tracing_test::traced_test]
async fn user_without_access_cannot_sign() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_codesigning_key()
        .with_additional_user("user-without-access", false)
        .build()
        .await?;

    let client = instance
        .additional_users
        .get("user-without-access")
        .unwrap();
    assert!(
        client.list_keys().await?.is_empty(),
        "User shouldn't have access to any keys"
    );
    let result = client
        .unlock(
            keys::CODESIGNING_KEY_NAME.to_string(),
            keys::CODESIGNING_KEY_PASSWORD.to_string(),
        )
        .await;
    assert!(result.is_err());

    instance.halt().await?;
    Ok(())
}
#[tokio::test]
#[tracing_test::traced_test]
async fn unregistered_user_is_rejected() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_unregistered_user("not-registered")
        .build()
        .await?;
    let client = instance.additional_users.get("not-registered").unwrap();

    for _ in 0..2 {
        let result = tokio::time::timeout(Duration::from_secs(10), client.who_am_i()).await?;
        match result {
            Err(ClientError::Server(ServerError::NoSuchUser(name))) => {
                assert_eq!("not-registered", name);
            }
            other => panic!("Expected a NoSuchUser error, got {other:?}"),
        }
    }
    assert!(logs_contain("there is no user with that name"));

    assert_eq!("siguldry-client", instance.client.who_am_i().await?);

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn idle_client_connection_timeout() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_idle_client_timeout(1)
        .build()
        .await?;

    let user = instance.client.who_am_i().await?;
    assert_eq!("siguldry-client", &user);

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(logs_contain(
        "Shutting down client connection that has been idle for"
    ));

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn idle_client_connection_watchdog() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_connection_watchdog_timeout(1)
        .build()
        .await?;

    let user = instance.client.who_am_i().await?;
    assert_eq!("siguldry-client", &user);

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(logs_contain(
        "BUG: Shutting down client connection that hasn't shut down as expected!"
    ));

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn idle_client_connection_timeout_refresh() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new()
        .with_idle_client_timeout(2)
        .build()
        .await?;

    let user = instance.client.who_am_i().await?;
    assert_eq!("siguldry-client", &user);
    for _ in 0..8 {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        instance.client.who_am_i().await?;
    }
    instance.halt().await?;

    assert!(logs_contain("Reset watchdog timeout"));
    assert!(!logs_contain(
        "Shutting down client connection that has been idle for"
    ));

    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn client_shuts_down_idle_connection() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_idle_timeout(1).build().await?;

    let user = instance.client.who_am_i().await?;
    assert_eq!("siguldry-client", &user);

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(logs_contain(
        "Shutting down idle connection to the server to conserve resources"
    ));
    assert!(!logs_contain(
        "Shutting down client connection that has been idle for"
    ));

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn client_restarts_idle_connection() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_idle_timeout(1).build().await?;

    let user = instance.client.who_am_i().await?;
    assert_eq!("siguldry-client", &user);

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(logs_contain(
        "Shutting down idle connection to the server to conserve resources"
    ));

    let user = instance.client.who_am_i().await?;
    assert_eq!("siguldry-client", &user);

    instance.halt().await?;
    Ok(())
}

#[tokio::test]
#[tracing_test::traced_test]
async fn client_keeps_active_connection_open() -> anyhow::Result<()> {
    let instance = InstanceBuilder::new().with_idle_timeout(1).build().await?;

    for _ in 0..12 {
        let user = instance.client.who_am_i().await?;
        assert_eq!("siguldry-client", &user);
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }

    assert!(!logs_contain(
        "Shutting down idle connection to the server to conserve resources"
    ));

    instance.halt().await?;
    Ok(())
}
