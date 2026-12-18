// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.

use anyhow::Context;
use assert_cmd::cargo::cargo_bin;
use siguldry_test::{InstanceBuilder, keys};
use tokio::process::Command;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const RPM_SPEC: &str = r"
Name:           autopen-test
Version:        1
Release:        1
Summary:        Test payload for RPM and IMA signing
License:        MIT
BuildArch:      noarch
Source0:        README.md
Source1:        LICENSE

%description
Two files for testing RPM and IMA signatures.

%install
install -Dpm 0644 %{SOURCE0} %{buildroot}%{_datadir}/%{name}/README.md
install -Dpm 0644 %{SOURCE1} %{buildroot}%{_datadir}/%{name}/LICENSE

%files
%{_datadir}/%{name}/*
";

async fn run(command: &mut Command) -> anyhow::Result<(String, String)> {
    let output = command.output().await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    anyhow::ensure!(
        output.status.success(),
        "{command:?} failed:\n{}\n{}",
        stdout,
        stderr,
    );
    Ok((stdout.to_string(), stderr.to_string()))
}

#[tokio::test]
#[tracing_test::traced_test]
async fn sign_rpm_with_ima() -> anyhow::Result<()> {
    let work = tempfile::tempdir()?;
    let dir = work.path();
    let spec = dir.join("autopen-test.spec");
    tokio::fs::write(&spec, RPM_SPEC).await?;
    run(Command::new("rpmbuild")
        .args(["-bb", "--define", &format!("_topdir {}", dir.display())])
        .args([
            "--define",
            concat!("_sourcedir ", env!("CARGO_MANIFEST_DIR")),
        ])
        .arg(spec))
    .await?;
    let unsigned = tokio::fs::read(dir.join("RPMS/noarch/autopen-test-1-1.noarch.rpm")).await?;
    let size = unsigned.len();
    let checksum = hex::encode(openssl::sha::sha256(&unsigned));
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/autopen-test-1-1.noarch.rpm"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(unsigned))
        .expect(1)
        .mount(&server)
        .await;

    let instance = InstanceBuilder::new()
        .with_pgp_key()
        .auto_unlock_keys()
        .with_client_proxy()
        .build()
        .await?;
    let key = instance.client.get_key(keys::PGP_KEY_NAME.into()).await?;
    let cert = key
        .openpgp_certificates()
        .into_iter()
        .next()
        .context("Missing OpenPGP certificate")?;
    let ima_cert = key
        .x509_certificates()
        .into_iter()
        .next()
        .context("Missing IMA certificate")?;

    let config_path = dir.join("autopen.toml");
    let config = format!(
        r#"
[amqp]
amqp_url = "amqp://example.org"
bindings = []
[amqp.tls]
ca_certificate = "/dev/null"
private_key = "/dev/null"
certificate = "/dev/null"

[siguldry]
client_proxy_socket = "{socket}"

[rpm]
working_directory = "{work}"
signing_tool = "gpg"
with_rpmv4 = true

[koji]
url = "{url}"
instance = "primary"
[koji.auth]
authmethod = "kerberos"
principal = "nobody@EXAMPLE.ORG"

[[koji.tags]]
from = "test-pending"
to = "test-signed"
trusted_taggers = ["bodhi"]
openpgp_keys = [{{ siguldry_key = "{key_name}", siguldry_openpgp_cert = "{pgp_name}" }}]
[koji.tags.file_signing_key]
siguldry_key = "{key_name}"
siguldry_x509_cert = "{ima_name}"

[koji.stub]
output_dir = "{work}"
[koji.stub.build]
id = 1
tag_history = [{{ create_event = 1, creator_name = "bodhi", tag_name = "test-pending" }}]
[[koji.stub.build.rpms]]
id = 42
draft = false
name = "autopen-test"
version = "1"
release = "1"
arch = "noarch"
size = {size}
url = "{url}/autopen-test-1-1.noarch.rpm"
sha256sum = "{checksum}"
existing_sigkeys = []
"#,
        socket = instance.client_proxy_socket().display(),
        work = dir.display(),
        url = server.uri(),
        key_name = key.name,
        pgp_name = cert.name,
        ima_name = ima_cert.name,
    );
    tokio::fs::write(&config_path, config).await?;
    let message_path = dir.join("message.json");
    let message = serde_json::json!({
        "topic": "org.fedoraproject.prod.buildsys.tag",
        "body": {
            "build_id": 1, "name": "autopen-test", "version": "1", "release": "1",
            "instance": "primary", "tag_id": 2, "tag": "test-pending",
            "user": "bodhi", "owner": "jcline"
        }
    });
    tokio::fs::write(&message_path, serde_json::to_vec(&message)?).await?;
    run(Command::new(cargo_bin!())
        .env_clear()
        .arg("--config")
        .arg(&config_path)
        .arg("process")
        .arg(&message_path))
    .await?;

    let rpm = dir.join("42.rpm");

    // It fails for the default keychain
    let results = run(Command::new("rpmkeys")
        .args(["--define", "_pkgverify_level all", "--checksig"])
        .arg(&rpm))
    .await;
    assert!(results.is_err(), "{results:?}");

    let cert_path = dir.join("test.pgp");
    tokio::fs::write(&cert_path, cert.certificate).await?;
    let db = dir.join("rpmdb");
    run(Command::new("rpmkeys")
        .arg("--dbpath")
        .arg(&db)
        .arg("--import")
        .arg(&cert_path))
    .await?;
    run(Command::new("rpmkeys")
        .arg("--dbpath")
        .arg(&db)
        .args([
            "--define",
            "_pkgverify_level all",
            "--checksig",
            "--verbose",
        ])
        .arg(&rpm))
    .await?;

    // Check the IMA signatures are valid
    let ima_cert = openssl::x509::X509::from_pem(ima_cert.certificate.as_bytes())?;
    let ima_cert_path = dir.join("ima.der");
    tokio::fs::write(&ima_cert_path, ima_cert.to_der()?).await?;
    let (signatures, _) = run(Command::new("rpm")
        .arg("--dbpath")
        .arg(&db)
        .args(["-qp", "--qf", "[%{BASENAMES} %{FILESIGNATURES}\\n]"])
        .arg(&rpm))
    .await?;
    assert_eq!(signatures.lines().count(), 2);
    for line in signatures.lines() {
        let (filename, signature) = line.split_once(" ").unwrap();
        assert!(["README.md", "LICENSE"].contains(&filename), "{filename}");
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(filename);
        let file = dir.join(filename);
        tokio::fs::copy(source, &file).await?;
        tokio::fs::write(dir.join(format!("{filename}.sig")), hex::decode(signature)?).await?;
        let (stdout, stderr) = run(Command::new("evmctl")
            .args(["ima_verify", "--sigfile", "--key"])
            .arg(&ima_cert_path)
            .arg(&file))
        .await?;

        assert!(
            stderr.contains(format!("{filename}: verification is OK").as_str()),
            "stdout: {stdout}\n\nstderr: {stderr}\n"
        );
    }

    instance.halt().await
}

#[tokio::test]
#[tracing_test::traced_test]
async fn sign_rpm_no_ima() -> anyhow::Result<()> {
    let work = tempfile::tempdir()?;
    let dir = work.path();
    let spec = dir.join("autopen-test.spec");
    tokio::fs::write(&spec, RPM_SPEC).await?;
    run(Command::new("rpmbuild")
        .args(["-bb", "--define", &format!("_topdir {}", dir.display())])
        .args([
            "--define",
            concat!("_sourcedir ", env!("CARGO_MANIFEST_DIR")),
        ])
        .arg(spec))
    .await?;
    let unsigned = tokio::fs::read(dir.join("RPMS/noarch/autopen-test-1-1.noarch.rpm")).await?;
    let size = unsigned.len();
    let checksum = hex::encode(openssl::sha::sha256(&unsigned));
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/autopen-test-1-1.noarch.rpm"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(unsigned))
        .expect(1)
        .mount(&server)
        .await;

    let instance = InstanceBuilder::new()
        .with_pgp_key()
        .auto_unlock_keys()
        .with_client_proxy()
        .build()
        .await?;
    let key = instance.client.get_key(keys::PGP_KEY_NAME.into()).await?;
    let cert = key
        .openpgp_certificates()
        .into_iter()
        .next()
        .context("Missing OpenPGP certificate")?;

    let config_path = dir.join("autopen.toml");
    let config = format!(
        r#"
[amqp]
amqp_url = "amqp://example.org"
bindings = []
[amqp.tls]
ca_certificate = "/dev/null"
private_key = "/dev/null"
certificate = "/dev/null"

[siguldry]
client_proxy_socket = "{socket}"

[rpm]
working_directory = "{work}"
signing_tool = "gpg"
with_rpmv4 = true

[koji]
url = "{url}"
instance = "primary"
[koji.auth]
authmethod = "kerberos"
principal = "nobody@EXAMPLE.ORG"

[[koji.tags]]
from = "test-pending"
to = "test-signed"
trusted_taggers = ["bodhi"]
openpgp_keys = [{{ siguldry_key = "{key_name}", siguldry_openpgp_cert = "{pgp_name}" }}]

[koji.stub]
output_dir = "{work}"
[koji.stub.build]
id = 1
tag_history = [{{ create_event = 1, creator_name = "bodhi", tag_name = "test-pending" }}]
[[koji.stub.build.rpms]]
id = 42
draft = false
name = "autopen-test"
version = "1"
release = "1"
arch = "noarch"
size = {size}
url = "{url}/autopen-test-1-1.noarch.rpm"
sha256sum = "{checksum}"
existing_sigkeys = []
"#,
        socket = instance.client_proxy_socket().display(),
        work = dir.display(),
        url = server.uri(),
        key_name = key.name,
        pgp_name = cert.name,
    );
    tokio::fs::write(&config_path, config).await?;
    let message_path = dir.join("message.json");
    let message = serde_json::json!({
        "topic": "org.fedoraproject.prod.buildsys.tag",
        "body": {
            "build_id": 1, "name": "autopen-test", "version": "1", "release": "1",
            "instance": "primary", "tag_id": 2, "tag": "test-pending",
            "user": "bodhi", "owner": "jcline"
        }
    });
    tokio::fs::write(&message_path, serde_json::to_vec(&message)?).await?;
    run(Command::new(cargo_bin!())
        .env_clear()
        .arg("--config")
        .arg(&config_path)
        .arg("process")
        .arg(&message_path))
    .await?;

    let rpm = dir.join("42.rpm");

    // It fails for the default keychain
    let results = run(Command::new("rpmkeys")
        .args(["--define", "_pkgverify_level all", "--checksig"])
        .arg(&rpm))
    .await;
    assert!(results.is_err(), "{results:?}");

    let cert_path = dir.join("test.pgp");
    tokio::fs::write(&cert_path, cert.certificate).await?;
    let db = dir.join("rpmdb");
    run(Command::new("rpmkeys")
        .arg("--dbpath")
        .arg(&db)
        .arg("--import")
        .arg(&cert_path))
    .await?;
    run(Command::new("rpmkeys")
        .arg("--dbpath")
        .arg(&db)
        .args([
            "--define",
            "_pkgverify_level all",
            "--checksig",
            "--verbose",
        ])
        .arg(&rpm))
    .await?;

    let (signatures, _) = run(Command::new("rpm")
        .arg("--dbpath")
        .arg(&db)
        .args(["-qp", "--qf", "[%{BASENAMES} %{FILESIGNATURES}\\n]"])
        .arg(&rpm))
    .await?;
    assert_eq!(signatures.lines().count(), 2);
    for line in signatures.lines() {
        let (_filename, signature) = line.split_once(" ").unwrap();
        assert_eq!(signature, "(none)", "{signatures}");
    }

    instance.halt().await
}

#[tokio::test]
#[tracing_test::traced_test]
#[ignore = "Requires PKCS#11 signing in Sequoia"]
async fn sign_rpm_dual_sign_rsa4k_and_mldsa87_ed448() -> anyhow::Result<()> {
    use siguldry::protocol::KeyAlgorithm;

    let work = tempfile::tempdir()?;
    let dir = work.path();
    let spec = dir.join("autopen-test.spec");
    tokio::fs::write(&spec, RPM_SPEC).await?;
    run(Command::new("rpmbuild")
        .args(["-bb", "--define", &format!("_topdir {}", dir.display())])
        .args([
            "--define",
            concat!("_sourcedir ", env!("CARGO_MANIFEST_DIR")),
        ])
        .arg(spec))
    .await?;
    let unsigned = tokio::fs::read(dir.join("RPMS/noarch/autopen-test-1-1.noarch.rpm")).await?;
    let size = unsigned.len();
    let checksum = hex::encode(openssl::sha::sha256(&unsigned));
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/autopen-test-1-1.noarch.rpm"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(unsigned))
        .mount(&server)
        .await;

    let instance = InstanceBuilder::new()
        .with_pgp_key()
        .with_pgp_mldsa87_hybrid_key()
        .with_ec_key()
        .auto_unlock_keys()
        .with_client_proxy()
        .build()
        .await?;
    let rsa = instance.client.get_key(keys::PGP_KEY_NAME.into()).await?;
    assert_eq!(rsa.key_algorithm, KeyAlgorithm::Rsa4K);
    let rsa_cert = rsa
        .openpgp_certificates()
        .into_iter()
        .next()
        .context("Missing RSA-4096 OpenPGP certificate")?;
    let hybrid = instance
        .client
        .get_key(keys::PGP_MLDSA87_HYBRID_KEY_NAME.into())
        .await?;
    assert_eq!(hybrid.key_algorithm, KeyAlgorithm::Mldsa87);
    assert_eq!(
        hybrid.hybrid_key_name.as_deref(),
        Some(keys::PGP_ED448_HYBRID_KEY_NAME)
    );
    let hybrid_cert = hybrid
        .openpgp_certificates()
        .into_iter()
        .next()
        .context("Missing ML-DSA-87+Ed448 OpenPGP certificate")?;
    let ima = instance.client.get_key(keys::EC_KEY_NAME.into()).await?;
    let ima_cert = ima
        .x509_certificates()
        .into_iter()
        .next()
        .context("Missing IMA certificate")?;

    let config_path = dir.join("autopen.toml");
    let config = format!(
        r#"
[amqp]
amqp_url = "amqp://example.org"
bindings = []
[amqp.tls]
ca_certificate = "/dev/null"
private_key = "/dev/null"
certificate = "/dev/null"

[siguldry]
client_proxy_socket = "{socket}"

[rpm]
working_directory = "{work}"
signing_tool = "sq"
with_rpmv4 = true

[koji]
url = "{url}"
instance = "primary"
[koji.auth]
authmethod = "kerberos"
principal = "nobody@EXAMPLE.ORG"

[[koji.tags]]
from = "test-pending"
to = "test-signed"
trusted_taggers = ["bodhi"]
openpgp_keys = [
    {{ siguldry_key = "{rsa_key}", siguldry_openpgp_cert = "{rsa_name}" }},
    {{ siguldry_key = "{hybrid_key}", siguldry_openpgp_cert = "{hybrid_name}" }},
]
[koji.tags.file_signing_key]
siguldry_key = "{ima_key}"
siguldry_x509_cert = "{ima_name}"

[koji.stub]
output_dir = "{work}"
[koji.stub.build]
id = 1
tag_history = [{{ create_event = 1, creator_name = "bodhi", tag_name = "test-pending" }}]
[[koji.stub.build.rpms]]
id = 42
draft = false
name = "autopen-test"
version = "1"
release = "1"
arch = "noarch"
size = {size}
url = "{url}/autopen-test-1-1.noarch.rpm"
sha256sum = "{checksum}"
existing_sigkeys = []
"#,
        socket = instance.client_proxy_socket().display(),
        work = dir.display(),
        url = server.uri(),
        rsa_key = rsa.name,
        rsa_name = rsa_cert.name,
        hybrid_key = hybrid.name,
        hybrid_name = hybrid_cert.name,
        ima_key = ima.name,
        ima_name = ima_cert.name,
    );
    tokio::fs::write(&config_path, config).await?;
    let message_path = dir.join("message.json");
    let message = serde_json::json!({
        "topic": "org.fedoraproject.prod.buildsys.tag",
        "body": {
            "build_id": 1, "name": "autopen-test", "version": "1", "release": "1",
            "instance": "primary", "tag_id": 2, "tag": "test-pending",
            "user": "bodhi", "owner": "jcline"
        }
    });
    tokio::fs::write(&message_path, serde_json::to_vec(&message)?).await?;
    run(Command::new(cargo_bin!())
        .env_clear()
        .arg("--config")
        .arg(&config_path)
        .arg("process")
        .arg(&message_path))
    .await?;

    let rpm = dir.join("42.rpm");

    // It fails for the default keychain
    let results = run(Command::new("rpmkeys")
        .args(["--define", "_pkgverify_level all", "--checksig"])
        .arg(&rpm))
    .await;
    assert!(results.is_err(), "{results:?}");

    let db = dir.join("rpmdb");
    for cert in [&rsa_cert, &hybrid_cert] {
        let cert_path = dir.join(format!("{}.pgp", cert.fingerprint));
        tokio::fs::write(&cert_path, &cert.certificate).await?;
        run(Command::new("rpmkeys")
            .arg("--dbpath")
            .arg(&db)
            .arg("--import")
            .arg(&cert_path))
        .await?;
    }
    let (verified, _) = run(Command::new("rpmkeys")
        .arg("--dbpath")
        .arg(&db)
        .args([
            "--define",
            "_pkgverify_level all",
            "--checksig",
            "--verbose",
        ])
        .arg(&rpm))
    .await?;
    for cert in [&rsa_cert, &hybrid_cert] {
        let fingerprint = cert.fingerprint.to_lowercase();
        assert!(
            verified
                .lines()
                .any(|line| line.contains(&fingerprint) && line.ends_with("OK")),
            "Missing verified signature for {fingerprint}: {verified}"
        );
    }

    // Check the IMA signatures are valid
    let ima_cert = openssl::x509::X509::from_pem(ima_cert.certificate.as_bytes())?;
    let ima_cert_path = dir.join("ima.der");
    tokio::fs::write(&ima_cert_path, ima_cert.to_der()?).await?;
    let (signatures, _) = run(Command::new("rpm")
        .arg("--dbpath")
        .arg(&db)
        .args(["-qp", "--qf", "[%{BASENAMES} %{FILESIGNATURES}\\n]"])
        .arg(&rpm))
    .await?;
    assert_eq!(signatures.lines().count(), 2);
    for line in signatures.lines() {
        let (filename, signature) = line.split_once(' ').unwrap();
        assert!(["README.md", "LICENSE"].contains(&filename), "{filename}");
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(filename);
        let file = dir.join(filename);
        tokio::fs::copy(source, &file).await?;
        tokio::fs::write(dir.join(format!("{filename}.sig")), hex::decode(signature)?).await?;
        let (stdout, stderr) = run(Command::new("evmctl")
            .args(["ima_verify", "--sigfile", "--key"])
            .arg(&ima_cert_path)
            .arg(&file))
        .await?;

        assert!(
            stderr.contains(format!("{filename}: verification is OK").as_str()),
            "stdout: {stdout}\n\nstderr: {stderr}\n"
        );
    }

    instance.halt().await
}
