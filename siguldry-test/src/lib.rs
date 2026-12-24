// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.

//! Utilities for testing Siguldry components, useful across end-to-end tests, benchmarks, and the
//! PKCS #11 module.

use std::{
    collections::HashMap,
    io::Write,
    net::SocketAddr,
    num::{NonZeroU16, NonZeroU64},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    process::Stdio,
    str::FromStr,
};

use anyhow::{Context, bail};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    mechanism::Mechanism,
    object::Attribute,
    session::UserType,
    slot::Slot,
    types::AuthPin,
};
use sequoia_openpgp::crypto::Password;
use siguldry::{
    bridge, client,
    config::Credentials,
    protocol::KeyAlgorithm,
    server::{self, Pkcs11Binding},
};
use tokio::{net::UnixListener, process::Command, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

#[derive(Clone)]
pub struct Creds {
    pub server: Credentials,
    pub bridge: Credentials,
    pub client: Credentials,
    pub additional_creds: HashMap<String, Credentials>,
}

// Generate a set of credentials in the given directory.
pub async fn create_credentials(
    dir: &Path,
    bridge_hostname: &str,
    server_hostname: &str,
    client_names: &[&str],
) -> anyhow::Result<Creds> {
    let mut command = Command::new("bash");
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../devel/siguldry_auth_keys.sh");
    let output = command
        .current_dir(dir)
        .arg(script.as_path())
        .args([server_hostname, bridge_hostname])
        .args(client_names)
        .output()
        .await?;
    if !output.status.success() {
        bail!("Failed to generate auth keys");
    }

    let client_name = client_names.first().unwrap();
    let creds_directory = dir.join("creds/");
    let mut additional_creds = HashMap::new();
    for client_name in client_names.iter().skip(1) {
        additional_creds.insert(
            client_name.to_string(),
            Credentials {
                private_key: creds_directory
                    .join(format!("siguldry.{client_name}.private_key.pem")),
                certificate: creds_directory
                    .join(format!("siguldry.{client_name}.certificate.pem")),
                ca_certificate: creds_directory.join("siguldry.ca_certificate.pem"),
            },
        );
    }
    Ok(Creds {
        server: Credentials {
            private_key: creds_directory.join("siguldry.server.private_key.pem"),
            certificate: creds_directory.join("siguldry.server.certificate.pem"),
            ca_certificate: creds_directory.join("siguldry.ca_certificate.pem"),
        },
        bridge: Credentials {
            private_key: creds_directory.join("siguldry.bridge.private_key.pem"),
            certificate: creds_directory.join("siguldry.bridge.certificate.pem"),
            ca_certificate: creds_directory.join("siguldry.ca_certificate.pem"),
        },
        client: Credentials {
            private_key: creds_directory.join(format!("siguldry.{client_name}.private_key.pem")),
            certificate: creds_directory.join(format!("siguldry.{client_name}.certificate.pem")),
            ca_certificate: creds_directory.join("siguldry.ca_certificate.pem"),
        },
        additional_creds,
    })
}

// Dropping TempDir cleans up the directory, but it needs to live to the end of the test.
#[allow(dead_code)]
pub struct Instance {
    pub server: server::service::Listener,
    pub server_config: server::Config,
    pub bridge: bridge::Listener,
    pub client: client::Client,
    pub creds: Creds,
    pub state_dir: tempfile::TempDir,
    pub signer_helper: (CancellationToken, JoinHandle<anyhow::Result<()>>),
    client_proxy: Option<(CancellationToken, JoinHandle<anyhow::Result<()>>)>,
    pub additional_users: HashMap<String, client::Client>,
}

impl Instance {
    pub async fn halt(self) -> anyhow::Result<()> {
        drop(self.client);
        drop(self.additional_users);
        if let Some((halt_token, client_proxy)) = self.client_proxy {
            halt_token.cancel();
            client_proxy.await??;
        }

        let (halt_token, signer_helper) = self.signer_helper;
        halt_token.cancel();
        signer_helper.await??;

        self.server.halt().await?;
        self.bridge.halt().await?;
        Ok(())
    }

    pub fn client_proxy_socket(&self) -> PathBuf {
        self.state_dir.path().join("client-proxy.socket")
    }
}

pub mod keys {
    pub const PGP_KEY_NAME: &str = "test-gpg-key";
    pub const PGP_KEY_PASSWORD: &str = "🪿🪿🪿";
    pub const PGP_KEY_EMAIL: &str = "Test Signing <sign@example.com>";

    pub const PGP_EC_KEY_NAME: &str = "test-gpg-ec-key";
    pub const PGP_EC_KEY_PASSWORD: &str = "🐉🐉🐉🐉🐉";
    pub const PGP_EC_KEY_EMAIL: &str = "Test Signing <sign@example.com>";

    // Keys created with --openpgp-hybrid-pair and the first algorithm specified is mldsa65
    pub const PGP_MLDSA65_HYBRID_KEY_NAME: &str = "test-pgp-mldsa65";
    pub const PGP_ED25519_HYBRID_KEY_NAME: &str = "test-pgp-mldsa65-ed25519";
    pub const PGP_MLDSA65_ED25519_KEY_PASSWORD: &str = "🍩🍩🍩🍩🍩🍩";
    pub const PGP_MLDSA65_ED25519_KEY_EMAIL: &str = "hybrid key <mldsa65+ed25519@example.com>";

    // Keys created with --openpgp-hybrid-pair and the first algorithm specified is mldsa87
    pub const PGP_MLDSA87_HYBRID_KEY_NAME: &str = "test-pgp-mldsa87";
    pub const PGP_ED448_HYBRID_KEY_NAME: &str = "test-pgp-mldsa87-ed448";
    pub const PGP_MLDSA87_ED448_KEY_PASSWORD: &str = "🍙🍙🍙🍙";
    pub const PGP_MLDSA87_ED448_KEY_EMAIL: &str = "hybrid key <mldsa87+ed448@example.com>";

    pub const CA_CERT_NAME: &str = "test-ca-cert";
    pub const CA_KEY_NAME: &str = "test-ca-key";
    pub const CA_KEY_PASSWORD: &str = "🦀🦀🦀🦀";

    pub const CODESIGNING_KEY_NAME: &str = "test-codesigning-key";
    pub const CODESIGNING_KEY_PASSWORD: &str = "🪶🪶🪶🪶";

    pub const EC_KEY_NAME: &str = "test-ec-key";
    pub const EC_KEY_PASSWORD: &str = "🌙🌙🌙🌙";

    pub const ED25519_KEY_NAME: &str = "test-ed25519-key";
    pub const ED25519_CERT_NAME: &str = "test-ed25519-cert";
    pub const ED25519_KEY_PASSWORD: &str = "🪱🪱🪱🪱🪱🪱🪱";

    pub const ED448_KEY_NAME: &str = "test-ed448-key";
    pub const ED448_CERT_NAME: &str = "test-ed448-cert";
    pub const ED448_KEY_PASSWORD: &str = "🍝🍝🍝🍝🍝🍝";

    pub const MLDSA65_KEY_NAME: &str = "test-mldsa65-key";
    pub const MLDSA65_CERT_NAME: &str = "test-mldsa65-cert";
    pub const MLDSA65_KEY_PASSWORD: &str = "🤺🤺🤺🤺🤺🤺";

    pub const MLDSA87_KEY_NAME: &str = "test-mldsa87-key";
    pub const MLDSA87_CERT_NAME: &str = "test-mldsa87-cert";
    pub const MLDSA87_KEY_PASSWORD: &str = "🪜🪜🪜🪜🪜🪜🪜🪜";

    pub const HSM_PIN: &str = "very-secret-pin";
    pub const HSM_ACCESS_PASSWORD: &str = "🦆🦆🦆🦆🪿";

    pub const HSM_EC_KEY_NAME: &str = "test-hsm-ec-key";
    pub const HSM_RSA_KEY_NAME: &str = "test-hsm-rsa-key";
    pub const HSM_MLDSA_65_KEY_NAME: &str = "test-hsm-ml-dsa-65-key";
    pub const HSM_MLDSA_87_KEY_NAME: &str = "test-hsm-ml-dsa-87-key";

    /// ID used for the PKCS#11 binding key
    pub const HSM_BINDING_KEY_ID: u8 = 99;

    /// OpenPGP key imported from sigul
    pub const SIGUL_GPG_KEY_NAME: &str = "test-sigul-gpg-key";
    pub const SIGUL_GPG_KEY_PASSWORD: &str = "siguldry-gpg-key-passphrase";

    /// CA key imported from sigul
    pub const SIGUL_CA_KEY_NAME: &str = "test-sigul-ca-key";
    pub const SIGUL_CA_CERT_NAME: &str = "root";

    /// RSA key imported from sigul
    pub const SIGUL_RSA_KEY_NAME: &str = "test-sigul-rsa-key";
    pub const SIGUL_RSA_CERT_NAME: &str = "codesigning";

    /// SoftHSM token PIN for the binding key used with sigul keys.
    pub const SIGUL_SOFTHSM_PIN: &str = "abc123def";
}

/// Builder for creating test instances with specific key configurations.
#[derive(Default)]
pub struct InstanceBuilder {
    creds: Option<Creds>,
    // If true, any keys added will be configured to unlock automatically with the client
    auto_unlock_keys: bool,
    // If enabled, the pgp keys will use v6 keys.
    with_pgp_rfc9580_keys: bool,
    with_pgp_key: bool,
    with_pgp_ec_key: bool,
    with_pgp_mldsa65_hybrid: bool,
    with_pgp_mldsa87_hybrid: bool,
    with_ca_key: bool,
    with_codesigning_key: bool,
    with_ec_key: bool,
    with_ed25519_key: bool,
    with_ed448_key: bool,
    with_mldsa65_key: bool,
    with_mldsa87_key: bool,
    with_hsm_ec_key: bool,
    with_hsm_rsa_key: bool,
    with_hsm_mldsa_keys: bool,
    with_hsm: bool,
    with_pkcs11_binding: bool,
    with_client_proxy: bool,
    with_sigul_import: Option<String>,
    additional_users: Vec<(String, bool)>,
    unregistered_users: Vec<String>,
    /// Time before the server shuts down an idle client connection
    idle_client_timeout: Option<NonZeroU64>,
    connection_watchdog_timeout: Option<NonZeroU64>,
    /// Time before a client shuts down its connection
    idle_timeout: Option<NonZeroU64>,
}

impl InstanceBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_additional_user(mut self, username: &str, grant_keys: bool) -> Self {
        self.additional_users.push((username.into(), grant_keys));
        self
    }

    /// Add a user with valid credentials, but don't register it with the server
    pub fn with_unregistered_user(mut self, username: &str) -> Self {
        self.unregistered_users.push(username.into());
        self
    }

    /// Use pre-generated credentials instead of creating new ones.
    pub fn with_creds(mut self, creds: Creds) -> Self {
        self.creds = Some(creds);
        self
    }

    /// Unlock any keys automatically in the client.
    pub fn auto_unlock_keys(mut self) -> Self {
        self.auto_unlock_keys = true;
        self
    }

    pub fn use_rfc9580_for_pgp(mut self) -> Self {
        self.with_pgp_rfc9580_keys = true;
        self
    }

    pub fn with_pgp_key(mut self) -> Self {
        self.with_pgp_key = true;
        self
    }

    pub fn with_pgp_ec_key(mut self) -> Self {
        self.with_pgp_ec_key = true;
        self
    }

    pub fn with_pgp_mldsa87_hybrid_key(mut self) -> Self {
        self.with_pgp_mldsa87_hybrid = true;
        self
    }

    pub fn with_pgp_mldsa65_hybrid_key(mut self) -> Self {
        self.with_pgp_mldsa65_hybrid = true;
        self
    }

    pub fn with_codesigning_key(mut self) -> Self {
        self.with_ca_key = true;
        self.with_codesigning_key = true;
        self
    }

    pub fn with_ec_key(mut self) -> Self {
        self.with_ca_key = true;
        self.with_ec_key = true;
        self
    }

    pub fn with_ed25519_key(mut self) -> Self {
        self.with_ca_key = true;
        self.with_ed25519_key = true;
        self
    }

    pub fn with_ed448_key(mut self) -> Self {
        self.with_ca_key = true;
        self.with_ed448_key = true;
        self
    }

    pub fn with_mldsa65_key(mut self) -> Self {
        self.with_ca_key = true;
        self.with_mldsa65_key = true;
        self
    }

    pub fn with_mldsa87_key(mut self) -> Self {
        self.with_ca_key = true;
        self.with_mldsa87_key = true;
        self
    }

    pub fn with_hsm_ec_key(mut self) -> Self {
        self.with_hsm = true;
        self.with_ca_key = true;
        self.with_hsm_ec_key = true;
        self
    }

    pub fn with_hsm_rsa_key(mut self) -> Self {
        self.with_hsm = true;
        self.with_ca_key = true;
        self.with_hsm_rsa_key = true;
        self
    }

    pub fn with_hsm_ml_dsa_keys(mut self) -> Self {
        self.with_hsm = true;
        self.with_ca_key = true;
        self.with_hsm_mldsa_keys = true;
        self
    }

    /// Configure the server to use a PKCS#11 binding key for key password encryption.
    pub fn with_pkcs11_binding(mut self) -> Self {
        self.with_hsm = true;
        self.with_pkcs11_binding = true;
        self
    }

    /// Create a Unix socket to proxy client requests (useful for PKCS #11 testing).
    pub fn with_client_proxy(mut self) -> Self {
        self.with_client_proxy = true;
        self
    }

    /// Set the time, in seconds, a client can be idle before the server shuts down the connection.
    pub fn with_idle_client_timeout(mut self, seconds: u64) -> Self {
        self.idle_client_timeout = Some(NonZeroU64::new(seconds).expect("Use a non-zero value"));
        self
    }

    pub fn with_connection_watchdog_timeout(mut self, seconds: u64) -> Self {
        self.connection_watchdog_timeout =
            Some(NonZeroU64::new(seconds).expect("Use a non-zero value"));
        self
    }

    /// Set the time, in seconds, the client will leave an idle connection to the server open.
    ///
    /// Not to be confused with `with_idle_client_timeout`. Names are hard, sorry.
    pub fn with_idle_timeout(mut self, seconds: u64) -> Self {
        self.idle_timeout = Some(NonZeroU64::new(seconds).expect("Use a non-zero value"));
        self
    }

    /// Import keys from a pre-existing sigul database instead of creating new ones.
    ///
    /// Tests that use this rely on `cargo xtask generate-sigul-data` to be run.
    ///
    /// If None is provided for answers, the complete database will be imported.
    /// Otherwise, provide a string that selectively imports things based on what
    /// generate-sigul-data outputs (yes this is horrible, I know, I'm sorry).
    pub fn with_sigul_import(mut self, answers: Option<String>) -> Self {
        self.with_sigul_import = if answers.is_some() {
            answers
        } else {
            let sigul_data_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join("devel/sigul-data");
            let import_answers_path = sigul_data_dir.join("import-dialog-answers");
            let answers = std::fs::read_to_string(&import_answers_path)
                .expect("Run 'cargo xtask generate-sigul-data' to populate sigul test data");
            Some(answers)
        };
        self
    }

    pub fn with_all_keys(mut self) -> Self {
        self.with_pgp_key = true;
        self.with_ca_key = true;
        self.with_codesigning_key = true;
        self.with_ec_key = true;
        self.with_hsm_rsa_key = true;
        self.with_hsm_ec_key = true;
        self.with_ed25519_key = true;
        self.with_ed448_key = true;
        self.with_mldsa65_key = true;
        self.with_mldsa87_key = true;
        self.with_pgp_mldsa65_hybrid = true;
        self.with_pgp_mldsa87_hybrid = true;
        self
    }

    pub async fn setup_hsm(tempdir: &Path) -> anyhow::Result<(Pkcs11, Slot, AuthPin)> {
        let hsm_config_path = tempdir.join("kryoptic.toml");
        let hsm_db_path = tempdir.join("kryoptic.sql");
        std::fs::write(
            &hsm_config_path,
            format!(
                "[[slots]]\nslot = 1\ndbtype = \"sqlite\"\ndbargs = \"{}\"",
                hsm_db_path.display()
            ),
        )?;
        // SAFETY:
        // These tests are required to run with nextest, which starts a new process for each test.
        // Using set_var is only safe if no other code is interacting with the environment variables,
        // which should be true under nextest. Refer to
        // https://nexte.st/docs/configuration/env-vars/#altering-the-environment-within-tests to ensure
        // this remains the case with current versions of Rust.
        unsafe {
            std::env::set_var("KRYOPTIC_CONF", &hsm_config_path);
        };

        let pkcs11 = Pkcs11::new("/usr/lib64/pkcs11/libkryoptic_pkcs11.so")
            .context("Install the kryoptic PKCS#11 module")?;
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .context("Failed to initialized kryoptic PKCS#11 module")?;
        let slot = pkcs11
            .get_slots_with_token()?
            .pop()
            .expect("no slot available");
        let so_pin = AuthPin::new("12345678".into());
        let user_pin = AuthPin::new(keys::HSM_PIN.into());
        pkcs11
            .init_token(slot, &so_pin, "siguldry-test-token")
            .context("Failed to initialize token")?;
        pkcs11
            .open_rw_session(slot)
            .and_then(|session| {
                session.login(UserType::So, Some(&so_pin))?;
                session.init_pin(&user_pin)?;
                Ok(())
            })
            .context("Failed to initialize user pin")?;

        Ok((pkcs11, slot, user_pin))
    }

    pub async fn build(self) -> anyhow::Result<Instance> {
        // TODO come up with a better way to handle this; perhaps don't use the binaries at all?
        let server_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("target/debug/siguldry-server");
        // Unlike the server, which involves no DNS resolution from the client, the
        // bridge hostname needs to resolve and match the certificate it presents.
        let bridge_hostname = "localhost";
        let server_hostname = "siguldry-server";
        let client_name = "siguldry-client";
        let tempdir = tempfile::TempDir::new()?;
        let pkcs11 = if self.with_hsm {
            Some(Self::setup_hsm(tempdir.path()).await?)
        } else {
            None
        };
        let pkcs11_bindings = if self.with_pkcs11_binding {
            let (pkcs11, slot, user_pin) = pkcs11
                .as_ref()
                .expect("HSM must be set up for PKCS#11 binding");
            let binding = Self::create_binding_key(pkcs11, *slot, user_pin, tempdir.path()).await?;
            vec![binding]
        } else {
            vec![]
        };
        let mut client_names = vec![client_name];
        for (name, _) in self.additional_users.iter() {
            client_names.push(name);
        }
        client_names.extend(self.unregistered_users.iter().map(String::as_str));

        let creds = if let Some(creds) = &self.creds {
            creds.clone()
        } else {
            create_credentials(
                tempdir.path(),
                bridge_hostname,
                server_hostname,
                &client_names,
            )
            .await?
        };

        let bridge_config = bridge::Config {
            server_listening_address: SocketAddr::from_str("127.0.0.1:0").unwrap(),
            client_listening_address: SocketAddr::from_str("127.0.0.1:0").unwrap(),
            credentials: creds.bridge.clone(),
        };
        let bridge_config_file = tempdir.path().join("bridge.toml");
        std::fs::write(&bridge_config_file, toml::to_string_pretty(&bridge_config)?)?;
        let bridge = bridge::listen(bridge_config)
            .instrument(tracing::info_span!("bridge"))
            .await?;

        let server_config = server::Config {
            state_directory: tempdir.path().into(),
            bridge_hostname: bridge_hostname.to_string(),
            bridge_port: bridge.server_port(),
            credentials: creds.server.clone(),
            signer_socket_path: tempdir.path().join("signer-helper.socket"),
            user_password_length: NonZeroU16::new(keys::PGP_KEY_PASSWORD.len() as u16)
                .expect("it's three geese"),
            pkcs11_bindings,
            connection_pool_size: 1,
            idle_client_timeout: self
                .idle_client_timeout
                .unwrap_or(NonZeroU64::new(3600).unwrap()),
            connection_watchdog_timeout: self
                .connection_watchdog_timeout
                .unwrap_or(NonZeroU64::new(10800).unwrap()),
            ..Default::default()
        };
        let server_config_file = tempdir.path().join("server.toml");
        std::fs::write(&server_config_file, toml::to_string_pretty(&server_config)?)?;

        Self::run_server_command(
            &server_bin,
            &server_config_file,
            &["manage", "migrate"],
            None,
        )?;

        let mut maybe_auto_unlock = vec![];
        if let Some(answers) = &self.with_sigul_import {
            Self::import_sigul_data(&server_bin, tempdir.path(), &server_config_file, answers)?;
            maybe_auto_unlock.push((keys::SIGUL_GPG_KEY_NAME, keys::SIGUL_GPG_KEY_PASSWORD));
        } else {
            Self::run_server_command(
                &server_bin,
                &server_config_file,
                &["manage", "users", "create", "siguldry-client"],
                None,
            )?;

            let profile = if self.with_pgp_rfc9580_keys {
                "rfc9580"
            } else {
                "rfc4880"
            };

            if self.with_pgp_key {
                Self::run_server_command(
                    &server_bin,
                    &server_config_file,
                    &[
                        "manage",
                        "key",
                        "create",
                        "--x509-cert-name=x509-cert",
                        "--openpgp-cert-name=openpgp-cert",
                        format!("--openpgp-profile={profile}").as_str(),
                        format!("--openpgp-user-id={}", keys::PGP_KEY_EMAIL).as_str(),
                        "siguldry-client",
                        keys::PGP_KEY_NAME,
                    ],
                    Some(&format!("{}\n", keys::PGP_KEY_PASSWORD)),
                )?;
                maybe_auto_unlock.push((keys::PGP_KEY_NAME, keys::PGP_KEY_PASSWORD));
            }

            if self.with_pgp_ec_key {
                Self::run_server_command(
                    &server_bin,
                    &server_config_file,
                    &[
                        "manage",
                        "key",
                        "create",
                        "--algorithm",
                        "p256",
                        "siguldry-client",
                        keys::PGP_EC_KEY_NAME,
                    ],
                    Some(&format!("{}\n", keys::PGP_EC_KEY_PASSWORD)),
                )?;
                let stdin = if self.with_pkcs11_binding {
                    format!("{}\n{}\n", keys::HSM_PIN, keys::PGP_EC_KEY_PASSWORD)
                } else {
                    format!("{}\n", keys::PGP_EC_KEY_PASSWORD)
                };
                Self::run_server_command(
                    &server_bin,
                    &server_config_file,
                    &[
                        "manage",
                        "key",
                        "x509",
                        "--user-name=siguldry-client",
                        format!("--key-name={}", keys::PGP_EC_KEY_NAME).as_str(),
                        "--x509-cert-name=x509-cert",
                    ],
                    Some(&stdin),
                )?;
                Self::run_server_command(
                    &server_bin,
                    &server_config_file,
                    &[
                        "manage",
                        "key",
                        "openpgp",
                        "--user-name=siguldry-client",
                        format!("--key-name={}", keys::PGP_EC_KEY_NAME).as_str(),
                        "--openpgp-cert-name=openpgp-cert",
                        format!("--openpgp-profile={profile}").as_str(),
                        format!("--openpgp-user-id={}", keys::PGP_EC_KEY_EMAIL).as_str(),
                    ],
                    Some(&stdin),
                )?;
                maybe_auto_unlock.push((keys::PGP_EC_KEY_NAME, keys::PGP_EC_KEY_PASSWORD));
            }

            if self.with_pgp_mldsa65_hybrid {
                // It's actually two keys in a trenchcoat
                Self::run_server_command(
                    &server_bin,
                    &server_config_file,
                    &[
                        "manage",
                        "key",
                        "create",
                        "--algorithm",
                        "mldsa65",
                        "--openpgp-hybrid-pair",
                        "siguldry-client",
                        keys::PGP_MLDSA65_HYBRID_KEY_NAME,
                    ],
                    Some(&format!("{}\n", keys::PGP_MLDSA65_ED25519_KEY_PASSWORD)),
                )?;
                let stdin = if self.with_pkcs11_binding {
                    format!(
                        "{}\n{}\n",
                        keys::HSM_PIN,
                        keys::PGP_MLDSA65_ED25519_KEY_PASSWORD,
                    )
                } else {
                    format!("{}\n", keys::PGP_MLDSA65_ED25519_KEY_PASSWORD,)
                };
                Self::run_server_command(
                    &server_bin,
                    &server_config_file,
                    &[
                        "manage",
                        "key",
                        "openpgp",
                        "--user-name=siguldry-client",
                        format!("--key-name={}", keys::PGP_MLDSA65_HYBRID_KEY_NAME).as_str(),
                        "--openpgp-cert-name=openpgp-cert",
                        "--openpgp-profile=rfc9580",
                        format!("--openpgp-user-id={}", keys::PGP_MLDSA65_ED25519_KEY_EMAIL)
                            .as_str(),
                    ],
                    Some(&stdin),
                )?;
                maybe_auto_unlock.push((
                    keys::PGP_MLDSA65_HYBRID_KEY_NAME,
                    keys::PGP_MLDSA65_ED25519_KEY_PASSWORD,
                ));
                maybe_auto_unlock.push((
                    keys::PGP_ED25519_HYBRID_KEY_NAME,
                    keys::PGP_MLDSA65_ED25519_KEY_PASSWORD,
                ));
            }

            if self.with_pgp_mldsa87_hybrid {
                Self::run_server_command(
                    &server_bin,
                    &server_config_file,
                    &[
                        "manage",
                        "key",
                        "create",
                        "--algorithm",
                        "mldsa87",
                        "--openpgp-hybrid-pair",
                        "--openpgp-cert-name=openpgp-cert",
                        "--openpgp-profile=rfc9580",
                        format!("--openpgp-user-id={}", keys::PGP_MLDSA87_ED448_KEY_EMAIL).as_str(),
                        "siguldry-client",
                        keys::PGP_MLDSA87_HYBRID_KEY_NAME,
                    ],
                    Some(&format!("{}\n", keys::PGP_MLDSA87_ED448_KEY_PASSWORD)),
                )?;
                maybe_auto_unlock.push((
                    keys::PGP_MLDSA87_HYBRID_KEY_NAME,
                    keys::PGP_MLDSA87_ED448_KEY_PASSWORD,
                ));
                maybe_auto_unlock.push((
                    keys::PGP_ED448_HYBRID_KEY_NAME,
                    keys::PGP_MLDSA87_ED448_KEY_PASSWORD,
                ));
            }

            if self.with_ca_key {
                self.create_ca_key(&server_bin, &server_config_file)?;
                maybe_auto_unlock.push((keys::CA_KEY_NAME, keys::CA_KEY_PASSWORD));
            }

            if let Some((pkcs11, slot, user_pin)) = pkcs11 {
                if self.with_hsm_rsa_key {
                    Self::create_hsm_rsa_key(&pkcs11, slot, &user_pin, tempdir.path()).await?;
                    maybe_auto_unlock.push((keys::HSM_RSA_KEY_NAME, keys::HSM_ACCESS_PASSWORD));
                }
                if self.with_hsm_ec_key {
                    Self::create_hsm_ec_key(&pkcs11, slot, &user_pin)?;
                    maybe_auto_unlock.push((keys::HSM_EC_KEY_NAME, keys::HSM_ACCESS_PASSWORD));
                }
                if self.with_hsm_mldsa_keys {
                    Self::create_hsm_mldsa_keys(&pkcs11, slot, &user_pin)?;
                    maybe_auto_unlock
                        .push((keys::HSM_MLDSA_65_KEY_NAME, keys::HSM_ACCESS_PASSWORD));
                    maybe_auto_unlock
                        .push((keys::HSM_MLDSA_87_KEY_NAME, keys::HSM_ACCESS_PASSWORD));
                }

                Self::run_server_command(
                    &server_bin,
                    &server_config_file,
                    &[
                        "manage",
                        "pkcs11",
                        "register",
                        "--module",
                        "/usr/lib64/pkcs11/libkryoptic_pkcs11.so",
                        "siguldry-client",
                    ],
                    Some(&format!(
                        "{}\n{}\n",
                        keys::HSM_PIN,
                        keys::HSM_ACCESS_PASSWORD
                    )),
                )?;
                pkcs11.finalize()?;
            }

            if self.with_codesigning_key {
                self.create_codesigning_key(&server_bin, &server_config_file)?;
                maybe_auto_unlock
                    .push((keys::CODESIGNING_KEY_NAME, keys::CODESIGNING_KEY_PASSWORD));
            }

            if self.with_ec_key {
                self.create_key(
                    &server_bin,
                    &server_config_file,
                    KeyAlgorithm::P256,
                    keys::EC_KEY_NAME,
                    keys::EC_KEY_PASSWORD,
                    "test-ec-cert",
                )?;
                maybe_auto_unlock.push((keys::EC_KEY_NAME, keys::EC_KEY_PASSWORD));
            }

            if self.with_ed25519_key {
                self.create_key(
                    &server_bin,
                    &server_config_file,
                    KeyAlgorithm::Ed25519,
                    keys::ED25519_KEY_NAME,
                    keys::ED25519_KEY_PASSWORD,
                    keys::ED25519_CERT_NAME,
                )?;
                maybe_auto_unlock.push((keys::ED25519_KEY_NAME, keys::ED25519_KEY_PASSWORD));
            }

            if self.with_ed448_key {
                self.create_key(
                    &server_bin,
                    &server_config_file,
                    KeyAlgorithm::Ed448,
                    keys::ED448_KEY_NAME,
                    keys::ED448_KEY_PASSWORD,
                    keys::ED448_CERT_NAME,
                )?;
                maybe_auto_unlock.push((keys::ED448_KEY_NAME, keys::ED448_KEY_PASSWORD));
            }

            if self.with_mldsa65_key {
                self.create_key(
                    &server_bin,
                    &server_config_file,
                    KeyAlgorithm::Mldsa65,
                    keys::MLDSA65_KEY_NAME,
                    keys::MLDSA65_KEY_PASSWORD,
                    keys::MLDSA65_CERT_NAME,
                )?;
                maybe_auto_unlock.push((keys::MLDSA65_KEY_NAME, keys::MLDSA65_KEY_PASSWORD));
            }

            if self.with_mldsa87_key {
                self.create_key(
                    &server_bin,
                    &server_config_file,
                    KeyAlgorithm::Mldsa87,
                    keys::MLDSA87_KEY_NAME,
                    keys::MLDSA87_KEY_PASSWORD,
                    keys::MLDSA87_CERT_NAME,
                )?;
                maybe_auto_unlock.push((keys::MLDSA87_KEY_NAME, keys::MLDSA87_KEY_PASSWORD));
            }
        }

        for (user, grant_access) in self.additional_users.iter() {
            Self::run_server_command(
                &server_bin,
                &server_config_file,
                &["manage", "users", "create", user],
                None,
            )?;

            if *grant_access {
                for (key_name, user_password) in maybe_auto_unlock.iter() {
                    let stdin = if self.with_pkcs11_binding {
                        format!("{}\n{}\n{}\n", keys::HSM_PIN, user_password, user_password)
                    } else {
                        format!("{}\n{}\n", user_password, user_password)
                    };
                    Self::run_server_command(
                        &server_bin,
                        &server_config_file,
                        &[
                            "manage",
                            "users",
                            "grant-key-access",
                            key_name,
                            "siguldry-client",
                            user,
                        ],
                        Some(&stdin),
                    )?;
                }
            }
        }

        let signer_helper = {
            let halt_token = CancellationToken::new();
            let listener = UnixListener::bind(&server_config.signer_socket_path)?;

            let signer_halt = halt_token.clone();
            let signer_bin = server_bin.with_file_name("siguldry-signer");

            let signer = tokio::spawn(async move {
                loop {
                    let stream = tokio::select! {
                        _ = signer_halt.cancelled() => {
                            return Ok(());
                        }
                        result = listener.accept() => {
                            let (unix_stream, _) = result?;
                            unix_stream
                        }
                    };
                    tracing::info!("signing helper accepted connection");

                    // Poorly re-implement systemd's socket activation for the signer helper.
                    let stream = stream.into_std()?;
                    stream.set_nonblocking(false)?;
                    let stdin: OwnedFd = stream.try_clone()?.into();
                    let stdout: OwnedFd = stream.into();
                    let mut signer = Command::new(&signer_bin)
                        .stdin(Stdio::from(stdin))
                        .stdout(Stdio::from(stdout))
                        .kill_on_drop(true)
                        .spawn()?;
                    tokio::select! {
                        _ = signer_halt.cancelled() => {
                            signer.kill().await?;
                            return Ok(());
                        }
                        status = signer.wait() => {
                            if !status?.success() {
                                return Err(anyhow::anyhow!("Signing helper failed"))
                            }
                        }
                    }
                }
            });
            (halt_token, signer)
        };

        let server = server::service::Server::new(server_config.clone()).await?;
        let server = server.run();

        let mut keys = vec![];
        if self.auto_unlock_keys {
            for (key, password) in maybe_auto_unlock {
                let password_path = tempdir
                    .path()
                    .join("creds")
                    .join(format!("{}_password", key));
                std::fs::write(&password_path, format!("{}\n", password))?;
                keys.push(client::Key::private_new(key.to_string(), password_path));
            }
        }

        let client_config = client::Config {
            server_hostname: server_hostname.to_string(),
            bridge_hostname: bridge_hostname.to_string(),
            bridge_port: bridge.client_port(),
            credentials: creds.client.clone(),
            keys: keys.clone(),
            idle_timeout: self.idle_timeout.unwrap_or(NonZeroU64::new(600).unwrap()),
            ..Default::default()
        };
        let client_config_file = tempdir.path().join("client.toml");
        // round-trip the config to trigger loading key passwords; this is silly and gross.
        std::fs::write(&client_config_file, toml::to_string_pretty(&client_config)?)?;
        let client_config: client::Config =
            toml::from_str(&std::fs::read_to_string(&client_config_file)?)?;
        let client = client::Client::new(client_config)?;

        let mut additional_users = HashMap::new();
        let extra_clients = self
            .additional_users
            .iter()
            .map(|(name, _)| name)
            .chain(self.unregistered_users.iter());
        for client_name in extra_clients {
            let client_config = client::Config {
                server_hostname: server_hostname.to_string(),
                bridge_hostname: bridge_hostname.to_string(),
                bridge_port: bridge.client_port(),
                credentials: creds.additional_creds.get(client_name).unwrap().clone(),
                keys: keys.clone(),
                ..Default::default()
            };
            // round-trip the config to trigger loading key passwords; this is silly and gross.
            std::fs::write(&client_config_file, toml::to_string_pretty(&client_config)?)?;
            let client_config: client::Config =
                toml::from_str(&std::fs::read_to_string(&client_config_file)?)?;
            additional_users.insert(client_name.clone(), client::Client::new(client_config)?);
        }

        let client_proxy = if self.with_client_proxy {
            let halt_token = CancellationToken::new();
            let client_proxy =
                Self::create_client_proxy(tempdir.path(), client.clone(), halt_token.clone())?;
            Some((halt_token, client_proxy))
        } else {
            None
        };

        Ok(Instance {
            server,
            server_config,
            bridge,
            client,
            creds,
            state_dir: tempdir,
            signer_helper,
            client_proxy,
            additional_users,
        })
    }

    fn create_client_proxy(
        state_dir: &Path,
        client: client::Client,
        halt_token: CancellationToken,
    ) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
        let socket_path = state_dir.join("client-proxy.socket");
        // Safety:
        // This is only safe when the set runner is nextest _or_ cargo-test is using a single
        // thread. Expect random test failures in other scenarios.
        unsafe {
            std::env::set_var("LIBSIGULDRY_PKCS11_PROXY_PATH", &socket_path);
        }

        let proxy_halt = halt_token.clone();
        let listener = UnixListener::bind(&socket_path)?;

        let proxy = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = proxy_halt.cancelled() => break,
                    accepted = listener.accept() => {
                        let (stream, _) = accepted?;
                        let client = client.clone();
                        let conn_halt = proxy_halt.clone();
                        tokio::spawn(async move {
                            let (reader, writer) = tokio::io::split(stream);
                            if let Err(error) =
                                siguldry::client::proxy(client, conn_halt, reader, writer).await
                            {
                                tracing::warn!(?error, "client proxy connection failed");
                            }
                        });
                    }
                }
            }
            Ok::<_, anyhow::Error>(())
        });

        Ok(proxy)
    }

    /// Run a siguldry-server command with optional stdin input.
    fn run_server_command(
        server_bin: &Path,
        config_file: &Path,
        args: &[&str],
        stdin_input: Option<&str>,
    ) -> anyhow::Result<()> {
        let mut command = std::process::Command::new(server_bin);
        command
            .env("SIGULDRY_SERVER_CONFIG", config_file)
            .args(args);

        let result = if let Some(input) = stdin_input {
            command.stdin(Stdio::piped());
            let mut child = command.spawn()?;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(input.as_bytes())?;
            drop(stdin);
            child.wait_with_output()
        } else {
            command.output()
        }?;

        if !result.status.success() {
            let stdout = String::from_utf8_lossy(&result.stdout);
            let stderr = String::from_utf8_lossy(&result.stderr);
            bail!("Command {args:?} failed: stdout:\n{stdout}\nstderr:\n{stderr}\n");
        }

        Ok(())
    }

    async fn create_hsm_rsa_key(
        pkcs11: &Pkcs11,
        slot: Slot,
        user_pin: &AuthPin,
        tempdir: &Path,
    ) -> anyhow::Result<()> {
        let id = Attribute::Id(vec![1]);
        let label = Attribute::Label(keys::HSM_RSA_KEY_NAME.as_bytes().to_vec());
        let _ = pkcs11.open_rw_session(slot).and_then(|session| {
            session.login(UserType::User, Some(user_pin))?;
            session.generate_key_pair(
                &Mechanism::RsaPkcsKeyPairGen,
                &[
                    id.clone(),
                    label.clone(),
                    Attribute::Token(true),
                    Attribute::Private(false),
                    Attribute::Verify(true),
                    Attribute::Encrypt(true),
                    Attribute::ModulusBits(4096.into()),
                ],
                &[
                    id.clone(),
                    label.clone(),
                    Attribute::Token(true),
                    Attribute::Private(true),
                    Attribute::Sensitive(true),
                    Attribute::Sign(true),
                    Attribute::Decrypt(true),
                ],
            )
        })?;

        let module_path = "/usr/lib64/pkcs11/libkryoptic_pkcs11.so";
        let cert_file = tempdir.join("hsm-rsa-cert.pem");
        let hsm_config_path = tempdir.join("kryoptic.toml");
        let output = Command::new("openssl")
            .env("KRYOPTIC_CONF", &hsm_config_path)
            .env("PKCS11_PROVIDER_MODULE", module_path)
            .args(["req", "-x509", "-provider", "pkcs11", "-sha256"])
            .arg("-subj")
            .arg(format!("/CN={}", keys::HSM_RSA_KEY_NAME))
            .args(["-addext", "keyUsage=digitalSignature"])
            .args(["-addext", "extendedKeyUsage=codeSigning"])
            .arg("-passin")
            .arg(format!("pass:{}", keys::HSM_PIN))
            .args(["-key", "pkcs11:token=siguldry-test-token;type=private"])
            .arg("-out")
            .arg(&cert_file)
            .output()
            .await?;
        assert!(
            output.status.success(),
            "Failed to create HSM code-signing certificate:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );

        let output = Command::new("pkcs11-tool")
            .env("KRYOPTIC_CONF", &hsm_config_path)
            .arg(format!("--module={module_path}"))
            .args([
                "--login",
                "--type=cert",
                "--label=test-hsm-rsa-cert",
                "--id=1",
            ])
            .arg(format!("--pin={}", keys::HSM_PIN))
            .arg(format!("--write-object={}", cert_file.display()))
            .output()
            .await?;
        assert!(
            output.status.success(),
            "Failed to add code-signing certificate to HSM:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );

        Ok(())
    }

    fn create_hsm_ec_key(pkcs11: &Pkcs11, slot: Slot, user_pin: &AuthPin) -> anyhow::Result<()> {
        let id = Attribute::Id(vec![42]);
        let label = Attribute::Label(keys::HSM_EC_KEY_NAME.as_bytes().to_vec());
        let _ = pkcs11.open_rw_session(slot).and_then(|session| {
            session.login(UserType::User, Some(user_pin))?;

            // Annoyingly it doesn't seem possible to convert a named curve Nid to ASN.1 in
            // OpenSSL, so we manually create it from the OID for NIST P-256.
            let p256_oid = asn1::oid!(1, 2, 840, 10045, 3, 1, 7);
            let p256_oid_bytes = asn1::write_single(&p256_oid).unwrap();
            session.generate_key_pair(
                &Mechanism::EccKeyPairGen,
                &[
                    id.clone(),
                    label.clone(),
                    Attribute::Token(true),
                    Attribute::Private(false),
                    Attribute::EcParams(p256_oid_bytes),
                    Attribute::Verify(true),
                    Attribute::Encrypt(true),
                ],
                &[
                    id.clone(),
                    label.clone(),
                    Attribute::Token(true),
                    Attribute::Private(true),
                    Attribute::Sensitive(true),
                    Attribute::Sign(true),
                    Attribute::Decrypt(true),
                ],
            )
        })?;

        Ok(())
    }

    fn create_hsm_mldsa_keys(
        pkcs11: &Pkcs11,
        slot: Slot,
        user_pin: &AuthPin,
    ) -> anyhow::Result<()> {
        pkcs11.open_rw_session(slot).and_then(|session| {
            session.login(UserType::User, Some(user_pin))?;
            for (id, label, parameter_set) in [
                (
                    43,
                    keys::HSM_MLDSA_65_KEY_NAME,
                    cryptoki::object::MlDsaParameterSetType::ML_DSA_65,
                ),
                (
                    44,
                    keys::HSM_MLDSA_87_KEY_NAME,
                    cryptoki::object::MlDsaParameterSetType::ML_DSA_87,
                ),
            ] {
                let id = Attribute::Id(vec![id]);
                let label = Attribute::Label(label.as_bytes().to_vec());
                session.generate_key_pair(
                    &Mechanism::MlDsaKeyPairGen,
                    &[
                        id.clone(),
                        label.clone(),
                        Attribute::Token(true),
                        Attribute::Private(false),
                        Attribute::ParameterSet(parameter_set.into()),
                        Attribute::Verify(true),
                    ],
                    &[
                        id,
                        label,
                        Attribute::Token(true),
                        Attribute::Private(true),
                        Attribute::Sensitive(true),
                        Attribute::Sign(true),
                    ],
                )?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Create an RSA key in the HSM for PKCS#11 binding
    async fn create_binding_key(
        pkcs11: &Pkcs11,
        slot: Slot,
        user_pin: &AuthPin,
        tempdir: &Path,
    ) -> anyhow::Result<Pkcs11Binding> {
        let id = Attribute::Id(vec![keys::HSM_BINDING_KEY_ID]);
        let label = Attribute::Label(b"siguldry-binding-key".to_vec());
        pkcs11.open_rw_session(slot).and_then(|session| {
            session.login(UserType::User, Some(user_pin))?;
            session.generate_key_pair(
                &Mechanism::RsaPkcsKeyPairGen,
                &[
                    id.clone(),
                    label.clone(),
                    Attribute::Token(true),
                    Attribute::Private(false),
                    Attribute::Verify(true),
                    Attribute::Encrypt(true),
                    Attribute::ModulusBits(2048.into()),
                ],
                &[
                    id.clone(),
                    label.clone(),
                    Attribute::Token(true),
                    Attribute::Private(true),
                    Attribute::Sensitive(true),
                    Attribute::Sign(true),
                    Attribute::Decrypt(true),
                ],
            )
        })?;

        let key_uri = format!(
            "pkcs11:token=siguldry-test-token;id=%{:02x};type=private",
            keys::HSM_BINDING_KEY_ID
        );
        let module_path = "/usr/lib64/pkcs11/libkryoptic_pkcs11.so";
        let cert_file = tempdir.join("binding-cert.pem");
        let hsm_config_path = tempdir.join("kryoptic.toml");
        let mut command = Command::new("openssl");
        let output = command
            .env("KRYOPTIC_CONF", &hsm_config_path)
            .env("PKCS11_PROVIDER_MODULE", module_path)
            .args([
                "req",
                "-x509",
                "-provider",
                "pkcs11",
                "-subj",
                "/CN=siguldry-binding-key",
            ])
            .arg("-passin")
            .arg(format!("pass:{}", keys::HSM_PIN))
            .arg("-key")
            .arg(&key_uri)
            .arg("-out")
            .arg(&cert_file)
            .output()
            .await?;
        if !output.status.success() {
            panic!(
                "Failed to create x509 certificate:  {:?}",
                String::from_utf8_lossy(&output.stderr)
            )
        }
        let mut command = Command::new("pkcs11-tool");
        let output = command
            .env("KRYOPTIC_CONF", &hsm_config_path)
            .arg(format!("--module={}", module_path))
            .args([
                "--login",
                "--type=cert",
                "--label=self-signed-cert",
                "--id=1",
            ])
            .arg(format!("--pin={}", keys::HSM_PIN))
            .arg(format!("--write-object={}", cert_file.display()))
            .output()
            .await?;
        if !output.status.success() {
            panic!(
                "Failed to add cert to PKCS 11 token: {:?}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(Pkcs11Binding {
            certificate: cert_file,
            private_key: Some(key_uri),
            pin: Some(Password::from(keys::HSM_PIN)),
        })
    }

    fn create_ca_key(&self, server_bin: &Path, server_config_file: &Path) -> anyhow::Result<()> {
        Self::run_server_command(
            server_bin,
            server_config_file,
            &[
                "manage",
                "key",
                "create",
                "siguldry-client",
                keys::CA_KEY_NAME,
            ],
            Some(&format!("{}\n", keys::CA_KEY_PASSWORD)),
        )?;
        let stdin = if self.with_pkcs11_binding {
            format!("{}\n{}\n", keys::HSM_PIN, keys::CA_KEY_PASSWORD)
        } else {
            format!("{}\n", keys::CA_KEY_PASSWORD)
        };
        Self::run_server_command(
            server_bin,
            server_config_file,
            &[
                "manage",
                "key",
                "x509",
                "--user-name=siguldry-client",
                format!("--key-name={}", keys::CA_KEY_NAME).as_str(),
                format!("--x509-cert-name={}", keys::CA_CERT_NAME).as_str(),
                "--x509-usage=certificate-authority",
            ],
            Some(&stdin),
        )
    }

    fn create_codesigning_key(
        &self,
        server_bin: &Path,
        server_config_file: &Path,
    ) -> anyhow::Result<()> {
        Self::run_server_command(
            server_bin,
            server_config_file,
            &[
                "manage",
                "key",
                "create",
                "siguldry-client",
                keys::CODESIGNING_KEY_NAME,
            ],
            Some(&format!("{}\n", keys::CODESIGNING_KEY_PASSWORD)),
        )?;
        let stdin = if self.with_pkcs11_binding {
            format!("{}\n{}\n", keys::HSM_PIN, keys::CA_KEY_PASSWORD)
        } else {
            format!("{}\n", keys::CA_KEY_PASSWORD)
        };
        Self::run_server_command(
            server_bin,
            server_config_file,
            &[
                "manage",
                "key",
                "x509",
                "--user-name=siguldry-client",
                format!("--key-name={}", keys::CODESIGNING_KEY_NAME).as_str(),
                "--x509-cert-name=test-codesigning-cert",
                format!("--ca-key-name={}", keys::CA_KEY_NAME).as_str(),
                format!("--ca-cert-name={}", keys::CA_CERT_NAME).as_str(),
                "--x509-usage=code-signing",
            ],
            Some(&stdin),
        )
    }

    fn create_key(
        &self,
        server_bin: &Path,
        server_config_file: &Path,
        algorithm: KeyAlgorithm,
        key_name: &str,
        key_password: &str,
        cert_name: &str,
    ) -> anyhow::Result<()> {
        Self::run_server_command(
            server_bin,
            server_config_file,
            &[
                "manage",
                "key",
                "create",
                format!("--algorithm={}", algorithm.as_str()).as_str(),
                "siguldry-client",
                key_name,
            ],
            Some(&format!("{}\n", key_password)),
        )?;
        let stdin = if self.with_pkcs11_binding {
            format!("{}\n{}\n", keys::HSM_PIN, keys::CA_KEY_PASSWORD)
        } else {
            format!("{}\n", keys::CA_KEY_PASSWORD)
        };
        Self::run_server_command(
            server_bin,
            server_config_file,
            &[
                "manage",
                "key",
                "x509",
                "--user-name=siguldry-client",
                format!("--key-name={key_name}").as_str(),
                format!("--x509-cert-name={cert_name}").as_str(),
                format!("--ca-key-name={}", keys::CA_KEY_NAME).as_str(),
                format!("--ca-cert-name={}", keys::CA_CERT_NAME).as_str(),
                "--x509-usage=code-signing",
            ],
            Some(&stdin),
        )?;

        if !matches!(algorithm, KeyAlgorithm::Mldsa65 | KeyAlgorithm::Mldsa87) {
            let stdin = if self.with_pkcs11_binding {
                format!("{}\n{}\n", keys::HSM_PIN, key_password)
            } else {
                format!("{}\n", key_password)
            };
            let profile = if matches!(algorithm, KeyAlgorithm::Ed25519 | KeyAlgorithm::Ed448) {
                "--openpgp-profile=rfc9580"
            } else {
                "--openpgp-profile=rfc4880"
            };
            Self::run_server_command(
                server_bin,
                server_config_file,
                &[
                    "manage",
                    "key",
                    "openpgp",
                    "--user-name=siguldry-client",
                    format!("--key-name={key_name}").as_str(),
                    format!("--openpgp-cert-name={cert_name}-openpgp").as_str(),
                    profile,
                    "--openpgp-user-id=signing-key@example.com",
                ],
                Some(&stdin),
            )?;
        }

        Ok(())
    }

    fn import_sigul_data(
        server_bin: &Path,
        state_dir: &Path,
        server_config_file: &Path,
        answers: &str,
    ) -> anyhow::Result<PathBuf> {
        let sigul_data_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("devel/sigul-data");
        let sigul_dir = sigul_data_dir.join("sigul");
        let softhsm_dir = sigul_data_dir.join("softhsm");
        for path in [&sigul_dir, &softhsm_dir] {
            if !path.exists() {
                panic!("Run 'cargo xtask generate-sigul-data' to populate sigul test data");
            }
        }

        let softhsm_conf = state_dir.join("softhsm2.conf");
        std::fs::write(
            &softhsm_conf,
            format!(
                "directories.tokendir = {}",
                softhsm_dir.join("tokens").display()
            ),
        )?;
        let binding_uri = "pkcs11:token=Sigul%20Token%200;object=binding-key;type=private";

        let stdin_input = format!("{}\n{}", keys::SIGUL_SOFTHSM_PIN, answers);
        let mut child = std::process::Command::new(server_bin)
            .env("SIGULDRY_SERVER_LOG", "TRACE")
            .env("SIGULDRY_SERVER_CONFIG", server_config_file)
            .env("SOFTHSM2_CONF", &softhsm_conf)
            .arg("manage")
            .arg("import-sigul")
            .arg("--binding-uri")
            .arg(binding_uri)
            .arg(sigul_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Failed to spawn siguldry-server import-sigul")?;

        {
            let mut stdin = child.stdin.take().expect("stdin was piped");
            stdin
                .write_all(stdin_input.as_bytes())
                .context("Failed to write to stdin")?;
        }

        let output = child
            .wait_with_output()
            .context("Failed to wait for import-sigul")?;

        if !output.status.success() {
            bail!(
                "import-sigul command failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        Ok(softhsm_conf)
    }
}
