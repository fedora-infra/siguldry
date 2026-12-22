// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.
//
// Tests the integration with pesign-client.
//
// These tests require that the `pesign-client` binary be in your PATH.
// Additionally, since pesign-client doesn't offer a way to configure
// the socket it connects to, the user running the test must be able to
// read/write to `/run/pesign/socket`.

use std::{
    io::Write,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{Mutex, Once},
    thread,
    time::Duration,
};

use anyhow::{Result, anyhow};
use assert_cmd::cargo;
use rustix::{
    fs::Mode,
    process::{Pid, kill_process},
};
use sigul_pesign_bridge::config::{Config, Key, SignCommand};
use tempfile::NamedTempFile;

static UMASK: Once = Once::new();

// Since pesign-client can't have its socket path configured, we need to limit
// the tests to ensure one server is running at a time :(
static SOCKET_PERMIT: Mutex<()> = Mutex::new(());

fn run_command(
    mut client_command: Command,
    service_config: Option<PathBuf>,
) -> Result<(Output, Output)> {
    UMASK.call_once(|| {
        let mut umask = Mode::empty();
        umask.insert(Mode::RWXO);
        rustix::process::umask(umask);
    });
    let _socket_permit = SOCKET_PERMIT.lock().unwrap();

    let working_dir = "/run/pesign/";
    let socket_path = "/run/pesign/socket";
    if let Ok(_metadata) = std::fs::metadata(socket_path) {
        return Err(anyhow!(
            "{socket_path} exists; unable to start test instance"
        ));
    };
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../")
        .canonicalize()?;
    let creds_directory = repo_root.join("devel/creds/");

    let config_file = service_config.unwrap_or_else(|| {
        if std::env::var("GITHUB_ACTIONS").is_ok_and(|val| val.contains("true")) {
            repo_root.join("devel/github/config.toml")
        } else {
            repo_root.join("devel/local/config.toml")
        }
    });

    let mut server_command = Command::new(cargo::cargo_bin!("sigul-pesign-bridge"));
    server_command
        .env("RUNTIME_DIRECTORY", working_dir)
        .env("CREDENTIALS_DIRECTORY", creds_directory)
        .env("SIGUL_PESIGN_BRIDGE_LOG", "trace")
        .env("SIGUL_PESIGN_BRIDGE_CONFIG", config_file)
        .arg("listen")
        .stderr(Stdio::piped())
        .stdout(Stdio::piped());
    let mut service = server_command.spawn()?;
    let service_id = service.id().try_into()?;

    let mut tries = 0;
    while let Err(error) = std::fs::metadata(socket_path) {
        std::thread::sleep(Duration::from_millis(5));
        tries += 1;
        if tries > 100 {
            if let Ok(Some(status)) = service.try_wait() {
                let service_output = service.wait_with_output()?;
                println!(
                    "exited: {:?}\nservice_stderr: {}",
                    status,
                    String::from_utf8_lossy(&service_output.stderr)
                );
            }
            return Err(anyhow!("Failed to start service: {error:?}"));
        }
    }
    // Need to read stderr/out concurrently to avoid hanging
    let service = std::thread::spawn(|| service.wait_with_output());

    let client_output = client_command.output()?;
    println!(
        "client_stdout: {}",
        String::from_utf8_lossy(&client_output.stdout)
    );
    println!(
        "client_stderr: {}",
        String::from_utf8_lossy(&client_output.stderr)
    );

    kill_process(
        Pid::from_raw(service_id).unwrap(),
        rustix::process::Signal::TERM,
    )?;
    let service_output = service.join().unwrap()?;
    println!(
        "service_stderr: {}",
        String::from_utf8_lossy(&service_output.stderr)
    );

    Ok((client_output, service_output))
}

// Assert the bridge handles the upstream Sigul server being unresponsive
// and reports the failure to the client.
#[test]
fn signing_times_out() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let out_file = output_dir.path().join("sample-uefi.signed.efi");
    let mut in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    in_file.push("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let server_address = listener.local_addr()?;
    let _server_thread = thread::spawn(move || {
        let mut conns = vec![];
        for stream in listener.incoming() {
            conns.push(stream);
        }
    });

    let config_path = output_dir.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
                total_request_timeout_secs = 3
                sigul_request_timeout_secs = 1

                [sigul]
                bridge_hostname = "localhost"
                bridge_port = {}
                server_hostname = "localhost"
                sigul_user_name = "sigul-client"
                private_key = "sigul.client.private_key.pem"
                client_certificate = "sigul.client.certificate.pem"
                ca_certificate = "sigul.ca_certificate.pem"

                [[keys]]
                pesign_token_name = "OpenSC Card"
                pesign_certificate_name = "whatever pesign asked for"
                signing_key_name = "Sigul HSM Key"
                signing_certificate_name = "Secure Boot Code Signing Certificate"
                passphrase_path = "sigul.signing-key-passphrase"
            "#,
            server_address.port()
        ),
    )?;

    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg("--token=OpenSC Card")
        .arg("--certificate=whatever pesign asked for")
        .arg(format!("--infile={}", in_file.as_path().display()))
        .arg(format!("--outfile={}", out_file.as_path().display()));
    let (client_output, service_output) = run_command(client_command, Some(config_path))?;

    assert!(!client_output.status.success());
    assert_eq!(
        "pesign-client: signing failed: \"\"\n",
        String::from_utf8_lossy(&client_output.stderr)
    );
    assert!(service_output.status.success());
    let service_logs = String::from_utf8_lossy(&service_output.stderr);
    assert!(service_logs.contains("Signing request timed out; retrying..."));

    Ok(())
}

// Assert the bridge handles the abrupt disconnections from Sigul
#[test]
fn signing_hangs_up() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let out_file = output_dir.path().join("sample-uefi.signed.efi");
    let mut in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    in_file.push("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let server_address = listener.local_addr()?;
    let _server_thread = thread::spawn(move || {
        for stream in listener.incoming() {
            // Rudely hang up.
            drop(stream);
        }
    });

    let config_path = output_dir.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
                total_request_timeout_secs = 3
                sigul_request_timeout_secs = 1

                [sigul]
                bridge_hostname = "localhost"
                bridge_port = {}
                server_hostname = "localhost"
                sigul_user_name = "sigul-client"
                private_key = "sigul.client.private_key.pem"
                client_certificate = "sigul.client.certificate.pem"
                ca_certificate = "sigul.ca_certificate.pem"

                [[keys]]
                pesign_token_name = "OpenSC Card"
                pesign_certificate_name = "whatever pesign asked for"
                signing_key_name = "Sigul HSM Key"
                signing_certificate_name = "Secure Boot Code Signing Certificate"
                passphrase_path = "sigul.signing-key-passphrase"
            "#,
            server_address.port()
        ),
    )?;

    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg("--token=OpenSC Card")
        .arg("--certificate=whatever pesign asked for")
        .arg(format!("--infile={}", in_file.as_path().display()))
        .arg(format!("--outfile={}", out_file.as_path().display()));
    let (client_output, service_output) = run_command(client_command, Some(config_path))?;

    assert!(!client_output.status.success());
    assert_eq!(
        "pesign-client: signing failed: \"\"\n",
        String::from_utf8_lossy(&client_output.stderr)
    );
    assert!(service_output.status.success());
    let service_logs = String::from_utf8_lossy(&service_output.stderr);
    assert!(service_logs.contains("signing failed; retrying signing request in 2 seconds"));

    Ok(())
}

#[test]
fn sign_attached() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let out_file = output_dir.path().join("sample-uefi.signed.efi");
    let mut in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    in_file.push("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");

    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg("--token=OpenSC Card")
        .arg("--certificate=whatever pesign asked for")
        .arg(format!("--infile={}", in_file.as_path().display()))
        .arg(format!("--outfile={}", out_file.as_path().display()));
    let (client_output, service_output) = run_command(client_command, None)?;

    assert!(client_output.status.success());
    assert!(service_output.status.success());

    let input_signature_list = Command::new("sbverify")
        .arg("--list")
        .arg(in_file.as_path())
        .output()?;
    println!("{}", String::from_utf8_lossy(&input_signature_list.stderr));
    println!(
        "stdout: {}",
        String::from_utf8_lossy(&input_signature_list.stdout)
    );
    let output_signature_list = Command::new("sbverify")
        .arg("--list")
        .arg(&out_file)
        .output()?;
    println!("{}", String::from_utf8_lossy(&output_signature_list.stderr));
    println!(
        "stdout: {}",
        String::from_utf8_lossy(&output_signature_list.stdout)
    );

    let mut signing_cert = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    signing_cert.push("../devel/creds/secure-boot-code-signing-cert.pem");
    let output_signed = Command::new("sbverify")
        .arg("--cert")
        .arg(&signing_cert)
        .arg(&out_file)
        .output()?;
    assert!(output_signed.status.success());
    let input_signed = Command::new("sbverify")
        .arg("--cert")
        .arg(signing_cert)
        .arg(in_file)
        .output()?;
    assert!(!input_signed.status.success());

    Ok(())
}

// Test the daemon reponds gracefully to the unlock command, which is not supported.
#[test]
fn unlock() -> Result<()> {
    let mut pinfile = NamedTempFile::new()?;
    pinfile.write_all(b"secret_password\n")?;

    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--unlock")
        .arg(format!("--pinfile={}", pinfile.path().display()))
        .arg("--token=Test Cert DB");
    let (client_output, service_output) = run_command(client_command, None)?;

    assert!(!client_output.status.success());
    assert_eq!(
        "pesign-client: command \"unlock-token\" not known by server\n",
        String::from_utf8_lossy(&client_output.stderr)
    );
    assert!(service_output.status.success());
    let service_logs = String::from_utf8_lossy(&service_output.stderr);
    assert!(service_logs.contains(
        "Client queried for the server version of command UnlockToken, which is not supported"
    ));

    Ok(())
}

// Test the daemon reponds gracefully to the kill command, which is not supported.
#[test]
fn kill() -> Result<()> {
    let mut client_command = Command::new("pesign-client");
    client_command.arg("--kill");
    let (client_output, service_output) = run_command(client_command, None)?;

    assert!(!client_output.status.success());
    assert_eq!(
        "pesign-client: command \"kill-daemon\" not known by server\n",
        String::from_utf8_lossy(&client_output.stderr)
    );
    assert!(service_output.status.success());
    let service_logs = String::from_utf8_lossy(&service_output.stderr);
    assert!(
        service_logs.contains(
            "Client queried for the server version of command Kill, which is not supported"
        )
    );

    Ok(())
}

#[derive(Debug)]
struct SigningKey {
    pub private_key: PathBuf,
    pub certificate: PathBuf,
}

fn generate_signing_keys(output_dir: &Path) -> anyhow::Result<SigningKey> {
    let private_key = output_dir.join("key.pem");
    let certificate = output_dir.join("certificate.pem");
    let certificate_output = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=sigul-pesign-bridge test/",
            "-keyout",
        ])
        .arg(&private_key)
        .arg("-out")
        .arg(&certificate)
        .output()?;
    assert!(
        certificate_output.status.success(),
        "{}",
        String::from_utf8_lossy(&certificate_output.stderr)
    );

    Ok(SigningKey {
        private_key,
        certificate,
    })
}

#[test]
fn sign_command_signs_attached() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let signing_key = generate_signing_keys(output_dir.path())?;
    let config = Config {
        total_request_timeout_secs: 10.try_into()?,
        sigul_request_timeout_secs: 3.try_into()?,
        sign_command: Some(SignCommand {
            command: "sbsign".into(),
            arguments: vec![
                "--key".to_string(),
                signing_key.private_key.to_str().unwrap().to_string(),
                "--cert".to_string(),
                signing_key.certificate.to_str().unwrap().to_string(),
                "--output".to_string(),
                "signed_file".to_string(),
                "unsigned_file".to_string(),
            ],
        }),
        keys: vec![Key {
            pesign_certificate_name: "whatever pesign asked for".to_string(),
            signing_key_name: "External signing key".to_string(),
            signing_certificate_name: "External signing certificate".to_string(),
            verification_certificate_file: Some(signing_key.certificate.clone()),
            ..Key::default()
        }],
        ..Config::default()
    };
    let in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");
    let out_file = output_dir.path().join("signed.efi");
    let config_path = output_dir.path().join("config.toml");
    std::fs::write(&config_path, config.to_string())?;

    let key = config.keys.first().unwrap();
    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg(format!("--token={}", key.pesign_token_name))
        .arg(format!("--certificate={}", key.pesign_certificate_name))
        .arg(format!("--infile={}", in_file.display()))
        .arg(format!("--outfile={}", out_file.display()));
    let (client_output, service_output) = run_command(client_command, Some(config_path))?;

    assert!(client_output.status.success());
    assert!(service_output.status.success());
    let verification = Command::new("sbverify")
        .arg("--cert")
        .arg(signing_key.certificate)
        .arg(output_dir.path().join("signed.efi"))
        .output()?;
    assert!(
        verification.status.success(),
        "{}",
        String::from_utf8_lossy(&verification.stderr)
    );
    let service_logs = String::from_utf8_lossy(&service_output.stderr);
    assert!(service_logs.contains("PE file signature validated"));

    Ok(())
}

#[test]
fn sign_command_receives_environment_and_arguments() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let config = Config {
        total_request_timeout_secs: 10.try_into()?,
        sigul_request_timeout_secs: 3.try_into()?,
        sign_command: Some(SignCommand {
            command: "/bin/bash".into(),
            arguments: vec![
                "-c".to_string(),
                r#"
                set -e
                values=(
                    "$PESIGN_TOKEN_NAME"
                    "$PESIGN_CERTIFICATE_NAME"
                    "$KEY_NAME"
                    "$CERTIFICATE_NAME"
                    "$PASSPHRASE_PATH"
                    "$SIGUL_PESIGN_BRIDGE_LOG"
                    "$1"
                )
                printf '%s\n' "${values[@]}" > signed_file
            "#
                .to_string(),
                "sign-command-test".to_string(),
                "argument with spaces and $variables aren't expanded".to_string(),
            ],
        }),
        keys: vec![Key {
            pesign_certificate_name: "whatever pesign asked for".to_string(),
            signing_key_name: "External signing key".to_string(),
            signing_certificate_name: "External signing certificate".to_string(),
            ..Key::default()
        }],
        ..Config::default()
    };
    let in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");
    let out_file = output_dir.path().join("signed.efi");
    let config_path = output_dir.path().join("config.toml");
    std::fs::write(&config_path, config.to_string())?;

    let key = config.keys.first().unwrap();
    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg(format!("--token={}", key.pesign_token_name))
        .arg(format!("--certificate={}", key.pesign_certificate_name))
        .arg(format!("--infile={}", in_file.display()))
        .arg(format!("--outfile={}", out_file.display()));
    let (client_output, service_output) = run_command(client_command, Some(config_path))?;

    assert!(client_output.status.success());
    assert!(service_output.status.success());
    let passphrase_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../")
        .canonicalize()?
        .join("devel/creds")
        .join(&key.passphrase_path);
    assert_eq!(
        std::fs::read_to_string(output_dir.path().join("signed.efi"))?,
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            key.pesign_token_name,
            key.pesign_certificate_name,
            key.signing_key_name,
            key.signing_certificate_name,
            passphrase_path.display(),
            "trace",
            "argument with spaces and $variables aren't expanded",
        )
    );

    Ok(())
}

#[test]
fn sign_command_nonzero_exit_fails() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let config = Config {
        total_request_timeout_secs: 2.try_into()?,
        sigul_request_timeout_secs: 1.try_into()?,
        sign_command: Some(SignCommand {
            command: "/bin/bash".into(),
            arguments: vec![
                "-c".to_string(),
                "set -e; cp unsigned_file signed_file; echo 'signing command error' >&2; exit 42"
                    .to_string(),
            ],
        }),
        keys: vec![Key {
            pesign_certificate_name: "whatever pesign asked for".to_string(),
            signing_key_name: "External signing key".to_string(),
            signing_certificate_name: "External signing certificate".to_string(),
            ..Key::default()
        }],
        ..Config::default()
    };
    let in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");
    let out_file = output_dir.path().join("signed.efi");
    let config_path = output_dir.path().join("config.toml");
    std::fs::write(&config_path, config.to_string())?;

    let key = config.keys.first().unwrap();
    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg(format!("--token={}", key.pesign_token_name))
        .arg(format!("--certificate={}", key.pesign_certificate_name))
        .arg(format!("--infile={}", in_file.display()))
        .arg(format!("--outfile={}", out_file.display()));
    let (client_output, service_output) = run_command(client_command, Some(config_path))?;

    assert!(!client_output.status.success());
    assert_eq!(
        "pesign-client: signing failed: \"\"\n",
        String::from_utf8_lossy(&client_output.stderr)
    );
    assert!(service_output.status.success());
    let service_logs = String::from_utf8_lossy(&service_output.stderr);
    assert!(service_logs.contains("Sign command failed with exit code Some(42)"));
    assert!(service_logs.contains("Sign command stderr: signing command error"));

    Ok(())
}

#[test]
fn sign_command_without_signed_file_fails() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let config = Config {
        total_request_timeout_secs: 2.try_into()?,
        sigul_request_timeout_secs: 1.try_into()?,
        sign_command: Some(SignCommand {
            command: "/bin/bash".into(),
            arguments: vec!["-c".to_string(), "exit 0".to_string()],
        }),
        keys: vec![Key {
            pesign_certificate_name: "whatever pesign asked for".to_string(),
            signing_key_name: "External signing key".to_string(),
            signing_certificate_name: "External signing certificate".to_string(),
            ..Key::default()
        }],
        ..Config::default()
    };
    let in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");
    let out_file = output_dir.path().join("signed.efi");
    let config_path = output_dir.path().join("config.toml");
    std::fs::write(&config_path, config.to_string())?;

    let key = config.keys.first().unwrap();
    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg(format!("--token={}", key.pesign_token_name))
        .arg(format!("--certificate={}", key.pesign_certificate_name))
        .arg(format!("--infile={}", in_file.display()))
        .arg(format!("--outfile={}", out_file.display()));
    let (client_output, service_output) = run_command(client_command, Some(config_path))?;

    assert!(!client_output.status.success());
    assert_eq!(
        "pesign-client: signing failed: \"\"\n",
        String::from_utf8_lossy(&client_output.stderr)
    );
    assert!(service_output.status.success());
    let service_logs = String::from_utf8_lossy(&service_output.stderr);
    assert!(
        service_logs.contains("Sign command indicated success, but did not produce a signed file"),
        "{service_logs}"
    );

    Ok(())
}

#[test]
fn sign_command_spawn_failure() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let config = Config {
        total_request_timeout_secs: 2.try_into()?,
        sigul_request_timeout_secs: 1.try_into()?,
        sign_command: Some(SignCommand {
            command: output_dir.path().join("missing-command-to-sign-stuff"),
            arguments: vec![],
        }),
        keys: vec![Key {
            pesign_certificate_name: "whatever pesign asked for".to_string(),
            signing_key_name: "External signing key".to_string(),
            signing_certificate_name: "External signing certificate".to_string(),
            ..Key::default()
        }],
        ..Config::default()
    };
    let in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");
    let out_file = output_dir.path().join("signed.efi");
    let config_path = output_dir.path().join("config.toml");
    std::fs::write(&config_path, config.to_string())?;

    let key = config.keys.first().unwrap();
    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg(format!("--token={}", key.pesign_token_name))
        .arg(format!("--certificate={}", key.pesign_certificate_name))
        .arg(format!("--infile={}", in_file.display()))
        .arg(format!("--outfile={}", out_file.display()));
    let (client_output, service_output) = run_command(client_command, Some(config_path))?;

    assert!(!client_output.status.success());
    assert_eq!(
        "pesign-client: signing failed: \"\"\n",
        String::from_utf8_lossy(&client_output.stderr)
    );
    assert!(service_output.status.success());
    let service_logs = String::from_utf8_lossy(&service_output.stderr);
    assert!(service_logs.contains("Failed to spawn command"));
    assert!(service_logs.contains("missing-command"));

    Ok(())
}

#[test]
fn sign_command_times_out() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let config = Config {
        total_request_timeout_secs: 2.try_into()?,
        sigul_request_timeout_secs: 1.try_into()?,
        sign_command: Some(SignCommand {
            command: "/bin/bash".into(),
            arguments: vec!["-c".to_string(), "exec sleep 30".to_string()],
        }),
        keys: vec![Key {
            pesign_certificate_name: "whatever pesign asked for".to_string(),
            signing_key_name: "External signing key".to_string(),
            signing_certificate_name: "External signing certificate".to_string(),
            ..Key::default()
        }],
        ..Config::default()
    };
    let in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");
    let out_file = output_dir.path().join("signed.efi");
    let config_path = output_dir.path().join("config.toml");
    std::fs::write(&config_path, config.to_string())?;

    let key = config.keys.first().unwrap();
    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg(format!("--token={}", key.pesign_token_name))
        .arg(format!("--certificate={}", key.pesign_certificate_name))
        .arg(format!("--infile={}", in_file.display()))
        .arg(format!("--outfile={}", out_file.display()));
    let (client_output, service_output) = run_command(client_command, Some(config_path))?;

    assert!(!client_output.status.success());
    assert_eq!(
        "pesign-client: signing failed: \"\"\n",
        String::from_utf8_lossy(&client_output.stderr)
    );
    assert!(service_output.status.success());
    let service_logs = String::from_utf8_lossy(&service_output.stderr);
    assert!(service_logs.contains("Signing request timed out; retrying..."));

    Ok(())
}

#[test]
fn sign_command_retry_starts_clean() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let attempts = output_dir.path().join("attempts");
    let config = Config {
        total_request_timeout_secs: 10.try_into()?,
        sigul_request_timeout_secs: 3.try_into()?,
        sign_command: Some(SignCommand {
            command: "/bin/bash".into(),
            arguments: vec![
                "-c".to_string(),
                r#"
                set -e

                # The input file lives outside this tempdir in the test
                # so it's a hacky way to preserve state across runs.
                if [[ ! -f "$1" ]]; then
                    printf '%s\n' "$PWD" > "$1"
                    cp unsigned_file "${1}.unsigned"
                    printf 'modified input' > unsigned_file
                    printf 'stale output' > signed_file
                    touch extra_file
                    exit 1
                fi

                printf '%s\n' "$PWD" >> "$1"
                [[ ! -e signed_file ]]
                [[ ! -e extra_file ]]
                cmp unsigned_file "${1}.unsigned"
                cp unsigned_file signed_file
            "#
                .to_string(),
                "sign-command-test".to_string(),
                attempts.to_str().unwrap().to_string(),
            ],
        }),
        keys: vec![Key {
            pesign_certificate_name: "whatever pesign asked for".to_string(),
            signing_key_name: "External signing key".to_string(),
            signing_certificate_name: "External signing certificate".to_string(),
            ..Key::default()
        }],
        ..Config::default()
    };
    let in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");
    let out_file = output_dir.path().join("signed.efi");
    let config_path = output_dir.path().join("config.toml");
    std::fs::write(&config_path, config.to_string())?;

    let key = config.keys.first().unwrap();
    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg(format!("--token={}", key.pesign_token_name))
        .arg(format!("--certificate={}", key.pesign_certificate_name))
        .arg(format!("--infile={}", in_file.display()))
        .arg(format!("--outfile={}", out_file.display()));
    let (client_output, service_output) = run_command(client_command, Some(config_path))?;

    assert!(client_output.status.success());
    assert!(service_output.status.success());
    assert_eq!(std::fs::read(&out_file)?, std::fs::read(&in_file)?);
    let attempts = std::fs::read_to_string(attempts)?;
    let command_dirs: Vec<_> = attempts.lines().collect();
    assert_eq!(command_dirs.len(), 2);
    assert_ne!(command_dirs.first(), command_dirs.last());
    for command_dir in command_dirs {
        assert!(!Path::new(command_dir).exists());
    }

    Ok(())
}

#[test]
fn sign_command_invalid_signature_fails() -> Result<()> {
    let output_dir = tempfile::tempdir()?;
    let signing_key = generate_signing_keys(output_dir.path())?;
    let config = Config {
        total_request_timeout_secs: 10.try_into()?,
        sigul_request_timeout_secs: 3.try_into()?,
        sign_command: Some(SignCommand {
            command: "/bin/bash".into(),
            arguments: vec!["-c".to_string(), "cp unsigned_file signed_file".to_string()],
        }),
        keys: vec![Key {
            pesign_certificate_name: "whatever pesign asked for".to_string(),
            signing_key_name: "External signing key".to_string(),
            signing_certificate_name: "External signing certificate".to_string(),
            verification_certificate_file: Some(signing_key.certificate),
            ..Key::default()
        }],
        ..Config::default()
    };
    let in_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/x86_64-unknown-uefi/debug/sample-uefi.efi");
    let out_file = output_dir.path().join("signed.efi");
    let config_path = output_dir.path().join("config.toml");
    std::fs::write(&config_path, config.to_string())?;

    let key = config.keys.first().unwrap();
    let mut client_command = Command::new("pesign-client");
    client_command
        .arg("--sign")
        .arg(format!("--token={}", key.pesign_token_name))
        .arg(format!("--certificate={}", key.pesign_certificate_name))
        .arg(format!("--infile={}", in_file.display()))
        .arg(format!("--outfile={}", out_file.display()));
    let (client_output, service_output) = run_command(client_command, Some(config_path))?;

    assert!(!client_output.status.success());
    assert_eq!(
        "pesign-client: signing failed: \"\"\n",
        String::from_utf8_lossy(&client_output.stderr)
    );
    assert!(service_output.status.success());
    let service_logs = String::from_utf8_lossy(&service_output.stderr);
    assert!(service_logs.contains("PE file is not signed as expected!"));

    Ok(())
}
