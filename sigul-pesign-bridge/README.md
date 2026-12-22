[![Crates.io][crates-badge]][crates-url]
[![Documentation][docs-badge]][docs-url]
[![MIT licensed][mit-badge]][mit-url]
[![Build Status][actions-badge]][actions-url]

[crates-badge]: https://img.shields.io/crates/v/sigul-pesign-bridge.svg
[crates-url]: https://crates.io/crates/sigul-pesign-bridge
[docs-badge]: https://docs.rs/sigul-pesign-bridge/badge.svg
[docs-url]: https://docs.rs/sigul-pesign-bridge
[mit-badge]: https://img.shields.io/badge/license-MIT-blue.svg
[mit-url]: LICENSE
[actions-badge]: https://github.com/fedora-infra/siguldry/workflows/CI/badge.svg
[actions-url]:https://github.com/fedora-infra/siguldry/actions?query=workflow%3ACI

# sigul-pesign-bridge

Drop-in replacement for pesign's daemon that bridges pesign-client requests to a signing server.

The service provides a Unix socket at, by default, `/run/pesign/socket`. `pesign-client` can be used to connect to this socket and request signatures for PE applications. There are two ways requests can be handled. If the application has been compiled with the `sigul-client` feature flag, it can forward requests to a [sigul](https://pagure.io/sigul) signing server. Otherwise, you must define a signing command to run in the application configuration.

## Configuration

`sigul-pesign-bridge` configuration is provided via a TOML file. The current configuration (or the default, if none is provided) can be seen with:
```bash
sigul-pesign-bridge config
```

The configuration format with in-line documentation:

```toml
# An example configuration file for sigul-pesign-bridge.
#
# In order to use the service you will need to alter this as it requires
# the signing key names you're using, at a minimum. The service does not
# support configuration overrides so you must have a valid value for all
# non-optional configuration keys. All keys are required unless explicitly
# noted as optional.

# The total length of time (in seconds) to wait for a signing request to complete.
#
# The service will retry requests to the Sigul server until it succeeds or
# this timeout is reached, at which point it will signal to the pesign-client
# that the request failed. This must be a non-zero value.
total_request_timeout_secs = 600

# The timeout (in seconds) to wait for a response from the Sigul server.
#
# Requests that time out are retried until `total_request_timeout_secs` is reached.
# As such, this value should be several times smaller than `total_request_timeout_secs`.
sigul_request_timeout_secs = 60

# Configuration to connect to the Sigul server.
#
# If the application was configured without the 'sigul-client' feature flag, this section
# is not necessary.
[sigul]
# The hostname of the Sigul bridge; this is used to verify the bridge's
# TLS certificate.
bridge_hostname = "sigul-bridge.example.com"

# The port to connect to the Sigul bridge; the typical port is 44334.
bridge_port = 44334

# The hostname of the Sigul server; this is used to verify the server's
# TLS certificate.
server_hostname = "sigul-server.example.com"

# The username to use when authenticating with the Sigul bridge.
sigul_user_name = "sigul-client"

# The systemd credentials ID of the PEM-encoded private key file.
#
# This private key is the key that matches the `client_certificate` and is used to authenticate
# with the Sigul bridge. It is expected to be provided by systemd's "ImportCredential" or
# "LoadCredentialEncrypted" option.
#
# # Example
#
# To prepare the encrypted configuration:
#
# ```bash
# systemd-creds encrypt /secure/ramfs/private-key.pem /etc/credstore.encrypted/sigul.client.private_key
# ```
#
# This will produce an encrypted blob which will be decrypted by systemd at runtime.
private_key = "sigul.client.private_key.pem"

# The path to client certificate that matches the `private_key`.
client_certificate = "sigul.client.certificate.pem"

# The path to the certificate authority to use when verifying the Sigul bridge and Sigul
# server certificates.
ca_certificate = "sigul.ca_certificate.pem"

# Rather than using Sigul as the signing backend, run this command to produce a signature.
#
# This setting is optional if using the Sigul backend.
#
# # Command Interface
#
# The command interface is not particularly flexible, so it is likely you will want to use
# a shell script to wrap your actually signing tool.
#
# The command's current working directory contains a single file, "unsigned_file" which it must
# sign. It's acceptable for the command to modify "unsigned_file" if necessary (e.g. sign
# in-place).
#
# The command must create a file called "signed_file" which contains the signed version of
# "unsigned_file".
#
# The command is free to create any additional files within its working directory that it needs
# and it does not need to perform any clean-up itself.
#
# ## Environment Variables
#
# Environment variables set for the service process are passed through to the command. Additionally,
# the following environment variables are set, which map to the values of the [`Key`] configuration:
#
# - `PESIGN_TOKEN_NAME`: the `pesign_token_name` setting
# - `PESIGN_CERTIFICATE_NAME`: the `pesign_certificate_name` setting
# - `KEY_NAME`: the `signing_key_name` setting
# - `CERTIFICATE_NAME`: the `signing_certificate_name` setting
# - `PASSPHRASE_PATH`: Path to a systemd credential you may use to store the secret needed to access
#   the signing key. Depending on your tooling, this may not be necessary and can be set to anything
#   in the [`Key`]'s configuration.
#
# Environment variables are passed through from the service process. The stderr of the command is
# logged at WARN level, as is a non-zero exit code. The command must exit 0 to be considered
# successful.
[sign_command]
command = "/usr/bin/my-sign-command"
arguments = [
    "additional",
    "command",
    "arguments"
]

# A list of signing keys available for use.
#
# Each entry maps what pesign-client asks for to what the request is signed with. For example,
# with the first entry below, this command:
#
#     pesign-client --sign --token="OpenSC Card" --certificate="Signing Cert" ...
#
# is signed using the key "signing-key" and its certificate "codesigning". A request with a
# token and certificate pair that isn't listed here is rejected.
[[keys]]
# Matched against the pesign-client "--token" argument.
pesign_token_name = "OpenSC Card"

# Matched against the pesign-client "--certificate" argument.
pesign_certificate_name = "Signing Cert"

# The name of the key to sign with, as known to Sigul (or your sign command).
signing_key_name = "signing-key"

# The name of the certificate to sign with, as known to Sigul (or your sign command).
signing_certificate_name = "codesigning"

# The path to a file containing the Sigul passphrase to access the key.
#
# It is expected to be the ID used in the systemd encrypted credential.
passphrase_path = "sigul.signing-key.passphrase"

# A local copy of the signing certificate, used only to check the result; this setting is optional.
#
# If set, the service will validate the PE has been signed with the given certificate
# before returning the signed file to the client. This validation is done with the
# "sbverify" application, which must be installed to use this option.
verification_certificate_file = "/path/to/signing/certificate.pem"


# Additional signing keys can be specified.
[[keys]]
pesign_token_name = "OpenSC Card"
pesign_certificate_name = "Other Signing Cert"
signing_key_name = "other-signing-key"
signing_certificate_name = "other-codesigning"
passphrase_path = "sigul.other-signing-key.passphrase"
```

## Running

This document assumes the service is running under systemd using a unit file based off the one provided
at `sigul-pesign-bridge/sigul-pesign-bridge.service`. Some set up is required as the expectation is all
secrets are handled by systemd.

### Secrets

To start with, a few secrets need to be prepared. Refer to [systemd's
credentials documentation](https://systemd.io/CREDENTIALS/) for details.

For each signing key in Sigul, we should configure the passphrase needed to unlock it (the key access
password for the user):

```bash
# This will prompt you for both passwords.
systemd-ask-password | systemd-creds encrypt - /etc/credstore.encrypted/sigul.signing-key.passphrase
systemd-ask-password | systemd-creds encrypt - /etc/credstore.encrypted/sigul.other-signing-key.passphrase
```

The service expects passwords to be on a single line, terminated by a newline.
Anything after the newline is ignored.

In addition to the key access password, you should encrypt the private key used for client
authentication:

```bash
systemd-creds encrypt /secure/ramfs/private-key.pem /etc/credstore.encrypted/sigul.client.private_key
```

While not technically secrets, you can also store the client certificate and CA certificate as systemd
credentials, either encrypted in `/etc/credstore.encrypted/` or in `/etc/credstore/` as plaintext. They
should have names that start with `sigul.` as the systemd unit will automatically load any credential
starting with that prefix.

Now that the secrets are prepared, place your TOML configuration at
`/etc/sigul-pesign-bridge/config.toml`, which is the default set in the systemd
unit file.

Finally, start the service:

```bash
sudo systemctl enable --now sigul-pesign-bridge.service
```

## Signing

With the service running, you can now use it to sign PE files. The `--token` and `--certificate`
arguments must match the `pesign_token_name` and `pesign_certificate_name` settings of a configured key:

```bash
pesign-client --sign \
    --token="OpenSC Card" \
    --certificate="Signing Cert" \
    --infile=unsigned-application.efi \
    --outfile=signed-application.efi
```

The default setup requires that the user executing pesign-client be in the
`pesign` group.
