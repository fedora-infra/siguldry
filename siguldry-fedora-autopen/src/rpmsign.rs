// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.

//! Handler for RPM signing.

use std::{
    collections::HashMap, fs::Permissions, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc,
    time::Duration,
};

use anyhow::Context;
use openssl::hash::{Hasher, MessageDigest};
use serde::{Deserialize, Serialize};
use siguldry::protocol::{Certificate, Key};
use tempfile::TempPath;
use tokio::{
    io::{AsyncWriteExt, BufWriter},
    process::Command,
    sync::{Semaphore, TryAcquireError},
    task::JoinSet,
};
use tracing::{Instrument, Level, instrument};

use crate::{
    PgpConfig, SignContext,
    config::{Config, Ima, OpenPgpKey, ResignTag, SigningTool},
    koji::{KojiHandle, KojiOps, Rpm},
};

const MB: usize = 1024 * 1024;

/// This is the koji_fedoramessaging.tag.TagV1 schema sent by Koji.
///
/// This message is emitted when Koji tags a build.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BuildsysTag {
    /// The build ID
    build_id: i64,
    /// The package name
    name: String,
    /// The tag ID
    tag_id: i64,
    /// Distinguish between messages from primary and secondary koji
    instance: String,
    /// Name of the tag, if it has one.
    ///
    /// The schema indicates this can be null, but since we require a tag
    /// name to operate, this isn't an optional field.
    tag: String,
    /// The name of the user that triggered the build.
    user: String,
    /// The version of the build.
    version: String,
    /// The name of the package owner.
    owner: String,
    /// The release number of the package.
    release: String,
}

/// Re-sign a Koji tag.
///
/// This is typically run as a task along side the AMQP consumer. It co-operates with the
/// configured concurrency and storage limits and when contention occurs, it backs off so
/// the AMQP consumer has priority.
#[instrument(skip_all, name = "koji_mass_resign")]
pub async fn resign_tags<K: crate::koji::KojiOps>(signing_context: SignContext<K>) {
    // Derive a concurrency semaphore from the real concurrency limit; we'll use this to avoid
    // spinning on the real one later. This is a little hacky but it should work reasonably well.
    let resign_concurrency = Arc::new(Semaphore::new(
        signing_context.koji_signer.concurrency.available_permits(),
    ));
    // For each entry in the config for a tag to re-sign, we slowly crawl the tag, forever.
    loop {
        let mut resign_tag_tasks = JoinSet::new();
        for tag in signing_context.config.koji.resign_tags.iter() {
            tracing::info!(tag.name, ?tag.openpgp_keys, ?tag.file_signing_key, "Beginning mass re-signing operation");
            let signer = signing_context.koji_signer.clone();
            resign_tag_tasks.spawn(
                signer
                    .sign_tag(tag.clone(), Arc::clone(&resign_concurrency))
                    .instrument(tracing::Span::current()),
            );
        }

        // Maybe we should grant some time to outstanding tasks, but eh...
        while let Some(result) = tokio::select! {
            result = resign_tag_tasks.join_next() => {
                result
            }
            _ = signing_context.halt_token.cancelled() => {
                tracing::info!("Shutdown signal received by the Koji re-signing task; halting");
                return;
            }
        } {
            // The task logs its return so we only report join errors here.
            if let Some(error) = result.err() {
                tracing::error!(?error, "Tokio failed to join the tag signing task");
            }
        }

        // Put a little break between iterations.
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

#[derive(Clone)]
pub struct KojiSigner<K: KojiOps = KojiHandle> {
    config: Arc<Config>,
    pgp_home: Arc<PgpConfig>,
    signing_keys: Arc<HashMap<String, Key>>,
    http_client: reqwest::Client,
    koji: K,
    concurrency: Arc<Semaphore>,
    storage_limit: Option<Arc<Semaphore>>,
}

impl<K: KojiOps> KojiSigner<K> {
    pub fn new(
        config: Arc<Config>,
        concurrency: Arc<Semaphore>,
        storage_limit: Option<Arc<Semaphore>>,
        pgp_home: Arc<PgpConfig>,
        signing_keys: Arc<HashMap<String, Key>>,
        http_client: reqwest::Client,
        koji: K,
    ) -> Self {
        Self {
            config,
            pgp_home,
            signing_keys,
            http_client,
            koji,
            concurrency,
            storage_limit,
        }
    }

    fn openpgp_cert(&self, signing_key: &OpenPgpKey) -> anyhow::Result<&Certificate> {
        self.signing_keys
            .get(&signing_key.siguldry_key)
            .and_then(|key| {
                key.certificates
                    .iter()
                    .find(|cert| cert.name == signing_key.siguldry_openpgp_cert)
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Failed to find the OpenPGP certificate {} for signing key {}",
                    signing_key.siguldry_openpgp_cert,
                    signing_key.siguldry_key
                )
            })
    }

    /// Sort the short key IDs for a stable Koji label without changing signing order.
    /// Derive the Koji "sigkey" from the signing certificate
    ///
    /// Koji historically identified signing keys by the last 4 bytes of the OpenPGP Key ID,
    /// hex-encoded, which is just the last 8 characters of the fingerprint. In 1.36, it
    /// supports an arbitrary label as long as it's lower-case, and doesn't include "/" or
    /// ".".
    ///
    /// We'll stick with the theme of fingerprint suffixes, but when multiple keys are used
    /// to sign, it's all of them joined by "-", sorted alphabetically.
    fn koji_sigkey(&self, keys: &[OpenPgpKey]) -> anyhow::Result<String> {
        if keys.is_empty() {
            return Err(anyhow::anyhow!(
                "Tag must have at least one OpenPGP signing key"
            ));
        }

        let mut ids = keys
            .iter()
            .map(|key| {
                let cert = self.openpgp_cert(key)?;
                Ok(cert
                    .fingerprint
                    .chars()
                    .skip(cert.fingerprint.chars().count() - 8)
                    .map(|c| c.to_ascii_lowercase())
                    .collect())
            })
            .collect::<Result<Vec<String>, anyhow::Error>>()?;
        ids.sort();
        Ok(ids.join("-"))
    }

    #[instrument(skip(self, build), err(level = Level::WARN), fields(build.id = build.build_id, tag.id = build.tag_id))]
    pub async fn sign(&self, build: BuildsysTag) -> anyhow::Result<()> {
        // Skip any Koji messages from instances other than the configured one, and if the
        // message references a tag we aren't configured for.
        if self.config.koji.instance != build.instance {
            tracing::info!(
                "Skipping message from Koji instance {}; we only sign {}",
                &build.instance,
                &self.config.koji.instance
            );
            return Ok(());
        }
        if self.config.koji.match_tag(&build.tag).is_none() {
            tracing::info!(build.tag, "Build tag is not configured for auto-signing");
            return Ok(());
        }

        let koji_build = self.koji.build_info(build.build_id).await?;
        let latest_event = if let Some(event) = koji_build.active_tag() {
            event
        } else {
            tracing::error!("The tag_listing for the build contained no events");
            // TODO: is this normal, do we retry or skip?
            return Err(anyhow::anyhow!("Failed to find tag history for the build"));
        };

        // Look up the tag rule for this event. If none matches, this isn't a
        // build we autosign. We've checked above against the tag in the message, but
        // we double check here after querying Koji on the current state of the build.
        let (tag, tag_to) =
            if let Some(matched) = self.config.koji.match_tag(&latest_event.tag_name) {
                matched
            } else {
                tracing::error!(
                    build.tag,
                    latest_event.tag_name,
                    "The build's latest event tag is not configured for auto-signing"
                );
                return Ok(());
            };
        let tag_from = latest_event.tag_name.clone();
        if !tag
            .trusted_taggers
            .iter()
            .any(|trusted| trusted == &latest_event.creator_name)
        {
            tracing::warn!(
                trusted_taggers=?tag.trusted_taggers,
                tagger=latest_event.creator_name,
                "Build tag is configure for auto-signing, but build was tagged by an untrusted user: skipping"
            );
            return Ok(());
        }

        tracing::info!(
            build.name,
            build.version,
            build.release,
            rpms_in_build = koji_build.rpms.len(),
            tag_event_creator = latest_event.creator_name,
            "Signing build {} tagged into tag {} on koji instance {}",
            koji_build.id,
            build.tag,
            build.instance
        );

        // All permissions checks are done; set up the signing environment
        let temp_dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .prefix(&format!("rpm-build-{}-", build.build_id))
            .rand_bytes(16)
            .tempdir_in(&self.config.rpm.working_directory)
            .inspect_err(|error| {
                tracing::error!(
                    ?error,
                    "Failed to make temporary directory inside {:?}",
                    self.config.rpm.working_directory,
                );
            })?;

        let sigkey = self.koji_sigkey(&tag.openpgp_keys)?;
        let rpm_ids = koji_build.rpms.iter().map(|r| r.id).collect::<Vec<_>>();
        let mut signing_tasks = tokio::task::JoinSet::new();
        for rpm in koji_build.rpms.into_iter().filter(|rpm| {
            if rpm.existing_sigkeys.contains(&sigkey) {
                // In the event this build has been partially signed, only process ones without
                // a signature from the configured key ID.
                tracing::debug!(
                    sigkey,
                    rpm.id,
                    rpm.draft,
                    rpm.name,
                    rpm.epoch,
                    rpm.version,
                    rpm.release,
                    rpm.arch,
                    "Skipping RPM since it already has this signature header"
                );
                false
            } else {
                true
            }
        }) {
            let task_signer = self.clone();
            let target_dir = temp_dir.path().to_path_buf();

            let rpm_size_in_mb = rpm.size >> 20;
            if let Some(storage_limit) = self.config.rpm.storage_limit_mb
                && rpm.size > (storage_limit * MB).try_into()?
            {
                crate::metrics_utils::rpms_failed().increment(1);
                return Err(anyhow::anyhow!(
                    "RPM is larger ({} MiB) than the configured storage limit ({} MiB) and cannot be signed",
                    rpm.size >> 20,
                    storage_limit
                ));
            }

            // Acquire a signing permit before spawning the task so that large builds with hundreds or
            // thousands of packages don't get in line all at the same time. This does mean for big build
            // the total signing time will be larger, but won't inconvenient the majority of builds and
            // other signing requests that need only a few signatures.
            let signing_permit = Arc::clone(&self.concurrency).acquire_owned().await?;
            let storage_permit =
                if let Some(storage_limit) = task_signer.storage_limit.as_ref().map(Arc::clone) {
                    let permit_count = rpm_size_in_mb
                        .max(1)
                        .try_into()
                        .expect("RPMs larger than 4 PiB aren't supported");
                    let permit = storage_limit.acquire_many_owned(permit_count).await?;
                    Some(permit)
                } else {
                    None
                };

            let openpgp_keys = tag.openpgp_keys.clone();
            let expected_sigkey = sigkey.clone();
            let file_signing_key = tag.file_signing_key.clone();
            signing_tasks.spawn(
                async move {
                    let _signing_permit = signing_permit;
                    let _storage_permit = storage_permit;
                    call_rpmsign(
                        task_signer,
                        target_dir,
                        rpm,
                        expected_sigkey,
                        openpgp_keys,
                        file_signing_key,
                    )
                    .await
                }
                .instrument(tracing::Span::current()),
            );
        }

        // Wait for all the signatures to complete and, if all succeed, move the build over.
        // In the event that some fail we return the error and retry later, we'll skip over
        // any RPM that already has the requested sigkey, so we'll keep making forward
        // progress.
        //
        // We use join_next() for more accurate metrics reporting over join_all()
        let mut rpm_failed = 0_u32;
        while let Some(task) = signing_tasks.join_next().await {
            match task {
                Ok(Ok(())) => {}
                Ok(Err(_error)) => {
                    rpm_failed += 1;
                }
                Err(error) => {
                    tracing::error!(?error, "RPM signing task panicked!");
                    crate::metrics_utils::rpms_failed().increment(1);
                    rpm_failed += 1;
                }
            }
        }
        if rpm_failed > 0 {
            return Err(anyhow::anyhow!(
                "{} RPM signing tasks failed and will be retried later",
                rpm_failed
            ));
        }

        // Now that all signatures are uploaded, request Koji write out an RPM copy with the signature
        // We want to do this separately from the signing task so that if it fails, we don't resign
        // and attempt to upload another signature for the RPM.
        for id in rpm_ids {
            self.koji.write_signed_rpm(id, sigkey.clone()).await?;
        }

        tracing::info!(
            sigkey,
            tag_from,
            tag_to,
            "All RPMs successfully signed; sending build move request to Koji"
        );
        self.koji
            .move_build(build.build_id, sigkey.clone(), tag_from, tag_to)
            .await
            .with_context(|| {
                format!(
                    "All RPMs in {} have sigkey {}, but moving the build to the new tag failed",
                    build.build_id, sigkey
                )
            })?;

        // This won't catch cleanup failures where the drop happens in prior error paths
        let path = temp_dir.path().display().to_string();
        if let Err(error) = temp_dir.close() {
            tracing::error!(
                ?error,
                path,
                "Temporary directory used for RPMs failed to clean up"
            );
        }

        Ok(())
    }

    #[instrument(skip_all, ret, fields(tag.name = tag.name))]
    async fn sign_tag(
        self,
        tag: ResignTag,
        resign_concurrency: Arc<Semaphore>,
    ) -> anyhow::Result<()> {
        let temp_dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .prefix(&format!("re-sign-tag-{}-", tag.name))
            .rand_bytes(16)
            .tempdir_in(&self.config.rpm.working_directory)
            .inspect_err(|error| {
                tracing::error!(
                    ?error,
                    "Failed to make temporary directory inside {:?}",
                    self.config.rpm.working_directory,
                );
            })?;

        let sigkey = self.koji_sigkey(&tag.openpgp_keys)?;
        let mut signing_tasks = tokio::task::JoinSet::new();

        while let Ok(Some(chunk)) = self.koji.rpms_to_sign_in_tag(&tag.name, &sigkey).await {
            for rpm in chunk.rpms_to_sign {
                let work_dir = temp_dir.path().to_path_buf();
                let task_signer = self.clone();
                let openpgp_keys = tag.openpgp_keys.clone();
                let expected_sigkey = sigkey.clone();
                let file_signing_key = tag.file_signing_key.clone();
                let rpm_size_in_mb = rpm.size >> 20;
                if let Some(storage_limit) = self.config.rpm.storage_limit_mb
                    && rpm.size > (storage_limit * MB).try_into()?
                {
                    crate::metrics_utils::rpms_failed().increment(1);
                    return Err(anyhow::anyhow!(
                        "RPM is larger ({} MiB) than the configured storage limit ({} MiB) and cannot be signed",
                        rpm.size >> 20,
                        storage_limit
                    ));
                }

                // Not-very-clever rate limit ahead.
                //
                // When there's a large number of builds that need signing and the signing and/or storage semaphores are
                // all empty, we don't want to clog them up with lower-priority background tag signing. We avoid the async
                // acquire() APIs because to do so would mean that we would join the queue of tasks waiting for a permit.
                //
                // Instead, we first acquire our "fake" semaphore so that when it's just the re-sign task and the service is
                // otherwise quiet, we don't spin waiting for ourselves. After we have our internal semaphore, we poll the
                // real semaphores at a modest interval until things are quiet enough for there to be spare permits.
                //
                // This means that we'll use all available signing resources when there are no builds, and stop dispatching
                // requests once permits are exhausted. Builds _do_ use the acquire() flavor so they should be first to get
                // permits as they become available.
                //
                // This is probably a good-enough approach to balance responsiveness with re-sign throughput, but alternatives
                // like a second set of semaphores that ensure some percent of capacity remains available could be used.
                let resign_permit = Arc::clone(&resign_concurrency).acquire_owned().await?;
                let (signing_permit, storage_permit) = loop {
                    let signing_permit =
                        match Arc::clone(&task_signer.concurrency).try_acquire_owned() {
                            Ok(signing_permit) => signing_permit,
                            Err(TryAcquireError::NoPermits) => {
                                tracing::info!("No free concurrency permits available to sign tag");
                                tokio::time::sleep(Duration::from_secs(15)).await;
                                continue;
                            }
                            Err(TryAcquireError::Closed) => {
                                return Err(anyhow::anyhow!("Concurrency semaphore is closed"));
                            }
                        };
                    let storage_permit = if let Some(storage_limit) = &task_signer.storage_limit {
                        let permit_count = rpm_size_in_mb
                            .max(1)
                            .try_into()
                            .expect("RPMs larger than 4 PiB aren't supported");
                        match Arc::clone(storage_limit).try_acquire_many_owned(permit_count) {
                            Ok(storage_permit) => Some(storage_permit),
                            Err(TryAcquireError::NoPermits) => {
                                drop(signing_permit);
                                tracing::info!("No free storage permits available to sign tag");
                                tokio::time::sleep(Duration::from_secs(15)).await;
                                continue;
                            }
                            Err(TryAcquireError::Closed) => {
                                return Err(anyhow::anyhow!("Storage semaphore is closed"));
                            }
                        }
                    } else {
                        None
                    };

                    break (signing_permit, storage_permit);
                };

                signing_tasks.spawn(
                    async move {
                        let _active_guard =
                            Gauge::increment(crate::metrics_utils::rpms_resign_active(), 1_f64);
                        let _resign_permit = resign_permit;
                        let _signing_permit = signing_permit;
                        let _storage_permit = storage_permit;
                        call_rpmsign(
                            task_signer,
                            work_dir,
                            rpm,
                            expected_sigkey,
                            openpgp_keys,
                            file_signing_key,
                        )
                        .await
                    }
                    .instrument(tracing::Span::current()),
                );

                // Drain any finished tasks
                while let Some(result) = signing_tasks.try_join_next() {
                    if let Some(error) = result.err() {
                        tracing::error!(?error, "Tokio failed to join the tag signing task");
                        crate::metrics_utils::rpms_failed().increment(1);
                    }
                }
            }
        }

        // A bit of repeating ourselves to properly report metrics and ensure all pending tasks
        // finish before we return since otherwise they'll be aborted quietly when the JoinSet drops.
        if let Some(result) = signing_tasks.join_next().await
            && let Some(error) = result.err()
        {
            tracing::error!(?error, "Tokio failed to join the tag signing task");
            crate::metrics_utils::rpms_failed().increment(1);
        }

        Ok(())
    }
}

async fn call_rpmsign<K: KojiOps>(
    task_signer: KojiSigner<K>,
    target_dir: PathBuf,
    rpm: Rpm,
    expected_sigkey: String,
    openpgp_keys: Vec<OpenPgpKey>,
    file_signing_key: Option<Ima>,
) -> anyhow::Result<()> {
    match inner_call_rpmsign(
        task_signer,
        target_dir,
        rpm,
        expected_sigkey,
        openpgp_keys,
        file_signing_key,
    )
    .await
    {
        Ok(()) => {
            tracing::trace!("RPM signing completed successfully");
            crate::metrics_utils::rpms_signed().increment(1);
            Ok(())
        }
        Err(error) => {
            tracing::warn!(%error, "RPM signing task failed");
            crate::metrics_utils::rpms_failed().increment(1);
            Err(error)
        }
    }
}

/// Issue the call(s) to rpmsign.
///
/// Warning: This function does not handle acquiring the proper permits or metrics,
/// and should not be called directly.
#[instrument(name = "rpm", err, skip_all, fields(rpm.id = rpm.id))]
async fn inner_call_rpmsign<K: KojiOps>(
    task_signer: KojiSigner<K>,
    target_dir: PathBuf,
    rpm: Rpm,
    expected_sigkey: String,
    openpgp_keys: Vec<OpenPgpKey>,
    file_signing_key: Option<Ima>,
) -> anyhow::Result<()> {
    let _active_guard = Gauge::increment(crate::metrics_utils::rpms_active(), 1_f64);
    let commands = rpmsign_commands(&task_signer, &openpgp_keys, file_signing_key.as_ref())?;
    let path = download(&task_signer.http_client, target_dir, &rpm).await?;

    for mut command in commands {
        command.arg(&path);
        run_rpmsign(command).await?;
    }
    tracing::info!(
        rpm.id,
        rpm.name,
        rpm.epoch = rpm.epoch.unwrap_or(0),
        rpm.version,
        rpm.release,
        rpm.arch,
        ?openpgp_keys,
        siguldry_key_ima = file_signing_key
            .as_ref()
            .map(|ima| ima.siguldry_key.as_str()),
        "Successfully signed RPM"
    );

    task_signer
        .koji
        .add_signature(rpm.id, expected_sigkey, path.to_path_buf())
        .await
        .context("Signing succeeded, but adding the signature to Koji failed")?;

    let _ = path.close().inspect_err(|error| {
        tracing::error!(?error, "Failed to remove RPM after signing");
    });

    Ok(())
}

/// Build a set of signing commands based on the key configuration.
///
/// In order to avoid repeated IMA signatures, it's important that the argument
/// is only present for one signing request and excluded later as rpmsign removes
/// the old signatures even if it's the same key/cert.
fn rpmsign_commands<K: KojiOps>(
    signer: &KojiSigner<K>,
    openpgp_keys: &[OpenPgpKey],
    file_signing_key: Option<&Ima>,
) -> anyhow::Result<Vec<Command>> {
    if openpgp_keys.is_empty() {
        return Err(anyhow::anyhow!(
            "There needs to be at least one OpenPGP signing key"
        ));
    }

    let mut commands = Vec::with_capacity(openpgp_keys.len());
    for (index, key) in openpgp_keys.iter().enumerate() {
        let fingerprint = &signer.openpgp_cert(key)?.fingerprint;
        let gpg_home = signer
            .pgp_home
            .gpg_homedirs
            .get(fingerprint)
            .ok_or_else(|| {
                anyhow::anyhow!("OpenPGP fingerprint {fingerprint} missing from gpg homedirs!")
            })?;
        let mut command = Command::new("rpmsign");
        command
            .kill_on_drop(true)
            .env_clear()
            .env(
                "LIBSIGULDRY_PKCS11_PROXY_PATH",
                &signer.config.siguldry.client_proxy_socket,
            )
            .env("OPENSSL_CONF", &signer.pgp_home.openssl_config)
            .env("GNUPGHOME", gpg_home)
            .env("SEQUOIA_HOME", &signer.pgp_home.sq_homedir)
            .arg(if index == 0 { "--resign" } else { "--addsign" })
            .arg(format!("--key-id={fingerprint}"));
        // This shouldn't matter as Fedora 46 is moving to v6, but in case that slips...
        if openpgp_keys.len() > 1 {
            command.arg("--rpmv6");
        }
        // Only does something if there's not already a v4 compatible signature AND the
        // key algorithm is RSA, EcDSA, or EdDSA.
        if signer.config.rpm.with_rpmv4 {
            command.arg("--rpmv4");
        }
        match signer.config.rpm.signing_tool {
            SigningTool::Sq => command.arg("--define").arg("_openpgp_sign sq"),
            SigningTool::Gpg => command
                .arg("--define")
                .arg("_openpgp_sign gpg")
                .arg("--define")
                .arg("_gpg_sign_cmd_extra_args --batch --pinentry-mode cancel"),
        };
        commands.push(command);
    }

    if let Some(file_signing_key) = file_signing_key {
        let key = signer
            .signing_keys
            .get(&file_signing_key.siguldry_key)
            .context("The referenced IMA key couldn't be found!")?;
        let cert = key
            .certificates
            .iter()
            .find(|c| c.name == file_signing_key.siguldry_x509_cert)
            .context("The referenced IMA certificate couldn't be found!")?;
        let cert = openssl::x509::X509::from_pem(cert.certificate.as_bytes())?;
        let keyid = cert
            .subject_key_id()
            .ok_or_else(|| {
                anyhow::anyhow!("IMA certificate is missing a Subject Key Identifier extension")
            })?
            .as_slice()
            .last_chunk::<4>()
            .map(|b| u32::from_be_bytes(*b))
            .ok_or_else(|| {
                anyhow::anyhow!("IMA certificate's Subject Key Identifier is too short")
            })?;

        let first = commands.first_mut().context("No OpenPGP signing keys")?;
        first
            .arg("--signfiles")
            .arg("--fskpath")
            .arg(format!(
                "pkcs11:model=Siguldry;token={};type=private",
                file_signing_key.siguldry_key
            ))
            .arg("--define")
            .arg(format!("_file_signing_key_id {keyid}"));
        tracing::debug!(
            siguldry_key = file_signing_key.siguldry_key,
            siguldry_cert = file_signing_key.siguldry_x509_cert,
            ima_keyid = keyid,
            "Signing RPM for IMA"
        );
    }

    Ok(commands)
}

async fn run_rpmsign(mut command: Command) -> anyhow::Result<()> {
    let sign_start_time = std::time::Instant::now();
    let output = command
        .output()
        .await
        .context("Failed to spawn rpmsign; is it installed?")?;
    let sign_time = sign_start_time.elapsed();
    crate::metrics_utils::rpms_sign_time().record(sign_time.as_secs() as f64);

    if !output.status.success() {
        // rpmsign for whatever reason dumps every IMA hash to stderr, so this could be
        // 10K lines of nothing interesting.
        let stderr = String::from_utf8_lossy(&output.stderr)
            .lines()
            .take(15)
            .collect::<String>();
        tracing::error!(
            exit_code = ?output.status.code(),
            stdout = %String::from_utf8_lossy(&output.stdout),
            %stderr,
            "Signing command failed: '{command:?}'",
        );

        return Err(anyhow::anyhow!("Failed to run rpmsign"));
    } else {
        tracing::debug!(
            signing_command = ?command,
            "Successfully ran signing command"
        );
    }

    Ok(())
}

#[instrument(skip_all, err(level = Level::WARN))]
async fn download(
    http_client: &reqwest::Client,
    dest_dir: PathBuf,
    rpm: &Rpm,
) -> anyhow::Result<TempPath> {
    let url = reqwest::Url::parse(&rpm.url)?;
    tracing::debug!(path = url.path(), "Attempting to download RPM from Koji");

    // The file is removed when destination is dropped
    let destination = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o600))
        .prefix("pkg-")
        .suffix(format!("-{}", rpm.filename()).as_str())
        .tempfile_in(&dest_dir)?;
    let (file, destination) = destination.into_parts();
    let mut file = BufWriter::new(tokio::fs::File::from_std(file));

    let mut response = http_client.get(url).send().await.inspect_err(|error| {
        tracing::warn!("HTTP request to download RPM failed: {:?}", error);
    })?;

    // If the final code is not 200-299, try again later
    if !response.status().is_success() {
        return Err(anyhow::anyhow!(
            "HTTP request status code is not a success: {}",
            response.status()
        ));
    }

    let content_length = response.content_length();
    tracing::debug!(content_length, rpm.size, "Response received");

    let mut bytes_written = 0;
    let mut digest = Hasher::new(MessageDigest::sha256())?;
    while let Some(chunk) = response.chunk().await? {
        let chunk_size = chunk.len();
        tracing::trace!(?destination, chunk_size, "Writing chunk to file");
        file.write_all(&chunk).await?;
        bytes_written += chunk_size;
        digest.update(&chunk)?;
    }
    file.shutdown().await?;
    drop(file);

    let expected_digest = hex::decode(&rpm.sha256sum)?;
    let actual_digest = digest.finish()?;
    let hex_checksum = hex::encode(actual_digest);
    if expected_digest.as_slice() != actual_digest.as_ref() {
        tracing::error!(
            expected_bytes = rpm.size,
            expected_checksum = rpm.sha256sum,
            actual_bytes = bytes_written,
            actual_checksum = hex_checksum,
            "RPM checksum mismatch"
        );
        return Err(anyhow::anyhow!(
            "Downloaded RPM checksum did not match advertised checksum"
        ));
    }
    tracing::info!(
        bytes_written,
        sha256sum = hex_checksum,
        rpm.name,
        rpm.epoch,
        rpm.version,
        rpm.release,
        "Completed RPM download"
    );

    Ok(destination)
}

// Track the storage used, approximately.
pub async fn approximate_storage_usage(
    working_directory: PathBuf,
    artifact_size_gauge: metrics::Gauge,
) {
    let interval = Duration::from_secs(5);
    loop {
        tokio::time::sleep(interval).await;

        let mut size_in_bytes: u64 = 0;
        let mut dirs = vec![working_directory.clone()];

        while let Some(dir) = dirs.pop() {
            let mut entries = match tokio::fs::read_dir(&dir).await {
                Ok(entries) => entries,
                Err(error) => {
                    tracing::debug!(?error, ?dir, "Failed to read directory for storage usage");
                    continue;
                }
            };
            while let Ok(Some(entry)) = entries.next_entry().await {
                match tokio::fs::symlink_metadata(entry.path()).await {
                    Ok(m) if m.is_symlink() => {}
                    Ok(m) if m.is_dir() => dirs.push(entry.path()),
                    Ok(m) => size_in_bytes += m.len(),
                    Err(error) => {
                        tracing::debug!(?error, ?entry, "Failed to read entry metadata");
                    }
                };
            }
        }

        tracing::debug!(
            size_in_bytes,
            ?working_directory,
            "Approximate storage usage"
        );
        artifact_size_gauge.set(size_in_bytes as f64);
    }
}

// Wrapper that decrements on drop.
struct Gauge {
    inner: metrics::Gauge,
    amount: f64,
}

impl Gauge {
    /// Increment the gauge by the given amount, then decrement by that amount on drop.
    fn increment(inner: metrics::Gauge, amount: f64) -> Self {
        inner.increment(amount);
        Self { inner, amount }
    }
}

impl Drop for Gauge {
    fn drop(&mut self) {
        self.inner.decrement(self.amount);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use siguldry::protocol::{Certificate, CertificateType, KeyAlgorithm};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use crate::{
        config::Tag,
        koji::{Build, StubKoji, TagEvent},
    };

    use super::*;

    /// Build a `signing_keys` map containing the `demo` key referenced by [`sample_tag`].
    fn demo_signing_keys() -> HashMap<String, Key> {
        let mut keys = HashMap::new();
        keys.insert(
            "demo".to_string(),
            Key {
                name: "demo".to_string(),
                key_algorithm: KeyAlgorithm::default(),
                handle: "demo-handle".to_string(),
                public_key: String::new(),
                certificates: vec![Certificate {
                    certificate: String::new(),
                    certificate_type: CertificateType::Pgp,
                    fingerprint: "C0000FFE".to_string(),
                    name: "demo-openpgp".to_string(),
                }],
                hybrid_key_name: None,
            },
        );
        keys
    }

    fn signer_with_keys(
        config: Config,
        koji: StubKoji,
        signing_keys: HashMap<String, Key>,
    ) -> KojiSigner<StubKoji> {
        let http_client = reqwest::Client::builder().build().unwrap();
        let pgp_home = PgpConfig {
            openssl_config: PathBuf::new(),
            sq_homedir: PathBuf::new(),
            gpg_homedirs: signing_keys
                .values()
                .flat_map(|key| &key.certificates)
                .map(|cert| (cert.fingerprint.clone(), PathBuf::from(&cert.fingerprint)))
                .collect(),
        };
        KojiSigner::new(
            Arc::new(config),
            Arc::new(Semaphore::new(4)),
            None,
            Arc::new(pgp_home),
            Arc::new(signing_keys),
            http_client,
            koji,
        )
    }

    fn sample_tag(from: &str, to: &str) -> Tag {
        Tag {
            from: from.to_string(),
            to: to.to_string(),
            openpgp_keys: vec![OpenPgpKey {
                siguldry_key: "demo".to_string(),
                siguldry_openpgp_cert: "demo-openpgp".to_string(),
            }],
            file_signing_key: None,
            trusted_taggers: vec!["bodhi".to_string()],
            sidetags: None,
        }
    }

    #[test]
    fn rpmsign_commands_rejects_empty_key_list() -> anyhow::Result<()> {
        let signer = signer_with_keys(
            Config::default(),
            StubKoji::new(Build::default()),
            demo_signing_keys(),
        );
        let err = rpmsign_commands(&signer, &[], None).unwrap_err();
        assert_eq!(
            "There needs to be at least one OpenPGP signing key",
            err.to_string()
        );
        Ok(())
    }

    #[test]
    fn rpmsign_commands_signs_without_ima() -> anyhow::Result<()> {
        let signer = signer_with_keys(
            Config::default(),
            StubKoji::new(Build::default()),
            demo_signing_keys(),
        );
        let tag = sample_tag("from", "to");
        let commands = rpmsign_commands(&signer, &tag.openpgp_keys, None)?;
        assert_eq!(commands.len(), 1);
        assert!(
            !commands
                .iter()
                .any(|c| c.as_std().get_args().any(|arg| arg == "--signfiles"))
        );

        Ok(())
    }

    #[test]
    fn rpmsign_commands_multikey_single_ima_call() -> anyhow::Result<()> {
        let mut keys = demo_signing_keys();
        keys.insert(
            "second-key".to_string(),
            Key {
                name: "second-key".to_string(),
                key_algorithm: KeyAlgorithm::default(),
                handle: "abcd1234".to_string(),
                public_key: String::new(),
                certificates: vec![Certificate {
                    certificate: String::new(),
                    certificate_type: CertificateType::Pgp,
                    fingerprint: "EEEEFF0000C".to_string(),
                    name: "second-key-openpgp".to_string(),
                }],
                hybrid_key_name: None,
            },
        );
        let ima = Ima {
            siguldry_key: "ima-key".to_string(),
            siguldry_x509_cert: "ima-x509".to_string(),
        };
        // Based on evmctl --keyid-from-cert
        let expected_skid: u32 = 0xddcf_95bf;
        keys.insert(
            ima.siguldry_key.clone(),
            Key {
                name: ima.siguldry_key.clone(),
                key_algorithm: KeyAlgorithm::default(),
                handle: "ima-handle".to_string(),
                public_key: String::new(),
                certificates: vec![Certificate {
                    // It parses out the SKID so we need a real cert
                    certificate: include_str!(
                        "../../devel/creds/secure-boot-code-signing-cert.pem"
                    )
                    .to_string(),
                    certificate_type: CertificateType::X509,
                    fingerprint: String::new(),
                    name: ima.siguldry_x509_cert.clone(),
                }],
                hybrid_key_name: None,
            },
        );
        let signer = signer_with_keys(Config::default(), StubKoji::new(Build::default()), keys);
        let mut tag = sample_tag("from", "to");
        tag.openpgp_keys.push(OpenPgpKey {
            siguldry_key: "second-key".to_string(),
            siguldry_openpgp_cert: "second-key-openpgp".to_string(),
        });
        let commands = rpmsign_commands(&signer, &tag.openpgp_keys, Some(&ima))?;
        assert_eq!(commands.len(), 2);
        assert_eq!(
            commands
                .iter()
                .filter(|c| c.as_std().get_args().any(|arg| arg == "--signfiles"))
                .count(),
            1,
            "There should be only one command with '--signfiles'",
        );
        assert!(commands.iter().any(|c| {
            c.as_std()
                .get_args()
                .any(|arg| arg == format!("_file_signing_key_id {expected_skid}").as_str())
        }));

        Ok(())
    }

    #[test]
    fn active_tag_returns_none_for_empty_history() {
        let build = Build::default();
        assert!(build.tag_history.is_empty());
        assert!(build.active_tag().is_none());
    }

    #[test]
    fn active_tag_returns_event_with_largest_create_event() {
        let build = Build {
            tag_history: vec![
                TagEvent {
                    create_event: 1,
                    creator_name: "nobody".into(),
                    tag_name: "old".into(),
                },
                TagEvent {
                    create_event: 5,
                    creator_name: "somebody".into(),
                    tag_name: "newest".into(),
                },
                TagEvent {
                    create_event: 3,
                    creator_name: "everybody".into(),
                    tag_name: "middle".into(),
                },
            ],
            ..Default::default()
        };

        let active = build.active_tag().unwrap();
        assert_eq!(active.create_event, 5);
        assert_eq!(active.tag_name, "newest");
        assert_eq!(active.creator_name, "somebody");
    }

    fn sample_build_msg(instance: &str) -> BuildsysTag {
        BuildsysTag {
            build_id: 0,
            name: "pkg".into(),
            tag_id: 1,
            instance: instance.into(),
            tag: "f45-signing-pending".into(),
            user: "bodhi".into(),
            version: "1".into(),
            owner: "owner".into(),
            release: "1.fc45".into(),
        }
    }

    fn keyless_signer(config: Config, koji: StubKoji) -> KojiSigner<StubKoji> {
        let http_client = reqwest::Client::builder().build().unwrap();
        let pgp_home = PgpConfig {
            openssl_config: PathBuf::new(),
            sq_homedir: PathBuf::new(),
            gpg_homedirs: HashMap::new(),
        };
        KojiSigner::new(
            Arc::new(config),
            Arc::new(Semaphore::new(4)),
            None,
            Arc::new(pgp_home),
            Arc::new(HashMap::new()),
            http_client,
            koji,
        )
    }

    #[tokio::test]
    async fn sign_returns_ok_when_no_tag_rule_matches() {
        let mut config = Config::default();
        config.koji.instance = "primary".into();
        config.koji.tags = vec![sample_tag("some-other-tag", "some-other-dest")];
        let stub = StubKoji::new(Build {
            tag_history: vec![TagEvent {
                create_event: 1,
                creator_name: "bodhi".into(),
                tag_name: "f45-signing-pending".into(),
            }],
            ..Default::default()
        });
        let signer = keyless_signer(config, stub);
        signer.sign(sample_build_msg("primary")).await.unwrap();
        assert!(signer.koji.signatures.lock().await.is_empty());
    }

    /// A missing signing key in the lookup table results in a useful error message
    #[tokio::test]
    async fn sign_is_missing_key() {
        let mut config = Config::default();
        config.rpm.working_directory = std::env::temp_dir();
        config.koji.instance = "primary".into();
        config.koji.tags = vec![sample_tag("f45-signing-pending", "f45-testing-pending")];
        let stub = StubKoji::new(Build {
            tag_history: vec![TagEvent {
                create_event: 1,
                creator_name: "bodhi".into(),
                tag_name: "f45-signing-pending".into(),
            }],
            ..Default::default()
        });
        let signer = keyless_signer(config, stub);
        let result = signer.sign(sample_build_msg("primary")).await.unwrap_err();
        assert_eq!(
            format!("{result}"),
            "Failed to find the OpenPGP certificate demo-openpgp for signing key demo"
        );
    }

    /// A bit of a weird case, but a build with no RPMs shouldn't crash
    #[tokio::test]
    async fn sign_no_rpms() {
        let mut config = Config::default();
        config.rpm.working_directory = std::env::temp_dir();
        config.koji.instance = "primary".into();
        config.koji.tags = vec![sample_tag("f45-signing-pending", "f45-testing-pending")];
        let stub = StubKoji::new(Build {
            tag_history: vec![TagEvent {
                create_event: 1,
                creator_name: "bodhi".into(),
                tag_name: "f45-signing-pending".into(),
            }],
            ..Default::default()
        });
        let signer = signer_with_keys(config, stub, demo_signing_keys());
        signer.sign(sample_build_msg("primary")).await.unwrap();
        assert!(signer.koji.signatures.lock().await.is_empty());
        let (_build_id, sigkey, from, to) = signer.koji.builds_moved.lock().await.pop().unwrap();

        assert_eq!(sigkey, "c0000ffe");
        assert_eq!(from, "f45-signing-pending");
        assert_eq!(to, "f45-testing-pending");
    }

    fn rpm_for(url: String, body: &[u8]) -> Rpm {
        let mut hasher = Hasher::new(MessageDigest::sha256()).unwrap();
        hasher.update(body).unwrap();
        let sha256sum = hex::encode(hasher.finish().unwrap());

        Rpm {
            id: 1,
            draft: false,
            epoch: None,
            name: "hello".into(),
            version: "1".into(),
            release: "1.fc45".into(),
            arch: "x86_64".into(),
            size: body.len() as u64,
            url,
            sha256sum,
            existing_sigkeys: vec![],
        }
    }

    #[tokio::test]
    async fn download_succeeds() -> anyhow::Result<()> {
        let body = b"hello, world".to_vec();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/hello.rpm"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&server)
            .await;

        let temp_dir = tempfile::tempdir()?;
        let client = reqwest::Client::builder().build()?;
        let rpm = rpm_for(format!("{}/hello.rpm", server.uri()), &body);

        let path = download(&client, temp_dir.path().to_path_buf(), &rpm).await?;

        assert!(path.exists());
        assert!(path.starts_with(temp_dir.path()));
        let metadata = tokio::fs::metadata(&path).await?;
        assert_eq!(metadata.mode() & 0o777, 0o600);
        let written = tokio::fs::read(&path).await?;
        assert_eq!(written, body);

        Ok(())
    }

    #[tokio::test]
    async fn download_checksum_mismatch_errors() -> anyhow::Result<()> {
        let body = b"hello, world".to_vec();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/hello.rpm"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&server)
            .await;

        let temp_dir = tempfile::tempdir()?;
        let client = reqwest::Client::builder().build()?;
        let mut rpm = rpm_for(format!("{}/hello.rpm", server.uri()), &body);
        rpm.sha256sum = "42".repeat(32);

        let error = download(&client, temp_dir.path().to_path_buf(), &rpm)
            .await
            .unwrap_err();
        assert!(
            format!("{error}")
                .contains("Downloaded RPM checksum did not match advertised checksum"),
            "unexpected error: {error}"
        );

        Ok(())
    }

    #[tokio::test]
    async fn download_http_5xx_errors() {
        let body = b"hello, world".to_vec();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/hello.rpm"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let temp_dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder().build().unwrap();
        let rpm = rpm_for(format!("{}/hello.rpm", server.uri()), &body);

        let _error = download(&client, temp_dir.path().to_path_buf(), &rpm)
            .await
            .unwrap_err();
    }
}
