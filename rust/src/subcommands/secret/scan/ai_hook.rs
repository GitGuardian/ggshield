//! The hook: `ggshield secret scan ai-hook`.
//!
//! `main` calls [`run_hook`] for the exact `secret scan ai-hook` argv and hands
//! everything else to `ggshield-py`, so stdin is still untouched when we get
//! here.
//!
//! Same job as the Python command: read a hook event on stdin, decide what to
//! scan, ask GitGuardian, print the agent's verdict JSON, exit 0. Detection is
//! server-side, so this is transport and glue — no rules live here.
//!
//! Anything this binary cannot reproduce declines and fails open with a warning
//! rather than guessing — see `user_config`.

mod api;
mod binary_extensions;
mod censor;
mod claude_tool_output;
#[cfg(unix)]
mod codex_sqlite;
pub mod config;
mod context;
mod debounce;
pub mod error;
mod exclusion;
mod hash;
mod junie_logs;
mod kiro_session;
mod machine;
mod mcp;
mod message;
mod notify;
mod output;
mod payload;
mod probe;
mod quoted_command;
mod secure_file;
mod session_copies;
mod session_paths;
mod session_redact;
mod shadow;
mod status;
pub mod user_config;
mod verdict_cache;
mod verify;
mod vibe;
mod vibe_session;
mod vibe_store;

use crate::config::ConfigError;
use crate::dispatch::delegate_hook;
use crate::error::{Cause, Error};
use crate::exit_code::ExitCode;
use crate::subcommands::secret::scan::ai_hook::config::CredentialStoreError;
use user_config::{AI_HOOK_FAILURE_POLICY_ENV_VAR, AiHookFailurePolicy};

use std::io::Read;
use std::path::Path;
use std::time::Instant;

use output::{Emission, HookResult};
use payload::{EventType, Payload, Tool};

pub use api::ApiError;
pub use payload::HookInputError;

/// `MAX_READ_SIZE` in ai_hook.py.
const MAX_READ_SIZE: u64 = 10 * 1024 * 1024;

/// What the dispatcher must do once the hook has run.
enum Outcome {
    /// The event was handled — answered on stdout — and this is the exit code.
    Done(i32),
    /// A configuration the native hook knowingly does not implement: nothing has
    /// been printed and nothing decided, so `ggshield-py` must answer instead.
    ///
    /// `stdin` is the payload already read here, which the child cannot read
    /// again; `fallback_warning` is used only if handing over is impossible.
    Delegate {
        stdin: String,
        fallback_warning: Error,
    },
}

/// The native hook, handing over to `ggshield-py` for the configurations it does
/// not implement rather than failing open on them. Failing open is kept only for
/// a bundle whose launcher is missing or unrunnable.
pub fn run_native_hook() -> i32 {
    match run_hook() {
        Outcome::Done(code) => code,
        Outcome::Delegate {
            stdin,
            fallback_warning,
        } => match delegate_hook(&stdin) {
            Some(code) => code,
            None => fail_open(&stdin, fallback_warning),
        },
    }
}

/// Decode the hook event an agent wrote to our stdin.
///
/// U+FEFF is not White_Space, so `trim` leaves a BOM in place and the parser
/// then rejects the whole event. Agents on Windows can prefix one.
fn decode_payload(buffer: &[u8]) -> String {
    String::from_utf8_lossy(buffer)
        .trim_start_matches('\u{feff}')
        .trim()
        .to_string()
}

/// Run the hook end to end; the dispatcher acts on the outcome.
fn run_hook() -> Outcome {
    let mut buffer = Vec::new();
    let _ = std::io::stdin()
        .lock()
        .take(MAX_READ_SIZE)
        .read_to_end(&mut buffer);
    let stdin_content = decode_payload(&buffer);

    // An agent reads a non-zero exit with no JSON as "the hook is broken", so a
    // panic is treated as any other internal failure.
    let outcome = std::panic::catch_unwind(|| run(&stdin_content))
        .unwrap_or_else(|_| Err(Cause::Internal.into()));

    match outcome {
        Ok(code) => Outcome::Done(code),
        // Nothing has been written to stdout yet on this path, so the child owns
        // the whole answer: no double verdict, no half-printed JSON.
        Err(err) if matches!(err.cause(), Cause::Unsupported(_)) => Outcome::Delegate {
            stdin: stdin_content,
            fallback_warning: err,
        },
        Err(err) => Outcome::Done(handle_error(&stdin_content, err)),
    }
}

/// Fail open after a hand-over to `ggshield-py` could not happen. Separate from
/// `run_hook` because only the dispatcher knows whether it worked.
fn fail_open(stdin_content: &str, warning: Error) -> i32 {
    handle_error(stdin_content, warning)
}

/// Raise one harmless notification, so whatever the desktop wants to ask about
/// notifications gets asked now.
///
/// On macOS that is a permission prompt, and it is the whole point: an app may
/// only post notifications the user has allowed, and until the prompt is
/// answered `display notification` reports success and shows nothing. Asked
/// here, during `machine setup`, the user is deliberately setting ggshield up
/// and the dialog makes sense. Left to the first real detection, it lands on
/// top of a leaked secret -- and a prompt nobody answers is a leak alert
/// nobody sees.
///
/// Always exits 0: an installer must not fail over a banner.
pub fn warm_notifier() -> i32 {
    notify::send(
        "ggshield",
        "ggshield will alert you here when a secret reaches your AI agent.",
    );
    0
}

/// The detached helper the hook starts to remove the secrets it found from the
/// agent's session files. Always exits 0.
pub fn redact_session() -> i32 {
    session_redact::run()
}

/// The failure modes of `ai_hook_cmd`.
fn handle_error(stdin_content: &str, err: Error) -> i32 {
    probe::report("failed", &[("error", &error::warning(&err))]);
    status::record(stdin_content, &status::Outcome::Failed(error::reason(&err)));
    let fail = match exit_code(&err, ai_hook_failure_policy()) {
        ExitCode::Success => false,
        ExitCode::HookBlock => true,
        // `except ValueError`: stderr, exit 1, nothing on stdout.
        code @ ExitCode::HookInputFailure => {
            eprintln!("Error: {}", err.summary());
            return code.into();
        }
        // Raised while loading config, before the command's try block exists:
        // ExitCode.UNEXPECTED_ERROR, no fail-open.
        code => {
            eprintln!("Error: {}", error::warning(&err));
            return code.into();
        }
    };
    let answer = cannot_scan(stdin_content, error::warning(&err), fail);
    eprintln!("Warning: {}", answer.warning);
    output::emit(answer.emission)
}

/// Returns the exit code of the hook for `error` under `policy`. Invalid hook input
/// and a config file that cannot be read keep their own exit code.
fn exit_code(error: &Error, policy: AiHookFailurePolicy) -> ExitCode {
    match error.cause() {
        Cause::HookInput(_) => ExitCode::HookInputFailure,
        Cause::Config(
            ConfigError::Read { .. }
            | ConfigError::Parse { .. }
            | ConfigError::UnsupportedVersion(_)
            | ConfigError::DotEnvSyntax { .. },
        )
        | Cause::CredentialStore(CredentialStoreError::ConfigFile(_)) => ExitCode::GenericFailure,
        _ => match policy {
            AiHookFailurePolicy::Allow => ExitCode::Success,
            AiHookFailurePolicy::Block => ExitCode::HookBlock,
        },
    }
}

/// `secret.ai_hook_failure_policy`, overridden by
/// `GITGUARDIAN_AI_HOOK_FAILURE_POLICY`. Read only once a scan has failed, so a
/// config that cannot be read here falls back to the default rather than failing
/// twice.
fn ai_hook_failure_policy() -> AiHookFailurePolicy {
    let configured = user_config::load()
        .map(|config| config.secret.ai_hook_failure_policy)
        .unwrap_or_default();
    let from_env = config::env_override(AI_HOOK_FAILURE_POLICY_ENV_VAR);
    let (policy, warning) = AiHookFailurePolicy::resolve(from_env.as_deref(), configured);
    if let Some(warning) = warning {
        eprintln!("Warning: {warning}");
    }
    policy
}

/// How an event the hook could not scan is answered.
struct CannotScan {
    /// What the user is told on stderr.
    warning: String,
    emission: Emission,
}

/// `emit_cannot_scan_response()`.
fn cannot_scan(stdin_content: &str, warning: String, fail: bool) -> CannotScan {
    match payload::parse(stdin_content) {
        // Even with a working token this event could not be scanned. The agent's
        // response format is unknown: an empty stdout with exit 0 is the most
        // widely understood "allow", exit 2 the most common "block".
        Err(err) if matches!(err.cause(), Cause::UnrecognizedAgent) => CannotScan {
            warning: error::warning(&err),
            emission: Emission::Silent(if fail { 2 } else { 0 }),
        },
        Ok(payloads) if !payloads.is_empty() => {
            let payload = &payloads[payloads.len() - 1];
            let result = if fail && payload.event_type == EventType::Other {
                // Nothing to scan, so the answer a working scan would give:
                // blocking a lifecycle event can stop the agent's whole session.
                HookResult::allow(payload)
            } else if fail {
                HookResult::block(payload, warning.clone(), 0)
            } else {
                HookResult::allow_with_warning(payload, warning.clone())
            };
            CannotScan {
                emission: output::emission(&result),
                warning,
            }
        }
        // Not a hook event at all. Agents treat exit 1 as a non-blocking error.
        _ => CannotScan {
            warning,
            emission: Emission::Silent(1),
        },
    }
}

fn run(stdin_content: &str) -> Result<i32, Error> {
    // Config before the debounce, as in Python: a broken config must fail open
    // even for a duplicate payload. The credential-store read is deferred, see
    // `Config::token`.
    probe::report(
        "started",
        &[
            ("implementation", "native"),
            ("version", env!("GGSHIELD_VERSION")),
        ],
    );
    let config = config::resolve()?;
    warn_if_insecure(&config);
    // Reading the token was the whole point: no agent ran this, nothing to scan.
    if serde_json::from_str(stdin_content).is_ok_and(|raw| context::is_setup_warm_up(&raw)) {
        config.token()?;
        return Ok(0);
    }
    if probe::is_probing() {
        probe::report("token", &[("source", config.token_source()?)]);
    }
    let exit_zero = config.user.exit_zero;
    let (emission, outcome, shadow_run) = scan(&config, stdin_content)?;
    probe::report("scanned", &[]);
    let code = apply_exit_zero(output::emit(emission), exit_zero);
    // After the verdict: the agent is not kept waiting on the status file.
    status::record(stdin_content, &outcome);
    if let Some(run) = &shadow_run {
        shadow::record(run);
    }
    Ok(code)
}

/// The two warnings `create_session()` prints when TLS verification is disabled.
/// They go to stderr, so the verdict on stdout is unaffected.
fn warn_if_insecure(config: &config::Config) {
    if !config.user.insecure {
        return;
    }
    eprintln!(
        "Warning: SSL verification is disabled. Your connection to the GitGuardian API is NOT \
         encrypted and is vulnerable to man-in-the-middle attacks. Traffic, including API keys \
         and scan results, can be intercepted and modified."
    );
    eprintln!(
        "Warning: To securely use self-signed certificates with Python >= 3.10, disable this \
         option and install your certificate in your system's trust store. See: \
         https://docs.gitguardian.com/ggshield-docs/configuration#support-for-self-signed-certificates"
    );
}

/// The `scan_group` result callback in `__main__.py`: with `exit_zero` set, an
/// exit code of SCAN_FOUND_PROBLEMS (1) is forced to 0.
fn apply_exit_zero(code: i32, exit_zero: bool) -> i32 {
    if exit_zero && code == 1 { 0 } else { code }
}

/// Decide what this event is answered with, and how. The caller emits it, once.
fn scan(
    config: &config::Config,
    stdin_content: &str,
) -> Result<(Emission, status::Outcome, Option<shadow::Run>), Error> {
    // An empty stdin has no verdict to share: it is rejected below.
    let debounce_hash =
        (!stdin_content.is_empty() && !probe::is_probing()).then(|| debounce::hash(stdin_content));
    if let Some(hash) = &debounce_hash
        && let Some(emission) = debounce::replay(hash)
    {
        return Ok((emission, status::Outcome::Replayed, None));
    }

    let mut payloads = payload::parse(stdin_content)?;
    let activities: Vec<(usize, Payload)> = payloads
        .iter()
        .enumerate()
        .filter(|(_, payload)| mcp::is_mcp_activity(payload))
        .map(|(index, payload)| (index, payload.clone()))
        .collect();
    let started = Instant::now();
    // Both are round trips to the same API, so they overlap. The activity is
    // reported even when the scan blocks.
    let (scanned, verdicts) = std::thread::scope(|scope| {
        let verdicts = (!activities.is_empty()).then(|| {
            scope.spawn(|| {
                activities
                    .iter()
                    .map(|(index, payload)| (*index, mcp::verdict(config, payload)))
                    .collect::<Vec<_>>()
            })
        });
        let scanned = scan_payloads(config, &mut payloads);
        let verdicts = verdicts.map_or_else(Vec::new, |verdicts| {
            verdicts
                .join()
                .unwrap_or_else(|_| vec![(0, mcp::Verdict::Unchecked)])
        });
        (scanned, verdicts)
    });
    let latency = started.elapsed();
    let scanned = scanned?;
    let outcome = match scanned {
        Some(_) => status::Outcome::Scanned,
        None => status::Outcome::Skipped,
    };
    let (index, secrets, valid_elsewhere, command_matches, mut findings) =
        scanned.unwrap_or_default();
    findings.other_blocker |= verdicts
        .iter()
        .any(|(_, verdict)| matches!(verdict, mcp::Verdict::Refused(_)));
    let payload = &payloads[index];
    // The event itself. The payloads before it are files it names, without its fields.
    let event = &payloads[payloads.len() - 1];
    findings.advisory = !output::can_block(event);
    // Payload by payload, a secret blocks before an MCP policy does.
    let refusal = verdicts
        .iter()
        .find_map(|(refused, verdict)| match verdict {
            mcp::Verdict::Refused(reason) => Some((*refused, reason.clone())),
            _ => None,
        })
        .filter(|(refused, _)| secrets.is_empty() || *refused < index);
    let unchecked = refusal.is_none()
        && verdicts
            .iter()
            .any(|(_, verdict)| *verdict == mcp::Verdict::Unchecked);

    let mut result = if let Some((refused, reason)) = refusal {
        HookResult::block(&payloads[refused], reason, 0)
    } else if secrets.is_empty() {
        HookResult::allow(payload)
    } else {
        // First: the agent may write the values to its session file any moment.
        let session_cleaned = session_redact::start(&payloads, &secrets);
        let mut result = HookResult {
            user_message: message::user_message(&secrets, payload, valid_elsewhere),
            agent_message: message::agent_message(&secrets, payload),
            ..HookResult::block(
                payload,
                message::from_secrets(&secrets, payload, session_cleaned),
                secrets.len(),
            )
        };
        result.matches = secrets
            .iter()
            .flat_map(|secret| secret.matches.iter().map(|m| m.value.clone()))
            .chain(command_matches.iter().flatten().cloned())
            .collect();
        // `has_secret_already_leaked()`: on PostToolUse the secret is already in
        // the agent's context, so tell the user out-of-band. An agent that lets
        // us replace the output leaked nothing, so a banner there would report a
        // non-event. The banner also carries the false-positive hint where the
        // agent has no user-only field for the event.
        // Best effort, and only for the invocation that scanned: one event, one
        // banner.
        let leaked = payload.event_type == EventType::PostToolUse
            && !output::can_redact_tool_output(payload);
        let hint = message::notification_hint(&secrets, payload, valid_elsewhere);
        if leaked || !hint.is_empty() {
            let (title, body) = notification(&result, leaked, &hint, command_matches.is_some());
            notify::send(&title, &body);
        }
        result
    };
    // A blocked call did not run, so "allowed anyway" would be false.
    if unchecked && !result.block {
        result.warning = mcp::UNCHECKED_WARNING.to_owned();
    }

    let emission = output::emission(&result);
    if let Some(hash) = &debounce_hash {
        debounce::store(hash, &emission);
    }
    let shadow_run = config
        .shadow_detector
        .clone()
        .filter(|_| outcome == status::Outcome::Scanned)
        .map(|detector| shadow::Run {
            detector,
            event: event.raw.clone(),
            findings,
            latency,
        });
    Ok((emission, outcome, shadow_run))
}

/// One payload still waiting for an API answer, and its cache key.
struct Pending {
    /// Index of the payload the document came from: the batch is not the payload
    /// list (empty, over-size and already-cached payloads are left out), so a
    /// position in the batch says nothing about a position in the event.
    index: usize,
    document: api::Document,
    /// The verdict-cache key, or `None` past the 1 MiB threshold, matching
    /// hooks.py, which keys the cache on empty content for those.
    key: Option<String>,
    /// `api::encoded_size()`: what batching counts against the payload ceiling.
    size: usize,
    /// `quoted_command::document()`: scanned for the notification's censoring,
    /// never for the verdict.
    censor_only: bool,
}

/// What `scan_payloads` returns, in its order.
type Scanned = (
    usize,
    Vec<api::Secret>,
    bool,
    Option<Vec<String>>,
    shadow::Findings,
);

/// `_scan_payloads()` plus `_scan_contents()`: scan everything the event still
/// needs scanned, in as few requests as possible.
///
/// Returns the index of the first payload holding secrets (0 when none does, as
/// the caller only reads that payload for its output contract), its secrets,
/// whether another payload holds a valid secret, the matches in the command the leak
/// notification quotes (`None` when that command was not scanned), and the shadow
/// findings. `None` when neither the API nor the verdict cache had anything to answer
/// for.
fn scan_payloads(
    config: &config::Config,
    payloads: &mut [Payload],
) -> Result<Option<Scanned>, Error> {
    if payloads.is_empty() {
        return Err(HookInputError::NoPayload.into());
    }
    let agent = payloads[0].agent;
    let exclusions = exclusion::Exclusions::new(&config.user.secret);

    let max_payload_size = api::max_payload_size(config);
    let mut pending: Vec<Pending> = Vec::new();
    let mut cached = false;
    for (index, payload) in payloads.iter_mut().enumerate() {
        // Excluded by `secret.ignored_paths`: never read, never sent, allowed.
        // READ only: every other tool's identifier is a command or a content
        // hash, which a path pattern must not be tested against.
        if payload.tool == Some(Tool::Read)
            && exclusions.is_excluded(&payload.identifier, &payload.cwd)
        {
            continue;
        }
        let Some((content, filename)) = scannable(config, payload) else {
            continue;
        };
        if content.is_empty() {
            continue;
        }
        // Over the instance's ceiling: skipped, as `_start_scans()` does.
        // Sending it anyway would earn a 400 and fail the whole event open.
        if content.len() > api::max_document_size(config) {
            continue;
        }

        // hooks.py keys the cache on empty content past
        // `DOCUMENT_SIZE_THRESHOLD_BYTES`, so a document over 1 MiB is scanned but
        // never cached, and the instance ceiling must not change that.
        // A probe must reach the API every time.
        let key = if content.len() <= config::MAXIMUM_DOCUMENT_SIZE && !probe::is_probing() {
            Some(verdict_cache::key(
                &config.api_url,
                config.token()?,
                &config.user.secret,
                &filename,
                &content,
            ))
        } else {
            None
        };
        // A Read resolves to the same document at PreToolUse and PostToolUse, so
        // the second event is answered locally. The payload debounce cannot: it
        // keys on raw stdin, which differs between the two.
        if let Some(key) = &key
            && verdict_cache::has_clean_verdict(key)
        {
            cached = true;
            continue;
        }

        let document = api::Document { content, filename };
        let size = api::encoded_size(config, &document);
        // Fits in no request once encoded: skipped, as `_start_scans()` does.
        if size > max_payload_size {
            continue;
        }
        pending.push(Pending {
            index,
            document,
            key,
            size,
            censor_only: false,
        });
    }
    if pending.is_empty() {
        return Ok(cached.then_some(Default::default()));
    }
    let max_documents = api::max_documents_per_scan(config);
    // Only when it fits the one request already going out: it must never cost
    // a request of its own.
    let last = payloads.len() - 1;
    if let Some(document) = quoted_command::document(&payloads[last]) {
        let size = api::encoded_size(config, &document);
        if pending.len() < max_documents
            && document.content.len() <= api::max_document_size(config)
            && pending.iter().map(|item| item.size).sum::<usize>() + size <= max_payload_size
        {
            pending.push(Pending {
                index: last,
                document,
                key: None,
                size,
                censor_only: true,
            });
        }
    }
    // The only cost of `machine doctor --verify` on a normal run: one lookup.
    let verification = verify::pending();
    // Only once a request is certain: the machine id lookup can be slow. The
    // event itself is the last payload; the others are synthesised from it.
    let event = &payloads[payloads.len() - 1];
    let extra_headers = if context::is_agent_invoked(&event.raw) {
        let mut headers = machine::headers(config.user.endpoint_registration_opt_out);
        headers.extend(context::headers(&event.raw, event.tool));
        headers
    } else {
        Vec::new()
    };

    let mut found: Option<(usize, Vec<api::Secret>)> = None;
    let mut valid_elsewhere = false;
    let mut command_matches = None;
    let mut findings = shadow::Findings::default();
    let mut failure: Option<Error> = None;
    for chunk in chunks(&pending, max_documents, max_payload_size) {
        // `_collect_results()` reports a failed chunk and carries on with the
        // rest. Propagating here instead discarded every secret the earlier
        // chunks had already found and skipped the remaining ones — reachable
        // from a prompt mentioning 21 files.
        let results = match api::multiscan(
            config,
            agent,
            &extra_headers,
            chunk.iter().map(|item| &item.document),
        ) {
            Ok(results) => results,
            Err(error) => {
                findings.incomplete = true;
                failure = failure.or(Some(error));
                continue;
            }
        };
        // /v1/multiscan answers one result per document, in order. Any other
        // count is a degraded answer that cannot be attributed to a document.
        let unambiguous = results.len() == chunk.len();
        findings.incomplete |= !unambiguous;
        for (item, result) in chunk.iter().zip(results) {
            if item.censor_only {
                // A break this config ignores is not in `secrets`, so its value
                // could not be censored: the command is then not quoted at all.
                if unambiguous && result.filtered_out == 0 {
                    command_matches = Some(
                        result
                            .secrets
                            .iter()
                            .flat_map(|secret| secret.matches.iter().map(|m| m.value.clone()))
                            .collect(),
                    );
                }
                continue;
            }
            findings.merge(&result.shadow);
            if unambiguous && let Some(check) = &verification {
                check.record(
                    agent,
                    payloads[item.index].event_type,
                    &item.document.content,
                );
            }
            // `filtered_out` must be 0 too: an empty `secrets` can also mean the
            // API reported breaks this project's ignore rules dropped, and caching
            // that would let one project's rule allow content elsewhere.
            if unambiguous
                && result.secrets.is_empty()
                && result.filtered_out == 0
                && let Some(key) = &item.key
            {
                verdict_cache::store_clean_verdict(key);
            }
            if result.secrets.is_empty() {
                continue;
            }
            if found.is_none() {
                // The block message quotes this document around each match.
                payloads[item.index].content = item.document.content.clone();
                found = Some((item.index, result.secrets));
            } else if result.secrets.iter().any(message::is_valid) {
                valid_elsewhere = true;
            }
        }
    }
    match (found, failure) {
        // A secret beats a partial failure: blocking on what was found is never
        // worse than failing the whole event open.
        (Some((index, secrets)), _) => Ok(Some((
            index,
            secrets,
            valid_elsewhere,
            command_matches,
            findings,
        ))),
        (None, Some(failure)) => Err(failure),
        (None, None) => Ok(Some((0, Vec::new(), false, None, findings))),
    }
}

/// `_start_scans()`'s chunking: the API caps a scan both in documents and in
/// bytes, and going over either is a 400, i.e. a fail-open.
fn chunks(
    pending: &[Pending],
    max_documents: usize,
    max_payload_size: usize,
) -> impl Iterator<Item = &[Pending]> {
    let mut rest = pending;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let mut size = 0;
        let take = rest
            .iter()
            .take(max_documents)
            .take_while(|item| {
                size += item.size;
                size <= max_payload_size
            })
            .count()
            // A document that fits in no batch would otherwise loop forever.
            .max(1);
        let (chunk, tail) = rest.split_at(take);
        rest = tail;
        Some(chunk)
    })
}

/// `UTF8_TO_WORSE_OTHER_ENCODING_RATIO` in scannable.py: past this multiple of the
/// ceiling, no encoding could bring the file under it, so Python answers
/// `is_longer_than()` from the byte size and never reads the file.
const UTF8_TO_WORSE_OTHER_ENCODING_RATIO: u64 = 4;

/// For a Read tool pointing at a real, non-binary file the *file* is scanned,
/// not the payload text. Everything else scans the payload content under the
/// identifier as its filename.
///
/// `None` means "nothing to scan here": the file is too large to be scanned at
/// all, so reading it would only cost the memory.
fn scannable(config: &config::Config, payload: &mut Payload) -> Option<(String, String)> {
    if payload.tool == Some(Tool::Read) && !cannot_be_a_path(&payload.identifier) {
        let path = Path::new(&payload.identifier);
        if path.is_file() && !is_path_binary(path) {
            // Reading first and measuring after is how `@big.log` on a multi-GB
            // file became an OOM, i.e. no JSON and a non-zero exit: the agent
            // proceeds unscanned. A ranged read still reads, as Python does —
            // its slice can well be under the ceiling.
            if payload.read_range.is_none() && is_over_any_encoding_of_the_ceiling(config, path) {
                return None;
            }
            let content = decode(&std::fs::read(path).ok()?);
            // Only the lines the agent asked for reach the model, and sending
            // the whole file can push it over the document ceiling.
            let content = match payload.read_range {
                Some(range) => payload::line_slice(&content, range),
                None => content,
            };
            return Some((content, payload.identifier.clone()));
        }
    }
    // The document is not a slice of the file, so no line of it is offset.
    payload.read_range = None;
    Some((
        std::mem::take(&mut payload.content),
        payload.identifier.clone(),
    ))
}

/// NAME_MAX and PATH_MAX. Nothing over them can name an existing file.
const NAME_MAX: usize = 255;
const PATH_MAX: usize = 4096;

/// `_cannot_be_a_path()`: a candidate read path can be a whole shell command (a
/// heredoc, a pipeline), which no filesystem can name. Counted in characters, as
/// Python's `len()`, so both implementations answer alike.
fn cannot_be_a_path(identifier: &str) -> bool {
    identifier.chars().count() > PATH_MAX
        || identifier
            .split(['\\', '/'])
            .any(|component| component.chars().count() > NAME_MAX)
}

fn is_over_any_encoding_of_the_ceiling(config: &config::Config, path: &Path) -> bool {
    let ceiling =
        (api::max_document_size(config) as u64).saturating_mul(UTF8_TO_WORSE_OTHER_ENCODING_RATIO);
    std::fs::metadata(path).is_ok_and(|meta| meta.len() > ceiling)
}

/// A file's bytes as text, honouring a byte-order mark.
///
/// `Scannable._decode_bytes()` decodes with charset_normalizer and
/// `errors="replace"`. Requiring strict UTF-8 instead would skip ordinary files
/// (PowerShell's `Out-File` writes UTF-16LE with a BOM), and a skipped file is an
/// *allowed* read — its secrets would reach the model unscanned. Lossy is safe
/// here because secrets are ASCII and ASCII survives every encoding below byte
/// for byte. Not covered: charset_normalizer's statistical detection of BOM-less
/// legacy encodings (CP1250 and friends), which decode as UTF-8.
fn decode(bytes: &[u8]) -> String {
    match bytes {
        // UTF-32 first: its LE mark starts with the whole UTF-16 LE mark.
        [0xFF, 0xFE, 0x00, 0x00, rest @ ..] => decode_utf32(rest, u32::from_le_bytes),
        [0x00, 0x00, 0xFE, 0xFF, rest @ ..] => decode_utf32(rest, u32::from_be_bytes),
        [0xFF, 0xFE, rest @ ..] => decode_utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => decode_utf16(rest, u16::from_be_bytes),
        // `bytes.decode()` does not drop the UTF-8 mark either, so Python strips
        // it by hand as well; left in, it would show up in the scanned text.
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// A trailing odd byte is dropped: it cannot be part of a code unit.
fn decode_utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let units: Vec<u16> = bytes.as_chunks().0.iter().map(|&pair| unit(pair)).collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf32(bytes: &[u8], unit: fn([u8; 4]) -> u32) -> String {
    bytes
        .as_chunks()
        .0
        .iter()
        .map(|&quad| char::from_u32(unit(quad)).unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// `is_path_binary()`: extension test only, same list as ggshield.
fn is_path_binary(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| binary_extensions::BINARY_EXTENSIONS.contains(&ext))
}

/// The banner of `_send_secret_notification()`, as (title, body): what reached
/// the agent when the secret leaked, otherwise what was blocked, in the title so
/// the body is the hint alone. Banners truncate long bodies. `notify` owns the
/// per-OS delivery. A Bash command is quoted only once `command_scanned`, so
/// that none of its secrets can go out uncensored.
fn notification(
    result: &HookResult,
    leaked: bool,
    hint: &str,
    command_scanned: bool,
) -> (String, String) {
    let agent = result.payload.agent.display_name();
    let secrets = message::pluralize("secret", result.nbr_secrets, None);
    if !leaked {
        return (
            format!(
                "ggshield blocked {} {secrets} in {agent}",
                result.nbr_secrets
            ),
            hint.to_string(),
        );
    }
    let what = format!(
        "{agent} got access to {} {secrets} by {}",
        result.nbr_secrets,
        notification_source(result, command_scanned)
    );
    let body = if hint.is_empty() {
        what
    } else {
        format!("{what}. {hint}")
    };
    ("ggshield - Secrets Detected".to_string(), body)
}

fn notification_source(result: &HookResult, command_scanned: bool) -> String {
    match result.payload.tool {
        Some(Tool::Read) => "reading a file".to_string(),
        Some(Tool::Bash) => {
            let command = quoted_command::command(result.payload);
            if command.is_empty() || !command_scanned {
                "running a command".to_string()
            } else {
                format!(
                    "running the command `{}`",
                    censor::censor_matches(command, &result.matches)
                )
            }
        }
        _ => "using a tool".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use gg_fs::{WriteOptions, write_with};

    /// GIVEN errors that leave a hook event unscanned
    /// WHEN the exit code is resolved under a failure policy
    /// THEN allow gives success and block gives the hook's blocking code.
    #[test]
    fn the_failure_policy_decides_the_exit_code_of_an_unscanned_event() {
        let server_error = ApiError::Status {
            status: 503,
            detail: None,
        };
        for error in [
            Error::from(Cause::Unauthorized),
            Error::from(Cause::Internal),
            Error::from(server_error),
        ] {
            assert_eq!(
                exit_code(&error, AiHookFailurePolicy::Allow),
                ExitCode::Success,
                "{error}"
            );
            assert_eq!(
                exit_code(&error, AiHookFailurePolicy::Block),
                ExitCode::HookBlock,
                "{error}"
            );
        }
    }

    /// GIVEN invalid hook input and a config file that cannot be loaded
    /// WHEN the exit code is resolved under either failure policy
    /// THEN the policy does not change it.
    #[test]
    fn hook_input_and_config_file_errors_ignore_the_failure_policy() {
        for policy in [AiHookFailurePolicy::Allow, AiHookFailurePolicy::Block] {
            assert_eq!(
                exit_code(&Error::from(HookInputError::Empty), policy),
                ExitCode::HookInputFailure
            );
            assert_eq!(
                exit_code(&Error::from(ConfigError::UnsupportedVersion(3)), policy),
                ExitCode::GenericFailure
            );
            let broken_auth_config = CredentialStoreError::ConfigFile("malformed".into());
            assert_eq!(
                exit_code(&Error::from(broken_auth_config), policy),
                ExitCode::GenericFailure
            );
        }
    }

    /// Recognised by the mock below as "this document holds a secret".
    const SECRET: &str = "AKIAsomething";
    /// Like `SECRET`, but the mock reports it as checked valid.
    const VALID_SECRET: &str = "AKIAvalidone";

    const UNKNOWN_AGENT_EVENT: &str = r#"{"hook_event_name": "somethingElse", "prompt": "hi"}"#;

    /// GIVEN a payload from no known agent
    /// WHEN it cannot be scanned, whatever the reason
    /// THEN nothing goes to stdout, the warning says the agent is not recognized,
    /// and `ai_hook_failure_policy` picks exit 0 (allow) or 2 (block).
    #[test]
    fn an_unrecognized_agent_follows_ai_hook_failure_policy() {
        for (fail, code) in [(false, 0), (true, 2)] {
            let unrecognized = error::warning(&Cause::UnrecognizedAgent.into());
            for reason in [
                unrecognized.clone(),
                "ggshield could not authenticate".to_string(),
            ] {
                let answer = cannot_scan(UNKNOWN_AGENT_EVENT, reason, fail);
                assert_eq!(answer.emission, Emission::Silent(code), "{fail:?}");
                assert_eq!(answer.warning, unrecognized);
            }
        }
    }

    /// GIVEN a Claude Code tool call that could not be scanned
    /// WHEN `ai_hook_failure_policy` is allow, then block
    /// THEN allow lets it through with the warning, and block denies it with
    /// the warning as the reason.
    #[test]
    fn a_known_agent_gets_its_own_answer_per_ai_hook_failure_policy() {
        let event = claude_bash_event("ls");
        let warning = "ggshield could not scan (boom) — this action was NOT scanned for secrets.";

        let allowed = cannot_scan(&event, warning.into(), false);
        assert_eq!(
            allowed.emission,
            Emission::Stdout(
                serde_json::json!({"continue": true, "systemMessage": warning}),
                0
            )
        );

        let blocked = cannot_scan(&event, warning.into(), true);
        assert_eq!(
            blocked.emission,
            Emission::Stdout(
                serde_json::json!({"hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": warning,
                }}),
                0
            )
        );
    }

    /// GIVEN Claude Code lifecycle events that could not be scanned
    /// WHEN `ai_hook_failure_policy` is block
    /// THEN each gets the answer a working scan gives, never a `continue: false`
    /// that would stop the session, and the warning still goes to stderr.
    #[test]
    fn block_lets_a_lifecycle_event_through() {
        for name in ["SessionStart", "Stop"] {
            let event = serde_json::json!({
                "session_id": "abc",
                "transcript_path": "/Users/x/.claude/projects/p/abc.jsonl",
                "cwd": "/tmp",
                "hook_event_name": name,
            })
            .to_string();
            let payloads = payload::parse(&event).expect("parses");
            let clean = output::emission(&HookResult::allow(&payloads[0]));

            let answer = cannot_scan(&event, "boom".into(), true);
            assert_eq!(answer.emission, clean, "{name}");
            assert_eq!(answer.warning, "boom");
        }
    }

    /// GIVEN stdin that is not a hook event at all
    /// WHEN it cannot be scanned
    /// THEN it stays a non-blocking error, exit 1, whatever
    /// `ai_hook_failure_policy` says.
    #[test]
    fn a_non_event_is_still_exit_1() {
        for fail in [false, true] {
            let answer = cannot_scan("{not json", "boom".into(), fail);
            assert_eq!(answer.emission, Emission::Silent(1));
        }
    }

    #[test]
    fn decode_payload_survives_a_bom() {
        let event =
            br#"{"hook_event_name":"beforeSubmitPrompt","cursor_version":"3.17.8","prompt":"hi"}"#;
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(event);

        assert_eq!(decode_payload(&with_bom), decode_payload(event));
        assert!(payload::parse(&decode_payload(&with_bom)).is_ok());
    }

    /// What the mock reports on `/v1/metadata`, plus which multiscan it refuses.
    #[derive(Clone, Copy)]
    struct MockLimits {
        max_documents_per_scan: usize,
        max_document_size: usize,
        /// The 0-based multiscan request that answers 400 instead of a verdict.
        fail_scan: Option<usize>,
        /// How many multiscan requests, from the first, find the detector of
        /// `SECRET` turned off for AI hooks.
        detector_off_scans: usize,
        /// The `policy_breaks` of every document, instead of what it contains.
        policy_breaks: Option<&'static [&'static str]>,
        /// Whether multiscan answers no result at all.
        no_results: bool,
        /// What `/v1/agent-activity/mcp-activity` answers: whether the call is
        /// allowed and why not, or an error status.
        mcp_verdict: Result<(bool, &'static str), u16>,
    }

    impl Default for MockLimits {
        fn default() -> Self {
            MockLimits {
                max_documents_per_scan: config::DEFAULT_MAX_DOCUMENTS_PER_SCAN,
                max_document_size: config::MAXIMUM_DOCUMENT_SIZE,
                fail_scan: None,
                detector_off_scans: 0,
                policy_breaks: None,
                no_results: false,
                mcp_verdict: Ok((true, "")),
            }
        }
    }

    /// Every multiscan batch's filenames and whether it carried a machine id and
    /// the agent marker, plus the `/v1/metadata` fetch count.
    struct Recorded {
        batches: Mutex<Vec<Vec<String>>>,
        identified: Mutex<Vec<(bool, bool)>>,
        metadata_hits: AtomicUsize,
        /// The body of every MCP activity, and how many discoveries were sent.
        activities: Mutex<Vec<serde_json::Value>>,
        discoveries: AtomicUsize,
    }

    /// A localhost stand-in for the API: answers `/v1/metadata` (with the given
    /// limits), `/v1/multiscan` and the agent activity endpoints, recording what
    /// it was sent.
    fn mock_api(limits: MockLimits) -> (String, Arc<Recorded>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let recorded = Arc::new(Recorded {
            batches: Mutex::new(Vec::new()),
            identified: Mutex::new(Vec::new()),
            metadata_hits: AtomicUsize::new(0),
            activities: Mutex::new(Vec::new()),
            discoveries: AtomicUsize::new(0),
        });
        let served = Arc::clone(&recorded);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                serve(stream, &served, limits);
            }
        });
        (url, recorded)
    }

    /// One request: the metadata a client reads before chunking, or a multiscan
    /// answering one result per document, in the order they were sent.
    fn serve(mut stream: TcpStream, recorded: &Recorded, limits: MockLimits) {
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut request_line = String::new();
        reader.read_line(&mut request_line).expect("request line");
        let mut length = 0usize;
        let mut identified = (false, false);
        loop {
            // Bytes, not a String: a latin-1 username is not UTF-8.
            let mut raw = Vec::new();
            if reader.read_until(b'\n', &mut raw).expect("header") == 0 || raw == b"\r\n" {
                break;
            }
            let header = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            if let Some(value) = header.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap_or(0);
            }
            identified.0 |= header.starts_with("ggshield-machine-id:");
            identified.1 |= header == "ggshield-hook-origin: agent\r\n";
        }

        let body = if request_line.contains("/agent-activity/") {
            let mut raw = vec![0u8; length];
            reader.read_exact(&mut raw).expect("body");
            if request_line.contains("/discovery") {
                recorded.discoveries.fetch_add(1, Ordering::SeqCst);
                String::from_utf8(raw).expect("utf-8")
            } else {
                let activity = serde_json::from_slice(&raw).expect("activity");
                recorded.activities.lock().expect("lock").push(activity);
                let (allowed, reason) = match limits.mcp_verdict {
                    Ok(verdict) => verdict,
                    Err(status) => {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status} Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        return;
                    }
                };
                serde_json::json!({"allowed": allowed, "reason": reason}).to_string()
            }
        } else if request_line.starts_with("GET") {
            recorded.metadata_hits.fetch_add(1, Ordering::SeqCst);
            let MockLimits {
                max_documents_per_scan,
                max_document_size,
                ..
            } = limits;
            format!(
                r#"{{"preferences": {{"general__maximum_payload_size": 2621440}}, "secret_scan_preferences": {{"maximum_document_size": {max_document_size}, "maximum_documents_per_scan": {max_documents_per_scan}}}}}"#
            )
        } else {
            let mut raw = vec![0u8; length];
            reader.read_exact(&mut raw).expect("body");
            let documents: Vec<serde_json::Value> =
                serde_json::from_slice(&raw).expect("documents");
            recorded.identified.lock().expect("lock").push(identified);
            let mut batches = recorded.batches.lock().expect("lock");
            batches.push(
                documents
                    .iter()
                    .map(|d| d["filename"].as_str().unwrap_or_default().to_string())
                    .collect(),
            );
            let index = batches.len() - 1;
            drop(batches);
            if limits.fail_scan == Some(index) {
                const REFUSED: &str = r#"{"detail": "refused"}"#;
                let _ = write!(
                    stream,
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{REFUSED}",
                    REFUSED.len()
                );
                return;
            }
            let results: Vec<&str> = documents
                .iter()
                .map(|d| {
                    let document = d["document"].as_str().unwrap_or_default();
                    if document.contains(VALID_SECRET) {
                        r#"{"policy_breaks": [{"policy": "Secrets detection", "type": "AWS Keys",
                            "validity": "valid",
                            "matches": [{"match": "AKIAvalidone", "type": "apikey"}]}]}"#
                    } else if document.contains(SECRET) && index < limits.detector_off_scans {
                        r#"{"policy_breaks": [{"policy": "Secrets detection", "type": "AWS Keys",
                            "is_excluded": true, "exclude_code": "ai_hook_detector_disabled",
                            "matches": [{"match": "AKIAsomething", "type": "apikey"}]}]}"#
                    } else if document.contains(SECRET) {
                        r#"{"policy_breaks": [{"policy": "Secrets detection", "type": "AWS Keys",
                            "matches": [{"match": "AKIAsomething", "type": "apikey"}]}]}"#
                    } else {
                        r#"{"policy_breaks": []}"#
                    }
                })
                .collect();
            match limits.policy_breaks {
                _ if limits.no_results => "[]".to_string(),
                Some(breaks) => {
                    let result = format!(r#"{{"policy_breaks": [{}]}}"#, breaks.join(","));
                    format!("[{}]", vec![result; documents.len()].join(","))
                }
                None => format!("[{}]", results.join(",")),
            }
        };
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    }

    fn test_config(api_url: String) -> config::Config {
        config::Config::with_token(api_url, "token".into(), Default::default())
    }

    /// A config with no instance to reach, so `max_document_size` answers from the
    /// compiled-in default. Port 1 is unbound: connection refused, immediately.
    fn offline_config() -> config::Config {
        test_config("http://127.0.0.1:1".into())
    }

    fn text_payload(identifier: &str, content: &str) -> Payload {
        Payload {
            event_type: EventType::UserPrompt,
            tool: None,
            content: content.into(),
            identifier: identifier.into(),
            agent: payload::Agent::Claude,
            cwd: String::new(),
            raw: serde_json::Value::Object(Default::default()),
            read_range: None,
        }
    }

    /// GIVEN a block on an agent, with and without a leak and a hint
    /// WHEN the banner is built
    /// THEN a block that leaked nothing puts what happened in the title and the
    /// hint alone in the body; a leak keeps its sentence and appends the hint.
    #[test]
    fn the_notification_body_carries_the_false_positive_hint() {
        let mut p = text_payload("id", "");
        p.agent = payload::Agent::Codex;
        p.tool = Some(Tool::Read);
        let result = HookResult::block(&p, "nope".into(), 1);
        let hint = "If this is a false positive, run: ggshield secret ignore --last-found";
        let leak_title = "ggshield - Secrets Detected".to_string();
        assert_eq!(
            notification(&result, false, hint, true),
            (
                "ggshield blocked 1 secret in Codex".to_string(),
                hint.to_string()
            )
        );
        assert_eq!(
            notification(&result, true, hint, true),
            (
                leak_title.clone(),
                format!("Codex got access to 1 secret by reading a file. {hint}")
            )
        );
        assert_eq!(
            notification(&result, true, "", true),
            (
                leak_title,
                "Codex got access to 1 secret by reading a file".to_string()
            )
        );
    }

    /// GIVEN a block on a Cursor payload
    /// WHEN the banner is built
    /// THEN it names the app Grok Build.
    #[test]
    fn the_notification_names_cursor_as_grok_build() {
        let mut p = text_payload("id", "");
        p.agent = payload::Agent::Cursor;
        let result = HookResult::block(&p, "nope".into(), 1);
        assert_eq!(
            notification(&result, false, "", true).0,
            "ggshield blocked 1 secret in Grok Build"
        );
    }

    /// GIVEN a Bash command that leaked a match, as is, JSON-escaped, or not at all
    /// WHEN the banner is built
    /// THEN the body quotes the command with the match censored.
    #[yare::parameterized(
        match_in_command = {
            r#"curl -H "Authorization: Bearer FAKE0123456789abcdefFAKE" https://example.test"#,
            "FAKE0123456789abcdefFAKE",
            r#"curl -H "Authorization: Bearer FAKE****************FAKE" https://example.test"#,
        },
        json_escaped_match = {
            r#"echo 'fake\pass"word0123456789'"#,
            r#"fake\\pass\"word0123456789"#,
            "echo 'fake****************6789'",
        },
        no_match_in_command = { "cat .env", "FAKE0123456789abcdefFAKE", "cat .env" },
    )]
    fn the_notification_body_censors_the_matches_in_the_command(
        command: &str,
        matched: &str,
        quoted: &str,
    ) {
        let mut p = text_payload("id", "");
        p.tool = Some(Tool::Bash);
        p.raw = serde_json::json!({"tool_input": {"command": command}});
        let mut result = HookResult::block(&p, "nope".into(), 1);
        result.matches = vec![matched.into()];
        assert_eq!(
            notification(&result, true, "", true),
            (
                "ggshield - Secrets Detected".to_string(),
                format!("Claude Code got access to 1 secret by running the command `{quoted}`")
            )
        );
    }

    /// GIVEN a PostToolUse Bash event whose command and output hold different
    /// secrets, on an agent that can or cannot replace the output, with room for
    /// one or two documents per request
    /// WHEN it is scanned and the leak banner is built
    /// THEN the command rides in the output's request only when the banner quotes
    /// it and it fits, its secret never counts toward the verdict, the banner
    /// quotes it only once scanned, and shows neither secret.
    #[yare::parameterized(
        quoted = { payload::Agent::Cursor, config::DEFAULT_MAX_DOCUMENTS_PER_SCAN, 2 },
        output_replaced = { payload::Agent::Claude, config::DEFAULT_MAX_DOCUMENTS_PER_SCAN, 1 },
        no_room = { payload::Agent::Cursor, 1, 1 },
    )]
    fn a_secret_only_in_the_command_is_censored_in_the_notification(
        agent: payload::Agent,
        max_documents_per_scan: usize,
        documents: usize,
    ) {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits {
            max_documents_per_scan,
            ..MockLimits::default()
        });
        let command = format!("AWS_KEY={VALID_SECRET} ./deploy.sh");
        let mut p = text_payload("output", &format!("aws_key = {SECRET}"));
        p.event_type = EventType::PostToolUse;
        p.tool = Some(Tool::Bash);
        p.agent = agent;
        p.raw = serde_json::json!({"tool_input": {"command": command}});
        let mut payloads = [p];

        let (index, secrets, _, command_matches, _) =
            scan_payloads(&test_config(url), &mut payloads)
                .expect("scan")
                .unwrap_or_default();

        let batches = recorded.batches.lock().expect("lock").clone();
        assert_eq!(batches.len(), 1, "{batches:?}");
        assert_eq!(batches[0].len(), documents, "{batches:?}");
        assert_eq!((index, secrets.len()), (0, 1));
        let quoted = documents == 2;
        assert_eq!(
            command_matches,
            quoted.then(|| vec![VALID_SECRET.to_string()])
        );

        let mut result = HookResult::block(&payloads[0], "nope".into(), secrets.len());
        result.matches = secrets[0]
            .matches
            .iter()
            .map(|m| m.value.clone())
            .chain(command_matches.iter().flatten().cloned())
            .collect();
        let (_, body) = notification(&result, true, "", command_matches.is_some());
        let source = if quoted {
            "running the command `AWS_KEY="
        } else {
            "running a command"
        };
        assert!(body.contains(source), "{body}");
        assert!(!body.contains(SECRET), "{body}");
        assert!(!body.contains(VALID_SECRET), "{body}");
    }

    /// GIVEN a PostToolUse Bash event on Cursor whose output holds a secret and
    /// whose command holds only a secret this config ignores
    /// WHEN it is scanned and the leak banner is built
    /// THEN the banner does not quote the command, so the ignored secret stays out.
    #[test]
    fn a_command_holding_an_ignored_secret_is_not_quoted_in_the_notification() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits::default());
        let mut config = test_config(url);
        config.user.secret.ignored_matches = vec![VALID_SECRET.into()];
        let command = format!("AWS_KEY={VALID_SECRET} ./deploy.sh");
        let mut p = text_payload("output", &format!("aws_key = {SECRET}"));
        p.event_type = EventType::PostToolUse;
        p.tool = Some(Tool::Bash);
        p.agent = payload::Agent::Cursor;
        p.raw = serde_json::json!({"tool_input": {"command": command}});
        let mut payloads = [p];

        let (_, secrets, _, command_matches, _) = scan_payloads(&config, &mut payloads)
            .expect("scan")
            .unwrap_or_default();

        assert_eq!(recorded.batches.lock().expect("lock")[0].len(), 2);
        assert_eq!((secrets.len(), command_matches.is_some()), (1, false));
        let mut result = HookResult::block(&payloads[0], "nope".into(), secrets.len());
        result.matches = secrets[0].matches.iter().map(|m| m.value.clone()).collect();
        let (_, body) = notification(&result, true, "", command_matches.is_some());
        assert!(body.contains("running a command"), "{body}");
        assert!(!body.contains("./deploy.sh"), "{body}");
        assert!(!body.contains(VALID_SECRET), "{body}");
        assert!(!body.contains(SECRET), "{body}");
    }

    /// GIVEN one event carrying an empty, a clean, a leaky and another clean payload
    /// WHEN it is scanned
    /// THEN it costs one multiscan request, and the secret is attributed to the
    /// payload holding it rather than to its position in the batch.
    #[test]
    fn one_event_is_one_request_and_the_block_lands_on_the_right_payload() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits::default());
        let mut payloads = [
            text_payload("empty.txt", ""),
            text_payload("clean.txt", "nothing here"),
            text_payload("leaky.txt", &format!("aws_key = {SECRET}")),
            text_payload("also-clean.txt", "nothing here either"),
        ];

        let (index, secrets, ..) = scan_payloads(&test_config(url), &mut payloads)
            .expect("scan")
            .unwrap_or_default();

        assert_eq!(index, 2);
        assert_eq!(secrets.len(), 1);
        let batches = recorded.batches.lock().expect("lock");
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0], ["clean.txt", "leaky.txt", "also-clean.txt"]);
        assert_eq!(recorded.metadata_hits.load(Ordering::SeqCst), 1);
    }

    /// GIVEN one event whose first document holds an unchecked secret and a later
    /// one a valid secret
    /// WHEN it is scanned
    /// THEN the block lands on the first, and the valid secret elsewhere is
    /// reported, since `--last-found` would ignore it too.
    #[test]
    fn a_valid_secret_in_another_document_is_reported() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, _) = mock_api(MockLimits::default());
        let mut payloads = [
            text_payload("prompt.txt", &format!("key = {SECRET}")),
            text_payload("mentioned.txt", &format!("key = {VALID_SECRET}")),
        ];

        let (index, secrets, valid_elsewhere, ..) =
            scan_payloads(&test_config(url.clone()), &mut payloads)
                .expect("scan")
                .unwrap_or_default();
        assert_eq!(index, 0);
        assert_eq!(secrets.len(), 1);
        assert!(valid_elsewhere);

        let mut alone = [text_payload("prompt.txt", &format!("key = {SECRET}"))];
        let (_, _, valid_elsewhere, ..) = scan_payloads(&test_config(url), &mut alone)
            .expect("scan")
            .unwrap_or_default();
        assert!(!valid_elsewhere);
    }

    /// GIVEN an instance reporting a raised `maximum_documents_per_scan`
    /// WHEN a larger batch is scanned
    /// THEN it is chunked to what the instance reports, not to the default.
    #[test]
    fn a_batch_over_the_limit_is_chunked_to_what_metadata_reports() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits {
            max_documents_per_scan: 8,
            ..MockLimits::default()
        });
        let mut payloads: Vec<Payload> = (0..21)
            .map(|i| text_payload(&format!("file{i}.txt"), &format!("content {i}")))
            .collect();

        let (_, secrets, ..) = scan_payloads(&test_config(url), &mut payloads)
            .expect("scan")
            .unwrap_or_default();

        assert!(secrets.is_empty());
        let batches = recorded.batches.lock().expect("lock");
        assert_eq!(batches.iter().map(Vec::len).collect::<Vec<_>>(), [8, 8, 5]);
        assert_eq!(batches.iter().flatten().count(), 21);
    }

    /// GIVEN an instance whose `maximum_documents_per_scan` is BELOW the default
    /// WHEN a batch larger than it is scanned
    /// THEN it is still chunked to the instance limit.
    #[test]
    fn a_batch_is_chunked_to_a_sub_default_instance_limit() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits {
            max_documents_per_scan: 3,
            ..MockLimits::default()
        });
        let mut payloads: Vec<Payload> = (0..8)
            .map(|i| text_payload(&format!("file{i}.txt"), &format!("content {i}")))
            .collect();

        let (_, secrets, ..) = scan_payloads(&test_config(url), &mut payloads)
            .expect("scan")
            .unwrap_or_default();

        assert!(secrets.is_empty());
        let batches = recorded.batches.lock().expect("lock");
        assert_eq!(batches.iter().map(Vec::len).collect::<Vec<_>>(), [3, 3, 2]);
    }

    /// GIVEN an instance whose `maximum_document_size` is raised above 1 MiB
    /// WHEN a ~2 MiB secret-bearing document is scanned
    /// THEN it reaches the API and blocks instead of being skipped.
    #[test]
    fn a_large_document_under_the_raised_instance_limit_is_scanned() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits {
            max_document_size: 4 * 1024 * 1024,
            ..MockLimits::default()
        });
        // Over the 1 MiB trigger, under the 4 MiB instance limit.
        let big = format!(
            "{}\n{SECRET}\n{}",
            "x".repeat(1_500_000),
            "y".repeat(600_000)
        );
        assert!(big.len() > config::MAXIMUM_DOCUMENT_SIZE);
        let mut payloads = [text_payload("big.txt", &big)];

        let (index, secrets, ..) = scan_payloads(&test_config(url), &mut payloads)
            .expect("scan")
            .unwrap_or_default();

        assert_eq!(index, 0);
        assert_eq!(secrets.len(), 1);
        let batches = recorded.batches.lock().expect("lock");
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0], ["big.txt"]);
        assert_eq!(recorded.metadata_hits.load(Ordering::SeqCst), 1);
    }

    /// GIVEN an instance whose `maximum_document_size` is BELOW the compiled-in
    /// 1 MiB default
    /// WHEN a document over the instance limit but under 1 MiB is scanned
    /// THEN it is skipped rather than sent, where a 400 would fail the event open.
    #[test]
    fn a_document_over_a_sub_default_instance_limit_is_skipped() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits {
            max_document_size: 512 * 1024,
            ..MockLimits::default()
        });
        let big = format!("{SECRET}\n{}", "x".repeat(700_000));
        assert!(big.len() < config::MAXIMUM_DOCUMENT_SIZE);
        let mut payloads = [
            text_payload("big.txt", &big),
            text_payload("small.txt", &format!("aws_key = {SECRET}")),
        ];

        let (index, secrets, ..) = scan_payloads(&test_config(url), &mut payloads)
            .expect("scan")
            .unwrap_or_default();

        // The oversized document never reached the API.
        assert_eq!(index, 1);
        assert_eq!(secrets.len(), 1);
        let batches = recorded.batches.lock().expect("lock");
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0], ["small.txt"]);
        assert_eq!(recorded.metadata_hits.load(Ordering::SeqCst), 1);
    }

    /// GIVEN a multi-chunk batch where one chunk is refused by the API
    /// WHEN it is scanned
    /// THEN the remaining chunks are still scanned and a secret found in any of
    /// them still blocks — propagating instead threw away what was already found
    /// and failed the whole event open.
    #[test]
    fn a_refused_chunk_does_not_discard_the_other_chunks() {
        for (fail_scan, leaky_at) in [(1, 0), (0, 4)] {
            let (_guard, _dir) = verdict_cache::with_cache_dir();
            let (url, recorded) = mock_api(MockLimits {
                max_documents_per_scan: 2,
                fail_scan: Some(fail_scan),
                ..MockLimits::default()
            });
            let mut payloads: Vec<Payload> = (0..6)
                .map(|i| {
                    let content = if i == leaky_at {
                        format!("aws_key = {SECRET}")
                    } else {
                        format!("clean {i}")
                    };
                    text_payload(&format!("file{i}.txt"), &content)
                })
                .collect();

            let (index, secrets, ..) = scan_payloads(&test_config(url), &mut payloads)
                .unwrap_or_else(|e| panic!("fail_scan={fail_scan}: {e:?}"))
                .unwrap_or_default();

            assert_eq!(index, leaky_at, "fail_scan={fail_scan}");
            assert_eq!(secrets.len(), 1, "fail_scan={fail_scan}");
            // Every chunk was attempted, the refused one included.
            assert_eq!(recorded.batches.lock().expect("lock").len(), 3);
        }
    }

    /// GIVEN every chunk refused and no secret found anywhere
    /// WHEN the event is scanned
    /// THEN it fails open with the API's reason, rather than reporting "clean".
    #[test]
    fn an_all_refused_scan_fails_open_instead_of_reporting_clean() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, _) = mock_api(MockLimits {
            max_documents_per_scan: 2,
            // `fail_scan` matches the first request; the mock repeats nothing, so
            // one chunk is enough to prove the error is not swallowed.
            fail_scan: Some(0),
            ..MockLimits::default()
        });
        let mut payloads = [text_payload("clean.txt", "nothing here")];

        let outcome = scan_payloads(&test_config(url), &mut payloads);

        assert!(
            matches!(
                &outcome,
                Err(error) if matches!(
                    error.cause(),
                    Cause::ServerUnavailable(ApiError::Status { detail: Some(detail), .. })
                        if detail == "refused"
                )
            ),
            "{:?}",
            outcome.map(|scanned| scanned.map(|(index, secrets, ..)| (index, secrets.len())))
        );
    }

    /// GIVEN three documents of the maximum size
    /// WHEN they are chunked
    /// THEN the split honours the per-request byte ceiling, not just the count.
    #[test]
    fn chunking_also_splits_on_the_payload_byte_limit() {
        let pending = pending_of("x".repeat(config::MAXIMUM_DOCUMENT_SIZE), 3);

        let sizes: Vec<usize> = chunks(&pending, 20, config::MAXIMUM_PAYLOAD_SIZE)
            .map(<[Pending]>::len)
            .collect();
        assert_eq!(sizes, [2, 1]);
    }

    fn pending_of(content: String, count: usize) -> Vec<Pending> {
        let config = offline_config();
        (0..count)
            .map(|index| {
                let document = api::Document {
                    content: content.clone(),
                    filename: format!("file{index}"),
                };
                let size = api::encoded_size(&config, &document);
                Pending {
                    index,
                    document,
                    key: None,
                    size,
                    censor_only: false,
                }
            })
            .collect()
    }

    /// GIVEN three documents whose raw size lets two share a request, but whose
    /// JSON encoding doubles them
    /// WHEN they are chunked
    /// THEN each request body, as `multiscan` serializes it, fits the ceiling.
    #[test]
    fn chunking_counts_the_json_encoded_size() {
        let pending = pending_of("\"".repeat(config::MAXIMUM_DOCUMENT_SIZE), 3);
        let config = offline_config();

        let batches: Vec<&[Pending]> = chunks(&pending, 20, config::MAXIMUM_PAYLOAD_SIZE).collect();

        assert_eq!(batches.len(), 3);
        for chunk in batches {
            let body = serde_json::Value::Array(
                chunk
                    .iter()
                    .map(|item| api::document_json(&config, &item.document))
                    .collect(),
            )
            .to_string();
            assert!(body.len() <= config::MAXIMUM_PAYLOAD_SIZE, "{}", body.len());
        }
    }

    /// GIVEN a clean payload and one whose JSON encoding alone exceeds the
    /// payload ceiling, though its raw size is within the document ceiling
    /// WHEN the event is scanned
    /// THEN only the clean payload is sent: the other would fail the request.
    #[test]
    fn a_document_too_big_once_encoded_is_skipped() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits {
            max_document_size: 2 * config::MAXIMUM_DOCUMENT_SIZE,
            ..MockLimits::default()
        });
        let quotes = "\"".repeat(2 * config::MAXIMUM_DOCUMENT_SIZE);
        let mut payloads = [
            text_payload("clean.txt", "nothing here"),
            text_payload("quotes.txt", &quotes),
        ];

        let (_, secrets, ..) = scan_payloads(&test_config(url), &mut payloads)
            .expect("scan")
            .unwrap_or_default();

        assert!(secrets.is_empty());
        assert_eq!(
            *recorded.batches.lock().expect("lock"),
            [vec!["clean.txt".to_string()]]
        );
    }

    /// GIVEN an instance whose token lives in a credential store with no item for
    /// it, so any read surfaces as a `CredentialStore` cause
    /// WHEN an unrecognised agent's payload arrives
    /// THEN it is rejected without the store ever being read — on macOS that read
    /// is what pops the Keychain dialog.
    #[test]
    fn an_unrecognised_agent_is_rejected_without_resolving_the_token() {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        write_with(
            dir.path().join("auth_config.yaml"),
            "instances:\n- url: https://keyring-absent.invalid\n  accounts:\n  - token: __KEYRING__\n    \
             token_name: test\n    type: PAT\n    workspace_id: 1\n",
            &WriteOptions::private(),
        )
        .expect("write");
        // SAFETY: serialised by the guard above; restored below.
        unsafe {
            std::env::set_var("GG_CONFIG_DIR", dir.path());
            std::env::set_var("GG_USER_HOME_DIR", dir.path());
            std::env::set_var("GITGUARDIAN_INSTANCE", "https://keyring-absent.invalid");
            std::env::set_var("GITGUARDIAN_DONT_LOAD_ENV", "1");
            std::env::remove_var("GITGUARDIAN_API_KEY");
            std::env::remove_var("GGSHIELD_NO_KEYRING");
        }
        let resolved = config::resolve();
        let outcome = resolved.as_ref().map(|config| {
            scan(
                config,
                // An event name no adapter answers to: "PreToolUse" alone, with
                // no other agent's marker beside it, is Kiro's own signature.
                r#"{"unknown_agent": true, "hook_event_name": "somethingElse"}"#,
            )
        });
        unsafe {
            std::env::remove_var("GG_CONFIG_DIR");
            std::env::remove_var("GG_USER_HOME_DIR");
            std::env::remove_var("GITGUARDIAN_INSTANCE");
            std::env::remove_var("GITGUARDIAN_DONT_LOAD_ENV");
        }

        assert!(resolved.is_ok(), "config resolution failed: {resolved:?}");
        // A `CredentialStore` cause here would mean the credential store was read.
        match outcome {
            Ok(Err(error)) if matches!(error.cause(), Cause::UnrecognizedAgent) => {}
            other => panic!("expected an UnrecognizedAgent rejection, got {other:?}"),
        }
    }

    /// A Claude Code PreToolUse event, as an agent writes it to our stdin.
    fn claude_bash_event(command: &str) -> String {
        serde_json::json!({
            "session_id": "abc",
            "transcript_path": "/Users/x/.claude/projects/p/abc.jsonl",
            "cwd": "/tmp",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
        })
        .to_string()
    }

    /// GIVEN `machine setup`'s warm-up event, then a Claude Code prompt
    /// WHEN each is scanned
    /// THEN only the Claude Code prompt carries the machine identity and the
    /// agent marker, so the warm-up cannot count as Claude Code activity.
    #[test]
    fn the_setup_warm_up_sends_no_machine_identity_nor_marker() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits::default());
        let config = test_config(url);
        let event = |session_id: &str, prompt: &str| {
            serde_json::json!({
                "hook_event_name": "UserPromptSubmit",
                "session_id": session_id,
                "transcript_path": format!("{session_id}/claude-code.jsonl"),
                "prompt": prompt,
            })
            .to_string()
        };

        scan(&config, &event("ggshield-machine-setup", "warm-up")).expect("warm-up");
        scan(&config, &event("abc", "a real prompt")).expect("real event");

        assert_eq!(
            *recorded.identified.lock().expect("lock"),
            [(false, false), (true, true)]
        );
    }

    /// GIVEN a prompt already scanned clean
    /// WHEN it is scanned again and answered from the verdict cache
    /// THEN the machine identity is not built, as no request is sent.
    #[test]
    fn a_verdict_cache_hit_does_not_build_the_machine_identity() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits::default());
        let config = test_config(url);
        let built = || machine::HEADERS_BUILT.with(std::cell::Cell::get);

        let before = built();
        scan_payloads(&config, &mut [text_payload("prompt", "a clean prompt")]).expect("scan");
        assert_eq!(built(), before + 1);
        scan_payloads(&config, &mut [text_payload("prompt", "a clean prompt")]).expect("scan");
        assert_eq!(built(), before + 1);
        assert_eq!(recorded.batches.lock().expect("lock").len(), 1);
    }

    /// GIVEN two ggshield hooks configured for one event, so the same payload
    /// reaches us twice
    /// WHEN each invocation decides what to answer
    /// THEN both answer the same verdict, and only the first one scans.
    #[test]
    fn a_second_hook_replays_the_verdict_rather_than_falling_silent() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits::default());
        let config = test_config(url);
        let event = claude_bash_event(&format!("aws configure set key {SECRET}"));

        let first = scan(&config, &event).expect("first");
        let second = scan(&config, &event).expect("second");

        // A block, so the clean-verdict cache plays no part: the request count
        // below is the debounce's alone.
        assert!(matches!(first.0, Emission::Stdout(..)), "{first:?}");
        assert_eq!(first.0, second.0);
        assert_eq!(
            (first.1, second.1),
            (status::Outcome::Scanned, status::Outcome::Replayed)
        );
        assert_eq!(recorded.batches.lock().expect("lock").len(), 1);
    }

    /// GIVEN `all_secrets`, and an event allowed because its detector is turned off
    /// for AI hooks
    /// WHEN an admin turns the detector on again and the event comes back
    /// THEN it is replayed for a minute, then scanned and blocked, as the clean
    /// cache never holds an excluded result.
    #[test]
    fn a_detector_turned_on_again_blocks_after_the_replay_window() {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits {
            detector_off_scans: 1,
            ..MockLimits::default()
        });
        let mut config = test_config(url);
        config.user.secret.all_secrets = true;
        let event = claude_bash_event(&format!("aws configure set key {SECRET}"));

        let off = scan(&config, &event).expect("detector off");
        assert_eq!(off, (allowed(&event), status::Outcome::Scanned, None));
        assert!(!dir.path().join("ai_hook_verdicts.json").exists());

        let replayed = scan(&config, &event).expect("within the window");
        assert_eq!(replayed, (allowed(&event), status::Outcome::Replayed, None));

        let path = dir.path().join("ai_hook_debounce.json");
        let mut entry: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        entry["stored_at"] = (entry["stored_at"].as_i64().expect("stored_at") - 60).into();
        std::fs::write(&path, entry.to_string()).expect("write");

        let (emission, outcome, _) = scan(&config, &event).expect("after the window");
        assert_eq!(outcome, status::Outcome::Scanned);
        assert_ne!(emission, allowed(&event));
        assert_eq!(recorded.batches.lock().expect("lock").len(), 2);
    }

    const SHADOW_DETECTOR: &str = "generic_high_entropy_secret";
    const GENERIC: &str = r#"{"policy": "Secrets detection", "type": "Generic",
        "detector_group_name": "generic_high_entropy_secret", "matches": [{"match": "fake-generic-1", "type": "apikey"}]}"#;
    const GENERIC_KNOWN: &str = r#"{"policy": "Secrets detection", "type": "Generic", "known_secret": true,
        "detector_group_name": "generic_high_entropy_secret", "matches": [{"match": "fake-generic-2", "type": "apikey"}]}"#;
    const GENERIC_EXCLUDED: &str = r#"{"policy": "Secrets detection", "type": "Generic", "is_excluded": true,
        "detector_group_name": "generic_high_entropy_secret", "matches": [{"match": "fake-generic-3", "type": "apikey"}]}"#;
    const STRIPE_ON_GENERIC: &str = r#"{"policy": "Secrets detection", "type": "Stripe",
        "detector_group_name": "stripe", "matches": [{"match": "fake-generic-1", "type": "apikey"}]}"#;
    const NO_GROUP: &str = r#"{"policy": "Secrets detection", "type": "Custom", "detector_group_name": null,
        "matches": [{"match": "fake-custom", "type": "apikey"}]}"#;
    const STRIPE_EXCLUDED: &str = r#"{"policy": "Secrets detection", "type": "Stripe", "is_excluded": true,
        "detector_group_name": "stripe", "matches": [{"match": "fake-stripe", "type": "apikey"}]}"#;
    const STRIPE_IGNORED: &str = r#"{"policy": "Secrets detection", "type": "Stripe",
        "detector_group_name": "stripe", "matches": [{"match": "ignored-locally", "type": "apikey"}]}"#;

    fn shadow_config(url: String) -> config::Config {
        let mut config = test_config(url);
        config.shadow_detector = Some(SHADOW_DETECTOR.into());
        config
    }

    /// What `run` does with an event, short of printing the answer.
    fn scan_and_count(config: &config::Config, event: &str) -> Emission {
        let (emission, _, run) = scan(config, event).expect("scan");
        if let Some(run) = &run {
            shadow::record(run);
        }
        emission
    }

    /// The counts of `SHADOW_DETECTOR`: scanned, surfaced, excluded, predicted
    /// unblocked and predicted known positive.
    fn shadow_counts(dir: &Path) -> [u64; 5] {
        let raw = std::fs::read_to_string(dir.join("ai_hook_shadow.json")).expect("report");
        let report: serde_json::Value = serde_json::from_str(&raw).expect("json");
        [
            "scanned",
            "surfaced",
            "excluded",
            "predicted_unblocked",
            "predicted_known_positive",
        ]
        .map(|outcome| {
            report[SHADOW_DETECTOR]["actions"][outcome]
                .as_u64()
                .expect("count")
        })
    }

    /// GIVEN one action whose findings mix the shadow detector and others
    /// WHEN it is scanned with the shadow count off, then on
    /// THEN the answer is the same, and the action counts as unblocked only if every
    /// other finding was dropped by the dashboard or by a local rule.
    #[yare::parameterized(
        clean = { &[], [1, 0, 0, 0, 0] },
        the_detector_alone = { &[GENERIC], [1, 1, 0, 1, 0] },
        two_findings_of_the_detector = { &[GENERIC, GENERIC_KNOWN], [1, 1, 0, 1, 1] },
        another_detector_on_the_same_match = { &[GENERIC, STRIPE_ON_GENERIC], [1, 1, 0, 0, 0] },
        another_detector_without_a_group = { &[GENERIC, NO_GROUP], [1, 1, 0, 0, 0] },
        the_other_finding_is_excluded = { &[GENERIC, STRIPE_EXCLUDED], [1, 1, 0, 1, 0] },
        the_other_finding_is_ignored_locally = { &[GENERIC, STRIPE_IGNORED], [1, 1, 0, 1, 0] },
        the_detector_is_already_excluded = { &[GENERIC_EXCLUDED], [1, 0, 1, 0, 0] },
    )]
    fn the_shadow_count_needs_the_last_blocker(
        policy_breaks: &'static [&'static str],
        expected: [u64; 5],
    ) {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        let (url, _) = mock_api(MockLimits {
            policy_breaks: Some(policy_breaks),
            ..MockLimits::default()
        });
        let ignored = vec!["ignored-locally".to_string()];
        let mut off = test_config(url.clone());
        off.user.secret.ignored_matches = ignored.clone();
        let mut on = shadow_config(url);
        on.user.secret.ignored_matches = ignored;
        let event = claude_bash_event("deploy --key placeholder");

        let answer = scan(&off, &event).expect("shadow off");
        assert!(!dir.path().join("ai_hook_shadow.json").exists());
        std::fs::remove_file(dir.path().join("ai_hook_debounce.json")).expect("no replay");
        let _ = std::fs::remove_file(dir.path().join("ai_hook_verdicts.json"));

        assert_eq!(scan_and_count(&on, &event), answer.0);
        assert_eq!(shadow_counts(dir.path()), expected);

        scan_and_count(&on, &event);
        assert_eq!(shadow_counts(dir.path()), expected, "a replay is no action");

        let report = std::fs::read_to_string(dir.path().join("ai_hook_shadow.json")).expect("read");
        for content in [
            "fake-",
            "ignored-locally",
            "deploy",
            "placeholder",
            "/tmp",
            "abc.jsonl",
        ] {
            assert!(!report.contains(content), "{content} in {report}");
        }
    }

    /// GIVEN a finding of the shadow detector on an event of some agent
    /// WHEN the event is scanned
    /// THEN it is surfaced, and counts as unblocked only where the hook can stop the
    /// call or keep the output from the model.
    #[yare::parameterized(
        claude_before_a_call = { r#"{"session_id": "s", "transcript_path": "/x/s.jsonl", "hook_event_name": "PreToolUse",
            "tool_name": "Bash", "tool_input": {"command": "ls"}}"#, 1 },
        claude_bash_output = { r#"{"session_id": "s", "transcript_path": "/x/s.jsonl", "hook_event_name": "PostToolUse",
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_response": {"stdout": "out"}}"#, 1 },
        claude_file_change = { r#"{"session_id": "s", "transcript_path": "/x/s.jsonl", "hook_event_name": "PostToolUse",
            "tool_name": "Write", "tool_input": {"file_path": "/x/f"}, "tool_response": {"content": "out"}}"#, 0 },
        codex_output = { r#"{"session_id": "s", "turn_id": "t", "hook_event_name": "PostToolUse",
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_response": "out"}"#, 1 },
        cursor_before_a_call = { r#"{"cursor_version": "1", "hook_event_name": "preToolUse",
            "tool_name": "Shell", "tool_input": {"command": "ls"}}"#, 1 },
        cursor_output = { r#"{"cursor_version": "1", "hook_event_name": "postToolUse",
            "tool_name": "Shell", "tool_input": {"command": "ls"}, "tool_output": "out"}"#, 0 },
        kiro_before_a_call = { r#"{"session_id": "s", "hook_event_name": "preToolUse",
            "tool_name": "execute_bash", "tool_input": {"command": "ls"}}"#, 1 },
        kiro_output = { r#"{"session_id": "s", "hook_event_name": "postToolUse",
            "tool_name": "execute_bash", "tool_input": {"command": "ls"}, "tool_response": "out"}"#, 0 },
        kiro_cli_prompt = { r#"{"session_id": "s", "hook_event_name": "userPromptSubmit", "prompt": "hi"}"#, 1 },
        kiro_ide_prompt = { r#"{"session_id": "s", "hook_event_name": "UserPromptSubmit", "prompt": "hi"}"#, 0 },
        vscode_before_a_call = { r#"{"session_id": "s", "transcript_path": "/x/GitHub.copilot-chat/s.json",
            "hook_event_name": "PreToolUse", "tool_name": "run_in_terminal", "tool_input": {"command": "ls"}}"#, 1 },
        vscode_output = { r#"{"session_id": "s", "transcript_path": "/x/GitHub.copilot-chat/s.json",
            "hook_event_name": "PostToolUse", "tool_name": "run_in_terminal", "tool_input": {"command": "ls"},
            "tool_response": "out"}"#, 0 },
    )]
    fn only_an_event_the_hook_can_block_counts_as_unblocked(event: &str, unblocked: u64) {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        let (url, _) = mock_api(MockLimits {
            policy_breaks: Some(&[GENERIC]),
            ..MockLimits::default()
        });

        scan_and_count(&shadow_config(url), event);

        assert_eq!(shadow_counts(dir.path()), [1, 1, 0, unblocked, 0]);
    }

    /// GIVEN a Claude Code `cat` of a file that holds a finding of the shadow detector
    /// WHEN the hooks before and after the call are counted
    /// THEN they are one action.
    #[test]
    fn a_call_that_reads_a_file_is_one_action() {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        let (url, _) = mock_api(MockLimits {
            policy_breaks: Some(&[GENERIC]),
            ..MockLimits::default()
        });
        let file = dir.path().join("notes.txt");
        std::fs::write(&file, "content").expect("write");
        let event = |name: &str| {
            serde_json::json!({
                "session_id": "s", "transcript_path": "/x/s.jsonl", "tool_use_id": "t",
                "hook_event_name": name, "tool_name": "Bash",
                "tool_input": {"command": format!("cat {}", file.display())},
                "tool_response": {"stdout": "content"},
            })
            .to_string()
        };

        scan_and_count(&shadow_config(url.clone()), &event("PreToolUse"));
        scan_and_count(&shadow_config(url), &event("PostToolUse"));

        assert_eq!(shadow_counts(dir.path()), [1, 1, 0, 1, 0]);
    }

    /// GIVEN a Kiro IDE prompt that names a file, which the parser scans on its own
    /// WHEN the finding is in the file
    /// THEN it is surfaced only: the IDE sends the prompt anyway.
    #[test]
    fn a_kiro_ide_prompt_that_names_a_file_is_not_unblocked() {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        let (url, _) = mock_api(MockLimits {
            policy_breaks: Some(&[GENERIC]),
            ..MockLimits::default()
        });
        std::fs::write(dir.path().join("notes.txt"), "content").expect("write");
        let event = serde_json::json!({
            "session_id": "s", "cwd": dir.path(), "hook_event_name": "UserPromptSubmit",
            "prompt": "read @notes.txt",
        });

        scan_and_count(&shadow_config(url), &event.to_string());

        assert_eq!(shadow_counts(dir.path()), [1, 1, 0, 0, 0]);
    }

    /// GIVEN the shadow count
    /// WHEN an event is scanned
    /// THEN its answer is ready before the count takes its lock.
    #[test]
    fn the_answer_does_not_wait_for_the_shadow_count() {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        let (url, _) = mock_api(MockLimits {
            policy_breaks: Some(&[GENERIC]),
            ..MockLimits::default()
        });

        let (.., run) = scan(&shadow_config(url), &claude_bash_event("ls")).expect("scan");

        assert!(run.is_some());
        assert!(!dir.path().join("ai_hook_shadow.lock").exists());
    }

    /// GIVEN an MCP call that holds a finding of the shadow detector
    /// WHEN an MCP policy refuses the call too
    /// THEN turning the detector off would not unblock it.
    #[yare::parameterized(
        allowed_by_the_policies = { (true, ""), [1, 1, 0, 1, 0] },
        refused_by_a_policy = { (false, "Not allowed"), [1, 1, 0, 0, 0] },
    )]
    fn an_mcp_refusal_is_another_blocker(verdict: (bool, &'static str), expected: [u64; 5]) {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        cache_discovery();
        let (url, _) = mock_api(MockLimits {
            policy_breaks: Some(&[GENERIC]),
            mcp_verdict: Ok(verdict),
            ..MockLimits::default()
        });

        scan_and_count(&shadow_config(url), &claude_mcp_event("a title"));

        assert_eq!(shadow_counts(dir.path()), expected);
    }

    /// GIVEN an event scanned in two requests, one of which fails
    /// WHEN the other one finds a secret
    /// THEN the findings are incomplete, so the event is not counted.
    #[test]
    fn a_partly_failed_scan_is_not_counted() {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        let (url, _) = mock_api(MockLimits {
            max_documents_per_scan: 1,
            fail_scan: Some(1),
            policy_breaks: Some(&[GENERIC]),
            ..MockLimits::default()
        });
        let mut payloads = [text_payload("a", "one"), text_payload("b", "two")];

        let (.., findings) = scan_payloads(&shadow_config(url), &mut payloads)
            .expect("scan")
            .expect("scanned");
        assert!(findings.surfaced && findings.incomplete);

        shadow::record(&shadow::Run {
            detector: SHADOW_DETECTOR.into(),
            event: serde_json::json!({}),
            findings,
            latency: std::time::Duration::ZERO,
        });
        assert!(!dir.path().join("ai_hook_shadow.json").exists());
    }

    /// GIVEN an API that answers no result for the document it was sent
    /// WHEN the event is scanned
    /// THEN it is not counted as a scanned action.
    #[test]
    fn an_answer_without_results_is_not_counted() {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        let (url, _) = mock_api(MockLimits {
            no_results: true,
            ..MockLimits::default()
        });

        scan_and_count(&shadow_config(url), &claude_bash_event("ls"));

        assert!(!dir.path().join("ai_hook_shadow.json").exists());
    }

    /// GIVEN a stored verdict that cannot be parsed
    /// WHEN the same payload reaches us again
    /// THEN it is scanned again, and answered with the same verdict.
    #[test]
    fn an_unreadable_stored_verdict_falls_back_to_scanning() {
        let (_guard, dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits::default());
        let config = test_config(url);
        let event = claude_bash_event(&format!("aws configure set key {SECRET}"));

        let first = scan(&config, &event).expect("first");
        std::fs::write(dir.path().join("ai_hook_debounce.json"), "{ truncated").expect("write");
        let second = scan(&config, &event).expect("second");

        assert_eq!(first, second);
        assert_eq!(second.1, status::Outcome::Scanned);
        assert_eq!(recorded.batches.lock().expect("lock").len(), 2);
    }

    /// GIVEN `exit_zero`
    /// WHEN an exit code is applied
    /// THEN only SCAN_FOUND_PROBLEMS (1) is rewritten to 0.
    #[test]
    fn exit_zero_only_rewrites_the_scan_found_problems_code() {
        assert_eq!(apply_exit_zero(1, true), 0);
        // A config-load failure is not a scan result.
        assert_eq!(apply_exit_zero(128, true), 128);
        assert_eq!(apply_exit_zero(1, false), 1);
        assert_eq!(apply_exit_zero(2, true), 2);
        assert_eq!(apply_exit_zero(0, true), 0);
    }

    /// GIVEN a path
    /// WHEN its extension is tested
    /// THEN only the vendored binary extensions match.
    #[test]
    fn binary_extensions_are_recognised() {
        assert!(is_path_binary(Path::new("/tmp/a.png")));
        assert!(is_path_binary(Path::new("/tmp/a.zip")));
        assert!(!is_path_binary(Path::new("/tmp/a.env")));
        assert!(!is_path_binary(Path::new("/tmp/a")));
    }

    /// GIVEN a candidate read path holding a whole heredoc command, and one whose
    /// components are each short but whose total is over PATH_MAX
    /// WHEN it is measured against the filesystem's limits
    /// THEN neither can name a file, while an ordinary path still can.
    #[test]
    fn an_over_long_candidate_cannot_be_a_path() {
        let heredoc = format!(
            "> /tmp/probe.py <<'PYEOF'\n{}\nPYEOF",
            "x = 1\n".repeat(500)
        );
        assert!(cannot_be_a_path(&heredoc));
        assert!(cannot_be_a_path(&format!("/tmp/{}.env", "a".repeat(300))));
        assert!(cannot_be_a_path(&"/dir".repeat(2000)));
        assert!(!cannot_be_a_path("/tmp/creds.env"));
        assert!(!cannot_be_a_path(r"C:\Users\me\creds.env"));
    }

    /// GIVEN a Read payload pointing at a path that is not a file
    /// WHEN its scannable content is taken
    /// THEN the payload's own text is scanned instead.
    #[test]
    fn read_payload_for_a_missing_file_falls_back_to_payload_content() {
        let mut p = Payload {
            event_type: EventType::PreToolUse,
            tool: Some(Tool::Read),
            content: "inline".into(),
            identifier: "/nonexistent/nope.txt".into(),
            agent: payload::Agent::Claude,
            cwd: String::new(),
            raw: serde_json::Value::Object(Default::default()),
            read_range: Some((200, None)),
        };
        assert_eq!(
            scannable(&offline_config(), &mut p),
            Some(("inline".into(), "/nonexistent/nope.txt".into()))
        );
        // The inline content is not a slice: the block message offsets no line.
        assert_eq!(p.read_range, None);
    }

    /// GIVEN a Read payload pointing at a real text file
    /// WHEN its scannable content is taken
    /// THEN the file is read from disk and scanned under its own path.
    #[test]
    fn read_payload_for_an_existing_file_scans_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("creds.env");
        std::fs::write(&path, "TOKEN=abc").expect("write");
        let mut p = Payload {
            event_type: EventType::PreToolUse,
            tool: Some(Tool::Read),
            content: String::new(),
            identifier: path.to_string_lossy().to_string(),
            agent: payload::Agent::Claude,
            cwd: String::new(),
            raw: serde_json::Value::Object(Default::default()),
            read_range: None,
        };
        let (content, filename) = scannable(&offline_config(), &mut p).expect("scannable");
        assert_eq!(content, "TOKEN=abc");
        assert_eq!(filename, path.to_string_lossy());
    }

    /// GIVEN a file over the API's document ceiling
    /// WHEN the agent reads a range of it
    /// THEN the slice is small enough to scan, where the whole file would have
    /// been skipped.
    #[test]
    fn a_ranged_read_of_an_oversized_file_still_produces_a_scannable_document() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("big.txt");
        let line = "x".repeat(99);
        let content: Vec<String> = (0..20_000).map(|_| line.clone()).collect();
        std::fs::write(&path, content.join("\n")).expect("write");
        assert!(
            std::fs::metadata(&path).expect("stat").len() as usize > config::MAXIMUM_DOCUMENT_SIZE
        );

        let payload = |read_range| Payload {
            event_type: EventType::PreToolUse,
            tool: Some(Tool::Read),
            content: String::new(),
            identifier: path.to_string_lossy().to_string(),
            agent: payload::Agent::Claude,
            cwd: String::new(),
            raw: serde_json::Value::Object(Default::default()),
            read_range,
        };
        let config = offline_config();
        assert!(
            scannable(&config, &mut payload(None))
                .expect("whole file")
                .0
                .len()
                > config::MAXIMUM_DOCUMENT_SIZE
        );
        let sliced = scannable(&config, &mut payload(Some((1, Some(10)))))
            .expect("slice")
            .0;
        assert!(sliced.len() < config::MAXIMUM_DOCUMENT_SIZE);
        assert_eq!(sliced.lines().count(), 11);
    }

    /// GIVEN the same secret written in each encoding a byte-order mark announces
    /// WHEN the bytes are decoded
    /// THEN the secret comes back verbatim, and no mark is left in the text.
    #[test]
    fn every_byte_order_mark_decodes_to_the_same_text() {
        let text = "AWS_SECRET=byIvSsomethingTXHU\n";

        let utf16 = |big_endian: bool| {
            let mut bytes = if big_endian {
                vec![0xFE, 0xFF]
            } else {
                vec![0xFF, 0xFE]
            };
            for unit in text.encode_utf16() {
                bytes.extend_from_slice(&if big_endian {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                });
            }
            bytes
        };
        let utf32 = |big_endian: bool| {
            let mut bytes = if big_endian {
                vec![0x00, 0x00, 0xFE, 0xFF]
            } else {
                vec![0xFF, 0xFE, 0x00, 0x00]
            };
            for c in text.chars() {
                bytes.extend_from_slice(&if big_endian {
                    (c as u32).to_be_bytes()
                } else {
                    (c as u32).to_le_bytes()
                });
            }
            bytes
        };
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(text.as_bytes());

        for (name, bytes) in [
            // What PowerShell's `Out-File` writes by default.
            ("utf-16le", utf16(false)),
            ("utf-16be", utf16(true)),
            ("utf-32le", utf32(false)),
            ("utf-32be", utf32(true)),
            ("utf-8 bom", utf8_bom),
            ("utf-8", text.as_bytes().to_vec()),
        ] {
            assert_eq!(decode(&bytes), text, "{name}");
        }
    }

    /// GIVEN bytes that are no valid encoding at all, with an ASCII secret in them
    /// WHEN they are decoded
    /// THEN the secret survives, because skipping the file would allow the read
    /// with nothing scanned.
    #[test]
    fn undecodable_bytes_keep_their_ascii_rather_than_being_skipped() {
        let mut bytes = vec![0x80, 0xFF, 0xFE_u8];
        bytes.extend_from_slice(b"token=byIvSsomethingTXHU");
        bytes.push(0x81);
        assert!(decode(&bytes).contains("token=byIvSsomethingTXHU"));
    }

    /// GIVEN a Read payload pointing at a UTF-16LE file, as PowerShell writes them
    /// WHEN its scannable content is taken
    /// THEN the text is scanned instead of the file being silently skipped.
    #[test]
    fn a_utf16_file_is_scanned_not_skipped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("secrets.txt");
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "AWS_SECRET=byIvSsomethingTXHU\n".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&path, &bytes).expect("write");
        let mut p = Payload {
            event_type: EventType::PreToolUse,
            tool: Some(Tool::Read),
            content: String::new(),
            identifier: path.to_string_lossy().to_string(),
            agent: payload::Agent::Claude,
            cwd: String::new(),
            raw: serde_json::Value::Object(Default::default()),
            read_range: None,
        };
        assert_eq!(
            scannable(&offline_config(), &mut p).expect("scannable").0,
            "AWS_SECRET=byIvSsomethingTXHU\n"
        );
    }

    /// GIVEN a whole-file read of a file no encoding could bring under the ceiling
    /// WHEN its scannable content is taken
    /// THEN nothing is read: the bytes would be skipped anyway, and reading them
    /// first is how a multi-GB `@big.log` became an OOM with no verdict at all.
    #[test]
    fn an_oversized_whole_file_read_is_not_read_into_memory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("big.log");
        let file = std::fs::File::create(&path).expect("create");
        // Sparse: 64 MiB of length without 64 MiB on disk or in this process.
        let size = 64 * 1024 * 1024;
        file.set_len(size).expect("set_len");
        drop(file);
        assert!(size > (config::MAXIMUM_DOCUMENT_SIZE * 4) as u64);

        let mut p = Payload {
            event_type: EventType::PreToolUse,
            tool: Some(Tool::Read),
            content: String::new(),
            identifier: path.to_string_lossy().to_string(),
            agent: payload::Agent::Claude,
            cwd: String::new(),
            raw: serde_json::Value::Object(Default::default()),
            read_range: None,
        };
        assert_eq!(scannable(&offline_config(), &mut p), None);
    }

    /// GIVEN a Read payload pointing at a file with a binary extension
    /// WHEN its scannable content is taken
    /// THEN the file is not read from disk.
    #[test]
    fn binary_files_are_not_read_from_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("image.png");
        std::fs::write(&path, "not really a png").expect("write");
        let mut p = Payload {
            event_type: EventType::PreToolUse,
            tool: Some(Tool::Read),
            content: String::new(),
            identifier: path.to_string_lossy().to_string(),
            agent: payload::Agent::Claude,
            cwd: String::new(),
            raw: serde_json::Value::Object(Default::default()),
            read_range: None,
        };
        assert_eq!(
            scannable(&offline_config(), &mut p).expect("scannable").0,
            ""
        );
    }

    /// A Claude Code call of the `create_issue` tool of the `github` server.
    fn claude_mcp_event(title: &str) -> String {
        serde_json::json!({
            "session_id": "abc",
            "transcript_path": "/Users/x/.claude/projects/p/abc.jsonl",
            "cwd": "/repo",
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__github__create_issue",
            "tool_input": {"title": title},
        })
        .to_string()
    }

    /// Caches a fresh discovery that names the `github` configuration `GitHub`.
    fn cache_discovery() {
        use gitguardian_api::models::ai_discovery::mcp_configuration::McpConfiguration;
        use gitguardian_api::models::ai_discovery::mcp_server::McpServer;
        use gitguardian_api::models::ai_discovery::scope::McpScope;
        use gitguardian_api::models::ai_discovery::transport::McpTransport;
        use gitguardian_api::models::ai_discovery::{AiDiscovery, UserInfo};

        let mut server = McpServer::new("GitHub");
        server.configurations.push(McpConfiguration::new(
            "github",
            "claude-code",
            McpScope::User,
            McpTransport::Stdio,
        ));
        let mut discovery = AiDiscovery::new(UserInfo::new("host", "dev", "machine"), 0.5);
        discovery.servers.push(server);
        crate::ai_discovery::cache::save_cache(&discovery);
    }

    /// The answer a blocked event gets, with `message` as the reason.
    fn blocked(event: &str, message: &str) -> Emission {
        let payloads = payload::parse(event).expect("parses");
        output::emission(&HookResult::block(&payloads[0], message.into(), 0))
    }

    /// The answer a clean event gets.
    fn allowed(event: &str) -> Emission {
        let payloads = payload::parse(event).expect("parses");
        output::emission(&HookResult::allow(&payloads[0]))
    }

    /// The answer a clean MCP call gets when its policies could not be checked.
    fn unchecked(event: &str) -> Emission {
        let payloads = payload::parse(event).expect("parses");
        output::emission(&HookResult::allow_with_warning(
            &payloads[0],
            mcp::UNCHECKED_WARNING.into(),
        ))
    }

    /// GIVEN a clean Claude Code MCP tool call, and MCP policies that allow it,
    /// refuse it, cannot answer, or do not exist on the instance
    /// WHEN the hook answers
    /// THEN it reports the call once, blocks it only when GitGuardian refuses, and
    /// warns only when GitGuardian could not answer
    #[test]
    fn the_mcp_policies_decide_a_clean_mcp_call() {
        for (verdict, answer) in [
            (Ok((true, "")), "allowed"),
            (Ok((false, "GitHub is not approved")), "refused"),
            (Err(500), "unchecked"),
            (Err(429), "unchecked"),
            (Err(404), "allowed"),
        ] {
            let (_guard, _dir) = verdict_cache::with_cache_dir();
            cache_discovery();
            let (url, recorded) = mock_api(MockLimits {
                mcp_verdict: verdict,
                ..Default::default()
            });
            let event = claude_mcp_event("a clean title");

            let (emission, ..) = scan(&test_config(url), &event).expect("scan");

            let expected = match answer {
                "refused" => blocked(&event, "GitHub is not approved"),
                "unchecked" => unchecked(&event),
                _ => allowed(&event),
            };
            assert_eq!(emission, expected, "{verdict:?}");
            let activities = recorded.activities.lock().expect("lock");
            assert_eq!(activities.len(), 1, "{verdict:?}");
            assert_eq!(
                (
                    &activities[0]["server"],
                    &activities[0]["tool"],
                    &activities[0]["agent"],
                    &activities[0]["cwd"],
                    &activities[0]["input"],
                ),
                (
                    &serde_json::json!("GitHub"),
                    &serde_json::json!("create_issue"),
                    &serde_json::json!("claude-code"),
                    &serde_json::json!("/repo"),
                    &serde_json::json!({"title": "a clean title"}),
                )
            );
            assert_eq!(recorded.discoveries.load(Ordering::SeqCst), 0);
        }
    }

    /// GIVEN an MCP tool call whose input holds a secret, and policies that refuse it
    /// WHEN the hook answers
    /// THEN the secret is what blocks it, and the call is still reported
    #[test]
    fn a_secret_blocks_before_the_mcp_policies() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        cache_discovery();
        let (url, recorded) = mock_api(MockLimits {
            mcp_verdict: Ok((false, "GitHub is not approved")),
            ..Default::default()
        });

        let (emission, ..) = scan(&test_config(url), &claude_mcp_event(SECRET)).expect("scan");

        let Emission::Stdout(answer, _) = emission else {
            panic!("no answer: {emission:?}");
        };
        let reason = answer["hookSpecificOutput"]["permissionDecisionReason"].to_string();
        assert!(!reason.contains("not approved"), "{reason}");
        assert_eq!(recorded.activities.lock().expect("lock").len(), 1);
    }

    /// GIVEN an MCP tool call whose input holds a secret, and policies that
    /// cannot answer
    /// WHEN the hook answers
    /// THEN the secret blocks it, without the warning that the call was allowed
    #[test]
    fn a_secret_block_does_not_say_the_call_was_allowed() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        cache_discovery();
        let (url, _) = mock_api(MockLimits {
            mcp_verdict: Err(500),
            ..Default::default()
        });

        let (emission, ..) = scan(&test_config(url), &claude_mcp_event(SECRET)).expect("scan");

        let Emission::Stdout(answer, _) = emission else {
            panic!("no answer: {emission:?}");
        };
        assert_eq!(
            answer["hookSpecificOutput"]["permissionDecision"],
            serde_json::json!("deny")
        );
        assert!(!answer.to_string().contains("NOT checked"), "{answer}");
    }

    /// GIVEN no discovery in the cache
    /// WHEN an MCP tool call is reported
    /// THEN the machine is discovered and sent first, the answer is cached, and
    /// the next call reuses it
    #[test]
    fn an_mcp_call_without_a_cached_discovery_sends_one() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let home = tempfile::tempdir().expect("tempdir");
        // SAFETY: serialised by the guard above.
        unsafe { std::env::set_var("GG_USER_HOME_DIR", home.path()) };
        let (url, recorded) = mock_api(MockLimits::default());
        let config = test_config(url);

        scan(&config, &claude_mcp_event("first")).expect("scan");
        scan(&config, &claude_mcp_event("second")).expect("scan");
        // SAFETY: serialised by the guard above.
        unsafe { std::env::remove_var("GG_USER_HOME_DIR") };

        assert_eq!(recorded.discoveries.load(Ordering::SeqCst), 1);
        assert!(crate::ai_discovery::cache::load_cache().is_some());
        assert_eq!(recorded.activities.lock().expect("lock").len(), 2);
    }

    /// GIVEN a Claude Code Bash call
    /// WHEN the hook answers
    /// THEN no MCP activity is reported
    #[test]
    fn only_an_mcp_call_is_reported() {
        let (_guard, _dir) = verdict_cache::with_cache_dir();
        let (url, recorded) = mock_api(MockLimits::default());

        scan(&test_config(url), &claude_bash_event("ls")).expect("scan");

        assert!(recorded.activities.lock().expect("lock").is_empty());
        assert_eq!(recorded.discoveries.load(Ordering::SeqCst), 0);
    }
}
