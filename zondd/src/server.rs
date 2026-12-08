mod credentials;

use crate::{
    create_new, execution,
    history::{History, now},
    output_filter, requirements,
    rules::Rules,
    security::Runtime,
};
use anyhow::{Context, Result, ensure};
use libzond::{
    AskpassReply, AskpassRequest, CallerPermissions, CheckInput, Command, CredentialChallenge,
    Envelope, Event, MAX_REQUEST_BYTES, Pending, PolicyCheck, Request, RequestRecord, SecretString,
    config::{Config, Decision, OutputFilter, validate_command, validate_cwd},
    wire,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, BufReader},
    net::{UnixListener, UnixStream},
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
    time::Instant,
};
use tracing::Instrument;

static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);

struct ConnectionLog {
    span: tracing::Span,
    started: Instant,
    outcome: &'static str,
}

impl Drop for ConnectionLog {
    fn drop(&mut self) {
        self.span.in_scope(|| {
            tracing::info!(
                elapsed_ms = self.started.elapsed().as_millis() as u64,
                outcome = self.outcome,
                "client disconnected"
            );
        });
    }
}

fn log_client(envelope: &Envelope<Request>, request: &serde_json::Value) {
    let span = tracing::Span::current();
    span.record("protocol", libzond::protocol::PROTOCOL);
    span.record("method", request["method"].as_str().unwrap_or("unknown"));
    let extensions = envelope.extensions.as_ref();
    for (name, version, info) in [
        (
            "client_name",
            "client_version",
            extensions.and_then(|e| e.client.as_ref()),
        ),
        (
            "via_name",
            "via_version",
            extensions.and_then(|e| e.via.as_ref()),
        ),
    ] {
        // Peer-reported labels are diagnostics, never authentication. Bound and
        // escape them so a client cannot inject lines or flood the journal.
        for (field, value) in [
            (name, info.map(|info| info.name.as_str())),
            (version, info.map(|info| info.version.as_str())),
        ] {
            let value: String = value.unwrap_or("unknown").chars().take(128).collect();
            span.record(field, tracing::field::debug(value));
        }
    }
    tracing::info!("client identified");
}

#[derive(Clone)]
struct Entry {
    record: RequestRecord,
    request: Pending,
    deadline: Instant,
    decision: Decision,
    approved: bool,
    fresh_review: bool,
    had_pending: bool,
    rule: Option<libzond::rules::Invocation>,
}
struct Active {
    config: Arc<Config>,
    revision: String,
    pending: BTreeMap<String, Entry>,
    jobs: BTreeMap<String, tokio::task::AbortHandle>,
    askpass_jobs: BTreeMap<String, AskpassJob>,
    credentials: BTreeMap<String, AwaitingCredential>,
    interactions: BTreeMap<String, credentials::Waiting>,
    recipients: BTreeMap<String, credentials::Session>,
    running: usize,
    connections: usize,
    history: History,
    rules: Rules,
    stopping: bool,
}
struct AskpassJob {
    request_id: String,
    principal: String,
    command: Command,
    operation: String,
}
struct AwaitingCredential {
    challenge: CredentialChallenge,
    reply: oneshot::Sender<Option<SecretString>>,
}
struct AskpassGuard {
    state: Arc<State>,
    token: String,
    request_id: String,
    path: PathBuf,
}
impl Drop for AskpassGuard {
    fn drop(&mut self) {
        let mut active = self.state.active.lock().unwrap();
        active.askpass_jobs.remove(&self.token);
        active
            .credentials
            .retain(|_, c| c.challenge.request_id != self.request_id);
        let _ = std::fs::remove_file(&self.path);
        self.state.changed.send_replace(());
    }
}

fn audit_request(request: &Request) -> serde_json::Value {
    match request {
        Request::AnswerInteraction {
            challenge_id,
            values,
        } => {
            json!({"method":"answer_interaction","challenge_id":challenge_id,"provided":values.is_some()})
        }
        Request::Credential {
            challenge_id,
            password,
        } => {
            json!({"method":"credential","challenge_id":challenge_id,"provided":password.is_some()})
        }
        _ => {
            let mut value =
                serde_json::to_value(request).unwrap_or_else(|_| json!({"method":"invalid"}));
            // Searching must not create an audit entry containing the search text itself.
            if matches!(request, Request::History { .. } | Request::Actions { .. }) {
                value.as_object_mut().unwrap().remove("query");
            }
            value
        }
    }
}

fn install_askpass(
    state: &Arc<State>,
    config: &Config,
    request_id: &str,
    principal: &str,
    command: &Command,
    operation: Option<&str>,
) -> Result<AskpassGuard> {
    ensure!(
        // SAFETY: prctl only reads the calling thread's no-new-privileges bit.
        unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } == 0,
        "sudo_password needs a zondd service without NoNewPrivileges"
    );
    let token = uuid::Uuid::new_v4().to_string();
    let path = config.runtime_dir.join(format!("askpass-{token}"));
    std::os::unix::fs::symlink(format!("/proc/{}/exe", std::process::id()), &path)?;
    state.active.lock().unwrap().askpass_jobs.insert(
        token.clone(),
        AskpassJob {
            request_id: request_id.into(),
            principal: principal.into(),
            command: command.clone(),
            operation: operation.unwrap_or("raw exec").into(),
        },
    );
    Ok(AskpassGuard {
        state: state.clone(),
        token,
        request_id: request_id.into(),
        path,
    })
}

async fn accept_askpass(listener: UnixListener, state: Arc<State>) -> Result<()> {
    let mut clients = JoinSet::new();
    let permits = Arc::new(Semaphore::new(128));
    loop {
        tokio::select! {
            connection = listener.accept() => {
                let (socket, _) = connection?;
                let uid = socket.peer_cred()?.uid();
                if uid != libzond::paths::current_uid() && uid != 0 { continue; }
                let Ok(permit) = permits.clone().try_acquire_owned() else { continue; };
                let state = state.clone();
                clients.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_askpass(socket, state).await {
                        tracing::debug!(%error, "askpass request failed");
                    }
                });
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
}

async fn handle_askpass(socket: UnixStream, state: Arc<State>) -> Result<()> {
    let (read, mut write) = socket.into_split();
    let mut read = BufReader::new(read);
    let request: AskpassRequest =
        tokio::time::timeout(Duration::from_secs(10), wire::read(&mut read, 8192))
            .await??
            .context("empty askpass request")?;
    ensure!(request.prompt.len() <= 4096, "askpass prompt too long");
    let (reply, receive) = oneshot::channel();
    let challenge = {
        let mut active = state.active.lock().unwrap();
        let job = active
            .askpass_jobs
            .get(&request.token)
            .context("unknown askpass job")?;
        let challenge = CredentialChallenge {
            challenge_id: uuid::Uuid::new_v4().to_string(),
            request_id: job.request_id.clone(),
            principal: job.principal.clone(),
            command: job.command.clone(),
            operation: job.operation.clone(),
            prompt: request.prompt,
            expires_unix_ms: now() + 86_400_000,
        };
        active.credentials.insert(
            challenge.challenge_id.clone(),
            AwaitingCredential {
                challenge: challenge.clone(),
                reply,
            },
        );
        state.changed.send_replace(());
        challenge
    };
    let mut extra = [0u8; 1];
    let response: Result<Option<SecretString>> = tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(86_400), receive) => {
            Ok(result.context("credential challenge expired")?.context("job stopped")?)
        }
        result = read.read(&mut extra) => {
            result?;
            anyhow::bail!("askpass disconnected")
        }
    };
    state
        .active
        .lock()
        .unwrap()
        .credentials
        .remove(&challenge.challenge_id);
    state.changed.send_replace(());
    let password = response?;
    wire::write(&mut write, &AskpassReply { password }).await
}
enum Control {
    Reload {
        revision: Option<String>,
        reply: oneshot::Sender<Result<Event>>,
    },
    Retry {
        request_id: String,
        reply: oneshot::Sender<Result<Event>>,
        actor: serde_json::Value,
    },
}
struct State {
    active: Mutex<Active>,
    control: mpsc::Sender<Control>,
    changed: watch::Sender<()>,
}
struct RequestGuard {
    state: Arc<State>,
    id: String,
}
struct AttachedGuard {
    state: Arc<State>,
    id: String,
    armed: bool,
}
impl Drop for AttachedGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = cancel_job_with_reason(&self.state, None, &self.id, "caller disconnected");
        }
    }
}
impl Drop for RequestGuard {
    fn drop(&mut self) {
        let mut active = self.state.active.lock().unwrap();
        active.pending.remove(&self.id);
        if let Ok(mut record) = active.history.get(&self.id)
            && !record.is_terminal()
        {
            record.status = if active.stopping {
                "interrupted"
            } else {
                "cancelled"
            }
            .into();
            record.reason = if active.stopping {
                "daemon stopped"
            } else {
                "caller disconnected"
            }
            .into();
            let reason = record.reason.clone();
            if let Err(error) =
                active
                    .history
                    .record(&mut record, "request_cancelled", json!({"reason":reason}))
            {
                tracing::error!(%error, "could not record cancellation");
            }
            self.state.changed.send_replace(());
        }
    }
}
struct CapacityGuard {
    state: Arc<State>,
    execution: bool,
}
impl Drop for CapacityGuard {
    fn drop(&mut self) {
        let mut active = self.state.active.lock().unwrap();
        if self.execution {
            active.running -= 1;
            self.state.changed.send_replace(());
        } else {
            active.connections -= 1;
        }
    }
}

type Endpoints = BTreeMap<String, watch::Sender<bool>>;

pub async fn serve(config: Config, config_path: PathBuf, revision: String) -> Result<()> {
    let mut runtime = Runtime::create(&config.runtime_dir)?;
    for entry in std::fs::read_dir(&config.runtime_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink()
            && entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix("askpass-"))
                .is_some_and(|token| uuid::Uuid::parse_str(token).is_ok())
        {
            std::fs::remove_file(entry.path())?;
        }
    }
    let admin_socket = runtime.listen(config.runtime_dir.join("admin.sock"))?;
    let credential_socket = runtime.listen(config.runtime_dir.join("credential.sock"))?;
    let askpass_socket = runtime.listen(config.runtime_dir.join("askpass.sock"))?;
    let (control, mut control_rx) = mpsc::channel(16);
    let (changed, _) = watch::channel(());
    let mut history = History::open(&config_path)?;
    history.daemon_started(&config_path)?;
    let mut rules = Rules::load(&mut history)?;
    rules.refresh(&config, &revision, &mut history)?;
    let pruned = history.prune(now().saturating_sub(config.retention.days * 86_400_000))?;
    if pruned.rules + pruned.requests + pruned.actions > 0 {
        history.reclaim()?;
    }
    let state = Arc::new(State {
        active: Mutex::new(Active {
            config: Arc::new(config),
            revision,
            history,
            rules,
            stopping: false,
            pending: BTreeMap::new(),
            jobs: BTreeMap::new(),
            askpass_jobs: BTreeMap::new(),
            credentials: BTreeMap::new(),
            interactions: BTreeMap::new(),
            recipients: BTreeMap::new(),
            running: 0,
            connections: 0,
        }),
        control,
        changed,
    });
    let mut listeners = JoinSet::new();
    let (_admin_stop, admin_shutdown) = watch::channel(false);
    listeners.spawn(accept(admin_socket, None, state.clone(), admin_shutdown));
    listeners.spawn(accept_askpass(askpass_socket, state.clone()));
    listeners.spawn(credentials::accept(credential_socket, state.clone()));
    let mut endpoints = Endpoints::new();
    let config = state.active.lock().unwrap().config.clone();
    for name in config.principals.keys() {
        let listener = runtime.listen(config.runtime_dir.join(format!("{name}.sock")))?;
        start_endpoint(
            name.clone(),
            listener,
            &state,
            &mut endpoints,
            &mut listeners,
        );
    }
    tracing::info!(runtime = %config.runtime_dir.display(), "zondd ready");
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let sweep_period = Duration::from_secs(3600);
    let mut retention = tokio::time::interval_at(Instant::now() + sweep_period, sweep_period);
    retention.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let outcome = loop {
        tokio::select! {
            _ = retention.tick() => {
                let result = (|| -> Result<()> {
                    let mut active = state.active.lock().unwrap();
                    refresh_rules(&mut active)?;
                    let cutoff = now().saturating_sub(active.config.retention.days * 86_400_000);
                    let pruned = active.history.prune(cutoff)?;
                    if pruned.rules + pruned.requests + pruned.actions > 0 {
                        active.history.reclaim()?;
                    }
                    Ok(())
                })();
                if let Err(error) = result { tracing::error!(%error, "history retention failed"); }
            }
            r = tokio::signal::ctrl_c() => break r.map_err(anyhow::Error::from),
            _ = terminate.recv() => break Ok(()),
            _ = hangup.recv() => {
                state.active.lock().unwrap().history.audit(None, "reload_requested", json!({"source":"SIGHUP"}))?;
                if let Err(error) = reload(&config_path, None, &state, &mut runtime, &mut endpoints, &mut listeners) {
                    let _ = state.active.lock().unwrap().history.audit(None, "reload_failed", json!({"error":error.to_string()}));
                    tracing::error!(%error, "policy reload rejected; active policy unchanged");
                }
            }
            Some(request) = control_rx.recv() => match request {
                Control::Reload { revision, reply } => {
                    let result = reload(&config_path, revision.as_deref(), &state, &mut runtime, &mut endpoints, &mut listeners);
                    if let Err(error) = &result { let _ = state.active.lock().unwrap().history.audit(None, "reload_failed", json!({"error":error.to_string()})); }
                    let _ = reply.send(result);
                }
                Control::Retry { request_id, reply, actor } => {
                    let record = (|| {
                        let old = state.active.lock().unwrap().history.get(&request_id)?;
                        ensure!(old.is_terminal(), "request is still active");
                        submit(&state, old.principal, old.input, Some(request_id), actor)
                    })();
                    let result = record.map(|record| {
                        spawn_job(&state, record)
                    });
                    let _ = reply.send(result);
                }
            },
            result = listeners.join_next() => {
                // Retired principal listeners finish after their existing clients drain.
                if !matches!(result, Some(Ok(Ok(())))) { break Err(anyhow::anyhow!("listener stopped: {result:?}")); }
            }
        }
    };
    {
        let mut active = state.active.lock().unwrap();
        active.stopping = true;
        active.history.audit(None, "daemon_stopping", json!({}))?;
    }
    for job in state.active.lock().unwrap().jobs.values() {
        job.abort();
    }
    listeners.abort_all();
    while listeners.join_next().await.is_some() {}
    drop(runtime);
    outcome
}

fn start_endpoint(
    name: String,
    listener: UnixListener,
    state: &Arc<State>,
    endpoints: &mut Endpoints,
    listeners: &mut JoinSet<Result<()>>,
) {
    let (stop, shutdown) = watch::channel(false);
    endpoints.insert(name.clone(), stop);
    listeners.spawn(accept(listener, Some(name), state.clone(), shutdown));
}

fn reload(
    path: &Path,
    expected: Option<&str>,
    state: &Arc<State>,
    runtime: &mut Runtime,
    endpoints: &mut Endpoints,
    listeners: &mut JoinSet<Result<()>>,
) -> Result<Event> {
    let text = libzond::config::read(path)?;
    let config = Arc::new(Config::parse(&text)?);
    let revision = libzond::config::revision(&text);
    ensure!(
        expected.is_none_or(|expected| expected == revision),
        "configuration changed; reload the editor before applying"
    );
    {
        let active = state.active.lock().unwrap();
        ensure!(
            config.runtime_dir == active.config.runtime_dir,
            "changing runtime_dir requires a restart"
        );
        if revision == active.revision {
            return Ok(Event::Reloaded {
                revision,
                cancelled_approvals: 0,
                retained_approvals: 0,
                allowed_approvals: 0,
                refreshed_approvals: 0,
            });
        }
    }
    // Prepare every new socket before publishing any of the new policy.
    let mut added = Vec::new();
    for name in config
        .principals
        .keys()
        .filter(|name| !endpoints.contains_key(*name))
    {
        let path = config.runtime_dir.join(format!("{name}.sock"));
        match runtime.add(path.clone()) {
            Ok(listener) => added.push((name.clone(), path, listener)),
            Err(error) => {
                for (_, path, _) in &added {
                    let _ = runtime.remove(path);
                }
                return Err(error)
                    .context("could not create new principal socket; active policy unchanged");
            }
        }
    }
    let mut cancelled_approvals = 0;
    let mut retained_approvals = 0;
    let mut allowed_approvals = 0;
    let mut refreshed_approvals = 0;
    {
        let mut active = state.active.lock().unwrap();
        let changed_rules = active.rules.invalidated(&config, &revision);
        let mut rules = active.rules.clone();
        for rule in &changed_rules {
            rules.0.remove(&rule.proposal.id);
        }
        let mut pending = active.pending.clone();
        for entry in pending.values_mut().filter(|e| !e.record.is_terminal()) {
            let old_id = entry.request.approval_id.clone();
            reevaluate(&config, &rules, entry);
            if entry.record.is_terminal() {
                cancelled_approvals += 1;
            } else if entry.request.approval_id != old_id {
                refreshed_approvals += 1;
            } else if entry.decision == Decision::Allow {
                allowed_approvals += 1;
            } else {
                retained_approvals += 1;
            }
        }
        let records: Vec<_> = pending.values().map(|e| e.record.clone()).collect();
        if let Err(error) = active
            .history
            .reevaluated(&records, &revision, &changed_rules)
        {
            for (_, path, _) in &added {
                let _ = runtime.remove(path);
            }
            return Err(error).context("could not log policy change; active policy unchanged");
        }
        active.rules = rules;
        active.config = config.clone();
        credentials::invalidate(&mut active);
        active.revision = revision.clone();
        active.pending = pending;
    }
    state.changed.send_replace(());
    let removed: Vec<_> = endpoints
        .keys()
        .filter(|name| !config.principals.contains_key(*name))
        .cloned()
        .collect();
    for name in removed {
        if let Err(error) = runtime.remove(&config.runtime_dir.join(format!("{name}.sock"))) {
            tracing::warn!(%name, %error, "could not remove retired socket");
        }
        if let Some(stop) = endpoints.remove(&name) {
            let _ = stop.send(true);
        }
    }
    for (name, _, listener) in added {
        start_endpoint(name, listener, state, endpoints, listeners);
    }
    tracing::info!(%revision, cancelled_approvals, "policy reloaded");
    Ok(Event::Reloaded {
        revision,
        cancelled_approvals,
        retained_approvals,
        allowed_approvals,
        refreshed_approvals,
    })
}

async fn accept(
    listener: UnixListener,
    principal: Option<String>,
    state: Arc<State>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut clients = JoinSet::new();
    let admin_permits = Arc::new(Semaphore::new(16));
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            connection = listener.accept() => {
                let (socket, _) = connection?;
                let peer = socket.peer_cred()?;
                let uid = peer.uid();
                if uid != libzond::paths::current_uid() {
                    state.active.lock().unwrap().history.audit(None, "connection_rejected", json!({"uid":uid,"reason":"different Unix user"}))?;
                    continue;
                }
                let mut admin_permit = None;
                let mut caller_permit = None;
                if principal.is_none() {
                    let Ok(permit) = admin_permits.clone().try_acquire_owned() else {
                        state.active.lock().unwrap().history.audit(None, "connection_rejected", json!({"reason":"admin capacity exhausted"}))?;
                        continue;
                    };
                    admin_permit = Some(permit);
                } else {
                    let mut active = state.active.lock().unwrap();
                    if active.connections >= active.config.limits.max_connections {
                        active.history.audit(None, "connection_rejected", json!({"principal":principal,"reason":"caller capacity exhausted"}))?;
                        continue;
                    }
                    active.connections += 1;
                    caller_permit = Some(CapacityGuard { state: state.clone(), execution: false });
                }
                let state = state.clone();
                let principal = principal.clone();
                let span = tracing::info_span!(
                    "connection",
                    connection_id = NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed),
                    uid,
                    pid = ?peer.pid(),
                    role = if principal.is_some() { "caller" } else { "admin" },
                    principal = principal.as_deref().unwrap_or("admin"),
                    protocol = tracing::field::Empty,
                    method = tracing::field::Empty,
                    client_name = tracing::field::Empty,
                    client_version = tracing::field::Empty,
                    via_name = tracing::field::Empty,
                    via_version = tracing::field::Empty,
                );
                clients.spawn(async move {
                    let _permits = (admin_permit, caller_permit);
                    let mut log = ConnectionLog {
                        span: tracing::Span::current(),
                        started: Instant::now(),
                        outcome: "cancelled",
                    };
                    tracing::info!("client connected");
                    if let Err(error) = handle(socket, principal.clone(), state.clone()).await {
                        log.outcome = "failed";
                        tracing::warn!("client session failed");
                        let _ = state.active.lock().unwrap().history.audit(None, "session_error", json!({"principal":principal,"error":error.to_string()}));
                    } else {
                        log.outcome = "finished";
                    }
                }.instrument(span));
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
    drop(listener);
    while clients.join_next().await.is_some() {}
    Ok(())
}
async fn handle(socket: UnixStream, principal: Option<String>, state: Arc<State>) -> Result<()> {
    let peer_pid = socket
        .peer_cred()?
        .pid()
        .and_then(|pid| u32::try_from(pid).ok());
    let (read, mut write) = socket.into_split();
    let mut read = BufReader::new(read);
    let Some(selected) = libzond::protocol::accept(&mut read, &mut write, "zondd").await? else {
        return Ok(());
    };
    let envelope: Envelope<Request> = tokio::time::timeout(
        Duration::from_secs(10),
        wire::read(&mut read, MAX_REQUEST_BYTES),
    )
    .await
    .context("request timeout")??
    .context("no request")?;
    let request = audit_request(&envelope.body);
    log_client(&envelope, &request);
    let id = envelope.id;
    if let Err(error) = selected.validate(&envelope) {
        return wire::write(
            &mut write,
            &Envelope::new(
                id,
                Event::Error {
                    message: error.to_string(),
                },
            ),
        )
        .await;
    }
    let actor = {
        let active = state.active.lock().unwrap();
        let subject = match &envelope.body {
            Request::Resolve { approval_id, .. } => active
                .pending
                .values()
                .find(|e| &e.request.approval_id == approval_id)
                .map(|e| e.record.request_id.as_str()),
            Request::Retry { request_id } | Request::Cancel { request_id } => {
                Some(request_id.as_str())
            }
            Request::Credential { challenge_id, .. } => active
                .credentials
                .get(challenge_id)
                .map(|entry| entry.challenge.request_id.as_str()),
            _ => None,
        };
        active.history.actor(
            envelope.actor.as_ref(),
            &envelope.transport.unwrap_or_default(),
            &request,
            subject,
            peer_pid,
        )
    };
    let actor = match actor {
        Ok(actor) => actor,
        Err(error) => {
            tracing::warn!("client authentication failed");
            return wire::write(
                &mut write,
                &Envelope::new(
                    id,
                    Event::Error {
                        message: format!("{error:#}"),
                    },
                ),
            )
            .await;
        }
    };
    let result = {
        let task = dispatch(state, principal, envelope.body, id, &mut write, actor);
        tokio::pin!(task);
        let mut extra = [0u8; 1];
        tokio::select! {
            value = &mut task => value,
            _ = read.read(&mut extra) => {
                tracing::info!("client closed before response");
                return Ok(());
            },
        }
    };
    let mut event = result.unwrap_or_else(|error| Event::Error {
        message: format!("{error:#}"),
    });
    if serde_json::to_vec(&Envelope::new(id, &event))?.len() + 1 > libzond::MAX_RESPONSE_BYTES {
        event = Event::Error {
            message: "response exceeds protocol limit; reduce queue or operation schema size"
                .into(),
        };
    }
    let outcome = match &event {
        Event::Error { .. } => "error",
        Event::Rejected { .. } => "rejected",
        _ => "completed",
    };
    wire::write(&mut write, &Envelope::new(id, event)).await?;
    tracing::info!(outcome, "client request finished");
    Ok(())
}

struct Evaluation {
    command: Command,
    operation: Option<String>,
    decision: Decision,
    cwd: PathBuf,
    rule: Option<libzond::rules::Invocation>,
}

fn evaluate(config: &Config, rules: &Rules, name: &str, input: &Request) -> Result<Evaluation> {
    let p = config
        .principals
        .get(name)
        .context("principal is no longer configured")?;
    match input {
        Request::Run { command, cwd } => {
            ensure!(p.allow_exec, "this principal only permits named operations");
            validate_command(command)?;
            if let Some(cwd) = cwd {
                validate_cwd(cwd)?;
            }
            let cwd = cwd.as_ref().unwrap_or(&p.cwd);
            Ok(Evaluation {
                command: command.clone(),
                operation: None,
                decision: p.decision_in(command, cwd),
                cwd: cwd.clone(),
                rule: None,
            })
        }
        Request::Invoke { operation, args } => {
            if config.operations.contains_key(operation) {
                let (command, decision) = config.operation(p, operation, args)?;
                Ok(Evaluation {
                    command,
                    operation: Some(operation.clone()),
                    decision,
                    cwd: p.cwd.clone(),
                    rule: None,
                })
            } else {
                let rule = rules.invoke(name, operation, args)?;
                Ok(Evaluation {
                    command: rule.command.clone(),
                    operation: Some(operation.clone()),
                    decision: Decision::Allow,
                    cwd: rule.bound.cwd.clone(),
                    rule: Some(rule),
                })
            }
        }
        _ => anyhow::bail!("not an executable request"),
    }
}

fn reevaluate(config: &Config, rules: &Rules, entry: &mut Entry) {
    let reject = |entry: &mut Entry, status: &str, reason: String| {
        entry.record.status = status.into();
        entry.record.reason = reason;
        entry.record.updated_unix_ms = now();
    };
    if Instant::now() >= entry.deadline {
        reject(entry, "expired", "approval expired".into());
        return;
    }
    let Evaluation {
        command,
        decision,
        cwd,
        rule,
        ..
    } = match evaluate(config, rules, &entry.record.principal, &entry.record.input) {
        Ok(value) => value,
        Err(error) => {
            reject(entry, "rejected", format!("policy changed: {error}"));
            return;
        }
    };
    if decision == Decision::Deny {
        reject(entry, "rejected", "command denied by updated policy".into());
        return;
    }
    let sudo_password = match &entry.record.input {
        Request::Run { .. } => decision == Decision::Ask,
        Request::Invoke { operation, .. } => {
            config
                .operations
                .get(operation)
                .is_some_and(|op| op.sudo_password)
                || rule.as_ref().is_some_and(|r| r.bound.rule.sudo_password)
        }
        _ => false,
    };
    if command != entry.request.command
        || cwd != entry.request.cwd
        || rule != entry.rule
        || sudo_password && !entry.request.sudo_password
    {
        entry.request.command = command.clone();
        entry.request.cwd = cwd.clone();
        entry.request.approval_id = uuid::Uuid::new_v4().to_string();
        entry.record.approval_id = Some(entry.request.approval_id.clone());
        entry.request.reason =
            "Policy changed the command or working directory; review this request again".into();
        entry.approved = false;
        entry.fresh_review = true;
        entry.record.command = Some(command);
        entry.record.cwd = Some(cwd);
    }
    entry.rule = rule;
    entry.request.sudo_password = sudo_password;
    entry.decision = if entry.fresh_review {
        Decision::Ask
    } else {
        decision
    };
    if entry.decision == Decision::Ask && !config.approvals.enabled {
        reject(
            entry,
            "rejected",
            "approval required, but approvals are disabled".into(),
        );
        return;
    }
    entry.had_pending |= entry.decision == Decision::Ask;
    if entry.decision == Decision::Ask && !entry.approved {
        entry.request.reason = if entry.fresh_review {
            "Policy changed the command or working directory; review this request again"
        } else {
            "command not permitted without one-time approval"
        }
        .into();
    }
    entry.record.status = if entry.approved {
        "approved"
    } else if entry.decision == Decision::Allow {
        "allowed"
    } else {
        "pending"
    }
    .into();
    entry.record.reason = if entry.approved {
        "approved once; waiting for execution capacity".into()
    } else if entry.decision == Decision::Allow {
        "allowed by updated policy".into()
    } else {
        entry.request.reason.clone()
    };
    entry.record.updated_unix_ms = now();
}

fn submit(
    state: &State,
    principal: String,
    input: Request,
    retry_of: Option<String>,
    actor: serde_json::Value,
) -> Result<RequestRecord> {
    ensure!(
        matches!(input, Request::Run { .. } | Request::Invoke { .. }),
        "not an executable request"
    );
    let backgrounded = retry_of.is_some();
    let mut record = RequestRecord {
        sequence: 0,
        request_id: uuid::Uuid::new_v4().to_string(),
        retry_of,
        detached: true,
        backgrounded,
        output_truncated: false,
        approval_id: None,
        principal,
        input,
        command: None,
        cwd: None,
        status: "received".into(),
        authorization: None,
        reason: String::new(),
        created_unix_ms: now(),
        updated_unix_ms: now(),
        submitted_by: Some(actor.clone()),
        reviewed_by: None,
        result: None,
    };
    let mut active = state.active.lock().unwrap();
    let input_detail = json!({"input":record.input,"principal":record.principal,"retry_of":record.retry_of,"actor":actor,"policy_revision":active.revision});
    active
        .history
        .record(&mut record, "request_received", input_detail)?;
    Ok(record)
}

fn spawn_job(state: &Arc<State>, record: RequestRecord) -> Event {
    let request_id = record.request_id.clone();
    let id = request_id.clone();
    let state_for_task = state.clone();
    let mut active = state.active.lock().unwrap();
    let task = tokio::spawn(async move {
        let result = execute_request(state_for_task.clone(), record).await;
        if let Err(error) = result {
            tracing::error!(request_id=%id, %error, "detached request failed");
        }
        state_for_task.active.lock().unwrap().jobs.remove(&id);
        state_for_task.changed.send_replace(());
    });
    active.jobs.insert(request_id.clone(), task.abort_handle());
    Event::Submitted { request_id }
}

async fn wait_attached(
    state: Arc<State>,
    request_id: String,
    wire_id: u64,
    write: &mut (impl AsyncWrite + Unpin),
) -> Result<Event> {
    let mut guard = AttachedGuard {
        state: state.clone(),
        id: request_id.clone(),
        armed: true,
    };
    let mut changed = state.changed.subscribe();
    let mut notice = None;
    let mut deadline = None;
    let mut after = 0;
    loop {
        let (record, pending, timeout_secs, (first, truncated, chunks)) = {
            let active = state.active.lock().unwrap();
            (
                active.history.get(&request_id)?,
                active
                    .pending
                    .get(&request_id)
                    .map(|entry| entry.request.clone()),
                active.config.limits.command_timeout_secs,
                active.history.output(&request_id, after, 32)?,
            )
        };
        if after.saturating_add(1) < first || (after == 0 && truncated) {
            wire::write(
                write,
                &Envelope::new(
                    wire_id,
                    Event::OutputTruncated {
                        request_id: request_id.clone(),
                        next_sequence: first,
                    },
                ),
            )
            .await?;
            after = first - 1;
        }
        let had_output = !chunks.is_empty();
        for chunk in chunks {
            use base64::{Engine, engine::general_purpose::STANDARD};
            wire::write(
                write,
                &Envelope::new(
                    wire_id,
                    Event::Output {
                        request_id: request_id.clone(),
                        sequence: chunk.sequence,
                        stderr: chunk.stderr,
                        data: STANDARD.encode(chunk.data),
                    },
                ),
            )
            .await?;
            after = chunk.sequence;
        }
        if record.is_terminal() {
            if had_output {
                continue;
            }
            guard.armed = false;
            return Ok(match record.result {
                Some(result) => serde_json::from_value(result)?,
                None => reject(&record.reason),
            });
        }
        if let Some(request) = pending
            && matches!(record.status.as_str(), "pending" | "approved")
        {
            let current = (request.approval_id.clone(), request.reason.clone());
            if notice.as_ref() != Some(&current) {
                notice = Some(current);
                wire::write(write, &Envelope::new(wire_id, Event::Pending { request })).await?;
            }
        }
        if record.status == "running" && deadline.is_none() {
            let elapsed = now().saturating_sub(record.updated_unix_ms);
            let remaining = timeout_secs.saturating_mul(1000).saturating_sub(elapsed);
            deadline = Some(Instant::now() + Duration::from_millis(remaining));
        }
        if let Some(until) = deadline {
            if Instant::now() >= until {
                let mut active = state.active.lock().unwrap();
                let mut latest = active.history.get(&request_id)?;
                if latest.is_terminal() {
                    continue;
                }
                latest.backgrounded = true;
                active.history.record(
                    &mut latest,
                    "request_backgrounded",
                    json!({"deadline_secs":timeout_secs}),
                )?;
                state.changed.send_replace(());
                guard.armed = false;
                return Ok(Event::Submitted { request_id });
            }
            if had_output {
                continue;
            }
            tokio::select! {
                result = changed.changed() => result?,
                _ = tokio::time::sleep_until(until) => {},
            }
        } else {
            if had_output {
                continue;
            }
            changed.changed().await?;
        }
    }
}

fn visible_job(state: &State, principal: Option<&str>, id: &str) -> Result<RequestRecord> {
    let record = state.active.lock().unwrap().history.get(id)?;
    ensure!(
        record.detached && principal.is_none_or(|name| name == record.principal),
        "unknown job"
    );
    Ok(record)
}

fn request_detail(state: &State, principal: Option<&str>, id: &str) -> Result<Event> {
    let active = state.active.lock().unwrap();
    let request = active
        .history
        .get(id)
        .map_err(|_| anyhow::anyhow!("unknown request"))?;
    ensure!(
        principal.is_none_or(|name| name == request.principal),
        "unknown request"
    );
    let mut actions = active.history.actions(Some(id), None, 30, None)?;
    let full = actions.len() == 30;
    let trimmed = trim_page(&mut actions, serde_json::to_vec)?;
    let next_before = (full || trimmed).then(|| actions.last().unwrap().sequence);
    Ok(Event::RequestDetail {
        request: Box::new(request),
        actions,
        next_before,
    })
}

fn cancel_job(state: &State, principal: Option<&str>, id: &str) -> Result<Event> {
    cancel_job_with_reason(state, principal, id, "cancelled by operator")
}

fn cancel_job_with_reason(
    state: &State,
    principal: Option<&str>,
    id: &str,
    reason: &str,
) -> Result<Event> {
    let mut active = state.active.lock().unwrap();
    let event = cancel_job_locked(&mut active, principal, id, reason, "request_cancelled")?;
    state.changed.send_replace(());
    Ok(event)
}

fn cancel_job_locked(
    active: &mut Active,
    principal: Option<&str>,
    id: &str,
    reason: &str,
    action: &str,
) -> Result<Event> {
    ensure!(!active.stopping, "daemon stopping");
    let mut record = active.history.get(id)?;
    ensure!(
        record.detached && principal.is_none_or(|name| name == record.principal),
        "unknown job"
    );
    ensure!(!record.is_terminal(), "job already finished");
    let abort = active.jobs.get(id).cloned().context("job is not running")?;
    record.status = "cancelled".into();
    record.reason = reason.into();
    active.history.record(
        &mut record,
        action,
        json!({"reason":reason,"principal":principal}),
    )?;
    active.pending.remove(id);
    abort.abort();
    Ok(Event::Cancelled {
        request_id: id.into(),
    })
}

async fn wait_rule(
    state: &State,
    principal: Option<&str>,
    proposal_id: &str,
    wire_id: u64,
    write: &mut (impl AsyncWrite + Unpin),
    actor: serde_json::Value,
) -> Result<Event> {
    let mut changed = state.changed.subscribe();
    {
        let active = state.active.lock().unwrap();
        active.history.audit(
            None,
            if principal.is_some() { "caller_request" } else { "admin_request" },
            json!({"principal":principal,"request":{"method":"wait_rule","proposal_id":proposal_id},"actor":actor}),
        )?;
    }
    let mut notified = false;
    loop {
        let rule = {
            let mut active = state.active.lock().unwrap();
            refresh_rules(&mut active)?;
            active.history.rule_state(principal, proposal_id)?
        };
        if rule.status != "pending" {
            return Ok(Event::RuleResolved {
                rule: Box::new(rule),
            });
        }
        let expiry = rule
            .proposal
            .replaces
            .as_ref()
            .and_then(|baseline| baseline.grant_expires_unix_ms)
            .map_or(rule.proposal.expires_unix_ms, |expiry| {
                expiry.min(rule.proposal.expires_unix_ms)
            });
        let remaining = expiry.saturating_sub(now());
        if !notified {
            wire::write(
                write,
                &Envelope::new(
                    wire_id,
                    Event::RulePending {
                        proposal: Box::new(rule.proposal),
                    },
                ),
            )
            .await?;
            notified = true;
        }
        tokio::select! {
            result = changed.changed() => result?,
            _ = tokio::time::sleep(Duration::from_millis(remaining)) => {},
        }
    }
}

async fn follow_job(
    state: &State,
    principal: Option<&str>,
    request_id: &str,
    mut after: u64,
    wire_id: u64,
    write: &mut (impl AsyncWrite + Unpin),
) -> Result<Event> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut changed = state.changed.subscribe();
    loop {
        let (record, first, truncated, chunks) = {
            let active = state.active.lock().unwrap();
            let record = active.history.get(request_id)?;
            ensure!(
                record.detached && principal.is_none_or(|name| name == record.principal),
                "unknown job"
            );
            let (first, truncated, chunks) = active.history.output(request_id, after, 32)?;
            (record, first, truncated, chunks)
        };
        if after.saturating_add(1) < first || (after == 0 && truncated) {
            wire::write(
                write,
                &Envelope::new(
                    wire_id,
                    Event::OutputTruncated {
                        request_id: request_id.into(),
                        next_sequence: first,
                    },
                ),
            )
            .await?;
            after = first - 1;
        }
        if !chunks.is_empty() {
            for chunk in chunks {
                wire::write(
                    write,
                    &Envelope::new(
                        wire_id,
                        Event::Output {
                            request_id: request_id.into(),
                            sequence: chunk.sequence,
                            stderr: chunk.stderr,
                            data: STANDARD.encode(chunk.data),
                        },
                    ),
                )
                .await?;
                after = chunk.sequence;
            }
            continue;
        }
        if record.is_terminal() {
            return Ok(Event::Job {
                request: Box::new(record),
            });
        }
        changed.changed().await?;
    }
}

async fn dispatch(
    state: Arc<State>,
    principal: Option<String>,
    request: Request,
    id: u64,
    write: &mut tokio::net::unix::OwnedWriteHalf,
    actor: serde_json::Value,
) -> Result<Event> {
    if let Request::WaitRule { proposal_id } = &request {
        return wait_rule(&state, principal.as_deref(), proposal_id, id, write, actor).await;
    }
    if let Request::Follow { request_id, after } = &request {
        return follow_job(&state, principal.as_deref(), request_id, *after, id, write).await;
    }
    if let Request::Job { request_id } = &request {
        return Ok(Event::Job {
            request: Box::new(visible_job(&state, principal.as_deref(), request_id)?),
        });
    }
    if let (Some(name), Request::RequestDetail { request_id }) = (&principal, &request) {
        return request_detail(&state, Some(name), request_id);
    }
    if let Request::Cancel { request_id } = &request {
        return cancel_job(&state, principal.as_deref(), request_id);
    }
    let Some(name) = principal else {
        return admin(&state, request, actor).await;
    };
    if matches!(request, Request::Run { .. } | Request::Invoke { .. }) {
        let record = submit(&state, name, request, None, actor)?;
        let request_id = record.request_id.clone();
        spawn_job(&state, record);
        return wait_attached(state, request_id, id, write).await;
    }
    let mut event = caller_query(&state, name, request, actor)?;
    if let Event::Checked { check } = &mut event
        && let Some(rule) = &check.rule
    {
        let result = async {
            requirements::check(&rule.requirements, &check.cwd).await?;
            if let Some(path) = &rule.destination {
                create_new::check(&[libzond::rules::ResolvedRequirement {
                    kind: "absent".into(),
                    path: path.clone(),
                }])?;
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            check.decision = Decision::Deny;
            check.reason = format!("{error:#}");
        }
    }
    Ok(event)
}

fn caller_query(
    state: &State,
    name: String,
    request: Request,
    actor: serde_json::Value,
) -> Result<Event> {
    let mut active = state.active.lock().unwrap();
    refresh_rules(&mut active)?;
    active.history.audit(
        None,
        "caller_request",
        json!({"principal":name,"request":audit_request(&request),"actor":actor}),
    )?;
    let Some(p) = active.config.principals.get(&name) else {
        return Ok(reject("principal is no longer configured"));
    };
    match request {
        Request::Withdraw { id } => {
            ensure!(!active.stopping, "daemon stopping");
            let event = if active.rules.0.contains_key(&id) {
                let Active { rules, history, .. } = &mut *active;
                Event::RuleResolved {
                    rule: Box::new(rules.withdraw(&name, &id, history)?),
                }
            } else {
                cancel_job_locked(
                    &mut active,
                    Some(&name),
                    &id,
                    "withdrawn by caller",
                    "request_withdrawn",
                )?
            };
            state.changed.send_replace(());
            Ok(event)
        }
        Request::ProposeRule { source } => {
            let config = active.config.clone();
            let revision = active.revision.clone();
            let count = active
                .pending
                .values()
                .filter(|e| e.had_pending && !e.record.is_terminal())
                .count();
            let Active { rules, history, .. } = &mut *active;
            let proposal = rules.propose(&config, &revision, &name, source, history, count)?;
            state.changed.send_replace(());
            Ok(Event::RuleProposed {
                proposal: Box::new(proposal),
            })
        }
        Request::Rules => Ok(Event::Rules {
            rules: active.history.rule_states(Some(&name), false)?,
            revision: active.rules.revision(Some(&name))?,
        }),
        Request::ListOperations => Ok(Event::Operations {
            operations: active.config.operations_for(p),
        }),
        Request::Permissions {} => Ok(Event::Permissions {
            permissions: Box::new(CallerPermissions {
                rules_revision: active.rules.revision(Some(&name))?,
                rules: active.history.rule_states(Some(&name), false)?,
                principal: name,
                revision: active.revision.clone(),
                policy: p.clone(),
                approvals: active.config.approvals.clone(),
                limits: active.config.limits.clone(),
                operations: p
                    .operations
                    .iter()
                    .filter_map(|name| {
                        active
                            .config
                            .operations
                            .get(name)
                            .map(|op| (name.clone(), op.clone()))
                    })
                    .collect(),
            }),
        }),
        Request::Check { input } => {
            let mut check = PolicyCheck {
                principal: name.clone(),
                revision: active.revision.clone(),
                rules_revision: active.rules.revision(Some(&name))?,
                decision: Decision::Deny,
                output_filter: active.config.output_filter(
                    p,
                    match &input {
                        CheckInput::Invoke { operation, .. } => Some(operation.as_str()),
                        _ => None,
                    },
                ),
                policy_decision: None,
                reason: String::new(),
                command: None,
                rule: None,
                cwd: match &input {
                    CheckInput::Run { cwd: Some(cwd), .. } => cwd.clone(),
                    _ => p.cwd.clone(),
                },
            };
            match evaluate(&active.config, &active.rules, &name, &input.into()) {
                Ok(Evaluation {
                    command,
                    decision,
                    cwd,
                    rule,
                    ..
                }) => {
                    check.rule = rule;
                    check.command = Some(command);
                    check.cwd = cwd;
                    check.policy_decision = Some(decision);
                    let (effective, reason) = match decision {
                        Decision::Allow => (Decision::Allow, "allowed by policy"),
                        Decision::Deny => (Decision::Deny, "command denied by policy"),
                        Decision::Ask if active.config.approvals.enabled => {
                            (Decision::Ask, "command requires one-time approval")
                        }
                        Decision::Ask => (
                            Decision::Deny,
                            "approval required, but approvals are disabled",
                        ),
                    };
                    check.decision = effective;
                    check.reason = reason.into();
                }
                Err(error) => check.reason = error.to_string(),
            }
            Ok(Event::Checked {
                check: Box::new(check),
            })
        }
        _ => Ok(reject(
            "administration is unavailable on principal endpoints",
        )),
    }
}

fn prepare(state: &State, record: &mut RequestRecord) -> Result<Option<Event>> {
    let mut active = state.active.lock().unwrap();
    let stored = active.history.get(&record.request_id)?;
    if stored.is_terminal() {
        return Ok(Some(reject(&stored.reason)));
    }
    refresh_rules(&mut active)?;
    let config = active.config.clone();
    let Evaluation {
        command,
        operation,
        decision,
        cwd,
        rule,
    } = match evaluate(&config, &active.rules, &record.principal, &record.input) {
        Ok(value) => value,
        Err(error) => {
            let reason = error.to_string();
            let unauthorized = !config.principals.contains_key(&record.principal)
                || matches!(&record.input, Request::Run { .. })
                    && !config.principals[&record.principal].allow_exec;
            return Ok(Some(if unauthorized {
                reject(&reason)
            } else {
                Event::Error { message: reason }
            }));
        }
    };
    record.command = Some(command.clone());
    record.cwd = Some(cwd.clone());
    if decision == Decision::Deny {
        return Ok(Some(reject("command denied by policy")));
    }
    if decision == Decision::Ask {
        if !config.approvals.enabled {
            return Ok(Some(reject(
                "approval required, but approvals are disabled",
            )));
        }
        ensure!(
            active
                .pending
                .values()
                .filter(|e| e.had_pending && !e.record.is_terminal())
                .count()
                + active.rules.proposals().len()
                < config.approvals.max_pending,
            "approval queue full"
        );
    }
    let timeout = Duration::from_secs(config.approvals.timeout_secs);
    let deadline = Instant::now() + timeout;
    let request = Pending {
        approval_id: uuid::Uuid::new_v4().to_string(),
        principal: record.principal.clone(),
        detached: record.detached,
        command,
        operation,
        sudo_password: match &record.input {
            Request::Run { .. } => decision == Decision::Ask,
            Request::Invoke { operation, .. } => {
                config
                    .operations
                    .get(operation)
                    .is_some_and(|op| op.sudo_password)
                    || rule.as_ref().is_some_and(|r| r.bound.rule.sudo_password)
            }
            _ => false,
        },
        reason: "command not permitted without one-time approval".into(),
        expires_unix_ms: now() + timeout.as_millis() as u64,
        request_id: record.request_id.clone(),
        cwd,
    };
    record.reason = if decision == Decision::Ask {
        request.reason.clone()
    } else {
        "allowed by policy".into()
    };
    record.approval_id = (decision == Decision::Ask).then(|| request.approval_id.clone());
    record.status = if decision == Decision::Ask {
        "pending"
    } else {
        "allowed"
    }
    .into();
    let detail = json!({"decision":decision,"revision":active.revision,"approval_id":request.approval_id,"command":request.command,"cwd":request.cwd,"rule":rule});
    active.history.record(record, "policy_evaluated", detail)?;
    active.pending.insert(
        record.request_id.clone(),
        Entry {
            record: record.clone(),
            request,
            deadline,
            decision,
            approved: false,
            fresh_review: false,
            had_pending: decision == Decision::Ask,
            rule,
        },
    );
    state.changed.send_replace(());
    Ok(None)
}

enum Step {
    Wait(Instant),
    Execute {
        config: Arc<Config>,
        cwd: PathBuf,
        command: Command,
        operation: Option<String>,
        sudo_password: bool,
        rule: Option<Box<libzond::rules::Invocation>>,
        permit: CapacityGuard,
    },
    Done(Event),
}

fn advance(state: &Arc<State>, id: &str) -> Result<Step> {
    let mut active = state.active.lock().unwrap();
    refresh_rules(&mut active)?;
    let mut entry = active
        .pending
        .remove(id)
        .context("request no longer active")?;
    if entry.rule.is_some() {
        reevaluate(&active.config, &active.rules, &mut entry);
    }
    if entry.record.is_terminal() {
        return Ok(Step::Done(reject(&entry.record.reason)));
    }
    if entry.had_pending && Instant::now() >= entry.deadline {
        entry.record.status = "expired".into();
        entry.record.reason = "approval expired".into();
        active
            .history
            .record(&mut entry.record, "approval_expired", json!({}))?;
        return Ok(Step::Done(reject("approval expired")));
    }
    // Reload, approval and admission all hold this lock. An approval never carries an old policy snapshot.
    if entry.decision == Decision::Allow || entry.approved {
        if active.running < active.config.limits.max_running {
            let config = active.config.clone();
            let cwd = entry.request.cwd.clone();
            entry.record.status = "running".into();
            entry.record.authorization =
                Some(if entry.approved { "approval" } else { "policy" }.into());
            entry.record.reason = if entry.approved {
                "approved once"
            } else {
                "allowed by policy"
            }
            .into();
            let output_filter = config.output_filter(
                &config.principals[&entry.record.principal],
                entry.request.operation.as_deref(),
            );
            let detail = json!({"revision":active.revision,"authorization":entry.record.reason,"command":entry.request.command,"cwd":entry.request.cwd,"rule":entry.rule,"detached":entry.record.detached,"command_timeout_secs":config.limits.command_timeout_secs,"max_output_bytes":config.limits.max_output_bytes,"output_filter":output_filter});
            active
                .history
                .record(&mut entry.record, "execution_started", detail)?;
            active.running += 1;
            state.changed.send_replace(());
            return Ok(Step::Execute {
                config,
                cwd,
                command: entry.request.command,
                operation: entry.request.operation,
                sudo_password: entry.request.sudo_password,
                rule: entry.rule.map(Box::new),
                permit: CapacityGuard {
                    state: state.clone(),
                    execution: true,
                },
            });
        }
        if !entry.had_pending {
            anyhow::bail!("execution capacity exhausted");
        }
        entry.request.reason = "Authorized; waiting for execution capacity".into();
    }
    let step = Step::Wait(entry.deadline);
    active.pending.insert(id.to_owned(), entry);
    Ok(step)
}

async fn execute_request(state: Arc<State>, mut record: RequestRecord) -> Result<Event> {
    let _guard = RequestGuard {
        state: state.clone(),
        id: record.request_id.clone(),
    };
    let mut changed = state.changed.subscribe();
    let result: Result<(Event, Option<create_new::Staging>)> = async {
        if let Some(event) = prepare(&state, &mut record)? {
            return Ok((event, None));
        }
        loop {
            match advance(&state, &record.request_id)? {
                Step::Done(event) => return Ok((event, None)),
                Step::Execute {
                    config,
                    cwd,
                    command,
                    operation,
                    sudo_password,
                    rule,
                    permit,
                } => {
                    let _permit = permit;
                    let filter = config
                        .output_filter(&config.principals[&record.principal], operation.as_deref());
                    let filtered = (filter == OutputFilter::Secrets)
                        .then(|| output_filter::Filter::new(config.limits.max_output_bytes));
                    let askpass = if sudo_password {
                        Some(install_askpass(
                            &state,
                            &config,
                            &record.request_id,
                            &record.principal,
                            &command,
                            operation.as_deref(),
                        )?)
                    } else {
                        None
                    };
                    let staging = if let Some(rule) = &rule {
                        requirements::check(&rule.requirements, &cwd).await?;
                        rule.destination
                            .as_deref()
                            .map(create_new::Staging::new)
                            .transpose()?
                    } else {
                        None
                    };
                    let command = match (&rule, &staging) {
                        (Some(rule), Some(staging)) => {
                            rule.bound
                                .instantiate(
                                    &rule.grant_id,
                                    &rule.args,
                                    Some(staging.path().to_str().context("non-UTF8 staging path")?),
                                )?
                                .command
                        }
                        _ => command,
                    };
                    let id = record.request_id.clone();
                    let state = state.clone();
                    let event = execution::execute(
                        &command,
                        &cwd,
                        askpass.as_ref().map(|g| g.path.as_path()),
                        |stderr, bytes| {
                            append_output(
                                &state,
                                &id,
                                stderr,
                                bytes,
                                config.limits.max_output_bytes,
                            )
                        },
                        filtered,
                    )
                    .await?;
                    return Ok((event, staging));
                }
                Step::Wait(deadline) => {
                    let _ = tokio::time::timeout_at(deadline, changed.changed()).await;
                }
            }
        }
    }
    .await;
    let (mut event, staging) = result.unwrap_or_else(|error| {
        (
            Event::Error {
                message: format!("{error:#}"),
            },
            None,
        )
    });
    let mut active = state.active.lock().unwrap();
    // A refreshed request or admission may have replaced the initial command/context.
    let stored = active.history.get(&record.request_id)?;
    if stored.status == "cancelled" {
        state.changed.send_replace(());
        return Ok(event);
    }
    // Publication and terminal history share the cancellation lock. A successful
    // cancellation cannot leave a published result with a cancelled job status.
    if matches!(
        event,
        Event::Completed {
            code: Some(0),
            signal: None,
            ..
        }
    ) && let Some(staging) = &staging
    {
        if active.stopping {
            event = reject("daemon stopping before directory publication");
        } else if let Err(error) = staging.publish() {
            event = Event::Error {
                message: format!("{error:#}"),
            };
        }
    }
    drop(staging);
    if stored.command.is_some() {
        record = stored;
    }
    if record.detached && matches!(event, Event::Completed { .. }) {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let (stdout, stderr, truncated) = active.history.retained_output(&record.request_id)?;
        record.output_truncated = truncated;
        if let Event::Completed {
            stdout: out,
            stderr: err,
            ..
        } = &mut event
        {
            *out = STANDARD.encode(stdout);
            *err = STANDARD.encode(stderr);
        }
    }
    match &event {
        Event::Completed { code, signal, .. } => {
            record.status = "completed".into();
            record.reason = code.map_or_else(
                || format!("Terminated by signal {}", signal.unwrap_or_default()),
                |code| format!("Exited with status {code}"),
            );
        }
        Event::Rejected { reason } => {
            if !matches!(record.status.as_str(), "expired" | "denied") {
                record.status = "rejected".into();
            }
            record.reason = reason.clone();
        }
        Event::Error { message } => {
            record.status = "failed".into();
            record.reason = message.clone();
        }
        _ => {}
    }
    record.result = Some(serde_json::to_value(&event)?);
    let detail = json!({"status":record.status,"reason":record.reason});
    active
        .history
        .record(&mut record, "request_finished", detail)?;
    state.changed.send_replace(());
    Ok(event)
}

fn append_output(state: &State, id: &str, stderr: bool, bytes: &[u8], limit: usize) -> Result<()> {
    let mut active = state.active.lock().unwrap();
    let truncated = active.history.append_output(id, stderr, bytes, limit)?;
    let backgrounded = active.history.get(id)?.backgrounded;
    drop(active);
    state.changed.send_replace(());
    ensure!(!truncated || backgrounded, "command output limit exceeded");
    Ok(())
}

async fn admin(state: &State, request: Request, actor: serde_json::Value) -> Result<Event> {
    // Audit management intent before performing its side effects. Policy contents are never duplicated here.
    if !libzond::audit::routine_read(&request) {
        let mut detail = audit_request(&request);
        detail["actor"] = actor.clone();
        let active = state.active.lock().unwrap();
        let subject = match &request {
            Request::Resolve { approval_id, .. } => active
                .pending
                .values()
                .find(|entry| &entry.request.approval_id == approval_id)
                .map(|entry| entry.record.request_id.as_str()),
            Request::RequestDetail { request_id }
            | Request::Retry { request_id }
            | Request::Cancel { request_id } => Some(request_id.as_str()),
            Request::Credential { challenge_id, .. } => active
                .credentials
                .get(challenge_id)
                .map(|entry| entry.challenge.request_id.as_str()),
            _ => None,
        };
        active.history.audit(subject, "admin_request", detail)?;
    }
    let result = admin_request(state, request, actor).await;
    if let Err(error) = &result {
        state.active.lock().unwrap().history.audit(
            None,
            "admin_error",
            json!({"error":error.to_string()}),
        )?;
    }
    result
}

fn refresh_rules(active: &mut Active) -> Result<()> {
    active
        .rules
        .refresh(&active.config, &active.revision, &mut active.history)
}

async fn admin_request(state: &State, request: Request, actor: serde_json::Value) -> Result<Event> {
    refresh_rules(&mut state.active.lock().unwrap())?;
    match request {
        Request::AnswerInteraction {
            challenge_id,
            values,
        } => {
            state.active.lock().unwrap().history.audit(None, "interaction_decision", json!({"challenge_id":challenge_id,"provided":values.is_some(),"actor":actor,"evidence":"signed_decision_or_unix_account"}))?;
            credentials::answer(state, challenge_id, values)
        }
        Request::Rules => {
            let active = state.active.lock().unwrap();
            Ok(Event::Rules {
                rules: active.history.rule_states(None, false)?,
                revision: active.rules.revision(None)?,
            })
        }
        Request::ResolveRule {
            proposal_id,
            digest,
            approve,
            expires_in_secs,
        } => {
            let mut active = state.active.lock().unwrap();
            refresh_rules(&mut active)?;
            let Active { rules, history, .. } = &mut *active;
            let rule = rules.resolve(&proposal_id, &digest, approve, expires_in_secs, history)?;
            state.changed.send_replace(());
            Ok(Event::RuleResolved {
                rule: Box::new(rule),
            })
        }
        Request::RevokeRule { grant_id } => {
            let mut active = state.active.lock().unwrap();
            let Active { rules, history, .. } = &mut *active;
            rules.revoke(&grant_id, history)?;
            state.changed.send_replace(());
            Ok(Event::RuleRevoked { grant_id })
        }
        Request::Pending => {
            let active = state.active.lock().unwrap();
            Ok(Event::Queue {
                interactions: active
                    .interactions
                    .values()
                    .map(|w| w.challenge.clone())
                    .collect(),
                recipients: active
                    .recipients
                    .values()
                    .map(|s| s.status.clone())
                    .collect(),
                proposals: active.rules.proposals(),
                requests: active
                    .pending
                    .values()
                    .filter(|e| {
                        e.deadline > Instant::now()
                            && !e.record.is_terminal()
                            && e.decision == Decision::Ask
                            && !e.approved
                    })
                    .map(|e| e.request.clone())
                    .collect(),
                credentials: active
                    .credentials
                    .values()
                    .map(|c| c.challenge.clone())
                    .collect(),
            })
        }
        Request::Credential {
            challenge_id,
            password,
        } => {
            if let Some(password) = &password {
                ensure!(
                    password.0.len() <= 4096 && !password.0.contains(['\n', '\r', '\0']),
                    "invalid credential response"
                );
            }
            let mut active = state.active.lock().unwrap();
            let pending = active
                .credentials
                .remove(&challenge_id)
                .context("credential challenge not pending")?;
            ensure!(
                pending.challenge.expires_unix_ms > now(),
                "credential challenge expired"
            );
            let provided = password.is_some();
            let request_id = pending.challenge.request_id.clone();
            pending
                .reply
                .send(password)
                .map_err(|_| anyhow::anyhow!("credential requester disconnected"))?;
            active.history.audit(
                Some(&request_id),
                "credential_answered",
                json!({"challenge_id":challenge_id,"provided":provided,"actor":actor,"evidence":"broker_submission"}),
            )?;
            state.changed.send_replace(());
            Ok(Event::CredentialAnswered { challenge_id })
        }
        Request::Resolve {
            approval_id,
            approve,
        } => {
            let mut active = state.active.lock().unwrap();
            let id = active
                .pending
                .iter()
                .find(|(_, e)| {
                    e.request.approval_id == approval_id
                        && !e.record.is_terminal()
                        && e.decision == Decision::Ask
                        && !e.approved
                })
                .map(|(id, _)| id.clone())
                .context(
                    "approval not pending (unknown, expired, resolved, changed, or disconnected)",
                )?;
            let mut entry = active.pending.remove(&id).unwrap();
            if entry.deadline <= Instant::now() {
                active.pending.insert(id, entry);
                anyhow::bail!("approval expired");
            }
            entry.approved = approve;
            entry.record.reviewed_by = Some(actor.clone());
            entry.record.status = if approve { "approved" } else { "denied" }.into();
            entry.record.reason = if approve {
                "approved once"
            } else {
                "approval denied"
            }
            .into();
            let result = active.history.record(
                &mut entry.record,
                if approve {
                    "approval_granted"
                } else {
                    "approval_denied"
                },
                json!({"approval_id":approval_id,"actor":actor}),
            );
            if let Err(error) = result {
                entry.approved = false;
                entry.record.status = "pending".into();
                active.pending.insert(id, entry);
                return Err(error);
            }
            active.pending.insert(id, entry);
            state.changed.send_replace(());
            Ok(Event::Resolved {
                approval_id,
                approved: approve,
            })
        }
        Request::Status => {
            let active = state.active.lock().unwrap();
            Ok(Event::Status {
                pending: active.pending.len() + active.rules.proposals().len(),
                running: active.running,
                revision: active.revision.clone(),
            })
        }
        Request::Reload { revision } => {
            let (reply, receive) = oneshot::channel();
            state
                .control
                .send(Control::Reload { revision, reply })
                .await
                .context("daemon shutting down")?;
            receive.await.context("daemon shutting down")?
        }
        Request::Retry { request_id } => {
            let (reply, receive) = oneshot::channel();
            state
                .control
                .send(Control::Retry {
                    request_id,
                    reply,
                    actor,
                })
                .await
                .context("daemon shutting down")?;
            receive.await.context("daemon shutting down")?
        }
        Request::History {
            before,
            limit,
            query,
        } => {
            let limit = limit.unwrap_or(30).clamp(1, 100);
            let mut requests =
                state
                    .active
                    .lock()
                    .unwrap()
                    .history
                    .list(before, limit, query.as_deref())?;
            let full = requests.len() == limit;
            let trimmed = trim_page(&mut requests, serde_json::to_vec)?;
            let next_before = (full || trimmed).then(|| requests.last().unwrap().sequence);
            Ok(Event::History {
                requests,
                next_before,
            })
        }
        Request::RequestDetail { request_id } => request_detail(state, None, &request_id),
        Request::Actions {
            request_id,
            before,
            limit,
            query,
            subject_id,
            include_reads,
        } => {
            let limit = limit.unwrap_or(50).clamp(1, 100);
            let mut actions = state.active.lock().unwrap().history.filtered_actions(
                request_id.as_deref(),
                before,
                limit,
                query.as_deref(),
                subject_id.as_deref(),
                include_reads,
            )?;
            let full = actions.len() == limit;
            let trimmed = trim_page(&mut actions, serde_json::to_vec)?;
            let next_before = (full || trimmed).then(|| actions.last().unwrap().sequence);
            Ok(Event::Actions {
                actions,
                next_before,
            })
        }
        Request::AuditSnapshot => {
            let active = state.active.lock().unwrap();
            let boundary = active.history.retained_after()?;
            Ok(Event::AuditSnapshot {
                checkpoint: active.history.checkpoint()?,
                retained_after: Some(boundary.clone()),
                retention_days: Some(active.config.retention.days),
                legacy_through_sequence: active.history.legacy_through_sequence()?,
                chain_version: if boundary.sequence == 0 { 1 } else { 2 },
            })
        }
        Request::AuditPage {
            after,
            through,
            limit,
        } => {
            let limit = limit.unwrap_or(100).clamp(1, 100);
            let mut actions = state
                .active
                .lock()
                .unwrap()
                .history
                .audit_page(after, through, limit)?;
            let full = actions.len() == limit;
            let trimmed = trim_page(&mut actions, serde_json::to_vec)?;
            let last = actions.last().map_or(after, |v| v.sequence);
            ensure!(
                last == through || full || trimmed,
                "audit snapshot is missing events"
            );
            let next_after = (last < through).then_some(last);
            Ok(Event::AuditPage {
                actions,
                next_after,
                through,
            })
        }
        Request::Audit { action, detail } => {
            ensure!(action.len() <= 128, "action name too long");
            state.active.lock().unwrap().history.audit(
                None,
                &format!("control.{action}"),
                detail,
            )?;
            Ok(Event::Audited)
        }
        _ => Ok(reject(
            "execution is unavailable on the administration endpoint",
        )),
    }
}
fn reject(reason: &str) -> Event {
    Event::Rejected {
        reason: reason.into(),
    }
}

fn trim_page<T>(
    rows: &mut Vec<T>,
    serialize: impl Fn(&T) -> serde_json::Result<Vec<u8>>,
) -> Result<bool> {
    let mut sizes: Vec<_> = rows
        .iter()
        .map(|row| serialize(row).map(|bytes| bytes.len() + 1))
        .collect::<serde_json::Result<_>>()?;
    let mut total: usize = sizes.iter().sum();
    let original = rows.len();
    while rows.len() > 1 && total > 1024 * 1024 {
        rows.pop();
        total -= sizes.pop().unwrap();
    }
    Ok(rows.len() != original)
}
