pub mod audit;
pub mod config;
pub mod credential;
pub mod history;
pub mod interaction;
pub mod paths;
pub mod protocol;
pub mod rules;
pub mod wire;

use serde::{Deserialize, Serialize};

pub const BUILD_VERSION: &str = env!("ZONDD_BUILD_VERSION");
/// Stable envelope version; command schemas are negotiated separately.
pub const VERSION: u32 = 1;
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Run {
        command: Command,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<std::path::PathBuf>,
    },
    Invoke {
        operation: String,
        args: Vec<String>,
    },
    ProposeRule {
        source: String,
    },
    WaitRule {
        proposal_id: String,
    },
    Rules,
    ResolveRule {
        proposal_id: String,
        digest: String,
        approve: bool,
        expires_in_secs: Option<u64>,
    },
    RevokeRule {
        grant_id: String,
    },
    Follow {
        request_id: String,
        #[serde(default)]
        after: u64,
    },
    Job {
        request_id: String,
    },
    Cancel {
        request_id: String,
    },
    Withdraw {
        id: String,
    },
    ListOperations,
    Permissions {},
    Check {
        input: CheckInput,
    },
    Pending,
    Resolve {
        approval_id: String,
        approve: bool,
    },
    Credential {
        challenge_id: String,
        password: Option<SecretString>,
    },
    AnswerInteraction {
        challenge_id: String,
        values: Option<std::collections::BTreeMap<String, SecretString>>,
    },
    Status,
    Reload {
        #[serde(default)]
        revision: Option<String>,
    },
    History {
        before: Option<u64>,
        limit: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        query: Option<String>,
    },
    RequestDetail {
        request_id: String,
    },
    Retry {
        request_id: String,
    },
    Actions {
        request_id: Option<String>,
        before: Option<u64>,
        limit: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        query: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subject_id: Option<String>,
        #[serde(default = "default_true")]
        include_reads: bool,
    },
    AuditSnapshot,
    AuditPage {
        after: u64,
        through: u64,
        limit: Option<usize>,
    },
    Audit {
        action: String,
        detail: serde_json::Value,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum CheckInput {
    Run {
        command: Command,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<std::path::PathBuf>,
    },
    Invoke {
        operation: String,
        args: Vec<String>,
    },
}

impl From<CheckInput> for Request {
    fn from(input: CheckInput) -> Self {
        match input {
            CheckInput::Run { command, cwd } => Self::Run { command, cwd },
            CheckInput::Invoke { operation, args } => Self::Invoke { operation, args },
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallerPermissions {
    pub principal: String,
    pub revision: String,
    #[serde(default)]
    pub rules_revision: String,
    pub policy: config::Principal,
    pub approvals: config::Approvals,
    pub limits: config::Limits,
    pub operations: std::collections::BTreeMap<String, config::Operation>,
    #[serde(default)]
    pub rules: Vec<rules::RuleState>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyCheck {
    pub principal: String,
    pub revision: String,
    #[serde(default)]
    pub rules_revision: String,
    pub decision: config::Decision,
    #[serde(
        default = "config::OutputFilter::none",
        skip_serializing_if = "config::OutputFilter::is_none"
    )]
    pub output_filter: config::OutputFilter,
    pub policy_decision: Option<config::Decision>,
    pub reason: String,
    pub command: Option<Command>,
    pub cwd: std::path::PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<rules::Invocation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientInfo {
    pub name: String,
    pub version: String,
}

impl ClientInfo {
    pub fn current(name: &str) -> Self {
        Self {
            name: name.into(),
            version: BUILD_VERSION.into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope<T> {
    pub version: u32,
    pub id: u64,
    pub body: T,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<audit::ActorProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<audit::TransportActor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<protocol::Extensions>,
}

impl<T> Envelope<T> {
    pub fn new(id: u64, body: T) -> Self {
        Self {
            version: VERSION,
            id,
            body,
            actor: None,
            transport: None,
            extensions: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pending {
    pub approval_id: String,
    pub principal: String,
    #[serde(default)]
    pub detached: bool,
    pub command: Command,
    pub operation: Option<String>,
    #[serde(default)]
    pub sudo_password: bool,
    pub reason: String,
    pub expires_unix_ms: u64,
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub cwd: std::path::PathBuf,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(pub String);

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialChallenge {
    pub challenge_id: String,
    pub request_id: String,
    pub principal: String,
    pub command: Command,
    pub operation: String,
    pub prompt: String,
    pub expires_unix_ms: u64,
}

#[derive(Serialize, Deserialize)]
pub struct AskpassRequest {
    pub token: String,
    pub prompt: String,
}

#[derive(Serialize, Deserialize)]
pub struct AskpassReply {
    pub password: Option<SecretString>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestRecord {
    pub sequence: u64,
    pub request_id: String,
    pub retry_of: Option<String>,
    #[serde(default)]
    pub detached: bool,
    #[serde(default)]
    pub backgrounded: bool,
    #[serde(default)]
    pub output_truncated: bool,
    #[serde(default)]
    pub approval_id: Option<String>,
    pub principal: String,
    pub input: Request,
    pub command: Option<Command>,
    pub cwd: Option<std::path::PathBuf>,
    pub status: String,
    pub authorization: Option<String>,
    pub reason: String,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_by: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_by: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

impl RequestRecord {
    pub fn is_terminal(&self) -> bool {
        !matches!(
            self.status.as_str(),
            "received" | "pending" | "approved" | "allowed" | "running"
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActionRecord {
    pub sequence: u64,
    pub time_unix_ms: u64,
    pub request_id: Option<String>,
    pub action: String,
    pub detail: serde_json::Value,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub previous_hash: String,
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub hash_payload: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OperationInfo {
    pub name: String,
    pub description: String,
    pub arguments: Vec<config::Argument>,
    #[serde(
        default = "config::OutputFilter::none",
        skip_serializing_if = "config::OutputFilter::is_none"
    )]
    pub output_filter: config::OutputFilter,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Pending {
        request: Pending,
    },
    Completed {
        code: Option<i32>,
        signal: Option<i32>,
        stdout: String,
        stderr: String,
    },
    Rejected {
        reason: String,
    },
    Error {
        message: String,
    },
    Queue {
        requests: Vec<Pending>,
        #[serde(default)]
        credentials: Vec<CredentialChallenge>,
        #[serde(default)]
        proposals: Vec<rules::Proposal>,
        #[serde(default)]
        interactions: Vec<interaction::Challenge>,
        #[serde(default)]
        recipients: Vec<interaction::RecipientStatus>,
    },
    RuleProposed {
        proposal: Box<rules::Proposal>,
    },
    RulePending {
        proposal: Box<rules::Proposal>,
    },
    Rules {
        rules: Vec<rules::RuleState>,
        revision: String,
    },
    RuleResolved {
        rule: Box<rules::RuleState>,
    },
    RuleRevoked {
        grant_id: String,
    },
    CredentialAnswered {
        challenge_id: String,
    },
    Resolved {
        approval_id: String,
        approved: bool,
    },
    Operations {
        operations: Vec<OperationInfo>,
    },
    Permissions {
        permissions: Box<CallerPermissions>,
    },
    Checked {
        check: Box<PolicyCheck>,
    },
    Status {
        pending: usize,
        running: usize,
        revision: String,
    },
    Reloaded {
        revision: String,
        cancelled_approvals: usize,
        retained_approvals: usize,
        allowed_approvals: usize,
        refreshed_approvals: usize,
    },
    History {
        requests: Vec<RequestRecord>,
        next_before: Option<u64>,
    },
    RequestDetail {
        request: Box<RequestRecord>,
        actions: Vec<ActionRecord>,
        next_before: Option<u64>,
    },
    Submitted {
        request_id: String,
    },
    Output {
        request_id: String,
        sequence: u64,
        stderr: bool,
        data: String,
    },
    OutputTruncated {
        request_id: String,
        next_sequence: u64,
    },
    Job {
        request: Box<RequestRecord>,
    },
    Cancelled {
        request_id: String,
    },
    Actions {
        actions: Vec<ActionRecord>,
        next_before: Option<u64>,
    },
    AuditSnapshot {
        checkpoint: audit::Checkpoint,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retained_after: Option<audit::Checkpoint>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retention_days: Option<u64>,
        legacy_through_sequence: u64,
        chain_version: u32,
    },
    AuditPage {
        actions: Vec<ActionRecord>,
        next_after: Option<u64>,
        through: u64,
    },
    Audited,
}

impl Event {
    pub fn is_terminal(&self) -> bool {
        !matches!(
            self,
            Self::Pending { .. }
                | Self::RulePending { .. }
                | Self::Output { .. }
                | Self::OutputTruncated { .. }
        )
    }
}
