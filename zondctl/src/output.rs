use libzond::{Command, Event, Pending, RequestRecord, rules};
use serde::Serialize;
use serde_json::Value;
use std::fmt::Write;

// Metadata comes from other machines. Keep it readable without allowing terminal
// controls or embedded newlines to impersonate another row or field.
fn text(value: &str) -> String {
    let mut out = String::new();
    for character in value.chars() {
        match character {
            '\'' | '"' | '\\' => out.push(character),
            _ => out.extend(character.escape_debug()),
        }
    }
    out
}

fn field(out: &mut String, label: &str, value: impl std::fmt::Display) {
    writeln!(out, "{label}: {}", text(&value.to_string())).unwrap();
}

fn block(out: &mut String, value: &str) {
    for line in value.lines() {
        writeln!(out, "  {}", super::terminal_text(line)).unwrap();
    }
}

fn command(command: &Command) -> String {
    std::iter::once(&command.program)
        .chain(&command.args)
        .map(|arg| super::connections::quote(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn when(ms: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let seconds = ms.abs_diff(now).div_ceil(1000);
    let duration = if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3600 {
        format!("{}m {}s", seconds / 60, seconds % 60)
    } else if seconds < 86400 {
        format!("{}h {}m", seconds / 3600, seconds % 3600 / 60)
    } else {
        format!("{}d {}h", seconds / 86400, seconds % 86400 / 3600)
    };
    if ms > now {
        format!("in {duration}")
    } else {
        format!("{duration} ago")
    }
}

fn label(key: &str) -> String {
    let words = key.trim_end_matches("_unix_ms").replace('_', " ");
    let mut chars = words.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => words,
    }
}

// Application contexts and audit details are open schemas. Render their fields
// recursively rather than falling back to a serialized protocol object.
fn value(out: &mut String, name: &str, data: &Value, depth: usize) {
    let prefix = "  ".repeat(depth);
    let name = text(name);
    match data {
        Value::Object(fields) if !fields.is_empty() => {
            writeln!(out, "{prefix}{name}:").unwrap();
            for (key, data) in fields {
                if let Some(ms) = data.as_u64().filter(|_| key.ends_with("_unix_ms")) {
                    writeln!(out, "{prefix}  {}: {}", text(&label(key)), when(ms)).unwrap();
                } else {
                    value(out, &label(key), data, depth + 1);
                }
            }
        }
        Value::Array(items) if !items.is_empty() => {
            writeln!(out, "{prefix}{name}:").unwrap();
            for (index, item) in items.iter().enumerate() {
                value(out, &(index + 1).to_string(), item, depth + 1);
            }
        }
        Value::String(string) if string.contains('\n') => {
            writeln!(out, "{prefix}{name}:").unwrap();
            for line in string.lines() {
                writeln!(out, "{prefix}  {}", text(line)).unwrap();
            }
        }
        Value::String(string) => {
            writeln!(out, "{prefix}{name}: {}", text(string)).unwrap();
        }
        Value::Bool(boolean) => {
            writeln!(
                out,
                "{prefix}{name}: {}",
                if *boolean { "yes" } else { "no" }
            )
            .unwrap();
        }
        Value::Number(number) => writeln!(out, "{prefix}{name}: {number}").unwrap(),
        _ => writeln!(out, "{prefix}{name}: none").unwrap(),
    }
}

pub fn details(name: &str, data: &impl Serialize) -> anyhow::Result<String> {
    let mut out = String::new();
    value(&mut out, name, &serde_json::to_value(data)?, 0);
    Ok(out)
}

pub fn context(context: &Value) -> String {
    let mut out = String::new();
    if !context.is_null() {
        value(&mut out, "Context", context, 0);
    }
    out
}

pub fn proposal(proposal: &rules::Proposal) -> String {
    let mut out = String::new();
    field(&mut out, "Rule", &proposal.bound.rule.name);
    field(&mut out, "Principal", &proposal.principal);
    field(&mut out, "Proposal ID", &proposal.id);
    field(&mut out, "Digest", &proposal.digest);
    field(&mut out, "Working directory", proposal.bound.cwd.display());
    field(&mut out, "HOME", &proposal.bound.home);
    if let Some(previous) = &proposal.replaces {
        field(&mut out, "Replaces grant", &previous.id);
    }
    let review = proposal.review.as_ref().and_then(|review| {
        serde_json::from_value::<rules::Review>(review.clone())
            .ok()
            .filter(|review| review.version == 1)
    });
    let normalized = review.as_ref().and_then(|review| {
        review
            .sections
            .iter()
            .find(|s| s.title == "Normalized rule")
            .and_then(|s| s.fields.iter().find(|f| f.label == "Definition"))
    });
    out.push_str(if normalized.is_some() {
        "Definition:\n"
    } else {
        "Submitted definition:\n"
    });
    block(
        &mut out,
        normalized.map_or(proposal.source.as_str(), |f| &f.value),
    );
    out
}

pub fn proposal_details(proposal: &rules::Proposal) -> anyhow::Result<String> {
    let mut out = self::proposal(proposal);
    if let Some(review) = &proposal.review {
        let known = serde_json::from_value::<rules::Review>(review.clone()).ok();
        if let Some(known) = known.filter(|review| review.version == 1) {
            for section in known
                .sections
                .iter()
                .filter(|s| s.title != "Normalized rule")
            {
                writeln!(out, "\n{}", text(&section.title)).unwrap();
                for f in &section.fields {
                    writeln!(out, "{}:", text(&f.label)).unwrap();
                    block(&mut out, &f.value);
                }
            }
        } else {
            value(&mut out, "Review", review, 0);
        }
    }
    field(&mut out, "Proposal expires", when(proposal.expires_unix_ms));
    Ok(out)
}

fn lifetime(rule: &rules::RuleState) -> String {
    if rule.status == "pending" {
        format!("approval {}", when(rule.proposal.expires_unix_ms))
    } else if let Some(expiry) = rule.grant_expires_unix_ms {
        when(expiry)
    } else if rule.status == "active" {
        "until revoked".into()
    } else {
        "-".into()
    }
}

fn rule(out: &mut String, rule: &rules::RuleState) {
    field(out, "State", &rule.status);
    field(out, "Reason", &rule.reason);
    field(out, "Expiry", lifetime(rule));
    out.push_str(&proposal(&rule.proposal));
}

fn rule_list(out: &mut String, rules: &[rules::RuleState], definitions: bool) {
    if rules.is_empty() {
        out.push_str("No rules.\n");
        return;
    }
    writeln!(out, "Rules ({})", rules.len()).unwrap();
    if definitions {
        for (index, state) in rules.iter().enumerate() {
            writeln!(
                out,
                "\n{}. {} [{}]",
                index + 1,
                text(&state.proposal.bound.rule.name),
                text(&state.status)
            )
            .unwrap();
            rule(out, state);
        }
    } else {
        out.push_str("#  RULE  STATE  PRINCIPAL  EXPIRY  ID\n");
        for (index, state) in rules.iter().enumerate() {
            writeln!(
                out,
                "{}  {}  {}  {}  {}  {}",
                index + 1,
                text(&state.proposal.bound.rule.name),
                text(&state.status),
                text(&state.proposal.principal),
                lifetime(state),
                text(&state.proposal.id)
            )
            .unwrap();
        }
        out.push_str("Use rules to read the definitions.\n");
    }
}

pub fn pending(request: &Pending) -> String {
    let mut out = String::new();
    field(&mut out, "Request", &request.request_id);
    field(&mut out, "Approval ID", &request.approval_id);
    field(&mut out, "Principal", &request.principal);
    field(&mut out, "Command", command(&request.command));
    field(&mut out, "Working directory", request.cwd.display());
    if let Some(operation) = &request.operation {
        field(&mut out, "Operation", operation);
    }
    field(&mut out, "Reason", &request.reason);
    field(&mut out, "Expires", when(request.expires_unix_ms));
    if request.sudo_password {
        out.push_str("Approval permits sudo password prompts and privileged child processes.\n");
    }
    out
}

fn record(out: &mut String, request: &RequestRecord) {
    field(out, "Request", &request.request_id);
    field(out, "State", &request.status);
    field(out, "Principal", &request.principal);
    if let Some(command) = &request.command {
        field(out, "Command", self::command(command));
    }
    if let Some(cwd) = &request.cwd {
        field(out, "Working directory", cwd.display());
    }
    field(out, "Reason", &request.reason);
    field(out, "Created", when(request.created_unix_ms));
    field(out, "Updated", when(request.updated_unix_ms));
    if let Some(id) = &request.retry_of {
        field(out, "Retry of", id);
    }
    if let Some(id) = &request.approval_id {
        field(out, "Approval ID", id);
    }
    if let Some(authorization) = &request.authorization {
        field(out, "Authorization", authorization);
    }
    if let Some(result) = &request.result {
        value(out, "Result", result, 0);
    }
    if request.output_truncated {
        out.push_str("Earlier command output was discarded.\n");
    }
}

fn actions(out: &mut String, actions: &[libzond::ActionRecord]) {
    if actions.is_empty() {
        out.push_str("No actions.\n");
    }
    for (index, action) in actions.iter().enumerate() {
        writeln!(
            out,
            "\n{}. {} ({}, sequence {})",
            index + 1,
            text(&action.action),
            when(action.time_unix_ms),
            action.sequence
        )
        .unwrap();
        if let Some(id) = &action.request_id {
            field(out, "Request", id);
        }
        value(out, "Details", &action.detail, 0);
    }
}

fn pagination(out: &mut String, next: Option<u64>) {
    if let Some(next) = next {
        writeln!(out, "\nMore results: repeat with --before {next}.").unwrap();
    }
}

pub fn event(event: &Event) -> anyhow::Result<String> {
    let mut out = String::new();
    match event {
        Event::Rules { rules, .. } => rule_list(&mut out, rules, true),
        Event::RuleProposed { proposal } | Event::RulePending { proposal } => {
            out.push_str("Rule pending approval\n");
            out.push_str(&self::proposal(proposal));
            field(&mut out, "Approval expires", when(proposal.expires_unix_ms));
        }
        Event::RuleResolved { rule: state } => rule(&mut out, state),
        Event::RuleRevoked { grant_id } => field(&mut out, "Revoked rule", grant_id),
        Event::Permissions { permissions: p } => {
            field(&mut out, "Principal", &p.principal);
            field(&mut out, "Working directory", p.policy.cwd.display());
            value(
                &mut out,
                "Output filter",
                &serde_json::to_value(p.policy.output_filter)?,
                0,
            );
            field(
                &mut out,
                "Raw commands",
                if p.policy.allow_exec {
                    "enabled"
                } else {
                    "disabled"
                },
            );
            value(
                &mut out,
                "Default decision",
                &serde_json::to_value(p.policy.default)?,
                0,
            );
            out.push_str(&details("Approvals", &p.approvals)?);
            out.push_str(&details("Limits", &p.limits)?);
            out.push_str("Command policy (first match wins):\n");
            if p.policy.rules.is_empty() {
                out.push_str("  No command rules.\n");
            }
            for (index, policy) in p.policy.rules.iter().enumerate() {
                writeln!(out, "  {}. {}", index + 1, text(&policy.program)).unwrap();
                value(
                    &mut out,
                    "Decision",
                    &serde_json::to_value(policy.decision)?,
                    2,
                );
                match &policy.args {
                    Some(args) => field(
                        &mut out,
                        "    Exact command",
                        command(&Command {
                            program: policy.program.clone(),
                            args: args.clone(),
                        }),
                    ),
                    None => out.push_str("    Arguments: any\n"),
                }
                field(
                    &mut out,
                    "    Working directory",
                    policy.cwd.as_ref().unwrap_or(&p.policy.cwd).display(),
                );
            }
            out.push_str(&details("Named operations", &p.operations)?);
            out.push('\n');
            rule_list(&mut out, &p.rules, false);
        }
        Event::Checked { check } => {
            value(
                &mut out,
                "Output filter",
                &serde_json::to_value(check.output_filter)?,
                0,
            );
            value(
                &mut out,
                "Decision",
                &serde_json::to_value(check.decision)?,
                0,
            );
            field(&mut out, "Reason", &check.reason);
            field(&mut out, "Principal", &check.principal);
            field(&mut out, "Working directory", check.cwd.display());
            if let Some(command) = &check.command {
                field(&mut out, "Command", self::command(command));
            }
            if let Some(rule) = &check.rule {
                field(&mut out, "Rule", &rule.bound.rule.name);
                field(&mut out, "Grant ID", &rule.grant_id);
                out.push_str(&details("Checks", &rule.requirements)?);
                if let Some(destination) = &rule.destination {
                    field(&mut out, "New directory", destination.display());
                }
            }
            out.push_str("No command was executed.\n");
        }
        Event::Operations { operations } => {
            if operations.is_empty() {
                out.push_str("No named operations. Use rules to inspect reusable rules.\n");
            }
            for (index, operation) in operations.iter().enumerate() {
                writeln!(out, "{}. {}", index + 1, text(&operation.name)).unwrap();
                field(&mut out, "Description", &operation.description);
                value(
                    &mut out,
                    "Output filter",
                    &serde_json::to_value(operation.output_filter)?,
                    0,
                );
                out.push_str(&details(
                    "Arguments (positional order)",
                    &operation.arguments,
                )?);
            }
        }
        Event::Queue {
            requests,
            credentials,
            proposals,
            interactions,
            recipients,
        } => {
            writeln!(
                out,
                "Pending: {} commands, {} rules, {} password prompts, {} application forms",
                requests.len(),
                proposals.len(),
                credentials.len(),
                interactions.len()
            )
            .unwrap();
            for (index, request) in requests.iter().enumerate() {
                writeln!(out, "\n{}. Command approval", index + 1).unwrap();
                out.push_str(&pending(request));
            }
            for (index, proposal) in proposals.iter().enumerate() {
                writeln!(out, "\n{}. Rule approval", index + 1).unwrap();
                out.push_str(&self::proposal(proposal));
                field(&mut out, "Approval expires", when(proposal.expires_unix_ms));
            }
            if !credentials.is_empty() {
                out.push_str(&details("Password prompts", credentials)?);
            }
            if !interactions.is_empty() {
                out.push_str(&details("Application forms", interactions)?);
            }
            if !recipients.is_empty() {
                out.push_str(&details("Applications", recipients)?);
            }
        }
        Event::Status {
            pending,
            running,
            revision,
        } => {
            out.push_str("Receiver is running.\n");
            field(&mut out, "Pending approvals", pending);
            field(&mut out, "Running commands", running);
            field(&mut out, "Configuration revision", revision);
        }
        Event::Reloaded {
            revision,
            cancelled_approvals,
            retained_approvals,
            allowed_approvals,
            refreshed_approvals,
        } => {
            out.push_str("Configuration reloaded.\n");
            field(&mut out, "Revision", revision);
            writeln!(out, "Approvals: {cancelled_approvals} cancelled, {retained_approvals} retained, {allowed_approvals} allowed, {refreshed_approvals} refreshed.").unwrap();
        }
        Event::History {
            requests,
            next_before,
        } => {
            if requests.is_empty() {
                out.push_str("No requests.\n");
            }
            for (index, request) in requests.iter().enumerate() {
                writeln!(
                    out,
                    "\n{}. {} [{}]",
                    index + 1,
                    text(&request.request_id),
                    text(&request.status)
                )
                .unwrap();
                record(&mut out, request);
            }
            pagination(&mut out, *next_before);
        }
        Event::RequestDetail {
            request,
            actions: rows,
            next_before,
        } => {
            record(&mut out, request);
            actions(&mut out, rows);
            if let Some(next) = next_before {
                writeln!(
                    out,
                    "\nMore actions: use actions --request-id {} --before {next}.",
                    text(&super::connections::quote(&request.request_id))
                )
                .unwrap();
            }
        }
        Event::Actions {
            actions: rows,
            next_before,
        } => {
            actions(&mut out, rows);
            pagination(&mut out, *next_before);
        }
        Event::Job { request } => record(&mut out, request),
        Event::Resolved {
            approval_id,
            approved,
        } => field(
            &mut out,
            if *approved {
                "Approved request"
            } else {
                "Denied request"
            },
            approval_id,
        ),
        Event::CredentialAnswered { challenge_id } => {
            field(&mut out, "Answered challenge", challenge_id)
        }
        Event::Cancelled { request_id } => field(&mut out, "Cancelled request", request_id),
        Event::Submitted { request_id } => field(&mut out, "Submitted request", request_id),
        Event::Rejected { reason } => field(&mut out, "Rejected", reason),
        Event::Error { message } => field(&mut out, "Error", message),
        Event::Pending { request } => out.push_str(&pending(request)),
        Event::AuditSnapshot {
            checkpoint,
            retained_after,
            retention_days,
            legacy_through_sequence,
            chain_version,
        } => {
            out.push_str(&details("Audit checkpoint", checkpoint)?);
            if let Some(boundary) = retained_after {
                out.push_str(&details("History retained after", boundary)?);
            }
            if let Some(days) = retention_days {
                field(&mut out, "Retention days", days);
            }
            field(&mut out, "Legacy through sequence", legacy_through_sequence);
            field(&mut out, "Chain version", chain_version);
        }
        Event::AuditPage {
            actions: rows,
            next_after,
            through,
        } => {
            actions(&mut out, rows);
            field(&mut out, "Through sequence", through);
            if let Some(next) = next_after {
                field(&mut out, "Next after sequence", next);
            }
        }
        Event::Audited => out.push_str("Action recorded.\n"),
        // Streaming output and completion are handled without formatting in main.
        Event::Completed { .. } | Event::Output { .. } | Event::OutputTruncated { .. } => {}
    }
    Ok(out)
}

pub fn print(event: &Event, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string(event)?);
    } else {
        print!("{}", self::event(event)?);
    }
    Ok(())
}
