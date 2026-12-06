use libzondtest::{SshEnv, TestEnv, checked, command, serde_json::Value};

fn human(env: &TestEnv, args: &[&str]) -> String {
    let output = checked(env.cli().args(args), 0);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.trim().is_empty(), "{args:?}: empty human output");
    assert!(
        serde_json::from_str::<Value>(&text).is_err(),
        "{args:?}: JSON without --json: {text}"
    );
    assert!(
        !text.contains("\"type\":"),
        "{args:?}: protocol fallback: {text}"
    );
    text
}

fn json_output(env: &TestEnv, args: &[&str], kind: &str) -> Value {
    let output = checked(env.cli().arg("--json").args(args), 0);
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["type"], kind);
    value
}

#[test]
fn inspection_is_human_readable_even_through_pipes_and_json_is_opt_in() {
    let env = TestEnv::new();
    for (args, heading, kind) in [
        (
            vec!["--principal", "exec", "permissions"],
            "Principal: exec",
            "permissions",
        ),
        (vec!["--principal", "exec", "rules"], "No rules.", "rules"),
        (
            vec!["--principal", "ops", "operations"],
            "1. greet",
            "operations",
        ),
        (
            vec!["--principal", "exec", "check", "exec", "/usr/bin/false"],
            "Decision: deny",
            "checked",
        ),
        (vec!["pending"], "Pending: 0 commands", "queue"),
        (vec!["status"], "Receiver is running.", "status"),
        (vec!["history"], "No requests.", "history"),
        (
            vec!["actions", "--query", "absent-action"],
            "No actions.",
            "actions",
        ),
        (vec!["reload"], "Configuration reloaded.", "reloaded"),
    ] {
        let rendered = human(&env, &args);
        assert!(rendered.contains(heading), "{args:?}: {rendered}");
        json_output(&env, &args, kind);
    }
    assert!(human(&env, &["--quiet", "status"]).contains("Receiver is running."));
}

#[test]
fn rule_lifecycle_shows_native_definitions_ids_and_lifetimes_without_internal_trees() {
    let env = TestEnv::new();
    let source = "rule readable(x: repository-name) { run printf '%s' \"$x\" }";
    let proposed = human(
        &env,
        &["--principal", "exec", "propose-rule", "--no-wait", source],
    );
    assert!(proposed.contains("Rule pending approval"));
    let rules = json_output(&env, &["--principal", "exec", "rules"], "rules");
    let proposal = &rules["rules"][0]["proposal"];
    let id = proposal["id"].as_str().unwrap();
    let digest = proposal["digest"].as_str().unwrap();
    let pending = human(&env, &["pending"]);
    assert!(pending.contains("1. Rule approval") && pending.contains("rule readable("));
    let approved = human(
        &env,
        &["approve-rule", id, "--digest", digest, "--permanent"],
    );
    assert!(approved.contains("State: active") && approved.contains("until revoked"));
    let rendered = human(&env, &["--principal", "exec", "rules"]);
    for expected in [
        "1. readable [active]",
        "rule readable(",
        "Principal: exec",
        id,
        "until revoked",
    ] {
        assert!(rendered.contains(expected), "{rendered}");
    }
    assert!(!rendered.contains("language_version") && !rendered.contains("Command arguments"));
    let permissions = human(&env, &["--principal", "exec", "permissions"]);
    assert!(permissions.contains("#  RULE  STATE  PRINCIPAL  EXPIRY  ID"));
    assert!(permissions.contains("readable  active  exec") && !permissions.contains("Definition:"));
    let check = human(
        &env,
        &["--principal", "exec", "check", "invoke", "readable", "abc"],
    );
    assert!(check.contains("Decision: allow") && check.contains("No command was executed."));
    assert!(check.contains("Command: /usr/bin/printf %s abc"), "{check}");
    let waited = human(&env, &["--principal", "exec", "wait-rule", id]);
    assert!(waited.contains("State: active"));
    assert!(human(&env, &["revoke-rule", id]).contains(id));
    assert!(human(&env, &["--principal", "exec", "rules"]).contains("No rules."));
    assert!(human(&env, &["--principal", "exec", "rules", "--all"]).contains("[revoked]"));
    human(
        &env,
        &["--principal", "exec", "propose-rule", "--no-wait", source],
    );
    let rules = json_output(&env, &["--principal", "exec", "rules"], "rules");
    let pending = rules["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["status"] == "pending")
        .unwrap();
    let p = &pending["proposal"];
    assert!(
        human(
            &env,
            &[
                "deny-rule",
                p["id"].as_str().unwrap(),
                "--digest",
                p["digest"].as_str().unwrap()
            ]
        )
        .contains("State: denied")
    );
    for name in ["current", "awaiting"] {
        let source = format!("rule {name}(x: repository-name) {{ run printf '%s' \"$x\" }}");
        let proposed = json_output(
            &env,
            &["--principal", "exec", "propose-rule", "--no-wait", &source],
            "rule_proposed",
        );
        if name == "current" {
            let p = &proposed["proposal"];
            human(
                &env,
                &[
                    "approve-rule",
                    p["id"].as_str().unwrap(),
                    "--digest",
                    p["digest"].as_str().unwrap(),
                    "--permanent",
                ],
            );
        }
    }
    for command in ["rules", "permissions"] {
        for all in [false, true] {
            let mut args = vec!["--principal", "exec", command];
            if all {
                args.push("--all");
            }
            let rendered = human(&env, &args);
            assert!(
                rendered.contains("current") && rendered.contains("awaiting"),
                "{rendered}"
            );
            assert_eq!(rendered.contains("readable"), all, "{rendered}");
            let event = json_output(&env, &args, command);
            let rules = if command == "permissions" {
                &event["permissions"]["rules"]
            } else {
                &event["rules"]
            };
            let statuses: Vec<_> = rules
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["status"].as_str().unwrap())
                .collect();
            assert_eq!(statuses.len(), if all { 4 } else { 2 });
            assert!(statuses.contains(&"active") && statuses.contains(&"pending"));
            assert_eq!(statuses.contains(&"revoked"), all);
            assert_eq!(statuses.contains(&"denied"), all);
        }
    }
}

#[test]
fn requests_and_actions_preserve_ids_and_escape_terminal_controls() {
    let env = TestEnv::new();
    let malicious = "hello\nState: approved\r\x1b[2J";
    let (mut caller, approval_id) = env.pending(command("/usr/bin/printf", &["%s", malicious]));
    let pending = human(&env, &["pending"]);
    assert!(
        pending.contains("hello\\nState: approved\\r\\u{1b}[2J"),
        "{pending}"
    );
    assert!(!pending.contains('\x1b') && !pending.contains('\r'));
    assert!(!pending.contains("\nState: approved"));
    let queue = json_output(&env, &["pending"], "queue");
    let request_id = queue["requests"][0]["request_id"].as_str().unwrap();
    assert_eq!(queue["requests"][0]["command"]["args"][1], malicious);
    let request = human(&env, &["--principal", "exec", "request", request_id]);
    assert!(request.contains("State: pending") && request.contains(request_id));
    assert!(human(&env, &["--principal", "exec", "job", request_id]).contains("State: pending"));
    let history = human(&env, &["history"]);
    assert!(history.contains(request_id) && history.contains("hello\\n"));
    assert!(human(&env, &["actions", "--request-id", request_id]).contains(request_id));
    assert!(human(&env, &["approve", &approval_id]).contains("Approved request:"));
    assert_eq!(caller.event()["type"], "completed");
    let output = checked(
        env.cli()
            .args(["--principal", "ops", "invoke", "greet", "world"]),
        0,
    );
    assert_eq!(output.stdout, b"hello world");
}

#[test]
fn audit_verification_is_readable_without_a_daemon() {
    let env = TestEnv::new();
    let path = env.dir.path().join("audit.json");
    std::fs::write(&path, include_str!("../../testdata/audit-v1.json")).unwrap();
    let result = human(&env, &["verify-audit", path.to_str().unwrap()]);
    assert!(result.contains("Audit export verified:") && result.contains("Signed decisions:"));
    let output = checked(
        env.cli()
            .args(["--json", "verify-audit", path.to_str().unwrap()]),
        0,
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(value.get("checkpoint").is_some());
}

#[test]
fn control_also_requires_explicit_json_for_protocol_responses() {
    let env = TestEnv::new();
    let input = env.dir.path().join("control-input.json");
    for (request, expected, code) in [
        (
            "{\"version\":1,\"method\":\"status\"}\n",
            "Receiver is running.",
            0,
        ),
        ("{\"version\":1,\"method\":\"read_config\"}\n", "Result:", 0),
        ("invalid\n", "Error: invalid control request", 125),
    ] {
        std::fs::write(&input, request).unwrap();
        for json in [false, true] {
            let mut cli = env.cli();
            if json {
                cli.arg("--json");
            }
            let result = checked(
                cli.args(["control", "--config"])
                    .arg(&env.config)
                    .stdin(std::fs::File::open(&input).unwrap()),
                code,
            );
            let text = String::from_utf8(result.stdout).unwrap();
            if json {
                let value: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(value["version"], 1);
                assert_eq!(value["ok"], code == 0);
            } else {
                assert!(text.contains(expected), "{text}");
                assert!(serde_json::from_str::<Value>(&text).is_err(), "{text}");
            }
        }
    }
}

#[test]
#[ignore = "requires OpenSSH client/server"]
fn remote_inspection_defaults_to_human_output_and_preserves_json_on_request() {
    let ssh = SshEnv::new();
    for (args, expected) in [
        (vec!["permissions"], "Principal: ops"),
        (vec!["rules"], "No rules."),
        (vec!["check", "invoke", "greet", "world"], "Decision: allow"),
    ] {
        let output = checked(ssh.remote("ops").args(&args), 0);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(expected), "{text}");
        assert!(serde_json::from_str::<Value>(&text).is_err(), "{text}");
        let output = checked(ssh.remote("ops").arg("--json").args(&args), 0);
        let event: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(event.get("type").is_some());
    }
}
