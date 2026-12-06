use libzondtest::{
    Process, SshEnv, TestEnv, checked,
    nix::sys::signal::Signal,
    read_json, read_until,
    serde_json::{Value, json},
    wait_for,
};
use std::{
    fs,
    io::{Read, Seek, Write},
    process::Stdio,
    time::Duration,
};

const RULE: &str = r#"rule echo-rule(x: repository-name) { run printf "%s" "$x" }"#;

fn parse(output: std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn cli_leaves_rule_language_validation_to_the_receiver() {
    let env = TestEnv::new();
    // A newer daemon may know this type; the CLI must forward the source untouched.
    let response = parse(checked(
        env.cli().args([
            "--principal",
            "exec",
            "--json",
            "propose-rule",
            "rule future(x: ticket-id) { run printf '%s' \"$x\" }",
        ]),
        125,
    ));
    assert_eq!(response["type"], "error");
    assert!(
        response["message"]
            .as_str()
            .unwrap()
            .contains("unknown type 'ticket-id'")
    );
}

#[test]
fn cli_forwards_local_definitions_and_invokes_correlated_choices_with_exact_bounds() {
    let env = TestEnv::new();
    let source = r#"type view = choice(fields=(resource, market)) {
 balances = (resource="balances", market="portfolio")
 positions = (resource="positions", market="usdm")
}
type cursor = integer(minimum_inclusive=0, maximum_exclusive=2**128)
rule typed(v: view, n: cursor) {
 run printf "%s:%s:%s" "${v.resource}" "${v.market}" "$n"
}"#;
    let path = env.dir.path().join("typed.zond");
    std::fs::write(&path, source).unwrap();
    let event = parse(checked(
        env.cli()
            .args([
                "--principal",
                "exec",
                "--json",
                "propose-rule",
                "--no-wait",
                "--file",
            ])
            .arg(path),
        0,
    ));
    let proposal = &event["proposal"];
    assert_eq!(proposal["source"], source);
    assert_eq!(
        proposal["bound"]["rule"]["types"][1]["definition"]["maximum_exclusive"],
        "340282366920938463463374607431768211456"
    );
    checked(
        env.cli().args([
            "approve-rule",
            proposal["id"].as_str().unwrap(),
            "--digest",
            proposal["digest"].as_str().unwrap(),
            "--permanent",
        ]),
        0,
    );
    let result = checked(
        env.cli().args([
            "--principal",
            "exec",
            "invoke",
            "typed",
            "positions",
            "340282366920938463463374607431768211455",
        ]),
        0,
    );
    assert_eq!(
        result.stdout,
        b"positions:usdm:340282366920938463463374607431768211455"
    );
    for args in [
        vec!["positions", "340282366920938463463374607431768211456"],
        vec!["other", "1"],
        vec!["positions", "1", "portfolio"],
    ] {
        checked(
            env.cli()
                .args(["--principal", "exec", "invoke", "typed"])
                .args(args),
            125,
        );
    }
}

#[test]
fn cli_proposes_observes_approves_invokes_and_revokes_rules() {
    let env = TestEnv::new();
    let path = env.dir.path().join("echo.zond");
    fs::write(&path, RULE).unwrap();
    let proposal = parse(checked(
        env.cli()
            .args([
                "--principal",
                "exec",
                "--json",
                "propose-rule",
                "--no-wait",
                "--file",
            ])
            .arg(path),
        0,
    ))["proposal"]
        .clone();
    let id = proposal["id"].as_str().unwrap();
    let digest = proposal["digest"].as_str().unwrap();
    let rules = parse(checked(
        env.cli().args(["--principal", "exec", "--json", "rules"]),
        0,
    ));
    assert_eq!(rules["rules"][0]["status"], "pending");
    checked(env.cli().args(["approve-rule", id, "--digest", digest]), 2);
    let approved = parse(checked(
        env.cli().args([
            "--json",
            "approve-rule",
            id,
            "--digest",
            digest,
            "--for-secs",
            "3600",
        ]),
        0,
    ));
    assert_eq!(approved["rule"]["status"], "active");
    assert_eq!(
        checked(
            env.cli()
                .args(["--principal", "exec", "invoke", "echo-rule", "literal"]),
            0
        )
        .stdout,
        b"literal"
    );
    let check = parse(checked(
        env.cli().args([
            "--principal",
            "exec",
            "--json",
            "check",
            "invoke",
            "echo-rule",
            "literal",
        ]),
        0,
    ));
    assert_eq!(check["check"]["rule"]["grant_id"], id);
    checked(
        env.cli()
            .args(["--principal", "exec", "invoke", "echo-rule", "../escape"]),
        125,
    );
    checked(env.cli().args(["revoke-rule", id]), 0);
    let rules = parse(checked(
        env.cli()
            .args(["--principal", "exec", "--json", "rules", "--all"]),
        0,
    ));
    assert_eq!(rules["rules"][0]["status"], "revoked");
    let proposal = parse(checked(
        env.cli().args([
            "--principal",
            "exec",
            "--json",
            "propose-rule",
            "--no-wait",
            RULE,
        ]),
        0,
    ))["proposal"]
        .clone();
    checked(
        env.cli().args([
            "deny-rule",
            proposal["id"].as_str().unwrap(),
            "--digest",
            proposal["digest"].as_str().unwrap(),
        ]),
        0,
    );
    assert_eq!(
        parse(checked(
            env.cli()
                .args(["--principal", "exec", "--json", "rules", "--all"]),
            0
        ))["rules"][0]["status"],
        "denied"
    );
}

#[test]
fn interactive_review_distinguishes_reusable_grants_from_one_time_approval() {
    use libzondtest::nix::pty::openpty;
    let env = TestEnv::new();
    env.request("exec", json!({"method":"propose_rule","source":RULE}));
    let pty = openpty(None, None).unwrap();
    let mut master = fs::File::from(pty.master);
    let slave = fs::File::from(pty.slave);
    let mut review = Process::spawn(
        env.cli()
            .arg("review")
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave),
    );
    let text = String::from_utf8(read_until(&mut master, b"quit [q]: ")).unwrap();
    assert!(
        text.contains("repeated invocations")
            && text.contains("repository-name")
            && text.contains("approve until revoked"),
        "{text}"
    );
    let text = text.replace("\r\n", "\n");
    assert!(
        text.contains(
            "rule echo-rule(x: repository-name) {\n  run /usr/bin/printf %s \"${x}\"\n}\n\nApprove"
        ),
        "{text}"
    );
    assert!(!text.contains("\"bound\":"), "{text}");
    assert!(!text.contains("show diff"), "{text}");
    master.write_all(b"a\n").unwrap();
    read_until(&mut master, b"Rule echo-rule: active.");
    let rules = env.request("exec", json!({"method":"rules"}));
    assert_eq!(rules["rules"][0]["status"], "active");
    assert!(rules["rules"][0]["grant_expires_unix_ms"].is_number());
    review.stop();
    review.wait(Duration::from_secs(2));
}

#[test]
fn interactive_replacement_review_shows_rule_syntax_with_diff_on_demand() {
    use libzondtest::nix::pty::openpty;
    let env = TestEnv::new();
    let source = r#"type repo = choice(fields=(name, branch)) {
 snakes = (name="futpib/snakes-telegram", branch="refs/heads/master")
 zond = (name="futpib/zondd", branch="refs/heads/master")
}
rule publish(r: repo) { run printf "%s:%s" "${r.name}" "${r.branch}" }"#;
    let original =
        env.request("exec", json!({"method":"propose_rule","source":source}))["proposal"].clone();
    assert_eq!(env.request("admin", json!({"method":"resolve_rule","proposal_id":original["id"],"digest":original["digest"],"approve":true}))["type"], "rule_resolved");
    let source = source.replace(
        "\n}\n",
        "\n eka = (name=\"futpib/EKA2L1\", branch=\"refs/heads/wasm-port\")\n}\n",
    );
    let replacement =
        env.request("exec", json!({"method":"propose_rule","source":source}))["proposal"].clone();
    let pty = openpty(None, None).unwrap();
    let mut master = fs::File::from(pty.master);
    let slave = fs::File::from(pty.slave);
    let mut review = Process::spawn(
        env.cli()
            .arg("review")
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave),
    );
    let text = String::from_utf8(read_until(&mut master, b"quit [q]: ")).unwrap();
    let text = text.replace("\r\n", "\n");
    let start = text
        .find("type repo = choice")
        .expect("visible type syntax");
    let end = text.find("\n\nApprove").expect("approval below the rule");
    let rendered = libzond::rules::parse(&text[start..end]).expect("valid displayed rule syntax");
    assert_eq!(
        serde_json::to_value(rendered).unwrap(),
        replacement["bound"]["rule"]
    );
    assert!(!text.contains("\"bound\":"), "{text}");
    assert!(text.contains("show diff [c]"), "{text}");
    assert!(!text.contains("1 added, 0 removed, 0 changed."), "{text}");
    for answer in ["c\n", "diff\n"] {
        master.write_all(answer.as_bytes()).unwrap();
        let changes = String::from_utf8(read_until(&mut master, b"quit [q]: ")).unwrap();
        assert!(
            changes.contains("1 added, 0 removed, 0 changed.")
                && changes.contains("futpib/EKA2L1")
                && changes.contains("refs/heads/wasm-port"),
            "{changes}"
        );
        assert!(
            !changes.contains("snakes-telegram") && !changes.contains("futpib/zondd"),
            "{changes}"
        );
    }
    let rules = env.request("exec", json!({"method":"rules"}));
    assert!(rules["rules"].as_array().unwrap().iter().any(|rule| {
        rule["proposal"]["id"] == replacement["id"] && rule["status"] == "pending"
    }));
    master.write_all(b"v\n").unwrap();
    let full = String::from_utf8(read_until(&mut master, b"quit [q]: ")).unwrap();
    assert!(
        full.contains("snakes-telegram")
            && full.contains("futpib/zondd")
            && full.contains(replacement["digest"].as_str().unwrap()),
        "{full}"
    );
    master.write_all(b"a\n").unwrap();
    read_until(&mut master, b"Rule publish: active.");
    let rules = env.request("exec", json!({"method":"rules"}));
    let active = rules["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["status"] == "active")
        .unwrap();
    assert_eq!(active["proposal"], replacement);
    review.stop();
    review.wait(Duration::from_secs(2));
}

#[test]
fn proposal_waits_by_default_and_json_streams_the_exact_approval() {
    let env = TestEnv::new();
    let path = env.dir.path().join("echo.zond");
    fs::write(&path, RULE).unwrap();
    let mut caller = Process::spawn(
        env.cli()
            .args(["--principal", "exec", "--json", "propose-rule", "--file"])
            .arg(path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    let proposed = read_json(caller.child.stdout.as_mut().unwrap());
    assert_eq!(proposed["type"], "rule_proposed");
    let pending = read_json(caller.child.stdout.as_mut().unwrap());
    assert_eq!(pending["type"], "rule_pending");
    assert_eq!(pending["proposal"], proposed["proposal"]);
    assert!(caller.child.try_wait().unwrap().is_none());
    let proposal = &proposed["proposal"];
    assert_eq!(
        env.request(
            "exec",
            json!({"method":"invoke","operation":"echo-rule","args":["early"]})
        )["type"],
        "error"
    );
    assert_eq!(env.request("admin", json!({"method":"resolve_rule","proposal_id":proposal["id"],"digest":proposal["digest"],"approve":true,"expires_in_secs":3600}))["type"], "rule_resolved");
    let resolved = read_json(caller.child.stdout.as_mut().unwrap());
    assert_eq!(resolved["type"], "rule_resolved");
    assert_eq!(resolved["rule"]["status"], "active");
    assert_eq!(resolved["rule"]["proposal"], *proposal);
    assert_eq!(caller.wait(Duration::from_secs(5)).code(), Some(0));
    let mut stderr = String::new();
    caller
        .child
        .stderr
        .as_mut()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stderr.is_empty(), "{stderr}");
    assert_eq!(
        checked(
            env.cli()
                .args(["--principal", "exec", "invoke", "echo-rule", "approved"]),
            0
        )
        .stdout,
        b"approved"
    );
}

#[test]
fn rule_wait_notices_and_quiet_mode_preserve_results() {
    for quiet in [false, true] {
        let env = TestEnv::new();
        let mut command = env.cli();
        command.args(["--principal", "exec"]);
        if quiet {
            command.arg("--quiet");
        }
        let mut output = tempfile::tempfile().unwrap();
        let mut caller = Process::spawn(
            command
                .args(["propose-rule", RULE])
                .stdout(output.try_clone().unwrap())
                .stderr(Stdio::piped()),
        );
        let mut proposals = Vec::new();
        wait_for(|| {
            proposals = env.request("admin", json!({"method":"pending"}))["proposals"]
                .as_array()
                .unwrap()
                .clone();
            !proposals.is_empty()
        });
        let proposal = &proposals[0];
        if !quiet {
            let notice = String::from_utf8(read_until(
                caller.child.stderr.as_mut().unwrap(),
                b"Withdraw:",
            ))
            .unwrap();
            assert!(notice.contains("Receiver:"), "{notice}");
            assert!(notice.contains("Waiting for approval in Zond"), "{notice}");
            assert!(notice.contains("Expires in"), "{notice}");
            assert!(
                notice.contains(proposal["id"].as_str().unwrap()),
                "{notice}"
            );
            assert!(
                notice.contains("wait-rule") && notice.contains("rules"),
                "{notice}"
            );
            assert!(notice.contains("leaves the proposal pending"), "{notice}");
        }
        assert!(caller.child.try_wait().unwrap().is_none());
        env.request("admin", json!({"method":"resolve_rule","proposal_id":proposal["id"],"digest":proposal["digest"],"approve":true}));
        assert_eq!(caller.wait(Duration::from_secs(5)).code(), Some(0));
        let mut stdout = String::new();
        output.rewind().unwrap();
        output.read_to_string(&mut stdout).unwrap();
        assert!(stdout.starts_with("Rule pending approval\n"), "{stdout}");
        assert!(stdout.contains("State: active\n"), "{stdout}");
        assert!(stdout.contains("rule echo-rule("), "{stdout}");
        assert_eq!(stdout.matches(proposal["id"].as_str().unwrap()).count(), 2);
        assert!(!stdout.contains("\"proposal\":"), "{stdout}");
        if quiet {
            let mut stderr = String::new();
            caller
                .child
                .stderr
                .as_mut()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            assert!(stderr.is_empty(), "{stderr}");
        }
    }
}

#[test]
fn ctrl_c_leaves_rule_pending_and_wait_can_resume_after_restart() {
    let env = TestEnv::new();
    fs::write(
        &env.config,
        env.policy.replace("timeout_secs = 4", "timeout_secs = 60"),
    )
    .unwrap();
    checked(env.cli().arg("reload"), 0);
    let mut caller = Process::spawn(
        env.cli()
            .args(["--principal", "exec", "--json", "propose-rule", RULE])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    let proposal = read_json(caller.child.stdout.as_mut().unwrap())["proposal"].clone();
    assert_eq!(
        read_json(caller.child.stdout.as_mut().unwrap())["type"],
        "rule_pending"
    );
    caller.signal(Signal::SIGINT);
    assert_eq!(caller.wait(Duration::from_secs(5)).code(), Some(130));
    assert_eq!(
        env.request("exec", json!({"method":"rules"}))["rules"][0]["status"],
        "pending"
    );
    env.stop_daemon();
    env.start_daemon();
    let id = proposal["id"].as_str().unwrap();
    let mut resumed = Process::spawn(
        env.cli()
            .args(["--principal", "exec", "--json", "wait-rule", id])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    assert_eq!(
        read_json(resumed.child.stdout.as_mut().unwrap())["proposal"],
        proposal
    );
    env.stop_daemon();
    assert_eq!(resumed.wait(Duration::from_secs(5)).code(), Some(125));
    let mut stderr = String::new();
    resumed
        .child
        .stderr
        .as_mut()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(
        stderr.contains("resume with") && stderr.contains("wait-rule") && stderr.contains(id),
        "{stderr}"
    );
    env.start_daemon();
    let mut resumed = Process::spawn(
        env.cli()
            .args(["--principal", "exec", "--json", "wait-rule", id])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    assert_eq!(
        read_json(resumed.child.stdout.as_mut().unwrap())["proposal"],
        proposal
    );
    env.request("admin", json!({"method":"resolve_rule","proposal_id":id,"digest":proposal["digest"],"approve":true}));
    assert_eq!(
        read_json(resumed.child.stdout.as_mut().unwrap())["rule"]["status"],
        "active"
    );
    assert_eq!(resumed.wait(Duration::from_secs(5)).code(), Some(0));
    assert_eq!(
        parse(checked(
            env.cli()
                .args(["--principal", "exec", "--json", "wait-rule", id]),
            0
        ))["rule"]["proposal"],
        proposal
    );
    checked(env.cli().args(["revoke-rule", id]), 0);
    assert_eq!(
        parse(checked(
            env.cli()
                .args(["--principal", "exec", "--json", "wait-rule", id]),
            126
        ))["rule"]["status"],
        "revoked"
    );
}

#[test]
fn waiting_returns_failure_for_every_unsuccessful_proposal_outcome() {
    for outcome in ["denied", "withdrawn", "invalidated", "expired"] {
        let env = TestEnv::new();
        let mut caller = Process::spawn(
            env.cli()
                .args(["--principal", "exec", "--json", "propose-rule", RULE])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        );
        let proposal = read_json(caller.child.stdout.as_mut().unwrap())["proposal"].clone();
        assert_eq!(
            read_json(caller.child.stdout.as_mut().unwrap())["type"],
            "rule_pending"
        );
        match outcome {
            "denied" => {
                env.request("admin", json!({"method":"resolve_rule","proposal_id":proposal["id"],"digest":proposal["digest"],"approve":false}));
            }
            "withdrawn" => {
                env.request("exec", json!({"method":"withdraw","id":proposal["id"]}));
            }
            "invalidated" => {
                fs::write(
                    &env.config,
                    env.policy.replace("timeout_secs = 4", "timeout_secs = 5"),
                )
                .unwrap();
                checked(env.cli().arg("reload"), 0);
            }
            "expired" => {}
            _ => unreachable!(),
        }
        let result = read_json(caller.child.stdout.as_mut().unwrap());
        assert_eq!(result["rule"]["status"], outcome);
        assert_eq!(result["rule"]["proposal"], proposal);
        assert_eq!(caller.wait(Duration::from_secs(5)).code(), Some(126));
        for command in ["rules", "permissions"] {
            for all in [false, true] {
                let mut cli = env.cli();
                cli.args(["--principal", "exec", "--json", command]);
                if all {
                    cli.arg("--all");
                }
                let event = parse(checked(&mut cli, 0));
                let rules = if command == "permissions" {
                    &event["permissions"]["rules"]
                } else {
                    &event["rules"]
                };
                if all {
                    assert_eq!(rules[0]["status"], outcome);
                } else {
                    assert_eq!(rules, &json!([]));
                }
            }
        }
        assert_eq!(
            parse(checked(
                env.cli().args([
                    "--principal",
                    "exec",
                    "--json",
                    "wait-rule",
                    proposal["id"].as_str().unwrap()
                ]),
                126
            )),
            result
        );
    }
}

fn remote_proposal_wait(mut command: std::process::Command, env: &TestEnv) {
    let mut caller = Process::spawn(
        command
            .args(["--json", "propose-rule", RULE])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit()),
    );
    let proposal = read_json(caller.child.stdout.as_mut().unwrap())["proposal"].clone();
    assert_eq!(
        read_json(caller.child.stdout.as_mut().unwrap())["proposal"],
        proposal
    );
    assert!(caller.child.try_wait().unwrap().is_none());
    env.request("admin", json!({"method":"resolve_rule","proposal_id":proposal["id"],"digest":proposal["digest"],"approve":true}));
    assert_eq!(
        read_json(caller.child.stdout.as_mut().unwrap())["rule"]["status"],
        "active"
    );
    assert_eq!(caller.wait(Duration::from_secs(10)).code(), Some(0));
}

#[test]
#[ignore = "requires OpenSSH client/server"]
fn ssh_rule_proposal_waits_for_approval() {
    let ssh = SshEnv::new();
    remote_proposal_wait(ssh.remote("exec"), &ssh.env);
}

#[test]
#[ignore = "requires OpenSSH client/server and iroh-ssh"]
fn iroh_rule_proposal_waits_for_approval() {
    let ssh = SshEnv::new();
    fs::write(
        &ssh.env.config,
        ssh.env
            .policy
            .replace("timeout_secs = 4", "timeout_secs = 60"),
    )
    .unwrap();
    checked(ssh.env.cli().arg("reload"), 0);
    let endpoint = ssh.start_iroh();
    let mut command = std::process::Command::new(&ssh.env.ctl);
    command
        .arg("--host")
        .arg(format!("{}@{endpoint}", ssh.env.user.name))
        .arg("--iroh")
        .arg("--identity")
        .arg(ssh.env.dir.path().join("exec-key"))
        .arg("--ssh-config")
        .arg(&ssh.config);
    remote_proposal_wait(command, &ssh.env);
}

#[test]
#[ignore = "requires OpenSSH client/server"]
fn ssh_caller_proposals_and_rule_introspection_use_the_authenticated_principal() {
    let ssh = SshEnv::new();
    let proposal = parse(checked(
        ssh.remote("exec")
            .args(["--json", "propose-rule", "--no-wait", RULE]),
        0,
    ))["proposal"]
        .clone();
    assert_eq!(
        parse(checked(ssh.remote("ops").args(["--json", "rules"]), 0))["rules"],
        json!([])
    );
    checked(
        ssh.remote("exec").args([
            "approve-rule",
            proposal["id"].as_str().unwrap(),
            "--digest",
            proposal["digest"].as_str().unwrap(),
            "--permanent",
        ]),
        126,
    );
    checked(
        ssh.env.cli().args([
            "approve-rule",
            proposal["id"].as_str().unwrap(),
            "--digest",
            proposal["digest"].as_str().unwrap(),
            "--permanent",
        ]),
        0,
    );
    assert_eq!(
        checked(
            ssh.remote("exec").args(["invoke", "echo-rule", "ssh-repo"]),
            0
        )
        .stdout,
        b"ssh-repo"
    );
    let permissions = parse(checked(
        ssh.remote("exec").args(["--json", "permissions"]),
        0,
    ));
    assert_eq!(permissions["permissions"]["rules"][0]["status"], "active");
    checked(
        ssh.remote("ops")
            .args(["withdraw", proposal["id"].as_str().unwrap()]),
        125,
    );
    let withdrawn = parse(checked(
        ssh.remote("exec")
            .args(["--json", "withdraw", proposal["id"].as_str().unwrap()]),
        0,
    ));
    assert_eq!(withdrawn["rule"]["status"], "withdrawn");
    assert_eq!(withdrawn["rule"]["proposal"], proposal);
    checked(
        ssh.remote("exec")
            .args(["invoke", "echo-rule", "after-withdrawal"]),
        125,
    );
}

#[test]
#[ignore = "requires OpenSSH client/server and iroh-ssh"]
fn iroh_caller_can_withdraw_a_pending_proposal_and_submit_its_replacement() {
    let ssh = SshEnv::new();
    fs::write(
        &ssh.env.config,
        ssh.env
            .policy
            .replace("timeout_secs = 4", "timeout_secs = 60"),
    )
    .unwrap();
    checked(ssh.env.cli().arg("reload"), 0);
    let endpoint = ssh.start_iroh();
    let remote = |principal: &str| {
        let mut command = std::process::Command::new(&ssh.env.ctl);
        command
            .arg("--host")
            .arg(format!("{}@{endpoint}", ssh.env.user.name))
            .arg("--iroh")
            .arg("--identity")
            .arg(ssh.env.dir.path().join(format!("{principal}-key")))
            .arg("--ssh-config")
            .arg(&ssh.config)
            .arg("--json");
        command
    };
    let proposal = parse(checked(
        remote("exec").args(["propose-rule", "--no-wait", RULE]),
        0,
    ))["proposal"]
        .clone();
    let id = proposal["id"].as_str().unwrap();
    checked(remote("ops").args(["withdraw", id]), 125);
    let withdrawn = parse(checked(remote("exec").args(["withdraw", id]), 0));
    assert_eq!(withdrawn["rule"]["status"], "withdrawn");
    assert_eq!(withdrawn["rule"]["proposal"], proposal);
    let replacement = parse(checked(
        remote("exec").args(["propose-rule", "--no-wait", RULE]),
        0,
    ))["proposal"]
        .clone();
    assert_ne!(replacement["id"], proposal["id"]);
    checked(
        remote("exec").args(["withdraw", replacement["id"].as_str().unwrap()]),
        0,
    );
    let audit = ssh
        .env
        .request("admin", json!({"method":"actions","limit":100}));
    assert!(
        audit["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "rule_withdrawn" && a["detail"]["proposal"] == proposal)
    );
}
