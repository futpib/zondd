use libzondtest::{
    Process, TestEnv, command, decoded,
    nix::{libc::O_NONBLOCK, sys::stat::Mode, unistd::mkfifo},
    serde_json::{Value, json},
    wait_for,
};
use std::{
    fs,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    process::{Command, Output, Stdio},
    time::Duration,
};

const CANARY: &str = "fakecanarycredentialvalueonlyfortesting";

fn checked(command: &mut Command, code: i32) -> Output {
    // These commands emit at most the fixture's 1 KiB limit. Allow the scanner's
    // cold compilation and 60-second deadline to finish before the test deadline.
    let mut process = Process::spawn(command.stdout(Stdio::piped()).stderr(Stdio::piped()));
    let status = process.wait(Duration::from_secs(90));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    process
        .child
        .stdout
        .as_mut()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    process
        .child
        .stderr
        .as_mut()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    assert_eq!(
        status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&stderr)
    );
    Output {
        status,
        stdout,
        stderr,
    }
}

fn reload(env: &TestEnv, policy: &str) {
    fs::write(&env.config, policy).unwrap();
    assert_eq!(
        env.request("admin", json!({"method":"reload"}))["type"],
        "reloaded"
    );
}

fn strict_policy(env: &TestEnv) -> String {
    // Test omission, including migration of existing policies, rather than an
    // explicitly selected filter. Legacy transport fixtures opt out separately.
    env.policy
        .replace("output_filter = \"none\"\n", "")
        .replace("default = \"ask\"", "default = \"allow\"")
}

fn payload(env: &TestEnv, stdout: &[u8], stderr: &[u8]) -> [String; 2] {
    let paths = [
        env.dir.path().join("stdout.txt"),
        env.dir.path().join("stderr.txt"),
    ];
    fs::write(&paths[0], stdout).unwrap();
    fs::write(&paths[1], stderr).unwrap();
    paths.map(|p| p.to_str().unwrap().to_owned())
}

fn job(env: &TestEnv, id: &str) -> Value {
    env.request("exec", json!({"method":"job","request_id":id}))["request"].clone()
}

fn assert_not_persisted(env: &TestEnv, needle: &[u8]) {
    let mut files = vec![env.dir.path().join("daemon.log")];
    files.extend(
        fs::read_dir(env.config.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path()),
    );
    for file in files {
        let bytes = fs::read(&file).unwrap();
        assert!(
            !bytes.windows(needle.len()).any(|part| part == needle),
            "canary persisted in {}",
            file.display()
        );
    }
}

fn gate(env: &TestEnv) -> PathBuf {
    let path = env.dir.path().join("output-gate");
    mkfifo(&path, Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
    path
}

fn release(path: &PathBuf) {
    let mut writer = None;
    wait_for(|| {
        writer = fs::OpenOptions::new()
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open(path)
            .ok();
        writer.is_some()
    });
    drop(writer);
}

fn output_rows(env: &TestEnv, id: &str) -> i64 {
    rusqlite::Connection::open(env.config.with_extension("history.sqlite3"))
        .unwrap()
        .query_row(
            "SELECT count(*) FROM job_output WHERE request_id=?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn default_filter_reaches_cli_history_follow_and_exit_status() {
    let env = TestEnv::new();
    reload(
        &env,
        &strict_policy(&env).replace("command_timeout_secs = 2", "command_timeout_secs = 30"),
    );
    let [out, err] = payload(
        &env,
        format!("hello λ\npassword={CANARY}\n").as_bytes(),
        b"Cookie: sid=short; other=tiny\n",
    );
    let result = checked(
        env.cli().args([
            "--quiet",
            "--principal",
            "exec",
            "exec",
            env.probe.to_str().unwrap(),
            "output_files",
            &out,
            &err,
            "-",
            "7",
        ]),
        7,
    );
    assert_eq!(result.stdout, b"hello \xce\xbb\n[REDACTED_SECRET]\n");
    assert_eq!(result.stderr, b"Cookie: [REDACTED_SECRET]\n");
    let history = env.request("admin", json!({"method":"history"}));
    let id = history["requests"][0]["request_id"].as_str().unwrap();
    let record = job(&env, id);
    assert_eq!(record["result"]["code"], 7);
    assert_eq!(decoded(&record["result"], "stdout"), result.stdout);
    assert_eq!(decoded(&record["result"], "stderr"), result.stderr);
    let mut follow = env.session("exec", json!({"method":"follow","request_id":id}));
    assert_eq!(decoded(&follow.event(), "data"), result.stdout);
    assert_eq!(decoded(&follow.event(), "data"), result.stderr);
    assert_eq!(follow.event()["request"]["status"], "completed");
    let detail = env.request("admin", json!({"method":"request_detail","request_id":id}));
    assert!(
        detail["actions"].as_array().unwrap().iter().any(
            |a| a["action"] == "execution_started" && a["detail"]["output_filter"] == "secrets"
        )
    );
    assert_not_persisted(&env, CANARY.as_bytes());
    use base64::{Engine, engine::general_purpose::STANDARD};
    // Also catch an accidentally retained original completed-event payload.
    assert_not_persisted(&env, STANDARD.encode(fs::read(out).unwrap()).as_bytes());
}

#[test]
fn split_background_output_is_withheld_until_complete_and_reload_cannot_weaken_it() {
    let env = TestEnv::new();
    reload(&env, &strict_policy(&env));
    let [out, err] = payload(
        &env,
        format!("password={CANARY}\n").as_bytes(),
        b"status: ready\n",
    );
    let gate = gate(&env);
    let submitted = env.request(
        "exec",
        command(
            env.probe.to_str().unwrap(),
            &["output_files", &out, &err, gate.to_str().unwrap(), "0"],
        ),
    );
    assert_eq!(submitted["type"], "submitted", "{submitted}");
    let id = submitted["request_id"].as_str().unwrap();
    assert!(PathBuf::from(format!("{}.ready", gate.display())).exists());
    assert_eq!(job(&env, id)["status"], "running");
    assert_eq!(output_rows(&env, id), 0);
    assert_not_persisted(&env, &CANARY.as_bytes()[..10]);
    reload(&env, &env.policy);
    release(&gate);
    let followed = checked(env.cli().args(["--principal", "exec", "follow", id]), 0);
    assert_eq!(followed.stdout, b"[REDACTED_SECRET]\n");
    assert!(String::from_utf8_lossy(&followed.stderr).contains("status: ready\n"));
    assert_eq!(job(&env, id)["status"], "completed");
    assert_not_persisted(&env, CANARY.as_bytes());
}

#[test]
fn unsupported_and_oversized_output_fail_without_releasing_a_prefix() {
    let env = TestEnv::new();
    reload(&env, &strict_policy(&env));
    for stderr in [
        vec![0xff],
        vec![0],
        b"\x1b[31mcolor".to_vec(),
        vec![b'x'; 1024],
    ] {
        let [out, err] = payload(&env, format!("password={CANARY}\n").as_bytes(), &stderr);
        let result = env.request(
            "exec",
            command(
                env.probe.to_str().unwrap(),
                &["output_files", &out, &err, "-", "0"],
            ),
        );
        assert_eq!(result["type"], "error", "{result}");
        assert!(
            result["message"]
                .as_str()
                .unwrap()
                .starts_with("command output withheld:")
        );
        let history = env.request("admin", json!({"method":"history"}));
        let id = history["requests"][0]["request_id"].as_str().unwrap();
        assert_eq!(output_rows(&env, id), 0);
        assert_eq!(job(&env, id)["status"], "failed");
        assert_not_persisted(&env, CANARY.as_bytes());
    }
}

#[test]
fn background_output_keeps_the_hard_limit_and_cancellation_discards_buffers() {
    for cancel in [false, true] {
        let env = TestEnv::new();
        reload(&env, &strict_policy(&env));
        let text = format!("password={CANARY}\n{}", "x".repeat(1450));
        let [out, err] = payload(&env, text.as_bytes(), b"");
        let gate = gate(&env);
        let submitted = env.request(
            "exec",
            command(
                env.probe.to_str().unwrap(),
                &["output_files", &out, &err, gate.to_str().unwrap(), "0"],
            ),
        );
        assert_eq!(submitted["type"], "submitted", "{submitted}");
        let id = submitted["request_id"].as_str().unwrap();
        assert_eq!(output_rows(&env, id), 0);
        if cancel {
            let pid = fs::read_to_string(format!("{}.ready", gate.display())).unwrap();
            assert_eq!(
                env.request("exec", json!({"method":"cancel","request_id":id}))["type"],
                "cancelled"
            );
            wait_for(|| !PathBuf::from(format!("/proc/{pid}")).exists());
            assert_eq!(job(&env, id)["status"], "cancelled");
        } else {
            release(&gate);
            wait_for(|| job(&env, id)["status"] == "failed");
            assert!(
                job(&env, id)["reason"]
                    .as_str()
                    .unwrap()
                    .contains("output limit exceeded")
            );
        }
        assert_eq!(output_rows(&env, id), 0);
        assert_not_persisted(&env, CANARY.as_bytes());
    }
}

#[test]
fn named_operations_can_tighten_principal_opt_out_and_typed_rules_inherit_default() {
    let env = TestEnv::new();
    let [out, _err] = payload(&env, format!("password={CANARY}\n").as_bytes(), b"");
    let policy = env.policy.replace(
        "operations = [\"greet\"]",
        "operations = [\"greet\", \"filtered\"]",
    ) + &format!(
        "\n[operations.filtered]\nprogram = \"/usr/bin/cat\"\nfixed_args = [{out:?}]\ndecision = \"allow\"\noutput_filter = \"secrets\"\n"
    );
    reload(&env, &policy);
    let input = json!({"method":"invoke","operation":"filtered","args":[]});
    let check = env.request("ops", json!({"method":"check","input":input}));
    assert_eq!(check["check"]["output_filter"], "secrets");
    let operations = env.request("ops", json!({"method":"list_operations"}));
    assert!(
        operations["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["name"] == "filtered" && op["output_filter"] == "secrets")
    );
    let result = checked(
        env.cli().args(["--principal", "ops", "invoke", "filtered"]),
        0,
    );
    assert_eq!(result.stdout, b"[REDACTED_SECRET]\n");

    reload(&env, &strict_policy(&env));
    let proposal = env.request(
        "exec",
        json!({"method":"propose_rule","source":format!("rule filtered() {{ run cat {out:?} }}")}),
    )["proposal"]
        .clone();
    assert_eq!(env.request("admin", json!({"method":"resolve_rule","proposal_id":proposal["id"],"digest":proposal["digest"],"approve":true}))["type"], "rule_resolved");
    let result = env.request(
        "exec",
        json!({"method":"invoke","operation":"filtered","args":[]}),
    );
    assert_eq!(decoded(&result, "stdout"), b"[REDACTED_SECRET]\n");
    assert_not_persisted(&env, CANARY.as_bytes());
}
