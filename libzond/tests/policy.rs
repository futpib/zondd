use libzond::{
    Command, Envelope, Request,
    config::{Config, Decision, OutputFilter},
    wire,
};
use tokio::io::{AsyncWriteExt, BufReader};

const POLICY: &str = r#"
runtime_dir = "/run/zondd"
[principals.test]
cwd = "/tmp"
allow_exec = true
default = "ask"
operations = ["service"]
[[principals.test.rules]]
program = "/usr/bin/printf"
args = ["%s", "hello"]
decision = "allow"
[[principals.test.rules]]
program = "/bin/sh"
decision = "deny"
[operations.service]
program = "/usr/bin/systemctl"
fixed_args = ["is-active", "--"]
arguments = [{ name = "service", choices = ["example.service"] }]
decision = "allow"
"#;

#[test]
fn shipped_example_policy_is_valid() {
    Config::parse(include_str!("../../config.example.toml")).unwrap();
}

#[test]
fn defaults_require_review_and_explicit_policies_keep_their_boundaries() {
    for text in ["".to_owned(), libzond::config::default_policy()] {
        let c = Config::parse(&text).unwrap();
        assert!(c.approvals.enabled);
        let p = &c.principals["default"];
        assert_eq!(p.output_filter, OutputFilter::Secrets);
        assert!(p.allow_exec);
        assert_eq!(
            p.decision(&Command {
                program: "/bin/sh".into(),
                args: vec![]
            }),
            Decision::Ask
        );
        assert!(c.operations.is_empty());
    }
    let c = Config::parse("[principals.closed]\ncwd = \"/\"").unwrap();
    assert!(c.approvals.enabled);
    assert!(!c.principals.contains_key("default"));
    assert!(!c.principals["closed"].allow_exec);
    assert_eq!(c.principals["closed"].default, Decision::Deny);
    assert!(Config::parse("[principals]").unwrap().principals.is_empty());
}

#[test]
fn output_filter_defaults_are_strict_and_operations_can_only_tighten_them() {
    let config = Config::parse(POLICY).unwrap();
    let principal = &config.principals["test"];
    assert_eq!(config.output_filter(principal, None), OutputFilter::Secrets);
    assert_eq!(
        config.operations_for(principal)[0].output_filter,
        OutputFilter::Secrets
    );
    for (principal_filter, operation_filter, expected) in [
        ("secrets", "none", OutputFilter::Secrets),
        ("none", "secrets", OutputFilter::Secrets),
        ("none", "none", OutputFilter::None),
    ] {
        let policy = POLICY
            .replace(
                "[principals.test]",
                &format!("[principals.test]\noutput_filter = {principal_filter:?}"),
            )
            .replace(
                "[operations.service]",
                &format!("[operations.service]\noutput_filter = {operation_filter:?}"),
            );
        let config = Config::parse(&policy).unwrap();
        let principal = &config.principals["test"];
        assert_eq!(config.output_filter(principal, Some("service")), expected);
        // In particular, serializing an explicit opt-out must not lose it and
        // silently turn filtering back on when a client deserializes permissions.
        let roundtrip: libzond::config::Principal =
            serde_json::from_value(serde_json::to_value(principal).unwrap()).unwrap();
        assert_eq!(roundtrip.output_filter, principal.output_filter);
    }
    assert!(
        Config::parse(&POLICY.replace(
            "[principals.test]",
            "[principals.test]\noutput_filter = \"off\""
        ))
        .is_err()
    );
}

#[test]
fn exact_argv_and_explicit_shell_denial() {
    let c = Config::parse(POLICY).unwrap();
    let p = &c.principals["test"];
    let cmd = |program: &str, args: &[&str]| Command {
        program: program.into(),
        args: args.iter().map(|s| s.to_string()).collect(),
    };
    assert_eq!(
        p.decision(&cmd("/usr/bin/printf", &["%s", "hello"])),
        Decision::Allow
    );
    assert_eq!(
        p.decision(&cmd("/usr/bin/printf", &["%s", "hello; id"])),
        Decision::Ask
    );
    assert_eq!(
        p.decision(&cmd("/usr/bin/printf", &["%s", "hello", "extra"])),
        Decision::Ask
    );
    assert_eq!(
        p.decision(&cmd("/bin/sh", &["-c", "echo hello"])),
        Decision::Deny
    );
    assert_eq!(p.decision(&cmd("/bin/sh", &[])), Decision::Deny);
}

#[test]
fn directory_rules_require_an_exact_opt_in_for_nondefault_directories() {
    let policy = format!(
        "{POLICY}\n[[principals.test.rules]]\nprogram = \"/usr/bin/pwd\"\ncwd = \"/var/tmp/project\"\ndecision = \"allow\"\n"
    );
    let config = Config::parse(&policy).unwrap();
    let principal = &config.principals["test"];
    let command = Command {
        program: "/usr/bin/pwd".into(),
        args: vec![],
    };
    assert_eq!(
        principal.decision_in(&command, "/tmp".as_ref()),
        Decision::Ask
    );
    assert_eq!(
        principal.decision_in(&command, "/var/tmp/project".as_ref()),
        Decision::Allow
    );
    assert_eq!(
        principal.decision_in(&command, "/var/tmp/other".as_ref()),
        Decision::Deny
    );
    assert_eq!(
        principal.decision_in(
            &Command {
                program: "/usr/bin/id".into(),
                args: vec!["-u".into()],
            },
            "/var/tmp/project".as_ref()
        ),
        Decision::Deny
    );
    for cwd in [
        "relative",
        "/var/tmp/../etc",
        "/var/tmp/./project",
        "/tmp\0else",
    ] {
        assert!(
            Config::parse(&policy.replace("/var/tmp/project", cwd)).is_err(),
            "{cwd:?}"
        );
    }
}

#[test]
fn operation_arguments_are_closed_and_positional() {
    let c = Config::parse(POLICY).unwrap();
    let p = &c.principals["test"];
    let (cmd, decision) = c
        .operation(p, "service", &["example.service".into()])
        .unwrap();
    assert_eq!(cmd.args, ["is-active", "--", "example.service"]);
    assert_eq!(decision, Decision::Allow);
    assert!(c.operation(p, "service", &["--system".into()]).is_err());
    assert!(c.operation(p, "service", &[]).is_err());
    assert!(c.operation(p, "other", &[]).is_err());
}

#[test]
fn invalid_trust_boundaries_and_unknown_fields_are_rejected() {
    for (from, to) in [
        ("[principals.test]", "[principals.test]\nbridge_uid = 1001"),
        ("[principals.test]", "[principals.test]\nrun_uid = 1002"),
        ("[principals.test]", "[principals.test]\nrun_gid = 1002"),
        ("[principals.test]", "admin_uid = 1000\n[principals.test]"),
        ("principals.test", "principals.admin"),
        ("allow_exec = true", "allow_exce = true"),
    ] {
        assert!(Config::parse(&POLICY.replace(from, to)).is_err(), "{to}");
    }
    let spoof = r#"{"version":1,"id":1,"body":{"method":"run","principal":"admin","command":{"program":"/bin/true"}}}"#;
    assert!(serde_json::from_str::<Envelope<Request>>(spoof).is_err());
}

#[test]
fn sudo_password_requires_an_approved_named_operation() {
    let (prefix, operation) = POLICY.split_once("[operations.service]").unwrap();
    let enabled = format!(
        "{prefix}[operations.service]{}",
        operation.replace(
            "decision = \"allow\"",
            "decision = \"ask\"\nsudo_password = true"
        )
    );
    assert!(Config::parse(&enabled).is_ok());
    assert!(
        Config::parse(&POLICY.replace(
            "[operations.service]",
            "[operations.service]\nsudo_password = true"
        ))
        .is_err()
    );
    assert!(Config::parse(&format!("{enabled}\n[approvals]\nenabled = false\n")).is_err());
}

#[tokio::test]
async fn framing_handles_split_utf8_and_multiple_frames() {
    let (mut tx, rx) = tokio::io::duplex(1);
    let writer = tokio::spawn(async move {
        for byte in "\"λ🦀\"\n42\n".as_bytes() {
            tx.write_all(&[*byte]).await.unwrap();
        }
    });
    let mut read = BufReader::with_capacity(1, rx);
    assert_eq!(
        wire::read::<String>(&mut read, 32).await.unwrap().unwrap(),
        "λ🦀"
    );
    assert_eq!(wire::read::<u32>(&mut read, 32).await.unwrap(), Some(42));
    assert_eq!(wire::read::<u32>(&mut read, 32).await.unwrap(), None);
    writer.await.unwrap();
}

#[tokio::test]
async fn framing_rejects_overflow_and_truncated_json() {
    for (input, limit) in [(b"12345\n".as_slice(), 4), (b"12345".as_slice(), 64)] {
        assert!(
            wire::read::<u32>(&mut BufReader::new(input), limit)
                .await
                .is_err()
        );
    }
}

#[test]
fn history_retention_defaults_to_thirty_days_and_requires_a_finite_period() {
    assert_eq!(
        libzond::config::Config::parse("").unwrap().retention.days,
        30
    );
    assert_eq!(
        libzond::config::Config::parse("[retention]\ndays = 7")
            .unwrap()
            .retention
            .days,
        7
    );
    for days in [0, 36501] {
        assert!(libzond::config::Config::parse(&format!("[retention]\ndays = {days}")).is_err());
    }
}
