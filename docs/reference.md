# zond reference

[Project overview](../readme.md) · [Android controller](../android-app/README.md)

- [Configure the receiver](#configure-the-receiver)
- [Send operations](#send-operations)
- [Output filtering](#output-filtering)
- [Apply policy changes](#apply-policy-changes)
- [Inspect caller permissions](#inspect-caller-permissions)
- [Propose reusable typed rules](#propose-reusable-typed-rules)
- [Policy and approval](#policy-and-approval)
- [Application credentials](#application-credentials)
- [Request history and action log](#request-history-and-action-log)
- [Android management](#android-management)
- [Security scope](#security-scope)
- [Workspace](#workspace)
- [Build and test](#build-and-test)
- [Continuous integration and releases](#continuous-integration-and-releases)
- [Command protocol negotiation](#command-protocol-negotiation)
- [License](#license)

## Configure the receiver

On Arch Linux, install the [`zondd-git`](https://aur.archlinux.org/packages/zondd-git)
package from the AUR:

```sh
yay -S zondd-git
```

The package installs `zondd` and `zondctl` in `/usr/bin`, the systemd user
service in `/usr/lib/systemd/user`, and the example policy in
`/usr/share/doc/zondd`. Both `zondd --version` and `zondctl --version` include
the build's Git commit, for example `zondd 0.1.0 (f27728341271)`. Cargo refreshes
the embedded revision when HEAD changes. Builds from source archives without
Git metadata show `unknown commit`; packagers can set `ZONDD_GIT_COMMIT` to the
full commit hash when building an archive.

To check the configuration and start the user service:

```sh
zondd check
systemctl --user daemon-reload
systemctl --user enable --now zondd.service
```

The package service uses `/usr/bin/zondd serve`. If migrating from a Cargo
installation, remove your old `~/.config/systemd/user/zondd.service` copy so
it no longer overrides the packaged unit, then reload the user manager and
restart the service. Keep any intentional local customizations as drop-ins.

For a Cargo installation, install the binaries and
[zondd.service](../zondd.service) as a **user service**:

```sh
cargo install --locked --path zondd
cargo install --locked --path zondctl
mkdir -p ~/.config/systemd/user
cp zondd.service ~/.config/systemd/user/zondd.service
zondd check
systemctl --user daemon-reload
systemctl --user enable --now zondd.service
```

No policy file is required. Without one, the built-in `default` principal
accepts command requests with **nothing automatically allowed**: every valid
command waits for one-time approval, expires after five minutes, and runs in
the user's home directory only after approval. No named operations are enabled.
The daemon creates its private history storage, but does not create a policy file.

Approvals are enabled by default. Setting `[approvals] enabled = false` makes
`ask` requests reject immediately; explicit `allow` rules still run and explicit
`deny` rules remain hard denials. It never enables unrestricted SSH access.

A policy file is optional customization. The Android policy editor shows editable
built-in settings when the file is missing; saving creates the file. An omitted
`principals` section uses the built-in principal. Explicit principal tables replace
it, and `[principals]` with no entries disables every caller. Existing explicit
principals retain their default-deny behavior unless `default = "ask"` is set.
Malformed, unreadable, or untrusted files cause errors instead of falling back.
For a richer example, see [config.example.toml](../config.example.toml).

The unit runs `%h/.cargo/bin/zondd serve`, installs into `default.target`, and
uses a private runtime directory. To run in the foreground, use `zondd serve`.
Config defaults to `$XDG_CONFIG_HOME/zondd/config.toml` (normally
`~/.config/zondd/config.toml`); sockets default to `$XDG_RUNTIME_DIR/zondd`.
When an SSH session lacks `XDG_RUNTIME_DIR`, the bridge uses `/run/user/<uid>/zondd`
if available, otherwise a private `zondd-<uid>` directory in the temporary
directory. The daemon and CLI use the same resolution. `--config`,
`--runtime-dir`, and the config's optional `runtime_dir` support explicit paths.

Daemon, execution, and approval all use the same Unix account. There are no
`admin_uid`, `bridge_uid`, `run_uid`, or `run_gid` settings; remove these fields
from older configurations. Commands inherit the daemon's UID, GID, and groups.
Config and its ancestors must be owned by that user or root and protected from
other users' writes. The runtime directory belongs to the daemon user (0700),
and sockets are owner-only (0600); trusted paths reject symlinks.

Enroll a caller public key on the receiver, as the daemon's Unix user:

```sh
zondctl authorize-key /path/to/caller.pub
# Or paste the complete public key as a single quoted argument, without a file:
zondctl authorize-key 'ssh-ed25519 AAAA... caller@example'
# To select a principal already defined in a custom policy:
zondctl authorize-key /path/to/caller.pub --principal automation
```

The helper validates the key with `ssh-keygen`, prints a unified diff of
`~/.ssh/authorized_keys`, and asks **Apply this authorized_keys change? [y/N]**.
It requires an interactive terminal; through SSH, use a normal login with `ssh -t`.
Declining leaves the target untouched. Acceptance atomically installs a restricted
forced-command entry; sshd needs no restart. Ordinary entries for the same key
are converted, including duplicates. Unrelated keys and comments are preserved.
A key already carrying different SSH options is refused so existing restrictions
are not silently lost. Concurrent changes during review abort the write.

Options include `--authorized-keys PATH`, `--config PATH`, and `--zondd /absolute/path`.
The binary defaults to `zondd` beside the running `zondctl`; the runtime directory
comes from the selected policy/environment. Only authorized_keys is changed;
the selected principal must already exist, or be the built-in `default`.
Enrollment is logged when the daemon is reachable. Keep a separate ordinary SSH
key for management.

For manual installation with the default principal and runtime directory, the
equivalent entry is:

```text
restrict,command="/usr/bin/zondd bridge" ssh-ed25519 AAAA... caller-key
```

Use the installed absolute path to `zondd` on the receiver.
For a custom principal, add `--principal NAME`; for a custom runtime directory,
add `--runtime-dir /absolute/path` to the fixed command. The helper includes
these arguments when needed and quotes paths containing shell metacharacters.
`restrict` disables forwarding, PTYs, agent/X11 forwarding and user
SSH rc execution for that key. The bridge rejects nonempty
`SSH_ORIGINAL_COMMAND`; the caller opens a session without a shell command and
writes protocol frames. Other keys can retain their normal SSH access.

To remove one caller or every zondd bridge entry from the selected
`authorized_keys` file:

```sh
zondctl revoke-key /path/to/caller.pub
zondctl revoke-key 'ssh-ed25519 AAAA... caller@example'
zondctl revoke-key --all
# For a nondefault key file, add --authorized-keys /path/to/authorized_keys.
```

Revocation shows a diff and requires terminal confirmation. It removes only
recognized zondd bridge entries, leaving ordinary SSH keys and other forced
commands untouched. Concurrent file edits abort the change. Revocation affects
new SSH connections; it does not disconnect a session already authenticated.
The daemon records the change when reachable.

The forced command binds the key to a principal socket; the daemon also checks
the local peer UID. The remote protocol cannot select another principal or
invoke approval methods. Local code running as the daemon user has that user's
full authority, including approval. This also applies to programs authorized
to run as that user. Use separate Unix accounts and separate user daemons when
OS-level isolation between users is needed.

## Send operations

Save a connection on the caller machine after enrolling its public key. Use the
receiver's Unix username, address and the matching private key:

```sh
zondctl --host alice@server --identity ~/.ssh/caller connections add work-vm
# For Iroh, supply --iroh and use the endpoint ID as the address:
zondctl --iroh --host alice@<64-hex-endpoint-id> \
  --identity ~/.ssh/caller connections add iroh-vm

zondctl connections
zondctl --host work-vm context
zondctl --host work-vm permissions
zondctl --host work-vm exec /usr/bin/uptime
```

`connections add` prints ready-to-run commands. Each named connection is an
ordinary OpenSSH config in `$XDG_CONFIG_HOME/zondctl/connections/NAME.conf`
(normally `~/.config/zondctl/connections/NAME.conf`). It remembers the receiver,
username, key path, port and Iroh transport; it never copies a private key.
Explicit `--port` and `--identity` still work. An explicit `--ssh-config`
selects that file instead of the saved connection. Remove a local connection
with `zondctl connections remove NAME`; use `revoke-key` on the receiver to
revoke access.

`context` resolves SSH settings without connecting and shows the receiver,
transport, candidate identities and role. `permissions` verifies the
authenticated principal and its policy on the receiver. With no `--host`,
zondctl selects a **local** Unix socket: the admin socket by default, or a caller
socket with `--principal`. It never automatically selects a saved receiver.

You can also supply the connection settings on every command:

```sh
zondctl --host alice@server --identity ~/.ssh/caller exec /usr/bin/uptime
# With the built-in policy this waits for approval; review with zondctl review.
zondctl --host alice@server --identity ~/.ssh/monitor operations
zondctl --host alice@server --identity ~/.ssh/monitor invoke service-status slopd.service
```

`--port` and `--ssh-config` select an alternate sshd port or SSH configuration.
Normal host-key verification applies. The client disables PTYs, forwarding,
connection sharing and configured remote commands for its own session.

For an existing Iroh SSH server forwarding to sshd:

```sh
zondctl --iroh --host alice@<64-hex-endpoint-id> \
  --identity ~/.ssh/monitor invoke service-status slopd.service
```

This runs OpenSSH with `ProxyCommand=iroh-ssh proxy %h`. For a custom Iroh proxy
configuration, put it in your SSH config and use `--host` without `--iroh`.

Local callers select the same policy principal without SSH:

```sh
zondctl --principal automation exec /usr/bin/uptime
zondctl --principal monitor invoke service-status slopd.service
# An explicit --socket /path/to/PRINCIPAL.sock also works.
```

`exec` and `invoke` return the command result when it finishes within
`command_timeout_secs`. If execution runs past that deadline, the command keeps
running under the daemon and the CLI automatically follows its retained and live
output until completion. Both `exec` and `invoke` exit with the command's result,
including in `--json` mode. There is no need to restart the command.

Human-readable lifecycle notices go to stderr: the selected receiver, a pending
request's principal and approval expiry, an exact command to inspect it, and the
final exit code or signal. Command stdout remains suitable for pipes. Use
`--quiet` before the subcommand to suppress notices while retaining command
stderr and errors, or `--json` for protocol events without human-readable notices.

Inspection and management commands print human-readable results by default,
including when stdout is redirected or piped. `rules` shows numbered entries
with state, expiry, IDs and native rule definitions; `permissions` gives a compact
policy and rule summary. Both show active rules and pending proposals by default;
use `rules --all` or `permissions --all` to include inactive rules. This filter
also applies with `--json`. Queue, history, request, check and audit results use
labelled fields. Interactive review details use the same readable format.
Pass `--json` before the subcommand for structured output in scripts; the JSON
event schemas are unchanged. `exec`, `invoke` and `follow` still pass through
the executed program's stdout and stderr. `control` also defaults to readable
results; callers of its JSON-over-stdio protocol must pass `--json` explicitly.

`request REQUEST_ID` shows your principal's request and its action history;
`job REQUEST_ID` shows its current or final state. On older receivers that
require admin access for `request`, the CLI suggests the equivalent `job` command.
Commands marked **admin only** in `--help`, such as `pending`, `status`, `history`
and `approve`, require the receiver's local admin socket or the Zond controller.
The restricted caller key cannot perform administrative actions.

Use `--detach` before the program or operation name to return the job ID when
the command moves to the background. It still waits for approval and the daemon's
execution deadline; commands finishing before that deadline return their result
normally. A detached submission exits with zero to acknowledge the job, not its
eventual result. Use the same caller key or principal to inspect, follow, or
cancel it afterward.

```sh
zondctl --host alice@server --identity ~/.ssh/caller exec /usr/bin/long-command --flag
zondctl --host alice@server --identity ~/.ssh/caller exec --cwd /var/tmp /usr/bin/pwd
zondctl --host alice@server --identity ~/.ssh/caller exec --detach /usr/bin/long-command --flag
zondctl --host alice@server --identity ~/.ssh/caller invoke --detach system-upgrade
zondctl --host alice@server --identity ~/.ssh/caller follow REQUEST_ID
zondctl --host alice@server --identity ~/.ssh/caller job REQUEST_ID
zondctl --host alice@server --identity ~/.ssh/caller cancel REQUEST_ID
# Named operations use invoke OPERATION [ARGS...] the same way.
```

Ordinary `exec` and `invoke` stream released stdout and stderr immediately,
before the background deadline. The CLI prints each chunk once and resumes
automatic following after its last received sequence if the job backgrounds.
`--detach` suppresses these intermediate chunks while waiting for the job ID.

`follow` sends retained output first, then newly released stdout and stderr, and exits
with the job's result. It may be disconnected and restarted; `--after SEQUENCE`
resumes after an output chunk sequence from `--json` mode. Automatic following
also emits the `submitted`, output and final job events in JSON mode. Once
following, Ctrl-C exits the CLI with status 130 and leaves the job running;
use `cancel` to stop it. A gap event warns
when earlier output has been discarded. `cancel` kills the job's process group.
Once a command moves to the background, it has no wall-time timeout. With the
default secret filtering, output streams after incremental redaction and
`max_output_bytes` remains a hard combined stdout/stderr limit. With filtering
explicitly disabled, this limit becomes a per-job
retention cap after backgrounding. Before that point, disconnect cancels the
command and exceeding the output limit kills it.
`max_running` still limits concurrent processes. Backgrounded output and status
survive caller disconnects, but stopping the daemon interrupts running jobs.
Commands still have null stdin and no PTY, so programs that need interactive
input cannot run this way.

## Output filtering

Every principal defaults to `output_filter = "secrets"`, including existing
policies that omit the field and the built-in policy. This is the strictest
mode: pinned `secrets_scanner` patterns plus conservative credential-field,
authorization/cookie, URL userinfo, private-key, hex/UUID and opaque-token
patterns. Filtering uses a stateful matcher across pipe reads; there is no
whole-command buffering mode. Only redacted output reaches callers, `follow`,
history and SQLite, while the command is still running.

The matcher retains unfinished candidates until they cannot form a future
match, and replaces recognized spans with `[REDACTED_SECRET]`. It covers whole
matches (including credential labels), all overlapping matches, and whole UTF-8
characters. To favor false positives over leaks, it ignores entropy thresholds,
allowlists, keyword prefilters, regex boundary assertions and greedy/lazy match
preferences. Inline `gitleaks:allow` markers cannot suppress filtering. Rules
with large Unicode classes retain their ASCII ranges and conservatively accept
all non-ASCII characters to bound matcher memory. Large token-length bounds
are widened too, so very long tokens cannot multiply matching work. Rules are
bundled with the receiver and do not use cache or environment overrides.
Expect false positives, including hashes, identifiers and some URLs. Unbounded
multiline patterns can delay or redact the remainder of a stream; there is no
fixed overlap or latency guarantee for ambiguous text.

Filtering applies to raw commands, named operations and reusable typed rules.
Stdout and stderr have independent matching and UTF-8 state. Cancellation or
execution failure discards unresolved bytes; already released filtered output
remains in history. Nonzero exit status still returns filtered output and the
original status. Running jobs retain their admission-time filter even across
policy reloads; the `execution_started` action records the effective mode.

The combined raw and redacted output must each fit `[limits] max_output_bytes`
(default 1 MiB), even for background jobs. Crossing the raw limit terminates the
command. Invalid UTF-8 (including an unfinished character at EOF), control
characters other than tab/CR/LF, matcher errors, scan timeouts and oversized
redacted output stop the stream and withhold the failing chunk and unresolved
bytes. Earlier filtered output cannot be retracted. Binary screenshots and
terminal escape sequences are rejected.

To deliberately allow unfiltered streaming bytes, set `output_filter = "none"`
on the receiving principal. A named operation may set `output_filter = "secrets"`
to tighten such a principal. An operation's omitted or `"none"` setting inherits
the principal's minimum; it cannot weaken a `"secrets"` principal. There is no
caller flag to bypass filtering. `permissions`, `check` and `operations`
expose the policy or effective mode. Command protocol 4 requires foreground
streaming support; upgrade `zondctl` and `zondd` together. Older clients receive
an explicit protocol upgrade error.

This is a heuristic output filter, not a confidentiality guarantee or browser
sandbox. It cannot recognize every unlabelled password or arbitrary encoding,
and does not reconstruct secrets split between streams or requests. It does
not inspect images/OCR, downloads, files written by commands, browser network
requests, or application-adapter traffic. Exact argv, rule definitions and
application prompts remain audit data: do not put secrets there. Existing
history and backups are not rewritten. For a browser operation, keep browser-side
masking of password fields, cookies and storage, and restrict what the browser
can access as well.

## Apply policy changes

After editing the config, run `zondctl reload` as the daemon user. It waits for
validation and reports the applied revision or an error. The Android app's
**Save & apply** does the same over ordinary SSH or SSH through Iroh.
`systemctl --user reload zondd` sends SIGHUP; check the journal for its result.

Reload reads the original startup config path, validates it, and prepares any
new principal sockets before atomically replacing the active policy. Invalid
configurations, untrusted files, and socket conflicts leave the active policy
and approval queue intact. Rules, operations, principals, approval settings,
and limits take effect without restarting. Changing `runtime_dir` requires a
restart. `zondctl status` includes the active config's SHA-256 revision.

Commands already admitted keep running with their original policy and limits.
Reload re-evaluates waiting requests without disconnecting their callers:

- Requests that still need approval keep their approval ID and original expiry.
- Newly allowed requests execute using the new policy and limits, waiting for
  capacity if necessary. Their original expiry still applies.
- Newly denied requests, removed principals/operations, and requests needing
  disabled approvals are rejected with the specific reason.
- A changed executable, argv, or working directory requires fresh review, even
  if the new rule allows it. The caller receives another `pending` event with a
  new approval ID and the same request ID/deadline. Old approvals cannot apply.

Reload, review decisions, and execution admission share the same lock. A denial
can supersede an approval that is still waiting for capacity. Lower limits do
not kill admitted commands. Removing a principal closes its listening socket
while existing callers receive their outcomes. Reload requires admin authority.

## Inspect caller permissions

Use the same caller key or local principal that will submit the operation:

```sh
zondctl --host alice@server --identity ~/.ssh/caller permissions
zondctl --host alice@server --identity ~/.ssh/caller check exec /usr/bin/uptime
zondctl --host alice@server --identity ~/.ssh/caller check exec --cwd /var/tmp /usr/bin/pwd
zondctl --principal monitor check invoke service-status slopd.service
zondctl --principal default --json check exec /usr/bin/id -u
```

These commands also work with `--iroh`. `permissions` returns only the
authenticated principal's policy: its working directory, `allow_exec`, default
decision, ordered command rules, and assigned named operations with executable,
fixed arguments, argument choices, and decisions. It also includes the active
policy revision, approval settings, and execution limits. Other principals and
unassigned operations are not exposed. Rules are first-match-wins; `args: null`
matches any arguments, while `args: []` matches no arguments. If `allow_exec` is
false, raw commands are denied regardless of rules. Operation decisions are
independent of raw-command rules.

`check exec` and `check invoke` use the execution policy evaluator, without
executing, creating request history, or adding an approval request. The daemon
still audits the query. The response includes `decision` (`allow`, `ask`, or
`deny`), `policy_decision`, a reason, the resolved command when valid, working
directory, and policy revision. With approvals disabled, a configured `ask`
produces effective `deny`; malformed commands and unauthorized operations also
produce `deny`. A successful check returns CLI exit status 0 for all three
decisions; use `--json` and inspect `check.decision` in scripts.

Checks describe the current policy, not a reservation or an execution guarantee.
Submission evaluates the policy again; queue capacity, executable availability,
and runtime failures are not tested. With no policy file, the built-in `default`
principal reports `ask` for valid commands. Local use requires `--principal`
or a principal `--socket`; the admin endpoint has no caller identity.

## Propose reusable typed rules

A caller can propose a small declarative rule for administrator review. Save this
as `clone-futpib.zond` on the caller:

```text
rule clone-futpib(x: repository-name) {
  require is-directory "~/code"
  create-new-directory "~/code/$x" as dest {
    run git clone -- "https://github.com/futpib/$x.git" "$dest"
  }
}
```

Submit, observe, check, and invoke through the same authenticated connection:

```sh
zondctl --host alice@server --identity ~/.ssh/caller propose-rule --file clone-futpib.zond
zondctl --host alice@server --identity ~/.ssh/caller rules
zondctl --host alice@server --identity ~/.ssh/caller check invoke clone-futpib zondd
zondctl --host alice@server --identity ~/.ssh/caller invoke clone-futpib zondd
zondctl --host alice@server --identity ~/.ssh/caller withdraw PROPOSAL_ID
```

Inline proposals also work as one quoted argument; preserve `$variables` from
expansion by the caller's shell:

```sh
zondctl --principal default propose-rule 'rule echo-repo(x: repository-name) { run printf "%s" "$x" }'
```

`propose-rule` returns the immutable proposal ID, digest, original source, and
resolved definition, then waits for administrator approval without polling.
Lifecycle notices go to stderr with the principal, approval expiry, and exact
commands to inspect, resume waiting, or withdraw the proposal. Approval exits
with zero once that exact proposal becomes active; denial, expiry, withdrawal,
revocation, or invalidation exits with 126. Approval grants permission for future
invocations and does not execute anything. Use `--quiet` to suppress notices or
`--json` for newline-delimited `rule_proposed`, `rule_pending`, and `rule_resolved`
events. Already resolved proposals return just `rule_resolved` when waited on.

Use `propose-rule --no-wait` to return immediately after submission. Its zero
exit status acknowledges submission, not approval. Existing scripts that inspect
or resolve proposals after submission should add `--no-wait`. Ctrl-C exits a wait
with status 130 and leaves the proposal pending. Disconnecting also leaves it
pending; `wait-rule PROPOSAL_ID` resumes waiting without resubmitting, including
after a daemon restart. Only `withdraw PROPOSAL_ID` retracts it.
Waiting requires updating both `zondctl` and the receiving `zondd`; `--no-wait`
also works with receivers that support submission without waiting.

```sh
zondctl --host alice@server --identity ~/.ssh/caller propose-rule --file clone-futpib.zond &&
  zondctl --host alice@server --identity ~/.ssh/caller invoke clone-futpib zondd
zondctl --host alice@server --identity ~/.ssh/caller propose-rule --no-wait --file clone-futpib.zond
zondctl --host alice@server --identity ~/.ssh/caller wait-rule PROPOSAL_ID
```

`rules` and `permissions` expose the authenticated principal's definitions,
parameter types, checks, destination templates, status,
reason, and expiry. By default, they show active rules and pending proposals.
Pass `--all` to include denied, expired, revoked, withdrawn and invalidated rules.
The receiver returns up to 256 records, with live rules first; the CLI applies
the default filter without changing the protocol. Other principals' proposals
and rules are hidden. `check invoke` shows the resolved argv and destination and checks
current filesystem preconditions without creating anything. Invalid parameters
produce an explanation before any executable starts.
The rules response has its own revision; `permissions` and `check` return
`rules_revision` alongside the existing config revision, so callers can detect
grant changes even when TOML is unchanged.

Callers can use `zondctl withdraw ID` with their own command request ID or rule
proposal ID. Pending rules leave the approval queue, and approved rules lose
permission for future invocations. Both remain visible with `rules --all` and
status `withdrawn`; the rule name can then be proposed again. Already admitted invocations continue
unless their command request is withdrawn separately. Commands awaiting approval,
waiting for capacity, or running (including background jobs) are cancelled using
the existing process-group cleanup. Completed work cannot be undone or withdrawn.

Withdrawal is scoped to the authenticated principal, including its other assigned
keys, and never deletes history. The original command or rule source, compiled
definition, review, digest and prior approval records remain available. The daemon
records withdrawal intent and commits the state change and timestamped audit event
before removing authority or cancelling work. If that write fails, withdrawal
fails without changing the submission. Administrators can inspect `rule_withdrawn`
and `request_withdrawn` in `zondctl actions`; command details also retain the event.

On the receiving host, `zondctl review` and the Android approval screen display
rule proposals separately from one-time command requests. Review includes the
full source, actual executable, receiver's HOME, working directory, principal,
and parameter constraints. Choose an expiring grant or approval until revoked.
For scripting, use the digest from the reviewed proposal:

```sh
zondctl pending
zondctl approve-rule PROPOSAL_ID --digest DIGEST --for-secs 3600
# Alternatively choose --permanent instead of --for-secs.
zondctl deny-rule PROPOSAL_ID --digest DIGEST
zondctl rules
zondctl revoke-rule PROPOSAL_ID
```

Each proposal includes a receiver-generated `review` document, covered by the
same immutable digest as its source and resolved definition. Review format 1
contains `version`, a plain-text `title`, and ordered `sections`; each section
has a `title` and `fields` containing plain-text `label` and `value` strings.
The receiver describes parameter constraints, checks, effects, authority and
execution bindings. Clients render every section and field without interpreting
the rule language or maintaining a list of type/check/effect names. New language
constructs using this format need no Android update. The CLI also sends proposal
source to the receiver for parsing, without requiring a matching local parser.

The caller submits source only; additional compiled-definition or review fields
are rejected. The receiver generates a normalized rule from the exact compiled
definition it executes, including the resolved executable and explicit variable
boundaries. Android uses that daemon-generated review as the main approval display;
the caller's original spelling and comments remain in **Rule details (YAML)** and
audit history. The Android client does not parse or regenerate the rule language.

Before restoring saved proposals and grants, the daemon re-parses their original
source, resolves the executable, compares the resulting definition and HOME binding,
and verifies the proposal digest. Policy refresh also verifies the bound working
directory. Inconsistent records are invalidated with an audit entry and cannot
be approved or invoked. This detects inconsistent persistence; it does not protect
against a compromised daemon or an administrator who controls its database and code.
Valid older reviews without the normalized rendering remain usable.

New rendering semantics can use a new review format version. When Android does
not recognize a review's format or fields, or the review document is missing,
it displays the complete proposal JSON as YAML directly in the approval card.
Approval, lifetime selection, rejection and revocation remain available. Known
formats also offer the complete YAML under **Rule details (YAML)**. This fallback
preserves every field and scalar type, including nested future definitions;
quoted strings make control characters visible. Approval still submits the
exact proposal ID and digest supplied by the receiver.

Saved proposals and grants whose review is missing or differs from the current
receiver's description are invalidated and require a new proposal and approval;
unchanged reviews survive restarts. Historical definitions remain visible.

The Android **Caller rules** screen also lists definitions and supports
revocation. Approval grants repeated invocations to the proposing **principal**,
including all SSH keys assigned to it. Use different principals for separate
grants. The caller cannot approve, revoke, change the principal, or broaden an
approved definition. Proposing the same rule name for the same principal creates
a replacement for its current active grant. Only one pending proposal for that
name is allowed. The old grant stays usable until the replacement is approved;
denying, withdrawing or expiring the proposal leaves that grant unchanged.

Replacement review includes **Changes from approved rule**. It compares the
resolved definitions: added, removed and changed choice rows, types, parameters,
executable, arguments, checks, directory effects, privileges and execution
bindings. Adding one repository/branch choice shows just that row; unchanged
choices are omitted from the diff. A branch change shows the old and new row.
Formatting-only edits are identified as having no authorization changes.
First-time proposals show the complete rule without a replacement diff.
Interactive `zondctl review` shows the full normalized rule in its own syntax
above the approval choices; **show diff [c]** (also accepting `diff`) opens a
replacement diff without resolving the proposal, and **details [v]** opens the
full proposal. Android leads with the replacement diff
and offers **Full proposed rule**, including received source, normalized definition and YAML.
JSON responses retain the complete proposal and review.

The receiver binds the comparison, proposed definition and exact baseline grant
ID, digest, definition and expiry into the proposal digest. Approval rechecks
that baseline under the same lock used for rule changes and execution admission,
then atomically revokes the previous grant and activates the replacement with
the newly selected lifetime, recording both transitions. If the baseline was
revoked, withdrawn, expired or invalidated, the proposal becomes invalid and must
be submitted again; it is never silently compared to another grant. Already
admitted jobs continue under their admitted authority. Existing grants and their
historical reviews remain inspectable after replacement and restart.

A changed digest cannot reuse an approval. These rules are invoked by
name and do not add raw `exec` allowlist entries. Commands retain `no_new_privs`
unless the proposed definition explicitly uses `run --sudo PROGRAM ...`.
That flag enables sudo password challenges and permits privilege escalation by
child processes, subject to sudoers. The receiver describes this authority in
the review and includes it in the approval digest. It does not run the program
as root or store passwords. Existing grants keep their original privileges.

The language supports one `run`, optional `require is-directory`, `require absent` and
`require user-service-active-or-enabled` checks before it, and an optional
`create-new-directory PATH as VARIABLE { ... }` block.
Older spellings are accepted only by the stored-rule migration.
Each check occupies its own line. Parameters are positional, with up to 16
declarations of `name: TYPE`. Types are `integer`, `repository-name` or a local definition.
`repository-name` requires a full match of
`[A-Za-z0-9][A-Za-z0-9._-]{0,99}`: bounded ASCII, no slash, leading hyphen,
whitespace, control characters, or Unicode. It validates syntax, not remote
repository existence. Every invocation is checked on the receiver, including
requests made directly through the protocol.

Local definitions precede the single rule and belong only to that proposal:

```text
type repository = repository-name
type connection = enumeration(values=(binance, ibkr))
type cursor = integer(minimum_inclusive=0, maximum_exclusive=2**64)
type job-id = integer(minimum_inclusive=1, maximum_exclusive=2**64)
type adjustment = integer(minimum_inclusive=-100, maximum_exclusive=101)
type symbol = text(pattern='[A-Z0-9]+', minimum_bytes_inclusive=2, maximum_bytes_exclusive=21)
type live-view = choice(fields=(resource, market)) {
  balances = (resource="balances", market="portfolio")
  accounts = (resource="accounts", market="portfolio")
  positions = (resource="positions", market="usdm")
}

rule binance-live(view: live-view) {
  run uv run --no-sync --frozen --directory "~/code/folio" folio read binance "${view.resource}" --live --market "${view.market}" --account-mode portfolio --verbose
}
```

- An alias names `integer`, `repository-name` or another local type. Forward references work;
  unknown references, cycles, duplicate names and builtin shadowing are rejected.
- An enumeration accepts exactly one of its listed literal strings. Quotes preserve
  spaces and special characters. No normalization or recursive expansion occurs.
- `integer` accepts arbitrary-precision integers. Bounds are optional and always
  keyword-only: `integer(minimum_inclusive=0, maximum_exclusive=2**32)` means
  `0 <= value < 4294967296`. Either bound may be omitted; bare `integer` has
  neither bound. Positional, duplicate and unknown bound arguments are rejected.
  Bounds accept decimal literals, parentheses, unary `+`/`-`, and `+`, `-`, `*`,
  `/`, `//`, `%`, `**`. Exponentiation associates right and binds more tightly
  than unary signs; multiplication/division bind before addition/subtraction.
  `/` requires an exact result; `//` rounds down; `%` is the corresponding floor
  remainder. Exponents must be nonnegative; `0**0` is 1. Expressions use exact
  integer arithmetic with no variables, function calls or shell evaluation.
  Evaluation allows at most 1024 syntax nodes, 64 nested expressions and 65536-bit
  intermediate values; expensive powers are rejected before allocation.
  Invocation values must be canonical decimal strings, at most 4096 bytes: no
  leading zeros except `0`, plus signs, whitespace or negative zero.
- `text(pattern=PATTERN, minimum_bytes_inclusive=MINIMUM, maximum_bytes_exclusive=MAXIMUM)`
  requires all three keywords, in any order. It accepts printable ASCII strings
  with `MINIMUM <= byte length < MAXIMUM` whose entire value matches the Rust
  regex pattern. Length bounds are decimal byte counts; the exclusive maximum
  may be 4097 to allow 4096-byte values. Patterns cannot invoke code or a validator.
- `enumeration(values=(VALUE, ...))` requires the `values` keyword and a nonempty
  tuple of distinct literal strings.
- `choice(fields=(FIELD, ...)) { CASE = (FIELD=VALUE, ...) }` requires `fields`
  and a nonempty block of named cases. Each row names every field exactly once,
  in any order. Missing, duplicate and unknown keywords are rejected throughout
  the constructors. There are no positional constructor arguments.
- A choice accepts one case name, supplied as one positional argument. Its fields
  expand through braced projections such as `${view.market}`. All fields come
  from the selected row together; callers cannot supply or mix them separately.
  Choice aliases preserve the same fields. The selector itself is available as
  `$view`. Field values are literal argv pieces, without further expansion.

The example permits exactly the three resource/market pairs shown. Invoke it
with `zondctl invoke binance-live positions`; there is no separate market argument.
Unlike independent enumerations, it cannot grant a Cartesian product of those pairs.
See [the complete merged rule](../examples/rules/binance-live.zond),
[typed trade-history rule](../examples/rules/binance-history.zond), and
[typed GitHub job rule](../examples/rules/read-github-failure.zond). These are templates
for new proposals; installing this language support does not replace existing grants.

There are at most 32 local definitions, 64 values/cases per enumeration or choice, and
16 fields per choice. Text lengths are at most 4096 bytes and patterns at most
1024 bytes, with bounded regex compilation. The whole source remains limited to
16 KiB; the compiled proposal, including its review, must fit within 12 KiB.
Constraints, aliases and every correlated row appear in the receiver's
review and normalized source and are covered by the immutable approval digest.
Every invocation, including raw protocol requests and resumed jobs, is checked
on the receiver. Definitions have no imports, global registry or ambient state.
Integer bounds use decimal strings in JSON (`minimum_inclusive`, `maximum_exclusive`)
so Android and audit exports retain exact values. Approval reviews display the
evaluated bounds and explicitly show the inclusive/exclusive inequality.

On startup, saved version-1 and version-2 rules are migrated transactionally to
language version 3, including inactive records. Old inclusive `uint`/`int` upper
bounds increase by one using arbitrary-precision arithmetic; their accepted
values, grant status and expiry remain unchanged. Old inclusive text maxima also
increase by one. Constructor arguments and choice rows gain explicit keywords;
`enum`, `repo-name`, `is-dir`, and `create-new-dir`/`create-new` migrate to
`enumeration`, `repository-name`, `is-directory`, and `create-new-directory`. Local type
names that collide with newly reserved names are renamed consistently, including
their aliases and parameters. The `run --sudo` capability retains its spelling
and privileges. Home expansion and literal
tildes retain their meanings in normalized current syntax. The migration checks
old digests, compiled definitions and reviews, regenerates source/review/digests,
and appends `rule_migrated` audit events containing the previous and current
records. Existing audit entries remain unchanged. Inconsistent live records are
invalidated. Pending proposals require the new digest; an approval using an old
digest fails. New proposals have no `uint` or `int` builtins and reject positional
constructor arguments or abbreviated language names. The grammar and integer expressions use Winnow parser combinators.

Double quotes group arguments and allow `$name` or `${name}` substitution;
single quotes preserve literal text. Backslash can quote a backslash, quote,
dollar sign, tilde or space. Expansion happens exactly once into argv entries,
with no shell, word splitting, command substitution, globbing, pipelines,
or redirection.
`~` and `~/path` expand to the receiving daemon's home, frozen at proposal time,
at the start of unquoted or double-quoted words. A single-quoted or escaped tilde
is literal. Named-user expansion (`~user`) is unsupported. New proposals reject
`$HOME` and `${HOME}` at the start of a word when `~` can express the same path.
An embedded home variable such as `prefix:$HOME/path` remains available. Literal
values supplied through parameters or choice fields never trigger tilde expansion.
A fixed `~/bin/program` executable resolves to its absolute path at proposal time.
Bare executable names resolve through `/usr/bin:/bin` when proposed; review and execution use
the resulting absolute path. A rule cannot substitute its executable.

For a trusted user service, allow restarting it while active, or starting it
while enabled:

```text
rule restart-my-app() {
  require user-service-active-or-enabled "my-app.service"
  run systemctl --user restart -- "my-app.service"
}
```

The check queries the daemon user's systemd manager using `/usr/bin/systemctl`.
It requires `LoadState=loaded` and either `ActiveState=active` or
`UnitFileState=enabled`/`enabled-runtime`. A stopped or failed disabled service
does not pass; request a separate one-time command approval to start it.
Stopping an enabled service manually leaves it enabled, so it still passes.
`static`, `indirect`, `generated` and `transient` do not count as enabled;
`systemctl is-enabled`'s exit status is deliberately not used.

The target is one explicit `.service` name, up to 255 ASCII characters, starting
with a letter or digit and containing only letters, digits, dots, underscores,
hyphens and optionally one `@` with a nonempty instance. Paths, glob patterns,
options and bare templates are rejected. Substitution works here too, for example
`"my-app-$x.service"` with `x: repository-name`. Review the permitted names and the full
`run` command together; a state check does not select or restrict its arguments.
Services launched through systemd use their own unit settings and do not inherit
the command's `no_new_privs` restriction.

`check invoke` previews service checks, and invocation checks again after obtaining
execution capacity. A missing unit, unavailable manager, malformed response or
query failure prevents execution. Service queries share a five-second deadline.
Service state can change between checking and running the command; this is an
observed precondition, not an atomic conditional systemd operation.

`require` checks run again immediately before execution. They observe state at
that moment; another process can change it afterward. Use `create-new-directory` for the
stronger directory-publication guarantee. It requires an absent destination
(including no dangling symlink), creates private staging on the same filesystem,
and binds the output variable to a staging path. On exit status zero, the command
must have produced a directory. Zondd publishes it using atomic
`RENAME_NOREPLACE`; any destination created meanwhile causes failure without
replacement. There is no unsafe fallback on filesystems lacking this operation.
Failures and cancellations clean up staging without publishing partial output.
Parent directories must already exist, be trusted, and contain no symlinks.

As with ordinary commands, this is not filesystem isolation: the approved
executable runs as the daemon's Unix user, can access that user's other files,
and follows its own program configuration. For example, Git can honor URL
rewrites in its configuration. `create-new-directory` protects the publication performed
by zondd; it does not sandbox arbitrary writes performed by an approved program.
Review the full command and use a separate Unix account for isolation.

Grants and proposal outcomes live in the daemon's private history database;
hand-edited TOML is unchanged. Live proposals and approved grants survive daemon
restarts. Proposals expire using the approval timeout, and grants may expire
after 1 second to 365 days or persist until revoked. Changes to the config
invalidate pending proposals. Changes to the granting principal or a collision
with a configured operation invalidate its grants; unrelated config changes
preserve them. Revocation and expiry prevent new admissions, leaving already
admitted jobs running. All transitions and the grant used by each invocation
are recorded in the audit history. There are at most 64 pending proposals and
128 active grants, and each compiled proposal is limited to 12 KiB.

## Policy and approval

Raw `exec` requires `allow_exec = true`. Rules match the literal absolute
program path and, when `args` is present, the complete argv vector. A rule
without `cwd` matches only the principal's configured working directory.
`exec --cwd /absolute/path` requests another directory; it is denied unless a
rule for that command names the exact directory with `cwd = "/absolute/path"`.
The principal's default decision applies only in its configured directory.
`check exec --cwd` previews the same decision. Rules are
ordered; the first match wins. Omitting `args` permits the rule to match every
argument vector for that program. No shell quoting, glob, regex, path
canonicalization, or command-prefix matching is performed. Directory matching
controls where a command starts; it does not restrict which files the command
can access. Requested directories must be absolute and cannot contain `.` or
`..` components. Named operations continue to use the principal's configured
directory.

`allow` executes immediately; `deny` rejects immediately; `ask` blocks pending
one-time review when approvals are enabled, otherwise it rejects. Set
`default = "ask"` to queue commands that lack an allow/deny rule. A hard denial
cannot be overridden by approval. Approvals are enabled by default.

Operation-only principals have `allow_exec = false` and a list of allowed
operation names. Each operation fixes the executable and leading arguments;
the caller supplies exactly one value for each positional `arguments` entry,
chosen from that entry's explicit `choices`. Operation decisions are separate
from raw-exec rules. These configured operations do not expand templates;
caller-proposed rules use the separate language above. Neither uses an implicit
shell.

An approved raw `exec` can use `sudo` without a TTY. The one-time approval
permits password challenges and runs the exact approved command without
`no_new_privs`; raw commands allowed without review and ordinary operations
retain `no_new_privs`. The approver sees this privilege capability before
accepting. A named operation can opt in to the same behavior with
`sudo_password = true`; this requires `decision = "ask"` and enabled approvals.
Any setuid helper launched by an approved command can gain privilege, so
review the executable and its child processes. Reload systemd's unit and
restart the bundled user service after upgrading so its former service-level
`NoNewPrivileges` setting is removed:

```sh
systemctl --user daemon-reload
systemctl --user restart zondd
```

Tell sudo to use askpass (`sudo -A`, or `--sudoflags=-A` for `paru`). With the
default policy, submit an upgrade as a raw command and approve that request:

```sh
zondctl exec /usr/bin/paru -Syu --noconfirm --skipreview --noupgrademenu --sudoflags=-A
```

To approve repeated repository and AUR upgrades, save this as `system-upgrade.zond`:

```sh
rule system-upgrade() {
  run --sudo /usr/bin/paru -Syu --devel --noconfirm --skipreview --noupgrademenu --sudoflags=-A
}
```

Submit it with `zondctl propose-rule --file system-upgrade.zond`, then choose
**Until revoked** when approving the rule in Android. The caller can subsequently
use `zondctl invoke system-upgrade` without another command approval. Sudo may
still ask for a password. The executable and all arguments are fixed; the
caller cannot add flags or package names. The grant also authorizes future AUR
build scripts and package hooks run by these upgrades, so review that ongoing
authority before accepting. A daemon supporting `run --sudo` is required;
older daemons reject the proposal.

For a fixed allowlist entry, assign this operation to a principal whose key
you trust to request system upgrades:

```toml
[principals.upgrade]
cwd = "/home/your-user"
operations = ["system-upgrade"]

[operations.system-upgrade]
program = "/usr/bin/paru"
fixed_args = ["-Syu", "--noconfirm", "--skipreview", "--noupgrademenu", "--sudoflags=-A"]
decision = "ask"
sudo_password = true
```

The caller invokes `system-upgrade` or submits raw `exec`, and a local admin
approves the exact request. When sudo needs a password, `zondctl pending` shows
a separate credential challenge. `zondctl credential CHALLENGE_ID` reads the
password without echo, and `zondctl reject-credential CHALLENGE_ID` declines it. `review`
handles both kinds of request. The Android approvals screen also shows a masked
password dialog. Each sudo prompt creates a new challenge, including prompts
after a long backgrounded build. A challenge waits up to 24 hours; cancel the
job to end it sooner. Passwords are sent only over the local admin/control
connection and are excluded from history and daemon logs. Command output is
filtered by default before retention, but the operation must still avoid printing
secrets that heuristics might miss. Package build scripts
run with the user's access and can invoke sudo; review the software sources
before authorizing an unattended AUR upgrade.

On the receiving machine, as the same user who runs the commands (no sudo):

```sh
zondctl pending
zondctl approve <approval-id>
zondctl deny <approval-id>
zondctl credential <challenge-id>
zondctl reject-credential <challenge-id>
zondctl review
zondctl status
```

`review` displays the principal, exact argv, expiry and request ID, with terminal
control characters escaped, and asks for approve/deny/skip/quit. Approval is
bound to that one immutable request, consumed once, and never adds a permanent
allowlist rule. A full queue rejects new requests. Expiry or daemon restart
cancels pending requests; client disconnect cancels attached requests, while
commands that have already moved to the background keep running. Admin
connections have separate capacity so pending remote requests cannot block review.
Restarting or stopping the daemon also cancels active work.

Commands have null stdin, no PTY, and a configured working directory. Their
environment starts with `PATH=/usr/bin:/bin`, `HOME=<cwd>`, and `LANG=C.UTF-8`,
then inherits the daemon's `HOME`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`,
`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, and `XDG_CACHE_HOME` when set. This lets user
operations reach their own files and session bus; callers cannot supply environment
variables through the protocol.
While attached, stdout/stderr have a combined byte limit. The CLI reproduces
the retained bytes and the command's exit status when it finishes; rejection
uses 126 and protocol/infrastructure failures use 125. `--json` prints all
protocol events instead. Request bodies and decisions are logged to stderr;
avoid passing secrets in argv if those logs are retained.

## Application credentials

Independently running applications can request missing credentials over the private
local credential API. Systemd owns their lifecycle, jobs and logs; zondd only
brokers authenticated requests, review, private answers and reported outcomes.
Restarting zondd cancels pending input without restarting applications or their
workers. Android and `zondctl review` show configured recipient identity separately
from application-supplied prompts. Answers, including usernames, are excluded
from history and logs.

In terminal application forms, choice fields display a numbered menu. Enter the
menu number (starting at 1), or the full nonnumeric choice value. Numeric input
always selects a menu entry, even when the choice values themselves are numbers.
Invalid answers re-prompt the same field without discarding earlier answers;
all input stays hidden.

See the [public protocol, schema, registration and migration guide](../adapters/readme.md).
The Rust reference client supports pending input and cancellation. Existing pipe
adapters can use a service-side bridge; the former `credential_adapters` process
supervision and application Retry controls have been removed.

## Request history and action log

The daemon records every execution request, including policy rejections, manual
approvals/denials, expiration, disconnection, execution failures and results.
History retains exact input, resolved executable/argv, working directory,
retained output, exit status and action timestamps. SQLite storage is private
(0600), survives restarts, and is scoped to the config: `config.toml` uses the adjacent
`config.history.sqlite3` database. Its WAL/SHM files belong with that database;
use SQLite backup tooling for a consistent live backup. Finished history is kept
for **30 days** by default. Set the period in the receiver configuration:

```toml
[retention]
days = 30
```

The range is 1–36500 days. Cleanup runs at daemon startup and hourly, using the
current configuration. It removes old inactive rule states, terminal requests,
their output, and an old prefix of the action log. Active grants, pending proposals
and unfinished requests survive. Request retention starts at the last update;
rule retention starts at the last state change. Audit events needed to attribute
surviving requests or signed outcomes can extend the retained prefix beyond the
configured period. Cleanup is transactional and recorded as `history_pruned`.
SQLite reuses freed pages, erases deleted content, checkpoints its WAL, and
compacts the database when substantial free space accumulates. This is ordinary
database cleanup, not a guarantee of secure erasure from backups or storage media.

Released output is stored in bounded per-request chunks; `follow` reads those
chunks. With default filtering, no output is stored before scanning completes.
Unfinished
records on startup are marked interrupted; they are never automatically replayed.

```sh
zondctl history --limit 30
zondctl history --query paru --limit 30
zondctl request REQUEST_ID
zondctl retry REQUEST_ID
zondctl actions --limit 50
zondctl actions --query 'approval granted'
zondctl actions --request-id REQUEST_ID
```

History and activity use descending sequence cursors (`--before`) for paging.
The optional `--query` filters stored request summaries or action names/details
before pagination, so it also finds older records. It matches literal substrings
(ASCII case-insensitive); `%` and `_` are ordinary characters. Request searches
include input, command, caller, directory, status and reason, but not retained
stdout/stderr. Keep the same query when following a `next_before` cursor.
The Android **History** tab includes all outcomes, request details, retained output,
approval events, daemon activity and **Run again**. Run again submits the original
structured request as a new request under the same principal's current policy;
operation arguments are validated/expanded again and past approvals never carry
over. Its `retry_of` points to the original. The daemon owns this new request,
so closing the controller does not cancel it. Requests that still need permission
appear in Approvals and can also be reviewed from their history details.

The persistent action log covers lifecycle, requests, policy evaluations,
reloads, reviews, execution and protocol errors. The management helper writes
configuration and service intents and outcomes directly to the same database,
including when the daemon is unavailable. Opening history for management does
not recover or interrupt running jobs. Save records bind the previous and new
file revisions and list changed configuration paths without copying values.
Routine status, queue, history and integrity polling does not create events;
other reads remain recorded and can be hidden with the Android **Include reads**
filter. Ordinary external edits and actions outside these entry points remain
outside this record.
Actions are also emitted through tracing to stderr/the user service journal.
History, retry and activity are available only on the admin endpoint.

At the default info log level, `journalctl --user -u zondd -f` also shows client
connections, reported client versions, the receiver's bridge/control helper
version, request method, and disconnection timing. A connection ID ties these
messages together; Unix peer UID/PID and the socket's principal identify the
local connection. Android reports the installed APK's version name and build
number. These diagnostic labels are peer-reported, not authentication evidence.
Missing version metadata is logged as `unknown`. Connection telemetry stays out
of the persistent action log, and does not include request bodies or credentials.
Upgrade the receiver's daemon and helpers before clients: older receivers reject
the new optional `client`/`via` envelope fields, while updated receivers continue
to accept clients that omit them.

Each action has a SHA-256 chain over its exact stored payload, previous hash,
sequence and receiver log ID. Before a decision, Android checks the chain from
the imported-history boundary, then appended events. Browsing and exporting
check the complete prefix, including imported rows. Checkpoints stay in the
phone's secure storage, scoped to the receiver, verified SSH host key, account
and configuration path.
It rejects changed events within the checked range, gaps, rollback, log
replacement and a downgrade after an earlier verified observation. Failed
checks preserve the earlier checkpoint and block signed mutations. Imported
older history has an explicit boundary;
the migration cannot establish that those events were intact beforehand.
Decision preparation times out after one minute without sending the action;
retrying requires an explicit tap.

Android signs decision metadata and its observed checkpoint with a separate
device Ed25519 key. Receipts are saved on the phone before transmission; the
receiver checks the signature, exact intent and checkpoint and rejects replayed
nonces before processing the decision. Android verifies signatures with the
native strict Ed25519 implementation also used by the receiver. Credential
receipts record whether input was provided, never its values. A signature proves
possession of that audit key, without granting permission or identifying a human.
Unix account and SSH key
attribution are separate receiver reports. New `authorize-key` entries bind the
caller key fingerprint into their forced command; management key attribution
requires OpenSSH `ExposeAuthInfo yes`. Existing caller entries can be refreshed
through `authorize-key`; missing attribution is shown explicitly.

After cleanup, a retention checkpoint identifies the removed prefix. Retained
events keep their original sequence numbers, bytes and hashes. Updated Android
clients and `verify-audit` check the remaining range. Signatures referring to an
expired checkpoint remain checkable, but continuity with that earlier history
is explicitly reported as unavailable. Old signed requests whose checkpoint
has expired are rejected, even after their replay records have been removed.

A phone whose checkpoint is still retained verifies continuity normally. If its
checkpoint predates the retained range, decisions remain blocked and the old
checkpoint is preserved. **History → Trust retained history** explains the gap
and requires confirmation before checking and saving a new checkpoint. A changed
log ID, rollback, or corrupt retained event is still rejected. Update Android and
`zondctl` before deploying retention: older controllers reject the version-2 audit
snapshot once pruning begins. Unpruned snapshots and existing version-1 exports
remain supported. Phone decision receipts use the receiver's retention period
and are cleaned up when signing or exporting.

Android **Export audit history** saves the retained verified range, checkpoint,
migration boundary, signed events and local decision receipts as JSON. Verify
the saved bytes independently:

```sh
zondctl verify-audit zond-audit-123.json
zondctl verify-audit zond-audit-456.json --checkpoint zond-audit-123.json
```

The verifier reports unrecorded device receipts as unknown outcomes. Without a
checkpoint obtained independently of the current export, verification establishes
internal consistency and signature validity. A receiver account can rewrite an
unobserved log, omit an action entirely, or lie about execution; a hash chain
cannot prove otherwise. Phone checkpoints detect changes to previously observed
prefixes, and device signatures bind the signed intent. Times and command output
remain receiver reports. Application credential results are explicitly labeled
**Application reported success/failure**; queueing a private response is a broker
event and does not prove application acceptance or an external login. Losing the
phone's saved checkpoints loses that independent history anchor. Keep earlier
exports separately when retention matters. Answers are excluded, but ordinary
argv, application prompts and retained command output can still contain secrets.

## Android management

[zond for Android](../android-app/README.md) connects through a **normal SSH login**
as the daemon user, directly or through your existing iroh-ssh server. Give its
key ordinary SSH access, without a forced caller command. It can review and
approve/reject requests, read/validate/save/apply policy, and start/stop/restart the
systemd user service. SSH host keys are verified on both transports.

The app invokes `zondctl --json control` through SSH exec. This helper exposes trusted
management on stdin/stdout and talks to the local admin socket; it does not add
another daemon listener or a separate Iroh identity allowlist. It works locally
as well:

```sh
printf '%s\n' '{"version":1,"method":"pending"}' | zondctl --json control
printf '%s\n' '{"version":1,"method":"pending"}' | ssh alice@server zondctl --json control
```

One newline-terminated JSON request per process, with `version: 1` and `method`.
Responses are `{ "version": 1, "ok": true, "result": ... }` or
`{ "version": 1, "ok": false, "error": "..." }` (exit 125). The helper exits
without requiring stdin EOF. Methods:

- `pending`, `status`, `resolve` (`approval_id`, `approve`): local admin requests.
- `history` (`before`, `limit`, optional `query`), `request_detail` (`request_id`), `retry`
  (`request_id`), `actions` (`before`, `limit`, optional `request_id`, `subject_id`,
  `include_reads` and `query`): history,
  results, resubmission and the persistent action log.
- `audit_snapshot`: receiver log ID, sequence/hash checkpoint, chain version and
  migration boundary; the helper adds `daemon_online: false` when reading offline.
- `audit_page` (`after`, `through`, optional `limit`): ascending events within a
  fixed snapshot, with `next_after`; retain `through` across all pages. These two
  methods remain available through the helper when the daemon is stopped.
- `read_config`: returns `path`, `content`, SHA-256 `revision`.
- `validate_config` (`content`): parse and validate without saving.
- `save_config` (`content`, `revision`): validate, check the current revision,
  atomically replace with mode 0600. Concurrent helper saves are serialized;
  stale edits fail. External editors do not participate in the helper's lock.
- `reload_config` (`revision`): apply that saved revision through the admin
  socket. Returns `revision` and counts for retained, newly allowed, refreshed,
  and cancelled approvals after applying; stale
  revisions fail. A lost connection can leave the result unknown; check `status`
  before retrying. Reloading the same revision is harmless.
- `service` (`action`: `status`, `start`, `stop`, `restart`): `systemctl --user`
  for `zondd.service`. Restarting applies saved policy and cancels active work.

Control requests are limited to 1 MiB; configuration content to 512 KiB.
`zondctl --runtime-dir PATH --json control --config FILE` supports custom installations.
Update older app/controller installations to pass `--json` before upgrading the
helper. The flag also works with older helpers; the response schema is unchanged.
Service actions always operate on the installed `zondd.service`; a custom config
path does not change that unit's ExecStart. Reload always reads the daemon's
startup config path and checks the supplied revision. Saving alone leaves the
active policy unchanged until reload or startup. The policy editor works even
when the daemon is stopped.

The management login intentionally retains general-purpose SSH privileges.
Restricted caller keys cannot invoke this helper. Local processes running as
the daemon user already have equivalent authority.

## Security scope

This is authorization for the requested top-level executable and argv. It is
not a shell/interpreter sandbox or a recursive Bash/JavaScript policy engine.
Allowing an interpreter, a writable executable, a script that changes after
review, or an executable with arbitrary command/file-loading options grants
whatever that program can do as the daemon user. A deny rule for `/bin/sh`
does not match another shell path. Prefer named operations with trusted
executables/scripts and explicit argument choices for narrow capabilities.

Commands have `no_new_privs` unless they are approved raw commands or their
approved named operation sets `sudo_password = true`; all have a 077 umask and
disabled core dumps.
There are limits on frame size, connections, queue size, and running commands.
Attached commands have a collected-output limit; disconnect kills their
process group. Exceeding the execution deadline moves them to the background.
Secret filtering keeps a hard output limit and withholds output until completion;
explicitly unfiltered jobs retain a bounded tail. Backgrounded jobs can be cancelled by their owner
or an admin. A deliberately hostile descendant can escape its process group;
there is no per-request cgroup, filesystem or network sandbox.
The supplied systemd user service cleans its entire cgroup on shutdown.
Treat these distinctions as part of configuring
what an approved command is allowed to do.

## Workspace

The workspace follows slopd's shared-library/daemon/client split:

- `libzond`: wire types, bounded framing, policy and operation schemas.
- `libzondctl`: asynchronous Unix-socket and OpenSSH client.
- `zondd`: user daemon and forced-command bridge.
- `zondctl`: sending CLI and local approval interface.
- `libzondtest`: shared isolated process fixtures and a Rust subprocess probe,
  following slopd's `libsloptest` pattern.

## Build and test

```sh
cargo build --workspace --bins
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

Named Rust integration tests live in `zondd/tests/integration.rs` and
`zondctl/tests/integration.rs`, with shared fixtures in `libzondtest`.
The normal suite starts real user daemons, tests approval through a PTY,
and verifies that commands retain the user's UID, GID, supplementary groups,
and local approval authority. Run it as your normal user, without sudo.

Additional integration tests have explicit `#[ignore]` reasons because they
require OpenSSH client/server, Iroh connectivity, or a running systemd user
manager. After building the binaries, select them with Cargo:

```sh
# Real OpenSSH transport tests:
cargo test -p zondctl --test integration -- --ignored --skip iroh_ssh --skip trusted_management
# Also exercise the installed Iroh transport and real discovery:
cargo test -p zondctl --test integration -- --ignored
# Start and stop an isolated instance of the shipped systemd user service:
cargo test -p zondd --test integration shipped_user_service -- --ignored
# Independent credential services with systemd-provisioned identities:
cargo test -p zondctl --test credential_api -- --ignored
```

Fixtures create private temporary directories under the user's home (so SSH
StrictModes can remain enabled), ephemeral keys, and isolated loopback sshd
processes running as the current user. Drop guards clean up processes and files
on success and assertion failures, and print logs on failure. The systemd test
uses a uniquely named temporary unit and runtime directory, and removes both.
Tests do not change your installed services or authorized keys. Iroh tests
check pipe EOF after completion to catch orphaned proxy processes.

## Continuous integration and releases

GitHub Actions runs these workflows on pull requests and pushes to `master`:

- **CI**: Rust formatting, Clippy, unit/integration tests, real SSH and key
  enrollment, the systemd user service, and Linux archive builds on x86-64 and
  ARM64; Flutter formatting, analysis and widget tests; workflow and shell linting.
- **Transport and Android E2E**: real Iroh caller/management tests and the Android
  controller tests on an API 35 emulator, including native builds for both app
  architectures. This also runs weekly and can be started manually. It uses
  public Iroh discovery/relays, so network failures fail the transport job.
- **Dependency audit**: RustSec checks for both Rust lockfiles when they change,
  weekly, or on manual dispatch.

Tests run as the runner's ordinary user. CI installs test prerequisites and
starts that user's systemd manager; the daemon and approval tests do not run as
root. Android E2E uses disposable fixture keys and does not upload its test APK.
The CLI transport tests and Android app pin `futpib/iroh-ssh` at
`d908e64d5b4c5a8ca79ab6b87fe561895f229b4b`. The app's native lockfile resolves
Iroh 1.4.1; Android E2E builds an ephemeral test server from that lockfile.
The bridge disables UDP segmentation offload on Android to avoid driver EIO
stalls. The emulator suite checks 4 KiB and 32 KiB policy round trips over both
SSH and Iroh.
Android connections require a server with a compatible Iroh wire version.
Set `ZONDD_ANDROID_HISTORY_FIXTURE` to a retained test-history SQLite database
to exercise a fresh connection against existing signed events.

**Release Linux binaries** runs when a `vMAJOR.MINOR.PATCH` tag is pushed, or when
manually dispatched against such a tag. The version must match the Rust workspace
version. It tests and packages x86-64 and ARM64 Linux binaries, the user service,
license, documentation and optional policy example, then publishes both archives
and `SHA256SUMS`. Builds use Ubuntu 24.04 and require glibc 2.39 or newer.
For a local native build, run `scripts/package-linux.sh 0.1.0 /tmp/zondd-dist`.
Extract the archive, install `bin/zondd` and `bin/zondctl` into `~/.cargo/bin`, and
follow the [user-service setup](#configure-the-receiver). No policy file is installed automatically.

**Build Android APK** remains the manual signed Android release workflow. Linux
releases do not replace Android as the repository's latest release; Obtainium
users can also filter release titles with `^Android `.

## Command protocol negotiation

One UTF-8 JSON object followed by LF per frame. Every command connection starts
with a stable handshake, before any command or credential is sent:

```json
{"handshake":1,"protocols":[4],"capabilities":["client-info"]}
```

The peer responds with its selected command protocol, the intersection of
supported optional capabilities, and its diagnostic build identity:

```json
{"handshake":1,"protocol":4,"capabilities":["client-info"],"peer":{"name":"zondd","version":"0.1.0 (build)"},"error":null}
```

Only **command protocol 4** is implemented. Breaking command, response, or rule
schema changes bump that number; old command schemas are not translated or kept
as alternate implementations. The small handshake and error format stay stable.
No common protocol produces `protocol: null`, an empty capabilities list, and an
actionable `error`, then closes without executing a request. Clients never retry
a command or fall back to an older protocol after negotiation fails. Peers from
before negotiation must be upgraded together, then the receiving user service
restarted with `systemctl --user restart zondd.service`. An old client receives
an ordinary version-1 `error` envelope; a new client reports an upgrade/restart
error if an old peer closes during the handshake.

The SSH bridge negotiates with the running daemon before accepting the client's
handshake. It advertises only capabilities supported on both hops. Replacing the
bridge binary while an incompatible daemon is still running therefore fails
before the client sends a command. Build versions are diagnostic labels, never
compatibility tests or authority.

`client-info` permits optional `extensions.client` and `extensions.via`, each
with `name` and `version` strings. Clients omit these when unsupported. The bridge
overwrites `via` with its own identity and always binds the SSH transport identity
itself. Unknown extension keys are ignored; extensions can contain diagnostics
only, never commands, permissions, actor proofs, or behavior-changing options.
The envelope, command, and authorization schemas continue rejecting unknown
fields. New optional behavior needs an explicitly negotiated capability; a
change to required behavior needs a new command protocol.

The handshake has a ten-second deadline and a 64 KiB frame limit. After a
successful handshake, requests use the stable version-1 envelope below. This
envelope version is independent of the negotiated command schema. The Android
`zondctl --json control` JSON protocol and the credential-recipient socket retain their
separate version-1 formats; the control helper negotiates its daemon connection.

```json
{"version":1,"id":1,"body":{"method":"run","command":{"program":"/usr/bin/uptime","args":[]}}}
```

Or a named operation:

```json
{"version":1,"id":1,"body":{"method":"invoke","operation":"service-status","args":["slopd.service"]}}
```

After the handshake, each connection carries **one request**. Keep its writing
side open until the terminal response; EOF or additional request bytes cancel an attached request
or `follow` session, but do not cancel a backgrounded job. Responses echo
the version and ID. Optional `pending`, `output` and `output_truncated` events
precede one terminal event:
`completed`, `rejected`, `error`, `operations`, `permissions`, `checked`,
`queue`, `resolved`, `credential_answered`, `status`, `submitted`, `job`, or `cancelled`.
`completed.stdout` and `.stderr` are base64 strings; `code` or `signal` describes
termination. These completed fields remain aggregate snapshots: clients that
already consumed `output` frames must not print the snapshot again. Arbitrary
output bytes survive JSON transport only when output
filtering is explicitly disabled; the default accepts and redacts text only.

Principal methods: `run`, `invoke`, `follow`, `job`, `request_detail`, `cancel`,
`withdraw`, `propose_rule`, `wait_rule`, `rules`, `list_operations`, `permissions`,
`check`. A `run` or `invoke` that exceeds the
execution deadline returns `submitted` with a request ID. Both requests emit
`output` frames while attached; resume `follow` with `after` set to the last
received sequence to avoid replay. `follow` emits
base64 `output` events with per-job sequence numbers, optional
`output_truncated`, then a terminal `job` event. `job` returns one status
snapshot; `cancel` returns `cancelled`.
`request_detail` accepts `request_id` and returns the caller principal's request
and recent actions. Other principals' requests and unknown IDs both return
`unknown request`; admins can inspect any request.
The `check` body wraps a `run` or `invoke` as `input`, for example:

```json
{"version":1,"id":1,"body":{"method":"check","input":{"method":"run","command":{"program":"/usr/bin/uptime","args":[]}}}}
```

`propose_rule` (`source`) returns a terminal `rule_proposed` acknowledgement;
waiting is a separate request. `wait_rule` (`proposal_id`) emits `rule_pending`
if the proposal is still awaiting approval, then a terminal `rule_resolved`
containing its current outcome. An already resolved proposal returns immediately.
Callers can wait only on their own proposals; unknown and other principals' IDs
both return `unknown rule proposal`. Disconnecting a wait never withdraws it.

Neither introspection method accepts a principal selector. Local admin methods:
`pending`, `resolve` (`approval_id`, boolean `approve`), `credential`
(`challenge_id`, nullable `password`), `status`, and
`follow`/`job`/`cancel` for any managed job. Caller endpoints reject
admin-only methods. Request types reject unknown
fields. Requests are limited to 64 KiB including LF; responses to 4 MiB.
The `pending` queue has `requests` for approvals and `credentials` for active
sudo prompts. A null credential password rejects that prompt. The first request
must arrive within ten seconds of the handshake. Oversized/malformed requests
close the connection without execution; unsupported envelope versions return an
error. A queue
or operation listing exceeding the response limit returns an error.

## License

Copyright (C) 2026 zondd contributors.

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. Distributed without any warranty. See [LICENSE](../LICENSE).
