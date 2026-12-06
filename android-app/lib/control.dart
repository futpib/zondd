import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'transport.dart';
import 'identities.dart';
import 'audit.dart';
import 'saved_credentials.dart';

class Profile {
  Profile({
    required this.name,
    required this.host,
    required this.user,
    this.port = 22,
    this.iroh = false,
    this.privateKey = '',
    this.password = '',
    this.passphrase = '',
    this.keyId = '',
    this.additionalKeyIds = const [],
    this.relays = const [],
    this.executable = 'zondctl',
    this.runtime = '',
    this.config = '',
  });
  final String name,
      host,
      user,
      privateKey,
      password,
      passphrase,
      keyId,
      executable,
      runtime,
      config;
  final int port;
  final bool iroh;
  final List<String> relays;
  final List<String> additionalKeyIds;
  List<String> get selectedKeyIds => [
    if (keyId.isNotEmpty) keyId,
    ...additionalKeyIds,
  ];
  String get hostIdentity =>
      '${iroh ? 'iroh' : 'ssh'}:$host:${iroh ? 22 : port}';
  Map<String, dynamic> toJson() => {
    'name': name,
    'host': host,
    'user': user,
    'port': port,
    'iroh': iroh,
    'privateKey': privateKey,
    'password': password,
    'passphrase': passphrase,
    'keyId': keyId,
    'additionalKeyIds': additionalKeyIds,
    'relays': relays,
    'executable': executable,
    'runtime': runtime,
    'config': config,
  };
  factory Profile.fromJson(Map<String, dynamic> value) => Profile(
    name: value['name'] as String,
    host: value['host'] as String,
    user: value['user'] as String,
    port: value['port'] as int,
    iroh: value['iroh'] as bool,
    privateKey: value['privateKey'] as String,
    password: value['password'] as String,
    passphrase: value['passphrase'] as String,
    keyId: value['keyId'] as String? ?? '',
    additionalKeyIds:
        (value['additionalKeyIds'] as List?)?.cast<String>() ?? const [],
    executable: value['executable'] as String,
    runtime: value['runtime'] as String,
    config: value['config'] as String,
    relays: List<String>.from(value['relays'] as List),
  );
}

class ProfileStore {
  const ProfileStore();
  static const storage = FlutterSecureStorage();
  Future<({List<Profile> profiles, List<dynamic> unreadable})> read() async {
    final value = await storage.read(key: 'profiles');
    final entries = value == null ? <dynamic>[] : jsonDecode(value) as List;
    final profiles = <Profile>[];
    final unreadable = <dynamic>[];
    for (final entry in entries) {
      try {
        profiles.add(Profile.fromJson(entry as Map<String, dynamic>));
      } catch (_) {
        unreadable.add(entry);
      }
    }
    return (profiles: profiles, unreadable: unreadable);
  }

  // Strict callers (such as key deletion) must not overlook damaged references.
  Future<List<Profile>> load() async {
    final snapshot = await read();
    if (snapshot.unreadable.isNotEmpty) {
      throw StateError(
        'Some saved connections could not be read. Their data is preserved.',
      );
    }
    final profiles = snapshot.profiles;
    var migrated = false;
    for (var i = 0; i < profiles.length; i++) {
      final profile = profiles[i];
      if (profile.privateKey.isEmpty) continue;
      Identity identity;
      try {
        identity = await IdentityStore().import(
          '${profile.name} key',
          profile.privateKey,
          profile.passphrase,
        );
      } catch (_) {
        // Preserve legacy credentials if they cannot be migrated; the connection remains editable.
        continue;
      }
      profiles[i] = Profile.fromJson({
        ...profile.toJson(),
        'keyId': identity.id,
        'privateKey': '',
        'passphrase': '',
      });
      migrated = true;
    }
    if (migrated) await save(profiles);
    return profiles;
  }

  Future<void> save(List<Profile> profiles) async {
    // Re-read before every write: a storage/JSON failure must never become an
    // empty list. Keep damaged entries verbatim, even while editing valid ones.
    final snapshot = await read();
    await storage.write(
      key: 'profiles',
      value: jsonEncode([
        ...profiles.map((p) => p.toJson()),
        ...snapshot.unreadable,
      ]),
    );
  }

  Future<String?> hostKey(String identity) =>
      storage.read(key: 'host:$identity');
  Future<void> trust(String identity, String fingerprint) =>
      storage.write(key: 'host:$identity', value: fingerprint);
  Future<void> forget(String identity) => storage.delete(key: 'host:$identity');
}

String shellQuote(String value) => "'${value.replaceAll("'", "'\"'\"'")}'";

abstract class ControlApi {
  Future<Map<String, dynamic>> request(Map<String, dynamic> body);
  Future<void> close();
}

class ConnectionLost implements Exception {
  const ConnectionLost();
  @override
  String toString() => 'Connection lost.';
}

/// A transport can report an idle disconnect before another request is sent.
abstract interface class ConnectionEvents {
  Future<void> get done;
}

/// Keeps the dashboard and its drafts alive while replacing the transport.
/// Requests are never retried: a lost response may hide a completed mutation.
class ControlConnection extends ChangeNotifier
    with WidgetsBindingObserver
    implements ControlApi, AuditPeer, CredentialPeer {
  ControlConnection(this._api, this._connect, {this.onClose}) {
    WidgetsBinding.instance.addObserver(this);
    _foreground = _isForeground(WidgetsBinding.instance.lifecycleState);
    _watch(_api!);
  }
  ControlApi? _api;
  @override
  String? get auditScope =>
      _api is AuditPeer ? (_api as AuditPeer).auditScope : null;
  @override
  String? get credentialScope =>
      _api is CredentialPeer ? (_api as CredentialPeer).credentialScope : null;
  @override
  AuditVerifier? get historyVerifier =>
      _api is AuditPeer ? (_api as AuditPeer).historyVerifier : null;
  final Future<ControlApi> Function() _connect;
  final VoidCallback? onClose;
  Future<void>? _reconnection;
  Timer? _retry;
  int _retrySeconds = 1;
  int generation = 0;
  bool disconnected = false, _closed = false, _foreground = true;
  bool _needsAttention = false;
  Object? reconnectError;
  bool get reconnecting => _reconnection != null;
  String get connectionStatus {
    if (reconnecting) return 'Reconnecting…';
    if (_needsAttention) return '$reconnectError. Tap Reconnect to try again.';
    return 'Connection lost. Retrying automatically…';
  }

  bool _isForeground(AppLifecycleState? state) =>
      state == null ||
      state == AppLifecycleState.resumed ||
      state == AppLifecycleState.inactive;

  void _watch(ControlApi api) {
    if (api is ConnectionEvents) {
      (api as ConnectionEvents).done.then(
        (_) => _lost(api),
        onError: (Object _) => _lost(api),
      );
    }
  }

  void _lost(ControlApi api) {
    if (_closed || api != _api || disconnected) return;
    disconnected = true;
    _scheduleRetry();
    notifyListeners();
  }

  void _scheduleRetry({bool immediate = false}) {
    if (_closed ||
        !_foreground ||
        _needsAttention ||
        reconnecting ||
        !disconnected ||
        _retry != null) {
      return;
    }
    _retry = Timer(Duration(seconds: immediate ? 0 : _retrySeconds), () async {
      _retry = null;
      try {
        await reconnect();
      } catch (_) {
        // reconnect records the failure and schedules the next attempt.
      }
    });
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _foreground = _isForeground(state);
    if (!_foreground) {
      _retry?.cancel();
      _retry = null;
    } else if (state == AppLifecycleState.resumed) {
      _retry?.cancel();
      _retry = null;
      if (disconnected) {
        _scheduleRetry(immediate: true);
      } else {
        // Detect a stale connection immediately after Android resumes the app.
        request({'method': 'status'})
            .catchError((Object _) => <String, dynamic>{});
      }
    }
  }

  @override
  Future<Map<String, dynamic>> request(Map<String, dynamic> body) async {
    final api = _api;
    if (_closed || disconnected || reconnecting || api == null) {
      throw const ConnectionLost();
    }
    try {
      final result = await api.request(body);
      if (_closed || api != _api) throw const ConnectionLost();
      _retrySeconds = 1;
      return result;
    } on ConnectionLost {
      _lost(api);
      rethrow;
    }
  }

  bool _requiresInteraction(Object error) =>
      error is AuthenticationCancelled ||
      error is SSHAuthFailError ||
      error is SSHHostkeyError ||
      error is SSHKeyDecodeError ||
      error is StateError ||
      error is FormatException ||
      error is UnsupportedError ||
      error is PlatformException ||
      (error is SSHInternalError && _requiresInteraction(error.error)) ||
      (error is SSHAuthAbortError &&
          error.reason != null &&
          _requiresInteraction(error.reason!));

  Future<void> reconnect() {
    if (_closed) return Future.error(const ConnectionLost());
    if (_reconnection != null) return _reconnection!;
    _retry?.cancel();
    _retry = null;
    _needsAttention = false;
    reconnectError = null;
    final done = Completer<void>();
    _reconnection = done.future;
    disconnected = true;
    notifyListeners();
    () async {
      try {
        final old = _api;
        _api = null;
        await old?.close();
        if (_closed) throw const ConnectionLost();
        final next = await _connect();
        if (_closed) {
          await next.close();
          throw const ConnectionLost();
        }
        _api = next;
        _watch(next);
        disconnected = false;
        generation++;
        done.complete();
      } catch (error, stack) {
        reconnectError = error;
        _needsAttention = _requiresInteraction(error);
        _retrySeconds = (_retrySeconds * 2).clamp(1, 30);
        done.completeError(error, stack);
      } finally {
        _reconnection = null;
        if (!_closed) {
          _scheduleRetry();
          notifyListeners();
        }
      }
    }();
    return done.future;
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    WidgetsBinding.instance.removeObserver(this);
    _retry?.cancel();
    _retry = null;
    onClose?.call();
    final api = _api;
    _api = null;
    await api?.close();
  }

  @override
  void dispose() {
    unawaited(close());
    super.dispose();
  }
}

typedef AuthenticationRequest = Future<List<String>?> Function(
  SSHUserInfoRequest request,
  bool retry,
);

class PasswordChangeRequest extends SSHUserInfoRequest {
  PasswordChangeRequest(String instruction)
    : super('Change SSH password', instruction, [
        SSHUserInfoPrompt('Current password', false),
        SSHUserInfoPrompt('New password', false),
        SSHUserInfoPrompt('Confirm new password', false),
      ]);
}

class AuthenticationCancellation {
  final _cancelled = Completer<void>();
  bool get isCancelled => _cancelled.isCompleted;
  Future<void> get whenCancelled => _cancelled.future;
  void cancel() {
    if (!isCancelled) _cancelled.complete();
  }
}

class AuthenticationCancelled implements Exception {
  const AuthenticationCancelled();
  @override
  String toString() => 'Authentication cancelled';
}

class SshControl
    implements ControlApi, ConnectionEvents, AuditPeer, CredentialPeer {
  SshControl._(
    this._ssh,
    this.profile,
    this._tunnel,
    this.auditScope,
    this._clientInfo,
  );
  final SSHClient _ssh;
  final Map<String, String> _clientInfo;
  static final auditDevice = AuditDevice(const SecureAuditStorage());
  @override
  final String auditScope;
  AuditVerifier? _verifier;
  @override
  AuditVerifier get historyVerifier =>
      _verifier ??= AuditVerifier(this, auditScope);
  final Profile profile;
  @override
  String get credentialScope =>
      credentialReceiverScope(auditScope, profile.executable);
  final int? _tunnel;
  bool _closed = false;
  @override
  Future<void> get done => _ssh.done;

  static Future<SshControl> connect(
    Profile profile,
    Future<bool> Function(String type, String fingerprint) verify, {
    AuthenticationRequest? onAuthenticationRequest,
    AuthenticationCancellation? cancellation,
  }) async {
    var promptForPassword =
        profile.password.isNotEmpty || onAuthenticationRequest == null;
    var retry = false;
    var submittedFailures = 0;
    while (true) {
      var submitted = false;
      var interactiveRequested = false;
      try {
        return await _connect(
          profile,
          verify,
          onAuthenticationRequest: onAuthenticationRequest,
          retry: retry,
          promptForPassword: promptForPassword,
          onSubmitted: () => submitted = true,
          onInteractiveRequest: () => interactiveRequested = true,
          cancellation: cancellation,
        );
      } on SSHAuthFailError {
        // dartssh2 requests a password before learning the server's methods.
        if (!promptForPassword && !interactiveRequested && !submitted) {
          promptForPassword = true;
          continue;
        }
        if (onAuthenticationRequest == null ||
            !submitted ||
            submittedFailures >= 2) {
          rethrow;
        }
        submittedFailures++;
        retry = true;
      }
    }
  }

  static Future<SshControl> _connect(
    Profile profile,
    Future<bool> Function(String type, String fingerprint) verify, {
    required AuthenticationRequest? onAuthenticationRequest,
    required bool retry,
    required bool promptForPassword,
    required void Function() onSubmitted,
    required void Function() onInteractiveRequest,
    AuthenticationCancellation? cancellation,
  }) async {
    int? tunnel;
    SSHClient? client;
    SSHSocket? socket;
    (Object, StackTrace)? verificationFailure;
    String hostFingerprint = '';
    var cancelled = false, active = true, savedPasswordUsed = retry;
    Future<List<String>?> ask(SSHUserInfoRequest request) async {
      if (!active) return null;
      if (request.prompts.isEmpty && onAuthenticationRequest == null) return [];
      final responses = await onAuthenticationRequest!(request, retry);
      if (!active) return null;
      if (responses == null) {
        cancelled = true;
        client?.close();
        return null;
      }
      if (request.prompts.isNotEmpty) onSubmitted();
      return responses;
    }

    try {
      final selected = <SSHIdentity>[];
      for (final id in profile.selectedKeyIds) {
        selected.addAll((await IdentityStore().get(id)).createIdentities());
      }
      if (selected.isEmpty && profile.privateKey.trim().isNotEmpty) {
        selected.addAll(
          SSHKeyPair.fromPem(
            profile.privateKey,
            profile.passphrase.isEmpty ? null : profile.passphrase,
          ),
        );
      }
      final identities = selected.isEmpty ? null : selected;
      if (profile.iroh) {
        tunnel = await IrohTransport.connect(profile.host, profile.relays);
      }
      socket = await SSHSocket.connect(
        tunnel == null ? profile.host : '127.0.0.1',
        tunnel ?? profile.port,
        timeout: const Duration(seconds: 30),
      );
      client = SSHClient(
        socket,
        username: profile.user,
        identities: identities,
        onPasswordRequest: promptForPassword
            ? () async {
                if (!active) return null;
                if (!savedPasswordUsed && profile.password.isNotEmpty) {
                  savedPasswordUsed = true;
                  onSubmitted();
                  return profile.password;
                }
                if (onAuthenticationRequest == null) return null;
                final responses = await ask(
                  SSHUserInfoRequest('SSH password', '', [
                    SSHUserInfoPrompt('Password', false),
                  ]),
                );
                return responses?.single;
              }
            : null,
        onUserInfoRequest: onAuthenticationRequest == null
            ? null
            : (request) {
                onInteractiveRequest();
                return ask(request);
              },
        onChangePasswordRequest: (prompt) async {
          if (onAuthenticationRequest == null) return null;
          final responses = await ask(PasswordChangeRequest(prompt));
          if (responses == null) return null;
          return SSHChangePasswordResponse(responses[0], responses[1]);
        },
        onVerifyHostKey: (type, fingerprint) async {
          try {
            final accepted = await verify(type, utf8.decode(fingerprint));
            if (accepted) hostFingerprint = utf8.decode(fingerprint);
            return accepted;
          } catch (error, stack) {
            verificationFailure = (error, stack);
            return false;
          }
        },
        keepAliveInterval: const Duration(seconds: 15),
      );
      await Future.any([
        client.authenticated,
        if (cancellation != null)
          cancellation.whenCancelled.then((_) {
            throw const AuthenticationCancelled();
          }),
      ]).timeout(const Duration(minutes: 2));
      return SshControl._(
        client,
        profile,
        tunnel,
        auditScopeFor(profile, hostFingerprint),
        {
          'name': 'zond-android',
          'version':
              await const MethodChannel('io.github.futpib.zond/app_info')
                  .invokeMethod<String>('version')
                  .timeout(const Duration(seconds: 5)) ??
              'unknown',
        },
      );
    } catch (_) {
      client?.close();
      if (client == null) socket?.close();
      if (tunnel != null) await IrohTransport.disconnect(tunnel);
      if (cancelled) throw const AuthenticationCancelled();
      final failure = verificationFailure;
      if (failure != null) Error.throwWithStackTrace(failure.$1, failure.$2);
      rethrow;
    } finally {
      active = false;
    }
  }

  String get command => [
    shellQuote(profile.executable),
    if (profile.runtime.isNotEmpty) ...[
      '--runtime-dir',
      shellQuote(profile.runtime),
    ],
    '--json',
    'control',
    if (profile.config.isNotEmpty) ...['--config', shellQuote(profile.config)],
  ].join(' ');

  @override
  Future<Map<String, dynamic>> request(Map<String, dynamic> body) async {
    try {
      return await _request(
        await prepareAuditedRequest(historyVerifier, auditDevice, body),
      );
    } on TimeoutException {
      _ssh.close();
      throw const ConnectionLost();
    } catch (_) {
      if (_ssh.isClosed) throw const ConnectionLost();
      rethrow;
    }
  }

  Future<Map<String, dynamic>> _request(Map<String, dynamic> body) async {
    final session = await _ssh
        .execute(command)
        .timeout(const Duration(seconds: 15));
    Future<List<int>> bounded(Stream<Uint8List> stream) async {
      final builder = BytesBuilder(copy: false);
      await for (final bytes in stream) {
        builder.add(bytes);
        if (builder.length > 4 * 1024 * 1024) {
          session.close();
          throw StateError('Control response exceeded 4 MiB');
        }
      }
      return builder.takeBytes();
    }

    try {
      final output = Future.wait([
        bounded(session.stdout),
        bounded(session.stderr),
      ]);
      session.stdin.add(
        Uint8List.fromList(
          utf8.encode(
            '${jsonEncode({'version': 1, ...body, 'client': _clientInfo})}\n',
          ),
        ),
      );
      // A complete request is sufficient; keeping stdin open also works with SSH proxies.
      final streams = await output.timeout(const Duration(seconds: 40));
      await session.done.timeout(const Duration(seconds: 5));
      final stdout = utf8.decode(streams[0]);
      if (stdout.trim().isEmpty) {
        throw StateError(
          'SSH command failed (${session.exitCode}): ${utf8.decode(streams[1], allowMalformed: true)}',
        );
      }
      final response = jsonDecode(stdout) as Map<String, dynamic>;
      if (response['version'] != 1) {
        throw StateError('Unsupported control protocol');
      }
      if (response['ok'] != true) throw StateError(response['error'] as String);
      if (session.exitCode != 0) {
        throw StateError('Control helper exited ${session.exitCode}');
      }
      return response['result'] as Map<String, dynamic>;
    } finally {
      session.close();
    }
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    _ssh.close();
    if (_tunnel != null) await IrohTransport.disconnect(_tunnel);
  }
}
