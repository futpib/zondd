import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:zondd_control/control.dart';
import 'package:zondd_control/history.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  final fixture = jsonDecode(
    const String.fromEnvironment('ZONDD_FIXTURE'),
  ) as Map<String, dynamic>;
  for (final iroh in [false, true]) {
    testWidgets(
      'retained history recovery and signed decisions over ${iroh ? 'Iroh' : 'SSH'}',
      (tester) async {
        final profile = Profile(
          name: 'Retention fixture',
          host: fixture[iroh ? 'endpoint' : 'host'],
          iroh: iroh,
          port: fixture['port'],
          user: fixture['user'],
          privateKey: fixture['key'],
          executable: fixture['executable'],
          runtime: fixture['runtime'],
          config: fixture['config'],
        );
        final api = await SshControl.connect(
          profile,
          (_, fp) async => fp == fixture['fingerprint'],
        );
        const storage = FlutterSecureStorage();
        final key = 'audit:checkpoint:${api.auditScope}';
        final saved = jsonEncode({
          'checkpoint': fixture['expiredCheckpoint'],
          'legacy_through_sequence': 0,
        });
        await storage.write(key: key, value: saved);
        Future<void> visible(Finder finder) async {
          for (var i = 0; i < 400 && finder.evaluate().isEmpty; i++) {
            await tester.pump(const Duration(milliseconds: 100));
          }
          expect(finder, findsWidgets);
          await tester.ensureVisible(finder.first);
        }

        try {
          await tester.pumpWidget(
            MaterialApp(
              home: Scaffold(body: HistoryPage(api: api)),
            ),
          );
          await visible(find.text('Trust retained history'));
          expect(await storage.read(key: key), saved);
          await tester.tap(find.text('Trust retained history'));
          await tester.pumpAndSettle();
          await tester.tap(find.text('Cancel'));
          await tester.pumpAndSettle();
          expect(await storage.read(key: key), saved);
          await tester.tap(find.text('Trust retained history'));
          await tester.pumpAndSettle();
          await tester.tap(
            find.widgetWithText(FilledButton, 'Trust retained history'),
          );
          await visible(
            find.textContaining('Activity matches phone checkpoint'),
          );
          expect(
            find.textContaining('Verification covers retained history only'),
            findsOneWidget,
          );
          expect(
            jsonDecode(
              (await storage.read(key: key))!,
            )['checkpoint']['sequence'],
            greaterThan(fixture['expiredCheckpoint']['sequence']),
          );
          final config = await api.request({'method': 'read_config'});
          await api.request({
            'method': 'reload_config',
            'revision': config['revision'],
          });
          await api.historyVerifier.sync();
          expect(
            api.historyVerifier.events.values.any(
              (event) => event['action'] == 'signed_decision',
            ),
            isTrue,
          );
          final exported = await api.historyVerifier.export(
            SshControl.auditDevice,
          );
          expect(exported['version'], 2);
          expect(exported['range']['after'], greaterThan(0));
        } finally {
          await tester.pumpWidget(const SizedBox.shrink());
          await storage.delete(key: key);
          await storage.delete(key: 'audit:receipts:${api.auditScope}');
          await api.close();
        }
      },
    );
  }
}
