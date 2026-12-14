import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
// The package name is set per app by make.py, so the test reaches lib/ by path.
// ignore: avoid_relative_lib_imports
import '../lib/webview_recovery.dart';

void main() {
  group('looksAlive', () {
    test('a page with elements is alive', () {
      expect(WebViewRecovery.looksAlive(1), isTrue);
      expect(WebViewRecovery.looksAlive(3.0), isTrue);
      expect(WebViewRecovery.looksAlive('2'), isTrue);
    });

    test('no body, an empty body or no answer is not', () {
      expect(WebViewRecovery.looksAlive(0), isFalse);
      expect(WebViewRecovery.looksAlive('0'), isFalse);
      expect(WebViewRecovery.looksAlive(null), isFalse);
      expect(WebViewRecovery.looksAlive('x'), isFalse);
    });
  });

  group('isAlive', () {
    test('answers from the probe', () async {
      expect(await WebViewRecovery.isAlive(() async => 4), isTrue);
      expect(await WebViewRecovery.isAlive(() async => 0), isFalse);
    });

    test('an error means the content process is gone', () async {
      expect(await WebViewRecovery.isAlive(() async => throw StateError('terminated')), isFalse);
    });

    test('no answer in time means the content process is gone', () async {
      final never = Completer<Object?>();
      expect(
        await WebViewRecovery.isAlive(() => never.future, timeout: const Duration(milliseconds: 20)),
        isFalse,
      );
    });
  });

  group('restoreUrl', () {
    const start = 'https://dev.leadzump.ai/leadzumptwo/FIN/page/bpSignIn';

    test('keeps the last web page', () {
      const last = 'https://dev.leadzump.ai/leadzumptwo/FIN/page/bpDeals?x=1';
      expect(WebViewRecovery.restoreUrl(last, start), last);
    });

    test('falls back to the start URL', () {
      expect(WebViewRecovery.restoreUrl(null, start), start);
      expect(WebViewRecovery.restoreUrl('about:blank', start), start);
      expect(WebViewRecovery.restoreUrl('blob:https://x/1', start), start);
      expect(WebViewRecovery.restoreUrl('', start), start);
    });
  });

  test('RecoveryBudget stops a rebuild loop and frees up after the window', () {
    var now = DateTime(2026, 12, 13, 10);
    final b = RecoveryBudget(max: 2, window: const Duration(minutes: 1), now: () => now);
    expect(b.take(), isTrue);
    expect(b.take(), isTrue);
    expect(b.take(), isFalse);
    now = now.add(const Duration(minutes: 2));
    expect(b.take(), isTrue);
  });
}
