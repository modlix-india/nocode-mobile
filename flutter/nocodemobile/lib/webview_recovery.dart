/// Bringing the page back after the phone threw the WebView's page away.
///
/// While the app sits in the background the system may end the WebView's web content
/// process to free memory (iOS: webViewWebContentProcessDidTerminate, Android:
/// onRenderProcessGone). WKWebView then stays an empty white view until the app is force
/// closed. The shell rebuilds the WebView on the last page it showed when that happens, and
/// on resume it asks the page whether it is still there. Cookies and local storage live
/// outside the content process, so the sign-in survives the rebuild.
class WebViewRecovery {
  /// Number of elements under the body; a live Modlix page always has its app root there.
  static const String probeScript =
      '(function(){return document.body ? document.body.childElementCount : 0;})()';

  /// How long a live page gets to answer the probe.
  static const Duration probeTimeout = Duration(seconds: 4);

  /// Wait after resume before probing, so the WebView is attached and painting again.
  static const Duration resumeSettle = Duration(milliseconds: 600);

  /// True when the probe's answer shows a page with content.
  static bool looksAlive(Object? probeResult) {
    if (probeResult is num) return probeResult > 0;
    if (probeResult is String) return (num.tryParse(probeResult.trim()) ?? 0) > 0;
    return false;
  }

  /// Runs [evaluate] (the probe script) and says whether the page answered with content.
  /// An error, no answer or a timeout means the content process is gone.
  static Future<bool> isAlive(
    Future<Object?> Function() evaluate, {
    Duration timeout = probeTimeout,
  }) async {
    try {
      return looksAlive(await evaluate().timeout(timeout));
    } catch (_) {
      return false;
    }
  }

  /// The page to open in the rebuilt WebView: the last http(s) page shown, else the start URL.
  static String restoreUrl(String? lastUrl, String startUrl) {
    if (lastUrl == null) return startUrl;
    final u = Uri.tryParse(lastUrl);
    if (u != null && (u.scheme == 'https' || u.scheme == 'http') && u.host.isNotEmpty) {
      return lastUrl;
    }
    return startUrl;
  }
}

/// Stops a rebuild loop when the page itself keeps killing the content process: at most
/// [max] rebuilds within [window].
class RecoveryBudget {
  RecoveryBudget({
    this.max = 3,
    this.window = const Duration(minutes: 1),
    DateTime Function()? now,
  }) : _now = now ?? DateTime.now;

  final int max;
  final Duration window;
  final DateTime Function() _now;
  final List<DateTime> _recent = [];

  /// True (and counted) when one more rebuild is allowed now.
  bool take() {
    final t = _now();
    _recent.removeWhere((d) => t.difference(d) > window);
    if (_recent.length >= max) return false;
    _recent.add(t);
    return true;
  }
}
