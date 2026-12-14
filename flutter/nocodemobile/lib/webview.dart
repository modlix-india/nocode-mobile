import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter_inappwebview/flutter_inappwebview.dart';
import 'package:flutter_web_auth_2/flutter_web_auth_2.dart';
import 'package:dio/dio.dart';
import 'package:path_provider/path_provider.dart';
import 'package:flutter_file_dialog/flutter_file_dialog.dart';
import 'app_properties.dart';
import 'push.dart';
import 'webview_recovery.dart';

class MyWebView extends StatefulWidget {
  final String url;
  const MyWebView({super.key, required this.url});

  @override
  State<MyWebView> createState() => _MyWebViewState();
}

class _MyWebViewState extends State<MyWebView> with WidgetsBindingObserver {
  InAppWebViewController? _controller;
  final _dio = Dio();
  double? _progress; // 0..1 or null (hidden)
  String? _ua;

  // Recovery when the system ends the WebView's content process in the background
  // (blank white screen on resume, LZT-3007). See webview_recovery.dart.
  Key _webViewKey = UniqueKey();
  late String _openUrl = widget.url; // page the (re)built WebView opens
  String? _lastUrl; // last http(s) page shown
  bool _wasInBackground = false;
  bool _rebuilding = false;
  final _recoveryBudget = RecoveryBudget();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    InAppWebViewController.getDefaultUserAgent().then(
      (def) => setState(() => _ua = '$def ${AppProperties.appUserAgentTag}'),
    );
    Push.onOpen(_openFromNotification);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused || state == AppLifecycleState.hidden) {
      _wasInBackground = true;
    } else if (state == AppLifecycleState.resumed && _wasInBackground) {
      _wasInBackground = false;
      _checkPageAfterResume();
    }
  }

  /// Back from the background: if the page no longer answers (its content process was
  /// ended while the app was away), rebuild the WebView on the same page.
  Future<void> _checkPageAfterResume() async {
    await Future.delayed(WebViewRecovery.resumeSettle);
    final c = _controller;
    if (!mounted || _rebuilding || c == null) return;
    try {
      if (await c.isLoading().timeout(WebViewRecovery.probeTimeout)) return;
    } catch (_) {
      // No answer about loading either: let the probe decide.
    }
    final alive = await WebViewRecovery.isAlive(
      () => c.evaluateJavascript(source: WebViewRecovery.probeScript),
    );
    if (!alive && identical(c, _controller)) _rebuildWebView();
  }

  /// Replaces the WebView with a new one on the last page shown. A WebView whose renderer
  /// is gone cannot be reused on Android, so this builds a new one instead of reloading.
  /// Cookies and local storage are kept, so the user stays signed in.
  void _rebuildWebView() {
    if (!mounted || _rebuilding || !_recoveryBudget.take()) return;
    setState(() {
      _rebuilding = true;
      _openUrl = WebViewRecovery.restoreUrl(_lastUrl, widget.url);
      _controller = null;
      _webViewKey = UniqueKey();
    });
  }

  void _rememberUrl(WebUri? url) {
    final s = url?.toString();
    if (s != null && WebViewRecovery.restoreUrl(s, '') == s) _lastUrl = s;
  }

  /// Opens a tapped notification's page in the WebView (only pages of this app).
  Future<void> _openFromNotification(String url) async {
    final target = Push.resolve(url);
    if (target == null) return;
    await _controller?.loadUrl(urlRequest: URLRequest(url: WebUri(target.toString())));
  }

  void _toast(String msg) =>
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));

  Future<Map<String, String>> _cookieHeader(Uri url) async {
    final cookies = await CookieManager.instance().getCookies(
      url: WebUri(url.toString()),
    );
    if (cookies.isEmpty) return {};
    return {'Cookie': cookies.map((c) => '${c.name}=${c.value}').join('; ')};
    // Add other auth headers if your backend uses tokens:
    // return {'Cookie': cookieStr, 'Authorization': 'Bearer ...'};
  }

  String _inferName(String url, [String? suggested]) {
    if (suggested != null && suggested.trim().isNotEmpty) return suggested;
    final u = Uri.parse(url);
    final last = (u.pathSegments.isNotEmpty ? u.pathSegments.last : '').trim();
    return (last.isEmpty) ? 'file.bin' : last;
  }

  /// Streams the URL to a temp file, then shows a native "Save to..." dialog.
  Future<void> _downloadThenSave(String url, {String? suggestedName}) async {
    final headers = await _cookieHeader(Uri.parse(url));
    final filename = _inferName(url, suggestedName);

    // 1) Stream to a temp file (memory-safe for 10s of MB)
    final tmpDir = await getTemporaryDirectory();
    final tmpPath = '${tmpDir.path}/$filename';
    final file = File(tmpPath);
    if (file.existsSync()) await file.delete();

    setState(() => _progress = 0);
    try {
      final resp = await _dio.get<ResponseBody>(
        url,
        options: Options(
          responseType: ResponseType.stream,
          headers: headers,
          followRedirects: true,
        ),
      );

      final sink = file.openWrite();
      final total = resp.data?.contentLength ?? -1;
      int received = 0;

      await for (final chunk in resp.data!.stream) {
        received += chunk.length;
        sink.add(chunk);
        if (total > 0) setState(() => _progress = received / total);
      }
      await sink.close();
    } finally {
      if (mounted) setState(() => _progress = null);
    }

    // 2) Let the user pick a destination (Android SAF / iOS Files)
    final savedPath = await FlutterFileDialog.saveFile(
      params: SaveFileDialogParams(sourceFilePath: tmpPath, fileName: filename),
    );

    if (savedPath == null) {
      _toast('Save cancelled');
      return;
    }

    _toast('Saved to: $savedPath');

    // Optional: open the file right away
    // await OpenFilex.open(savedPath);
  }

  // (Optional) intercept “blob:” URLs created by JS
  static const _blobHook = r'''
    (function() {
      if (window.__blobHookInstalled) return; window.__blobHookInstalled = true;
      async function fetchBlobAsUrl(url, name) {
        try {
          const res = await fetch(url);
          const blob = await res.blob();
          const arrayBuffer = await blob.arrayBuffer();
          const bytes = new Uint8Array(arrayBuffer);
          let binary = '';
          const chunk = 0x8000;
          for (let i = 0; i < bytes.length; i += chunk) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
          }
          const b64 = btoa(binary);
          if (window.flutter_inappwebview?.callHandler) {
            await window.flutter_inappwebview.callHandler('saveBase64File', b64, name || 'file.bin');
          }
        } catch (e) { console.error('blob save failed', e); }
      }
      document.addEventListener('click', function(e) {
        const a = e.target.closest('a'); if (!a) return;
        const href = a.getAttribute('href') || '';
        const dl = a.getAttribute('download') || '';
        if (href.startsWith('blob:')) { e.preventDefault(); fetchBlobAsUrl(href, dl); }
      }, true);
    })();
  ''';

  Future<void> _saveBase64(String base64, String fileName) async {
    // Write to temp, then let user pick final location
    final tmpDir = await getTemporaryDirectory();
    final tmpPath =
        '${tmpDir.path}/${fileName.isNotEmpty ? fileName : 'file.bin'}';
    final f = File(tmpPath);
    await f.writeAsBytes(const Base64Decoder().convert(base64));
    final savedPath = await FlutterFileDialog.saveFile(
      params: SaveFileDialogParams(sourceFilePath: tmpPath, fileName: fileName),
    );
    if (savedPath != null) _toast('Saved to: $savedPath');
  }

  /// True for the authzump social-register entry point. The web app navigates
  /// here (window.location) when the user taps "Sign in with Google/Meta"; this
  /// is the one hop that must happen in a real browser, not the WebView.
  bool _isSocialLoginEvoke(WebUri? url) {
    if (url == null) return false;
    return url.path.endsWith('/api/security/clients/socialRegister/evoke');
  }

  /// Runs the social-login OAuth flow in the system browser
  /// (ASWebAuthenticationSession on iOS / Chrome Custom Tabs on Android), then
  /// replays the resulting social profile back into the WebView so the existing
  /// web SocialLogin logic completes the session in-app.
  ///
  /// Flow: the backend's /socialRegister/callback 302-redirects to whatever
  /// `redirectUrl` we pass, carrying the social profile (sessionId, emailId, …)
  /// as query params. We pass our own custom scheme so the browser hands control
  /// back to the app, then re-apply those params onto the *original* in-app page
  /// the user came from and load it in the WebView.
  Future<void> _handleSocialLogin(WebUri evokeUrl) async {
    // Where the web flow wanted to land back (the in-app page that initiated
    // login). Fall back to the current page, then to the start URL.
    final originalRedirect =
        evokeUrl.queryParameters['redirectUrl'] ??
        (await _controller?.getUrl())?.toString() ??
        AppProperties.startURL;

    // Point the backend's final redirect at our custom scheme so the system
    // browser returns control to the app instead of staying in the browser.
    final scheme = AppProperties.ssoCallbackScheme;
    final browserUrl = evokeUrl.replace(
      queryParameters: {
        ...evokeUrl.queryParameters,
        'redirectUrl': '$scheme://sso-callback',
      },
    );

    String callbackRaw;
    try {
      callbackRaw = await FlutterWebAuth2.authenticate(
        url: browserUrl.toString(),
        callbackUrlScheme: scheme,
      );
    } catch (e) {
      // User cancelled / closed the browser, or no compatible browser.
      _toast('Sign-in cancelled');
      return;
    }

    // Merge the social profile params the backend appended onto the original
    // in-app page, then load it so the web SocialLogin logic finishes login.
    final callback = Uri.parse(callbackRaw);
    final target = Uri.parse(originalRedirect);
    final merged = <String, String>{...target.queryParameters};
    callback.queryParameters.forEach((k, v) {
      if (k != 'redirectUrl') merged[k] = v;
    });
    final finalUrl = target.replace(queryParameters: merged);

    await _controller?.loadUrl(
      urlRequest: URLRequest(url: WebUri(finalUrl.toString())),
    );
  }

  bool _looksLikeFileUrl(String u) => RegExp(
    r'\.(pdf|docx?|xlsx?|pptx?|zip|rar|7z|png|jpe?g|gif|mp4|apk)$',
    caseSensitive: false,
  ).hasMatch(u);

  @override
  Widget build(BuildContext context) {
    if (_ua == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    return Scaffold(
      // Prevent screen from resizing when keyboard appears
      resizeToAvoidBottomInset: false,
      // Keep the page out of the status bar, notch and gesture bar. Apps built for
      // Android 15 (targetSdk 35) are drawn edge to edge, so without this the web
      // page's top bar sat under the phone's clock and battery icons (QA-0165).
      body: SafeArea(
        child: Stack(
          children: [
            InAppWebView(
              key: _webViewKey,
              initialUrlRequest: URLRequest(url: WebUri(_openUrl)),
              initialSettings: InAppWebViewSettings(
                userAgent: _ua,
                applicationNameForUserAgent: AppProperties.appUserAgentTag,
                javaScriptEnabled: true,
                allowsInlineMediaPlayback: true,
                useOnDownloadStart: true,
                // Required on Android for shouldOverrideUrlLoading to fire (used for
                // file downloads and for intercepting the social-login redirect).
                useShouldOverrideUrlLoading: true,
                // Prevent auto-zoom on iOS when input fields are focused
                minimumZoomScale: Platform.isIOS ? 1.0 : null,
                maximumZoomScale: Platform.isIOS ? 1.0 : null,
                // Prevent viewport from resizing when keyboard appears on iOS
                disableVerticalScroll: false,
                disableHorizontalScroll: false,
                // Android: hand a dead renderer to onRenderProcessGone instead of the
                // system killing the whole app.
                useOnRenderProcessGone: true,
              ),
              // iOS: the system ended the page's web content process (often while the app
              // was in the background); WKWebView would stay blank white.
              onWebContentProcessDidTerminate: (c) => _rebuildWebView(),
              // Android: the page's renderer crashed or was killed to free memory.
              onRenderProcessGone: (c, detail) => _rebuildWebView(),
              onUpdateVisitedHistory: (c, url, isReload) => _rememberUrl(url),
              onWebViewCreated: (c) async {
                _controller = c;
                _rebuilding = false;

                // Push: the web app asks for the device and registers it itself.
                c.addJavaScriptHandler(
                  handlerName: 'pushRegister',
                  callback: (args) async {
                    final a = args.isNotEmpty && args[0] is Map ? args[0] as Map : const {};
                    return Push.register(a['prompt'] == true);
                  },
                );
                c.addJavaScriptHandler(handlerName: 'pushStatus', callback: (_) => Push.status());
                c.addJavaScriptHandler(handlerName: 'pushToken', callback: (_) => Push.token());

                // The app was started by tapping a notification.
                final opened = await Push.initialUrl();
                if (opened != null) await _openFromNotification(opened);

                // For blob: URLs
                c.addJavaScriptHandler(
                  handlerName: 'saveBase64File',
                  callback: (args) async {
                    final b64 = args[0] as String;
                    final name = (args.length > 1
                        ? args[1] as String
                        : 'file.bin');
                    await _saveBase64(b64, name);
                  },
                );
              },
              onLoadStop: (c, url) async {
                _rememberUrl(url);
                // Inject viewport meta tag to prevent zoom and keyboard shifting on iOS
                if (Platform.isIOS) {
                  await c.evaluateJavascript(
                    source: '''
                  (function() {
                    // Remove existing viewport meta tag if any
                    var existingViewport = document.querySelector('meta[name="viewport"]');
                    if (existingViewport) {
                      existingViewport.remove();
                    }
                    
                    // Create and add new viewport meta tag with zoom prevention
                    var viewport = document.createElement('meta');
                    viewport.name = 'viewport';
                    viewport.content = 'width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no';
                    document.getElementsByTagName('head')[0].appendChild(viewport);
                    
                    // Track keyboard state and scroll position
                    var keyboardVisible = false;
                    var scrollBeforeKeyboard = 0;
                    var isUserScrolling = false;
                    var scrollTimeout = null;
                    
                    // Detect when user is actively scrolling
                    var scrollStartY = window.scrollY;
                    window.addEventListener('touchstart', function() {
                      scrollStartY = window.scrollY;
                      isUserScrolling = true;
                      if (scrollTimeout) clearTimeout(scrollTimeout);
                      scrollTimeout = setTimeout(function() {
                        isUserScrolling = false;
                      }, 150);
                    });
                    
                    // Only prevent unwanted shifts when keyboard appears, not during normal navigation
                    if (window.visualViewport) {
                      var initialViewportHeight = window.visualViewport.height;
                      
                      window.visualViewport.addEventListener('resize', function() {
                        var currentHeight = window.visualViewport.height;
                        var heightDiff = initialViewportHeight - currentHeight;
                        
                        // Keyboard appeared (viewport got smaller)
                        if (heightDiff > 150 && !keyboardVisible) {
                          keyboardVisible = true;
                          scrollBeforeKeyboard = window.scrollY;
                          // Only prevent shift if we're at the top and iOS tries to shift down
                          if (scrollBeforeKeyboard === 0) {
                            // Prevent the initial unwanted shift
                            setTimeout(function() {
                              if (window.scrollY > 0 && !isUserScrolling) {
                                window.scrollTo(0, 0);
                              }
                            }, 50);
                          }
                        }
                        // Keyboard disappeared (viewport got larger)
                        else if (heightDiff < -150 && keyboardVisible) {
                          keyboardVisible = false;
                        }
                      });
                    }
                    
                    // Prevent zoom on input focus (without interfering with navigation)
                    document.addEventListener('focusin', function(e) {
                      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') {
                        // Only prevent zoom, don't interfere with scroll position
                        setTimeout(function() {
                          document.body.style.zoom = 1.0;
                          if (window.visualViewport) {
                            window.visualViewport.scale = 1.0;
                          }
                        }, 100);
                      }
                    });
                  })();
                ''',
                  );
                }

                await c.evaluateJavascript(source: _blobHook);
              },

              // Direct downloads (Content-Disposition etc.)
              onDownloadStartRequest: (controller, request) async {
                await _downloadThenSave(
                  request.url.toString(),
                  suggestedName: request.suggestedFilename,
                );
              },

              // Intercept common file extensions
              shouldOverrideUrlLoading: (controller, action) async {
                final u = action.request.url?.toString() ?? '';

                // Social login (Google/Meta) cannot run inside an embedded WebView —
                // Google blocks it with "403 disallowed_useragent". Hand the OAuth
                // flow to the system browser and replay the result into the WebView.
                if (_isSocialLoginEvoke(action.request.url)) {
                  _handleSocialLogin(action.request.url!);
                  return NavigationActionPolicy.CANCEL;
                }

                if (_looksLikeFileUrl(u)) {
                  await _downloadThenSave(u);
                  return NavigationActionPolicy.CANCEL;
                }
                return NavigationActionPolicy.ALLOW;
              },
            ),

            if (_progress != null)
              Positioned(
                left: 0,
                right: 0,
                bottom: 0,
                child: LinearProgressIndicator(
                  value: _progress == 0 ? null : _progress,
                ),
              ),
          ],
        ),
      ),
    );
  }
}
