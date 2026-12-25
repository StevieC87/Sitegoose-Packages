/// Screens, events, purchases and errors from a Flutter app, in SiteGoose.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'src/client.dart';

class _Preferences implements Store {
  @override
  Future<String?> read(String key) async => (await SharedPreferences.getInstance()).getString(key);
  @override
  Future<void> write(String key, String value) async => (await SharedPreferences.getInstance()).setString(key, value);
  @override
  Future<void> remove(String key) async => (await SharedPreferences.getInstance()).remove(key);
}

final HttpClient _http = HttpClient()..connectionTimeout = const Duration(seconds: 10);

Future<Answer> _send(Uri url, String body) async {
  try {
    return await () async {
      final request = await _http.postUrl(url);
      request.headers.contentType = ContentType.json;
      request.add(utf8.encode(body));
      final response = await request.close();
      await response.drain<void>();
      return Answer(response.statusCode, retryAfter: int.tryParse(response.headers.value('retry-after') ?? '') ?? 0);
    }()
        .timeout(const Duration(seconds: 20));
  } catch (_) {
    return const Answer(0);
  }
}

Json _device() {
  final dispatcher = WidgetsBinding.instance.platformDispatcher;
  final display = dispatcher.views.firstOrNull?.display;
  final size = display == null || display.devicePixelRatio == 0 ? Size.zero : display.size / display.devicePixelRatio;
  // "Version 19.0 (Build 23A344)" on an iPhone. Android's text is the build's
  // own and names no version people know, so only a leading number is kept.
  final version = RegExp(r'(?:^|Version )(\d+(?:\.\d+)*)').firstMatch(Platform.operatingSystemVersion)?.group(1) ?? '';
  return {
    'os_version': version,
    'model': '',
    'width': size.width.round(),
    'height': size.height.round(),
    'language': dispatcher.locale.toLanguageTag(),
    'tablet': min(size.width, size.height) >= 600,
  };
}

/// Your app's analytics. Call [init] once in `main()`, then the rest anywhere.
abstract final class SiteGoose {
  static Client? _client;

  /// [siteId] and [endpoint] are in SiteGoose under Site settings →
  /// Installation → Mobile apps, where the app's bundle ID ([iosAppId]) and
  /// package name ([androidAppId]) must be listed first.
  ///
  /// [errors] reports errors nothing caught. [captureError] works either way.
  static Future<void> init({
    required String siteId,
    required String endpoint,
    String? iosAppId,
    String? androidAppId,
    String appVersion = '',
    bool errors = true,
    bool debug = kDebugMode,
  }) async {
    if (_client != null) return;
    // Only phones: a web or desktop build of the same app sends nothing.
    if (kIsWeb || !(Platform.isIOS || Platform.isAndroid)) return;
    WidgetsFlutterBinding.ensureInitialized();
    final client = _client = Client(
      siteId: siteId,
      appId: (Platform.isIOS ? iosAppId : androidAppId) ?? '',
      endpoint: endpoint,
      platform: Platform.isIOS ? 'ios' : 'android',
      appVersion: appVersion,
      device: _device,
      send: _send,
      store: _Preferences(),
      log: debug ? (text) => debugPrint('[sitegoose] $text') : null,
    );
    AppLifecycleListener(onShow: () => client.inFront(true), onHide: () => client.inFront(false));
    if (errors) _catchErrors(client);
  }

  // The handlers that were there still run after ours.
  static void _catchErrors(Client client) {
    final flutterError = FlutterError.onError;
    FlutterError.onError = (details) {
      if (!details.silent) client.captureError(details.exception, details.stack, kind: 'error');
      flutterError?.call(details);
    };
    final platformError = PlatformDispatcher.instance.onError;
    PlatformDispatcher.instance.onError = (error, stack) {
      client.captureError(error, stack, kind: 'error');
      return platformError?.call(error, stack) ?? false;
    };
  }

  /// A screen opened. [SiteGooseObserver] calls this for named routes.
  static void screen(String name, {String? title}) => _client?.screen(name, title: title);

  static void track(
    String name, {
    String? label,
    Object? value,
    String? variant,
    num? amount,
    String? currency,
    Map<String, Object?>? properties,
  }) =>
      _client?.track(name, {'label': label, 'value': value, 'variant': variant, 'amount': amount, 'currency': currency, 'properties': properties});

  /// An order. [orderId] is your own order number, so the same order sent
  /// twice counts once. An item has a name or sku, and a quantity and price.
  static void purchase({
    String? orderId,
    required num amount,
    required String currency,
    String? coupon,
    num? subtotal,
    num? discount,
    num? shipping,
    num? tax,
    List<Map<String, Object?>>? items,
    Map<String, Object?>? properties,
  }) =>
      _client?.track('purchase', {
        'transaction_id': orderId,
        'amount': amount,
        'currency': currency,
        'coupon': coupon,
        'subtotal': subtotal,
        'discount': discount,
        'shipping': shipping,
        'tax': tax,
        'items': items,
        'properties': properties,
      });

  /// Your own ID for the signed-in person, never an email. Works after
  /// `setConsent(true)`.
  static void identify(String userId, {Map<String, Object?>? traits}) => _client?.identify(userId, traits);

  /// An error your code caught.
  static void captureError(Object error, [StackTrace? stack]) => _client?.captureError(error, stack);

  /// A link the app was opened with: its utm_ tags become the visit's campaign.
  static void openedFrom(Uri? link) => _client?.openedFrom(link);

  /// The person's answer to your consent question. After a yes, returning
  /// people are recognised, [identify] works, and events that couldn't be sent
  /// are kept on the phone. A no removes everything stored.
  static Future<void> setConsent(bool agreed) async => _client?.setConsent(agreed);

  /// False: count and send nothing. Remember the choice in your app and call
  /// this on each start.
  static void setEnabled(bool on) => _client?.setEnabled(on);

  /// Send what is waiting now.
  static Future<void> flush() async => _client?.flush();
}

/// Counts a screen each time a page opens or is come back to. Add it to
/// `navigatorObservers`. Dialogs, menus and sheets aren't screens, nor are
/// routes without a name (see [nameOf]).
class SiteGooseObserver extends NavigatorObserver {
  SiteGooseObserver({this.nameOf});

  /// The screen's name, when the route's own isn't the one you want.
  final String? Function(Route<dynamic> route)? nameOf;

  void _report(Route<dynamic>? route) {
    if (route is! PageRoute) return;
    final name = nameOf != null ? nameOf!(route) : route.settings.name;
    if (name == null || name.isEmpty) return;
    SiteGoose.screen(name == '/' ? 'Home' : name);
  }

  @override
  void didPush(Route<dynamic> route, Route<dynamic>? previousRoute) => _report(route);

  @override
  void didPop(Route<dynamic> route, Route<dynamic>? previousRoute) {
    // Closing a dialog comes back to a page that never left.
    if (route is PageRoute) _report(previousRoute);
  }

  @override
  void didReplace({Route<dynamic>? newRoute, Route<dynamic>? oldRoute}) => _report(newRoute);
}
