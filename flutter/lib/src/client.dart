// The whole client, with nothing from Flutter in it: sitegoose_flutter.dart
// hands it the phone's details, so it can be tested on its own. The wire format
// is sdk/protocols/app.md; sdk/react-native/src/client.js is the same client in
// JavaScript, so a rule changed here changes there.
import 'dart:async';
import 'dart:convert';
import 'dart:math';

const _batchSize = 50;
const _queueMax = 1000;
const _sendEvery = Duration(seconds: 10);
const _retryFirst = Duration(seconds: 10);
const _retryMax = Duration(minutes: 5);
const _visitGap = Duration(minutes: 30);
// The collector refuses anything older.
const _lateMax = Duration(hours: 72);
// A longer stay on one screen is a phone left on the table.
const _engagedMax = Duration(minutes: 30);
const _errorsPerScreen = 10;
const _crumbsMax = 20;

const _consentKey = 'sitegoose.consent';
const _visitorKey = 'sitegoose.visitor';
const _queueKey = 'sitegoose.queue';

final _random = Random.secure();

String uuid() {
  final bytes = List<int>.generate(16, (_) => _random.nextInt(256));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  final hex = bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
  return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
}

/// The utm_ tags of a link the app was opened with, or null.
Map<String, String>? campaignOf(Uri? link) {
  if (link == null) return null;
  final Map<String, String> query;
  try {
    query = link.queryParameters;
  } catch (_) {
    return null; // badly encoded
  }
  final campaign = {
    for (final key in ['source', 'medium', 'campaign', 'term', 'content'])
      if ((query['utm_$key'] ?? '').trim().isNotEmpty) key: query['utm_$key']!.trim(),
  };
  return campaign.isEmpty ? null : campaign;
}

/// What the client keeps on the phone, after consent only.
abstract class Store {
  Future<String?> read(String key);
  Future<void> write(String key, String value);
  Future<void> remove(String key);
}

/// The server's answer. status 0: there was none.
class Answer {
  const Answer(this.status, {this.retryAfter = 0});
  final int status;
  final int retryAfter;
}

typedef Send = Future<Answer> Function(Uri url, String body);
typedef Json = Map<String, Object?>;

class Client {
  Client({
    required this.siteId,
    required this.appId,
    required String endpoint,
    required this.platform,
    required this.device,
    required this.send,
    required this.store,
    this.appVersion = '',
    this.log,
    DateTime Function()? now,
  })  : _now = now ?? DateTime.now,
        _url = Uri.tryParse('${endpoint.replaceFirst(RegExp(r'/+$'), '')}/collectanalytics/app'),
        _ready = siteId.isNotEmpty && appId.isNotEmpty && endpoint.isNotEmpty {
    _enabled = _ready;
    if (!_ready) log?.call('siteId, endpoint and an app ID for $platform are required: nothing is sent');
    _writes = _restored = _restore();
  }

  final String siteId;
  final String appId;
  final String appVersion;
  final String platform;
  final Json Function() device;
  final Send send;
  final Store store;
  final void Function(String text)? log;
  final DateTime Function() _now;
  final Uri? _url;
  final bool _ready;

  late final Future<void> _restored;
  bool _enabled = false;
  bool _consent = false;
  bool _refused = false;
  String _visitor = '';
  List<Json> _queue = [];
  String _session = '';
  DateTime _lastActive = DateTime.fromMillisecondsSinceEpoch(0);
  String? _screen;
  String _title = '';
  Map<String, String>? _campaign; // of a link, waiting for the visit's next screen
  DateTime? _visibleSince; // when the current screen came into view, null in the background
  int _screenErrors = 0;
  final List<({String type, String text, DateTime at})> _crumbs = [];
  Timer? _timer;
  Future<void>? _sending;
  int _failures = 0;
  DateTime _waitUntil = DateTime.fromMillisecondsSinceEpoch(0);

  // One write at a time, in the order asked for, so an old copy of the queue
  // can't land on a newer one. Storage that fails costs the queue its safety
  // and nothing else.
  Future<void> _writes = Future.value();
  Future<void> _write(Future<void> Function() work) =>
      _writes = _writes.then((_) => work()).catchError((Object _) => log?.call('could not write to storage'));

  // Kept on the phone only once the person agreed. Many changes in a row are
  // one write, of the queue as it then is.
  bool _writing = false;
  Future<void> _keepQueue() {
    if (!_consent || _writing) return _writes;
    _writing = true;
    return _write(() async {
      _writing = false;
      if (_consent) await store.write(_queueKey, jsonEncode(_queue));
    });
  }

  // What an earlier run left: consent, the visitor and events never sent.
  // Nothing is sent or written before it is read: the first batch has its
  // visitor, and an app that says setConsent(true) on every start doesn't
  // write over what was waiting.
  Future<void> _restore() async {
    try {
      final saved = await store.read(_consentKey);
      if (_refused || saved != 'yes') return;
      final id = await store.read(_visitorKey);
      final kept = await store.read(_queueKey);
      if (_refused) return;
      _consent = true;
      _visitor = id ?? uuid();
      if (id == null) _write(() => store.write(_visitorKey, _visitor));
      final old = jsonDecode(kept ?? '[]');
      if (old is List && _enabled) {
        _queue = [...old.whereType<Map<String, dynamic>>().map(Json.from), ..._queue];
        _trim();
      }
      _keepQueue();
    } catch (_) {
      log?.call('could not read storage');
    } finally {
      if (_consent && _visitor.isEmpty) _visitor = uuid();
    }
  }

  void _trim() {
    if (_queue.length > _queueMax) _queue = _queue.sublist(_queue.length - _queueMax);
  }

  void _schedule() {
    if (_timer != null || _queue.isEmpty || !_enabled) return;
    final wait = _waitUntil.difference(_now());
    _timer = Timer(wait > _sendEvery ? wait : _sendEvery, () {
      _timer = null;
      flush();
    });
  }

  void _push(Json event) {
    _queue.add({
      'id': uuid(),
      'session_id': _session,
      'at': _now().toUtc().toIso8601String(),
      'screen': _screen ?? 'Home',
      ...event,
    });
    _trim();
    _keepQueue();
    if (_queue.length >= _batchSize && !_now().isBefore(_waitUntil)) {
      flush();
    } else {
      _schedule();
    }
  }

  void _crumb(String type, String text) {
    _crumbs.add((type: type, text: text, at: _now()));
    if (_crumbs.length > _crumbsMax) _crumbs.removeAt(0);
  }

  // Time on the screen since it came into view or was last counted.
  void _countEngaged() {
    final since = _visibleSince;
    if (since == null || _screen == null) return;
    final now = _now();
    _visibleSince = now;
    final spent = now.difference(since);
    if (spent.inMilliseconds < 1000) return;
    _push({'type': 'engagement', 'engaged_ms': (spent > _engagedMax ? _engagedMax : spent).inMilliseconds});
  }

  void _recordScreen() {
    _push({'type': 'screen', if (_title.isNotEmpty) 'title': _title, if (_campaign != null) 'campaign': _campaign});
    _campaign = null;
    _screenErrors = 0;
  }

  // The visit this moment belongs to: a new one after 30 quiet minutes. It
  // starts with the screen that is open, or it would have no page to count.
  void _touch({bool screenFollows = false}) {
    final now = _now();
    final fresh = _session.isEmpty || now.difference(_lastActive) > _visitGap;
    _lastActive = now;
    if (!fresh) return;
    _session = uuid();
    if (_visibleSince != null) _visibleSince = now;
    if (_screen != null && !screenFollows) _recordScreen();
  }

  // Analytics must never be what breaks the app.
  void _guard(void Function() work) {
    if (!_enabled) return;
    try {
      work();
    } catch (error) {
      log?.call('$error');
    }
  }

  Future<void> _sendAll() async {
    await _restored;
    while (_enabled && _queue.isNotEmpty && !_now().isBefore(_waitUntil)) {
      final oldest = _now().subtract(_lateMax);
      _queue.removeWhere((event) => DateTime.tryParse('${event['at']}')?.isAfter(oldest) != true);
      final batch = _queue.take(_batchSize).toList();
      if (batch.isEmpty) break;
      final Answer answer;
      try {
        answer = await send(_url!, jsonEncode({
          'site_id': siteId,
          'app_id': appId,
          'platform': platform,
          'sent_at': _now().toUtc().toIso8601String(),
          if (_consent && _visitor.isNotEmpty) 'visitor': _visitor,
          'device': {...device(), 'app_version': appVersion},
          'events': batch,
        }));
      } on JsonUnsupportedObjectError catch (error) {
        // A property that isn't text, a number or a boolean: it could never be sent.
        log?.call('an event was dropped: $error');
        _queue.removeWhere((event) => !_encodes(event));
        continue;
      }
      if (answer.status == 0 || answer.status == 429 || answer.status >= 500) {
        _failures += 1;
        log?.call(answer.status == 0 ? '$_url could not be reached: trying again later' : 'the collector answered ${answer.status}: trying again later');
        final backoff = _retryFirst * pow(2, min(_failures - 1, 10)).toInt();
        final asked = Duration(seconds: answer.retryAfter);
        final wait = backoff > _retryMax ? _retryMax : backoff;
        _waitUntil = _now().add(asked > wait ? asked : wait);
        break;
      }
      _failures = 0;
      // Refused for good: sending it again would only be refused again.
      if (answer.status == 403) {
        log?.call("$appId isn't on this site's list of apps. Add it in Site settings → Installation → Mobile apps");
      } else if (answer.status >= 400) {
        log?.call('${batch.length} events refused (${answer.status})');
      }
      final sent = {for (final event in batch) event['id']};
      _queue.removeWhere((event) => sent.contains(event['id']));
    }
    await _keepQueue();
  }

  bool _encodes(Json event) {
    try {
      jsonEncode(event);
      return true;
    } catch (_) {
      return false;
    }
  }

  Future<void> flush() {
    if (!_enabled) return Future.value();
    _timer?.cancel();
    _timer = null;
    return _sending ??= _sendAll().catchError((Object error) => log?.call('$error')).whenComplete(() {
      _sending = null;
      _schedule();
    });
  }

  void screen(String name, {String? title}) => _guard(() {
        final next = name.trim().isEmpty ? 'Home' : name.trim();
        _countEngaged();
        _touch(screenFollows: true);
        _screen = next;
        _title = title ?? '';
        _visibleSince = _now();
        _recordScreen();
        _crumb('navigation', next);
      });

  void track(String name, Json details) => _guard(() {
        final text = name.trim();
        if (text.isEmpty) return;
        _touch();
        final event = {for (final entry in details.entries) if (entry.value != null) entry.key: entry.value, 'type': 'event', 'name': text};
        if (!_encodes(event)) {
          log?.call('$text was dropped: its properties must be text, numbers or booleans');
          return;
        }
        _push(event);
        _crumb('note', text);
      });

  void identify(String userId, Json? traits) => _guard(() {
        // Tying visits to a person needs their consent, as on the website.
        if (!_consent) {
          log?.call('identify() waits for setConsent(true)');
          return;
        }
        final id = userId.trim();
        if (id.isEmpty || id.contains('@')) {
          log?.call('identify() takes your own user ID, not an email address');
          return;
        }
        final event = {'type': 'identify', 'user_id': id, if (traits != null) 'traits': traits};
        if (!_encodes(event)) return;
        _touch();
        _push(event);
      });

  void captureError(Object error, StackTrace? stack, {String kind = 'handled'}) => _guard(() {
        _screenErrors += 1;
        if (_screenErrors > _errorsPerScreen) return;
        _touch();
        final now = _now();
        _push({
          'type': 'error',
          'kind': kind,
          'message': _cut('$error', 500),
          'error_type': '${error.runtimeType}',
          'stack': _cut('${stack ?? ''}', 4000),
          'breadcrumbs': [
            for (final crumb in _crumbs) {'type': crumb.type, 'text': crumb.text, 'ms': max(0, now.difference(crumb.at).inMilliseconds)},
          ],
        });
        // The app may be about to close.
        if (kind == 'error') flush();
      });

  static String _cut(String text, int length) => text.length > length ? text.substring(0, length) : text;

  // The link the app was opened with: its utm_ tags belong to the visit. It may
  // be known only after the first screen was counted, so an unsent screen of
  // this visit takes them.
  void openedFrom(Uri? link) => _guard(() {
        final found = campaignOf(link);
        if (found == null) return;
        final first = _sending != null ? null : _queue.where((event) => event['type'] == 'screen' && event['session_id'] == _session).firstOrNull;
        if (first != null && first['campaign'] == null) {
          first['campaign'] = found;
          _keepQueue();
        } else {
          _campaign = found;
        }
      });

  // The person's answer to the app's consent question. Yes: a lasting visitor
  // ID, identify(), and unsent events kept on the phone. No: all of it removed.
  Future<void> setConsent(bool yes) async {
    _consent = yes;
    if (!yes) {
      _refused = true;
      _visitor = '';
      _queue.removeWhere((event) => event['type'] == 'identify');
      await _write(() async {
        for (final key in [_consentKey, _visitorKey, _queueKey]) {
          await store.remove(key);
        }
      });
      return;
    }
    await _restored;
    // Answered "no" while the phone was reading.
    if (!_consent) return;
    if (_visitor.isEmpty) _visitor = uuid();
    await _write(() async {
      if (!_consent) return;
      await store.write(_consentKey, 'yes');
      await store.write(_visitorKey, _visitor);
    });
    await _keepQueue();
  }

  // Off: nothing is counted or sent, and what was waiting is dropped. The app
  // remembers the choice and calls this again on its next start.
  void setEnabled(bool on) {
    _enabled = _ready && on;
    if (_enabled) {
      if (_screen != null) _visibleSince = _now();
      return;
    }
    _queue = [];
    _crumbs.clear();
    _session = '';
    _visibleSince = null;
    _timer?.cancel();
    _timer = null;
    _keepQueue();
  }

  /// Whether the app is in front.
  void inFront(bool yes) => _guard(() {
        if (yes) {
          if (_visibleSince != null) return;
          _visibleSince = _now();
          if (_screen != null) _touch();
          flush();
        } else if (_visibleSince != null) {
          _countEngaged();
          _visibleSince = null;
          _lastActive = _now();
          flush();
        }
      });
}
