import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sitegoose_flutter/sitegoose_flutter.dart';
import 'package:sitegoose_flutter/src/client.dart';

class Memory implements Store {
  final Map<String, String> items = {};
  bool broken = false;
  void _check() {
    if (broken) throw const FileSystemException('disk full');
  }

  @override
  Future<String?> read(String key) async {
    _check();
    return items[key];
  }

  @override
  Future<void> write(String key, String value) async {
    _check();
    items[key] = value;
  }

  @override
  Future<void> remove(String key) async {
    _check();
    items.remove(key);
  }
}

// A phone whose clock and network the test moves.
class Phone {
  Phone({Memory? store, String appId = 'com.acme'}) : store = store ?? Memory() {
    client = Client(
      siteId: 'site',
      appId: appId,
      endpoint: 'https://t.example.com/',
      platform: 'android',
      appVersion: '2.1',
      device: () => {'os_version': '17', 'width': 411, 'height': 914},
      store: this.store,
      now: () => time,
      log: logs.add,
      send: (url, body) async {
        sent.add({'url': '$url', ...jsonDecode(body) as Map<String, dynamic>});
        return answer;
      },
    );
  }

  final Memory store;
  late final Client client;
  DateTime time = DateTime.utc(2026, 12, 25, 10);
  Answer answer = const Answer(202);
  final List<Map<String, dynamic>> sent = [];
  final List<String> logs = [];
  void wait(Duration by) => time = time.add(by);
  List<Map<String, dynamic>> get events => [for (final batch in sent) ...(batch['events'] as List).cast<Map<String, dynamic>>()];
  List<Object?> get types => [for (final event in events) event['type']];
}

void main() {
  test("counts screens, the time on them and events, in one batch with the phone's details", () async {
    final it = Phone();
    it.client.screen('Home', title: 'Welcome');
    it.wait(const Duration(seconds: 5));
    it.client.screen('Cart');
    it.client.track('purchase', {'transaction_id': 'A-7', 'amount': 49.9, 'currency': 'EUR', 'label': null});
    await it.client.flush();
    final batch = it.sent.single;
    expect([batch['url'], batch['app_id'], batch['platform'], (batch['device'] as Map)['app_version'], batch.containsKey('visitor')],
        ['https://t.example.com/collectanalytics/app', 'com.acme', 'android', '2.1', false]);
    expect(it.types, ['screen', 'engagement', 'screen', 'event']);
    expect([it.events[0]['title'], it.events[1]['screen'], it.events[1]['engaged_ms'], it.events[3]['transaction_id']], ['Welcome', 'Home', 5000, 'A-7']);
    expect(it.events[3].containsKey('label'), false);
    expect({for (final event in it.events) event['session_id']}.length, 1);
    expect(it.events.first['id'], matches(RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')));
    expect(DateTime.parse('${it.events.first['at']}').isUtc, true);
  });

  test('a visit ends after 30 quiet minutes, and the next starts with the open screen', () async {
    final it = Phone();
    it.client.screen('Home');
    it.client.inFront(false);
    it.wait(const Duration(minutes: 31));
    it.client.inFront(true);
    it.client.track('tapped', {});
    await it.client.flush();
    await it.client.flush();
    expect(it.types, ['screen', 'screen', 'event']);
    expect(it.events[1]['screen'], 'Home');
    expect(it.events[0]['session_id'] == it.events[1]['session_id'], false);
    expect(it.events[1]['session_id'], it.events[2]['session_id']);
  });

  test("time away isn't counted, and a short look elsewhere keeps the visit", () async {
    final it = Phone();
    it.client.screen('Home');
    it.wait(const Duration(seconds: 4));
    it.client.inFront(false);
    it.wait(const Duration(minutes: 10));
    it.client.inFront(true);
    it.wait(const Duration(seconds: 2));
    it.client.screen('Cart');
    await it.client.flush();
    await it.client.flush();
    expect([for (final event in it.events) if (event['type'] == 'engagement') event['engaged_ms']], [4000, 2000]);
    expect({for (final event in it.events) event['session_id']}.length, 1);
  });

  test('keeps what was not answered with its IDs, waits as asked, and drops what is refused', () async {
    final it = Phone()..answer = const Answer(0);
    it.client.screen('Home');
    await it.client.flush();
    await it.client.flush();
    expect(it.sent.length, 1);
    it.answer = const Answer(429, retryAfter: 60);
    it.wait(const Duration(seconds: 10));
    await it.client.flush();
    expect(it.events[1]['id'], it.events[0]['id']);
    it.wait(const Duration(seconds: 59));
    await it.client.flush();
    expect(it.sent.length, 2);
    it.answer = const Answer(403);
    it.wait(const Duration(seconds: 1));
    await it.client.flush();
    await it.client.flush();
    expect(it.sent.length, 3);
    expect(it.logs.last, contains("isn't on this site's list"));
  });

  test('an event over three days old is dropped', () async {
    final it = Phone()..answer = const Answer(0);
    it.client.screen('Home');
    await it.client.flush();
    it.wait(const Duration(hours: 73));
    it.answer = const Answer(202);
    it.client.track('back', {});
    await it.client.flush();
    expect((it.sent[1]['events'] as List).length, 2);
    expect((it.sent[1]['events'] as List).any((event) => (event as Map)['id'] == it.events[0]['id']), false);
  });

  test('nothing is kept on the phone before consent, and everything goes with it', () async {
    final store = Memory();
    final it = Phone(store: store)..answer = const Answer(0);
    it.client.screen('Home');
    it.client.identify('42', null);
    await it.client.flush();
    expect(store.items, isEmpty);
    await it.client.setConsent(true);
    it.client.identify('42', {'plan': 'pro'});
    it.client.identify('sam@example.com', null);
    await pumpEventQueue();

    // The app is closed and opened again.
    final next = Phone(store: store);
    next.client.screen('Home');
    await next.client.flush();
    expect(next.types, ['screen', 'identify', 'screen']);
    expect(next.sent.single['visitor'], store.items['sitegoose.visitor']);
    expect(store.items['sitegoose.queue'], '[]');
    await next.client.setConsent(false);
    next.client.screen('Cart');
    await pumpEventQueue();
    expect(store.items, isEmpty);
  });

  test('an app that passes on consent at every start keeps what was waiting', () async {
    final visitor = uuid();
    Memory saved() => Memory()
      ..items.addAll({
        'sitegoose.consent': 'yes',
        'sitegoose.visitor': visitor,
        'sitegoose.queue': jsonEncode([{'id': uuid(), 'type': 'screen', 'screen': 'Old', 'at': '2026-12-25T09:00:00.000Z'}]),
      });
    final it = Phone(store: saved());
    it.client.setConsent(true);
    it.client.screen('Home');
    await it.client.flush();
    expect([for (final event in it.events) event['screen']], ['Old', 'Home']);
    expect(it.sent.single['visitor'], visitor);

    // A "no" said while the phone was still reading wins over what it reads.
    final store = saved();
    final no = Phone(store: store);
    no.client.setConsent(false);
    no.client.screen('Home');
    await no.client.flush();
    expect([for (final event in no.events) event['screen']], ['Home']);
    expect(no.sent.single.containsKey('visitor'), false);
    expect(store.items, isEmpty);
  });

  test('switched off, it counts, keeps and sends nothing', () async {
    final store = Memory()..items.addAll({'sitegoose.consent': 'yes', 'sitegoose.visitor': uuid(), 'sitegoose.queue': '[{"id":"x"}]'});
    final it = Phone(store: store);
    it.client.setEnabled(false);
    it.client.screen('Home');
    await pumpEventQueue();
    await it.client.flush();
    expect(it.sent, isEmpty);
    expect(store.items['sitegoose.queue'], '[]');
    it.client.setEnabled(true);
    it.client.screen('Home');
    await it.client.flush();
    expect(it.events.length, 1);
  });

  test('errors carry what came before them, at most ten a screen', () async {
    final it = Phone();
    it.client.screen('Cart');
    it.wait(const Duration(milliseconds: 500));
    for (var i = 0; i < 15; i += 1) {
      it.client.captureError(StateError('boom $i'), StackTrace.current);
    }
    await it.client.flush();
    final errors = it.events.where((event) => event['type'] == 'error').toList();
    expect(errors.length, 10);
    expect([errors[0]['message'], errors[0]['error_type'], errors[0]['kind']], ['Bad state: boom 0', 'StateError', 'handled']);
    expect(errors[0]['stack'], contains('client_test.dart'));
    expect(errors[0]['breadcrumbs'], [{'type': 'navigation', 'text': 'Cart', 'ms': 500}]);
  });

  test("a link's utm_ tags go on the visit's first screen, before or after it", () async {
    expect(campaignOf(Uri.parse('shop://x?a=1&utm_source=news+letter&utm_campaign=xmas%20sale')), {'source': 'news letter', 'campaign': 'xmas sale'});
    expect(campaignOf(null), null);
    for (final linkFirst in [true, false]) {
      final it = Phone();
      final link = Uri.parse('https://a.com/?utm_source=mail');
      if (linkFirst) it.client.openedFrom(link);
      it.client.screen('Home');
      if (!linkFirst) it.client.openedFrom(link);
      it.client.screen('Cart');
      await it.client.flush();
      expect([for (final event in it.events) event['campaign']], [{'source': 'mail'}, null]);
    }
  });

  test('what cannot be sent, missing settings and broken storage never break the app', () async {
    final it = Phone(store: Memory()..broken = true);
    await it.client.setConsent(true);
    it.client.track('odd', {'properties': {'when': DateTime(2026)}});
    it.client.screen('Home');
    await it.client.flush();
    expect(it.types, ['screen']);
    final none = Phone(appId: '');
    none.client.screen('Home');
    none.client.setEnabled(true);
    await none.client.flush();
    expect(none.sent, isEmpty);
  });

  testWidgets('the observer and the calls do nothing off a phone, or before init', (tester) async {
    await SiteGoose.init(siteId: 'site', endpoint: 'https://t.example.com', androidAppId: 'com.acme');
    SiteGoose.track('x', value: 1);
    await tester.pumpWidget(WidgetsApp(
      color: const Color(0xFFFFFFFF),
      navigatorObservers: [SiteGooseObserver()],
      onGenerateRoute: (settings) => PageRouteBuilder<void>(settings: settings, pageBuilder: (_, __, ___) => const Text('hi')),
    ));
    expect(find.text('hi'), findsOneWidget);
    await SiteGoose.setConsent(true);
    await SiteGoose.flush();
  });
}
