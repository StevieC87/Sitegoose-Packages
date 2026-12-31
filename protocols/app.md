# Mobile app protocol (v1)

How an iPhone or Android app's screens, events, errors and time on screen reach
the dashboard. Five packages speak it: `react-native/`, `capacitor/`, `flutter/`,
`android/` (Kotlin and Java) and `ios/` (Swift and Objective-C). The
collector side is `expresscollect/Analytics/apps/` (`model.js` checks a batch,
`collect.js` stores it); what the dashboard does with it is in
`backend/docs/APPS.md`.

## POST /collectanalytics/app

JSON, no authentication. An app can be unpacked, so nothing in it is a secret;
the site lists the app IDs it accepts instead (Site settings → Installation →
Mobile apps), and the website's own limits apply.

```json
{
  "site_id": "24 hex characters",
  "app_id": "com.acme.shop",
  "platform": "ios",
  "sent_at": "2026-12-25T10:00:10.000Z",
  "visitor": "uuid v4, only after consent",
  "device": { "os_version": "19.1", "model": "", "width": 393, "height": 852, "language": "en-GB", "app_version": "2.1.0", "tablet": false },
  "events": [
    { "id": "uuid v4", "type": "screen", "session_id": "uuid v4", "at": "2026-12-25T10:00:00.000Z", "screen": "Home" }
  ]
}
```

1 to 100 events. `platform` is `ios` or `android`. `width` and `height` are in
points (dp), not pixels. An event without a valid `id`, `session_id` and `type`
is skipped and the rest are kept.

| `type` | Its fields | Stored in |
| --- | --- | --- |
| `screen` | `title`, `campaign` `{ source, medium, campaign, term, content }` | `analytics_events`, a pageview |
| `event` | `name`; `label`, `value`, `variant`, `amount`, `currency`, `properties` | `analytics_events` |
| `event` named `purchase` | also `transaction_id`, `coupon`, `subtotal`, `discount`, `shipping`, `tax`, `items` | `analytics_orders` as well |
| `engagement` | `engaged_ms`: time in front since the last one, at most 30 minutes | `analytics_engagement` |
| `error` | `message`, `error_type`, `stack`, `kind` (`error`, `rejection`, `handled`), `breadcrumbs` `[{ type, text, ms }]`; `file` and `func` when the stack has no readable frame | `analytics_errors` |
| `identify` | `user_id` (never an email), `traits`. Only after consent | `analytics_identities` |

`screen` on any event is the open screen's name. What follows `?` or `#` in it is dropped.

## Time

`at` and `sent_at` are both the phone's clock, which may be wrong, so only the
time between them is used: an event happened that long before it arrived. More
than 72 hours: it is dropped.

## Visits

A `session_id` ends when the app is closed. The collector gives a session that
starts within 30 minutes of the same visitor's last event that visit's ID, so
one visit has one `session_id` in every table. This needs Redis.

## Answers, and what a client does

| Answer | Meaning | The client |
| --- | --- | --- |
| 2xx | Stored, or known already | Forgets the batch |
| 429, 5xx, none | Not stored, or not known to be | Keeps it, sends the same events with the same IDs again: after `Retry-After`, or 10 seconds doubling to 5 minutes |
| 403 | The app isn't on the site's list | Forgets the batch, and says so in development |
| Other 4xx | It will never be accepted | Forgets the batch |

An event's `id` is remembered for four days once stored, so a resend after a
lost answer is not stored twice.

## Rules every client keeps

- A `session_id` lives in memory and is replaced after 30 minutes without use.
  A new one starts with a `screen` event for the open screen, or the visit
  would have no page view and not be counted.
- Nothing is written to the phone before consent. After it: the visitor ID, and
  the events not yet sent. Taking consent back removes both.
- At most 1,000 events wait, the oldest dropped first.
- At most 10 errors a screen.
- A crash sends the time on the open screen before it.
- It never throws into the app, and never blocks it.
