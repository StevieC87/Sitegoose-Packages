=== SiteGoose Analytics ===
Contributors: steviec87
Tags: analytics, statistics, woocommerce, heatmap, page speed
Requires at least: 6.3
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

See your visitors, where they come from and what they buy. Needs a SiteGoose account; the free plan is enough.

== Description ==

**This plugin needs a SiteGoose account.** It connects your site to [SiteGoose](https://sitegoose.com), a hosted analytics service, and does nothing without one. The free plan is enough: 3 websites and 100,000 pageviews and events a month, no card needed. Paid plans add more websites, longer history and higher limits.

Your reports are on sitegoose.com, not inside WordPress.

= What you get =

* **Visitors:** how many people visit, which pages they read and which sites, searches and campaigns they came from.
* **WooCommerce sales:** each paid order and refund, and the visit it came from.
* **Heatmaps and recordings:** where people click and scroll, when you switch them on in SiteGoose.
* **Page speed:** how fast your pages are for your real visitors.
* **Uptime:** SiteGoose visits your site every 5 minutes on the free plan and emails you when it is down.

= How to start =

1. Create a free account on sitegoose.com and add your website.
2. Open your site's settings there, choose "Sharing & keys" and copy the site ID.
3. Paste it in Settings → SiteGoose.

There is no code to paste.

== External services ==

This plugin relies on SiteGoose (https://sitegoose.com), which stores your data and shows your reports. Nothing is loaded or sent until you save a site ID.

**When someone views a page**, their browser loads the SiteGoose tracker from t.sitegoose.com and sends there: the page address and title, the site they came from, browser, device type, screen size, language, page speed, and what they do on the page (clicks, scrolling, files downloaded, forms used). Their IP address is used to work out the country and region. Heatmaps, recordings and other features you switch on in SiteGoose send more, as described there.

**When a WooCommerce order is paid or refunded**, and only if you saved your site secret, your server sends to t.sitegoose.com: the order number, date, currency, amounts, products, quantities, coupon, the ID of the visit, and for a buyer with an account, their customer number and how many orders they paid before. Names, addresses, phone numbers and emails are not sent.

**When you save your site secret**, your server asks t.sitegoose.com whether it is right.

[Terms of service](https://sitegoose.com/terms) and [privacy policy](https://sitegoose.com/privacy).

== Installation ==

1. Install and activate the plugin.
2. Go to Settings → SiteGoose and follow the three steps.

== Frequently Asked Questions ==

= Do I need an account? =

Yes. The plugin sends your visits to SiteGoose, and that is where you read your reports. You can create an account for free.

= Is it free? =

The plugin is free. SiteGoose has a free plan with 3 websites and 100,000 pageviews and events a month, no card needed. Paid plans are optional.

= Do I need the site secret? =

Only to send WooCommerce sales. Visitors are counted without it.

= Why don't I see my own visits? =

People who are signed in and can write posts aren't counted. Open your site in a private window, or change it in Settings → SiteGoose.

= Does it need a cookie banner? =

That depends on what you switch on in SiteGoose and on the law where your visitors are. Your site's cookie setting in SiteGoose decides what the tracker may keep in the browser.

= Can I read the tracker's source? =

Yes, it is public: https://github.com/StevieC87/sitegoose-tracker

== Screenshots ==

1. Visitors, visits and views by day, with one page drawn under the total.
2. Where visitors came from, and how long each source's visitors stayed.
3. Which source brought the WooCommerce sales.
4. A heatmap, with what stands out in plain words.
5. Page speed, measured from real visitors.
6. The three steps that connect your site. You need a SiteGoose account; the free plan is enough.

== Changelog ==

= 1.0.0 =
* First version.
