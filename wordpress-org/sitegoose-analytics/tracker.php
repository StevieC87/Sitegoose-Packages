<?php
// The tracker in every page, once the site is connected.

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Whether this page view should be counted.
 *
 * @return bool
 */
function sitegoose_analytics_counts() {
	$settings = sitegoose_analytics_settings();
	if ( '' === $settings['site_id'] || sitegoose_analytics_other_plugin() || is_preview() || is_customize_preview() ) {
		return false;
	}
	if ( '1' === $settings['skip_staff'] && current_user_can( 'edit_posts' ) ) {
		return false;
	}
	return (bool) apply_filters( 'sitegoose_analytics_enabled', true );
}

add_action(
	'wp_enqueue_scripts',
	function () {
		if ( ! sitegoose_analytics_counts() ) {
			return;
		}
		// The version is in the address, so no ?ver= is added to it.
		wp_enqueue_script(
			'sitegoose-analytics',
			SITEGOOSE_ANALYTICS_COLLECTOR . '/v' . SITEGOOSE_ANALYTICS_TRACKER . '/s.js',
			array(),
			null, // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion
			array(
				'strategy'  => 'defer',
				'in_footer' => false,
			)
		);
		// Calls made before the tracker has loaded wait for it.
		wp_add_inline_script(
			'sitegoose-analytics',
			'window.analytics=window.analytics||{};window.analytics.q=window.analytics.q||[];["track","identify","consent","reset"].forEach(function(m){window.analytics[m]=window.analytics[m]||function(){window.analytics.q.push([m,[].slice.call(arguments)]);};});',
			'before'
		);
	}
);

// What the tracker reads from its own tag, and the attributes that keep
// caching plugins from merging it into another file.
add_filter(
	'script_loader_tag',
	function ( $tag, $handle ) {
		if ( 'sitegoose-analytics' !== $handle || ! class_exists( 'WP_HTML_Tag_Processor' ) ) {
			return $tag;
		}
		$settings = sitegoose_analytics_settings();
		$html     = new WP_HTML_Tag_Processor( $tag );
		while ( $html->next_tag( 'script' ) ) {
			$html->set_attribute( 'data-no-optimize', '1' );
			$html->set_attribute( 'data-cfasync', 'false' );
			$html->set_attribute( 'nowprocket', true );
			if ( null === $html->get_attribute( 'src' ) ) {
				continue;
			}
			$html->set_attribute( 'integrity', SITEGOOSE_ANALYTICS_TRACKER_HASH );
			$html->set_attribute( 'crossorigin', 'anonymous' );
			$html->set_attribute( 'data-siteid', $settings['site_id'] );
			$html->set_attribute( 'data-domain', (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
			$html->set_attribute( 'data-performance', 'true' );
			$html->set_attribute( 'data-collect', SITEGOOSE_ANALYTICS_COLLECTOR . '/collectanalytics/e' );
		}
		return $html->get_updated_html();
	},
	10,
	2
);
