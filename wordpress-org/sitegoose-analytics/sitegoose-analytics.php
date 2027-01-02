<?php
/**
 * Plugin Name: SiteGoose Analytics
 * Plugin URI: https://sitegoose.com/integrations/wordpress
 * Description: Connects your site to SiteGoose: visitors, sources, heatmaps, page speed and WooCommerce sales. Needs a SiteGoose account (the free plan is enough).
 * Version: 1.0.0
 * Requires at least: 6.3
 * Requires PHP: 7.4
 * Author: SiteGoose
 * Author URI: https://sitegoose.com
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: sitegoose-analytics
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'SITEGOOSE_ANALYTICS_VERSION', '1.0.0' );
define( 'SITEGOOSE_ANALYTICS_FILE', __FILE__ );
define( 'SITEGOOSE_ANALYTICS_OPTION', 'sitegoose_analytics' );
define( 'SITEGOOSE_ANALYTICS_COLLECTOR', 'https://t.sitegoose.com' );
define( 'SITEGOOSE_ANALYTICS_APP', 'https://app.sitegoose.com' );

// One released version of the tracker and its fingerprint: the browser refuses
// any other file. A released version never changes; a new one comes with an
// update of this plugin.
define( 'SITEGOOSE_ANALYTICS_TRACKER', '1.0.108' );
define( 'SITEGOOSE_ANALYTICS_TRACKER_HASH', 'sha384-ZYamKi8un5K9Mjd6B05OVLeISg2EebDu41XBgfj3rG1keXvLC/nNHJCJUbWBECFs' );

/**
 * The saved settings. Nothing is loaded or sent until site_id is filled in.
 *
 * @return array
 */
function sitegoose_analytics_settings() {
	return wp_parse_args(
		(array) get_option( SITEGOOSE_ANALYTICS_OPTION, array() ),
		array(
			'site_id'    => '',
			'secret'     => '',
			'skip_staff' => '1',
		)
	);
}

/**
 * The other SiteGoose plugin (the download from the dashboard, or the small one
 * its install page makes) already adds the tracker and sends the orders.
 *
 * @return bool
 */
function sitegoose_analytics_other_plugin() {
	return function_exists( 'site_analytics_platform_tracker' ) || function_exists( 'site_analytics_script_attrs' );
}

require_once __DIR__ . '/tracker.php';
require_once __DIR__ . '/woocommerce.php';

if ( is_admin() ) {
	require_once __DIR__ . '/settings.php';
}
