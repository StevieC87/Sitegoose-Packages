<?php
// Removes the settings. Orders keep their two notes (the visit and "sent").

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'sitegoose_analytics' );
delete_option( 'sitegoose_analytics_order_error' );

if ( function_exists( 'as_unschedule_all_actions' ) ) {
	as_unschedule_all_actions( '', array(), 'sitegoose-analytics' );
}
