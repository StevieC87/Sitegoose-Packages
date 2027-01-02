<?php
// Paid WooCommerce orders and refunds, sent from the server. Only with the site
// secret filled in, which is the owner's choice to send them.

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action(
	'before_woocommerce_init',
	function () {
		if ( class_exists( '\Automattic\WooCommerce\Utilities\FeaturesUtil' ) ) {
			\Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility( 'custom_order_tables', SITEGOOSE_ANALYTICS_FILE, true );
			\Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility( 'cart_checkout_blocks', SITEGOOSE_ANALYTICS_FILE, true );
		}
	}
);

/**
 * Whether orders are sent.
 *
 * @return bool
 */
function sitegoose_analytics_sends_orders() {
	$settings = sitegoose_analytics_settings();
	return '' !== $settings['site_id'] && '' !== $settings['secret'] && ! sitegoose_analytics_other_plugin()
		&& function_exists( 'wc_get_order' ) && function_exists( 'as_schedule_single_action' );
}

// ---- Which visit the order came from ------------------------------------------

add_action(
	'wp_enqueue_scripts',
	function () {
		if ( ! sitegoose_analytics_counts() || ! sitegoose_analytics_sends_orders() || ! ( is_cart() || is_checkout() ) ) {
			return;
		}
		wp_enqueue_script(
			'sitegoose-analytics-checkout',
			plugins_url( 'js/checkout.js', SITEGOOSE_ANALYTICS_FILE ),
			array( 'sitegoose-analytics' ),
			SITEGOOSE_ANALYTICS_VERSION,
			array(
				'strategy'  => 'defer',
				'in_footer' => true,
			)
		);
		wp_add_inline_script(
			'sitegoose-analytics-checkout',
			'window.sitegooseAnalyticsCheckout=' . wp_json_encode(
				array(
					'url'   => admin_url( 'admin-ajax.php' ),
					'nonce' => wp_create_nonce( 'sitegoose_analytics_visit' ),
				)
			) . ';',
			'before'
		);
	},
	20
);

/**
 * Saves the visit's ID in the buyer's WooCommerce session.
 */
function sitegoose_analytics_save_visit() {
	check_ajax_referer( 'sitegoose_analytics_visit', 'nonce' );
	$visit = isset( $_POST['visit'] ) ? sanitize_text_field( wp_unslash( $_POST['visit'] ) ) : '';
	if ( wp_is_uuid( $visit ) && function_exists( 'WC' ) && WC()->session ) {
		WC()->session->set( 'sitegoose_analytics_visit', $visit );
	}
	wp_send_json_success();
}
add_action( 'wp_ajax_sitegoose_analytics_visit', 'sitegoose_analytics_save_visit' );
add_action( 'wp_ajax_nopriv_sitegoose_analytics_visit', 'sitegoose_analytics_save_visit' );

/**
 * Notes the visit on the order while it is being placed.
 *
 * @param WC_Order $order The new order.
 */
function sitegoose_analytics_note_visit( $order ) {
	$visit = sitegoose_analytics_sends_orders() && WC()->session ? (string) WC()->session->get( 'sitegoose_analytics_visit' ) : '';
	if ( '' !== $visit ) {
		$order->update_meta_data( '_sitegoose_analytics_visit', $visit );
	}
}
add_action( 'woocommerce_checkout_create_order', 'sitegoose_analytics_note_visit' );
// The block checkout saves the order itself after this.
add_action( 'woocommerce_store_api_checkout_update_order_meta', 'sitegoose_analytics_note_visit' );

// ---- Sending -------------------------------------------------------------------
// In the background through Action Scheduler, which comes with WooCommerce, so
// no buyer waits for it. Tried again later when SiteGoose can't be reached.

/**
 * Plans sending an order once it is paid.
 *
 * @param int $order_id The order.
 */
function sitegoose_analytics_order_paid( $order_id ) {
	$order = sitegoose_analytics_sends_orders() ? wc_get_order( $order_id ) : null;
	if ( $order && ! $order->get_meta( '_sitegoose_analytics_sent' ) ) {
		sitegoose_analytics_plan( 'sitegoose_analytics_send_order', array( (int) $order_id, 0 ), 0 );
	}
}
add_action( 'woocommerce_payment_complete', 'sitegoose_analytics_order_paid' );
add_action( 'woocommerce_order_status_processing', 'sitegoose_analytics_order_paid' );
add_action( 'woocommerce_order_status_completed', 'sitegoose_analytics_order_paid' );

add_action(
	'woocommerce_order_refunded',
	function ( $order_id, $refund_id ) {
		if ( sitegoose_analytics_sends_orders() ) {
			sitegoose_analytics_plan( 'sitegoose_analytics_send_refund', array( (int) $order_id, (int) $refund_id, 0 ), 0 );
		}
	},
	10,
	2
);

/**
 * Schedules one send, unless the same one is waiting.
 *
 * @param string $hook  The action.
 * @param array  $args  Its arguments.
 * @param int    $delay Seconds from now.
 */
function sitegoose_analytics_plan( $hook, $args, $delay ) {
	if ( ! as_next_scheduled_action( $hook, $args, 'sitegoose-analytics' ) ) {
		as_schedule_single_action( time() + $delay, $hook, $args, 'sitegoose-analytics' );
	}
}

/**
 * Sends one event.
 *
 * @param array $event The event.
 * @return string "sent", "retry" when trying again can help, or "refused".
 */
function sitegoose_analytics_send( $event ) {
	$settings = sitegoose_analytics_settings();
	$response = wp_remote_post(
		SITEGOOSE_ANALYTICS_COLLECTOR . '/events/server-event',
		array(
			'timeout' => 10,
			'headers' => array( 'Content-Type' => 'application/json' ),
			'body'    => wp_json_encode(
				$event + array(
					'site_id'    => $settings['site_id'],
					'sitesecret' => $settings['secret'],
				)
			),
		)
	);
	$status = (int) wp_remote_retrieve_response_code( $response );
	if ( $status >= 200 && $status < 300 ) {
		delete_option( 'sitegoose_analytics_order_error' );
		return 'sent';
	}
	// A wrong secret can be put right on the settings page, so it is tried again too.
	if ( 0 === $status || 401 === $status || 403 === $status || 429 === $status || $status >= 500 ) {
		update_option( 'sitegoose_analytics_order_error', 401 === $status || 403 === $status ? 'secret' : 'unreachable', false );
		return 'retry';
	}
	return 'refused';
}

/**
 * Seconds before the next try: about a day in all, then it is given up.
 *
 * @param int $tries How many have failed.
 * @return int 0 when there is no next one.
 */
function sitegoose_analytics_next_try( $tries ) {
	$waits = array( 60, 300, 1800, 7200, 21600, 43200 );
	return isset( $waits[ $tries ] ) ? $waits[ $tries ] : 0;
}

/**
 * The lines of an order or a refund.
 *
 * @param WC_Abstract_Order $order The order.
 * @return array
 */
function sitegoose_analytics_items( $order ) {
	$items = array();
	foreach ( array_slice( $order->get_items(), 0, 100 ) as $item ) {
		$product = is_callable( array( $item, 'get_product' ) ) ? $item->get_product() : null;
		$items[] = array(
			'name'     => mb_substr( (string) $item->get_name(), 0, 200 ),
			'sku'      => $product ? mb_substr( (string) $product->get_sku(), 0, 100 ) : '',
			'quantity' => max( 1, abs( (int) $item->get_quantity() ) ),
			'amount'   => wc_format_decimal( abs( (float) $item->get_subtotal() ), 2 ),
		);
	}
	return $items;
}

add_action(
	'sitegoose_analytics_send_order',
	function ( $order_id, $tries = 0 ) {
		$order = sitegoose_analytics_sends_orders() ? wc_get_order( $order_id ) : null;
		if ( ! $order || $order->get_meta( '_sitegoose_analytics_sent' ) ) {
			return;
		}
		$paid  = $order->get_date_paid() ? $order->get_date_paid() : $order->get_date_created();
		$items = sitegoose_analytics_items( $order );
		$event = array(
			'event_name'     => 'purchase',
			'event_uid'      => 'order-' . $order->get_id() . '-paid',
			'transaction_id' => (string) $order->get_order_number(),
			'numeric_value'  => wc_format_decimal( $order->get_total(), 2 ),
			'currency'       => $order->get_currency(),
			'subtotal'       => wc_format_decimal( max( 0, (float) $order->get_subtotal() ), 2 ),
			'discount'       => wc_format_decimal( max( 0, (float) $order->get_discount_total() ), 2 ),
			'shipping'       => wc_format_decimal( max( 0, (float) $order->get_shipping_total() ), 2 ),
			'tax'            => wc_format_decimal( max( 0, (float) $order->get_total_tax() ), 2 ),
			'items'          => $items,
			'session_id'     => (string) $order->get_meta( '_sitegoose_analytics_visit' ),
		);
		if ( $paid ) {
			$event['timestamp'] = gmdate( 'Y-m-d\TH:i:s\Z', $paid->getTimestamp() );
		}
		if ( $items ) {
			$event['event_label'] = $items[0]['name'];
		}
		$coupons = $order->get_coupon_codes();
		if ( $coupons ) {
			$event['coupon'] = (string) reset( $coupons );
		}
		// Only the WordPress user number of a registered customer. No name,
		// address, phone or email leaves the shop.
		if ( $order->get_customer_id() ) {
			$event['customer_id'] = (string) $order->get_customer_id();
			// So a regular from before the plugin isn't counted as a new customer.
			$created = $order->get_date_created();
			$earlier = $created ? wc_get_orders(
				array(
					'customer_id'  => $order->get_customer_id(),
					'status'       => wc_get_is_paid_statuses(),
					'type'         => 'shop_order',
					'date_created' => '<' . $created->getTimestamp(),
					'limit'        => 1,
					'paginate'     => true,
					'return'       => 'ids',
				)
			) : null;
			if ( is_object( $earlier ) && isset( $earlier->total ) ) {
				$event['prior_orders'] = (int) $earlier->total;
			}
		}
		$result = sitegoose_analytics_send( $event );
		if ( 'sent' === $result ) {
			$order->update_meta_data( '_sitegoose_analytics_sent', '1' );
			$order->save_meta_data();
		} elseif ( 'retry' === $result && sitegoose_analytics_next_try( $tries ) ) {
			sitegoose_analytics_plan( 'sitegoose_analytics_send_order', array( (int) $order_id, $tries + 1 ), sitegoose_analytics_next_try( $tries ) );
		}
	},
	10,
	2
);

add_action(
	'sitegoose_analytics_send_refund',
	function ( $order_id, $refund_id, $tries = 0 ) {
		$order  = sitegoose_analytics_sends_orders() ? wc_get_order( $order_id ) : null;
		$refund = $order ? wc_get_order( $refund_id ) : null;
		if ( ! $refund ) {
			return;
		}
		// A refund only makes sense after its order. One whose order never
		// went out (it was paid before the plugin was connected) is left out.
		$sent   = (bool) $order->get_meta( '_sitegoose_analytics_sent' );
		$result = $sent ? sitegoose_analytics_send(
			array(
				'event_name'     => 'refund',
				'event_uid'      => 'refund-' . $refund_id,
				'transaction_id' => (string) $order->get_order_number(),
				'numeric_value'  => wc_format_decimal( $refund->get_amount(), 2 ),
				'currency'       => $order->get_currency(),
				'items'          => sitegoose_analytics_items( $refund ),
				'session_id'     => (string) $order->get_meta( '_sitegoose_analytics_visit' ),
				'timestamp'      => gmdate( 'Y-m-d\TH:i:s\Z', $refund->get_date_created() ? $refund->get_date_created()->getTimestamp() : time() ),
			)
		) : 'retry';
		if ( 'retry' === $result && sitegoose_analytics_next_try( $tries ) ) {
			sitegoose_analytics_plan( 'sitegoose_analytics_send_refund', array( (int) $order_id, (int) $refund_id, $tries + 1 ), sitegoose_analytics_next_try( $tries ) );
		}
	},
	10,
	3
);
