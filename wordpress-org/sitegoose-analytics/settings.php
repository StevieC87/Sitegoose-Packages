<?php
// Settings → SiteGoose: the account it needs, the two values that connect the
// site, and what is on.

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action(
	'admin_menu',
	function () {
		add_options_page( __( 'SiteGoose Analytics', 'sitegoose-analytics' ), __( 'SiteGoose', 'sitegoose-analytics' ), 'manage_options', 'sitegoose-analytics', 'sitegoose_analytics_page' );
	}
);

add_filter(
	'plugin_action_links_' . plugin_basename( SITEGOOSE_ANALYTICS_FILE ),
	function ( $links ) {
		$settings = sitegoose_analytics_settings();
		$label    = '' === $settings['site_id'] ? __( 'Connect your account', 'sitegoose-analytics' ) : __( 'Settings', 'sitegoose-analytics' );
		array_unshift( $links, '<a href="' . esc_url( admin_url( 'options-general.php?page=sitegoose-analytics' ) ) . '">' . esc_html( $label ) . '</a>' );
		return $links;
	}
);

// On the Plugins page only, until the site is connected: an active plugin that
// counts nothing would otherwise look as if it worked.
add_action(
	'admin_notices',
	function () {
		$screen   = get_current_screen();
		$settings = sitegoose_analytics_settings();
		if ( ! $screen || 'plugins' !== $screen->id || '' !== $settings['site_id'] || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		echo '<div class="notice notice-info is-dismissible"><p>' . esc_html__( 'SiteGoose Analytics isn’t counting visitors yet. It needs a SiteGoose account; the free plan is enough.', 'sitegoose-analytics' )
			. ' <a href="' . esc_url( admin_url( 'options-general.php?page=sitegoose-analytics' ) ) . '">' . esc_html__( 'Connect your account', 'sitegoose-analytics' ) . '</a></p></div>';
	}
);

add_action(
	'admin_init',
	function () {
		register_setting(
			'sitegoose_analytics',
			SITEGOOSE_ANALYTICS_OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => 'sitegoose_analytics_clean',
				'default'           => array(),
			)
		);
		if ( function_exists( 'wp_add_privacy_policy_content' ) ) {
			wp_add_privacy_policy_content(
				'SiteGoose Analytics',
				wp_kses_post(
					'<p>' . __( 'We use SiteGoose to see how our website is used. When you visit a page, your browser sends SiteGoose the page address, the site you came from, your browser, device type, screen size and language, and how you use the page, such as clicks and scrolling. Your IP address is used to work out your country and region.', 'sitegoose-analytics' ) . '</p>'
					. '<p>' . __( 'If you buy something, our shop sends SiteGoose the order number, amounts, products and coupon, and, if you have an account, your customer number and how many orders you placed before. Your name, address, phone number and email are not sent.', 'sitegoose-analytics' ) . '</p>'
					. '<p><a href="https://sitegoose.com/privacy">' . __( 'SiteGoose’s privacy policy', 'sitegoose-analytics' ) . '</a></p>'
				)
			);
		}
	}
);

/**
 * Cleans what the form sent. A wrong value keeps the saved one and says why.
 *
 * @param mixed $input The form's values.
 * @return array
 */
function sitegoose_analytics_clean( $input ) {
	$saved = sitegoose_analytics_settings();
	$input = is_array( $input ) ? $input : array();

	$site_id = isset( $input['site_id'] ) ? strtolower( trim( sanitize_text_field( $input['site_id'] ) ) ) : $saved['site_id'];
	if ( '' !== $site_id && ! preg_match( '/^[0-9a-f]{24}$/D', $site_id ) ) {
		add_settings_error( SITEGOOSE_ANALYTICS_OPTION, 'site_id', __( 'That isn’t a SiteGoose site ID. It has 24 characters, only numbers and the letters a to f. Copy it from your SiteGoose account.', 'sitegoose-analytics' ) );
		$site_id = $saved['site_id'];
	}

	// The saved secret is never printed, so an empty box means "keep it".
	$secret = isset( $input['secret'] ) ? trim( sanitize_text_field( $input['secret'] ) ) : '';
	if ( ! empty( $input['forget_secret'] ) || '' === $site_id ) {
		$secret = '';
	} elseif ( '' === $secret ) {
		$secret = $site_id === $saved['site_id'] ? $saved['secret'] : '';
	}

	if ( '' !== $secret && ( $secret !== $saved['secret'] || $site_id !== $saved['site_id'] ) ) {
		$status = sitegoose_analytics_check( $site_id, $secret );
		if ( 401 === $status ) {
			add_settings_error( SITEGOOSE_ANALYTICS_OPTION, 'secret', __( 'SiteGoose doesn’t accept that site secret for this site ID, so sales are not being sent. Copy both again from your SiteGoose account.', 'sitegoose-analytics' ) );
			$secret = '';
		} elseif ( 200 !== $status ) {
			add_settings_error( SITEGOOSE_ANALYTICS_OPTION, 'secret', __( 'Saved, but SiteGoose couldn’t be reached to check the site secret.', 'sitegoose-analytics' ), 'warning' );
		}
	}
	delete_option( 'sitegoose_analytics_order_error' );

	return array(
		'site_id'    => $site_id,
		'secret'     => $secret,
		'skip_staff' => empty( $input['skip_staff'] ) ? '0' : '1',
	);
}

/**
 * Asks SiteGoose whether the site ID and secret belong together.
 *
 * @param string $site_id The site ID.
 * @param string $secret  The site secret.
 * @return int The HTTP status, 0 when there was no answer.
 */
function sitegoose_analytics_check( $site_id, $secret ) {
	$response = wp_remote_get(
		SITEGOOSE_ANALYTICS_COLLECTOR . '/events/platform/config?site_id=' . rawurlencode( $site_id ),
		array(
			'timeout' => 8,
			'headers' => array( 'Authorization' => 'Bearer ' . $secret ),
		)
	);
	return (int) wp_remote_retrieve_response_code( $response );
}

/**
 * The settings page.
 */
function sitegoose_analytics_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$settings  = sitegoose_analytics_settings();
	$connected = '' !== $settings['site_id'];
	$shop      = class_exists( 'WooCommerce' );
	$error     = get_option( 'sitegoose_analytics_order_error', '' );
	$name      = SITEGOOSE_ANALYTICS_OPTION;
	?>
	<div class="wrap">
		<h1><?php esc_html_e( 'SiteGoose Analytics', 'sitegoose-analytics' ); ?></h1>

		<?php if ( sitegoose_analytics_other_plugin() ) : ?>
			<div class="notice notice-warning inline"><p><?php esc_html_e( 'The “Site Analytics” plugin is active too and already does this, so this one is doing nothing. Keep only one of them.', 'sitegoose-analytics' ); ?></p></div>
		<?php endif; ?>

		<?php if ( $connected && $shop && '' !== $settings['secret'] && 'secret' === $error ) : ?>
			<div class="notice notice-error inline"><p><?php esc_html_e( 'SiteGoose refused the last order because the site secret is wrong. Copy it again from your SiteGoose account.', 'sitegoose-analytics' ); ?></p></div>
		<?php elseif ( $connected && $shop && '' !== $settings['secret'] && 'unreachable' === $error ) : ?>
			<div class="notice notice-warning inline"><p><?php esc_html_e( 'The last order couldn’t be sent to SiteGoose. It is tried again by itself for about a day.', 'sitegoose-analytics' ); ?></p></div>
		<?php endif; ?>

		<?php if ( ! $connected ) : ?>
			<div class="card">
				<h2><?php esc_html_e( '1. You need a SiteGoose account', 'sitegoose-analytics' ); ?></h2>
				<p><?php esc_html_e( 'Your reports are on sitegoose.com, not in WordPress, so this plugin does nothing without an account. The free plan is enough: 3 websites and 100,000 pageviews and events a month, no card needed. Paid plans are optional.', 'sitegoose-analytics' ); ?></p>
				<p>
					<a class="button button-primary" href="<?php echo esc_url( SITEGOOSE_ANALYTICS_APP . '/users/register' ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Create a free account', 'sitegoose-analytics' ); ?></a>
					<a class="button" href="<?php echo esc_url( SITEGOOSE_ANALYTICS_APP . '/dash' ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'I have an account', 'sitegoose-analytics' ); ?></a>
				</p>
			</div>
			<div class="card">
				<h2><?php esc_html_e( '2. Add this website there', 'sitegoose-analytics' ); ?></h2>
				<p><?php esc_html_e( 'In SiteGoose, add this website. Then open its settings, choose “Sharing & keys” and copy the site ID. You don’t need to paste any code: this plugin does that part.', 'sitegoose-analytics' ); ?></p>
			</div>
		<?php else : ?>
			<div class="card">
				<h2><?php esc_html_e( 'Your site ID is saved', 'sitegoose-analytics' ); ?></h2>
				<p><?php esc_html_e( 'To check it works, open your site in a private window, then look in SiteGoose: the visit should be there within a minute. If it isn’t, check the site ID below.', 'sitegoose-analytics' ); ?></p>
				<p><a class="button button-primary" href="<?php echo esc_url( SITEGOOSE_ANALYTICS_APP . '/dash' ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Open my reports', 'sitegoose-analytics' ); ?></a></p>
			</div>
		<?php endif; ?>

		<h2><?php echo $connected ? esc_html__( 'Settings', 'sitegoose-analytics' ) : esc_html__( '3. Connect it', 'sitegoose-analytics' ); ?></h2>
		<form method="post" action="options.php">
			<?php settings_fields( 'sitegoose_analytics' ); ?>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="sitegoose-site-id"><?php esc_html_e( 'Site ID', 'sitegoose-analytics' ); ?></label></th>
					<td>
						<input name="<?php echo esc_attr( $name ); ?>[site_id]" id="sitegoose-site-id" type="text" class="regular-text code" maxlength="24" autocomplete="off" spellcheck="false" value="<?php echo esc_attr( $settings['site_id'] ); ?>">
						<p class="description"><?php esc_html_e( 'In SiteGoose: your site’s settings, “Sharing & keys”. Visitors are counted from the moment you save it, and SiteGoose receives their visits.', 'sitegoose-analytics' ); ?></p>
					</td>
				</tr>
				<?php if ( $shop ) : ?>
				<tr>
					<th scope="row"><label for="sitegoose-secret"><?php esc_html_e( 'Site secret (for WooCommerce sales)', 'sitegoose-analytics' ); ?></label></th>
					<td>
						<input name="<?php echo esc_attr( $name ); ?>[secret]" id="sitegoose-secret" type="password" class="regular-text code" autocomplete="new-password" value="" placeholder="<?php echo '' !== $settings['secret'] ? esc_attr__( 'Saved. Leave empty to keep it', 'sitegoose-analytics' ) : ''; ?>">
						<p class="description"><?php esc_html_e( 'Optional, next to the site ID. With it, each paid order and refund is sent to SiteGoose: number, amounts, products and coupon, and for buyers with an account, their customer number and how many orders they paid before. Never their name, address, phone or email.', 'sitegoose-analytics' ); ?></p>
						<?php if ( '' !== $settings['secret'] ) : ?>
							<p><label><input type="checkbox" name="<?php echo esc_attr( $name ); ?>[forget_secret]" value="1"> <?php esc_html_e( 'Stop sending sales and remove the secret', 'sitegoose-analytics' ); ?></label></p>
						<?php endif; ?>
					</td>
				</tr>
				<?php endif; ?>
				<tr>
					<th scope="row"><?php esc_html_e( 'Your own visits', 'sitegoose-analytics' ); ?></th>
					<td><label><input type="checkbox" name="<?php echo esc_attr( $name ); ?>[skip_staff]" value="1" <?php checked( $settings['skip_staff'], '1' ); ?>> <?php esc_html_e( 'Don’t count people who are signed in and can write posts', 'sitegoose-analytics' ); ?></label></td>
				</tr>
			</table>
			<?php submit_button( $connected ? __( 'Save', 'sitegoose-analytics' ) : __( 'Connect', 'sitegoose-analytics' ) ); ?>
		</form>
	</div>
	<?php
}
