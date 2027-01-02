// On the cart and checkout pages: keeps the visit's ID in the shop's own
// WooCommerce session, so a paid order is counted for where the buyer came from.
( function () {
	var tries = 0;
	function send() {
		var session = window.analyticsSession;
		var id = session && session.getId && session.getId();
		if ( ! id ) {
			if ( ++tries < 20 ) {
				setTimeout( send, 500 );
			}
			return;
		}
		var body = new FormData();
		body.append( 'action', 'sitegoose_analytics_visit' );
		body.append( 'nonce', window.sitegooseAnalyticsCheckout.nonce );
		body.append( 'visit', id );
		fetch( window.sitegooseAnalyticsCheckout.url, { method: 'POST', body: body, credentials: 'same-origin' } ).catch( function () {} );
	}
	send();
} )();
