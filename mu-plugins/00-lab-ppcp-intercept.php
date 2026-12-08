<?php
/**
 * LAB-ONLY NETWORK INTERCEPTOR — not part of the vulnerable plugin.
 *
 * "Accept Donations with PayPal & Stripe" calls its own backend
 * (https://wpplugin.org/ppcp-wpedon/...) as part of its normal PayPal
 * Commerce Platform (PPCP) flow. This file fakes a successful response
 * for ONLY that specific backend, so running this PoC never sends any
 * real network traffic to a third party. It does not change, patch, or
 * otherwise interact with any code path inside the plugin being
 * demonstrated — the vulnerability (missing current_user_can() in
 * ppcp_disconnect_ajax / payment_capture_ajax / onboarding_start_ajax)
 * is reproduced exactly as shipped in version 1.5.7.
 */
add_filter( 'pre_http_request', function ( $preempt, $args, $url ) {
	if ( strpos( $url, 'wpplugin.org/ppcp-wpedon/' ) !== false ) {
		return [
			'headers'  => [],
			'body'     => wp_json_encode( [ 'success' => true ] ),
			'response' => [ 'code' => 200, 'message' => 'OK' ],
			'cookies'  => [],
			'filename' => null,
		];
	}
	return $preempt;
}, 10, 3 );
