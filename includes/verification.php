<?php
/**
 * Server-side Ed25519 verification — ArchivioTOR
 *
 * Uses PHP's built-in libsodium (ext-sodium, available since PHP 7.2).
 *
 * Changes in 1.2.0:
 *  - AJAX handler now respects the archiviotor_server_verify admin setting.
 *  - Returns stale flag alongside verification result.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ---------------------------------------------------------------------------
// AJAX: server-side verify (public endpoint)
// ---------------------------------------------------------------------------
add_action( 'wp_ajax_archiviotor_server_verify',        'archiviotor_ajax_server_verify' );
add_action( 'wp_ajax_nopriv_archiviotor_server_verify', 'archiviotor_ajax_server_verify' );

/**
 * Handle server-side signature verification via AJAX.
 * Accepts nonces from either the admin or the public frontend context.
 * Respects the archiviotor_server_verify option.
 */
function archiviotor_ajax_server_verify(): void {
	// Respect admin on/off setting before doing any further work.
	if ( ! get_option( 'archiviotor_server_verify', 1 ) ) {
		wp_send_json_error( __( 'Server-side verification is disabled by the site administrator.', 'archiviotor' ), 403 );
	}

	$nonce = sanitize_text_field( wp_unslash( $_POST['nonce'] ?? '' ) );

	if ( ! wp_verify_nonce( $nonce, 'archiviotor_verify_nonce' )
		&& ! wp_verify_nonce( $nonce, 'archiviotor_admin_nonce' ) ) {
		wp_send_json_error( __( 'Invalid nonce.', 'archiviotor' ), 403 );
	}

	$post_id = absint( $_POST['post_id'] ?? 0 );
	if ( ! $post_id ) {
		wp_send_json_error( __( 'Missing post_id.', 'archiviotor' ), 400 );
	}

	$result = archiviotor_server_verify( $post_id );
	if ( is_wp_error( $result ) ) {
		wp_send_json_error( $result->get_error_message(), 400 );
	}

	wp_send_json_success( $result );
}

// ---------------------------------------------------------------------------
// Core verification function
// ---------------------------------------------------------------------------

/**
 * Perform Ed25519 signature verification server-side using PHP Sodium.
 *
 * @param int $post_id Post to verify.
 * @return array|WP_Error Verification result array on success, WP_Error on failure.
 */
function archiviotor_server_verify( int $post_id ) {
	if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
		return new WP_Error(
			'no_sodium',
			__( 'PHP ext-sodium is not available on this server. Use client-side verification instead.', 'archiviotor' )
		);
	}

	$signature = get_post_meta( $post_id, '_archiviotor_signature', true );
	$pubkey    = get_post_meta( $post_id, '_archiviotor_pubkey', true );

	if ( ! $signature || ! $pubkey ) {
		return new WP_Error( 'no_meta', __( 'This post has no stored signature.', 'archiviotor' ) );
	}

	if ( ! preg_match( '/^[0-9a-f]{128}$/i', $signature ) ) {
		return new WP_Error( 'bad_sig_format', __( 'Stored signature format is invalid.', 'archiviotor' ) );
	}
	if ( ! preg_match( '/^[0-9a-f]{64}$/i', $pubkey ) ) {
		return new WP_Error( 'bad_key_format', __( 'Stored public key format is invalid.', 'archiviotor' ) );
	}

	$sig_bytes    = hex2bin( $signature );
	$pubkey_bytes = hex2bin( $pubkey );
	$message      = archiviotor_canonical_message( $post_id );

	if ( strlen( $sig_bytes ) !== SODIUM_CRYPTO_SIGN_BYTES ) {
		return new WP_Error( 'bad_sig_len', __( 'Signature byte-length mismatch.', 'archiviotor' ) );
	}
	if ( strlen( $pubkey_bytes ) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES ) {
		return new WP_Error( 'bad_key_len', __( 'Public key byte-length mismatch.', 'archiviotor' ) );
	}

	$valid = sodium_crypto_sign_verify_detached( $sig_bytes, $message, $pubkey_bytes );

	$ephemeral_flag = (bool) get_post_meta( $post_id, '_archiviotor_ephemeral', true );

	return array(
		'valid'     => $valid,
		'post_id'   => $post_id,
		'pubkey'    => $pubkey,
		'key_label' => archiviotor_get_key_label( $pubkey, $ephemeral_flag ),
		'ephemeral' => $ephemeral_flag,
		'stale'     => archiviotor_is_signature_stale( $post_id ),
		'method'    => 'php-sodium',
	);
}
