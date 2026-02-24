<?php
/**
 * Key Identity Registry — ArchivioTOR
 *
 * Maps Ed25519 public keys (hex) to human-readable labels so the admin
 * and front-end can display "Signed by: Alice" instead of raw hex strings.
 *
 * Storage: single WP option 'archiviotor_key_registry' containing a JSON-
 * encoded array of { pubkey, label, added_at, notes, revoked, revoked_at,
 * revoked_reason } objects.
 *
 * Changes in 1.4.0:
 *  - Added `revoked` (bool), `revoked_at` (int|null), and `revoked_reason`
 *    (string) fields per registry entry.
 *  - archiviotor_is_key_revoked() helper.
 *  - archiviotor_ajax_registry_revoke() / archiviotor_ajax_registry_unrevoke() AJAX handlers.
 *  - Revoked keys are flagged in archiviotor_get_key_label() return value.
 *
 * Public API:
 *   archiviotor_get_key_registry()               → array of entry arrays
 *   archiviotor_save_key_registry( $list )        → bool
 *   archiviotor_get_key_label( $pubkey_hex )      → string|null
 *   archiviotor_is_key_revoked( $pubkey_hex )     → bool
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ---------------------------------------------------------------------------
// AJAX hooks (admin-only)
// ---------------------------------------------------------------------------
add_action( 'wp_ajax_archiviotor_registry_add',      'archiviotor_ajax_registry_add' );
add_action( 'wp_ajax_archiviotor_registry_remove',   'archiviotor_ajax_registry_remove' );
add_action( 'wp_ajax_archiviotor_registry_revoke',   'archiviotor_ajax_registry_revoke' );
add_action( 'wp_ajax_archiviotor_registry_unrevoke', 'archiviotor_ajax_registry_unrevoke' );

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Return all registry entries.
 *
 * @return array<int, array{ pubkey: string, label: string, added_at: int, notes: string }>
 */
function archiviotor_get_key_registry(): array {
	$raw = get_option( 'archiviotor_key_registry', '[]' );
	$list = json_decode( $raw, true );
	return is_array( $list ) ? $list : array();
}

/**
 * Overwrite the entire registry.
 *
 * @param array $list
 * @return bool
 */
function archiviotor_save_key_registry( array $list ): bool {
	return update_option( 'archiviotor_key_registry', wp_json_encode( $list ) );
}

/**
 * Return the display label for a public key, or null if not in registry.
 *
 * When $ephemeral is true the function always returns null — labelling an
 * ephemeral key defeats its entire purpose (unlinkability). Ephemeral keys
 * are created for a single post and discarded immediately; attaching a
 * human-readable label creates a persistent identity link that a reader
 * could use to correlate the post with an author or with other posts.
 * Suppressing the label in all output (REST API, badges, manifest) closes
 * that correlation path without requiring the caller to know the business rule.
 *
 * @param string $pubkey_hex Lowercase 64-character hex string.
 * @param bool   $ephemeral  Whether the signature was made with an ephemeral key.
 * @return string|null
 */
function archiviotor_get_key_label( string $pubkey_hex, bool $ephemeral = false ): ?string {
	if ( $ephemeral ) {
		return null;
	}
	$pubkey_hex = strtolower( trim( $pubkey_hex ) );
	foreach ( archiviotor_get_key_registry() as $entry ) {
		if ( isset( $entry['pubkey'] ) && strtolower( $entry['pubkey'] ) === $pubkey_hex ) {
			return $entry['label'] ?? null;
		}
	}
	return null;
}

/**
 * Return whether a public key has been marked as revoked.
 *
 * @param string $pubkey_hex Lowercase 64-character hex string.
 * @return bool True if the key exists in the registry and is marked revoked.
 */
function archiviotor_is_key_revoked( string $pubkey_hex ): bool {
	$pubkey_hex = strtolower( trim( $pubkey_hex ) );
	foreach ( archiviotor_get_key_registry() as $entry ) {
		if ( isset( $entry['pubkey'] ) && strtolower( $entry['pubkey'] ) === $pubkey_hex ) {
			return ! empty( $entry['revoked'] );
		}
	}
	return false;
}

// ---------------------------------------------------------------------------
// AJAX: add entry
// ---------------------------------------------------------------------------

/**
 * AJAX handler: add a key → label mapping to the registry.
 */
function archiviotor_ajax_registry_add(): void {
	check_ajax_referer( 'archiviotor_admin_nonce', 'nonce' );

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( __( 'Insufficient permissions.', 'archiviotor' ), 403 );
	}

	$pubkey = strtolower( sanitize_text_field( wp_unslash( $_POST['pubkey'] ?? '' ) ) );
	$label  = sanitize_text_field( wp_unslash( $_POST['label'] ?? '' ) );
	$notes  = sanitize_textarea_field( wp_unslash( $_POST['notes'] ?? '' ) );

	if ( ! preg_match( '/^[0-9a-f]{64}$/', $pubkey ) ) {
		wp_send_json_error( __( 'Invalid public key format.', 'archiviotor' ), 400 );
	}
	if ( ! $label ) {
		wp_send_json_error( __( 'Label is required.', 'archiviotor' ), 400 );
	}

	$registry = archiviotor_get_key_registry();

	// Update existing entry if pubkey already registered.
	foreach ( $registry as &$entry ) {
		if ( isset( $entry['pubkey'] ) && $entry['pubkey'] === $pubkey ) {
			$entry['label'] = $label;
			$entry['notes'] = $notes;
			archiviotor_save_key_registry( $registry );
			wp_send_json_success( array( 'action' => 'updated' ) );
		}
	}
	unset( $entry );

	$registry[] = array(
		'pubkey'   => $pubkey,
		'label'    => $label,
		'added_at' => time(),
		'notes'    => $notes,
	);

	archiviotor_save_key_registry( $registry );
	wp_send_json_success( array( 'action' => 'added' ) );
}

/**
 * AJAX handler: remove an entry from the registry by pubkey.
 */
function archiviotor_ajax_registry_remove(): void {
	check_ajax_referer( 'archiviotor_admin_nonce', 'nonce' );

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( __( 'Insufficient permissions.', 'archiviotor' ), 403 );
	}

	$pubkey   = strtolower( sanitize_text_field( wp_unslash( $_POST['pubkey'] ?? '' ) ) );
	if ( ! preg_match( '/^[0-9a-f]{64}$/', $pubkey ) ) {
		wp_send_json_error( __( 'Invalid public key format.', 'archiviotor' ), 400 );
	}
	$registry = archiviotor_get_key_registry();
	$filtered = array_values( array_filter( $registry, function( $e ) use ( $pubkey ) {
		return strtolower( $e['pubkey'] ?? '' ) !== $pubkey;
	} ) );

	archiviotor_save_key_registry( $filtered );
	wp_send_json_success( array( 'removed' => count( $registry ) - count( $filtered ) ) );
}

/**
 * AJAX handler: mark a key as revoked.
 */
function archiviotor_ajax_registry_revoke(): void {
	check_ajax_referer( 'archiviotor_admin_nonce', 'nonce' );

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( __( 'Insufficient permissions.', 'archiviotor' ), 403 );
	}

	$pubkey = strtolower( sanitize_text_field( wp_unslash( $_POST['pubkey'] ?? '' ) ) );
	$reason = sanitize_textarea_field( wp_unslash( $_POST['reason'] ?? '' ) );

	if ( ! preg_match( '/^[0-9a-f]{64}$/', $pubkey ) ) {
		wp_send_json_error( __( 'Invalid public key format.', 'archiviotor' ), 400 );
	}

	$registry = archiviotor_get_key_registry();
	$found    = false;
	foreach ( $registry as &$entry ) {
		if ( strtolower( $entry['pubkey'] ?? '' ) === $pubkey ) {
			$entry['revoked']        = true;
			$entry['revoked_at']     = time();
			$entry['revoked_reason'] = $reason;
			$found = true;
			break;
		}
	}
	unset( $entry );

	// If the key is not yet in the registry, add it with revoked status so it
	// is flagged even without a label.
	if ( ! $found ) {
		$registry[] = array(
			'pubkey'         => $pubkey,
			'label'          => __( '(unlabelled)', 'archiviotor' ),
			'added_at'       => time(),
			'notes'          => '',
			'revoked'        => true,
			'revoked_at'     => time(),
			'revoked_reason' => $reason,
		);
	}

	archiviotor_save_key_registry( $registry );
	wp_send_json_success( array( 'revoked' => true ) );
}

/**
 * AJAX handler: clear revocation status from a key (reinstate it).
 */
function archiviotor_ajax_registry_unrevoke(): void {
	check_ajax_referer( 'archiviotor_admin_nonce', 'nonce' );

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( __( 'Insufficient permissions.', 'archiviotor' ), 403 );
	}

	$pubkey   = strtolower( sanitize_text_field( wp_unslash( $_POST['pubkey'] ?? '' ) ) );
	$registry = archiviotor_get_key_registry();

	foreach ( $registry as &$entry ) {
		if ( strtolower( $entry['pubkey'] ?? '' ) === $pubkey ) {
			$entry['revoked']        = false;
			$entry['revoked_at']     = null;
			$entry['revoked_reason'] = '';
			break;
		}
	}
	unset( $entry );

	archiviotor_save_key_registry( $registry );
	wp_send_json_success( array( 'revoked' => false ) );
}
