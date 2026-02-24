<?php
/**
 * Post Meta — ArchivioTOR
 *
 * Registers and sanitises signature post-meta fields.
 * Provides AJAX handlers for the admin signing workflow.
 *
 * Changes in 1.2.0:
 *  - _archiviotor_canonical_hash: hash of the canonical message at sign-time.
 *    Used server-side to detect stale signatures (post edited after signing).
 *  - _archiviotor_sig_log: JSON array of past signatures (max 10), for audit trail.
 *  - archiviotor_get_configured_post_types(): respects the post-type setting.
 *  - archiviotor_is_signature_stale(): compare stored hash to live canonical.
 *
 * Changes in 1.3.0:
 *  - _archiviotor_canonical_hash now stores a packed string via
 *    Archiviotor_Hash_Helper::compute_packed(), e.g. "sha256:abcdef..." or
 *    "hmac-sha256:abcdef...".  Legacy bare-hex values written by 1.2.x are
 *    handled transparently by unpack() with no migration needed.
 *  - archiviotor_canonical_hash() now returns the packed string.
 *  - archiviotor_is_signature_stale() uses verify_data() for constant-time,
 *    algorithm-aware comparison including HMAC mode.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ---------------------------------------------------------------------------
// Post-type configuration helper
// ---------------------------------------------------------------------------

/**
 * Return the post types ArchivioTOR should operate on.
 * Defaults to post and page; can be extended via Settings.
 *
 * @return string[]
 */
function archiviotor_get_configured_post_types(): array {
	$saved = get_option( 'archiviotor_post_types', '' );
	if ( $saved ) {
		$types = array_filter( array_map( 'sanitize_key', explode( ',', $saved ) ) );
		if ( ! empty( $types ) ) {
			return array_values( $types );
		}
	}
	return array( 'post', 'page' );
}

// ---------------------------------------------------------------------------
// Register post meta
// ---------------------------------------------------------------------------
add_action( 'init', 'archiviotor_register_meta' );

/**
 * Register all post-meta fields used by ArchivioTOR.
 */
function archiviotor_register_meta(): void {
	$shared = array(
		'single'        => true,
		'show_in_rest'  => true,
		'auth_callback' => function() {
			return current_user_can( 'edit_posts' );
		},
	);

	register_post_meta( '', '_archiviotor_signature', array_merge( $shared, array(
		'type'              => 'string',
		'description'       => 'Ed25519 signature (128 lowercase hex characters)',
		'sanitize_callback' => 'sanitize_text_field',
	) ) );

	register_post_meta( '', '_archiviotor_pubkey', array_merge( $shared, array(
		'type'              => 'string',
		'description'       => 'Ed25519 public key (64 lowercase hex characters)',
		'sanitize_callback' => 'sanitize_text_field',
	) ) );

	register_post_meta( '', '_archiviotor_ephemeral', array_merge( $shared, array(
		'type'              => 'boolean',
		'description'       => 'Whether a single-use ephemeral key was used for this post',
		'sanitize_callback' => 'rest_sanitize_boolean',
	) ) );

	// Packed hash of canonical message at sign-time — stale detection only.
	// Format: "sha256:hex" (standard) or "hmac-sha256:hex" (HMAC mode).
	// Legacy bare-hex values from v1.2.x are accepted by unpack() transparently.
	register_post_meta( '', '_archiviotor_canonical_hash', array_merge( $shared, array(
		'type'              => 'string',
		'description'       => 'Packed hash of the canonical message at sign-time (algorithm:hex or hmac-algorithm:hex)',
		'sanitize_callback' => 'sanitize_text_field',
	) ) );

	// Audit log: not exposed via REST (contains old pubkeys / history).
	register_post_meta( '', '_archiviotor_sig_log', array(
		'single'            => true,
		'show_in_rest'      => false,
		'type'              => 'string',
		'description'       => 'JSON array of past signature entries for audit purposes',
		'auth_callback'     => function() { return current_user_can( 'edit_posts' ); },
		'sanitize_callback' => 'sanitize_text_field',
	) );
}

// ---------------------------------------------------------------------------
// Helper: canonical message
// ---------------------------------------------------------------------------

/**
 * Build the deterministic UTF-8 string that is signed/verified for a given post.
 *
 * Format (newline-separated, MUST match the JS implementation):
 *   archiviotor-v1
 *   {post_id}
 *   {post_title}
 *   {post_slug}
 *   {post_content stripped of HTML}
 *   {post_date_gmt}
 *
 * @param int $post_id
 * @return string
 */
function archiviotor_canonical_message( int $post_id ): string {
	$post = get_post( $post_id );
	if ( ! $post ) {
		return '';
	}
	return implode( "\n", array(
		'archiviotor-v1',
		(string) $post_id,
		$post->post_title,
		$post->post_name,
		wp_strip_all_tags( $post->post_content ),
		$post->post_date_gmt,
	) );
}

/**
 * Compute a packed hash of the canonical message for a post using the active
 * algorithm and mode (standard or HMAC) from Archiviotor_Hash_Helper.
 *
 * The packed string format is "algorithm:hex" or "hmac-algorithm:hex".
 * Legacy callers that compared the return value as a bare SHA-256 hex string
 * should migrate to archiviotor_is_signature_stale() for proper comparison.
 *
 * @param int $post_id
 * @return string Packed hash string, or empty string if post not found.
 */
function archiviotor_canonical_hash( int $post_id ): string {
	$msg = archiviotor_canonical_message( $post_id );
	if ( ! $msg ) {
		return '';
	}
	$result = Archiviotor_Hash_Helper::compute_packed( $msg );
	return $result['packed'];
}

/**
 * Determine whether a post's signature is stale.
 *
 * Unpacks the stored hash to discover which algorithm and mode were used at
 * sign-time, then recomputes using that same algorithm/mode for a proper
 * constant-time comparison.  Handles legacy bare-hex SHA-256 values from
 * v1.2.x transparently.
 *
 * @param int $post_id
 * @return bool|null true = stale, false = fresh, null = unsigned / hash unknown / HMAC key missing.
 */
function archiviotor_is_signature_stale( int $post_id ): ?bool {
	$sig         = get_post_meta( $post_id, '_archiviotor_signature', true );
	$stored_hash = get_post_meta( $post_id, '_archiviotor_canonical_hash', true );

	if ( ! $sig ) {
		return null; // Unsigned.
	}
	if ( ! $stored_hash ) {
		return null; // Signed pre-1.2.0; no hash stored.
	}

	$msg = archiviotor_canonical_message( $post_id );
	if ( ! $msg ) {
		return null;
	}

	$unpacked = Archiviotor_Hash_Helper::unpack( $stored_hash );

	// verify_data() returns true (match=fresh), false (mismatch=stale), null (HMAC key gone).
	$match = Archiviotor_Hash_Helper::verify_data(
		$msg,
		$unpacked['hash'],
		$unpacked['algorithm'],
		$unpacked['mode']
	);

	if ( null === $match ) {
		return null; // HMAC key missing — cannot determine staleness.
	}

	return ! $match; // true = stale, false = fresh.
}

// ---------------------------------------------------------------------------
// Signature audit log helpers
// ---------------------------------------------------------------------------

define( 'ARCHIVIOTOR_LOG_MAX', 10 );

/**
 * Return the signature audit log for a post.
 *
 * @param int $post_id
 * @return array
 */
function archiviotor_get_sig_log( int $post_id ): array {
	$raw = get_post_meta( $post_id, '_archiviotor_sig_log', true );
	if ( ! $raw ) {
		return array();
	}
	$list = json_decode( $raw, true );
	return is_array( $list ) ? $list : array();
}

/**
 * Prepend a new entry to the audit log, capping at ARCHIVIOTOR_LOG_MAX.
 *
 * @param int    $post_id
 * @param string $pubkey
 * @param string $signature
 * @param bool   $ephemeral
 */
function archiviotor_append_sig_log( int $post_id, string $pubkey, string $signature, bool $ephemeral ): void {
	$log       = archiviotor_get_sig_log( $post_id );
	$log       = array_slice( array_merge( array( array(
		'pubkey'           => strtolower( $pubkey ),
		'signature_prefix' => strtolower( substr( $signature, 0, 16 ) ),
		'signed_at'        => time(),
		'ephemeral'        => $ephemeral,
	) ), $log ), 0, ARCHIVIOTOR_LOG_MAX );

	update_post_meta( $post_id, '_archiviotor_sig_log', wp_json_encode( $log ) );
}

// ---------------------------------------------------------------------------
// AJAX: get canonical message
// ---------------------------------------------------------------------------
add_action( 'wp_ajax_archiviotor_get_message', 'archiviotor_ajax_get_message' );

function archiviotor_ajax_get_message(): void {
	check_ajax_referer( 'archiviotor_admin_nonce', 'nonce' );

	if ( ! current_user_can( 'edit_posts' ) ) {
		wp_send_json_error( __( 'Insufficient permissions.', 'archiviotor' ), 403 );
	}

	$post_id = absint( $_POST['post_id'] ?? 0 );
	if ( ! $post_id ) {
		wp_send_json_error( __( 'Missing post_id.', 'archiviotor' ), 400 );
	}

	wp_send_json_success( array( 'message' => archiviotor_canonical_message( $post_id ) ) );
}

// ---------------------------------------------------------------------------
// AJAX: save signature
// ---------------------------------------------------------------------------
add_action( 'wp_ajax_archiviotor_save_signature', 'archiviotor_ajax_save_signature' );

function archiviotor_ajax_save_signature(): void {
	check_ajax_referer( 'archiviotor_admin_nonce', 'nonce' );

	if ( ! current_user_can( 'edit_posts' ) ) {
		wp_send_json_error( __( 'Insufficient permissions.', 'archiviotor' ), 403 );
	}

	$post_id   = absint( $_POST['post_id'] ?? 0 );
	$signature = sanitize_text_field( wp_unslash( $_POST['signature'] ?? '' ) );
	$pubkey    = sanitize_text_field( wp_unslash( $_POST['pubkey'] ?? '' ) );
	$ephemeral = rest_sanitize_boolean( $_POST['ephemeral'] ?? false );

	if ( ! $post_id || ! $signature || ! $pubkey ) {
		wp_send_json_error( __( 'Missing required fields.', 'archiviotor' ), 400 );
	}
	if ( ! current_user_can( 'edit_post', $post_id ) ) {
		wp_send_json_error( __( 'You do not have permission to edit this post.', 'archiviotor' ), 403 );
	}
	if ( ! preg_match( '/^[0-9a-f]{128}$/i', $signature ) ) {
		wp_send_json_error( __( 'Invalid signature format (expected 128 hex characters).', 'archiviotor' ), 400 );
	}
	if ( ! preg_match( '/^[0-9a-f]{64}$/i', $pubkey ) ) {
		wp_send_json_error( __( 'Invalid public key format (expected 64 hex characters).', 'archiviotor' ), 400 );
	}

	$sig_lc = strtolower( $signature );
	$pub_lc = strtolower( $pubkey );

	// Store packed canonical hash using active algorithm / HMAC settings.
	$packed_hash = archiviotor_canonical_hash( $post_id );

	update_post_meta( $post_id, '_archiviotor_signature',      $sig_lc );
	update_post_meta( $post_id, '_archiviotor_pubkey',         $pub_lc );
	update_post_meta( $post_id, '_archiviotor_ephemeral',      $ephemeral );
	update_post_meta( $post_id, '_archiviotor_canonical_hash', $packed_hash );

	archiviotor_append_sig_log( $post_id, $pub_lc, $sig_lc, $ephemeral );

	wp_send_json_success( array(
		'message' => __( 'Signature saved.', 'archiviotor' ),
		'post_id' => $post_id,
	) );
}

// ---------------------------------------------------------------------------
// AJAX: clear signature
// ---------------------------------------------------------------------------
add_action( 'wp_ajax_archiviotor_clear_signature', 'archiviotor_ajax_clear_signature' );

function archiviotor_ajax_clear_signature(): void {
	check_ajax_referer( 'archiviotor_admin_nonce', 'nonce' );

	if ( ! current_user_can( 'edit_posts' ) ) {
		wp_send_json_error( __( 'Insufficient permissions.', 'archiviotor' ), 403 );
	}

	$post_id = absint( $_POST['post_id'] ?? 0 );
	if ( ! $post_id ) {
		wp_send_json_error( __( 'Missing post_id.', 'archiviotor' ), 400 );
	}
	if ( ! current_user_can( 'edit_post', $post_id ) ) {
		wp_send_json_error( __( 'You do not have permission to edit this post.', 'archiviotor' ), 403 );
	}

	delete_post_meta( $post_id, '_archiviotor_signature' );
	delete_post_meta( $post_id, '_archiviotor_pubkey' );
	delete_post_meta( $post_id, '_archiviotor_ephemeral' );
	delete_post_meta( $post_id, '_archiviotor_canonical_hash' );
	// Audit log is intentionally preserved.

	wp_send_json_success( array( 'message' => __( 'Signature cleared.', 'archiviotor' ) ) );
}
