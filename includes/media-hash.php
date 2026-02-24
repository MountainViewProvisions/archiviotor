<?php
/**
 * Media Hash — ArchivioTOR
 *
 * Provides canonical message construction and packed-hash computation for
 * WordPress media attachments, using the same Archiviotor_Hash_Helper engine
 * (and therefore the same algorithm options and HMAC mode) as post/page hashing.
 *
 * CANONICAL MESSAGE FORMAT (attachments)
 * ---------------------------------------
 *   archiviotor-media-v1
 *   {attachment_id}
 *   {filename}          ← basename of the attached file
 *   {filesize}          ← byte size as a decimal integer string
 *   {mime_type}         ← e.g. image/jpeg
 *   {author_id}         ← post_author of the attachment post
 *   {date_gmt}          ← attachment post date in GMT
 *
 * STORAGE
 * -------
 *   Packed hash stored in post-meta key: _archiviotor_media_hash
 *   Format: "sha256:hex" or "hmac-sha256:hex" (mirrors post hash format).
 *
 * GENERATING
 *   Call archiviotor_generate_media_hash( $attachment_id ) to compute and
 *   store the hash.  Returns the packed string on success, false on failure.
 *
 * VERIFYING STALENESS
 *   Call archiviotor_is_media_hash_stale( $attachment_id ) — same tri-state
 *   semantics as archiviotor_is_signature_stale(): true/false/null.
 *
 * @package ArchivioTOR
 * @since   1.3.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ---------------------------------------------------------------------------
// Register media post-meta
// ---------------------------------------------------------------------------
add_action( 'init', 'archiviotor_register_media_meta' );

function archiviotor_register_media_meta(): void {
	register_post_meta( 'attachment', '_archiviotor_media_hash', array(
		'single'            => true,
		'show_in_rest'      => true,
		'type'              => 'string',
		'description'       => 'Packed hash of the media canonical message (algorithm:hex or hmac-algorithm:hex)',
		'auth_callback'     => function() { return current_user_can( 'edit_posts' ); },
		'sanitize_callback' => 'sanitize_text_field',
	) );
}

// ---------------------------------------------------------------------------
// Canonical message for attachments
// ---------------------------------------------------------------------------

/**
 * Build the deterministic canonical message for a media attachment.
 *
 * @param int $attachment_id  WordPress attachment post ID.
 * @return string  The canonical string, or empty string if not a valid attachment.
 */
function archiviotor_canonical_media_message( int $attachment_id ): string {
	$post = get_post( $attachment_id );
	if ( ! $post || $post->post_type !== 'attachment' ) {
		return '';
	}

	// Resolve absolute path then take the basename only.
	$filepath = get_attached_file( $attachment_id );
	$filename = $filepath ? basename( $filepath ) : '';

	// File size: '' when file is missing (e.g. external attachment or offloaded).
	$filesize = ( $filepath && file_exists( $filepath ) )
		? (string) filesize( $filepath )
		: '';

	$mime_type = get_post_mime_type( $attachment_id ) ?: '';

	return implode( "\n", array(
		'archiviotor-media-v1',
		(string) $attachment_id,
		$filename,
		$filesize,
		$mime_type,
		(string) $post->post_author,
		$post->post_date_gmt,
	) );
}

// ---------------------------------------------------------------------------
// Generate + store packed hash
// ---------------------------------------------------------------------------

/**
 * Compute and store the packed canonical hash for a media attachment.
 *
 * Uses the active algorithm and HMAC mode from Archiviotor_Hash_Helper —
 * identical settings to post/page hashing.
 *
 * @param int $attachment_id
 * @return string|false  Packed hash string on success; false on failure
 *                       (invalid attachment or HMAC misconfiguration).
 */
function archiviotor_generate_media_hash( int $attachment_id ) {
	$msg = archiviotor_canonical_media_message( $attachment_id );
	if ( ! $msg ) {
		return false;
	}

	$result = Archiviotor_Hash_Helper::compute_packed( $msg );

	// If HMAC mode is on but the key constant is missing, abort rather than
	// silently storing a standard hash under an HMAC-mode configuration.
	if ( $result['hmac_unavailable'] ) {
		return false;
	}

	update_post_meta( $attachment_id, '_archiviotor_media_hash', $result['packed'] );

	return $result['packed'];
}

// ---------------------------------------------------------------------------
// Stale check
// ---------------------------------------------------------------------------

/**
 * Determine whether the stored media hash is stale (file or metadata changed).
 *
 * Uses the same unpack+verify_data path as archiviotor_is_signature_stale().
 *
 * @param int $attachment_id
 * @return bool|null  true = stale (hash mismatch), false = fresh (matches),
 *                    null = no hash stored or HMAC key missing.
 */
function archiviotor_is_media_hash_stale( int $attachment_id ): ?bool {
	$stored = get_post_meta( $attachment_id, '_archiviotor_media_hash', true );

	if ( ! $stored ) {
		return null;
	}

	$msg = archiviotor_canonical_media_message( $attachment_id );
	if ( ! $msg ) {
		return null;
	}

	$unpacked = Archiviotor_Hash_Helper::unpack( $stored );

	$match = Archiviotor_Hash_Helper::verify_data(
		$msg,
		$unpacked['hash'],
		$unpacked['algorithm'],
		$unpacked['mode']
	);

	if ( null === $match ) {
		return null; // HMAC key missing.
	}

	return ! $match;
}

// ---------------------------------------------------------------------------
// Auto-hash on upload
// ---------------------------------------------------------------------------

/**
 * Automatically generate a media hash when a new attachment is added.
 * Hooked to add_attachment so the file is already on disk.
 */
add_action( 'add_attachment', 'archiviotor_on_add_attachment' );

function archiviotor_on_add_attachment( int $attachment_id ): void {
	if ( ! get_option( 'archiviotor_auto_media_hash', 0 ) ) {
		return;
	}
	archiviotor_generate_media_hash( $attachment_id );
}

// ---------------------------------------------------------------------------
// AJAX: generate or refresh media hash
// ---------------------------------------------------------------------------
add_action( 'wp_ajax_archiviotor_generate_media_hash', 'archiviotor_ajax_generate_media_hash' );

function archiviotor_ajax_generate_media_hash(): void {
	check_ajax_referer( 'archiviotor_admin_nonce', 'nonce' );

	if ( ! current_user_can( 'upload_files' ) ) {
		wp_send_json_error( __( 'Insufficient permissions.', 'archiviotor' ), 403 );
	}

	$attachment_id = absint( $_POST['attachment_id'] ?? 0 );
	if ( ! $attachment_id ) {
		wp_send_json_error( __( 'Missing attachment_id.', 'archiviotor' ), 400 );
	}

	$packed = archiviotor_generate_media_hash( $attachment_id );

	if ( false === $packed ) {
		wp_send_json_error( array(
			'message' => __( 'Could not generate hash. Check that the attachment exists and that HMAC is correctly configured if enabled.', 'archiviotor' ),
		) );
	}

	$unpacked = Archiviotor_Hash_Helper::unpack( $packed );

	wp_send_json_success( array(
		'packed'    => $packed,
		'algorithm' => Archiviotor_Hash_Helper::algorithm_label( $unpacked['algorithm'] ),
		'mode'      => Archiviotor_Hash_Helper::mode_label( $unpacked['mode'] ),
		'hash'      => $unpacked['hash'],
		'message'   => archiviotor_canonical_media_message( $attachment_id ),
	) );
}

// ---------------------------------------------------------------------------
// REST: expose media hash via /archiviotor/v1/media/{id}
// ---------------------------------------------------------------------------
add_action( 'rest_api_init', 'archiviotor_register_media_rest_route' );

function archiviotor_register_media_rest_route(): void {
	register_rest_route( 'archiviotor/v1', '/media/(?P<id>\d+)', array(
		'methods'             => WP_REST_Server::READABLE,
		'callback'            => 'archiviotor_rest_get_media_hash',
		'permission_callback' => '__return_true',
		'args'                => array(
			'id' => array(
				'validate_callback' => function( $v ) { return is_numeric( $v ) && $v > 0; },
				'sanitize_callback' => 'absint',
				'required'          => true,
			),
		),
	) );
}

function archiviotor_rest_get_media_hash( WP_REST_Request $request ): WP_REST_Response {
	$limit = archiviotor_rest_rate_limit_check();
	if ( $limit ) {
		return $limit;
	}

	$attachment_id = $request->get_param( 'id' );
	$post          = get_post( $attachment_id );

	if ( ! $post || $post->post_type !== 'attachment' ) {
		return new WP_REST_Response(
			array( 'error' => __( 'Attachment not found.', 'archiviotor' ) ),
			404
		);
	}

	$stored = get_post_meta( $attachment_id, '_archiviotor_media_hash', true ) ?: null;

	$response = array(
		'attachment_id' => $attachment_id,
		'filename'      => basename( get_attached_file( $attachment_id ) ?: '' ),
		'mime_type'     => get_post_mime_type( $attachment_id ) ?: null,
		'stored_hash'   => $stored,
		'stale'         => $stored ? archiviotor_is_media_hash_stale( $attachment_id ) : null,
	);

	if ( $stored ) {
		$unpacked             = Archiviotor_Hash_Helper::unpack( $stored );
		$response['algorithm'] = Archiviotor_Hash_Helper::algorithm_label( $unpacked['algorithm'] );
		$response['mode']      = Archiviotor_Hash_Helper::mode_label( $unpacked['mode'] );
	}

	return new WP_REST_Response( $response, 200 );
}
