<?php
/**
 * REST API — ArchivioTOR
 *
 * Changes in 1.2.0:
 *  - Public /verify/{id} respects the archiviotor_server_verify admin setting.
 *  - Rate limiting on /message/{id}, /meta/{id}, and /verify/{id} (60 req/min).
 *  - New GET  /archiviotor/v1/manifest — signed-post JSON manifest for external archival.
 *  - New GET  /archiviotor/v1/sig-log/{id} — audit trail for a post (auth required).
 *  - /meta/{id} now returns key_label from the key registry if available.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action( 'rest_api_init', 'archiviotor_register_rest_routes' );

function archiviotor_register_rest_routes(): void {

	$id_arg = array(
		'validate_callback' => function( $value ) {
			return is_numeric( $value ) && $value > 0;
		},
		'sanitize_callback' => 'absint',
		'required'          => true,
	);

	// GET /archiviotor/v1/message/{id}
	register_rest_route( 'archiviotor/v1', '/message/(?P<id>\d+)', array(
		'methods'             => WP_REST_Server::READABLE,
		'callback'            => 'archiviotor_rest_get_message',
		'permission_callback' => '__return_true',
		'args'                => array( 'id' => $id_arg ),
	) );

	// GET /archiviotor/v1/meta/{id}
	register_rest_route( 'archiviotor/v1', '/meta/(?P<id>\d+)', array(
		'methods'             => WP_REST_Server::READABLE,
		'callback'            => 'archiviotor_rest_get_meta',
		'permission_callback' => '__return_true',
		'args'                => array( 'id' => $id_arg ),
	) );

	// POST /archiviotor/v1/verify/{id} — server-side verify (respects setting)
	register_rest_route( 'archiviotor/v1', '/verify/(?P<id>\d+)', array(
		'methods'             => WP_REST_Server::CREATABLE,
		'callback'            => 'archiviotor_rest_verify',
		'permission_callback' => '__return_true',
		'args'                => array( 'id' => $id_arg ),
	) );

	// POST /archiviotor/v1/sign/{id} — save signature (auth required)
	register_rest_route( 'archiviotor/v1', '/sign/(?P<id>\d+)', array(
		'methods'             => WP_REST_Server::CREATABLE,
		'callback'            => 'archiviotor_rest_save_signature',
		'permission_callback' => function( WP_REST_Request $request ) {
			return current_user_can( 'edit_post', absint( $request->get_param( 'id' ) ) );
		},
		'args'                => array(
			'id'        => $id_arg,
			'signature' => array(
				'type'              => 'string',
				'required'          => true,
				'sanitize_callback' => 'sanitize_text_field',
			),
			'pubkey'    => array(
				'type'              => 'string',
				'required'          => true,
				'sanitize_callback' => 'sanitize_text_field',
			),
			'ephemeral' => array( 'type' => 'boolean', 'default' => false ),
		),
	) );

	// GET /archiviotor/v1/manifest — signed-post manifest (Editor+ required)
	// Even when manifest export is enabled in Settings, the endpoint requires
	// edit_posts capability. The manifest publicly enumerates every signed
	// post's URL, pubkey, canonical hash, and staleness status — information
	// that is useful for archival but that should never be exposed to anonymous
	// visitors on a Tor hidden-service site. Administrators who genuinely need
	// a public-facing manifest should reverse-proxy the endpoint behind their
	// own access control layer rather than opening it site-wide.
	register_rest_route( 'archiviotor/v1', '/manifest', array(
		'methods'             => WP_REST_Server::READABLE,
		'callback'            => 'archiviotor_rest_manifest',
		'permission_callback' => function() {
			return current_user_can( 'edit_posts' );
		},
	) );

	// GET /archiviotor/v1/sig-log/{id} — audit log (editors only)
	register_rest_route( 'archiviotor/v1', '/sig-log/(?P<id>\d+)', array(
		'methods'             => WP_REST_Server::READABLE,
		'callback'            => 'archiviotor_rest_sig_log',
		'permission_callback' => function( WP_REST_Request $request ) {
			return current_user_can( 'edit_post', absint( $request->get_param( 'id' ) ) );
		},
		'args'                => array( 'id' => $id_arg ),
	) );
}

// ---------------------------------------------------------------------------
// Rate-limit guard (shared by public endpoints)
// ---------------------------------------------------------------------------

/**
 * Apply rate limiting to public endpoints. Returns a WP_REST_Response on
 * limit breach, or null to continue.
 *
 * @return WP_REST_Response|null
 */
function archiviotor_rest_rate_limit_check(): ?WP_REST_Response {
	if ( ! archiviotor_rate_limit_check( 'rest_public', 60, 60 ) ) {
		return new WP_REST_Response(
			array( 'error' => __( 'Rate limit exceeded. Please slow down.', 'archiviotor' ) ),
			429
		);
	}
	return null;
}

// ---------------------------------------------------------------------------
// GET /message/{id}
// ---------------------------------------------------------------------------

function archiviotor_rest_get_message( WP_REST_Request $request ): WP_REST_Response {
	$limit = archiviotor_rest_rate_limit_check();
	if ( $limit ) {
		return $limit;
	}

	$post_id = $request->get_param( 'id' );
	$post    = get_post( $post_id );

	if ( ! $post || 'publish' !== $post->post_status ) {
		return new WP_REST_Response( array( 'error' => __( 'Post not found or not published.', 'archiviotor' ) ), 404 );
	}

	return new WP_REST_Response( array(
		'post_id' => $post_id,
		'message' => archiviotor_canonical_message( $post_id ),
	), 200 );
}

// ---------------------------------------------------------------------------
// GET /meta/{id}
// ---------------------------------------------------------------------------

function archiviotor_rest_get_meta( WP_REST_Request $request ): WP_REST_Response {
	$limit = archiviotor_rest_rate_limit_check();
	if ( $limit ) {
		return $limit;
	}

	$post_id = $request->get_param( 'id' );
	$post    = get_post( $post_id );

	if ( ! $post || 'publish' !== $post->post_status ) {
		return new WP_REST_Response( array( 'error' => __( 'Post not found or not published.', 'archiviotor' ) ), 404 );
	}

	$pubkey    = get_post_meta( $post_id, '_archiviotor_pubkey', true ) ?: null;
	$ephemeral = (bool) get_post_meta( $post_id, '_archiviotor_ephemeral', true );

	return new WP_REST_Response( array(
		'post_id'   => $post_id,
		'signature' => get_post_meta( $post_id, '_archiviotor_signature', true ) ?: null,
		'pubkey'    => $pubkey,
		'key_label' => $pubkey ? archiviotor_get_key_label( $pubkey, $ephemeral ) : null,
		'ephemeral' => $ephemeral,
		'stale'     => archiviotor_is_signature_stale( $post_id ),
	), 200 );
}

// ---------------------------------------------------------------------------
// POST /verify/{id}
// ---------------------------------------------------------------------------

function archiviotor_rest_verify( WP_REST_Request $request ): WP_REST_Response {
	// Respect admin setting.
	if ( ! get_option( 'archiviotor_server_verify', 1 ) ) {
		return new WP_REST_Response(
			array( 'error' => __( 'Server-side verification is disabled by the site administrator.', 'archiviotor' ) ),
			403
		);
	}

	$limit = archiviotor_rest_rate_limit_check();
	if ( $limit ) {
		return $limit;
	}

	$post_id = $request->get_param( 'id' );
	$result  = archiviotor_server_verify( $post_id );

	if ( is_wp_error( $result ) ) {
		return new WP_REST_Response( array( 'error' => $result->get_error_message() ), 400 );
	}

	return new WP_REST_Response( $result, 200 );
}

// ---------------------------------------------------------------------------
// POST /sign/{id}
// ---------------------------------------------------------------------------

function archiviotor_rest_save_signature( WP_REST_Request $request ): WP_REST_Response {
	$post_id   = $request->get_param( 'id' );
	$signature = $request->get_param( 'signature' );
	$pubkey    = $request->get_param( 'pubkey' );
	$ephemeral = (bool) $request->get_param( 'ephemeral' );

	if ( ! preg_match( '/^[0-9a-f]{128}$/i', $signature ) ) {
		return new WP_REST_Response( array( 'error' => __( 'Invalid signature format (expected 128 hex characters).', 'archiviotor' ) ), 400 );
	}
	if ( ! preg_match( '/^[0-9a-f]{64}$/i', $pubkey ) ) {
		return new WP_REST_Response( array( 'error' => __( 'Invalid public key format (expected 64 hex characters).', 'archiviotor' ) ), 400 );
	}

	$sig_lc = strtolower( $signature );
	$pub_lc = strtolower( $pubkey );

	update_post_meta( $post_id, '_archiviotor_signature',      $sig_lc );
	update_post_meta( $post_id, '_archiviotor_pubkey',         $pub_lc );
	update_post_meta( $post_id, '_archiviotor_ephemeral',      $ephemeral );
	update_post_meta( $post_id, '_archiviotor_canonical_hash', archiviotor_canonical_hash( $post_id ) );

	archiviotor_append_sig_log( $post_id, $pub_lc, $sig_lc, $ephemeral );

	return new WP_REST_Response( array( 'saved' => true, 'post_id' => $post_id ), 200 );
}

// ---------------------------------------------------------------------------
// GET /manifest
// ---------------------------------------------------------------------------

/**
 * Return a JSON manifest of all signed posts for external archival / verification.
 * Includes: post ID, title, slug, date_gmt, pubkey, key_label, signature prefix,
 * ephemeral flag, stale flag, and a SHA-256 of the live canonical message.
 *
 * Disabled by default. Enable under Settings → Manifest Export.
 * Full signatures are omitted from the manifest to prevent trivial harvesting —
 * they are available individually via /meta/{id}.
 */
function archiviotor_rest_manifest( WP_REST_Request $request ): WP_REST_Response {
	if ( ! get_option( 'archiviotor_manifest_enabled', 0 ) ) {
		return new WP_REST_Response(
			array( 'error' => __( 'The manifest endpoint is disabled. Enable it under ArchivioTOR → Settings.', 'archiviotor' ) ),
			403
		);
	}

	$limit = archiviotor_rest_rate_limit_check();
	if ( $limit ) {
		return $limit;
	}

	$post_types = archiviotor_get_configured_post_types();

	/**
	 * Maximum number of signed posts returned by the manifest endpoint.
	 * Capped to prevent memory exhaustion on large sites. Filterable.
	 */
	$manifest_limit = (int) apply_filters( 'archiviotor_manifest_limit', 500 );

	$query = new WP_Query( array(
		'post_type'      => $post_types,
		'post_status'    => 'publish',
		'posts_per_page' => $manifest_limit,
		'orderby'        => 'date',
		'order'          => 'DESC',
		'meta_query'     => array( array(
			'key'     => '_archiviotor_signature',
			'compare' => 'EXISTS',
		) ),
		'no_found_rows'  => true,
	) );

	$entries = array();
	foreach ( $query->posts as $post ) {
		$pubkey    = get_post_meta( $post->ID, '_archiviotor_pubkey', true );
		$signature = get_post_meta( $post->ID, '_archiviotor_signature', true );
		$ephemeral = (bool) get_post_meta( $post->ID, '_archiviotor_ephemeral', true );
		$stale     = archiviotor_is_signature_stale( $post->ID );

		$entries[] = array(
			'post_id'          => $post->ID,
			'title'            => $post->post_title,
			'slug'             => $post->post_name,
			'date_gmt'         => $post->post_date_gmt,
			'url'              => get_permalink( $post->ID ),
			'pubkey'           => $pubkey,
			// archiviotor_get_key_label() returns null when $ephemeral is true,
			// so labels for ephemeral-flagged posts are never exposed in the
			// manifest — even if someone registered the ephemeral key in the
			// registry with a human-readable label. This is enforced in the
			// function itself (see includes/key-registry.php) and is not
			// dependent on the registry entry being absent.
			'key_label'        => $pubkey ? archiviotor_get_key_label( $pubkey, $ephemeral ) : null,
			'signature_prefix' => $signature ? substr( $signature, 0, 16 ) . '…' : null,
			'ephemeral'        => $ephemeral,
			'stale'            => $stale,
			'canonical_hash'   => archiviotor_canonical_hash( $post->ID ),
		);
	}

	// site_url is intentionally omitted. It serves no verification purpose
	// (each entry already carries its own permalink) and would link the onion
	// address to a clearweb origin if WordPress' siteurl option is
	// misconfigured or if this endpoint is ever reverse-proxied publicly.
	return new WP_REST_Response( array(
		'generated_at' => gmdate( 'c' ),
		'post_count'   => count( $entries ),
		'truncated'    => ( count( $entries ) >= $manifest_limit ),
		'limit'        => $manifest_limit,
		'format'       => 'archiviotor-manifest-v1',
		'entries'      => $entries,
	), 200 );
}

// ---------------------------------------------------------------------------
// GET /sig-log/{id}
// ---------------------------------------------------------------------------

function archiviotor_rest_sig_log( WP_REST_Request $request ): WP_REST_Response {
	$post_id = $request->get_param( 'id' );
	$post    = get_post( $post_id );

	if ( ! $post ) {
		return new WP_REST_Response( array( 'error' => __( 'Post not found.', 'archiviotor' ) ), 404 );
	}

	$log = archiviotor_get_sig_log( $post_id );

	return new WP_REST_Response( array(
		'post_id' => $post_id,
		'count'   => count( $log ),
		'log'     => $log,
	), 200 );
}
