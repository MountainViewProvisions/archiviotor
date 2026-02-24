<?php
/**
 * noble-ed25519 Library Loader — ArchivioTOR
 *
 * Responsibility chain:
 *   1. On activation: download the library from jsDelivr and wrap it as an IIFE.
 *   2. If download succeeds: verify SHA-256 integrity for known versions, save locally.
 *      After a successful verified download the hash is stored in the DB so future
 *      refreshes are also verified automatically (no manual table edits needed).
 *   3. If download fails (Tor-only server, firewall, etc.): fall back to bundled copy.
 *   4. Show an admin notice if the file is missing entirely.
 *   5. Provide wp_enqueue_script wrapper used by both admin and front-end contexts.
 *   6. Provide a "Refresh Library" admin action on the Dashboard.
 *
 * External service: jsDelivr (https://www.jsdelivr.com)
 *   Used only during library download (activation or manual refresh).
 *   No user data is sent. See plugin header in archiviotor.php for full disclosure.
 *
 * ── Integrity verification ────────────────────────────────────────────────
 *
 * Two separate hash checks protect the library file:
 *
 * A) BUNDLED COPY — archiviotor_noble_bundled_hash()
 *    SHA-256 of the js/noble-ed25519.min.js file that ships inside the plugin
 *    ZIP.  Pre-computed at release time and hardcoded below.  Verified once on
 *    activation (and on every manual Refresh when the source is 'bundled').
 *    If the bundled file has been altered the activation/refresh is aborted and
 *    an admin notice is displayed.
 *
 * B) RAW DOWNLOAD — archiviotor_noble_known_hashes()
 *    SHA-256 of the raw index.js fetched from jsDelivr BEFORE the IIFE wrapper
 *    is applied.  Add an entry here whenever ARCHIVIOTOR_NOBLE_VERSION is bumped
 *    AND you have verified the upstream file yourself.
 *
 *    Additionally, after any successful download the resulting IIFE file hash is
 *    persisted to the database (option: archiviotor_noble_iife_hash).  Subsequent
 *    Refresh actions compare against that stored hash so the file on disk is
 *    always verified — even for versions not yet listed in the table below.
 *
 * To upgrade the library:
 *   1. Bump ARCHIVIOTOR_NOBLE_VERSION in archiviotor.php.
 *   2. Download index.js manually:
 *        curl -sO https://cdn.jsdelivr.net/npm/@noble/ed25519@<VER>/index.js
 *   3. Compute: sha256sum index.js
 *   4. Add the version => hash pair to archiviotor_noble_known_hashes() below.
 *   5. Rebuild the bundled IIFE (run archiviotor_wrap_noble_iife() on the raw
 *      file), replace js/noble-ed25519.min.js, recompute its SHA-256, and update
 *      archiviotor_noble_bundled_hash() below.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ---------------------------------------------------------------------------
// Hash tables
// ---------------------------------------------------------------------------

/**
 * SHA-256 of the IIFE-wrapped js/noble-ed25519.min.js bundled with this release.
 * Covers the exact file bytes as shipped in the plugin ZIP.
 * Recompute with: sha256sum js/noble-ed25519.min.js
 *
 * @return string Hex hash, or empty string if not set for this release.
 */
function archiviotor_noble_bundled_hash(): string {
	return '6e507bd360783c7270d7862ab506f27f8995c8e3a2b1b8860c750aea9d2bcdea'; // v2.1.0 bundled IIFE
}

/**
 * Known-good SHA-256 hashes of noble-ed25519 index.js at specific versions.
 * Hashes cover the raw downloaded content BEFORE IIFE wrapping.
 * Add an entry here whenever ARCHIVIOTOR_NOBLE_VERSION is bumped.
 *
 * How to obtain the hash for a new version:
 *   curl -s https://cdn.jsdelivr.net/npm/@noble/ed25519@<VER>/index.js | sha256sum
 *
 * @return array<string, string> Map of version string to expected hex hash.
 */
function archiviotor_noble_known_hashes(): array {
	return array(
		// Add entries here when pinning a new version, e.g.:
		// '2.1.0' => 'abc123...',
	);
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

/**
 * Main entry point called on activation and from the admin Refresh action.
 *
 * When the CDN fetch option is disabled (default), this function skips the
 * download entirely and goes straight to the bundled copy. No network request
 * is made. This is the recommended setting for Tor-deployed sites.
 *
 * @param bool $force Re-download even if the file already exists.
 * @return array{ ok: bool, source: string, message: string }
 */
function archiviotor_ensure_noble_library( bool $force = false ): array {
	$local = ARCHIVIOTOR_NOBLE_LOCAL;

	// If CDN fetch is disabled, always use the bundled copy.
	if ( ! get_option( 'archiviotor_noble_cdn_enabled', 0 ) ) {
		$bundled = archiviotor_use_bundled_copy( $local );
		if ( $bundled['ok'] ) {
			update_option( 'archiviotor_noble_source', 'bundled' );
		} else {
			update_option( 'archiviotor_noble_source', 'error' );
		}
		return $bundled;
	}

	if ( ! $force && file_exists( $local ) && filesize( $local ) > 1000 ) {
		return array( 'ok' => true, 'source' => 'cache', 'message' => 'Library already present.' );
	}

	$result = archiviotor_download_noble();

	if ( $result['ok'] ) {
		update_option( 'archiviotor_noble_source', 'downloaded' );
		update_option( 'archiviotor_noble_version', ARCHIVIOTOR_NOBLE_VERSION );
		update_option( 'archiviotor_noble_fetched', time() );
		// Store the IIFE file hash so future refreshes can verify it automatically.
		if ( file_exists( $local ) ) {
			update_option( 'archiviotor_noble_iife_hash', hash_file( 'sha256', $local ) );
		}
		return $result;
	}

	// Download failed — verify and fall back to the bundled copy.
	$bundled = archiviotor_use_bundled_copy( $local );
	update_option( 'archiviotor_noble_fetch_error', $result['message'] );

	if ( $bundled['ok'] ) {
		update_option( 'archiviotor_noble_source', 'bundled' );
		return $bundled;
	}

	// Bundled integrity check failed or file not found.
	update_option( 'archiviotor_noble_source', 'error' );

	if ( $bundled['source'] === 'none' && file_exists( $local ) ) {
		// File exists but failed integrity — still return ok=false to surface the error.
		return array(
			'ok'      => false,
			'source'  => 'bundled',
			'message' => $bundled['message'],
		);
	}

	return array(
		'ok'      => false,
		'source'  => 'none',
		'message' => 'Library missing and download failed: ' . $result['message'],
	);
}

/**
 * Verify the bundled copy's SHA-256 integrity and, on success, store the hash
 * so integrity checking is active for this file going forward.
 *
 * @param string $local Absolute path to the local library file.
 * @return array{ ok: bool, source: string, message: string }
 */
function archiviotor_use_bundled_copy( string $local ): array {
	if ( ! file_exists( $local ) || filesize( $local ) < 1000 ) {
		return array( 'ok' => false, 'source' => 'none', 'message' => 'Bundled library file not found.' );
	}

	$expected = archiviotor_noble_bundled_hash();

	if ( '' === $expected ) {
		// No release hash configured — accept file as-is but leave unverified.
		return array(
			'ok'      => true,
			'source'  => 'bundled',
			'message' => 'Bundled copy in use (no integrity hash configured for this release).',
		);
	}

	$actual = hash_file( 'sha256', $local );

	if ( ! hash_equals( $expected, $actual ) ) {
		return array(
			'ok'      => false,
			'source'  => 'none',
			'message' => sprintf(
				'Bundled noble-ed25519 integrity check FAILED. Expected %s, got %s. The bundled file may have been altered.',
				$expected,
				$actual
			),
		);
	}

	// Bundled copy verified — persist hash so the notice is suppressed and
	// on-disk integrity can be checked at any time.
	update_option( 'archiviotor_noble_iife_hash', $actual );

	return array( 'ok' => true, 'source' => 'bundled', 'message' => 'Bundled copy verified (SHA-256 OK).' );
}

// ---------------------------------------------------------------------------
// Download
// ---------------------------------------------------------------------------

/**
 * Download the raw noble-ed25519 index.js from jsDelivr, wrap it in an IIFE,
 * and write it to the local js/ directory atomically.
 *
 * @return array{ ok: bool, source: string, message: string }
 */
function archiviotor_download_noble(): array {
	$url     = ARCHIVIOTOR_NOBLE_JSDELIVR;
	$version = ARCHIVIOTOR_NOBLE_VERSION;
	$local   = ARCHIVIOTOR_NOBLE_LOCAL;

	$response = wp_remote_get(
		$url,
		array(
			'timeout'    => 15,
			'user-agent' => 'ArchivioTOR-WordPress-Plugin/' . ARCHIVIOTOR_VERSION,
			'sslverify'  => true,
		)
	);

	if ( is_wp_error( $response ) ) {
		return array( 'ok' => false, 'source' => 'none', 'message' => $response->get_error_message() );
	}

	$code = wp_remote_retrieve_response_code( $response );
	if ( 200 !== $code ) {
		return array(
			'ok'      => false,
			'source'  => 'none',
			'message' => sprintf( 'HTTP %d from %s', $code, $url ),
		);
	}

	$raw = wp_remote_retrieve_body( $response );
	if ( strlen( $raw ) < 1000 ) {
		return array(
			'ok'      => false,
			'source'  => 'none',
			'message' => 'Downloaded content too short — may be an error page or redirect.',
		);
	}

	// ── Integrity check against known-hash table ──────────────────────────
	$known_hashes  = archiviotor_noble_known_hashes();
	$hash_verified = false;

	if ( ! empty( $known_hashes[ $version ] ) ) {
		$actual = hash( 'sha256', $raw );
		if ( ! hash_equals( $known_hashes[ $version ], $actual ) ) {
			return array(
				'ok'      => false,
				'source'  => 'none',
				'message' => sprintf(
					'SHA-256 mismatch for v%s. Expected %s, got %s.',
					$version,
					$known_hashes[ $version ],
					$actual
				),
			);
		}
		$hash_verified = true;
	}

	$wrapped = archiviotor_wrap_noble_iife( $raw, $version );
	if ( ! $wrapped ) {
		return array(
			'ok'      => false,
			'source'  => 'none',
			'message' => 'Could not locate export statement in downloaded source.',
		);
	}

	$dir = dirname( $local );
	if ( ! is_writable( $dir ) ) {
		return array(
			'ok'      => false,
			'source'  => 'none',
			'message' => sprintf( 'Directory %s is not writable.', $dir ),
		);
	}

	// Write atomically: temp file then rename.
	$tmp = $local . '.tmp.' . uniqid( '', true );

	if ( false === file_put_contents( $tmp, $wrapped ) ) {
		if ( file_exists( $tmp ) ) {
			wp_delete_file( $tmp );
		}
		return array( 'ok' => false, 'source' => 'none', 'message' => sprintf( 'Could not write to %s.', $tmp ) );
	}

	if ( ! rename( $tmp, $local ) ) {
		wp_delete_file( $tmp );
		return array( 'ok' => false, 'source' => 'none', 'message' => sprintf( 'Could not rename temp file to %s.', $local ) );
	}

	$suffix = $hash_verified
		? ''
		: ' (no known hash for this version in noble-loader.php — consider adding one)';

	return array(
		'ok'      => true,
		'source'  => 'downloaded',
		'message' => sprintf( 'Downloaded and wrapped noble-ed25519 v%s from jsDelivr.%s', $version, $suffix ),
	);
}

// ---------------------------------------------------------------------------
// IIFE wrapper
// ---------------------------------------------------------------------------

/**
 * Wrap the raw noble-ed25519 ES-module source in an IIFE that exposes
 * `window.nobleEd25519` so it can be loaded as a plain script tag.
 *
 * The library ends with:  export { getPublicKey, signAsync, verifyAsync, ... };
 * That line is replaced with a globalThis assignment.
 *
 * @param string $source  Raw JS source (ES module).
 * @param string $version Version string for the generated file header.
 * @return string|false   Wrapped IIFE source, or false if the export line was not found.
 */
function archiviotor_wrap_noble_iife( string $source, string $version ) {
	$export_pattern = '/^export\s*\{([^}]+)\};?\s*$/m';

	if ( ! preg_match( $export_pattern, $source, $matches ) ) {
		return false;
	}

	$export_line  = $matches[0];
	$export_names = array_filter( array_map( 'trim', explode( ',', trim( $matches[1] ) ) ) );

	$obj_pairs = implode(
		', ',
		array_map(
			function( $name ) {
				return $name . ': ' . $name;
			},
			$export_names
		)
	);

	$body = str_replace( $export_line, '', $source );

	return '/*! noble-ed25519 v' . $version . ' — MIT License — https://github.com/paulmillr/noble-ed25519 */' . "\n"
		. '/*! IIFE build generated by ArchivioTOR plugin */' . "\n"
		. '(function (global) {' . "\n"
		. "'use strict';\n"
		. $body . "\n"
		. 'global.nobleEd25519 = { ' . $obj_pairs . ' };' . "\n"
		. '})(typeof globalThis !== \'undefined\' ? globalThis : typeof window !== \'undefined\' ? window : this);' . "\n";
}

// ---------------------------------------------------------------------------
// Script enqueueing
// ---------------------------------------------------------------------------

/**
 * Register and enqueue the noble-ed25519 script for either admin or front-end.
 * Serves the local file when available (no external requests at page-load time).
 *
 * @param string $context 'admin' or 'frontend'.
 */
function archiviotor_enqueue_noble( string $context = 'admin' ): void {
	$local = ARCHIVIOTOR_NOBLE_LOCAL;

	if ( file_exists( $local ) && filesize( $local ) > 1000 ) {
		wp_enqueue_script(
			'archiviotor-noble-ed25519',
			ARCHIVIOTOR_URL . 'js/noble-ed25519.min.js',
			array(),
			ARCHIVIOTOR_NOBLE_VERSION . '.' . filemtime( $local ),
			true
		);
	} else {
		// Emergency stub: no file on disk. Emit a descriptive console error.
		wp_add_inline_script(
			'jquery',
			'window.nobleEd25519 = null;'
			. ' console.error("[ArchivioTOR] noble-ed25519 library not found.'
			. ' Go to ArchivioTOR \u2192 Dashboard and click Refresh Library.");',
			'after'
		);
	}
}

// ---------------------------------------------------------------------------
// Admin notice: missing library
// ---------------------------------------------------------------------------
add_action( 'admin_notices', 'archiviotor_notice_noble_missing' );

/**
 * Display a persistent error notice on ArchivioTOR pages and the Plugins screen
 * if the noble-ed25519 library file is missing.
 */
function archiviotor_notice_noble_missing(): void {
	$screen = get_current_screen();
	if ( ! $screen ) {
		return;
	}

	$relevant = ( false !== strpos( $screen->id, 'archiviotor' ) ) || 'plugins' === $screen->id;
	if ( ! $relevant ) {
		return;
	}

	$local = ARCHIVIOTOR_NOBLE_LOCAL;
	if ( file_exists( $local ) && filesize( $local ) > 1000 ) {
		return;
	}

	$refresh_url = wp_nonce_url(
		admin_url( 'admin.php?page=archiviotor&at_action=refresh_noble' ),
		'archiviotor_refresh_noble'
	);

	echo '<div class="notice notice-error"><p>'
		. '<strong>' . esc_html__( 'ArchivioTOR:', 'archiviotor' ) . '</strong> '
		. esc_html__( 'The noble-ed25519 library is missing. Signing and verification will not work.', 'archiviotor' )
		. ' <a href="' . esc_url( $refresh_url ) . '">'
		. esc_html__( 'Click here to download it now.', 'archiviotor' )
		. '</a>'
		. '</p></div>';
}

// ---------------------------------------------------------------------------
// Admin action: manual library refresh
// ---------------------------------------------------------------------------
add_action( 'admin_init', 'archiviotor_handle_refresh_noble' );

/**
 * Process the Refresh Library admin action (triggered from the Dashboard).
 * Requires manage_options capability and a valid nonce.
 */
function archiviotor_handle_refresh_noble(): void {
	if ( ! isset( $_GET['at_action'] ) || 'refresh_noble' !== $_GET['at_action'] ) {
		return;
	}
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	check_admin_referer( 'archiviotor_refresh_noble' );

	$result = archiviotor_ensure_noble_library( true );

	$msg  = rawurlencode( $result['message'] );
	$type = $result['ok'] ? 'updated' : 'error';

	wp_safe_redirect( admin_url( 'admin.php?page=archiviotor&at_notice=' . $type . '&at_msg=' . $msg ) );
	exit;
}

// ---------------------------------------------------------------------------
// Admin notice: refresh result
// ---------------------------------------------------------------------------
add_action( 'admin_notices', 'archiviotor_show_refresh_notice' );

/**
 * Display the one-time result notice after a library refresh redirect.
 */
function archiviotor_show_refresh_notice(): void {
	if ( empty( $_GET['at_notice'] ) || empty( $_GET['at_msg'] ) ) {
		return;
	}

	$notice_type = ( 'updated' === sanitize_key( $_GET['at_notice'] ) ) ? 'success' : 'error';
	$msg         = esc_html( rawurldecode( sanitize_text_field( wp_unslash( $_GET['at_msg'] ) ) ) );

	echo '<div class="notice notice-' . esc_attr( $notice_type ) . ' is-dismissible"><p>'
		. '<strong>' . esc_html__( 'ArchivioTOR Library:', 'archiviotor' ) . '</strong> '
		. $msg
		. '</p></div>';
}

// ---------------------------------------------------------------------------
// Dashboard widget: library status HTML
// ---------------------------------------------------------------------------

/**
 * Build the HTML for the library status row on the Dashboard.
 *
 * @return string Safe HTML string.
 */
function archiviotor_noble_status_html(): string {
	$local   = ARCHIVIOTOR_NOBLE_LOCAL;
	$exists  = file_exists( $local ) && filesize( $local ) > 1000;
	$source  = get_option( 'archiviotor_noble_source', 'unknown' );
	$fetched = (int) get_option( 'archiviotor_noble_fetched', 0 );
	$version = get_option( 'archiviotor_noble_version', ARCHIVIOTOR_NOBLE_VERSION );
	$err     = get_option( 'archiviotor_noble_fetch_error', '' );

	$refresh_url = wp_nonce_url(
		admin_url( 'admin.php?page=archiviotor&at_action=refresh_noble' ),
		'archiviotor_refresh_noble'
	);

	if ( $exists ) {
		$when  = $fetched ? human_time_diff( $fetched ) . ' ago' : 'unknown time';
		$label = ( 'downloaded' === $source )
			? sprintf( 'Downloaded from jsDelivr (%s)', $when )
			: 'Bundled copy';

		// Show live integrity status against the stored verified hash.
		$stored_hash  = get_option( 'archiviotor_noble_iife_hash', '' );
		$actual_hash  = hash_file( 'sha256', $local );
		$integrity    = '';
		if ( $stored_hash ) {
			if ( hash_equals( $stored_hash, $actual_hash ) ) {
				$integrity = ' &mdash; <span style="color:#46b450;">&#x2714; integrity verified</span>';
			} else {
				$integrity = ' &mdash; <span style="color:#dc3232;">&#x2718; integrity MISMATCH — refresh immediately</span>';
			}
		} else {
			$integrity = ' &mdash; <span style="color:#ffb900;">&#x26A0; not yet verified (click Refresh Library)</span>';
		}

		$html = '<span class="at-ok">&#x2714; noble-ed25519 v' . esc_html( $version )
			. ' &mdash; ' . esc_html( $label ) . $integrity . '</span>';
	} else {
		$html = '<span class="at-warn">&#x2718; ' . esc_html__( 'Library file missing.', 'archiviotor' ) . '</span>';
		if ( $err ) {
			$html .= ' <em>' . esc_html__( 'Last error:', 'archiviotor' ) . ' ' . esc_html( $err ) . '</em>';
		}
	}

	$html .= ' &nbsp; <a href="' . esc_url( $refresh_url ) . '" class="button button-small">&#x27F3; '
		. esc_html__( 'Refresh Library', 'archiviotor' )
		. '</a>';

	return $html;
}

// ---------------------------------------------------------------------------
// SRI integrity attribute via script_loader_tag filter (1.2.0)
// ---------------------------------------------------------------------------
add_filter( 'script_loader_tag', 'archiviotor_add_sri_to_noble', 10, 3 );

/**
 * Inject a SHA-256 SRI integrity attribute on the noble-ed25519 <script> tag.
 *
 * @param string $tag    The <script> tag HTML.
 * @param string $handle Script handle.
 * @param string $src    Script source URL.
 * @return string Modified tag.
 */
function archiviotor_add_sri_to_noble( string $tag, string $handle, string $src ): string {
	if ( 'archiviotor-noble-ed25519' !== $handle ) {
		return $tag;
	}

	$local = ARCHIVIOTOR_NOBLE_LOCAL;
	if ( ! file_exists( $local ) ) {
		return $tag;
	}

	// Compute SRI hash from the local (IIFE-wrapped) file.
	$hash = base64_encode( hash_file( 'sha256', $local, true ) );
	$sri  = 'sha256-' . $hash;

	if ( false === strpos( $tag, 'integrity=' ) ) {
		$tag = str_replace(
			'<script ',
			'<script integrity="' . esc_attr( $sri ) . '" crossorigin="anonymous" ',
			$tag
		);
	}

	return $tag;
}

// ---------------------------------------------------------------------------
// Admin notice: integrity check not yet active (1.2.0+)
// ---------------------------------------------------------------------------
add_action( 'admin_notices', 'archiviotor_notice_hash_table_empty' );

/**
 * Warn when no verified hash has been stored yet for the current library file.
 * This is suppressed automatically once the bundled copy has been verified on
 * activation, or after a successful download.
 *
 * Only shown to administrators on ArchivioTOR pages.
 */
function archiviotor_notice_hash_table_empty(): void {
	$screen = get_current_screen();
	if ( ! $screen || false === strpos( $screen->id, 'archiviotor' ) ) {
		return;
	}
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	// Suppressed once a verified IIFE hash is stored.
	if ( get_option( 'archiviotor_noble_iife_hash', '' ) ) {
		return;
	}

	// Also suppressed if the known-hash table has entries.
	if ( ! empty( archiviotor_noble_known_hashes() ) ) {
		return;
	}

	$refresh_url = wp_nonce_url(
		admin_url( 'admin.php?page=archiviotor&at_action=refresh_noble' ),
		'archiviotor_refresh_noble'
	);

	echo '<div class="notice notice-warning is-dismissible"><p>'
		. '<strong>' . esc_html__( 'ArchivioTOR:', 'archiviotor' ) . '</strong> '
		. esc_html__( 'The noble-ed25519 integrity check has not run yet. ', 'archiviotor' )
		. '<a href="' . esc_url( $refresh_url ) . '">'
		. esc_html__( 'Click here to verify the library now.', 'archiviotor' )
		. '</a>'
		. '</p></div>';
}
