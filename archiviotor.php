<?php
/**
 * Plugin Name:       ArchivioTOR
 * Plugin URI:        https://github.com/archiviotor
 * Description:       Privacy-first Ed25519 cryptographic signing & verification for WordPress posts. Keys never leave your browser. Tor-compatible.
 * Version:           1.4.6
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            ArchivioTOR Project
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       archiviotor
 * Domain Path:       /languages
 *
 * == External Services ==
 * This plugin may optionally contact jsDelivr (https://www.jsdelivr.com) when
 * the "CDN library fetch" setting is explicitly enabled by the administrator.
 * This setting is disabled by default. When disabled, the bundled copy of
 * noble-ed25519 is used and no outbound request is ever made. If enabled,
 * a one-time download occurs on activation or manual refresh with no user data
 * transmitted. jsDelivr Privacy Policy: https://www.jsdelivr.com/privacy-policy-jsdelivr-com
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'ARCHIVIOTOR_VERSION', '1.4.6' );
define( 'ARCHIVIOTOR_DIR', plugin_dir_path( __FILE__ ) );
define( 'ARCHIVIOTOR_URL', plugin_dir_url( __FILE__ ) );

/**
 * noble-ed25519 version pinned here. To upgrade, change this constant and update
 * the known-hash table in includes/noble-loader.php.
 */
define( 'ARCHIVIOTOR_NOBLE_VERSION', '2.1.0' );

/**
 * jsDelivr CDN URL for the noble-ed25519 CJS/IIFE bundle.
 * Used only on activation or when the admin manually triggers a refresh.
 */
define(
	'ARCHIVIOTOR_NOBLE_JSDELIVR',
	'https://cdn.jsdelivr.net/npm/@noble/ed25519@' . ARCHIVIOTOR_NOBLE_VERSION . '/index.js'
);

/** Local path for the cached/bundled library file. */
define( 'ARCHIVIOTOR_NOBLE_LOCAL', ARCHIVIOTOR_DIR . 'js/noble-ed25519.min.js' );

// ---------------------------------------------------------------------------
// Includes
// ---------------------------------------------------------------------------
require_once ARCHIVIOTOR_DIR . 'includes/rate-limit.php';
require_once ARCHIVIOTOR_DIR . 'includes/key-registry.php';
require_once ARCHIVIOTOR_DIR . 'includes/class-blake3.php';
require_once ARCHIVIOTOR_DIR . 'includes/class-hash-helper.php';
require_once ARCHIVIOTOR_DIR . 'includes/media-hash.php';
require_once ARCHIVIOTOR_DIR . 'includes/post-meta.php';
require_once ARCHIVIOTOR_DIR . 'includes/verification.php';
require_once ARCHIVIOTOR_DIR . 'includes/rest-api.php';
require_once ARCHIVIOTOR_DIR . 'includes/noble-loader.php';
require_once ARCHIVIOTOR_DIR . 'includes/strict-containment.php';
require_once ARCHIVIOTOR_DIR . 'includes/wp-privacy.php';
require_once ARCHIVIOTOR_DIR . 'includes/server-verify-page.php';
require_once ARCHIVIOTOR_DIR . 'includes/admin-notices.php';
require_once ARCHIVIOTOR_DIR . 'includes/shortcode-verification-page.php';
require_once ARCHIVIOTOR_DIR . 'admin/admin-menu.php';
require_once ARCHIVIOTOR_DIR . 'admin/verification-page.php';
require_once ARCHIVIOTOR_DIR . 'admin/key-registry-page.php';
require_once ARCHIVIOTOR_DIR . 'admin/threat-model-page.php';
require_once ARCHIVIOTOR_DIR . 'admin/offline-sign-page.php';

// ---------------------------------------------------------------------------
// Activation / Deactivation
// ---------------------------------------------------------------------------
register_activation_hook( __FILE__, 'archiviotor_activate' );
register_deactivation_hook( __FILE__, 'archiviotor_deactivate' );

function archiviotor_activate(): void {
	archiviotor_ensure_noble_library();

	// --- Tor-safe defaults ---------------------------------------------------
	// add_option() is a no-op when the option already exists, so these only
	// apply on a fresh install. Existing sites that have already configured
	// these options are never affected.
	//
	// wp_privacy: suppress WordPress version fingerprints (?ver= query strings,
	// the generator <meta> tag, and the X-Pingback header/method). Enabled by
	// default because virtually every .onion WordPress deployment benefits from
	// this and the downside of having it on is negligible.
	add_option( 'archiviotor_wp_privacy', 1 );

	// onion_mode: switches rate limiting from IP-hash bucketing to per-session
	// cookie tokens, which is correct on a Tor hidden service where every
	// client arrives as 127.0.0.1. Also disables X-Forwarded-For trust.
	add_option( 'archiviotor_onion_mode', 1 );
	// -------------------------------------------------------------------------

	flush_rewrite_rules();
}

function archiviotor_deactivate(): void {
	flush_rewrite_rules();
}

// ---------------------------------------------------------------------------
// i18n
// ---------------------------------------------------------------------------
add_action( 'init', 'archiviotor_load_textdomain' );

function archiviotor_load_textdomain(): void {
	load_plugin_textdomain( 'archiviotor', false, dirname( plugin_basename( __FILE__ ) ) . '/languages' );
}

// ---------------------------------------------------------------------------
// Front-end assets
// ---------------------------------------------------------------------------
add_action( 'wp_enqueue_scripts', 'archiviotor_frontend_assets' );

function archiviotor_frontend_assets(): void {
	// In Strict Containment Mode the badge is fully server-rendered — no JS,
	// no REST fetch, no inline script blocks. Bail before enqueueing anything
	// so no handles, nonces, or localized data are registered at all.
	if ( archiviotor_scm_enabled() ) {
		return;
	}

	archiviotor_enqueue_noble( 'frontend' );

	wp_enqueue_script(
		'archiviotor-frontend',
		ARCHIVIOTOR_URL . 'js/archiviotor-frontend.js',
		array( 'archiviotor-noble-ed25519' ),
		ARCHIVIOTOR_VERSION,
		true
	);
	wp_localize_script( 'archiviotor-frontend', 'ArchivioTOR_Frontend', array(
		'rest_url' => rest_url( 'archiviotor/v1/' ),
		'nonce'    => wp_create_nonce( 'wp_rest' ),
	) );
	wp_enqueue_style(
		'archiviotor-frontend',
		ARCHIVIOTOR_URL . 'js/archiviotor-frontend.css',
		array(),
		ARCHIVIOTOR_VERSION
	);
}

// ---------------------------------------------------------------------------
// Signature badge on post content
// ---------------------------------------------------------------------------
add_filter( 'the_content', 'archiviotor_append_badge' );

/**
 * Append the Ed25519 signature verification badge to singular post content.
 * Respects the archiviotor_show_badge setting and the configured post types.
 *
 * @param string $content Post content.
 * @return string Modified content.
 */
function archiviotor_append_badge( string $content ): string {
	if ( ! is_singular() ) {
		return $content;
	}
	if ( ! get_option( 'archiviotor_show_badge', 1 ) ) {
		return $content;
	}

	$post_id = get_the_ID();
	if ( ! in_array( get_post_type( $post_id ), archiviotor_get_configured_post_types(), true ) ) {
		return $content;
	}

	$signature = get_post_meta( $post_id, '_archiviotor_signature', true );
	$pubkey    = get_post_meta( $post_id, '_archiviotor_pubkey', true );

	if ( ! $signature || ! $pubkey ) {
		return $content;
	}

	// ── Strict Containment Mode path ─────────────────────────────────────────
	// Fully server-rendered badge; no JS, no AJAX, no data-* hooks.
	// Assets were already dequeued by archiviotor_scm_dequeue_frontend().
	if ( archiviotor_scm_enabled() ) {
		return $content . archiviotor_scm_badge_html( $post_id );
	}

	// ── Standard (JS-enhanced) path ──────────────────────────────────────────
	$ephemeral = get_post_meta( $post_id, '_archiviotor_ephemeral', true );
	$stale     = archiviotor_is_signature_stale( $post_id );
	$key_label = archiviotor_get_key_label( $pubkey, (bool) $ephemeral );

	$eph_label = $ephemeral
		? '<span class="at-eph-badge">' . esc_html__( "\xe2\x9a\xa0 One-time key — cannot be linked to other posts or the author\xe2\x80\x99s ongoing identity", 'archiviotor' ) . '</span>'
		: '';

	$stale_label = ( true === $stale )
		? '<span class="at-stale-badge">&#x26A0; ' . esc_html__( 'Stale — content may have changed', 'archiviotor' ) . '</span>'
		: '';

	$label_tag = $key_label
		? '<span class="at-key-label">' . esc_html( $key_label ) . '</span>'
		: '';

	$short_key = substr( $pubkey, 0, 16 ) . "\xe2\x80\xa6";

	$badge = sprintf(
		'<div class="archiviotor-badge" data-post-id="%1$s" data-pubkey="%2$s" data-signature="%3$s" data-ephemeral="%4$s">'
		. '<span class="at-icon">&#x1F510;</span>'
		. '<span class="at-label">%5$s</span>'
		. '%6$s'
		. '%7$s'
		. '%8$s'
		. '<code class="at-key" title="%2$s">%9$s</code>'
		. '<button class="at-verify-btn" type="button">%10$s</button>'
		. '<span class="at-status"></span>'
		. '</div>',
		esc_attr( $post_id ),
		esc_attr( $pubkey ),
		esc_attr( $signature ),
		esc_attr( $ephemeral ? '1' : '0' ),
		esc_html__( 'Ed25519 Signed', 'archiviotor' ),
		$eph_label,
		$stale_label,
		$label_tag,
		esc_html( $short_key ),
		esc_html__( 'Verify now', 'archiviotor' )
	);

	return $content . $badge;
}
