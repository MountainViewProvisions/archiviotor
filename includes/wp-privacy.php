<?php
/**
 * WordPress Identity Signal Suppression — ArchivioTOR
 *
 * WordPress itself emits several HTTP-level and HTML-level signals that can
 * fingerprint the server and narrow correlation attacks, even when the crypto
 * layer is sound. On a Tor/onion deployment these signals are particularly
 * harmful because they help an adversary confirm that a given .onion address
 * is running WordPress and identify the approximate version.
 *
 * The signals suppressed by this module when the setting is enabled:
 *
 *   1. <meta name="generator" content="WordPress 6.x"> — emitted in <head>
 *      by the wp_generator hook. Reveals the WP major version to any client.
 *
 *   2. ?ver=X.Y.Z query strings appended to enqueued scripts and styles —
 *      WordPress adds these version suffixes by default to bust browser caches.
 *      They leak the WP core version (on core assets) and individual plugin /
 *      theme versions (on plugin/theme assets) in every page response.
 *      This module strips ?ver= from ALL enqueued assets, not only ArchivioTOR
 *      ones, so the fingerprint reduction is site-wide.
 *
 *   3. X-Pingback header and xmlrpc.php pingback endpoint — WordPress adds an
 *      X-Pingback: http://example.com/xmlrpc.php header to every front-end
 *      response and registers a pingback method in xmlrpc.php. The header
 *      advertises the xmlrpc.php URL; the endpoint itself has a long history
 *      of abuse (DDoS amplification, port scanning). Neither is needed on a
 *      signing-focused onion site.
 *
 * None of these removals affect signing, verification, or any ArchivioTOR
 * functionality. They affect only what WordPress leaks to readers and scrapers.
 *
 * OPTION: 'archiviotor_wp_privacy' (int, default 0)
 *   0 — suppression disabled (WordPress default behaviour preserved)
 *   1 — all three suppressions active
 *
 * Hooks are registered only when the option is enabled, so there is zero
 * runtime cost when the feature is off.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Register suppression hooks if the WP Privacy option is enabled.
 * Called on 'init' so options are available and hooks fire at the right time.
 */
add_action( 'init', 'archiviotor_wp_privacy_init' );

function archiviotor_wp_privacy_init(): void {
	if ( ! get_option( 'archiviotor_wp_privacy', 0 ) ) {
		return;
	}

	// ── 1. Generator meta tag ────────────────────────────────────────────────
	// WordPress outputs <meta name="generator" content="WordPress X.Y"> via the
	// wp_generator action. Removing this action suppresses the tag entirely.
	remove_action( 'wp_head', 'wp_generator' );

	// ── 2. ?ver= version strings on enqueued assets ──────────────────────────
	// WordPress appends ?ver=X.Y.Z to every script and style src URL.  We
	// filter the src/href at a late priority, stripping the ver parameter from
	// the URL entirely. Using the src filters (rather than the enqueue args)
	// means we catch assets enqueued by themes and other plugins as well.
	add_filter( 'style_loader_src',  'archiviotor_strip_ver_query', 9999 );
	add_filter( 'script_loader_src', 'archiviotor_strip_ver_query', 9999 );

	// ── 3. xmlrpc.php pingback header and method ─────────────────────────────
	// The X-Pingback header is added by wp_xmlrpc_server to every front-end
	// response. Remove it via the wp_headers filter.
	add_filter( 'wp_headers', 'archiviotor_remove_pingback_header' );

	// Disable the pingback.ping XML-RPC method specifically (rather than
	// disabling all of xmlrpc, which would break the REST API on some hosts
	// and JetPack integrations some admins rely on).
	add_filter( 'xmlrpc_methods', 'archiviotor_disable_xmlrpc_pingback' );

	// ── 4. Author enumeration via /?author=N redirects ───────────────────────
	// WordPress redirects /?author=1 to /author/username/, leaking every
	// registered username to any visitor. On a Tor/onion site this hands an
	// adversary a confirmed list of account names without any login required.
	// We block the redirect at redirect_canonical; direct requests to author
	// archive URLs are left intact for legitimate readers.
	add_filter( 'redirect_canonical', 'archiviotor_block_author_enum_redirect', 10, 2 );

	// ── 5. REST API user enumeration (/wp-json/wp/v2/users) ──────────────────
	// The WordPress REST API exposes a public /wp/v2/users endpoint by default
	// that returns display names, slugs, and user IDs for all registered users.
	// We remove the endpoint registration entirely so a 404 is returned rather
	// than a 401, avoiding even confirming that the endpoint exists.
	add_filter( 'rest_endpoints', 'archiviotor_remove_rest_user_endpoints' );

	// ── 6. oEmbed discovery signals ──────────────────────────────────────────
	// WordPress injects markup and headers that advertise its oEmbed
	// infrastructure to any client:
	//   (a) <link rel="alternate" type="application/json+oembed"> tags in <head>
	//   (b) A <script> block loading wp-embed.js
	//   (c) A Link: header advertising the REST API root
	// None serve a purpose on a signing-focused onion site and each confirms
	// to a passive observer that the server is running WordPress.
	remove_action( 'wp_head',          'wp_oembed_add_discovery_links' );
	remove_action( 'wp_head',          'wp_oembed_add_host_js' );
	remove_action( 'wp_head',          'rest_output_link_wp_head',   10 );
	remove_action( 'template_redirect','rest_output_link_header',     11 );
}

/**
 * Strip the ?ver= query parameter from an asset URL.
 *
 * Removes only the 'ver' parameter, leaving any other query parameters (e.g.
 * custom cache-buster keys) intact.
 *
 * @param string $src Asset URL.
 * @return string URL with the ver parameter removed.
 */
function archiviotor_strip_ver_query( string $src ): string {
	if ( false === strpos( $src, 'ver=' ) ) {
		return $src;
	}
	return remove_query_arg( 'ver', $src );
}

/**
 * Remove the X-Pingback header from WordPress front-end responses.
 *
 * @param array $headers Current response headers.
 * @return array Headers with X-Pingback removed.
 */
function archiviotor_remove_pingback_header( array $headers ): array {
	unset( $headers['X-Pingback'] );
	return $headers;
}

/**
 * Disable the pingback.ping XML-RPC method.
 *
 * WordPress registers xmlrpc.php as an endpoint and includes pingback.ping
 * among its methods. This method has been routinely abused for DDoS
 * amplification and is of no value on a signing-focused site. Removing it
 * from the methods array disables the pingback path without disabling the
 * rest of XML-RPC (which some hosts use for remote publishing or monitoring).
 *
 * @param array $methods Registered XML-RPC methods.
 * @return array Methods with pingback.ping and pingback.extensions.getPingbacks removed.
 */
function archiviotor_disable_xmlrpc_pingback( array $methods ): array {
	unset( $methods['pingback.ping'] );
	unset( $methods['pingback.extensions.getPingbacks'] );
	return $methods;
}

// ---------------------------------------------------------------------------
// Author enumeration block
// ---------------------------------------------------------------------------

/**
 * Block the /?author=N → /author/username/ redirect used for user enumeration.
 *
 * WordPress processes numeric author queries by redirecting to the author
 * archive slug, which reveals every registered username in sequence. We
 * intercept redirect_canonical and return false (no redirect) when the
 * original request contains an 'author' query variable with a numeric value.
 *
 * This does not disable author archive pages themselves — a visitor who
 * already knows a username and navigates to /author/username/ will still
 * reach the archive. It closes only the /?author=N enumeration path.
 *
 * @param string $redirect_url  The URL WordPress wants to redirect to.
 * @param string $requested_url The original requested URL.
 * @return string|false Redirect URL, or false to suppress the redirect.
 */
function archiviotor_block_author_enum_redirect( string $redirect_url, string $requested_url ) {
	if ( isset( $_GET['author'] ) && is_numeric( $_GET['author'] ) ) {
		return false;
	}
	return $redirect_url;
}

// ---------------------------------------------------------------------------
// REST API user endpoint removal
// ---------------------------------------------------------------------------

/**
 * Remove the /wp/v2/users and /wp/v2/users/{id} REST endpoints.
 *
 * WordPress registers these as publicly readable by default, returning
 * display names, slugs, and numeric IDs for every registered user without
 * authentication. On an onion site an adversary can enumerate all accounts
 * in a single unauthenticated GET request.
 *
 * We remove the routes from the endpoint registry entirely so the server
 * returns a 404 rather than a 401. Returning 404 avoids confirming that
 * a user endpoint exists at all, which a 401 would do.
 *
 * Note: this does not affect the REST API itself or any ArchivioTOR
 * endpoints — only the two user-listing routes are removed.
 *
 * @param array $endpoints Registered REST endpoints.
 * @return array Endpoints with the user routes removed.
 */
function archiviotor_remove_rest_user_endpoints( array $endpoints ): array {
	unset( $endpoints['/wp/v2/users'] );
	unset( $endpoints['/wp/v2/users/(?P<id>[\\d]+)'] );
	return $endpoints;
}
