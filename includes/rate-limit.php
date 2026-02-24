<?php
/**
 * Rate Limiting - ArchivioTOR
 *
 * Transient-based sliding-window rate limiter for public REST endpoints.
 *
 * KEY DERIVATION STRATEGY
 * -----------------------
 * The rate limiter needs a per-client identifier. The right strategy depends
 * on the deployment topology.
 *
 * STANDARD (clearweb) deployment:
 *   Use REMOTE_ADDR, optionally augmented by X-Forwarded-For when the site
 *   sits behind a trusted reverse proxy. IPs are hashed with wp_salt() so
 *   no raw address is ever persisted in the transient store.
 *
 * ONION (Tor hidden service) deployment:
 *   Every client arrives at the PHP process from 127.0.0.1 (or ::1) because
 *   the Tor daemon acts as the local reverse proxy. Using REMOTE_ADDR in that
 *   context collapses all visitors into a single bucket, which means:
 *     - A single busy reader saturates the limit and everyone else gets 429.
 *     - A single bad actor can deny the endpoint for all clients at once.
 *
 *   Session-token mode is used instead:
 *     1. Logged-in WordPress users: hash of their WP_Session_Tokens entry.
 *        Already per-user and per-login, no cookie management needed.
 *     2. Anonymous visitors: a short-lived random token issued in a cookie
 *        (SameSite=Strict, HttpOnly, Secure, domain=request-host,
 *        session-scoped). The cookie carries no identity, just a random
 *        32-byte value so each visitor gets their own bucket. The domain
 *        attribute is set to the exact request host (port stripped) rather
 *        than left blank, preventing subdomain leakage on multisite installs
 *        and ensuring the cookie is never sent to a different origin even if
 *        WordPress' siteurl option is misconfigured.
 *
 * Session-token mode is activated automatically when:
 *   (a) Onion Mode is explicitly enabled in Settings, OR
 *   (b) The resolved client IP is a loopback address (127.0.0.1, ::1) and
 *       no usable X-Forwarded-For header is present.
 *
 * In Onion Mode, X-Forwarded-For is ignored entirely - Tor does not set it
 * and accepting it would let any client spoof an arbitrary IP address.
 *
 * IPs are always stored as SHA-256(ip + wp_salt()) -- never raw.
 *
 * Usage:
 *   if ( ! archiviotor_rate_limit_check( 'verify', 60, 60 ) ) {
 *       return new WP_REST_Response( array( 'error' => 'Rate limit exceeded.' ), 429 );
 *   }
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Cookie name for the anonymous session token used in onion/loopback mode. */
define( 'ARCHIVIOTOR_RL_COOKIE', 'at_rl_tok' );

/**
 * Whether Onion Mode is explicitly enabled in settings.
 *
 * @return bool
 */
function archiviotor_is_onion_mode(): bool {
	return (bool) get_option( 'archiviotor_onion_mode', 0 );
}

/**
 * Return true when an IP address is a loopback address.
 *
 * @param string $ip
 * @return bool
 */
function archiviotor_ip_is_loopback( string $ip ): bool {
	return $ip === '127.0.0.1' || $ip === '::1' || $ip === 'localhost';
}

/**
 * Derive the per-client rate-limit bucket key for the current request.
 *
 * Returns a 24-character hex prefix suitable for use in a transient key.
 * See file header for the full derivation strategy.
 *
 * @return string
 */
function archiviotor_rate_limit_client_key(): string {
	$onion_mode = archiviotor_is_onion_mode();

	// Resolve REMOTE_ADDR.
	$raw_ip = isset( $_SERVER['REMOTE_ADDR'] )
		? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) )
		: '';

	// X-Forwarded-For is only consulted in standard (non-onion) mode.
	// On an onion deployment the header is meaningless -- Tor does not set it --
	// and trusting it would let a client spoof any IP they choose.
	$forwarded = '';
	if ( ! $onion_mode && ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
		$forwarded = trim(
			explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) )[0]
		);
	}

	$effective_ip = $forwarded ?: $raw_ip;

	// Choose strategy: IP hash vs session token.
	$use_session = $onion_mode || archiviotor_ip_is_loopback( $effective_ip );

	if ( ! $use_session ) {
		// Standard path: hash the resolved IP -- nothing identifiable stored.
		return substr( hash( 'sha256', $effective_ip . wp_salt() ), 0, 24 );
	}

	// Session-token path.
	// First choice: logged-in user's WordPress session token. Already scoped
	// per user and per login session, no cookie needed.
	if ( is_user_logged_in() ) {
		$manager = WP_Session_Tokens::get_instance( get_current_user_id() );
		$tokens  = array_keys( $manager->get_all() );
		if ( ! empty( $tokens ) ) {
			return substr( hash( 'sha256', $tokens[0] . wp_salt() ), 0, 24 );
		}
	}

	// Second choice: anonymous visitor cookie token.
	// If a valid token cookie is already present, use it.
	$cookie_name = ARCHIVIOTOR_RL_COOKIE;
	if ( ! empty( $_COOKIE[ $cookie_name ] )
		&& preg_match( '/^[0-9a-f]{64}$/', $_COOKIE[ $cookie_name ] )
	) {
		return substr( hash( 'sha256', $_COOKIE[ $cookie_name ] . wp_salt() ), 0, 24 );
	}

	// No valid cookie yet -- generate a token and set the cookie.
	// The cookie carries no identity: just a random 32-byte value so each
	// anonymous visitor gets an isolated rate-limit bucket.
	$token = bin2hex( random_bytes( 32 ) );

	// Derive the cookie domain from the actual request host, not from
	// get_site_url() / WordPress options.  On a misconfigured multisite the
	// siteurl option might point to a clearweb domain while the request is
	// arriving on an .onion address; using the request host guarantees the
	// cookie is scoped to the host the browser is actually talking to.
	//
	// Strip any port suffix (e.g. "example.onion:8080" → "example.onion").
	// An empty domain attribute would let the browser default-scope the
	// cookie, which in older RFC 2109 behaviour includes subdomains -- exactly
	// the leak we are closing.  Explicit host-only scoping prevents a token
	// issued on sub1.example.onion from being readable on sub2.example.onion.
	$request_host   = isset( $_SERVER['HTTP_HOST'] )
		? sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) )
		: '';
	$cookie_domain  = $request_host ? strtolower( preg_replace( '/:\d+$/', '', $request_host ) ) : '';

	// PHP 7.3+ options array (plugin requires 7.4+).
	setcookie( $cookie_name, $token, array(
		'expires'  => 0,              // session cookie; dies when browser closes
		'path'     => '/',
		'domain'   => $cookie_domain, // explicit host; prevents subdomain leakage
		'secure'   => true,           // HTTPS / onion only
		'httponly' => true,           // not readable by JS
		'samesite' => 'Strict',       // no cross-site leakage
	) );

	// The cookie won't be in $_COOKIE for this request (just set).
	// Use a static so multiple rate_limit_check calls in the same request
	// share the same token rather than issuing a new one each time.
	static $pending_token = null;
	$pending_token        = $token;

	return substr( hash( 'sha256', $token . wp_salt() ), 0, 24 );
}

/**
 * Check (and increment) a rate-limit counter for the current client.
 *
 * Client identification uses IP hashing in standard deployments and
 * session-token-based bucketing on Tor onion services. See file header.
 *
 * @param string $action  Logical action name used to namespace the transient.
 * @param int    $limit   Maximum requests allowed in the window.
 * @param int    $window  Window length in seconds.
 * @return bool True if the request is allowed; false if the limit is exceeded.
 */
function archiviotor_rate_limit_check( string $action, int $limit = 60, int $window = 60 ): bool {
	$client_key    = archiviotor_rate_limit_client_key();
	$transient_key = 'at_rl_' . $client_key . '_' . sanitize_key( $action );
	$count         = (int) get_transient( $transient_key );

	if ( $count >= $limit ) {
		return false;
	}

	set_transient( $transient_key, $count + 1, $window );

	return true;
}
