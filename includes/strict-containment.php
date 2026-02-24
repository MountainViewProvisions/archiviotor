<?php
/**
 * Strict Containment Mode — ArchivioTOR
 *
 * When enabled (Settings → Strict Containment Mode), this module enforces:
 *
 *  1. Fully server-side badge and shortcode rendering — no JS injection, no
 *     AJAX, no DOM manipulation. Badges are placed directly in the post content
 *     flow and remain visible with JavaScript disabled and under Tor Browser's
 *     most aggressive privacy settings (Security Level: Safest).
 *
 *  2. Metadata minimisation — plugin-introduced HTML comments, generator meta,
 *     and version strings are suppressed in plugin output.
 *
 *  3. External dependency containment — noble CDN fallback is disabled; the
 *     plugin's frontend JS and CSS are not enqueued. All cryptographic data
 *     presented in SCM output comes from values already stored in post-meta
 *     and verified server-side (PHP Sodium) or presented verbatim for
 *     out-of-band reader verification.
 *
 *  4. Outbound link neutralisation — all <a> elements and link-related
 *     attributes in shortcode and verification output are stripped by a
 *     DOMDocument-based sanitiser before the string is returned. Raw URL
 *     values are preserved as plain text.
 *
 * Scope: plugin output only. This mode does not dequeue unrelated scripts,
 * modify theme behaviour, alter caching, or provide anonymity or network
 * protection. WordPress hardening and Tor/onion deployment are assumed to be
 * handled separately.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * Public API (used by archiviotor.php and shortcode-verification-page.php):
 *
 *   archiviotor_scm_enabled()          → bool
 *   archiviotor_scm_badge_html()       → string  (server-side badge for the_content filter)
 *   archiviotor_scm_sanitize_html()    → string  (DOM link-stripper for shortcode output)
 * ─────────────────────────────────────────────────────────────────────────────
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ---------------------------------------------------------------------------
// Guard: nothing below runs when SCM is off
// ---------------------------------------------------------------------------

/**
 * Whether Strict Containment Mode is currently active.
 *
 * @return bool
 */
function archiviotor_scm_enabled(): bool {
	return (bool) get_option( 'archiviotor_strict_containment', 0 );
}

// ---------------------------------------------------------------------------
// Asset suppression
// ---------------------------------------------------------------------------

/**
 * When SCM is active, prevent the plugin's frontend JS and CSS from being
 * enqueued on public-facing pages. This covers both the automatic badge path
 * (archiviotor_frontend_assets) and the inline-verify shortcode path.
 *
 * Hooks into wp_enqueue_scripts at priority 99 so it runs after the plugin's
 * own enqueue callbacks (priority 10 default). Does not touch admin assets.
 */
add_action( 'wp_enqueue_scripts', 'archiviotor_scm_dequeue_frontend', 99 );

function archiviotor_scm_dequeue_frontend(): void {
	if ( ! archiviotor_scm_enabled() ) {
		return;
	}
	wp_dequeue_script( 'archiviotor-noble-ed25519' );
	wp_deregister_script( 'archiviotor-noble-ed25519' );
	wp_dequeue_script( 'archiviotor-frontend' );
	wp_deregister_script( 'archiviotor-frontend' );
	wp_dequeue_style( 'archiviotor-frontend' );
	wp_dequeue_style( 'archiviotor-vp' );
}

// ---------------------------------------------------------------------------
// Metadata suppression
// ---------------------------------------------------------------------------

/**
 * Remove the plugin-injected generator/version comment from <head> if one
 * were ever added. ArchivioTOR does not currently emit a generator tag, but
 * this filter is registered defensively so future additions are contained.
 */
add_filter( 'archiviotor_generator_tag', '__return_empty_string' );

// ---------------------------------------------------------------------------
// Server-side badge renderer
// ---------------------------------------------------------------------------

/**
 * Build the fully server-rendered Strict Containment Mode badge for a post.
 *
 * Output is intentionally text-first and layout-stable:
 *  - Minimal inline CSS only; no class references to external stylesheets.
 *  - No <script> blocks, no data-* attributes for JS hooks.
 *  - No SVG, no external fonts, no animations, no floating/absolute positioning.
 *  - Readable as plain text if all CSS is stripped.
 *  - Placed inline in the content flow (block-level <div>).
 *
 * Cryptographic data shown:
 *  - Signature status (PHP Sodium server-side when available, else "not verified
 *    server-side" — the raw pubkey and sig are still displayed for reader-side
 *    verification out-of-band).
 *  - Full public key and full signature as <code> blocks.
 *  - Stale warning when canonical hash has changed since signing.
 *  - Ephemeral key notice.
 *  - Key label if registered.
 *
 * @param int $post_id
 * @return string Safe HTML, or empty string if the post is unsigned.
 */
function archiviotor_scm_badge_html( int $post_id ): string {
	$signature = get_post_meta( $post_id, '_archiviotor_signature', true );
	$pubkey    = get_post_meta( $post_id, '_archiviotor_pubkey',    true );
	$ephemeral = (bool) get_post_meta( $post_id, '_archiviotor_ephemeral', true );

	if ( ! $signature || ! $pubkey ) {
		return '';
	}

	$stale     = archiviotor_is_signature_stale( $post_id );
	$key_label = archiviotor_get_key_label( $pubkey, $ephemeral );

	// Server-side signature verification (requires PHP ext-sodium).
	$verified_server = false;
	$verified_text   = '';
	if ( function_exists( 'sodium_crypto_sign_verify_detached' )
		&& get_option( 'archiviotor_server_verify', 1 )
	) {
		$result = archiviotor_server_verify( $post_id );
		if ( ! is_wp_error( $result ) && isset( $result['valid'] ) ) {
			$verified_server = (bool) $result['valid'];
			$verified_text   = $verified_server
				? __( 'Signature verified (server)', 'archiviotor' )
				: __( 'Signature INVALID (server)', 'archiviotor' );
		} else {
			$verified_text = __( 'Server verification unavailable', 'archiviotor' );
		}
	} else {
		$verified_text = __( 'Server-side verification not available — verify manually using the public key and signature below', 'archiviotor' );
	}

	// ── Inline styles ────────────────────────────────────────────────────────
	// All styles are inline; no class references to external plugin stylesheets.
	// Layout is block-level, no floats, no absolute/fixed positioning.
	$wrap_style   = 'display:block;border:1px solid #666;padding:.75em 1em;margin:1.5em 0;font-family:monospace,monospace;font-size:.875em;line-height:1.6;word-break:break-all;';
	$heading_style = 'display:block;font-weight:bold;margin-bottom:.4em;font-family:inherit;';
	$row_style    = 'display:block;margin:.3em 0;';
	$code_style   = 'display:block;white-space:pre-wrap;word-break:break-all;background:#f4f4f4;padding:.3em .5em;font-family:monospace,monospace;font-size:1em;';
	$ok_style     = 'color:#1a7a1a;font-weight:bold;';
	$fail_style   = 'color:#a00;font-weight:bold;';
	$warn_style   = 'color:#856404;font-weight:bold;';
	$label_style  = 'font-family:sans-serif;font-size:.8em;background:#ddd;padding:.1em .4em;border-radius:2px;margin-left:.4em;';

	// ── Build HTML ───────────────────────────────────────────────────────────
	$html = '<div style="' . esc_attr( $wrap_style ) . '">';

	// Heading
	$html .= '<span style="' . esc_attr( $heading_style ) . '">'
		. esc_html__( 'Ed25519 Signature', 'archiviotor' )
		. '</span>';

	// Verification status
	if ( $verified_server ) {
		$status_style = $ok_style;
		$status_icon  = "\xe2\x9c\x94 "; // ✔
	} elseif ( '' !== $verified_text && strpos( $verified_text, 'INVALID' ) !== false ) {
		$status_style = $fail_style;
		$status_icon  = "\xe2\x9c\x98 "; // ✘
	} else {
		$status_style = $warn_style;
		$status_icon  = "\xe2\x9a\xa0 "; // ⚠
	}
	$html .= '<span style="' . esc_attr( $row_style ) . '">'
		. '<span style="' . esc_attr( $status_style ) . '">'
		. esc_html( $status_icon . $verified_text )
		. '</span>'
		. '</span>';

	// Stale warning
	if ( true === $stale ) {
		$html .= '<span style="' . esc_attr( $row_style ) . '">'
			. '<span style="' . esc_attr( $warn_style ) . '">'
			. esc_html__( "\xe2\x9a\xa0 Content may have changed since this signature was created.", 'archiviotor' )
			. '</span>'
			. '</span>';
	}

	// Ephemeral notice
	if ( $ephemeral ) {
		$html .= '<span style="' . esc_attr( $row_style . $warn_style ) . '">'
			. esc_html__( "\xe2\x9a\xa0 One-time (ephemeral) key — this key was created for this post only and discarded immediately after signing. It cannot be linked to the publisher's ongoing identity and does not establish continuity with other posts on this site. This is intentional for certain protective workflows, but it means you cannot confirm this post shares an author with any other signed content.", 'archiviotor' )
			. '</span>';
	}

	// Key label
	if ( $key_label ) {
		$html .= '<span style="' . esc_attr( $row_style ) . '">'
			. esc_html__( 'Key label:', 'archiviotor' )
			. '<span style="' . esc_attr( $label_style ) . '">'
			. esc_html( $key_label )
			. '</span>'
			. '</span>';
	}

	// Public key
	$html .= '<span style="' . esc_attr( $row_style ) . '">'
		. esc_html__( 'Public key:', 'archiviotor' )
		. '</span>'
		. '<code style="' . esc_attr( $code_style ) . '">'
		. esc_html( $pubkey )
		. '</code>';

	// Signature
	$html .= '<span style="' . esc_attr( $row_style ) . '">'
		. esc_html__( 'Signature:', 'archiviotor' )
		. '</span>'
		. '<code style="' . esc_attr( $code_style ) . '">'
		. esc_html( $signature )
		. '</code>';

	$html .= '</div>';

	return $html;
}

// ---------------------------------------------------------------------------
// DOM-level link sanitiser
// ---------------------------------------------------------------------------

/**
 * Strip all <a> elements and link-related attributes from an HTML string.
 *
 * This is the enforcement safeguard required by Strict Containment Mode.
 * It runs on all shortcode output before it is returned to WordPress, so
 * future updates to shortcode-verification-page.php cannot accidentally
 * reintroduce hyperlinks.
 *
 * Behaviour:
 *  - Every <a>…</a> element is replaced by its inner text content (so the
 *    human-readable label or URL is preserved as plain text).
 *  - The following attributes are removed from ANY element: href, src,
 *    action, formaction, ping, target, rel, referrerpolicy, onclick,
 *    onmouseover, onmouseout, onfocus, onblur.
 *  - <script> and <style> elements are removed entirely (belt-and-suspenders;
 *    the shortcode should not emit them in SCM, but this guarantees it).
 *  - HTML comments are stripped.
 *
 * DOMDocument is used for structural accuracy rather than regex, preventing
 * malformed markup from bypassing the strip.
 *
 * @param string $html Raw HTML from a shortcode renderer.
 * @return string Sanitised HTML with all links removed.
 */
function archiviotor_scm_sanitize_html( string $html ): string {
	if ( '' === trim( $html ) ) {
		return '';
	}

	// DOMDocument requires a charset hint to handle UTF-8 correctly.
	$charset_hint = '<?xml encoding="utf-8" ?>';
	// Wrap in a body so DOMDocument does not insert <html>/<body> wrapper
	// content that we'd have to strip back out.
	$wrapped = $charset_hint . '<div id="archiviotor-scm-root">' . $html . '</div>';

	$doc = new DOMDocument( '1.0', 'UTF-8' );
	// Suppress warnings from imperfect HTML5 (e.g. <details>, emoji, etc.).
	$prev = libxml_use_internal_errors( true );
	$doc->loadHTML( $wrapped, LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD );
	libxml_clear_errors();
	libxml_use_internal_errors( $prev );

	$xpath = new DOMXPath( $doc );

	// 1. Remove <script> entirely.
	foreach ( iterator_to_array( $xpath->query( '//script' ) ) as $node ) {
		$node->parentNode->removeChild( $node );
	}

	// 2. Remove <style> entirely.
	foreach ( iterator_to_array( $xpath->query( '//style' ) ) as $node ) {
		$node->parentNode->removeChild( $node );
	}

	// 3. Replace <a> with its text content.
	foreach ( iterator_to_array( $xpath->query( '//a' ) ) as $anchor ) {
		$text = $doc->createTextNode( $anchor->textContent );
		$anchor->parentNode->replaceChild( $text, $anchor );
	}

	// 4. Strip link-related attributes from all remaining elements.
	$link_attrs = array(
		'href', 'src', 'action', 'formaction', 'ping',
		'target', 'rel', 'referrerpolicy',
		'onclick', 'onmouseover', 'onmouseout', 'onfocus', 'onblur',
		'onload', 'onerror',
	);

	foreach ( $xpath->query( '//*' ) as $el ) {
		/** @var DOMElement $el */
		foreach ( $link_attrs as $attr ) {
			if ( $el->hasAttribute( $attr ) ) {
				$el->removeAttribute( $attr );
			}
		}
	}

	// 5. Strip HTML comments.
	foreach ( iterator_to_array( $xpath->query( '//comment()' ) ) as $comment ) {
		$comment->parentNode->removeChild( $comment );
	}

	// Extract only the content of our wrapper div, discarding the outer
	// <html>/<body> elements DOMDocument may still have emitted.
	$root = $doc->getElementById( 'archiviotor-scm-root' );
	if ( ! $root ) {
		// Fallback: strip tags entirely.
		return wp_strip_all_tags( $html );
	}

	$out = '';
	foreach ( $root->childNodes as $child ) {
		$out .= $doc->saveHTML( $child );
	}

	return $out;
}

// ---------------------------------------------------------------------------
// Admin status notice
// ---------------------------------------------------------------------------
add_action( 'admin_notices', 'archiviotor_scm_admin_notice' );

/**
 * Show a persistent info bar on all ArchivioTOR admin pages when SCM is active,
 * so administrators have a visible reminder of the mode without hunting for it.
 */
function archiviotor_scm_admin_notice(): void {
	if ( ! archiviotor_scm_enabled() ) {
		return;
	}
	$screen = get_current_screen();
	if ( ! $screen || false === strpos( $screen->id, 'archiviotor' ) ) {
		return;
	}

	$settings_url = admin_url( 'admin.php?page=archiviotor-settings' );

	echo '<div class="notice notice-info"><p>'
		. '<strong>' . esc_html__( 'ArchivioTOR — Strict Containment Mode is active.', 'archiviotor' ) . '</strong> '
		. esc_html__( 'Front-end badges are server-rendered; JS verification, outbound links, and CDN fallbacks are disabled.', 'archiviotor' )
		. ' <a href="' . esc_url( $settings_url ) . '">'
		. esc_html__( 'Settings', 'archiviotor' )
		. '</a>'
		. '</p></div>';
}
