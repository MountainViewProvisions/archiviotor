<?php
/**
 * Server-Side Verification Shortcode — ArchivioTOR
 *
 * Registers [archiviotor_server_verify id="N"] which renders a zero-JavaScript,
 * zero-external-asset verification result for a specific post. The entire
 * verification is performed by PHP Sodium on the server; the page output is
 * plain HTML with inline styles only.
 *
 * This shortcode is designed to be visible and functional under Tor Browser's
 * "Safest" security level (JavaScript fully disabled). It does not enqueue any
 * scripts, styles, or make any AJAX calls.
 *
 * Usage:
 *   [archiviotor_server_verify id="42"]
 *
 * When PHP ext-sodium is unavailable the shortcode falls back to displaying the
 * raw public key and signature so that readers can verify manually using any
 * offline Ed25519 tool. No network request is made in either case.
 *
 * Shortcode attributes:
 *   id   (required) — WordPress post ID to verify.
 *
 * Also registers the GET parameter handler archiviotor_nojs_verify_query_var()
 * so that a plain URL like ?archiviotor_verify=42 renders the same output,
 * useful for linking directly from the badge in SCM mode.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ---------------------------------------------------------------------------
// Shortcode
// ---------------------------------------------------------------------------

add_shortcode( 'archiviotor_server_verify', 'archiviotor_server_verify_shortcode' );

/**
 * Render a no-JS server-side verification result for a post.
 *
 * @param array  $atts    Shortcode attributes.
 * @param string $content Unused.
 * @return string HTML.
 */
function archiviotor_server_verify_shortcode( $atts = array(), $content = '' ): string {
	$atts    = shortcode_atts( array( 'id' => 0 ), $atts, 'archiviotor_server_verify' );
	$post_id = absint( $atts['id'] );

	if ( ! $post_id ) {
		return '<p style="font-family:sans-serif;color:#a00;">'
			. esc_html__( '[archiviotor_server_verify] requires an id attribute.', 'archiviotor' )
			. '</p>';
	}

	return archiviotor_nojs_verify_html( $post_id );
}

// ---------------------------------------------------------------------------
// GET-parameter handler: ?archiviotor_verify=42
// ---------------------------------------------------------------------------

add_action( 'template_redirect', 'archiviotor_nojs_verify_query_redirect' );

/**
 * When ?archiviotor_verify=N is present on any page, intercept the request and
 * output a standalone no-JS verification page, then exit.
 *
 * This is the target for the badge link rendered in Strict Containment Mode.
 */
function archiviotor_nojs_verify_query_redirect(): void {
	if ( ! isset( $_GET['archiviotor_verify'] ) ) {
		return;
	}

	$post_id = absint( wp_unslash( $_GET['archiviotor_verify'] ) );
	if ( ! $post_id ) {
		return;
	}

	// Output a minimal but well-formed HTML page.
	$site_name = get_bloginfo( 'name' );
	$body      = archiviotor_nojs_verify_html( $post_id );

	header( 'Content-Type: text/html; charset=utf-8' );
	header( 'X-Robots-Tag: noindex' );
	// Prevent caching of verification results.
	header( 'Cache-Control: no-store, no-cache, must-revalidate' );

	echo '<!DOCTYPE html><html lang="en"><head>';
	echo '<meta charset="UTF-8">';
	echo '<meta name="viewport" content="width=device-width,initial-scale=1">';
	echo '<title>' . esc_html( $site_name ) . ' — ' . esc_html__( 'Post Verification', 'archiviotor' ) . '</title>';
	echo '</head><body style="font-family:sans-serif;margin:2rem auto;max-width:800px;padding:0 1rem">';
	echo '<p style="font-size:.85em;color:#666;">';
	echo '<a href="' . esc_url( get_site_url() ) . '" style="color:#666;">'
		. esc_html( $site_name )
		. '</a> &rsaquo; ';
	echo esc_html__( 'Post Verification', 'archiviotor' );
	echo '</p>';
	echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped — built by archiviotor_nojs_verify_html
	echo '</body></html>';
	exit;
}

// ---------------------------------------------------------------------------
// Core renderer
// ---------------------------------------------------------------------------

/**
 * Build the no-JS server-side verification HTML block for a post.
 *
 * Output characteristics:
 *  - No <script> blocks.
 *  - No external stylesheets or images.
 *  - No AJAX or REST calls.
 *  - Inline styles only.
 *  - Readable as plain text if CSS is stripped.
 *  - Works under Tor Browser "Safest" security level.
 *
 * @param int $post_id
 * @return string Safe HTML.
 */
function archiviotor_nojs_verify_html( int $post_id ): string {
	$post      = get_post( $post_id );
	$signature = get_post_meta( $post_id, '_archiviotor_signature', true );
	$pubkey    = get_post_meta( $post_id, '_archiviotor_pubkey', true );
	$ephemeral = (bool) get_post_meta( $post_id, '_archiviotor_ephemeral', true );

	// ── Shared inline styles ─────────────────────────────────────────────
	$wrap_style   = 'border:1px solid #ccc;padding:.875rem 1.125rem;margin:1.5rem 0;font-family:monospace,monospace;font-size:.875rem;line-height:1.7;word-break:break-all;';
	$head_style   = 'font-family:sans-serif;font-weight:bold;font-size:1.05rem;margin:0 0 .6rem;';
	$row_style    = 'display:block;margin:.35rem 0;font-family:sans-serif;font-size:.875rem;';
	$code_style   = 'display:block;background:#f6f6f6;padding:.35rem .6rem;margin:.2rem 0 .65rem;font-family:monospace,monospace;font-size:.9rem;word-break:break-all;white-space:pre-wrap;';
	$ok_style     = 'color:#1a7a1a;font-weight:bold;font-family:sans-serif;';
	$fail_style   = 'color:#a00;font-weight:bold;font-family:sans-serif;';
	$warn_style   = 'color:#856404;font-weight:bold;font-family:sans-serif;';
	$label_style  = 'display:inline-block;background:#ddd;padding:.1em .35em;font-size:.78em;border-radius:2px;font-family:sans-serif;margin-left:.3em;';
	$divider      = '<hr style="border:0;border-top:1px solid #ddd;margin:.75rem 0">';

	// ── Post not found ───────────────────────────────────────────────────
	if ( ! $post ) {
		return '<div style="' . esc_attr( $wrap_style ) . '">'
			. '<p style="' . esc_attr( $fail_style ) . '">'
			. esc_html__( 'Post not found.', 'archiviotor' )
			. '</p></div>';
	}

	// ── Unsigned ─────────────────────────────────────────────────────────
	if ( ! $signature || ! $pubkey ) {
		return '<div style="' . esc_attr( $wrap_style ) . '">'
			. '<h3 style="' . esc_attr( $head_style ) . '">'
			. esc_html__( 'Verification', 'archiviotor' )
			. ': ' . esc_html( $post->post_title )
			. '</h3>'
			. '<p style="' . esc_attr( $warn_style ) . '">'
			. esc_html__( "\xe2\x9a\xa0 This post has not been signed with ArchivioTOR.", 'archiviotor' )
			. '</p></div>';
	}

	// ── Stale detection ──────────────────────────────────────────────────
	$stale     = archiviotor_is_signature_stale( $post_id );
	$key_label = archiviotor_get_key_label( $pubkey, $ephemeral );

	// ── Revocation check ─────────────────────────────────────────────────
	$revoked = archiviotor_is_key_revoked( $pubkey );

	// ── Server-side verification via PHP Sodium ──────────────────────────
	$verify_text  = '';
	$verify_style = $warn_style;
	$verify_icon  = "\xe2\x9a\xa0 "; // ⚠

	if ( ! $revoked && function_exists( 'sodium_crypto_sign_verify_detached' )
		&& get_option( 'archiviotor_server_verify', 1 )
	) {
		$result = archiviotor_server_verify( $post_id );
		if ( ! is_wp_error( $result ) && isset( $result['valid'] ) ) {
			if ( $result['valid'] ) {
				$verify_text  = __( 'Signature valid — content matches the signed original.', 'archiviotor' );
				$verify_style = $ok_style;
				$verify_icon  = "\xe2\x9c\x94 "; // ✔
			} else {
				$verify_text  = __( 'Signature INVALID — this content does not match what was signed.', 'archiviotor' );
				$verify_style = $fail_style;
				$verify_icon  = "\xe2\x9c\x98 "; // ✘
			}
		} else {
			/* translators: %s: error message from verification attempt */
			$verify_text  = sprintf( __( 'Verification failed: %s', 'archiviotor' ), is_wp_error( $result ) ? $result->get_error_message() : __( 'unknown error', 'archiviotor' ) );
			$verify_style = $fail_style;
			$verify_icon  = "\xe2\x9c\x98 ";
		}
	} elseif ( $revoked ) {
		$verify_text  = __( 'This key has been revoked. Do not trust signatures from this key.', 'archiviotor' );
		$verify_style = $fail_style;
		$verify_icon  = "\xe2\x9c\x98 ";
	} else {
		$verify_text  = __( 'Server-side verification unavailable (PHP ext-sodium not installed). Verify manually using the public key and signature below.', 'archiviotor' );
	}

	// ── Build output ─────────────────────────────────────────────────────
	ob_start();

	echo '<div style="' . esc_attr( $wrap_style ) . '">';

	// Heading with post title
	echo '<h3 style="' . esc_attr( $head_style ) . '">'
		. "\xf0\x9f\x94\x90 " // 🔐
		. esc_html__( 'Verification', 'archiviotor' )
		. ': '
		. esc_html( $post->post_title )
		. '</h3>';

	// Verification result
	echo '<span style="' . esc_attr( $row_style . $verify_style ) . '">'
		. esc_html( $verify_icon . $verify_text )
		. '</span>';

	echo $divider; // phpcs:ignore

	// Stale warning
	if ( true === $stale && ! $revoked ) {
		echo '<span style="' . esc_attr( $row_style . $warn_style ) . '">'
			. esc_html__( "\xe2\x9a\xa0 Content changed after signing — the post may have been edited since it was signed. This does not mean the original signature is fake, but the current text differs from what was signed.", 'archiviotor' )
			. '</span>';
		echo $divider; // phpcs:ignore
	}

	// Ephemeral notice
	if ( $ephemeral ) {
		echo '<span style="' . esc_attr( $row_style . $warn_style ) . '">'
			. esc_html__( "\xe2\x9a\xa0 One-time (ephemeral) key — this key was created for a single use and discarded after signing. It cannot be linked to the publisher's ongoing identity. This is intentional for some workflows, but it means you cannot verify continuity with other posts from the same author.", 'archiviotor' )
			. '</span>';
		echo $divider; // phpcs:ignore
	}

	// Revocation notice
	if ( $revoked ) {
		echo '<span style="' . esc_attr( $row_style . $fail_style ) . '">'
			. esc_html__( "\xe2\x9c\x98 REVOKED KEY — The site administrator has marked this key as revoked. Signatures from revoked keys should not be trusted regardless of mathematical validity.", 'archiviotor' )
			. '</span>';
		echo $divider; // phpcs:ignore
	}

	// Key label
	if ( $key_label ) {
		echo '<span style="' . esc_attr( $row_style ) . '">'
			. '<strong>' . esc_html__( 'Key label:', 'archiviotor' ) . '</strong>'
			. '<span style="' . esc_attr( $label_style ) . '">' . esc_html( $key_label ) . '</span>'
			. '</span>';
	}

	// Public key
	echo '<span style="' . esc_attr( $row_style ) . '">'
		. '<strong>' . esc_html__( 'Public key (Ed25519):', 'archiviotor' ) . '</strong>'
		. '</span>';
	echo '<code style="' . esc_attr( $code_style ) . '">' . esc_html( $pubkey ) . '</code>';

	// Signature
	echo '<span style="' . esc_attr( $row_style ) . '">'
		. '<strong>' . esc_html__( 'Signature:', 'archiviotor' ) . '</strong>'
		. '</span>';
	echo '<code style="' . esc_attr( $code_style ) . '">' . esc_html( $signature ) . '</code>';

	echo $divider; // phpcs:ignore

	// Canonical message
	$message = archiviotor_canonical_message( $post_id );
	echo '<span style="' . esc_attr( $row_style ) . '">'
		. '<strong>' . esc_html__( 'Signed message (canonical form):', 'archiviotor' ) . '</strong>'
		. '</span>';
	echo '<code style="' . esc_attr( $code_style ) . '">' . esc_html( $message ) . '</code>';

	echo $divider; // phpcs:ignore

	// Manual verification instructions
	echo '<p style="' . esc_attr( 'font-family:sans-serif;font-size:.8rem;color:#555;margin:.4rem 0 0;' ) . '">'
		. esc_html__( 'To verify manually without trusting this server: save the public key, signature, and signed message shown above. Then verify using any offline Ed25519 tool — for example: openssl pkeyutl -verify -inkey pubkey.pem -sigfile sig.bin -in msg.txt, or the standalone keygen.html file included with this plugin.', 'archiviotor' )
		. '</p>';

	// Post link (plain text in SCM, real link otherwise)
	$post_url = get_permalink( $post_id );
	echo '<p style="' . esc_attr( 'font-family:sans-serif;font-size:.8rem;color:#555;margin:.25rem 0 0;' ) . '">';
	if ( archiviotor_scm_enabled() ) {
		echo esc_html__( 'Post URL:', 'archiviotor' ) . ' ' . esc_html( $post_url );
	} else {
		echo '<a href="' . esc_url( $post_url ) . '">'
			. esc_html__( '&larr; Return to post', 'archiviotor' )
			. '</a>';
	}
	echo '</p>';

	echo '</div>';

	$out = ob_get_clean();

	// If SCM is active, run through the DOM sanitiser to strip any accidental links.
	if ( archiviotor_scm_enabled() ) {
		return archiviotor_scm_sanitize_html( $out );
	}

	return $out;
}
