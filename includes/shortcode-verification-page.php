<?php
/**
 * Verification Page Shortcode — ArchivioTOR
 *
 * Registers [archiviotor_verification_page] which outputs the
 * public-facing signing-key card.
 *
 * All values come from the options saved in admin/verification-page.php.
 * Fields that are empty are silently omitted from the output.
 *
 * Does NOT modify any existing function, hook, or option.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_shortcode( 'archiviotor_verification_page', 'archiviotor_vp_shortcode' );

/**
 * Render the verification card.
 * Returns HTML — never echoes directly (shortcode contract).
 *
 * @param array  $atts    Shortcode attributes (unused; all config comes from options).
 * @param string $content Inner content (unused).
 * @return string Safe HTML.
 */
function archiviotor_vp_shortcode( $atts = array(), $content = '' ): string {

	// ── Pull values from options ─────────────────────────────────────────
	$site_label  = get_option( 'archiviotor_vp_site_label', '' );
	$intro       = get_option( 'archiviotor_vp_intro', '' );
	$pubkey      = get_option( 'archiviotor_vp_pubkey', '' );
	$fingerprint = get_option( 'archiviotor_vp_fingerprint', '' );
	$onion_url   = get_option( 'archiviotor_vp_onion_url', '' );
	$github_url  = get_option( 'archiviotor_vp_github_url', '' );
	$nostr_npub  = get_option( 'archiviotor_vp_nostr_npub', '' );
	$keybase_url = get_option( 'archiviotor_vp_keybase_url', '' );
	$dns_record  = get_option( 'archiviotor_vp_dns_record', '' );
	$ipfs_cid    = get_option( 'archiviotor_vp_ipfs_cid', '' );
	$extra_url   = get_option( 'archiviotor_vp_extra_url', '' );
	$extra_label = get_option( 'archiviotor_vp_extra_label', '' );
	$contact     = get_option( 'archiviotor_vp_contact', '' );

	// Fallback heading to site name.
	if ( '' === $site_label ) {
		$site_label = get_bloginfo( 'name' );
	}

	// Default intro.
	if ( '' === $intro ) {
		$intro = __( 'All posts on this site are signed with an Ed25519 key using the ArchivioTOR plugin. The signature proves the content has not been altered since it was published.', 'archiviotor' );
	}

	// ── Strict Containment Mode path ─────────────────────────────────────
	// No external stylesheets, no JS, no <a> links. URLs are plain text.
	// All output is passed through the DOM sanitiser as a final safeguard
	// against any future anchor re-introduction.
	if ( archiviotor_scm_enabled() ) {
		return archiviotor_vp_shortcode_scm(
			$site_label, $intro, $pubkey, $fingerprint,
			$onion_url, $github_url, $nostr_npub, $keybase_url,
			$dns_record, $ipfs_cid, $extra_url, $extra_label, $contact
		);
	}

	// ── Standard path ────────────────────────────────────────────────────
	// Derive Nostr link and IPFS link from raw values.
	$nostr_link = $nostr_npub ? 'https://njump.me/' . rawurlencode( $nostr_npub ) : '';
	if ( $ipfs_cid ) {
		$ipfs_link = ( 0 === strpos( $ipfs_cid, 'http' ) )
			? $ipfs_cid
			: 'https://ipfs.io/ipfs/' . rawurlencode( $ipfs_cid );
	} else {
		$ipfs_link = '';
	}

	// Determine whether any anchor is configured.
	$has_anchors = $onion_url || $github_url || $nostr_npub || $keybase_url || $dns_record || $ipfs_cid || $extra_url;

	// Enqueue the card CSS.
	wp_enqueue_style(
		'archiviotor-vp',
		ARCHIVIOTOR_URL . 'js/archiviotor-verification-page.css',
		array(),
		ARCHIVIOTOR_VERSION
	);

	// ── Build output ─────────────────────────────────────────────────────
	ob_start();
	?>
	<div class="archiviotor-vp-card">

		<!-- Heading -->
		<div class="at-vp-heading">
			<span class="at-vp-icon" aria-hidden="true">&#x1F510;</span>
			<div>
				<h2 class="at-vp-title"><?php echo esc_html( $site_label ); ?></h2>
				<p class="at-vp-subtitle"><?php esc_html_e( 'Signing Key Verification', 'archiviotor' ); ?></p>
			</div>
		</div>

		<!-- Intro -->
		<p class="at-vp-intro"><?php echo esc_html( $intro ); ?></p>

		<!-- Fingerprint -->
		<?php if ( $fingerprint ) : ?>
		<div class="at-vp-fp-row">
			<span class="at-vp-fp-label"><?php esc_html_e( 'Key fingerprint', 'archiviotor' ); ?></span>
			<code class="at-vp-fp"><?php echo esc_html( $fingerprint ); ?></code>
		</div>
		<?php endif; ?>

		<!-- Full public key (truncated display, full value in title tooltip) -->
		<?php if ( $pubkey ) :
			$short_key = substr( $pubkey, 0, 16 ) . "\xe2\x80\xa6";
		?>
		<div class="at-vp-pk-row">
			<span class="at-vp-pk-label"><?php esc_html_e( 'Full public key', 'archiviotor' ); ?></span>
			<code class="at-vp-pk" title="<?php echo esc_attr( $pubkey ); ?>"><?php echo esc_html( $short_key ); ?></code>
			<button type="button" class="at-vp-copy-pk button button-small"
			        data-key="<?php echo esc_attr( $pubkey ); ?>">
				<?php esc_html_e( 'Copy full key', 'archiviotor' ); ?>
			</button>
		</div>
		<?php endif; ?>

		<!-- How to verify -->
		<div class="at-vp-how">
			<strong><?php esc_html_e( 'Verify a post', 'archiviotor' ); ?></strong>
			&mdash;
			<?php esc_html_e( 'Click the', 'archiviotor' ); ?>
			&#x1F510;
			<?php esc_html_e( 'badge at the bottom of any signed post, then click &#8220;Verify now&#8221;. Everything runs in your browser &#8212; no data leaves your device.', 'archiviotor' ); ?>
		</div>

		<!-- Independent anchors -->
		<?php if ( $has_anchors ) : ?>
		<div class="at-vp-anchors">
			<p class="at-vp-anchor-heading">
				<strong><?php esc_html_e( 'Confirm this key is genuinely mine', 'archiviotor' ); ?></strong>
				&mdash;
				<?php esc_html_e( 'Check any of these independent sources to verify the fingerprint above has not been altered by a server compromise.', 'archiviotor' ); ?>
			</p>
			<table class="at-vp-anchor-table">
				<tbody>
					<?php if ( $onion_url ) : ?>
					<tr>
						<td class="at-vp-aicon" aria-hidden="true">&#x1F9C5;</td>
						<td class="at-vp-alabel"><?php esc_html_e( 'Tor Onion', 'archiviotor' ); ?></td>
						<td class="at-vp-aval">
							<a href="<?php echo esc_url( $onion_url ); ?>" rel="noopener noreferrer">
								<?php echo esc_html( $onion_url ); ?>
							</a>
						</td>
					</tr>
					<?php endif; ?>

					<?php if ( $github_url ) : ?>
					<tr>
						<td class="at-vp-aicon" aria-hidden="true">&#x1F4CE;</td>
						<td class="at-vp-alabel"><?php esc_html_e( 'GitHub Gist', 'archiviotor' ); ?></td>
						<td class="at-vp-aval">
							<a href="<?php echo esc_url( $github_url ); ?>" target="_blank" rel="noopener noreferrer">
								<?php echo esc_html( $github_url ); ?>
							</a>
						</td>
					</tr>
					<?php endif; ?>

					<?php if ( $nostr_npub ) : ?>
					<tr>
						<td class="at-vp-aicon" aria-hidden="true">&#x26A1;</td>
						<td class="at-vp-alabel">Nostr</td>
						<td class="at-vp-aval">
							<a href="<?php echo esc_url( $nostr_link ); ?>" target="_blank" rel="noopener noreferrer">
								<?php echo esc_html( $nostr_npub ); ?>
							</a>
						</td>
					</tr>
					<?php endif; ?>

					<?php if ( $keybase_url ) : ?>
					<tr>
						<td class="at-vp-aicon" aria-hidden="true">&#x1F511;</td>
						<td class="at-vp-alabel">Keybase</td>
						<td class="at-vp-aval">
							<a href="<?php echo esc_url( $keybase_url ); ?>" target="_blank" rel="noopener noreferrer">
								<?php echo esc_html( $keybase_url ); ?>
							</a>
						</td>
					</tr>
					<?php endif; ?>

					<?php if ( $dns_record ) : ?>
					<tr>
						<td class="at-vp-aicon" aria-hidden="true">&#x1F4E1;</td>
						<td class="at-vp-alabel"><?php esc_html_e( 'DNS TXT record', 'archiviotor' ); ?></td>
						<td class="at-vp-aval">
							<code class="at-vp-dns">dig TXT <?php echo esc_html( $dns_record ); ?></code>
						</td>
					</tr>
					<?php endif; ?>

					<?php if ( $ipfs_cid ) : ?>
					<tr>
						<td class="at-vp-aicon" aria-hidden="true">&#x1F310;</td>
						<td class="at-vp-alabel">IPFS</td>
						<td class="at-vp-aval">
							<a href="<?php echo esc_url( $ipfs_link ); ?>" target="_blank" rel="noopener noreferrer">
								<?php echo esc_html( $ipfs_cid ); ?>
							</a>
						</td>
					</tr>
					<?php endif; ?>

					<?php if ( $extra_url ) :
						$extra_display = $extra_label ?: $extra_url;
					?>
					<tr>
						<td class="at-vp-aicon" aria-hidden="true">&#x1F517;</td>
						<td class="at-vp-alabel"><?php echo esc_html( $extra_label ?: __( 'Additional anchor', 'archiviotor' ) ); ?></td>
						<td class="at-vp-aval">
							<a href="<?php echo esc_url( $extra_url ); ?>" target="_blank" rel="noopener noreferrer">
								<?php echo esc_html( $extra_display ); ?>
							</a>
						</td>
					</tr>
					<?php endif; ?>

				</tbody>
			</table>
		</div>
		<?php endif; ?>

		<!-- Contact -->
		<?php if ( $contact ) : ?>
		<div class="at-vp-contact">
			<strong><?php esc_html_e( 'Contact', 'archiviotor' ); ?></strong>:
			<?php echo esc_html( $contact ); ?>
		</div>
		<?php endif; ?>

	</div><!-- .archiviotor-vp-card -->

	<script>
	(function () {
		'use strict';
		document.querySelectorAll( '.at-vp-copy-pk' ).forEach( function ( btn ) {
			btn.addEventListener( 'click', function () {
				var key = btn.getAttribute( 'data-key' );
				if ( ! key ) { return; }
				navigator.clipboard.writeText( key ).then( function () {
					var orig = btn.textContent;
					btn.textContent = '\u2714 Copied!';
					setTimeout( function () { btn.textContent = orig; }, 1800 );
				} );
			} );
		} );
	}() );
	</script>
	<?php
	return ob_get_clean();
}

/**
 * Strict Containment Mode renderer for [archiviotor_verification_page].
 *
 * Produces a fully self-contained cryptographic view:
 *  - Inline styles only; no external stylesheet enqueued.
 *  - No <a> elements; all URL values rendered as plain text.
 *  - No <script> blocks.
 *  - No HTML comments.
 * The returned string is additionally passed through archiviotor_scm_sanitize_html()
 * as a DOM-level enforcement safeguard.
 *
 * @param string $site_label
 * @param string $intro
 * @param string $pubkey
 * @param string $fingerprint
 * @param string $onion_url
 * @param string $github_url
 * @param string $nostr_npub
 * @param string $keybase_url
 * @param string $dns_record
 * @param string $ipfs_cid
 * @param string $extra_url
 * @param string $extra_label
 * @param string $contact
 * @return string Sanitised HTML.
 */
function archiviotor_vp_shortcode_scm(
	string $site_label,
	string $intro,
	string $pubkey,
	string $fingerprint,
	string $onion_url,
	string $github_url,
	string $nostr_npub,
	string $keybase_url,
	string $dns_record,
	string $ipfs_cid,
	string $extra_url,
	string $extra_label,
	string $contact
): string {

	// Inline style constants — no class references to external sheets.
	$wrap_style   = 'display:block;border:1px solid #666;padding:1em 1.25em;margin:1.5em 0;font-family:monospace,monospace;font-size:.9em;line-height:1.7;word-break:break-all;';
	$heading_style = 'display:block;font-family:sans-serif;font-weight:bold;font-size:1.15em;margin-bottom:.5em;';
	$sub_style    = 'display:block;font-family:sans-serif;font-size:.85em;margin-bottom:.75em;';
	$row_style    = 'display:block;margin:.4em 0;font-family:sans-serif;font-size:.88em;';
	$code_style   = 'display:block;white-space:pre-wrap;word-break:break-all;background:#f4f4f4;padding:.3em .5em;font-family:monospace,monospace;font-size:1em;margin:.2em 0 .5em;';
	$label_style  = 'font-weight:bold;';
	$val_style    = 'font-family:monospace,monospace;';
	$divider_style = 'border:0;border-top:1px solid #ccc;margin:.75em 0;';

	// Resolve IPFS display value — show the CID, not the njump/ipfs.io URL.
	$ipfs_display = $ipfs_cid;

	// Build anchors table rows as plain text (no <a>).
	$anchor_rows = '';
	$anchors = array(
		array( "\xe2\x9a\xab", __( 'Tor Onion', 'archiviotor' ),    $onion_url  ),
		array( "\xf0\x9f\x93\x8e", __( 'GitHub Gist', 'archiviotor' ), $github_url ),
		array( "\xe2\x9a\xa1", 'Nostr',                               $nostr_npub ),
		array( "\xf0\x9f\x94\x91", 'Keybase',                        $keybase_url ),
		array( "\xf0\x9f\x8c\x90", 'IPFS',                           $ipfs_display ),
		array( "\xf0\x9f\x94\x97", esc_html( $extra_label ?: __( 'Additional anchor', 'archiviotor' ) ), $extra_url ),
	);

	foreach ( $anchors as $row ) {
		list( $icon, $label, $value ) = $row;
		if ( '' === (string) $value ) {
			continue;
		}
		$anchor_rows .= '<tr>'
			. '<td style="padding:.2em .5em .2em 0;font-size:1.1em;" aria-hidden="true">' . esc_html( $icon ) . '</td>'
			. '<td style="padding:.2em .75em .2em 0;font-family:sans-serif;white-space:nowrap;">' . esc_html( $label ) . '</td>'
			. '<td style="padding:.2em 0;font-family:monospace,monospace;word-break:break-all;">' . esc_html( $value ) . '</td>'
			. '</tr>';
	}

	// DNS TXT record — always plain text, never a link.
	if ( $dns_record ) {
		$anchor_rows .= '<tr>'
			. '<td style="padding:.2em .5em .2em 0;font-size:1.1em;" aria-hidden="true">&#x1F4E1;</td>'
			. '<td style="padding:.2em .75em .2em 0;font-family:sans-serif;white-space:nowrap;">' . esc_html__( 'DNS TXT record', 'archiviotor' ) . '</td>'
			. '<td style="padding:.2em 0;"><code style="' . esc_attr( 'font-family:monospace,monospace;' ) . '">dig TXT ' . esc_html( $dns_record ) . '</code></td>'
			. '</tr>';
	}

	// ── Assemble ─────────────────────────────────────────────────────────
	ob_start();
	echo '<div style="' . esc_attr( $wrap_style ) . '">';

	// Heading
	echo '<span style="' . esc_attr( $heading_style ) . '">'
		. "\xf0\x9f\x94\x90 " . esc_html( $site_label )
		. '</span>';
	echo '<span style="' . esc_attr( $sub_style ) . '">'
		. esc_html__( 'Signing Key Verification', 'archiviotor' )
		. '</span>';

	// Intro
	echo '<p style="font-family:sans-serif;margin:.5em 0 .75em;">'
		. esc_html( $intro )
		. '</p>';

	echo '<hr style="' . esc_attr( $divider_style ) . '">';

	// Fingerprint
	if ( $fingerprint ) {
		echo '<span style="' . esc_attr( $row_style ) . '">'
			. '<span style="' . esc_attr( $label_style ) . '">' . esc_html__( 'Key fingerprint:', 'archiviotor' ) . '</span> '
			. '<span style="' . esc_attr( $val_style ) . '">' . esc_html( $fingerprint ) . '</span>'
			. '</span>';
	}

	// Full public key
	if ( $pubkey ) {
		echo '<span style="' . esc_attr( $row_style ) . '">'
			. '<span style="' . esc_attr( $label_style ) . '">' . esc_html__( 'Full public key:', 'archiviotor' ) . '</span>'
			. '</span>';
		echo '<code style="' . esc_attr( $code_style ) . '">' . esc_html( $pubkey ) . '</code>';
	}

	// How to verify
	echo '<p style="font-family:sans-serif;font-size:.88em;margin:.75em 0;">'
		. '<strong>' . esc_html__( 'Verify a post:', 'archiviotor' ) . '</strong> '
		. esc_html__( 'Obtain the public key and signature from the badge at the bottom of any signed post. Verify using any Ed25519 tool or the standalone keygen.html file included with this plugin. No network connection is required.', 'archiviotor' )
		. '</p>';

	// Independent anchors (all plain text)
	if ( $anchor_rows ) {
		echo '<hr style="' . esc_attr( $divider_style ) . '">';
		echo '<p style="font-family:sans-serif;font-size:.88em;font-weight:bold;margin:.25em 0 .5em;">'
			. esc_html__( 'Independent verification anchors (check out-of-band):', 'archiviotor' )
			. '</p>';
		echo '<table style="border-collapse:collapse;width:100%;">'
			. '<tbody>' . $anchor_rows . '</tbody>'
			. '</table>';
	}

	// Contact
	if ( $contact ) {
		echo '<hr style="' . esc_attr( $divider_style ) . '">';
		echo '<p style="font-family:sans-serif;font-size:.88em;margin:.5em 0;">'
			. '<strong>' . esc_html__( 'Contact:', 'archiviotor' ) . '</strong> '
			. esc_html( $contact )
			. '</p>';
	}

	echo '</div>';

	$raw = ob_get_clean();

	// DOM-level sanitiser pass: strip any <a> or link-related attributes that
	// future code changes might accidentally reintroduce.
	return archiviotor_scm_sanitize_html( $raw );
}

// ===========================================================================
// Inline Verify Shortcode: [archiviotor_verify id="42"]  (1.2.0)
// ===========================================================================

add_shortcode( 'archiviotor_verify', 'archiviotor_inline_verify_shortcode' );

/**
 * Render an inline verification widget for a specific post.
 *
 * Usage: [archiviotor_verify id="42"]
 *
 * Displays the pubkey (with label if registered), ephemeral flag, stale warning,
 * and a client-side "Verify now" button — all inline without relying on the
 * auto-appended badge. Useful for "verify this document" pages.
 *
 * @param array  $atts    Shortcode attributes.
 * @param string $content Unused.
 * @return string HTML.
 */
function archiviotor_inline_verify_shortcode( $atts = array(), $content = '' ): string {
	$atts = shortcode_atts( array( 'id' => 0 ), $atts, 'archiviotor_verify' );
	$post_id = absint( $atts['id'] );

	if ( ! $post_id ) {
		return '<p class="archiviotor-iv-error">'
			. esc_html__( '[archiviotor_verify] shortcode requires an id attribute.', 'archiviotor' )
			. '</p>';
	}

	$post      = get_post( $post_id );
	$signature = get_post_meta( $post_id, '_archiviotor_signature', true );
	$pubkey    = get_post_meta( $post_id, '_archiviotor_pubkey', true );
	$ephemeral = (bool) get_post_meta( $post_id, '_archiviotor_ephemeral', true );
	$stale     = archiviotor_is_signature_stale( $post_id );
	$key_label = $pubkey ? archiviotor_get_key_label( $pubkey, $ephemeral ) : null;

	if ( ! $post || ! $signature || ! $pubkey ) {
		return '<p class="archiviotor-iv-unsigned">'
			. esc_html__( 'This post has not been signed with ArchivioTOR.', 'archiviotor' )
			. '</p>';
	}

	// ── Strict Containment Mode path ─────────────────────────────────────
	// Delegate to the same server-side badge renderer used by the_content filter.
	// No JS, no AJAX, no external assets. Output is DOM-sanitised.
	if ( archiviotor_scm_enabled() ) {
		return archiviotor_scm_sanitize_html( archiviotor_scm_badge_html( $post_id ) );
	}

	// ── Standard path ────────────────────────────────────────────────────
	// Enqueue assets needed for the verify button.
	archiviotor_enqueue_noble( 'frontend' );
	wp_enqueue_script( 'archiviotor-frontend',
		ARCHIVIOTOR_URL . 'js/archiviotor-frontend.js',
		array( 'archiviotor-noble-ed25519' ),
		ARCHIVIOTOR_VERSION,
		true
	);
	wp_enqueue_style( 'archiviotor-frontend',
		ARCHIVIOTOR_URL . 'js/archiviotor-frontend.css',
		array(), ARCHIVIOTOR_VERSION
	);

	$short_key = substr( $pubkey, 0, 16 ) . "\xe2\x80\xa6";

	ob_start();
	?>
	<div class="archiviotor-badge archiviotor-iv"
		data-post-id="<?php echo esc_attr( $post_id ); ?>"
		data-pubkey="<?php echo esc_attr( $pubkey ); ?>"
		data-signature="<?php echo esc_attr( $signature ); ?>"
		data-ephemeral="<?php echo esc_attr( $ephemeral ? '1' : '0' ); ?>">

		<span class="at-icon">&#x1F510;</span>
		<span class="at-label"><?php esc_html_e( 'Ed25519 Signed', 'archiviotor' ); ?></span>

		<?php if ( $key_label ) : ?>
			<span class="at-key-label"><?php echo esc_html( $key_label ); ?></span>
		<?php endif; ?>

		<code class="at-key" title="<?php echo esc_attr( $pubkey ); ?>"><?php echo esc_html( $short_key ); ?></code>

		<?php if ( $ephemeral ) : ?>
			<span class="at-eph-badge"><?php esc_html_e( "\xe2\x9a\xa0 One-time key — cannot be linked to other posts or the author\xe2\x80\x99s ongoing identity", 'archiviotor' ); ?></span>
		<?php endif; ?>

		<?php if ( true === $stale ) : ?>
			<span class="at-stale-badge">&#x26A0; <?php esc_html_e( 'Content may have changed since signing', 'archiviotor' ); ?></span>
		<?php endif; ?>

		<button class="at-verify-btn" type="button"><?php esc_html_e( 'Verify now', 'archiviotor' ); ?></button>
		<span class="at-status"></span>
	</div>
	<?php
	return ob_get_clean();
}
