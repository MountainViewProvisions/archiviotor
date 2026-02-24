<?php
/**
 * Admin Notices — ArchivioTOR
 *
 * Contextual, dismissible notices for each plugin admin page.
 * Dismissed state is stored per-user in user meta so each user
 * sees a notice once and can close it permanently.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ---------------------------------------------------------------------------
// AJAX: dismiss a notice
// ---------------------------------------------------------------------------
add_action( 'wp_ajax_archiviotor_dismiss_notice', 'archiviotor_dismiss_notice_handler' );

/**
 * Store a dismissed notice ID in the current user's meta.
 */
function archiviotor_dismiss_notice_handler() {
	check_ajax_referer( 'archiviotor_notice_nonce', 'nonce' );

	$notice_id = sanitize_key( isset( $_POST['notice_id'] ) ? wp_unslash( $_POST['notice_id'] ) : '' );

	if ( $notice_id ) {
		$user_id   = get_current_user_id();
		$dismissed = (array) get_user_meta( $user_id, '_archiviotor_dismissed_notices', true );
		$dismissed[] = $notice_id;
		update_user_meta( $user_id, '_archiviotor_dismissed_notices', array_unique( $dismissed ) );
	}

	wp_die();
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Check whether the current user has already dismissed a given notice.
 *
 * @param string $notice_id
 * @return bool
 */
function archiviotor_notice_dismissed( string $notice_id ): bool {
	$dismissed = (array) get_user_meta( get_current_user_id(), '_archiviotor_dismissed_notices', true );
	return in_array( $notice_id, $dismissed, true );
}

/**
 * Render a single dismissible admin notice if it has not been dismissed.
 *
 * @param string $notice_id Unique slug for this notice.
 * @param string $type      One of: info, warning, success, error.
 * @param string $html      Already-escaped HTML content for the notice body.
 */
function archiviotor_render_notice( string $notice_id, string $type, string $html ): void {
	if ( archiviotor_notice_dismissed( $notice_id ) ) {
		return;
	}

	$allowed = array( 'info', 'warning', 'success', 'error' );
	$type    = in_array( $type, $allowed, true ) ? $type : 'info';

	printf(
		'<div class="notice notice-%1$s is-dismissible archiviotor-notice" data-notice-id="%2$s">%3$s</div>',
		esc_attr( $type ),
		esc_attr( $notice_id ),
		$html
	);
}

// ---------------------------------------------------------------------------
// Dismiss script (loaded once per ArchivioTOR admin page)
// ---------------------------------------------------------------------------
add_action( 'admin_footer', 'archiviotor_notice_dismiss_script' );

/**
 * Output the jQuery snippet that wires notice-dismiss clicks to the AJAX handler.
 * Only runs on ArchivioTOR admin pages to avoid polluting other screens.
 */
function archiviotor_notice_dismiss_script(): void {
	$screen = get_current_screen();
	if ( ! $screen || false === strpos( $screen->id, 'archiviotor' ) ) {
		return;
	}

	$nonce = wp_create_nonce( 'archiviotor_notice_nonce' );
	?>
	<script>
	(function ($) {
		$(document).on('click', '.archiviotor-notice .notice-dismiss', function () {
			var noticeId = $(this).closest('.archiviotor-notice').data('notice-id');
			if (!noticeId) { return; }
			$.post(ajaxurl, {
				action:    'archiviotor_dismiss_notice',
				notice_id: noticeId,
				nonce:     <?php echo wp_json_encode( $nonce ); ?>
			});
		});
	}(jQuery));
	</script>
	<?php
}

// ---------------------------------------------------------------------------
// Dashboard notice
// ---------------------------------------------------------------------------

/**
 * Welcome / quickstart notice for the Dashboard page.
 */
function archiviotor_notice_dashboard(): void {
	archiviotor_render_notice(
		'dashboard-welcome',
		'info',
		'<p>'
		. '<strong>' . esc_html__( 'Welcome to ArchivioTOR.', 'archiviotor' ) . '</strong> '
		. esc_html__( 'Your private key never leaves your browser — only the public key and signature are stored on this server.', 'archiviotor' )
		. ' '
		. sprintf(
			/* translators: 1: Key Generator link, 2: Sign Posts link */
			esc_html__( 'Start by generating a key pair in %1$s, then sign posts in %2$s.', 'archiviotor' ),
			'<a href="' . esc_url( admin_url( 'admin.php?page=archiviotor-keys&tab=generator' ) ) . '"><strong>'
				. esc_html__( 'Key Generator', 'archiviotor' ) . '</strong></a>',
			'<a href="' . esc_url( admin_url( 'admin.php?page=archiviotor-sign' ) ) . '"><strong>'
				. esc_html__( 'Sign Posts', 'archiviotor' ) . '</strong></a>'
		)
		. '</p>'
	);
}

// ---------------------------------------------------------------------------
// Key Generator notices
// ---------------------------------------------------------------------------

/**
 * Notices for the Key Generator page.
 */
function archiviotor_notice_keygen(): void {
	archiviotor_render_notice(
		'keygen-private-key',
		'warning',
		'<p>'
		. '<strong>' . esc_html__( 'Keep your private key secret.', 'archiviotor' ) . '</strong> '
		. esc_html__( 'Anyone who has it can sign content as you. Export a backup, store it in an encrypted password manager or offline vault, and never paste it anywhere you do not fully trust.', 'archiviotor' )
		. '</p>'
	);

	archiviotor_render_notice(
		'keygen-airgap-tip',
		'info',
		'<p>'
		. '<strong>' . esc_html__( 'Tip — maximum privacy:', 'archiviotor' ) . '</strong> '
		. sprintf(
			/* translators: %s: keygen.html filename in code tags */
			esc_html__( 'Download the standalone %s file from the plugin folder, open it offline in Tor Browser, generate your keys there, export the .json file, then import it here. Your private key is then never exposed to a networked browser.', 'archiviotor' ),
			'<code>keygen/keygen.html</code>'
		)
		. '</p>'
	);
}

// ---------------------------------------------------------------------------
// Sign Posts notices
// ---------------------------------------------------------------------------

/**
 * Notices for the Sign Posts page.
 */
function archiviotor_notice_sign(): void {
	// ── Server-trust notice ──────────────────────────────────────────────────
	// Shown once, dismissible. Surfaces the most consequential architectural
	// limit of browser-based signing: the browser fetches the canonical message
	// from this server before signing it, so a compromised server can silently
	// manipulate what gets signed. Most operators will never need to act on
	// this, but for high-risk deployments the offline signing path exists
	// precisely to break that dependency and should be findable without hunting.
	archiviotor_render_notice(
		'sign-server-trust',
		'warning',
		'<p>'
		. '<strong>' . esc_html__( 'The signing workflow trusts this server.', 'archiviotor' ) . '</strong> '
		. esc_html__( 'Before signing, your browser fetches the canonical message from this server. If this server were compromised, it could silently serve a manipulated message and your signature would cover content you did not intend to approve — with no visible indication that anything was wrong.', 'archiviotor' )
		. '</p><p>'
		. sprintf(
			/* translators: %s: Offline Signing page link */
			esc_html__( 'If this server is inside your threat model, use %s instead. It generates the canonical message locally from values you supply, so the server never touches the content you are signing.', 'archiviotor' ),
			'<a href="' . esc_url( admin_url( 'admin.php?page=archiviotor-offline-sign' ) ) . '"><strong>'
				. esc_html__( 'Offline Signing', 'archiviotor' ) . '</strong></a>'
		)
		. '</p>'
	);

	archiviotor_render_notice(
		'sign-workflow',
		'info',
		'<p>'
		. '<strong>' . esc_html__( 'Suggested workflow:', 'archiviotor' ) . '</strong> '
		. sprintf(
			/* translators: %s: Verify Posts link */
			esc_html__( '(1) Load or generate your key above, (2) select the posts you want to sign, (3) click Sign Selected, (4) head to %s to confirm signatures are valid. Re-sign any post after editing its title or content.', 'archiviotor' ),
			'<a href="' . esc_url( admin_url( 'admin.php?page=archiviotor-verify' ) ) . '">'
				. esc_html__( 'Verify Posts', 'archiviotor' ) . '</a>'
		)
		. '</p>'
	);

	archiviotor_render_notice(
		'sign-ephemeral',
		'info',
		'<p>'
		. '<strong>' . esc_html__( 'About ephemeral keys:', 'archiviotor' ) . '</strong> '
		. esc_html__( 'Checking "Ephemeral keys" generates a brand-new key pair for each post and immediately discards the private key after signing. This prevents linking multiple posts to the same author identity — ideal for anonymous or pseudonymous publishing over Tor. The trade-off: ephemeral signatures cannot be tied back to a persistent public identity.', 'archiviotor' )
		. '</p>'
	);

	archiviotor_render_notice(
		'sign-key-reminder',
		'warning',
		'<p>'
		. '<strong>' . esc_html__( 'Your private key lives in this browser only.', 'archiviotor' ) . '</strong> '
		. esc_html__( 'If you clear browser data or switch devices, your key will be gone. Use Export Key File in the Active Key panel to save a backup before you leave.', 'archiviotor' )
		. '</p>'
	);
}

// ---------------------------------------------------------------------------
// Verify Posts notices
// ---------------------------------------------------------------------------

/**
 * Notices for the Verify Posts page.
 */
function archiviotor_notice_verify(): void {
	archiviotor_render_notice(
		'verify-client-preferred',
		'info',
		'<p>'
		. '<strong>' . esc_html__( 'Verification is entirely client-side', 'archiviotor' ) . '</strong> '
		. esc_html__( '— no private key is needed and no data is sent to external servers. Click Verify (Client) on any row to confirm a signature is valid. This works over Tor and on air-gapped networks as long as the REST API endpoint is reachable at the same .onion or clearweb address.', 'archiviotor' )
		. '</p>'
	);

	if ( function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
		archiviotor_render_notice(
			'verify-server-available',
			'info',
			'<p>'
			. '<strong>' . esc_html__( 'Server-side verification (PHP Sodium) is also available on this host.', 'archiviotor' ) . '</strong> '
			. esc_html__( 'It is useful for scripted or headless pipelines, but prefer client-side verification when using Tor.', 'archiviotor' )
			. '</p>'
		);
	}

	archiviotor_render_notice(
		'verify-ephemeral-note',
		'info',
		'<p>'
		. esc_html__( 'Posts labelled "ephemeral key" were signed with a one-time key that was discarded immediately. Their signatures are valid, but the key cannot be reused or linked to any persistent author identity — this is by design.', 'archiviotor' )
		. '</p>'
	);
}

// ---------------------------------------------------------------------------
// Settings notices
// ---------------------------------------------------------------------------

/**
 * Notices for the Settings page.
 */
function archiviotor_notice_settings(): void {
	archiviotor_render_notice(
		'settings-badge-info',
		'info',
		'<p>'
		. '<strong>' . esc_html__( 'Signature badge:', 'archiviotor' ) . '</strong> '
		. esc_html__( 'When enabled, a small verification badge is appended to each signed post on the front end. Visitors can click it to verify the signature in their own browser — no plugins or special software required. Disable it if you prefer to handle display in your theme.', 'archiviotor' )
		. '</p>'
	);

	if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
		archiviotor_render_notice(
			'settings-no-sodium',
			'warning',
			'<p>'
			. '<strong>' . esc_html__( 'PHP ext-sodium is not available on this server.', 'archiviotor' ) . '</strong> '
			. sprintf(
				/* translators: %s: sodium in code tags */
				esc_html__( 'Server-side verification is disabled. Client-side verification still works normally. Contact your host or enable the %s PHP extension to unlock server-side verification.', 'archiviotor' ),
				'<code>sodium</code>'
			)
			. '</p>'
		);
	}
}

// ---------------------------------------------------------------------------
// Hook: route notices to the correct page
// ---------------------------------------------------------------------------
add_action( 'admin_notices', 'archiviotor_inject_page_notices' );

/**
 * Dispatch the appropriate notice function based on the current plugin page.
 */
function archiviotor_inject_page_notices(): void {
	$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';

	switch ( $page ) {
		case 'archiviotor':
			archiviotor_notice_dashboard();
			break;

		case 'archiviotor-keys':
		case 'archiviotor-keygen':
			archiviotor_notice_keygen();
			break;

		case 'archiviotor-sign':
			archiviotor_notice_sign();
			break;

		case 'archiviotor-verify':
			archiviotor_notice_verify();
			break;

		case 'archiviotor-settings':
			archiviotor_notice_settings();
			break;
	}
}
