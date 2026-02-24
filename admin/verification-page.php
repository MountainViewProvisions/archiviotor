<?php
/**
 * Verification Page — ArchivioTOR
 *
 * Admin settings page for configuring the public-facing
 * [archiviotor_verification_page] shortcode.
 *
 * Registers:
 *   - A sub-menu page under ArchivioTOR ("Verification Page")
 *   - A settings-save handler (nonce + capability guarded)
 *   - Saves all values to individual wp_options entries
 *     prefixed with archiviotor_vp_*
 *
 * Does NOT modify any existing function, hook, or option.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ---------------------------------------------------------------------------
// Register sub-menu
// ---------------------------------------------------------------------------
add_action( 'admin_menu', 'archiviotor_vp_admin_menu', 15 );

/**
 * Add the Verification Page sub-menu item after Settings.
 * Priority 15 ensures it appears after the existing items (priority default 10).
 */
function archiviotor_vp_admin_menu() {
	add_submenu_page(
		'archiviotor',
		__( 'Verification Page', 'archiviotor' ),
		__( 'Verification Page', 'archiviotor' ),
		'manage_options',
		'archiviotor-verification-page',
		'archiviotor_vp_page'
	);
}

// ---------------------------------------------------------------------------
// Option keys — all stored individually so they are easy to retrieve
// ---------------------------------------------------------------------------

/**
 * Return the list of all option keys managed by this page.
 * Centralised here so save, render, and shortcode all use the same list.
 *
 * @return array<string, array{ label: string, type: string, placeholder: string, help: string }>
 */
function archiviotor_vp_fields(): array {
	return array(

		// ── Identity ──────────────────────────────────────────────────────
		'archiviotor_vp_site_label' => array(
			'label'       => __( 'Site label / pseudonym', 'archiviotor' ),
			'type'        => 'text',
			'placeholder' => __( 'e.g. The Anonymous Ledger', 'archiviotor' ),
			'help'        => __( 'Displayed as the heading name on the verification page. Leave blank to use your site title.', 'archiviotor' ),
		),
		'archiviotor_vp_intro'      => array(
			'label'       => __( 'Custom intro paragraph', 'archiviotor' ),
			'type'        => 'textarea',
			'placeholder' => __( 'Optional — overrides the default intro text shown above the fingerprint.', 'archiviotor' ),
			'help'        => __( 'Plain text only. Leave blank to use the default.', 'archiviotor' ),
		),

		// ── Key identity ──────────────────────────────────────────────────
		'archiviotor_vp_pubkey'      => array(
			'label'       => __( 'Public key (64 hex chars)', 'archiviotor' ),
			'type'        => 'text',
			'placeholder' => 'abcdef0123456789…',
			'help'        => __( 'Copy from ArchivioTOR → Key Generator. This is safe to publish.', 'archiviotor' ),
		),
		'archiviotor_vp_fingerprint' => array(
			'label'       => __( 'Fingerprint (40 hex chars)', 'archiviotor' ),
			'type'        => 'text',
			'placeholder' => 'abcdef01234567890abcdef01234567890abcdef',
			'help'        => __( 'Shown below the heading as the primary trust anchor. Copy from Key Generator.', 'archiviotor' ),
		),

		// ── Independent anchor links ──────────────────────────────────────
		'archiviotor_vp_github_url'  => array(
			'label'       => __( 'GitHub Gist URL', 'archiviotor' ),
			'type'        => 'url',
			'placeholder' => 'https://gist.github.com/username/xxxxxxxx',
			'help'        => __( 'Public gist containing your public key. Leave blank to hide this row.', 'archiviotor' ),
		),
		'archiviotor_vp_nostr_npub'  => array(
			'label'       => __( 'Nostr public key (npub…)', 'archiviotor' ),
			'type'        => 'text',
			'placeholder' => 'npub1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
			'help'        => __( 'Your Nostr npub key. A njump.me link is generated automatically. Leave blank to hide.', 'archiviotor' ),
		),
		'archiviotor_vp_keybase_url' => array(
			'label'       => __( 'Keybase profile URL', 'archiviotor' ),
			'type'        => 'url',
			'placeholder' => 'https://keybase.io/username',
			'help'        => __( 'Your Keybase profile page. Leave blank to hide this row.', 'archiviotor' ),
		),
		'archiviotor_vp_dns_record'  => array(
			'label'       => __( 'DNS TXT record name', 'archiviotor' ),
			'type'        => 'text',
			'placeholder' => 'archiviotor._domainkey.yourdomain.com',
			'help'        => __( 'The full DNS name readers can query with `dig TXT`. Leave blank to hide.', 'archiviotor' ),
		),
		'archiviotor_vp_ipfs_cid'    => array(
			'label'       => __( 'IPFS CID or gateway URL', 'archiviotor' ),
			'type'        => 'text',
			'placeholder' => 'bafybei… or https://ipfs.io/ipfs/…',
			'help'        => __( 'Content-addressed link to your key file on IPFS. Leave blank to hide.', 'archiviotor' ),
		),
		'archiviotor_vp_onion_url'   => array(
			'label'       => __( 'Onion address (.onion URL)', 'archiviotor' ),
			'type'        => 'text',
			'placeholder' => 'http://exampleonion.onion',
			'help'        => __( 'Your site\'s Tor hidden-service address. Shown as a first-class anchor so Tor users can cross-reference independently. Leave blank to hide.', 'archiviotor' ),
		),
		'archiviotor_vp_extra_url'   => array(
			'label'       => __( 'Additional anchor URL', 'archiviotor' ),
			'type'        => 'url',
			'placeholder' => 'https://…',
			'help'        => __( 'Any other independent URL (mirror, clearnet mirror, etc.). Leave blank to hide.', 'archiviotor' ),
		),
		'archiviotor_vp_extra_label' => array(
			'label'       => __( 'Additional anchor label', 'archiviotor' ),
			'type'        => 'text',
			'placeholder' => __( 'e.g. Mirror site', 'archiviotor' ),
			'help'        => __( 'Display label for the additional anchor URL above.', 'archiviotor' ),
		),

		// ── Contact ───────────────────────────────────────────────────────
		'archiviotor_vp_contact'     => array(
			'label'       => __( 'Contact / reach me at', 'archiviotor' ),
			'type'        => 'text',
			'placeholder' => __( 'e.g. onion address, Nostr npub, Signal username…', 'archiviotor' ),
			'help'        => __( 'Optional plain-text contact hint. Not rendered as a link. Leave blank to hide.', 'archiviotor' ),
		),
	);
}

// ---------------------------------------------------------------------------
// Save handler
// ---------------------------------------------------------------------------
add_action( 'admin_init', 'archiviotor_vp_save' );

/**
 * Process the settings form submission.
 * Guarded by nonce and manage_options capability.
 */
function archiviotor_vp_save() {
	if ( ! isset( $_POST['archiviotor_vp_save'] ) ) {
		return;
	}
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	check_admin_referer( 'archiviotor_vp_settings' );

	foreach ( archiviotor_vp_fields() as $key => $field ) {
		$raw = isset( $_POST[ $key ] ) ? wp_unslash( $_POST[ $key ] ) : '';
		if ( 'url' === $field['type'] ) {
			$value = esc_url_raw( $raw );
		} elseif ( 'textarea' === $field['type'] ) {
			$value = sanitize_textarea_field( $raw );
		} else {
			$value = sanitize_text_field( $raw );
		}
		update_option( $key, $value );
	}

	// Redirect back with a saved flag to avoid re-submission on reload.
	wp_safe_redirect(
		add_query_arg(
			array(
				'page'       => 'archiviotor-settings', 'tab' => 'verification',
				'at_vp_saved' => '1',
			),
			admin_url( 'admin.php' )
		)
	);
	exit;
}

// ---------------------------------------------------------------------------
// Admin page renderer
// ---------------------------------------------------------------------------

/**
 * Render the Verification Page settings screen.
 */
function archiviotor_vp_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to access this page.', 'archiviotor' ) );
	}

	$saved  = ! empty( $_GET['at_vp_saved'] );
	$fields = archiviotor_vp_fields();

	// Current values.
	$values = array();
	foreach ( $fields as $key => $field ) {
		$values[ $key ] = get_option( $key, '' );
	}

	// Auto-fill fingerprint from stored pubkey meta if both are empty.
	// (Convenience only — user can always override.)
	$active_pubkey = '';
	if ( '' === $values['archiviotor_vp_pubkey'] && '' === $values['archiviotor_vp_fingerprint'] ) {
		// Try to pull the most recently used public key from post meta.
		$recent = get_posts( array(
			'post_type'      => array( 'post', 'page' ),
			'post_status'    => 'publish',
			'posts_per_page' => 1,
			'orderby'        => 'modified',
			'order'          => 'DESC',
			'meta_query'     => array( array( 'key' => '_archiviotor_pubkey', 'compare' => 'EXISTS' ) ),
		) );
		if ( ! empty( $recent ) ) {
			$active_pubkey = get_post_meta( $recent[0]->ID, '_archiviotor_pubkey', true );
		}
	}

	$shortcode_example = '[archiviotor_verification_page]';
	?>
	<div class="wrap at-wrap">
		<h1><?php esc_html_e( '&#x1F4CB; Verification Page', 'archiviotor' ); ?></h1>
		<p class="at-lead">
			<?php esc_html_e( 'Configure the public-facing verification page that readers can use to confirm your signing identity.', 'archiviotor' ); ?>
			<?php esc_html_e( 'Fill in the anchor links you want to show, then embed the shortcode on any WordPress page.', 'archiviotor' ); ?>
		</p>

		<?php if ( $saved ) : ?>
		<div class="notice notice-success is-dismissible">
			<p><?php esc_html_e( 'Verification page settings saved.', 'archiviotor' ); ?></p>
		</div>
		<?php endif; ?>

		<?php if ( $active_pubkey && '' === $values['archiviotor_vp_pubkey'] ) : ?>
		<div class="notice notice-info is-dismissible">
			<p>
				<?php
				printf(
					/* translators: %s: pubkey snippet */
					esc_html__( 'We noticed you have signed posts with a key ending in %s. You can paste it into the Public Key field below.', 'archiviotor' ),
					'<code>' . esc_html( substr( $active_pubkey, -8 ) ) . '</code>'
				);
				?>
			</p>
		</div>
		<?php endif; ?>

		<!-- ── Shortcode usage banner ── -->
		<div class="at-vp-shortcode-banner">
			<span class="at-vp-sc-label"><?php esc_html_e( 'Shortcode', 'archiviotor' ); ?></span>
			<code id="at-vp-sc-code" class="at-vp-sc-code"><?php echo esc_html( $shortcode_example ); ?></code>
			<button type="button" id="at-vp-copy-sc" class="button button-small">
				<?php esc_html_e( 'Copy', 'archiviotor' ); ?>
			</button>
			<span class="at-vp-sc-hint">
				<?php esc_html_e( 'Paste this into any page or post to display your verification card.', 'archiviotor' ); ?>
			</span>
		</div>

		<!-- ── Settings form ── -->
		<form method="post" action="" id="at-vp-form">
			<?php wp_nonce_field( 'archiviotor_vp_settings' ); ?>

			<!-- Section: Identity -->
			<div class="at-panel at-vp-section">
				<h2><?php esc_html_e( '&#x1F464; Identity', 'archiviotor' ); ?></h2>
				<?php
				archiviotor_vp_render_field( 'archiviotor_vp_site_label', $fields['archiviotor_vp_site_label'], $values['archiviotor_vp_site_label'] );
				archiviotor_vp_render_field( 'archiviotor_vp_intro', $fields['archiviotor_vp_intro'], $values['archiviotor_vp_intro'] );
				?>
			</div>

			<!-- Section: Key -->
			<div class="at-panel at-vp-section at-vp-section--key">
				<h2><?php esc_html_e( '&#x1F511; Your Signing Key', 'archiviotor' ); ?></h2>
				<p class="at-help-text" style="margin-bottom:14px">
					<?php esc_html_e( 'Copy these values from ArchivioTOR → Key Generator. They are safe to publish.', 'archiviotor' ); ?>
				</p>
				<?php
				archiviotor_vp_render_field( 'archiviotor_vp_pubkey', $fields['archiviotor_vp_pubkey'], $values['archiviotor_vp_pubkey'] );
				archiviotor_vp_render_field( 'archiviotor_vp_fingerprint', $fields['archiviotor_vp_fingerprint'], $values['archiviotor_vp_fingerprint'] );
				?>
			</div>

			<!-- Section: Anchors -->
			<div class="at-panel at-vp-section">
				<h2><?php esc_html_e( '&#x2693; Independent Key Anchors', 'archiviotor' ); ?></h2>
				<p class="at-help-text" style="margin-bottom:14px">
					<?php esc_html_e( 'Each filled field appears as a row on the public verification card. Empty fields are hidden automatically.', 'archiviotor' ); ?>
				</p>
				<?php
				$anchor_keys = array(
					'archiviotor_vp_onion_url',
					'archiviotor_vp_github_url',
					'archiviotor_vp_nostr_npub',
					'archiviotor_vp_keybase_url',
					'archiviotor_vp_dns_record',
					'archiviotor_vp_ipfs_cid',
					'archiviotor_vp_extra_url',
					'archiviotor_vp_extra_label',
				);
				foreach ( $anchor_keys as $key ) {
					archiviotor_vp_render_field( $key, $fields[ $key ], $values[ $key ] );
				}
				?>
			</div>

			<!-- Section: Contact -->
			<div class="at-panel at-vp-section">
				<h2><?php esc_html_e( '&#x2709; Contact', 'archiviotor' ); ?></h2>
				<?php archiviotor_vp_render_field( 'archiviotor_vp_contact', $fields['archiviotor_vp_contact'], $values['archiviotor_vp_contact'] ); ?>
			</div>

			<!-- Live preview -->
			<div class="at-panel at-vp-section" id="at-vp-preview-panel">
				<h2><?php esc_html_e( '&#x1F441; Live Preview', 'archiviotor' ); ?></h2>
				<p class="at-help-text" style="margin-bottom:14px">
					<?php esc_html_e( 'This is how the shortcode output will look to visitors. It updates as you type.', 'archiviotor' ); ?>
				</p>
				<div id="at-vp-preview" class="at-vp-preview-wrap">
					<?php /* Populated by JS */ ?>
				</div>
			</div>

			<p class="submit">
				<input type="submit" name="archiviotor_vp_save"
				       class="button button-primary"
				       value="<?php esc_attr_e( 'Save Verification Page Settings', 'archiviotor' ); ?>">
			</p>
		</form>

	</div><!-- .at-wrap -->

	<script>
	(function () {
		'use strict';

		/* ── Copy shortcode ── */
		var copyBtn = document.getElementById( 'at-vp-copy-sc' );
		if ( copyBtn ) {
			copyBtn.addEventListener( 'click', function () {
				var code = document.getElementById( 'at-vp-sc-code' );
				if ( ! code ) { return; }
				navigator.clipboard.writeText( code.textContent.trim() ).then( function () {
					var orig = copyBtn.textContent;
					copyBtn.textContent = '\u2714 Copied!';
					setTimeout( function () { copyBtn.textContent = orig; }, 1800 );
				} );
			} );
		}

		/* ── Live preview ── */
		var previewEl = document.getElementById( 'at-vp-preview' );
		if ( ! previewEl ) { return; }

		var fieldIds = [
			'archiviotor_vp_site_label',
			'archiviotor_vp_intro',
			'archiviotor_vp_pubkey',
			'archiviotor_vp_fingerprint',
			'archiviotor_vp_github_url',
			'archiviotor_vp_nostr_npub',
			'archiviotor_vp_keybase_url',
			'archiviotor_vp_dns_record',
			'archiviotor_vp_ipfs_cid',
			'archiviotor_vp_extra_url',
			'archiviotor_vp_extra_label',
			'archiviotor_vp_contact',
		];

		function val( id ) {
			var el = document.getElementById( 'at_vp_' + id.replace( 'archiviotor_vp_', '' ) );
			return el ? el.value.trim() : '';
		}

		function esc( s ) {
			return s
				.replace( /&/g, '&amp;' )
				.replace( /</g, '&lt;' )
				.replace( />/g, '&gt;' )
				.replace( /"/g, '&quot;' );
		}

		function anchorRow( iconHtml, labelText, href, display ) {
			if ( ! display ) { return ''; }
			var inner = href
				? '<a href="' + esc( href ) + '" target="_blank" rel="noopener noreferrer">' + esc( display ) + '</a>'
				: '<span>' + esc( display ) + '</span>';
			return '<tr>'
				+ '<td class="at-vp-prev-icon">' + iconHtml + '</td>'
				+ '<td class="at-vp-prev-alabel">' + esc( labelText ) + '</td>'
				+ '<td class="at-vp-prev-aval">' + inner + '</td>'
				+ '</tr>';
		}

		function buildPreview() {
			var siteLabel  = val( 'archiviotor_vp_site_label' )
				|| <?php echo wp_json_encode( get_bloginfo( 'name' ) ); ?>;
			var intro      = val( 'archiviotor_vp_intro' );
			var pubkey     = val( 'archiviotor_vp_pubkey' );
			var fingerprint = val( 'archiviotor_vp_fingerprint' );
			var githubUrl  = val( 'archiviotor_vp_github_url' );
			var nostrNpub  = val( 'archiviotor_vp_nostr_npub' );
			var keybaseUrl = val( 'archiviotor_vp_keybase_url' );
			var dnsRecord  = val( 'archiviotor_vp_dns_record' );
			var ipfsCid    = val( 'archiviotor_vp_ipfs_cid' );
			var extraUrl   = val( 'archiviotor_vp_extra_url' );
			var extraLabel = val( 'archiviotor_vp_extra_label' ) || <?php echo wp_json_encode( __( 'Additional anchor', 'archiviotor' ) ); ?>;
			var contact    = val( 'archiviotor_vp_contact' );

			var nostrLink = nostrNpub ? 'https://njump.me/' + nostrNpub : '';
			var ipfsLink  = ipfsCid
				? ( ipfsCid.startsWith( 'http' ) ? ipfsCid : 'https://ipfs.io/ipfs/' + ipfsCid )
				: '';
			var dnsCmd    = dnsRecord ? 'dig TXT ' + dnsRecord : '';

			var defaultIntro = <?php echo wp_json_encode( __( 'All posts on this site are signed with an Ed25519 key using the ArchivioTOR plugin. The signature proves the content has not been altered since it was published.', 'archiviotor' ) ); ?>;

			var hasAnchors = githubUrl || nostrNpub || keybaseUrl || dnsRecord || ipfsCid || extraUrl;

			var html = '<div class="archiviotor-vp-card at-vp-preview-card">';

			/* Heading */
			html += '<div class="at-vp-heading">'
				+ '<span class="at-vp-icon">&#x1F510;</span>'
				+ '<div>'
				+ '<h2 class="at-vp-title">' + esc( siteLabel ) + '</h2>'
				+ '<p class="at-vp-subtitle">' + <?php echo wp_json_encode( esc_html__( 'Signing Key Verification', 'archiviotor' ) ); ?> + '</p>'
				+ '</div>'
				+ '</div>';

			/* Intro */
			html += '<p class="at-vp-intro">' + esc( intro || defaultIntro ) + '</p>';

			/* Fingerprint */
			if ( fingerprint ) {
				html += '<div class="at-vp-fp-row">'
					+ '<span class="at-vp-fp-label">' + <?php echo wp_json_encode( esc_html__( 'Key fingerprint', 'archiviotor' ) ); ?> + '</span>'
					+ '<code class="at-vp-fp">' + esc( fingerprint ) + '</code>'
					+ '</div>';
			}

			/* Public key (truncated) */
			if ( pubkey ) {
				var short = pubkey.length > 16 ? pubkey.slice( 0, 16 ) + '\u2026' : pubkey;
				html += '<div class="at-vp-pk-row">'
					+ '<span class="at-vp-pk-label">' + <?php echo wp_json_encode( esc_html__( 'Full public key', 'archiviotor' ) ); ?> + '</span>'
					+ '<code class="at-vp-pk" title="' + esc( pubkey ) + '">' + esc( short ) + '</code>'
					+ '</div>';
			}

			/* How-to-verify */
			html += '<div class="at-vp-how">'
				+ '<strong>' + <?php echo wp_json_encode( esc_html__( 'Verify a post', 'archiviotor' ) ); ?> + '</strong> &mdash; '
				+ <?php echo wp_json_encode( esc_html__( 'click the \uD83D\uDD10 badge at the bottom of any signed post, then click "Verify now". Everything runs in your browser — no data leaves your device.', 'archiviotor' ) ); ?>
				+ '</div>';

			/* Anchors table */
			if ( hasAnchors ) {
				html += '<div class="at-vp-anchors">'
					+ '<p class="at-vp-anchor-heading">'
					+ '<strong>' + <?php echo wp_json_encode( esc_html__( 'Confirm this key is genuinely mine', 'archiviotor' ) ); ?> + '</strong> &mdash; '
					+ <?php echo wp_json_encode( esc_html__( 'Check any of these independent sources to verify the fingerprint above matches.', 'archiviotor' ) ); ?>
					+ '</p>'
					+ '<table class="at-vp-anchor-table">'
					+ '<tbody>';

				html += anchorRow( '&#x1F4CE;',  <?php echo wp_json_encode( esc_html__( 'GitHub Gist', 'archiviotor' ) ); ?>, githubUrl, githubUrl );
				html += anchorRow( '&#x26A1;',   'Nostr',   nostrLink, nostrNpub );
				html += anchorRow( '&#x1F511;',  'Keybase', keybaseUrl, keybaseUrl );
				html += anchorRow( '&#x1F4E1;',  <?php echo wp_json_encode( esc_html__( 'DNS TXT record', 'archiviotor' ) ); ?>, '', dnsCmd ? 'dig TXT ' + dnsRecord : '' );
				html += anchorRow( '&#x1F310;',  'IPFS',    ipfsLink,   ipfsCid );
				if ( extraUrl ) {
					html += anchorRow( '&#x1F517;', esc( extraLabel ), extraUrl, extraUrl );
				}

				html += '</tbody></table></div>';
			}

			/* Contact */
			if ( contact ) {
				html += '<div class="at-vp-contact">'
					+ '<strong>' + <?php echo wp_json_encode( esc_html__( 'Contact', 'archiviotor' ) ); ?> + '</strong>: '
					+ esc( contact )
					+ '</div>';
			}

			html += '</div>'; /* .archiviotor-vp-card */
			return html;
		}

		function updatePreview() {
			previewEl.innerHTML = buildPreview();
		}

		/* Wire up live update */
		fieldIds.forEach( function ( id ) {
			var suffix = id.replace( 'archiviotor_vp_', '' );
			var el = document.getElementById( 'at_vp_' + suffix );
			if ( el ) {
				el.addEventListener( 'input', updatePreview );
			}
		} );

		/* Initial render */
		updatePreview();
	}());
	</script>
	<?php
}

// ---------------------------------------------------------------------------
// Field renderer helper
// ---------------------------------------------------------------------------

/**
 * Render a single labelled form field.
 *
 * @param string $key   Option key / input name.
 * @param array  $field Field definition from archiviotor_vp_fields().
 * @param string $value Current saved value.
 */
function archiviotor_vp_render_field( string $key, array $field, string $value ): void {
	$input_id = 'at_vp_' . str_replace( 'archiviotor_vp_', '', $key );
	?>
	<div class="at-vp-field">
		<label class="at-vp-field-label" for="<?php echo esc_attr( $input_id ); ?>">
			<?php echo esc_html( $field['label'] ); ?>
		</label>
		<?php if ( 'textarea' === $field['type'] ) : ?>
		<textarea
			id="<?php echo esc_attr( $input_id ); ?>"
			name="<?php echo esc_attr( $key ); ?>"
			class="at-vp-input at-vp-textarea"
			rows="3"
			placeholder="<?php echo esc_attr( $field['placeholder'] ); ?>"
			spellcheck="true"
		><?php echo esc_textarea( $value ); ?></textarea>
		<?php else : ?>
		<input
			type="<?php echo esc_attr( $field['type'] ); ?>"
			id="<?php echo esc_attr( $input_id ); ?>"
			name="<?php echo esc_attr( $key ); ?>"
			class="at-vp-input<?php echo ( 'text' === $field['type'] && false !== strpos( $key, 'pubkey' ) ) ? ' at-vp-mono' : ''; ?><?php echo ( 'text' === $field['type'] && false !== strpos( $key, 'fingerprint' ) ) ? ' at-vp-mono' : ''; ?>"
			value="<?php echo esc_attr( $value ); ?>"
			placeholder="<?php echo esc_attr( $field['placeholder'] ); ?>"
			autocomplete="off"
			spellcheck="false"
		>
		<?php endif; ?>
		<p class="at-vp-field-help"><?php echo esc_html( $field['help'] ); ?></p>
	</div>
	<?php
}
