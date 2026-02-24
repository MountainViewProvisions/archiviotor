<?php
/**
 * Admin Menu — ArchivioTOR
 *
 * Changes in 1.2.0:
 *  - Sign/Verify pages use archiviotor_get_configured_post_types() instead of
 *    a hardcoded array, and WP_Query + paginate_links() instead of get_posts().
 *  - Sign page shows a ⚠ stale badge when content has changed since signing.
 *  - Sign page shows a collapsible signature audit log per post.
 *  - Sign page shows the registered key label next to pubkeys.
 *  - Dashboard has a Manifest Export section and Key Registry shortcut.
 *  - Settings page has a Post Types selector and enforces server_verify toggle.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ---------------------------------------------------------------------------
// Register menus
// ---------------------------------------------------------------------------
add_action( 'admin_menu', 'archiviotor_admin_menu' );

function archiviotor_admin_menu(): void {
	add_menu_page(
		__( 'ArchivioTOR', 'archiviotor' ),
		__( 'ArchivioTOR', 'archiviotor' ),
		'edit_posts',
		'archiviotor',
		'archiviotor_page_dashboard',
		'dashicons-lock',
		80
	);

	// ── Visible menu items (5 total) ────────────────────────────────────────
	add_submenu_page( 'archiviotor', __( 'Dashboard', 'archiviotor' ), __( 'Dashboard', 'archiviotor' ), 'edit_posts',     'archiviotor',          'archiviotor_page_dashboard' );
	add_submenu_page( 'archiviotor', __( 'Keys', 'archiviotor' ),      __( 'Keys', 'archiviotor' ),      'edit_posts',     'archiviotor-keys',     'archiviotor_page_keys' );
	add_submenu_page( 'archiviotor', __( 'Sign', 'archiviotor' ),      __( 'Sign', 'archiviotor' ),      'edit_posts',     'archiviotor-sign',     'archiviotor_page_sign_tabbed' );
	add_submenu_page( 'archiviotor', __( 'Verify', 'archiviotor' ),    __( 'Verify', 'archiviotor' ),    'edit_posts',     'archiviotor-verify',   'archiviotor_page_verify' );
	add_submenu_page( 'archiviotor', __( 'Settings', 'archiviotor' ),  __( 'Settings', 'archiviotor' ),  'manage_options', 'archiviotor-settings', 'archiviotor_page_settings_tabbed' );

	// ── Hidden legacy slug aliases ──────────────────────────────────────────
	// Keep all existing admin_url( '?page=archiviotor-*' ) links working.
	// Registered but hidden from the sidebar via archiviotor_hide_legacy_menu_items().
	add_submenu_page( 'archiviotor', __( 'Key Generator', 'archiviotor' ),   __( 'Key Generator', 'archiviotor' ),   'edit_posts',     'archiviotor-keygen',       'archiviotor_page_keygen' );
	add_submenu_page( 'archiviotor', __( 'Offline Signing', 'archiviotor' ), __( 'Offline Signing', 'archiviotor' ), 'edit_posts',     'archiviotor-offline-sign', 'archiviotor_page_offline_sign' );
	add_submenu_page( 'archiviotor', __( 'Threat Model', 'archiviotor' ),    __( 'Threat Model', 'archiviotor' ),    'edit_posts',     'archiviotor-threat-model', 'archiviotor_page_threat_model' );

	add_action( 'admin_head', 'archiviotor_hide_legacy_menu_items' );
}

/**
 * Hide legacy slug submenu items from the sidebar via CSS.
 * The pages themselves still load correctly when accessed directly.
 */
function archiviotor_hide_legacy_menu_items(): void {
	// Also hide slugs registered by key-registry-page.php and verification-page.php
	$slugs = array( 'archiviotor-keygen', 'archiviotor-offline-sign', 'archiviotor-threat-model', 'archiviotor-key-registry', 'archiviotor-verification-page' );
	echo '<style>';
	foreach ( $slugs as $slug ) {
		printf( '#adminmenu a[href="admin.php?page=%s"] { display:none!important; }', esc_attr( $slug ) );
	}
	echo '</style>';
}

// ---------------------------------------------------------------------------
// Admin asset enqueueing
// ---------------------------------------------------------------------------
add_action( 'admin_enqueue_scripts', 'archiviotor_admin_assets' );

function archiviotor_admin_assets( string $hook ): void {
	if ( false === strpos( $hook, 'archiviotor' ) ) {
		return;
	}

	archiviotor_enqueue_noble( 'admin' );

	wp_enqueue_script(
		'archiviotor-admin',
		ARCHIVIOTOR_URL . 'js/archiviotor-admin.js',
		array( 'archiviotor-noble-ed25519', 'jquery' ),
		ARCHIVIOTOR_VERSION,
		true
	);

	wp_localize_script( 'archiviotor-admin', 'ArchivioTOR', array(
		'ajaxurl'          => admin_url( 'admin-ajax.php' ),
		'nonce'            => wp_create_nonce( 'archiviotor_admin_nonce' ),
		'rest_url'         => rest_url( 'archiviotor/v1/' ),
		'rest_nonce'       => wp_create_nonce( 'wp_rest' ),
		'sodium_available' => function_exists( 'sodium_crypto_sign_verify_detached' ) ? '1' : '0',
	) );

	wp_enqueue_style(
		'archiviotor-admin',
		ARCHIVIOTOR_URL . 'js/archiviotor-admin.css',
		array(),
		ARCHIVIOTOR_VERSION
	);
}

add_action( 'admin_enqueue_scripts', 'archiviotor_enqueue_dashboard_script' );

function archiviotor_enqueue_dashboard_script( string $hook ): void {
	if ( false === strpos( $hook, 'archiviotor' ) ) {
		return;
	}
	if ( ! isset( $_GET['page'] ) || 'archiviotor' !== sanitize_key( wp_unslash( $_GET['page'] ) ) ) {
		return;
	}
	wp_add_inline_script(
		'archiviotor-admin',
		'ArchivioTOR_Dashboard = ' . wp_json_encode( array(
			'restMetaUrl' => esc_url_raw( rest_url( 'archiviotor/v1/meta/1' ) ),
		) ) . ';',
		'before'
	);
}

// ===========================================================================
// TAB HELPER — shared nav renderer
// ===========================================================================

/**
 * Render a standard nav-tab bar for a tabbed page.
 *
 * @param string $page_slug  The ?page= slug for this page.
 * @param array  $tabs       array of [ 'slug' => string, 'label' => string ]
 * @param string $active_tab Currently active tab slug.
 */
function archiviotor_render_tab_nav( string $page_slug, array $tabs, string $active_tab ): void {
	echo '<nav class="nav-tab-wrapper" style="margin-bottom:1.5rem">';
	foreach ( $tabs as $tab ) {
		$url    = admin_url( 'admin.php?page=' . rawurlencode( $page_slug ) . '&tab=' . rawurlencode( $tab['slug'] ) );
		$active = ( $tab['slug'] === $active_tab ) ? ' nav-tab-active' : '';
		printf(
			'<a href="%s" class="nav-tab%s">%s</a>',
			esc_url( $url ),
			esc_attr( $active ),
			esc_html( $tab['label'] )
		);
	}
	echo '</nav>';
}

// ===========================================================================
// PAGE: Keys  (Key Generator + Key Registry tabs)
// ===========================================================================

function archiviotor_page_keys(): void {
	$tabs = array(
		array( 'slug' => 'generator', 'label' => __( 'Key Generator', 'archiviotor' ) ),
		array( 'slug' => 'registry',  'label' => __( 'Key Registry',  'archiviotor' ) ),
	);
	$active = sanitize_key( $_GET['tab'] ?? 'generator' );
	if ( ! in_array( $active, array_column( $tabs, 'slug' ), true ) ) {
		$active = 'generator';
	}

	$nav = '<nav class="nav-tab-wrapper" style="margin-bottom:1.5rem">';
	foreach ( $tabs as $tab ) {
		$url  = admin_url( 'admin.php?page=archiviotor-keys&tab=' . rawurlencode( $tab['slug'] ) );
		$cls  = ( $tab['slug'] === $active ) ? ' nav-tab-active' : '';
		$nav .= sprintf( '<a href="%s" class="nav-tab%s">%s</a>', esc_url( $url ), esc_attr( $cls ), esc_html( $tab['label'] ) );
	}
	$nav .= '</nav>';

	if ( $active === 'generator' ) {
		ob_start();
		archiviotor_page_keygen();
		$html = ob_get_clean();
	} else {
		ob_start();
		archiviotor_key_registry_page();
		$html = ob_get_clean();
	}
	// Inject tab nav after the first <h1>
	$html = preg_replace( '/(<h1[^>]*>.*?<\/h1>)/s', '$1' . $nav, $html, 1 );
	echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
}

// ===========================================================================
// PAGE: Sign  (Sign Posts + Offline Signing tabs)
// ===========================================================================

function archiviotor_page_sign_tabbed(): void {
	$tabs = array(
		array( 'slug' => 'posts',   'label' => __( 'Sign Posts',      'archiviotor' ) ),
		array( 'slug' => 'offline', 'label' => __( 'Offline Signing',  'archiviotor' ) ),
	);
	$active = sanitize_key( $_GET['tab'] ?? 'posts' );
	if ( ! in_array( $active, array_column( $tabs, 'slug' ), true ) ) {
		$active = 'posts';
	}
	// Legacy slug archiviotor-sign always landed on Sign Posts; preserve that.
	if ( ( $_GET['page'] ?? '' ) === 'archiviotor-offline-sign' ) {
		$active = 'offline';
	}

	if ( $active === 'posts' ) {
		// The original function renders its own <div class="wrap"> so we just call it.
		// Inject the tab nav before it by buffering.
		ob_start();
		archiviotor_page_sign();
		$html = ob_get_clean();
		// Insert tab nav right after the opening <div class="wrap...">
		$nav = archiviotor_build_sign_tab_nav( $tabs, $active );
		$html = preg_replace( '/(<h1[^>]*>.*?<\/h1>)/s', '$1' . $nav, $html, 1 );
		echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
	} else {
		ob_start();
		archiviotor_page_offline_sign();
		$html = ob_get_clean();
		$nav  = archiviotor_build_sign_tab_nav( $tabs, $active );
		$html = preg_replace( '/(<h1[^>]*>.*?<\/h1>)/s', '$1' . $nav, $html, 1 );
		echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
	}
}

function archiviotor_build_sign_tab_nav( array $tabs, string $active ): string {
	$out = '<nav class="nav-tab-wrapper" style="margin-bottom:1.5rem">';
	foreach ( $tabs as $tab ) {
		$url    = admin_url( 'admin.php?page=archiviotor-sign&tab=' . rawurlencode( $tab['slug'] ) );
		$cls    = ( $tab['slug'] === $active ) ? ' nav-tab-active' : '';
		$out   .= sprintf( '<a href="%s" class="nav-tab%s">%s</a>', esc_url( $url ), esc_attr( $cls ), esc_html( $tab['label'] ) );
	}
	$out .= '</nav>';
	return $out;
}

// ===========================================================================
// PAGE: Settings  (Settings + Threat Model + Verification Page tabs)
// ===========================================================================

function archiviotor_page_settings_tabbed(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to access this page.', 'archiviotor' ) );
	}

	$tabs = array(
		array( 'slug' => 'settings',     'label' => __( 'Settings',          'archiviotor' ) ),
		array( 'slug' => 'threat',        'label' => __( 'Threat Model',      'archiviotor' ) ),
		array( 'slug' => 'verification',  'label' => __( 'Verification Page', 'archiviotor' ) ),
	);
	$active = sanitize_key( $_GET['tab'] ?? 'settings' );
	if ( ! in_array( $active, array_column( $tabs, 'slug' ), true ) ) {
		$active = 'settings';
	}
	// Legacy direct links to the old slugs redirect into the correct tab.
	$page = $_GET['page'] ?? '';
	if ( $page === 'archiviotor-threat-model' )       { $active = 'threat'; }
	if ( $page === 'archiviotor-verification-page' )  { $active = 'verification'; }

	if ( $active === 'settings' ) {
		// archiviotor_page_settings() renders its own wrap + h1; buffer and inject nav.
		ob_start();
		archiviotor_page_settings();
		$html = ob_get_clean();
		$nav  = archiviotor_build_settings_tab_nav( $tabs, $active );
		$html = preg_replace( '/(<h1[^>]*>.*?<\/h1>)/s', '$1' . $nav, $html, 1 );
		echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
	} elseif ( $active === 'threat' ) {
		ob_start();
		archiviotor_page_threat_model();
		$html = ob_get_clean();
		$nav  = archiviotor_build_settings_tab_nav( $tabs, $active );
		$html = preg_replace( '/(<h1[^>]*>.*?<\/h1>)/s', '$1' . $nav, $html, 1 );
		echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
	} else {
		ob_start();
		archiviotor_vp_page();
		$html = ob_get_clean();
		$nav  = archiviotor_build_settings_tab_nav( $tabs, $active );
		$html = preg_replace( '/(<h1[^>]*>.*?<\/h1>)/s', '$1' . $nav, $html, 1 );
		echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
	}
}

function archiviotor_build_settings_tab_nav( array $tabs, string $active ): string {
	$out = '<nav class="nav-tab-wrapper" style="margin-bottom:1.5rem">';
	foreach ( $tabs as $tab ) {
		$url  = admin_url( 'admin.php?page=archiviotor-settings&tab=' . rawurlencode( $tab['slug'] ) );
		$cls  = ( $tab['slug'] === $active ) ? ' nav-tab-active' : '';
		$out .= sprintf( '<a href="%s" class="nav-tab%s">%s</a>', esc_url( $url ), esc_attr( $cls ), esc_html( $tab['label'] ) );
	}
	$out .= '</nav>';
	return $out;
}

// ===========================================================================
// PAGE: Dashboard
// ===========================================================================

function archiviotor_page_dashboard(): void {
	$sodium          = function_exists( 'sodium_crypto_sign_verify_detached' );
	$manifest_url    = esc_url( rest_url( 'archiviotor/v1/manifest' ) );
	$manifest_on     = (bool) get_option( 'archiviotor_manifest_enabled', 0 );
	$threat_url      = admin_url( 'admin.php?page=archiviotor-settings&tab=threat' );
	$offline_url     = admin_url( 'admin.php?page=archiviotor-sign&tab=offline' );
	?>
	<div class="wrap at-wrap">
		<h1><?php esc_html_e( '&#x1F510; ArchivioTOR', 'archiviotor' ); ?></h1>
		<p class="at-lead">
			<?php esc_html_e( 'Privacy-first Ed25519 cryptographic signing for WordPress.', 'archiviotor' ); ?>
			<strong><?php esc_html_e( 'No private keys are ever stored on the server.', 'archiviotor' ); ?></strong>
			<?php esc_html_e( 'All signing happens in your browser.', 'archiviotor' ); ?>
		</p>

		<div class="at-cards">
			<div class="at-card">
				<h2><?php esc_html_e( '&#x1F511; Key Generator', 'archiviotor' ); ?></h2>
				<p><?php esc_html_e( 'Generate, import, export and verify Ed25519 key pairs directly inside the WordPress admin. Your private key never leaves your browser.', 'archiviotor' ); ?></p>
				<a href="<?php echo esc_url( admin_url( 'admin.php?page=archiviotor-keys&tab=generator' ) ); ?>" class="button button-primary">
					<?php esc_html_e( 'Open Key Generator', 'archiviotor' ); ?>
				</a>
			</div>
			<div class="at-card">
				<h2><?php esc_html_e( '&#x270D;&#xFE0F; Sign Posts', 'archiviotor' ); ?></h2>
				<p><?php esc_html_e( 'Sign published posts and pages with your Ed25519 key. Supports per-post ephemeral keys and bulk signing.', 'archiviotor' ); ?></p>
				<a href="<?php echo esc_url( admin_url( 'admin.php?page=archiviotor-sign' ) ); ?>" class="button button-primary">
					<?php esc_html_e( 'Sign Posts', 'archiviotor' ); ?>
				</a>
			</div>
			<div class="at-card">
				<h2><?php esc_html_e( '&#x270F;&#xFE0F; Offline Signing', 'archiviotor' ); ?></h2>
				<p><?php esc_html_e( 'Sign from an air-gapped machine using OpenSSL, then import the signature here. Recommended for high-risk workflows where the private key must not touch a network-connected browser.', 'archiviotor' ); ?></p>
				<a href="<?php echo esc_url( $offline_url ); ?>" class="button button-primary">
					<?php esc_html_e( 'Offline Signing', 'archiviotor' ); ?>
				</a>
			</div>
			<div class="at-card">
				<h2><?php esc_html_e( '&#x1F50D; Verify Posts', 'archiviotor' ); ?></h2>
				<p><?php esc_html_e( 'Verify signatures on signed posts — client-side in your browser or server-side via PHP Sodium. Works over Tor.', 'archiviotor' ); ?></p>
				<a href="<?php echo esc_url( admin_url( 'admin.php?page=archiviotor-verify' ) ); ?>" class="button button-primary">
					<?php esc_html_e( 'Verify Posts', 'archiviotor' ); ?>
				</a>
			</div>
			<div class="at-card">
				<h2><?php esc_html_e( '&#x1F3F7; Key Registry', 'archiviotor' ); ?></h2>
				<p><?php esc_html_e( 'Map public keys to human-readable labels and manage key revocation. Revoked keys are flagged in all badges and verification outputs.', 'archiviotor' ); ?></p>
				<a href="<?php echo esc_url( admin_url( 'admin.php?page=archiviotor-keys&tab=registry' ) ); ?>" class="button button-primary">
					<?php esc_html_e( 'Open Key Registry', 'archiviotor' ); ?>
				</a>
			</div>
			<div class="at-card">
				<h2><?php esc_html_e( '&#x1F6E1; Threat Model', 'archiviotor' ); ?></h2>
				<p><?php esc_html_e( 'Plain-language explanation of what this plugin protects against and what it does not — written for journalists and activists.', 'archiviotor' ); ?></p>
				<a href="<?php echo esc_url( $threat_url ); ?>" class="button button-primary">
					<?php esc_html_e( 'Read Threat Model', 'archiviotor' ); ?>
				</a>
			</div>
		</div>

		<h2><?php esc_html_e( 'System Status', 'archiviotor' ); ?></h2>
		<table class="widefat at-status-table" style="max-width:600px">
			<tr>
				<td><?php esc_html_e( 'noble-ed25519 library', 'archiviotor' ); ?></td>
				<td><?php echo archiviotor_noble_status_html(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td>
			</tr>
			<tr>
				<td><?php esc_html_e( 'PHP ext-sodium (server verify)', 'archiviotor' ); ?></td>
				<td>
					<?php if ( $sodium ) : ?>
						<span class="at-ok">&#x2714; <?php esc_html_e( 'Available', 'archiviotor' ); ?></span>
					<?php else : ?>
						<span class="at-warn">&#x2718; <?php esc_html_e( 'Not available — client-side only', 'archiviotor' ); ?></span>
					<?php endif; ?>
				</td>
			</tr>
			<tr>
				<td><?php esc_html_e( 'WebCrypto API', 'archiviotor' ); ?></td>
				<td><span id="at-webcrypto-status"><?php esc_html_e( 'Checking&hellip;', 'archiviotor' ); ?></span></td>
			</tr>
			<tr>
				<td><?php esc_html_e( 'noble-ed25519 (runtime)', 'archiviotor' ); ?></td>
				<td><span id="at-ed-status"><?php esc_html_e( 'Checking&hellip;', 'archiviotor' ); ?></span></td>
			</tr>
			<tr>
				<td><?php esc_html_e( 'REST API', 'archiviotor' ); ?></td>
				<td><span id="at-rest-status"><?php esc_html_e( 'Checking&hellip;', 'archiviotor' ); ?></span></td>
			</tr>
		</table>

		<h2 style="margin-top:2rem"><?php esc_html_e( '&#x1F4E6; Signed-Post Manifest', 'archiviotor' ); ?></h2>
		<?php if ( $manifest_on ) : ?>
		<p>
			<?php esc_html_e( 'The manifest is a machine-readable JSON file listing all signed posts with their pubkey, canonical hash, and staleness status. Use it for external archival, IPFS pinning, or independent verification.', 'archiviotor' ); ?>
		</p>
		<p>
			<a href="<?php echo esc_url( $manifest_url ); ?>" class="button" target="_blank" rel="noopener noreferrer">
				<?php esc_html_e( '&#x1F4E4; Download Manifest (JSON)', 'archiviotor' ); ?>
			</a>
			<code class="at-mono at-small" style="margin-left:.75rem"><?php echo esc_html( $manifest_url ); ?></code>
		</p>
		<?php else : ?>
		<p>
			<span class="at-warn">&#x26A0; <?php esc_html_e( 'Manifest endpoint is disabled (default). Enabling it publicly lists all signed post URLs, keys, and hashes — a surveillance gift to anyone monitoring your site. Enable it only if you have a specific archival need.', 'archiviotor' ); ?></span>
			<a href="<?php echo esc_url( admin_url( 'admin.php?page=archiviotor-settings' ) ); ?>" style="margin-left:.5rem">
				<?php esc_html_e( 'Enable in Settings', 'archiviotor' ); ?>
			</a>
		</p>
		<?php endif; ?>

	</div>
	<?php
}

// ===========================================================================
// PAGE: Key Generator  (unchanged from 1.1.0 — full content preserved)
// ===========================================================================

function archiviotor_page_keygen(): void {
	?>
	<div class="wrap at-wrap">
		<h1><?php esc_html_e( '&#x1F511; Key Generator', 'archiviotor' ); ?></h1>
		<p class="at-lead">
			<?php esc_html_e( 'Generate, import, export and verify Ed25519 key pairs.', 'archiviotor' ); ?>
			<strong><?php esc_html_e( 'Your private key is created in this browser and never transmitted anywhere.', 'archiviotor' ); ?></strong>
			<?php esc_html_e( 'Works fully offline and over Tor.', 'archiviotor' ); ?>
		</p>

		<div class="at-steps" id="at-steps">
			<div class="at-step" id="at-step-1"><span class="at-step-num">1</span><span><?php esc_html_e( 'Generate or import a key pair', 'archiviotor' ); ?></span></div>
			<div class="at-step" id="at-step-2"><span class="at-step-num">2</span><span><?php esc_html_e( 'Review &amp; export your keys', 'archiviotor' ); ?></span></div>
			<div class="at-step" id="at-step-3"><span class="at-step-num">3</span><span><?php esc_html_e( 'Use on Sign Posts page', 'archiviotor' ); ?></span></div>
		</div>

		<div id="kg-status" class="at-kg-status at-kg-info">
			<?php esc_html_e( 'Ready — generate a new key pair or import an existing one.', 'archiviotor' ); ?>
		</div>

		<div class="at-panel">
			<h2><?php esc_html_e( '&#x26A1; Generate &amp; Import', 'archiviotor' ); ?></h2>
			<div class="at-key-actions">
				<button id="kg-generate" class="button button-primary at-btn-generate"><?php esc_html_e( '&#x26A1; Generate New Key Pair', 'archiviotor' ); ?></button>
				<button id="kg-import-json" class="button"><?php esc_html_e( '&#x1F4C2; Import Key File (.json)', 'archiviotor' ); ?></button>
				<button id="kg-import-hex" class="button"><?php esc_html_e( '&#x1F4CB; Import Raw Hex Key', 'archiviotor' ); ?></button>
				<button id="kg-load-storage" class="button"><?php esc_html_e( '&#x1F504; Load from Browser Storage', 'archiviotor' ); ?></button>
			</div>
			<p class="at-help-text">
				<?php printf(
					/* translators: 1: code, 2: library name */
					esc_html__( 'Keys are generated using %1$s and %2$s (Cure53 audited, MIT licensed).', 'archiviotor' ),
					'<code>crypto.getRandomValues()</code>',
					'<strong>@noble/ed25519</strong>'
				); ?>
			</p>
			<div id="kg-hex-panel" class="at-sub-panel" style="display:none">
				<label class="at-field-label"><?php esc_html_e( 'Private Key — 64 hex characters', 'archiviotor' ); ?></label>
				<div class="at-field-row">
					<input type="text" id="kg-hex-input" class="at-mono-input"
						placeholder="<?php esc_attr_e( 'Paste 64-character hex private key\xe2\x80\xa6', 'archiviotor' ); ?>"
						maxlength="64" spellcheck="false" autocomplete="off">
					<button id="kg-do-import-hex" class="button button-primary"><?php esc_html_e( 'Derive &amp; Load', 'archiviotor' ); ?></button>
					<button id="kg-cancel-hex" class="button"><?php esc_html_e( 'Cancel', 'archiviotor' ); ?></button>
				</div>
			</div>
		</div>

		<div class="at-panel at-keydisplay-panel" id="kg-key-panel" style="display:none">
			<h2><?php esc_html_e( '&#x1F5DD; Your Key Pair', 'archiviotor' ); ?></h2>
			<div class="at-field-group">
				<div class="at-field-header">
					<label class="at-field-label">
						<span class="at-danger-dot">&#x26A0;</span>
						<?php esc_html_e( 'Private Key', 'archiviotor' ); ?>
						<span class="at-field-sub"><?php esc_html_e( 'Secret — never share this', 'archiviotor' ); ?></span>
					</label>
					<div class="at-field-actions">
						<button id="kg-toggle-priv" class="button at-btn-toggle"><?php esc_html_e( '&#x1F441; Show', 'archiviotor' ); ?></button>
						<button id="kg-copy-priv" class="button at-copy-btn" data-target="kg-priv-display"><?php esc_html_e( 'Copy', 'archiviotor' ); ?></button>
					</div>
				</div>
				<div id="kg-priv-display" class="at-hex-field at-hex-private" data-real="">
					<?php echo esc_html( str_repeat( "\xe2\x96\x88", 64 ) ); ?>
				</div>
			</div>
			<div class="at-field-group">
				<div class="at-field-header">
					<label class="at-field-label">
						&#x2705; <?php esc_html_e( 'Public Key', 'archiviotor' ); ?>
						<span class="at-field-sub"><?php esc_html_e( 'Safe to share — this is what readers use to verify', 'archiviotor' ); ?></span>
					</label>
					<div class="at-field-actions">
						<button id="kg-copy-pub" class="button at-copy-btn" data-target="kg-pub-display"><?php esc_html_e( 'Copy', 'archiviotor' ); ?></button>
					</div>
				</div>
				<div id="kg-pub-display" class="at-hex-field at-hex-public"></div>
			</div>
			<div class="at-field-group">
				<div class="at-field-header">
					<label class="at-field-label">
						&#x1F50E; <?php esc_html_e( 'Fingerprint', 'archiviotor' ); ?>
						<span class="at-field-sub"><?php esc_html_e( 'SHA-256 of public key, first 40 chars — use this for public identification', 'archiviotor' ); ?></span>
					</label>
					<div class="at-field-actions">
						<button id="kg-copy-fp" class="button at-copy-btn" data-target="kg-fp-display"><?php esc_html_e( 'Copy', 'archiviotor' ); ?></button>
					</div>
				</div>
				<div id="kg-fp-display" class="at-hex-field at-hex-fp"></div>
			</div>
			<div class="at-key-actions" style="margin-top:1.25rem;padding-top:1rem;border-top:1px solid #dcdcde">
				<button id="kg-save-storage" class="button button-primary"><?php esc_html_e( '&#x1F4BE; Save to Browser Storage', 'archiviotor' ); ?></button>
				<button id="kg-export-json" class="button"><?php esc_html_e( '&#x1F4E4; Export Key File (.json)', 'archiviotor' ); ?></button>
				<button id="kg-wipe" class="button at-danger"><?php esc_html_e( '&#x1F5D1; Wipe from Memory', 'archiviotor' ); ?></button>
			</div>
			<p class="at-help-text" style="margin-top:.75rem">
				<strong><?php esc_html_e( 'Browser Storage', 'archiviotor' ); ?></strong>
				<?php printf( esc_html__( 'keeps your key in %s so the Sign Posts page loads it automatically.', 'archiviotor' ), '<code>localStorage</code>' ); ?>
				<strong><?php esc_html_e( 'Export', 'archiviotor' ); ?></strong>
				<?php esc_html_e( 'saves a .json backup file — store it somewhere safe (password manager, encrypted drive).', 'archiviotor' ); ?>
			</p>
		</div>

		<div class="at-panel">
			<h2><?php esc_html_e( '&#x1F50D; Standalone Signature Verifier', 'archiviotor' ); ?></h2>
			<p class="at-help-text"><?php esc_html_e( 'Verify any Ed25519 signature entirely in your browser — no server contact, no network. Paste in the three values and click Verify.', 'archiviotor' ); ?></p>
			<div class="at-verify-grid">
				<div class="at-field-group">
					<label class="at-field-label"><?php esc_html_e( 'Message (plain text)', 'archiviotor' ); ?></label>
					<textarea id="kg-v-message" class="at-mono-ta" rows="5"
						placeholder="archiviotor-v1&#10;42&#10;My Post Title&#10;my-post-slug&#10;Post content here&#x2026;&#10;2024-01-01 00:00:00"></textarea>
				</div>
				<div class="at-field-group">
					<label class="at-field-label"><?php esc_html_e( 'Public Key', 'archiviotor' ); ?> <span class="at-field-sub">(64 hex chars)</span></label>
					<textarea id="kg-v-pubkey" class="at-mono-ta" rows="3" placeholder="abcdef01&hellip;"></textarea>
				</div>
				<div class="at-field-group">
					<label class="at-field-label"><?php esc_html_e( 'Signature', 'archiviotor' ); ?> <span class="at-field-sub">(128 hex chars)</span></label>
					<textarea id="kg-v-signature" class="at-mono-ta" rows="3" placeholder="abcdef01&hellip;"></textarea>
				</div>
			</div>
			<div class="at-key-actions">
				<button id="kg-do-verify" class="button button-primary"><?php esc_html_e( '&#x1F50D; Verify Signature', 'archiviotor' ); ?></button>
				<button id="kg-fill-test" class="button"><?php esc_html_e( '&#x1F9EA; Fill with Test Data', 'archiviotor' ); ?></button>
			</div>
			<div id="kg-verify-result" class="at-verify-result" style="display:none"></div>
		</div>

		<div class="at-warning-box">
			<strong><?php esc_html_e( '&#x1F512; Privacy &amp; Security', 'archiviotor' ); ?></strong><br>
			<?php esc_html_e( 'Your private key exists only in this browser\'s JavaScript memory — it is never sent to the server.', 'archiviotor' ); ?><br>
			<?php printf( esc_html__( 'Saving to Browser Storage (%s) keeps the key on this device, this browser only.', 'archiviotor' ), '<code>localStorage</code>' ); ?><br>
			<?php esc_html_e( 'Clicking Wipe from Memory zeros out and removes all key material from the page immediately.', 'archiviotor' ); ?><br>
			<?php printf(
				esc_html__( 'For air-gap security: download the standalone %s tool from the plugin\'s keygen/ folder, open it offline in Tor Browser, generate your keys, export the file, then import it here.', 'archiviotor' ),
				'<code>keygen.html</code>'
			); ?>
		</div>
	</div>
	<?php
}

// ===========================================================================
// PAGE: Sign Posts
// ===========================================================================

function archiviotor_page_sign(): void {
	$post_types = archiviotor_get_configured_post_types();
	$paged      = max( 1, absint( $_GET['paged'] ?? 1 ) );

	$query = new WP_Query( array(
		'post_type'      => $post_types,
		'post_status'    => 'publish',
		'posts_per_page' => 30,
		'paged'          => $paged,
		'orderby'        => 'date',
		'order'          => 'DESC',
	) );

	$posts = $query->posts;
	?>
	<div class="wrap at-wrap">
		<h1><?php esc_html_e( '&#x270D;&#xFE0F; Sign Posts', 'archiviotor' ); ?></h1>
		<p>
			<?php esc_html_e( 'Select posts to sign with your Ed25519 key.', 'archiviotor' ); ?>
			<?php esc_html_e( 'Your private key is generated or loaded in this browser and never sent to the server.', 'archiviotor' ); ?>
		</p>

		<!-- Active Key panel -->
		<div class="at-panel at-key-strip" id="at-key-panel">
			<h2><?php esc_html_e( '&#x1F511; Active Key', 'archiviotor' ); ?></h2>
			<div class="at-key-actions">
				<button id="at-gen-persistent" class="button button-primary"><?php esc_html_e( '&#x26A1; Generate New Key', 'archiviotor' ); ?></button>
				<button id="at-load-key" class="button"><?php esc_html_e( '&#x1F504; Load from Storage', 'archiviotor' ); ?></button>
				<button id="at-import-key" class="button"><?php esc_html_e( '&#x1F4C2; Import Key File', 'archiviotor' ); ?></button>
				<button id="at-export-key" class="button" disabled><?php esc_html_e( '&#x1F4E4; Export Key File', 'archiviotor' ); ?></button>
				<button id="at-clear-key" class="button at-danger" disabled><?php esc_html_e( '&#x1F5D1; Clear Key', 'archiviotor' ); ?></button>
				<a href="<?php echo esc_url( admin_url( 'admin.php?page=archiviotor-keys&tab=generator' ) ); ?>" class="button at-keygen-link">
					<?php esc_html_e( '&#x1F511; Full Key Generator &rarr;', 'archiviotor' ); ?>
				</a>
			</div>
			<div id="at-key-status" class="at-key-status"></div>
			<div id="at-key-display" style="display:none" class="at-key-summary">
				<div>
					<span class="at-label-sm"><?php esc_html_e( 'Public Key:', 'archiviotor' ); ?></span>
					<code id="at-pubkey-display" class="at-mono at-small"></code>
				</div>
				<div>
					<span class="at-label-sm"><?php esc_html_e( 'Fingerprint:', 'archiviotor' ); ?></span>
					<code id="at-fingerprint-display" class="at-mono at-small"></code>
				</div>
			</div>
		</div>

		<div class="at-panel">
			<h2><?php esc_html_e( '&#x1F4C4; Posts &amp; Pages', 'archiviotor' ); ?>
				<span class="at-post-type-hint" style="font-size:.8em;font-weight:400;color:#666;">
					(<?php echo esc_html( implode( ', ', $post_types ) ); ?>)
					&mdash;
					<a href="<?php echo esc_url( admin_url( 'admin.php?page=archiviotor-settings' ) ); ?>">
						<?php esc_html_e( 'change', 'archiviotor' ); ?>
					</a>
				</span>
			</h2>

			<?php if ( empty( $posts ) ) : ?>
				<p><?php esc_html_e( 'No published posts or pages found.', 'archiviotor' ); ?></p>
			<?php else : ?>

			<div class="at-sign-select-bar">
				<label class="at-check-all-label">
					<input type="checkbox" id="at-check-all">
					<?php esc_html_e( 'Select all', 'archiviotor' ); ?>
				</label>
				<label class="at-eph-label">
					<input type="checkbox" id="at-ephemeral-bulk">
					<?php esc_html_e( 'Ephemeral keys', 'archiviotor' ); ?>
				</label>
				<button id="at-sign-selected" class="button button-primary" disabled>
					<?php esc_html_e( 'Sign Selected', 'archiviotor' ); ?>
				</button>
				<span id="at-bulk-status"></span>
			</div>

			<div class="at-sign-list">
			<?php foreach ( $posts as $post ) :
				$sig       = get_post_meta( $post->ID, '_archiviotor_signature', true );
				$pub       = get_post_meta( $post->ID, '_archiviotor_pubkey', true );
				$eph       = get_post_meta( $post->ID, '_archiviotor_ephemeral', true );
				$signed    = $sig && $pub;
				$stale     = $signed ? archiviotor_is_signature_stale( $post->ID ) : null;
				$key_label = $pub ? archiviotor_get_key_label( $pub, (bool) $eph ) : null;
				$msg       = archiviotor_canonical_message( $post->ID );
				$pub_short = $pub ? ( substr( $pub, 0, 12 ) . "\xe2\x80\xa6" . substr( $pub, -8 ) ) : '';
			?>
			<div class="at-sign-card <?php echo $signed ? 'is-signed' : ''; ?> <?php echo ( true === $stale ) ? 'is-stale' : ''; ?>"
			     data-post-id="<?php echo esc_attr( $post->ID ); ?>"
			     data-message="<?php echo esc_attr( $msg ); ?>">

				<div class="at-sc-left">
					<input type="checkbox" class="at-post-check at-sc-check"
					       value="<?php echo esc_attr( $post->ID ); ?>">
				</div>

				<div class="at-sc-body">
					<div class="at-sc-header">
						<span class="at-sc-title"><strong><?php echo esc_html( $post->post_title ); ?></strong></span>
						<div class="at-sc-badges">
							<span class="at-sc-type-badge"><?php echo esc_html( $post->post_type ); ?></span>
							<span class="at-sc-date"><?php echo esc_html( get_the_date( 'M j, Y', $post->ID ) ); ?></span>
							<a href="<?php echo esc_url( get_permalink( $post->ID ) ); ?>" target="_blank" rel="noopener noreferrer" class="at-sc-view">
								<?php esc_html_e( '&#x2197; View', 'archiviotor' ); ?>
							</a>
						</div>
					</div>

					<div class="at-sc-sig-row">
						<?php if ( $signed ) : ?>
							<span class="at-ok at-sc-sig-status">&#x2714; <?php esc_html_e( 'Signed', 'archiviotor' ); ?></span>
							<?php if ( $eph ) : ?>
								<span class="at-eph-tag"><?php esc_html_e( 'ephemeral', 'archiviotor' ); ?></span>
							<?php endif; ?>
							<code class="at-sc-pubkey" title="<?php echo esc_attr( $pub ); ?>"><?php echo esc_html( $pub_short ); ?></code>
							<?php if ( $key_label ) : ?>
								<span class="at-key-label-tag"><?php echo esc_html( $key_label ); ?></span>
							<?php endif; ?>
							<?php if ( true === $stale ) : ?>
								<span class="at-stale-badge" title="<?php esc_attr_e( 'Post content has changed since this signature was saved. Re-sign to update.', 'archiviotor' ); ?>">
									&#x26A0; <?php esc_html_e( 'Stale — content changed', 'archiviotor' ); ?>
								</span>
							<?php elseif ( null === $stale && $signed ) : ?>
								<span class="at-stale-unknown" title="<?php esc_attr_e( 'Signed before v1.2.0 — stale status unknown. Re-sign to begin tracking.', 'archiviotor' ); ?>">
									&#x2753; <?php esc_html_e( 'Stale status unknown (pre-1.2.0)', 'archiviotor' ); ?>
								</span>
							<?php endif; ?>
						<?php else : ?>
							<span class="at-none at-sc-sig-status">&mdash; <?php esc_html_e( 'Unsigned', 'archiviotor' ); ?></span>
						<?php endif; ?>
					</div>

					<div class="at-sc-actions">
						<button class="button at-sign-one"
						        data-post-id="<?php echo esc_attr( $post->ID ); ?>"
						        data-message="<?php echo esc_attr( $msg ); ?>">
							<?php esc_html_e( 'Sign', 'archiviotor' ); ?>
						</button>
						<?php if ( $signed ) : ?>
						<button class="button at-sign-eph"
						        data-post-id="<?php echo esc_attr( $post->ID ); ?>"
						        data-message="<?php echo esc_attr( $msg ); ?>">
							<?php esc_html_e( 'Ephemeral', 'archiviotor' ); ?>
						</button>
						<button class="button at-clear-one"
						        data-post-id="<?php echo esc_attr( $post->ID ); ?>">
							<?php esc_html_e( 'Clear', 'archiviotor' ); ?>
						</button>
						<?php endif; ?>
					</div>

					<?php if ( ! empty( $sig_log ) ) : ?>
					<details class="at-sig-log">
						<summary class="at-sig-log-toggle">
							<?php
							echo esc_html( sprintf(
								/* translators: %d: number of log entries */
								_n( 'Signature history (%d entry)', 'Signature history (%d entries)', count( $sig_log ), 'archiviotor' ),
								count( $sig_log )
							) );
							?>
						</summary>
						<table class="at-sig-log-table">
							<thead><tr>
								<th><?php esc_html_e( 'Date', 'archiviotor' ); ?></th>
								<th><?php esc_html_e( 'Key', 'archiviotor' ); ?></th>
								<th><?php esc_html_e( 'Sig prefix', 'archiviotor' ); ?></th>
								<th><?php esc_html_e( 'Type', 'archiviotor' ); ?></th>
							</tr></thead>
							<tbody>
							<?php foreach ( $sig_log as $entry ) :
								$entry_label = archiviotor_get_key_label( $entry['pubkey'] ?? '', (bool) ( $entry['ephemeral'] ?? false ) );
							?>
							<tr>
								<td><?php echo esc_html( isset( $entry['signed_at'] ) ? wp_date( 'Y-m-d H:i', $entry['signed_at'] ) : '—' ); ?></td>
								<td>
									<code class="at-mono at-small" title="<?php echo esc_attr( $entry['pubkey'] ?? '' ); ?>">
										<?php echo esc_html( substr( $entry['pubkey'] ?? '', 0, 8 ) . "\xe2\x80\xa6" ); ?>
									</code>
									<?php if ( $entry_label ) : ?>
										<span class="at-key-label-tag"><?php echo esc_html( $entry_label ); ?></span>
									<?php endif; ?>
								</td>
								<td><code class="at-mono at-small"><?php echo esc_html( ( $entry['signature_prefix'] ?? '' ) . "\xe2\x80\xa6" ); ?></code></td>
								<td><?php echo $entry['ephemeral'] ? esc_html__( 'Ephemeral', 'archiviotor' ) : esc_html__( 'Persistent', 'archiviotor' ); ?></td>
							</tr>
							<?php endforeach; ?>
							</tbody>
						</table>
					</details>
					<?php endif; ?>
				</div>

			</div>
			<?php endforeach; ?>
			</div>

			<?php
			// Pagination.
			$pagination = paginate_links( array(
				'base'      => add_query_arg( 'paged', '%#%' ),
				'format'    => '',
				'prev_text' => '&laquo;',
				'next_text' => '&raquo;',
				'total'     => $query->max_num_pages,
				'current'   => $paged,
			) );
			if ( $pagination ) :
			?>
			<div class="at-pagination" style="margin-top:1.5rem"><?php echo $pagination; // phpcs:ignore ?></div>
			<?php endif; ?>

			<?php endif; ?>
		</div>
	</div>
	<?php
}

// ===========================================================================
// PAGE: Verify Posts
// ===========================================================================

function archiviotor_page_verify(): void {
	$post_types = archiviotor_get_configured_post_types();
	$sodium     = function_exists( 'sodium_crypto_sign_verify_detached' );
	$paged      = max( 1, absint( $_GET['paged'] ?? 1 ) );

	$query = new WP_Query( array(
		'post_type'      => $post_types,
		'post_status'    => 'publish',
		'posts_per_page' => 30,
		'paged'          => $paged,
		'orderby'        => 'date',
		'order'          => 'DESC',
		'meta_query'     => array( array(
			'key'     => '_archiviotor_signature',
			'compare' => 'EXISTS',
		) ),
	) );

	$posts = $query->posts;
	?>
	<div class="wrap at-wrap">
		<h1><?php esc_html_e( '&#x1F50D; Verify Posts', 'archiviotor' ); ?></h1>
		<p>
			<?php esc_html_e( 'Verify Ed25519 signatures on signed posts.', 'archiviotor' ); ?>
			<?php esc_html_e( 'Client-side verification requires no server involvement — fully Tor-compatible.', 'archiviotor' ); ?>
		</p>

		<?php if ( empty( $posts ) ) : ?>
			<div class="notice notice-warning">
				<p>
					<?php esc_html_e( 'No signed posts found.', 'archiviotor' ); ?>
					<a href="<?php echo esc_url( admin_url( 'admin.php?page=archiviotor-sign' ) ); ?>">
						<?php esc_html_e( 'Sign some posts first.', 'archiviotor' ); ?>
					</a>
				</p>
			</div>
		<?php else : ?>

		<div class="at-verify-list">
		<?php foreach ( $posts as $post ) :
			$sig       = get_post_meta( $post->ID, '_archiviotor_signature', true );
			$pub       = get_post_meta( $post->ID, '_archiviotor_pubkey', true );
			$eph       = get_post_meta( $post->ID, '_archiviotor_ephemeral', true );
			$stale     = archiviotor_is_signature_stale( $post->ID );
			$key_label = $pub ? archiviotor_get_key_label( $pub, (bool) $eph ) : null;
			$pub_short = substr( $pub, 0, 12 ) . "\xe2\x80\xa6" . substr( $pub, -8 );
		?>
		<div class="at-verify-card <?php echo ( true === $stale ) ? 'is-stale' : ''; ?>">

			<div class="at-vc-header">
				<div class="at-vc-title">
					<strong><?php echo esc_html( $post->post_title ); ?></strong>
					<span class="at-vc-type"><?php echo esc_html( $post->post_type ); ?></span>
					<?php if ( $eph ) : ?>
						<span class="at-vc-eph"><?php esc_html_e( 'ephemeral key', 'archiviotor' ); ?></span>
					<?php endif; ?>
					<?php if ( true === $stale ) : ?>
						<span class="at-stale-badge">&#x26A0; <?php esc_html_e( 'Stale — content changed since signing', 'archiviotor' ); ?></span>
					<?php endif; ?>
				</div>
				<a href="<?php echo esc_url( get_permalink( $post->ID ) ); ?>" target="_blank" rel="noopener noreferrer" class="at-vc-view-link">
					<?php esc_html_e( '&#x2197; View post', 'archiviotor' ); ?>
				</a>
			</div>

			<div class="at-vc-key-row">
				<span class="at-vc-key-label"><?php esc_html_e( 'Public key', 'archiviotor' ); ?></span>
				<div class="at-vc-key-wrap">
					<code class="at-vc-key-short" title="<?php echo esc_attr( $pub ); ?>"><?php echo esc_html( $pub_short ); ?></code>
					<?php if ( $key_label ) : ?>
						<span class="at-key-label-tag"><?php echo esc_html( $key_label ); ?></span>
					<?php endif; ?>
					<button class="at-vc-copy-key button button-small"
					        data-key="<?php echo esc_attr( $pub ); ?>"
					        title="<?php esc_attr_e( 'Copy full public key', 'archiviotor' ); ?>">
						<?php esc_html_e( 'Copy', 'archiviotor' ); ?>
					</button>
				</div>
			</div>

			<div class="at-vc-actions">
				<button class="button button-primary at-client-verify"
				        data-post-id="<?php echo esc_attr( $post->ID ); ?>"
				        data-message="<?php echo esc_attr( $msg ); ?>"
				        data-pubkey="<?php echo esc_attr( $pub ); ?>"
				        data-signature="<?php echo esc_attr( $sig ); ?>">
					<?php esc_html_e( '&#x1F50D; Verify (Client)', 'archiviotor' ); ?>
				</button>

				<?php if ( $sodium && get_option( 'archiviotor_server_verify', 1 ) ) : ?>
				<button class="button at-server-verify"
				        data-post-id="<?php echo esc_attr( $post->ID ); ?>">
					<?php esc_html_e( '&#x1F5A5; Verify (Server)', 'archiviotor' ); ?>
				</button>
				<?php endif; ?>

				<span class="at-verify-result"></span>
				<span class="at-verify-result-server"></span>
			</div>

		</div>
		<?php endforeach; ?>
		</div>

		<?php
		$pagination = paginate_links( array(
			'base'      => add_query_arg( 'paged', '%#%' ),
			'format'    => '',
			'prev_text' => '&laquo;',
			'next_text' => '&raquo;',
			'total'     => $query->max_num_pages,
			'current'   => $paged,
		) );
		if ( $pagination ) :
		?>
		<div class="at-pagination" style="margin-top:1.5rem"><?php echo $pagination; // phpcs:ignore ?></div>
		<?php endif; ?>

		<?php endif; ?>
	</div>
	<?php
}

// ===========================================================================
// PAGE: Settings
// ===========================================================================

function archiviotor_page_settings(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to access this page.', 'archiviotor' ) );
	}

	if ( isset( $_POST['archiviotor_save_settings'] ) ) {
		check_admin_referer( 'archiviotor_settings' );

		update_option( 'archiviotor_show_badge',         isset( $_POST['show_badge'] )          ? 1 : 0 );
		update_option( 'archiviotor_server_verify',      isset( $_POST['server_verify'] )       ? 1 : 0 );
		update_option( 'archiviotor_strict_containment', isset( $_POST['strict_containment'] )  ? 1 : 0 );
		update_option( 'archiviotor_onion_mode',         isset( $_POST['onion_mode'] )          ? 1 : 0 );
		update_option( 'archiviotor_wp_privacy',         isset( $_POST['wp_privacy'] )          ? 1 : 0 );
		update_option( 'archiviotor_auto_media_hash',    isset( $_POST['auto_media_hash'] )     ? 1 : 0 );
		update_option( 'archiviotor_manifest_enabled',   isset( $_POST['manifest_enabled'] )    ? 1 : 0 );
		update_option( 'archiviotor_noble_cdn_enabled',  isset( $_POST['noble_cdn_enabled'] )   ? 1 : 0 );

		// Hash algorithm — validated against the allowed list.
		if ( ! empty( $_POST['hash_algorithm'] ) ) {
			Archiviotor_Hash_Helper::set_active_algorithm( sanitize_key( $_POST['hash_algorithm'] ) );
		}

		// HMAC mode — only enable when the key constant is actually defined.
		$want_hmac = isset( $_POST['hmac_mode'] );
		if ( $want_hmac && ! Archiviotor_Hash_Helper::is_hmac_key_defined() ) {
			echo '<div class="notice notice-error is-dismissible"><p>'
				. sprintf(
					/* translators: %s: constant name */
					esc_html__( 'HMAC Integrity Mode was not enabled because %s is not defined in wp-config.php.', 'archiviotor' ),
					'<code>' . esc_html( Archiviotor_Hash_Helper::HMAC_KEY_CONSTANT ) . '</code>'
				)
				. '</p></div>';
			$want_hmac = false;
		}
		Archiviotor_Hash_Helper::set_hmac_mode( $want_hmac );

		// Post types: sanitise comma-separated list of valid registered CPTs.
		$all_types   = get_post_types( array( 'public' => true ) );
		$chosen      = array_filter(
			array_map( 'sanitize_key', (array) ( $_POST['post_types'] ?? array() ) ),
			function( $t ) use ( $all_types ) { return isset( $all_types[ $t ] ); }
		);
		update_option( 'archiviotor_post_types', implode( ',', $chosen ) );

		echo '<div class="notice notice-success is-dismissible"><p>'
			. esc_html__( 'Settings saved.', 'archiviotor' )
			. '</p></div>';
	}

	$show_badge         = get_option( 'archiviotor_show_badge', 1 );
	$server_verify      = get_option( 'archiviotor_server_verify', 1 );
	$strict_containment = get_option( 'archiviotor_strict_containment', 0 );
	$onion_mode         = get_option( 'archiviotor_onion_mode', 0 );
	$wp_privacy         = get_option( 'archiviotor_wp_privacy', 0 );
	$auto_media_hash    = get_option( 'archiviotor_auto_media_hash', 0 );
	$manifest_enabled   = get_option( 'archiviotor_manifest_enabled', 0 );
	$noble_cdn_enabled  = get_option( 'archiviotor_noble_cdn_enabled', 0 );
	$saved_types        = archiviotor_get_configured_post_types();
	$all_types          = get_post_types( array( 'public' => true ), 'objects' );
	$active_algorithm   = Archiviotor_Hash_Helper::get_active_algorithm();
	$hmac_status        = Archiviotor_Hash_Helper::hmac_status();
	?>
	<div class="wrap at-wrap">
		<h1><?php esc_html_e( '&#x2699;&#xFE0F; ArchivioTOR Settings', 'archiviotor' ); ?></h1>
		<form method="post">
			<?php wp_nonce_field( 'archiviotor_settings' ); ?>
			<table class="form-table">
				<tr>
					<th scope="row"><?php esc_html_e( 'Show signature badge on posts', 'archiviotor' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="show_badge" <?php checked( $show_badge, 1 ); ?>>
							<?php esc_html_e( 'Append a verification badge to signed posts on the front end', 'archiviotor' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Enable server-side verification', 'archiviotor' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="server_verify" <?php checked( $server_verify, 1 ); ?>>
							<?php esc_html_e( 'Enable PHP Sodium verification endpoint (requires ext-sodium)', 'archiviotor' ); ?>
						</label>
						<?php if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) : ?>
						<br><em class="at-warn">&#x26A0; <?php esc_html_e( 'PHP ext-sodium is not available on this server.', 'archiviotor' ); ?></em>
						<?php endif; ?>
						<p class="description"><?php esc_html_e( 'When disabled, the /archiviotor/v1/verify REST endpoint and the admin server-verify AJAX action return a 403. Client-side verification is unaffected.', 'archiviotor' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Strict Containment Mode', 'archiviotor' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="strict_containment" <?php checked( $strict_containment, 1 ); ?>>
							<?php esc_html_e( 'Enable Strict Containment Mode', 'archiviotor' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Strict Containment Mode reduces metadata exposure and eliminates external dependencies introduced by this plugin. It enforces deterministic, server-rendered output and removes outbound links from verification and shortcode views. This mode affects plugin behavior only and does not provide anonymity, network security, or WordPress hardening.', 'archiviotor' ); ?>
						</p>
						<?php if ( $strict_containment ) : ?>
						<p class="description" style="color:#1a7a1a;font-weight:bold;">
							&#x2714; <?php esc_html_e( 'Active — badges are server-rendered; JS verification, outbound links, and CDN fallbacks are disabled on the front end.', 'archiviotor' ); ?>
						</p>
						<?php endif; ?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Onion Mode', 'archiviotor' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="onion_mode" <?php checked( $onion_mode, 1 ); ?>>
							<?php esc_html_e( 'Enable Onion Mode (Tor hidden service deployment)', 'archiviotor' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Enable when this site is deployed as a Tor hidden service (.onion address). On a Tor onion service every client request arrives at PHP from 127.0.0.1 via the local Tor daemon, so the rate limiter cannot distinguish visitors by IP — all clients share one bucket, which means a single reader can saturate the limit and deny the endpoint for everyone else.', 'archiviotor' ); ?>
						</p>
						<p class="description">
							<?php esc_html_e( 'With Onion Mode enabled, the rate limiter switches to per-session token bucketing: logged-in users are identified by their WordPress session token; anonymous visitors receive a short-lived random cookie (SameSite=Strict, HttpOnly, Secure, session-scoped) that carries no identity and expires when the browser closes. X-Forwarded-For headers are ignored entirely in this mode — Tor does not set them and trusting them would allow IP spoofing.', 'archiviotor' ); ?>
						</p>
						<p class="description">
							<?php esc_html_e( 'Onion Mode also activates automatically (without this checkbox) whenever REMOTE_ADDR resolves to a loopback address and no usable forwarded IP is present, so misconfigured clearweb sites behind a local proxy are also protected.', 'archiviotor' ); ?>
						</p>
						<?php if ( $onion_mode ) : ?>
						<p class="description" style="color:#1a7a1a;font-weight:bold;">
							&#x2714; <?php esc_html_e( 'Active — rate limiting uses per-session token bucketing; X-Forwarded-For is ignored.', 'archiviotor' ); ?>
						</p>
						<?php endif; ?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'WordPress identity signal suppression', 'archiviotor' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="wp_privacy" <?php checked( $wp_privacy, 1 ); ?>>
							<?php esc_html_e( 'Suppress WordPress version fingerprints and pingback endpoint', 'archiviotor' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'WordPress emits several signals that identify the server as a WordPress installation and reveal the software version, even when content is protected by Tor or encryption. When enabled, this setting activates three suppressions:', 'archiviotor' ); ?>
						</p>
						<ul style="list-style:disc;margin-left:1.5rem;margin-top:.4rem">
							<li>
								<strong><?php esc_html_e( 'Generator meta tag', 'archiviotor' ); ?></strong> —
								<?php esc_html_e( 'removes the <meta name="generator" content="WordPress X.Y"> tag from every page <head>. This tag advertises the WordPress major version to any client or scraper.', 'archiviotor' ); ?>
							</li>
							<li>
								<strong><?php esc_html_e( '?ver= version strings', 'archiviotor' ); ?></strong> —
								<?php esc_html_e( 'strips the ?ver=X.Y.Z query parameter appended by WordPress to every enqueued script and stylesheet URL. These version suffixes leak the WP core version on core assets and plugin/theme versions on other assets. Removal is site-wide and covers all themes and plugins, not only ArchivioTOR.', 'archiviotor' ); ?>
							</li>
							<li>
								<strong><?php esc_html_e( 'xmlrpc.php pingback', 'archiviotor' ); ?></strong> —
								<?php esc_html_e( 'removes the X-Pingback response header and disables the pingback.ping XML-RPC method. The header advertises xmlrpc.php on every front-end response; the method has a long history of abuse for DDoS amplification. Disabling it does not affect other XML-RPC methods.', 'archiviotor' ); ?>
							</li>
							<li>
								<strong><?php esc_html_e( 'Author enumeration (/?author=N)', 'archiviotor' ); ?></strong> —
								<?php esc_html_e( 'blocks the redirect from /?author=1 to /author/username/ that allows any visitor to enumerate every registered account name in sequence. Author archive pages themselves remain accessible; only the numeric-ID redirect path is closed.', 'archiviotor' ); ?>
							</li>
							<li>
								<strong><?php esc_html_e( 'REST API user list (/wp-json/wp/v2/users)', 'archiviotor' ); ?></strong> —
								<?php esc_html_e( 'removes the user-listing REST endpoints entirely so they return 404 rather than 401. By default these endpoints return display names, slugs, and user IDs for every registered account without authentication. Returning 404 avoids even confirming that a user enumeration endpoint exists. No other REST API endpoints are affected.', 'archiviotor' ); ?>
							</li>
							<li>
								<strong><?php esc_html_e( 'oEmbed discovery headers and links', 'archiviotor' ); ?></strong> —
								<?php esc_html_e( 'removes the oEmbed <link> discovery tags from <head>, the wp-embed.js script block, and the Link: REST API header emitted on every response. These signals confirm to any observer that the server is running WordPress and advertise the REST API root URL.', 'archiviotor' ); ?>
							</li>
						</ul>
						<p class="description" style="margin-top:.5rem">
							<?php esc_html_e( 'None of these removals affect signing, verification, or any ArchivioTOR feature. Recommended for all Tor/onion deployments.', 'archiviotor' ); ?>
						</p>
						<?php if ( $wp_privacy ) : ?>
						<p class="description" style="color:#1a7a1a;font-weight:bold;">
							&#x2714; <?php esc_html_e( 'Active — generator tag, ?ver= strings, xmlrpc pingback, author enumeration, REST user list, and oEmbed discovery are all suppressed.', 'archiviotor' ); ?>
						</p>
						<?php endif; ?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Hash algorithm', 'archiviotor' ); ?></th>
					<td>
						<select name="hash_algorithm">
							<?php foreach ( Archiviotor_Hash_Helper::allowed_algorithms() as $key => $label ) :
								$experimental = Archiviotor_Hash_Helper::is_experimental( $key );
								$available    = Archiviotor_Hash_Helper::get_algorithm_availability( $key );
							?>
							<option value="<?php echo esc_attr( $key ); ?>"
								<?php selected( $active_algorithm, $key ); ?>
								<?php if ( ! $available ) echo 'data-unavailable="1"'; ?>>
								<?php echo esc_html( $label ); ?>
								<?php if ( $experimental ) echo esc_html__( '(experimental)', 'archiviotor' ); ?>
								<?php if ( ! $available ) echo esc_html__( '— not available, will fall back to SHA-256', 'archiviotor' ); ?>
							</option>
							<?php endforeach; ?>
						</select>
						<p class="description">
							<?php esc_html_e( 'Algorithm used when computing new canonical hashes for posts and media. Existing hashes stored with a different algorithm continue to verify correctly — no rehashing is needed.', 'archiviotor' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'HMAC Integrity Mode', 'archiviotor' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="hmac_mode" <?php checked( $hmac_status['mode_enabled'] ); ?>>
							<?php esc_html_e( 'Enable HMAC Integrity Mode', 'archiviotor' ); ?>
						</label>
						<p class="description">
							<?php
							printf(
								/* translators: %s: constant name */
								esc_html__( 'When enabled, all new canonical hashes are computed with HMAC using a secret key you define. Add the following line to wp-config.php before the "stop editing" comment: %s', 'archiviotor' ),
								'<br><code>define( \'ARCHIVIOTOR_HMAC_KEY\', \'your-long-random-secret-here\' );</code>'
							);
							?>
						</p>
						<?php if ( $hmac_status['mode_enabled'] ) :
							$notice_class = ( $hmac_status['notice_level'] === 'error' )   ? 'notice-error'
								        : ( ( $hmac_status['notice_level'] === 'warning' ) ? 'notice-warning'
								        : 'notice-success' );
						?>
						<div class="notice <?php echo esc_attr( $notice_class ); ?> inline" style="margin:.5rem 0">
							<p><?php echo wp_kses( $hmac_status['notice_message'], array( 'code' => array() ) ); ?></p>
						</div>
						<?php endif; ?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Auto-hash media on upload', 'archiviotor' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="auto_media_hash" <?php checked( $auto_media_hash, 1 ); ?>>
							<?php esc_html_e( 'Automatically compute and store a canonical hash when a new media file is uploaded', 'archiviotor' ); ?>
						</label>
						<p class="description"><?php esc_html_e( 'Uses the same algorithm and HMAC settings as post hashing. Hashes can also be generated on demand via the Media Library.', 'archiviotor' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Manifest endpoint', 'archiviotor' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="manifest_enabled" <?php checked( $manifest_enabled, 1 ); ?>>
							<?php esc_html_e( 'Enable the JSON manifest endpoint (/archiviotor/v1/manifest)', 'archiviotor' ); ?>
						</label>
						<p class="description" style="color:#856404">
							&#x26A0; <?php esc_html_e( 'Disabled by default. When enabled, the manifest enumerates every signed post URL, pubkey, canonical hash, and staleness status on your site. This is useful for external archival but may assist adversaries in mapping your published content. Enable only if you have a specific need.', 'archiviotor' ); ?>
						</p>
						<p class="description">
							&#x1F512; <?php esc_html_e( 'Access is always restricted to logged-in users with the Editor role or higher, regardless of this setting. The endpoint is never exposed to anonymous visitors. Administrators who need a genuinely public manifest should reverse-proxy this endpoint behind their own access control layer.', 'archiviotor' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'CDN library fetch', 'archiviotor' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="noble_cdn_enabled" <?php checked( $noble_cdn_enabled, 1 ); ?>>
							<?php esc_html_e( 'Allow downloading noble-ed25519 from jsDelivr on activation or manual refresh', 'archiviotor' ); ?>
						</label>
						<p class="description">
							<?php esc_html_e( 'Disabled by default. When disabled, the bundled copy of noble-ed25519 is always used and no outbound request is made to jsDelivr. This is the recommended setting for Tor-deployed sites — even a one-time CDN fetch during activation leaks timing metadata. Enable only if you want to fetch a fresh copy from the CDN.', 'archiviotor' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Post types', 'archiviotor' ); ?></th>
					<td>
						<?php foreach ( $all_types as $type_obj ) : ?>
						<label style="display:block;margin-bottom:.4rem">
							<input type="checkbox" name="post_types[]"
								value="<?php echo esc_attr( $type_obj->name ); ?>"
								<?php checked( in_array( $type_obj->name, $saved_types, true ) ); ?>>
							<strong><?php echo esc_html( $type_obj->labels->singular_name ); ?></strong>
							<code class="at-mono at-small"><?php echo esc_html( $type_obj->name ); ?></code>
						</label>
						<?php endforeach; ?>
						<p class="description"><?php esc_html_e( 'ArchivioTOR will sign, verify, and append badges only on the selected post types. Defaults to Post and Page.', 'archiviotor' ); ?></p>
					</td>
				</tr>
			</table>
			<p class="submit">
				<input type="submit" name="archiviotor_save_settings"
				       class="button button-primary"
				       value="<?php esc_attr_e( 'Save Settings', 'archiviotor' ); ?>">
			</p>
		</form>
	</div>
	<?php
}
