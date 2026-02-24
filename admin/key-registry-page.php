<?php
/**
 * Key Registry Admin Page — ArchivioTOR
 *
 * Manages the mapping of Ed25519 public keys to human-readable labels.
 * Displays alongside pubkeys on Sign/Verify pages and in badge output.
 *
 * Changes in 1.4.0:
 *  - Revocation column: mark/unmark keys as revoked with an optional reason.
 *  - Revoked keys are flagged in all badges and the no-JS verification page.
 *  - Offline keygen guidance: recommends OpenSSL for high-risk workflows.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action( 'admin_menu', 'archiviotor_key_registry_menu', 15 );

function archiviotor_key_registry_menu(): void {
	add_submenu_page(
		'archiviotor',
		__( 'Key Registry', 'archiviotor' ),
		__( 'Key Registry', 'archiviotor' ),
		'manage_options',
		'archiviotor-key-registry',
		'archiviotor_key_registry_page'
	);
}

function archiviotor_key_registry_page(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to access this page.', 'archiviotor' ) );
	}

	// Handle form submission (add / update).
	if ( isset( $_POST['archiviotor_registry_save'] ) ) {
		check_admin_referer( 'archiviotor_registry_save' );

		$pubkey = strtolower( sanitize_text_field( wp_unslash( $_POST['pubkey'] ?? '' ) ) );
		$label  = sanitize_text_field( wp_unslash( $_POST['label'] ?? '' ) );
		$notes  = sanitize_textarea_field( wp_unslash( $_POST['notes'] ?? '' ) );

		if ( preg_match( '/^[0-9a-f]{64}$/', $pubkey ) && $label ) {
			$registry = archiviotor_get_key_registry();
			$updated  = false;
			foreach ( $registry as &$entry ) {
				if ( isset( $entry['pubkey'] ) && $entry['pubkey'] === $pubkey ) {
					$entry['label'] = $label;
					$entry['notes'] = $notes;
					$updated = true;
					break;
				}
			}
			unset( $entry );
			if ( ! $updated ) {
				$registry[] = array(
					'pubkey'         => $pubkey,
					'label'          => $label,
					'added_at'       => time(),
					'notes'          => $notes,
					'revoked'        => false,
					'revoked_at'     => null,
					'revoked_reason' => '',
				);
			}
			archiviotor_save_key_registry( $registry );
			echo '<div class="notice notice-success is-dismissible"><p>'
				. esc_html__( 'Key registry entry saved.', 'archiviotor' )
				. '</p></div>';
		} else {
			echo '<div class="notice notice-error"><p>'
				. esc_html__( 'Invalid public key or missing label.', 'archiviotor' )
				. '</p></div>';
		}
	}

	// Handle revoke action (GET with nonce).
	if ( isset( $_GET['at_kr_revoke'] ) && check_admin_referer( 'archiviotor_registry_revoke' ) ) {
		$pubkey = strtolower( sanitize_text_field( wp_unslash( $_GET['at_kr_revoke'] ) ) );
		$reason = sanitize_textarea_field( wp_unslash( $_GET['at_kr_reason'] ?? '' ) );
		$registry = archiviotor_get_key_registry();
		$found = false;
		foreach ( $registry as &$entry ) {
			if ( strtolower( $entry['pubkey'] ?? '' ) === $pubkey ) {
				$entry['revoked']        = true;
				$entry['revoked_at']     = time();
				$entry['revoked_reason'] = $reason;
				$found = true;
				break;
			}
		}
		unset( $entry );
		if ( $found ) {
			archiviotor_save_key_registry( $registry );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=archiviotor-keys&tab=registry&at_revoked=1' ) );
		exit;
	}

	// Handle unrevoke action.
	if ( isset( $_GET['at_kr_unrevoke'] ) && check_admin_referer( 'archiviotor_registry_unrevoke' ) ) {
		$pubkey   = strtolower( sanitize_text_field( wp_unslash( $_GET['at_kr_unrevoke'] ) ) );
		$registry = archiviotor_get_key_registry();
		foreach ( $registry as &$entry ) {
			if ( strtolower( $entry['pubkey'] ?? '' ) === $pubkey ) {
				$entry['revoked']        = false;
				$entry['revoked_at']     = null;
				$entry['revoked_reason'] = '';
				break;
			}
		}
		unset( $entry );
		archiviotor_save_key_registry( $registry );
		wp_safe_redirect( admin_url( 'admin.php?page=archiviotor-keys&tab=registry&at_unrevoked=1' ) );
		exit;
	}

	// Handle delete.
	if ( isset( $_GET['at_kr_delete'] ) && check_admin_referer( 'archiviotor_registry_delete' ) ) {
		$pubkey   = strtolower( sanitize_text_field( wp_unslash( $_GET['at_kr_delete'] ) ) );
		$registry = archiviotor_get_key_registry();
		$registry = array_values( array_filter( $registry, function( $e ) use ( $pubkey ) {
			return strtolower( $e['pubkey'] ?? '' ) !== $pubkey;
		} ) );
		archiviotor_save_key_registry( $registry );
		wp_safe_redirect( admin_url( 'admin.php?page=archiviotor-keys&tab=registry&at_deleted=1' ) );
		exit;
	}

	// Success notices.
	if ( ! empty( $_GET['at_deleted'] ) ) {
		echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Key registry entry removed.', 'archiviotor' ) . '</p></div>';
	}
	if ( ! empty( $_GET['at_revoked'] ) ) {
		echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html__( "\xe2\x9c\x98 Key marked as revoked. All badges and verification pages will flag this key as untrusted.", 'archiviotor' ) . '</p></div>';
	}
	if ( ! empty( $_GET['at_unrevoked'] ) ) {
		echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Key revocation cleared. The key is now active again.', 'archiviotor' ) . '</p></div>';
	}

	$registry = archiviotor_get_key_registry();
	?>
	<div class="wrap at-wrap">
		<h1><?php esc_html_e( '&#x1F3F7; Key Registry', 'archiviotor' ); ?></h1>
		<p class="at-lead">
			<?php esc_html_e( 'Map Ed25519 public keys to human-readable labels. Labels appear alongside pubkeys on the Sign and Verify pages, in badge output, and in REST API responses. Revoked keys are flagged in all output and should not be trusted.', 'archiviotor' ); ?>
		</p>

		<div class="notice notice-warning inline" style="margin:1em 0;padding:.75em 1em">
			<strong><?php esc_html_e( "\xe2\x9a\xa0 Labelling ephemeral keys defeats their purpose", 'archiviotor' ); ?></strong><br>
			<?php esc_html_e( 'Ephemeral (one-time) keys exist specifically to prevent identity correlation — they are created for a single post and immediately discarded so that no reader can link that post to the publisher\'s ongoing identity or to other posts. If you register an ephemeral key here with a human-readable label, that label will appear publicly next to the key on all verification pages and in any REST API response, directly linking the supposedly anonymous key to an identity. ArchivioTOR suppresses labels automatically for posts signed with ephemeral keys, but the registry entry still exists in your database. For full protection, do not register ephemeral keys in this registry at all.', 'archiviotor' ); ?>
		</div>

		<!-- Existing entries -->
		<?php if ( ! empty( $registry ) ) : ?>
		<div class="at-panel">
			<h2><?php esc_html_e( 'Registered Keys', 'archiviotor' ); ?></h2>
			<table class="widefat at-kr-table">
				<thead>
					<tr>
						<th><?php esc_html_e( 'Label', 'archiviotor' ); ?></th>
						<th><?php esc_html_e( 'Public Key', 'archiviotor' ); ?></th>
						<th><?php esc_html_e( 'Status', 'archiviotor' ); ?></th>
						<th><?php esc_html_e( 'Added', 'archiviotor' ); ?></th>
						<th><?php esc_html_e( 'Notes', 'archiviotor' ); ?></th>
						<th><?php esc_html_e( 'Actions', 'archiviotor' ); ?></th>
					</tr>
				</thead>
				<tbody>
				<?php foreach ( $registry as $entry ) :
					$is_revoked = ! empty( $entry['revoked'] );
					$del_url = wp_nonce_url(
						add_query_arg( array(
							'page'         => 'archiviotor-keys', 'tab' => 'registry',
							'at_kr_delete' => rawurlencode( $entry['pubkey'] ),
						), admin_url( 'admin.php' ) ),
						'archiviotor_registry_delete'
					);
					$revoke_url = wp_nonce_url(
						add_query_arg( array(
							'page'        => 'archiviotor-keys', 'tab' => 'registry',
							'at_kr_revoke' => rawurlencode( $entry['pubkey'] ),
						), admin_url( 'admin.php' ) ),
						'archiviotor_registry_revoke'
					);
					$unrevoke_url = wp_nonce_url(
						add_query_arg( array(
							'page'          => 'archiviotor-keys', 'tab' => 'registry',
							'at_kr_unrevoke' => rawurlencode( $entry['pubkey'] ),
						), admin_url( 'admin.php' ) ),
						'archiviotor_registry_unrevoke'
					);
				?>
				<tr <?php if ( $is_revoked ) echo 'style="opacity:.6;background:#fff5f5"'; ?>>
					<td>
						<strong><?php echo esc_html( $entry['label'] ); ?></strong>
						<?php if ( $is_revoked ) : ?>
							<span style="display:inline-block;background:#a00;color:#fff;font-size:.72em;padding:.1em .4em;border-radius:2px;margin-left:.4em"><?php esc_html_e( 'REVOKED', 'archiviotor' ); ?></span>
						<?php endif; ?>
					</td>
					<td>
						<code class="at-mono at-small" title="<?php echo esc_attr( $entry['pubkey'] ); ?>">
							<?php echo esc_html( substr( $entry['pubkey'], 0, 12 ) . "\xe2\x80\xa6" . substr( $entry['pubkey'], -8 ) ); ?>
						</code>
					</td>
					<td>
						<?php if ( $is_revoked ) : ?>
							<span style="color:#a00;font-size:.85em">
								&#x2718; <?php esc_html_e( 'Revoked', 'archiviotor' ); ?>
								<?php if ( ! empty( $entry['revoked_at'] ) ) : ?>
									<br><em><?php echo esc_html( human_time_diff( $entry['revoked_at'] ) . ' ' . __( 'ago', 'archiviotor' ) ); ?></em>
								<?php endif; ?>
								<?php if ( ! empty( $entry['revoked_reason'] ) ) : ?>
									<br><em><?php echo esc_html( $entry['revoked_reason'] ); ?></em>
								<?php endif; ?>
							</span>
						<?php else : ?>
							<span style="color:#1a7a1a;font-size:.85em">&#x2714; <?php esc_html_e( 'Active', 'archiviotor' ); ?></span>
						<?php endif; ?>
					</td>
					<td><?php echo esc_html( isset( $entry['added_at'] ) ? human_time_diff( $entry['added_at'] ) . ' ' . __( 'ago', 'archiviotor' ) : '—' ); ?></td>
					<td><?php echo esc_html( $entry['notes'] ?? '' ); ?></td>
					<td>
						<?php if ( $is_revoked ) : ?>
							<a href="<?php echo esc_url( $unrevoke_url ); ?>"
								onclick="return confirm('<?php esc_attr_e( 'Clear revocation and reinstate this key?', 'archiviotor' ); ?>');"
								class="button button-small">
								<?php esc_html_e( 'Reinstate', 'archiviotor' ); ?>
							</a>
						<?php else : ?>
							<a href="<?php echo esc_url( $revoke_url ); ?>"
								onclick="return confirm('<?php esc_attr_e( 'Mark this key as revoked? All existing signatures from this key will be flagged as untrusted in badges and verification pages.', 'archiviotor' ); ?>');"
								class="button button-small at-danger"
								style="color:#a00;border-color:#a00">
								<?php esc_html_e( 'Revoke', 'archiviotor' ); ?>
							</a>
						<?php endif; ?>
						&nbsp;
						<a href="<?php echo esc_url( $del_url ); ?>"
							onclick="return confirm('<?php esc_attr_e( 'Remove this key from the registry entirely?', 'archiviotor' ); ?>');"
							class="button button-small at-danger">
							<?php esc_html_e( 'Remove', 'archiviotor' ); ?>
						</a>
					</td>
				</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		</div>
		<?php else : ?>
		<div class="notice notice-info"><p><?php esc_html_e( 'No keys registered yet. Add one below.', 'archiviotor' ); ?></p></div>
		<?php endif; ?>

		<!-- Add / update form -->
		<div class="at-panel">
			<h2><?php esc_html_e( 'Add / Update Key', 'archiviotor' ); ?></h2>
			<form method="post">
				<?php wp_nonce_field( 'archiviotor_registry_save' ); ?>
				<table class="form-table">
					<tr>
						<th scope="row"><label for="at-kr-pubkey"><?php esc_html_e( 'Public Key (64 hex chars)', 'archiviotor' ); ?></label></th>
						<td>
							<input type="text" id="at-kr-pubkey" name="pubkey"
								class="large-text at-vp-mono"
								placeholder="<?php esc_attr_e( 'Paste 64-character hex public key…', 'archiviotor' ); ?>"
								maxlength="64" spellcheck="false" autocomplete="off">
							<p class="description"><?php esc_html_e( 'Copy from ArchivioTOR → Key Generator, or derive from an OpenSSL key pair (see Offline Signing page).', 'archiviotor' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="at-kr-label"><?php esc_html_e( 'Label', 'archiviotor' ); ?></label></th>
						<td>
							<input type="text" id="at-kr-label" name="label"
								class="regular-text"
								placeholder="<?php esc_attr_e( 'e.g. Editor A, Archive Key 2024', 'archiviotor' ); ?>">
							<p class="description"><?php esc_html_e( 'Shown to readers alongside the key. Keep it short. Do not label ephemeral (one-time) keys â doing so links the key to an identity and defeats the purpose of ephemeral signing.', 'archiviotor' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="at-kr-notes"><?php esc_html_e( 'Notes (optional)', 'archiviotor' ); ?></label></th>
						<td>
							<textarea id="at-kr-notes" name="notes" class="large-text" rows="2"
								placeholder="<?php esc_attr_e( 'e.g. Primary signing key, created 2024-01', 'archiviotor' ); ?>"></textarea>
						</td>
					</tr>
				</table>
				<p class="submit">
					<input type="submit" name="archiviotor_registry_save"
						class="button button-primary"
						value="<?php esc_attr_e( 'Save Key Registry Entry', 'archiviotor' ); ?>">
				</p>
			</form>
		</div>

		<!-- Key generation guidance -->
		<div class="at-panel" style="border-left:4px solid #2271b1;padding-left:1rem">
			<h2><?php esc_html_e( '&#x26A0; Key Generation — High-Risk Workflows', 'archiviotor' ); ?></h2>
			<p>
				<?php esc_html_e( 'The browser-based Key Generator is convenient but requires your private key to exist in a browser process. For high-risk situations, generate your key pair offline using OpenSSL:', 'archiviotor' ); ?>
			</p>
			<pre style="background:#1e1e1e;color:#d4d4d4;padding:.6rem 1rem;border-radius:3px;font-size:.82rem;overflow-x:auto"># Generate private key (on air-gapped machine)
openssl genpkey -algorithm ed25519 -out private.pem

# Extract public key
openssl pkey -in private.pem -pubout -out public.pem

# Get 64-char hex public key for this registry
openssl pkey -in public.pem -pubin -text -noout | grep -A3 "pub:" | tail -3 | tr -d ' :\n'</pre>
			<p class="description">
				<?php
				printf(
					/* translators: %s: link to offline signing page */
					esc_html__( 'Once you have the 64-character hex public key, paste it into the Add Key form above. For the signing workflow, use the %s page — it lets you export the canonical message, sign it with OpenSSL offline, and import the signature here.', 'archiviotor' ),
					'<a href="' . esc_url( admin_url( 'admin.php?page=archiviotor-sign&tab=offline' ) ) . '">' . esc_html__( 'Offline Signing', 'archiviotor' ) . '</a>'
				);
				?>
			</p>
		</div>

		<div class="at-warning-box">
			<strong><?php esc_html_e( '&#x2139; How revocation works', 'archiviotor' ); ?></strong><br>
			<?php esc_html_e( 'Revoking a key flags it in this database. All verification badges, the no-JS server-side verification page, and REST API responses will show a REVOKED warning for posts signed with that key. Revocation does not delete signatures or posts — it signals to readers that the key should no longer be trusted. After revoking, re-sign affected posts with a new key and publish a notice explaining the revocation.', 'archiviotor' ); ?>
		</div>
	</div>
	<?php
}
