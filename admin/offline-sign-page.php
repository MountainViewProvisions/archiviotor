<?php
/**
 * Offline Signing Page — ArchivioTOR
 *
 * Documents the detached/offline signing workflow for users who cannot or should
 * not paste their private key into a browser connected to the signing machine.
 * Also provides the "export canonical message" utility so the message can be
 * signed with an offline tool and the resulting signature imported back.
 *
 * Rendered as an admin submenu page. No private key handling happens here —
 * this page only shows the canonical message and accepts an externally-produced
 * signature for import.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

function archiviotor_page_offline_sign(): void {
	if ( ! current_user_can( 'edit_posts' ) ) {
		wp_die( esc_html__( 'You do not have permission to access this page.', 'archiviotor' ) );
	}

	// Handle import of externally-produced signature.
	$import_result = null;
	if ( isset( $_POST['archiviotor_import_sig'] ) ) {
		check_admin_referer( 'archiviotor_offline_sign' );

		$post_id   = absint( $_POST['post_id'] ?? 0 );
		$signature = sanitize_text_field( wp_unslash( $_POST['signature'] ?? '' ) );
		$pubkey    = sanitize_text_field( wp_unslash( $_POST['pubkey'] ?? '' ) );
		$ephemeral = rest_sanitize_boolean( $_POST['ephemeral'] ?? false );

		if ( $post_id && $signature && $pubkey ) {
			if ( ! current_user_can( 'edit_post', $post_id ) ) {
				$import_result = array( 'ok' => false, 'message' => __( 'You do not have permission to edit this post.', 'archiviotor' ) );
			} elseif ( ! preg_match( '/^[0-9a-f]{128}$/i', $signature ) ) {
				$import_result = array( 'ok' => false, 'message' => __( 'Invalid signature format. Expected 128 lowercase hex characters.', 'archiviotor' ) );
			} elseif ( ! preg_match( '/^[0-9a-f]{64}$/i', $pubkey ) ) {
				$import_result = array( 'ok' => false, 'message' => __( 'Invalid public key format. Expected 64 lowercase hex characters.', 'archiviotor' ) );
			} else {
				// Optionally verify with Sodium before saving.
				$verified = false;
				if ( function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
					$msg_bytes = archiviotor_canonical_message( $post_id );
					$verified  = sodium_crypto_sign_verify_detached(
						hex2bin( strtolower( $signature ) ),
						$msg_bytes,
						hex2bin( strtolower( $pubkey ) )
					);
					if ( ! $verified ) {
						$import_result = array( 'ok' => false, 'message' => __( 'Signature verification failed — the signature does not match the canonical message for this post. Check that you signed the exact message shown on this page.', 'archiviotor' ) );
					}
				}

				if ( null === $import_result ) {
					update_post_meta( $post_id, '_archiviotor_signature',      strtolower( $signature ) );
					update_post_meta( $post_id, '_archiviotor_pubkey',         strtolower( $pubkey ) );
					update_post_meta( $post_id, '_archiviotor_ephemeral',      $ephemeral );
					update_post_meta( $post_id, '_archiviotor_canonical_hash', archiviotor_canonical_hash( $post_id ) );
					archiviotor_append_sig_log( $post_id, strtolower( $pubkey ), strtolower( $signature ), $ephemeral );

					$post_title = get_the_title( $post_id );
					$import_result = array(
						'ok'      => true,
						'message' => sprintf(
							/* translators: %s: post title */
							__( 'Signature saved for "%s".', 'archiviotor' ),
							$post_title
						) . ( $verified ? ' ' . __( 'Verified with PHP Sodium.', 'archiviotor' ) : '' ),
					);
				}
			}
		} else {
			$import_result = array( 'ok' => false, 'message' => __( 'Missing required fields.', 'archiviotor' ) );
		}
	}

	// Fetch post list for the message export panel.
	$post_types = archiviotor_get_configured_post_types();
	$all_posts  = get_posts( array(
		'post_type'      => $post_types,
		'post_status'    => 'publish',
		'posts_per_page' => 200,
		'orderby'        => 'date',
		'order'          => 'DESC',
	) );

	// Which post is currently selected for message export.
	$selected_id  = absint( $_GET['post_id'] ?? 0 );
	$selected_msg = $selected_id ? archiviotor_canonical_message( $selected_id ) : '';

	$keygen_url    = admin_url( 'admin.php?page=archiviotor-keys&tab=generator' );
	$threat_url    = admin_url( 'admin.php?page=archiviotor-settings&tab=threat' );
	?>
	<div class="wrap at-wrap" style="max-width:900px">
		<h1><?php esc_html_e( '&#x270F;&#xFE0F; Offline / Detached Signing', 'archiviotor' ); ?></h1>
		<p class="at-lead">
			<?php esc_html_e( 'Use this workflow when you cannot or should not paste your private key into this browser. Sign the canonical message on an air-gapped machine, then import the signature here.', 'archiviotor' ); ?>
		</p>

		<?php if ( $import_result ) : ?>
		<div class="notice <?php echo $import_result['ok'] ? 'notice-success' : 'notice-error'; ?> is-dismissible">
			<p><?php echo esc_html( $import_result['message'] ); ?></p>
		</div>
		<?php endif; ?>

		<hr style="margin:1.5rem 0">

		<!-- ─── Why offline signing ──────────────────────────────────────── -->
		<h2><?php esc_html_e( 'Why sign offline?', 'archiviotor' ); ?></h2>
		<p>
			<?php
			printf(
				/* translators: %s: link to threat model page */
				esc_html__( 'The browser-based key generator requires your private key to exist in a browser process. If that machine is compromised, your key is exposed. For high-risk workflows, generate and store your key on a separate, air-gapped machine, and sign messages there. See the %s for full context.', 'archiviotor' ),
				'<a href="' . esc_url( $threat_url ) . '">' . esc_html__( 'Threat Model', 'archiviotor' ) . '</a>'
			);
			?>
		</p>

		<hr style="margin:1.5rem 0">

		<!-- ─── Step 1: generate key offline ─────────────────────────────── -->
		<h2><?php esc_html_e( 'Step 1 — Generate a key pair offline (recommended for high-risk use)', 'archiviotor' ); ?></h2>

		<p><?php esc_html_e( 'Run these commands on an air-gapped machine with OpenSSL installed. They do not require network access.', 'archiviotor' ); ?></p>

		<h4><?php esc_html_e( 'Generate the private key:', 'archiviotor' ); ?></h4>
		<pre style="background:#1e1e1e;color:#d4d4d4;padding:.75rem 1rem;border-radius:3px;overflow-x:auto;font-size:.88rem">openssl genpkey -algorithm ed25519 -out private.pem</pre>

		<h4><?php esc_html_e( 'Extract the public key:', 'archiviotor' ); ?></h4>
		<pre style="background:#1e1e1e;color:#d4d4d4;padding:.75rem 1rem;border-radius:3px;overflow-x:auto;font-size:.88rem">openssl pkey -in private.pem -pubout -out public.pem</pre>

		<h4><?php esc_html_e( 'Get the public key as a hex string (64 characters) for the Key Generator import field:', 'archiviotor' ); ?></h4>
		<pre style="background:#1e1e1e;color:#d4d4d4;padding:.75rem 1rem;border-radius:3px;overflow-x:auto;font-size:.88rem">openssl pkey -in public.pem -pubin -text -noout | grep -A3 "pub:" | tail -3 | tr -d ' :\n'</pre>

		<p class="description">
			<?php esc_html_e( 'The 64-character hex string is your public key. Register it in the Key Generator or paste it into the import field on the Sign Posts page. Keep private.pem on the air-gapped machine only — never copy it to a network-connected device.', 'archiviotor' ); ?>
		</p>

		<h4><?php esc_html_e( 'Alternative: use the browser-based generator on a trusted offline machine', 'archiviotor' ); ?></h4>
		<p>
			<?php
			printf(
				/* translators: %s: link to key generator */
				esc_html__( 'The %s page generates keys entirely in your browser with no server involvement. On a machine you trust, this is equivalent. Save the private key to an encrypted file; do not leave it in browser storage.', 'archiviotor' ),
				'<a href="' . esc_url( $keygen_url ) . '">' . esc_html__( 'Key Generator', 'archiviotor' ) . '</a>'
			);
			?>
		</p>

		<hr style="margin:1.5rem 0">

		<!-- ─── Step 2: export canonical message ──────────────────────────── -->
		<h2><?php esc_html_e( 'Step 2 — Export the canonical message for a post', 'archiviotor' ); ?></h2>

		<p><?php esc_html_e( 'Select a post below. Copy the canonical message exactly — including line breaks. This is the string you will sign on the offline machine.', 'archiviotor' ); ?></p>

		<form method="get" action="">
			<input type="hidden" name="page" value="archiviotor-offline-sign">
			<label for="at-post-select"><strong><?php esc_html_e( 'Select post:', 'archiviotor' ); ?></strong></label>
			<select id="at-post-select" name="post_id" onchange="this.form.submit()" style="margin-left:.5rem">
				<option value=""><?php esc_html_e( '— Choose a post —', 'archiviotor' ); ?></option>
				<?php foreach ( $all_posts as $p ) : ?>
				<option value="<?php echo esc_attr( $p->ID ); ?>" <?php selected( $selected_id, $p->ID ); ?>>
					<?php echo esc_html( $p->post_title ); ?> (<?php echo esc_html( $p->post_type ); ?>)
				</option>
				<?php endforeach; ?>
			</select>
			<noscript><button type="submit" class="button"><?php esc_html_e( 'Load message', 'archiviotor' ); ?></button></noscript>
		</form>

		<?php if ( $selected_id && $selected_msg ) : ?>
		<div style="margin:1rem 0">
			<label><strong><?php esc_html_e( 'Canonical message (copy exactly, including all line breaks):', 'archiviotor' ); ?></strong></label>
			<textarea readonly rows="8" style="width:100%;font-family:monospace,monospace;font-size:.8rem;margin:.4rem 0;padding:.5rem;border:1px solid #ccc"><?php echo esc_textarea( $selected_msg ); ?></textarea>
			<p class="description">
				<?php esc_html_e( 'Save this text to a file named msg.txt. It must be byte-for-byte identical to what you sign — do not add or remove any whitespace or line endings.', 'archiviotor' ); ?>
			</p>
			<p class="description" style="color:#856404">
				&#x26A0; <strong><?php esc_html_e( 'Windows users — line-ending trap:', 'archiviotor' ); ?></strong>
				<?php esc_html_e( 'The canonical message uses Unix line endings (\n). If you save msg.txt on Windows using Notepad or copy-paste into a Windows text editor, the file will contain Windows line endings (\r\n). OpenSSL will then sign different bytes than ArchivioTOR expects and the signature will fail to verify. Before signing, convert the file with:', 'archiviotor' ); ?>
				<code style="display:block;margin:.4rem 0;padding:.3rem .5rem;background:#f6f6f6;border:1px solid #ddd">dos2unix msg.txt</code>
				<?php esc_html_e( 'If dos2unix is not available, use: ', 'archiviotor' ); ?>
				<code>sed -i "s/\r//" msg.txt</code>
				<?php esc_html_e( '(on Git Bash, WSL, or macOS/Linux). On PowerShell:', 'archiviotor' ); ?>
				<code>(Get-Content msg.txt -Raw) -replace "`r`n","`n" | Set-Content msg.txt -NoNewline</code>
			</p>
		</div>
		<?php endif; ?>

		<hr style="margin:1.5rem 0">

		<!-- ─── Step 3: sign offline ──────────────────────────────────────── -->
		<h2><?php esc_html_e( 'Step 3 — Sign the message on the offline machine', 'archiviotor' ); ?></h2>

		<h4><?php esc_html_e( 'Sign with OpenSSL and convert to hex:', 'archiviotor' ); ?></h4>
		<pre style="background:#1e1e1e;color:#d4d4d4;padding:.75rem 1rem;border-radius:3px;overflow-x:auto;font-size:.88rem"># Windows users: ensure Unix line endings before signing (see Step 2 warning)
# dos2unix msg.txt
# -- or on PowerShell:
# (Get-Content msg.txt -Raw) -replace "`r`n","`n" | Set-Content msg.txt -NoNewline

# Sign (produces binary DER signature)
openssl pkeyutl -sign -inkey private.pem -rawin -in msg.txt -out sig.bin

# Convert to lowercase hex (128 characters)
xxd -p sig.bin | tr -d '\n'</pre>

		<p class="description">
			<?php esc_html_e( 'The result is a 128-character lowercase hexadecimal string. That is your signature. Transfer only the public key, the signature hex string, and (optionally) msg.txt to the online machine — never transfer private.pem.', 'archiviotor' ); ?>
		</p>

		<h4><?php esc_html_e( 'Verify locally before importing (optional but recommended):', 'archiviotor' ); ?></h4>
		<pre style="background:#1e1e1e;color:#d4d4d4;padding:.75rem 1rem;border-radius:3px;overflow-x:auto;font-size:.88rem">openssl pkeyutl -verify -inkey public.pem -pubin -rawin -sigfile sig.bin -in msg.txt
# Expected output: Signature Verified Successfully</pre>

		<hr style="margin:1.5rem 0">

		<!-- ─── Step 4: import signature ──────────────────────────────────── -->
		<h2><?php esc_html_e( 'Step 4 — Import the signature', 'archiviotor' ); ?></h2>

		<p><?php esc_html_e( 'Paste the signature and public key below. If PHP ext-sodium is available, the signature will be verified server-side before saving.', 'archiviotor' ); ?></p>

		<form method="post" style="max-width:700px">
			<?php wp_nonce_field( 'archiviotor_offline_sign' ); ?>

			<table class="form-table">
				<tr>
					<th scope="row"><label for="at-os-post"><?php esc_html_e( 'Post', 'archiviotor' ); ?></label></th>
					<td>
						<select id="at-os-post" name="post_id">
							<option value=""><?php esc_html_e( '— Choose a post —', 'archiviotor' ); ?></option>
							<?php foreach ( $all_posts as $p ) : ?>
							<option value="<?php echo esc_attr( $p->ID ); ?>" <?php selected( $selected_id, $p->ID ); ?>>
								<?php echo esc_html( $p->post_title ); ?> (<?php echo esc_html( $p->post_type ); ?>)
							</option>
							<?php endforeach; ?>
						</select>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="at-os-pubkey"><?php esc_html_e( 'Public key (64 hex chars)', 'archiviotor' ); ?></label></th>
					<td>
						<input type="text" id="at-os-pubkey" name="pubkey"
							style="width:100%;font-family:monospace,monospace"
							placeholder="0000000000000000000000000000000000000000000000000000000000000000"
							pattern="[0-9a-fA-F]{64}"
							autocomplete="off" spellcheck="false">
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="at-os-sig"><?php esc_html_e( 'Signature (128 hex chars)', 'archiviotor' ); ?></label></th>
					<td>
						<textarea id="at-os-sig" name="signature" rows="3"
							style="width:100%;font-family:monospace,monospace;font-size:.85rem"
							placeholder="<?php esc_attr_e( 'Paste the 128-character hex signature here', 'archiviotor' ); ?>"
							autocomplete="off" spellcheck="false"></textarea>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Ephemeral / one-time key', 'archiviotor' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="ephemeral" value="1">
							<?php esc_html_e( 'This key was used for this post only and has been discarded', 'archiviotor' ); ?>
						</label>
					</td>
				</tr>
			</table>

			<p class="submit">
				<button type="submit" name="archiviotor_import_sig" class="button button-primary">
					<?php esc_html_e( '&#x2714; Import Signature', 'archiviotor' ); ?>
				</button>
			</p>
		</form>

	</div>
	<?php
}
