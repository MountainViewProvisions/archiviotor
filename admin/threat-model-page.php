<?php
/**
 * Threat Model Page — ArchivioTOR
 *
 * Plain-language explanation of what ArchivioTOR protects against and what it
 * does not protect against. Written for journalists and activists, not developers.
 *
 * Registered as a submenu page by archiviotor_admin_menu() in admin-menu.php.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

function archiviotor_page_threat_model(): void {
	$settings_url  = admin_url( 'admin.php?page=archiviotor-settings' );
	$keygen_url    = admin_url( 'admin.php?page=archiviotor-keys&tab=generator' );
	$registry_url  = admin_url( 'admin.php?page=archiviotor-keys&tab=registry' );
	?>
	<div class="wrap at-wrap" style="max-width:860px">
		<h1><?php esc_html_e( '&#x1F6E1; What ArchivioTOR Protects Against — and What It Does Not', 'archiviotor' ); ?></h1>
		<p class="at-lead">
			<?php esc_html_e( 'Read this page before using this plugin in a high-risk situation. It explains, in plain language, what signing your posts actually guarantees — and where the limits are.', 'archiviotor' ); ?>
		</p>

		<hr style="margin:1.5rem 0">

		<!-- ─── What it protects ──────────────────────────────────────────── -->
		<h2 style="color:#1a7a1a">&#x2714; <?php esc_html_e( 'What ArchivioTOR protects against', 'archiviotor' ); ?></h2>

		<h3><?php esc_html_e( 'Post tampering after publication', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'When you sign a post, the plugin takes a "fingerprint" (a cryptographic hash) of exactly what you wrote — the title, the text, the date. It then produces a digital signature using your private key.', 'archiviotor' ); ?>
		</p>
		<p>
			<?php esc_html_e( 'If someone changes even one character of the post after you signed it — a hosting provider, a censor, a hacker — the signature will no longer match. Any reader who verifies the signature will see that the content has been altered. The stale warning on the badge flags this automatically.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'CDN or caching proxy substitution', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'Many news and activist sites are served through content delivery networks (CDNs). A CDN can serve a modified version of a page without the origin server knowing. Because the signature is embedded in the page itself and is verified mathematically, a CDN cannot silently alter post text without breaking the signature.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'Retroactive denial ("I never wrote that")', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'A signed post constitutes evidence that someone in possession of the private key approved that exact text at some point. It makes it significantly harder for a government or adversary to claim that a post was fabricated or never existed, provided that readers or archives have recorded the signature before any attempt at removal.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'Database-level edits (with HMAC mode)', 'archiviotor' ); ?></h3>
		<p>
			<?php
			printf(
				/* translators: %s: link to settings page */
				esc_html__( 'When HMAC Integrity Mode is enabled (see %s), the plugin uses a secret key stored only in your server configuration file — never in the database — to protect the tamper-detection hash. This means someone with read/write access to your WordPress database cannot quietly update the hash to match altered content. They would also need the secret key, which is not in the database.', 'archiviotor' ),
				'<a href="' . esc_url( $settings_url ) . '">' . esc_html__( 'Settings', 'archiviotor' ) . '</a>'
			);
			?>
		</p>

		<hr style="margin:1.5rem 0">

		<!-- ─── What it does NOT protect ─────────────────────────────────── -->
		<h2 style="color:#b32d2e">&#x2718; <?php esc_html_e( 'What ArchivioTOR does NOT protect against', 'archiviotor' ); ?></h2>

		<h3><?php esc_html_e( 'A fully compromised server', 'archiviotor' ); ?></h3>
		<p>
			<strong><?php esc_html_e( 'This is the most important limitation.', 'archiviotor' ); ?></strong>
			<?php esc_html_e( 'If an adversary has full control of your WordPress server — through a legal order, a hack, or a supply-chain attack on a plugin — they can serve a fake version of your page alongside a valid signature for the fake content, because they also control the public key displayed on your site. A reader comparing the displayed key against nothing would not notice.', 'archiviotor' ); ?>
		</p>
		<p>
			<?php esc_html_e( 'The defence against this is publishing your public key fingerprint independently: in a DNS TXT record, on a Nostr profile, in a GitHub Gist, on a Keybase proof, or on a second server you control. Readers who check your key against one of those independent sources would notice a substitution.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'Anonymity or network privacy', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'ArchivioTOR is a content-integrity tool, not a privacy tool. It does not hide who is visiting your site, does not route traffic through Tor, does not protect against traffic analysis, and does not prevent your hosting provider from logging requests. For network-level protection, your site should be deployed as a Tor hidden service (.onion address) and configured accordingly — which is outside the scope of this plugin.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'Leaked or stolen private keys', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'A signature proves that someone holding the private key signed the content. If your private key is stolen — from your browser, your disk, a browser extension — an adversary can sign arbitrary content in your name. Guard your private key accordingly. Never paste it into a browser on a machine you do not fully trust. For high-risk use cases, generate keys on an air-gapped machine.', 'archiviotor' ); ?>
		</p>
		<p>
			<?php
			printf(
				/* translators: %s: link to key generator */
				esc_html__( 'If you believe a key has been compromised, mark it as revoked in the %s immediately. Revocation tells readers that signatures from that key should not be trusted, and prompts you to re-sign affected posts with a new key.', 'archiviotor' ),
				'<a href="' . esc_url( $registry_url ) . '">' . esc_html__( 'Key Registry', 'archiviotor' ) . '</a>'
			);
			?>
		</p>

		<h3><?php esc_html_e( 'Proof of authorship (only proof of content)', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'A signature proves that the person who holds a specific private key signed a specific text. It does not prove that you personally generated that private key, or that you are the journalist you claim to be. Authorship identity depends on anchoring your public key fingerprint to verified real-world identity channels — that step happens outside this plugin.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'Tampered content served before signing', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'Signing happens after you publish a post. If your server was compromised before you signed, the version you signed may already be the tampered version. Sign posts as close in time to the moment of writing as possible. Do not rely on retroactive signing of old posts as a guarantee that those posts were never modified.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'What the reader\'s browser actually renders', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'The signature covers the raw stored post content — the title, slug, body text, and publication date as stored in the database. It does not cover comments, advertising scripts, theme injections, or anything else added to the page by WordPress, your theme, or other plugins after the content is retrieved. A reader verifying the badge is confirming the stored post text, not every element on the page they see.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'Timestamps and backdating', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'A signature is not a timestamp. It does not prove when the content was signed, only that it was signed by the key holder at some point. An adversary who obtains your private key can sign content with any timestamp. For cryptographic timestamping, consider separately submitting a hash of your post to a public transparency log or timestamping service at publication time.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'Signing from an untrusted machine', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'The browser-based key generator and signing tool require you to enter or generate your private key in a browser. If that browser has malicious extensions installed, or if your operating system is compromised, the private key can be captured. The signing machine should be trusted, clean, and ideally used only for this purpose.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'WordPress built-in enumeration surfaces', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'WordPress exposes three enumeration paths that are unrelated to ArchivioTOR but are significant on an onion deployment:', 'archiviotor' ); ?>
		</p>
		<ul style="list-style:disc;margin-left:1.5rem;line-height:1.8">
			<li>
				<strong><?php esc_html_e( '/?author=N redirect', 'archiviotor' ); ?></strong> —
				<?php esc_html_e( 'visiting /?author=1, /?author=2, etc. redirects to /author/username/, leaking every registered account name in sequence without authentication.', 'archiviotor' ); ?>
			</li>
			<li>
				<strong><?php esc_html_e( '/wp-json/wp/v2/users', 'archiviotor' ); ?></strong> —
				<?php esc_html_e( 'the WordPress REST API lists all registered users (display names, slugs, IDs) in a single unauthenticated GET request by default.', 'archiviotor' ); ?>
			</li>
			<li>
				<strong><?php esc_html_e( 'oEmbed discovery links and REST Link: header', 'archiviotor' ); ?></strong> —
				<?php esc_html_e( 'injected into every page response, these confirm to any observer that the server is running WordPress and advertise the REST API root URL.', 'archiviotor' ); ?>
			</li>
		</ul>
		<p>
			<?php esc_html_e( 'When WordPress identity signal suppression is enabled in Settings, ArchivioTOR closes all three of these paths automatically.', 'archiviotor' ); ?>
		</p>

		<h3><?php esc_html_e( 'The manifest endpoint as an enumeration surface', 'archiviotor' ); ?></h3>
		<p>
			<?php esc_html_e( 'ArchivioTOR includes an optional JSON manifest endpoint (/archiviotor/v1/manifest) intended for external archival pipelines. It is disabled by default. If you enable it, be aware of exactly what it exposes in a single unauthenticated HTTP response:', 'archiviotor' ); ?>
		</p>
		<ul style="list-style:disc;margin-left:1.5rem;line-height:1.8">
			<li><?php esc_html_e( 'post titles, slugs, and publication dates — a complete content index in one request', 'archiviotor' ); ?></li>
			<li><?php esc_html_e( 'post titles, slugs, and publication dates for every signed post — a complete content index', 'archiviotor' ); ?></li>
			<li><?php esc_html_e( 'public keys associated with each post — allows an observer to group posts by signing key across the entire site in one request, without visiting individual pages', 'archiviotor' ); ?></li>
			<li><?php esc_html_e( 'canonical hashes and staleness flags — reveals which posts have been modified since signing', 'archiviotor' ); ?></li>
		</ul>
		<p>
			<?php esc_html_e( 'For a normal clearweb site this enumeration is low-risk — search engines index your content anyway. On a Tor/onion deployment where you are trying to limit an adversary\'s ability to map your published corpus, enabling the manifest is a deliberate choice to hand that map to anyone who asks. An adversary monitoring your .onion address can fetch the manifest once and have a complete record of every key, every post, and every modification — without ever reading the posts themselves.', 'archiviotor' ); ?>
		</p>
		<p>
			<strong><?php esc_html_e( 'Correlation risk with ephemeral keys:', 'archiviotor' ); ?></strong>
			<?php esc_html_e( 'Ephemeral keys are designed to be unlinkable — each post gets a fresh key that cannot be tied to the author\'s persistent identity. The manifest suppresses key labels for ephemeral-flagged posts, but the public key itself is still present in the response. If an adversary can obtain two manifest snapshots over time, they can observe which posts share a key and which do not, potentially clustering your publication activity. Disable the manifest entirely if unlinkability of publication patterns is part of your threat model.', 'archiviotor' ); ?>
		</p>

		<hr style="margin:1.5rem 0">
		<h2><?php esc_html_e( '&#x1F4CB; Practical guidance for journalists and activists', 'archiviotor' ); ?></h2>

		<table class="widefat" style="max-width:820px">
			<thead>
				<tr>
					<th style="width:45%"><?php esc_html_e( 'Threat', 'archiviotor' ); ?></th>
					<th><?php esc_html_e( 'Does signing help?', 'archiviotor' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<tr>
					<td><?php esc_html_e( 'CDN edits your article text', 'archiviotor' ); ?></td>
					<td style="color:#1a7a1a">&#x2714; <?php esc_html_e( 'Yes — signature will not verify', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'Hosting provider edits database', 'archiviotor' ); ?></td>
					<td style="color:#1a7a1a">&#x2714; <?php esc_html_e( 'Yes — signature will not verify (stale badge appears)', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'Government orders article removed and replaced', 'archiviotor' ); ?></td>
					<td style="color:#1a7a1a">&#x2714; <?php esc_html_e( 'Yes — if readers archived the signed version, the replacement will fail verification', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'Attacker gains full server control', 'archiviotor' ); ?></td>
					<td style="color:#b32d2e">&#x2718; <?php esc_html_e( 'No — they can substitute both content and displayed public key', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'Your private key is stolen', 'archiviotor' ); ?></td>
					<td style="color:#b32d2e">&#x2718; <?php esc_html_e( 'No — adversary can sign anything. Revoke the key immediately.', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'Traffic analysis / identifying visitors', 'archiviotor' ); ?></td>
					<td style="color:#b32d2e">&#x2718; <?php esc_html_e( 'No — use a Tor hidden service for network privacy', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'Proving when you published (timestamp)', 'archiviotor' ); ?></td>
					<td style="color:#b32d2e">&#x2718; <?php esc_html_e( 'No — use an external timestamping service alongside', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'Manifest endpoint enumerating all signed posts and keys', 'archiviotor' ); ?></td>
					<td style="color:#856404">&#x26A0; <?php esc_html_e( 'Opt-in risk — disabled by default; when enabled it exposes your full content index, all public keys, and modification history to any unauthenticated request', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'Proving you personally are the author', 'archiviotor' ); ?></td>
					<td style="color:#856404">&#x26A0; <?php esc_html_e( 'Partial — anchor your public key fingerprint to independent identity channels', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'Username enumeration via /?author=N', 'archiviotor' ); ?></td>
					<td style="color:#856404">&#x26A0; <?php esc_html_e( 'Closed when WordPress identity signal suppression is enabled (recommended, on by default)', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'REST API user list (/wp-json/wp/v2/users)', 'archiviotor' ); ?></td>
					<td style="color:#856404">&#x26A0; <?php esc_html_e( 'Removed when WordPress identity signal suppression is enabled (recommended, on by default)', 'archiviotor' ); ?></td>
				</tr>
				<tr>
					<td><?php esc_html_e( 'oEmbed / REST Link: header confirming WordPress', 'archiviotor' ); ?></td>
					<td style="color:#856404">&#x26A0; <?php esc_html_e( 'Suppressed when WordPress identity signal suppression is enabled (recommended, on by default)', 'archiviotor' ); ?></td>
				</tr>
			</tbody>
		</table>

		<hr style="margin:1.5rem 0">

		<h2><?php esc_html_e( '&#x1F527; Recommended setup steps', 'archiviotor' ); ?></h2>
		<ol style="line-height:2">
			<li>
				<?php
				printf(
					/* translators: %s: link to key generator */
					esc_html__( 'Generate a key pair from the %s. Prefer the offline (openssl) method described there for high-risk situations.', 'archiviotor' ),
					'<a href="' . esc_url( $keygen_url ) . '">' . esc_html__( 'Key Generator', 'archiviotor' ) . '</a>'
				);
				?>
			</li>
			<li><?php esc_html_e( 'Publish your public key fingerprint in at least two independent places: a DNS TXT record, Nostr profile, GitHub Gist, Keybase proof, or a static page on a different server you control.', 'archiviotor' ); ?></li>
			<li><?php esc_html_e( 'Enable Strict Containment Mode if your readers use Tor Browser at the Safest security level — it removes JavaScript from the verification badge so the badge is visible with JS disabled.', 'archiviotor' ); ?></li>
			<li><?php esc_html_e( 'Confirm that WordPress identity signal suppression is enabled in Settings (it is on by default for new installs). This closes author enumeration via /?author=N, removes the REST user list, and strips oEmbed discovery headers — three WordPress defaults that expose account names and confirm the server is running WordPress.', 'archiviotor' ); ?></li>
			<li><?php esc_html_e( 'Enable HMAC Integrity Mode to protect the tamper-detection hash from database-level modification.', 'archiviotor' ); ?></li>
			<li>
				<?php esc_html_e( 'Keep the manifest endpoint disabled (default) unless you have a specific archival need and understand the exposure it creates — see below.', 'archiviotor' ); ?>
			</li>
			<li>
				<?php
				printf(
					/* translators: %s: link to key registry */
					esc_html__( 'If a key is ever compromised, immediately mark it as revoked in the %s and re-sign posts with a new key.', 'archiviotor' ),
					'<a href="' . esc_url( $registry_url ) . '">' . esc_html__( 'Key Registry', 'archiviotor' ) . '</a>'
				);
				?>
			</li>
		</ol>

	</div>
	<?php
}
