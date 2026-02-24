/**
 * ArchivioTOR Admin JS
 *
 * Handles: Key Generator page, Sign Posts page, Verify Posts page, Dashboard status.
 * Uses @noble/ed25519 v2 async API.
 *
 * Security note: Private keys are handled only in JavaScript memory (Uint8Array).
 * Session persistence uses AES-GCM encryption via WebCrypto — the private key is
 * re-encrypted with a random 256-bit wrap key before being stored in sessionStorage.
 * Both the encrypted blob and the wrap key live in sessionStorage and die when the
 * tab closes. Private keys are never transmitted to the server.
 *
 * The JSON export path stores the raw private key in a user-controlled file.
 * Handle that file with appropriate care (encrypted vault, offline storage).
 */
( function ( $ ) {
	'use strict';

	var ed = window.nobleEd25519;

	if ( ! ed ) {
		return; // noble-ed25519 not available; stub was injected by PHP.
	}

	function toHex( u8 ) { return ed.etc.bytesToHex( u8 ); }
	function fromHex( h ) { return ed.etc.hexToBytes( h ); }

	// Shared key state — in memory only. sessionStorage holds an AES-GCM
	// encrypted copy for same-tab page navigation convenience.
	var sharedPrivKey = null; // Uint8Array | null
	var sharedPubKey  = null; // Uint8Array | null

	// =========================================================================
	//  SESSION STORAGE — AES-GCM encrypted key persistence
	//
	//  SESSION_ENC  — AES-GCM ciphertext of the 32-byte private key (hex)
	//  SESSION_IV   — 12-byte IV (hex)
	//  SESSION_WRAP — 32-byte random AES wrap key (hex)
	//
	//  All three die when the tab closes. The blob and wrap key are only
	//  meaningful together — neither is useful on its own.
	// =========================================================================

	var SESSION_ENC  = 'archiviotor_privkey_enc';
	var SESSION_IV   = 'archiviotor_privkey_iv';
	var SESSION_WRAP = 'archiviotor_session_wrap';

	async function getOrCreateWrapKey() {
		var stored;
		try { stored = sessionStorage.getItem( SESSION_WRAP ); } catch ( e ) {}
		if ( stored && /^[0-9a-f]{64}$/i.test( stored ) ) {
			return crypto.subtle.importKey(
				'raw', fromHex( stored ), { name: 'AES-GCM' }, false, [ 'encrypt', 'decrypt' ]
			);
		}
		var raw = crypto.getRandomValues( new Uint8Array( 32 ) );
		var key = await crypto.subtle.importKey(
			'raw', raw, { name: 'AES-GCM' }, false, [ 'encrypt', 'decrypt' ]
		);
		try { sessionStorage.setItem( SESSION_WRAP, toHex( raw ) ); } catch ( e ) {}
		raw.fill( 0 );
		return key;
	}

	async function saveKeyToSession( privBytes ) {
		if ( ! privBytes ) { return; }
		try {
			var wrapKey = await getOrCreateWrapKey();
			var iv      = crypto.getRandomValues( new Uint8Array( 12 ) );
			var enc     = await crypto.subtle.encrypt( { name: 'AES-GCM', iv: iv }, wrapKey, privBytes );
			sessionStorage.setItem( SESSION_ENC, toHex( new Uint8Array( enc ) ) );
			sessionStorage.setItem( SESSION_IV,  toHex( iv ) );
		} catch ( e ) {
			console.warn( 'ArchivioTOR: could not persist key to sessionStorage:', e );
		}
	}

	async function loadKeyFromSession() {
		var encHex, ivHex, wrapHex;
		try {
			encHex  = sessionStorage.getItem( SESSION_ENC );
			ivHex   = sessionStorage.getItem( SESSION_IV );
			wrapHex = sessionStorage.getItem( SESSION_WRAP );
		} catch ( e ) { return null; }
		if ( ! encHex || ! ivHex || ! wrapHex ) { return null; }
		if ( ! /^[0-9a-f]+$/i.test( encHex ) ||
		     ! /^[0-9a-f]{24}$/i.test( ivHex ) ||
		     ! /^[0-9a-f]{64}$/i.test( wrapHex ) ) {
			clearSession();
			return null;
		}
		try {
			var wrapKey = await crypto.subtle.importKey(
				'raw', fromHex( wrapHex ), { name: 'AES-GCM' }, false, [ 'decrypt' ]
			);
			var dec = await crypto.subtle.decrypt(
				{ name: 'AES-GCM', iv: fromHex( ivHex ) }, wrapKey, fromHex( encHex )
			);
			return new Uint8Array( dec );
		} catch ( e ) {
			clearSession();
			return null;
		}
	}

	function clearSession() {
		try {
			sessionStorage.removeItem( SESSION_ENC );
			sessionStorage.removeItem( SESSION_IV );
			sessionStorage.removeItem( SESSION_WRAP );
		} catch ( e ) {}
	}

	// =========================================================================
	//  Utility helpers
	// =========================================================================

	async function fingerprint( pubHex ) {
		var buf  = fromHex( pubHex );
		var hash = await crypto.subtle.digest( 'SHA-256', buf );
		return toHex( new Uint8Array( hash ) ).slice( 0, 40 );
	}

	/**
	 * Import and validate a key pair from a parsed JSON object.
	 * Throws on failure.
	 */
	async function importKeyFromObject( obj ) {
		if ( ! obj.privateKey || ! obj.publicKey ) {
			throw new Error( 'Missing privateKey or publicKey.' );
		}
		if ( obj.version && obj.version !== 'archiviotor-v1' ) {
			throw new Error( 'Unknown format: ' + obj.version );
		}
		if ( ! /^[0-9a-f]{64}$/i.test( obj.privateKey ) ) {
			throw new Error( 'privateKey must be 64 hex characters.' );
		}
		if ( ! /^[0-9a-f]{64}$/i.test( obj.publicKey ) ) {
			throw new Error( 'publicKey must be 64 hex characters.' );
		}
		var priv    = fromHex( obj.privateKey );
		var derived = await ed.getPublicKeyAsync( priv );
		if ( toHex( derived ) !== obj.publicKey.toLowerCase() ) {
			throw new Error( 'Public key does not match private key.' );
		}
		sharedPrivKey = priv;
		sharedPubKey  = derived;
	}

	function attachCopyBtn( btnSelector, getTextFn ) {
		$( document ).on( 'click', btnSelector, function () {
			var text = getTextFn( this );
			if ( ! text ) { return; }
			navigator.clipboard.writeText( text ).then( function () {
				var $b = $( this ), orig = $b.text();
				$b.text( '\u2714 Copied!' ).addClass( 'at-copied' );
				setTimeout( function () { $b.text( orig ).removeClass( 'at-copied' ); }, 1600 );
			}.bind( this ) );
		} );
	}

	// =========================================================================
	//  DASHBOARD: system status checks
	// =========================================================================

	if ( $( '#at-webcrypto-status' ).length ) {
		var wcEl = document.getElementById( 'at-webcrypto-status' );
		var edEl = document.getElementById( 'at-ed-status' );
		var rsEl = document.getElementById( 'at-rest-status' );

		if ( window.crypto && window.crypto.subtle ) {
			wcEl.innerHTML = '<span class="at-ok">\u2714 Available</span>';
		} else {
			wcEl.innerHTML = '<span class="at-warn">\u2718 Unavailable \u2014 check HTTPS config</span>';
		}

		if ( window.nobleEd25519 && typeof window.nobleEd25519.signAsync === 'function' ) {
			edEl.innerHTML = '<span class="at-ok">\u2714 Loaded (v2 async API)</span>';
		} else {
			edEl.innerHTML = '<span class="at-warn">\u2718 Not loaded</span>';
		}

		var dashData    = ( typeof ArchivioTOR_Dashboard !== 'undefined' ) ? ArchivioTOR_Dashboard : {};
		var restMetaUrl = dashData.restMetaUrl || '';

		if ( restMetaUrl ) {
			fetch( restMetaUrl, { credentials: 'same-origin' } )
				.then( function ( r ) {
					rsEl.innerHTML = ( r.ok || r.status === 404 )
						? '<span class="at-ok">\u2714 Reachable</span>'
						: '<span class="at-warn">\u26A0 HTTP ' + parseInt( r.status, 10 ) + '</span>';
				} )
				.catch( function () {
					rsEl.innerHTML = '<span class="at-warn">\u2718 Unreachable</span>';
				} );
		} else {
			rsEl.innerHTML = '<span class="at-warn">\u26A0 URL not configured</span>';
		}
	}

	// =========================================================================
	//  KEY GENERATOR PAGE
	// =========================================================================

	var kgPrivKey   = null;
	var kgPubKey    = null;
	var kgPrivShown = false;

	function kgStatus( msg, type ) {
		type = type || 'info';
		var el = document.getElementById( 'kg-status' );
		if ( ! el ) { return; }
		el.textContent = msg;
		el.className   = 'at-kg-status at-kg-' + type;
	}

	function kgMarkStep( n ) {
		[ 1, 2, 3 ].forEach( function ( i ) {
			var el = document.getElementById( 'at-step-' + i );
			if ( el ) {
				el.classList.toggle( 'at-step-done', i <= n );
			}
		} );
	}

	async function kgDisplayKeys( priv, pub ) {
		kgPrivKey   = priv;
		kgPubKey    = pub;
		kgPrivShown = false;

		var privHex = toHex( priv );
		var pubHex  = toHex( pub );
		var fp      = await fingerprint( pubHex );

		var $privEl = $( '#kg-priv-display' );
		$privEl.text( '\u2588'.repeat( 64 ) ).attr( 'data-real', privHex );
		$( '#kg-pub-display' ).text( pubHex );
		$( '#kg-fp-display' ).text( fp );
		$( '#kg-toggle-priv' ).text( '\uD83D\uDC41 Show' );
		$( '#kg-key-panel' ).show();
		kgMarkStep( 2 );
	}

	$( '#kg-generate' ).on( 'click', async function () {
		$( this ).prop( 'disabled', true ).text( 'Generating\u2026' );
		kgStatus( 'Generating Ed25519 key pair\u2026', 'info' );
		try {
			var priv = ed.utils.randomSecretKey();
			var pub  = await ed.getPublicKeyAsync( priv );
			await kgDisplayKeys( priv, pub );
			kgStatus( '\u2714 New key pair generated. Export or save it before leaving this page.', 'ok' );
		} catch ( e ) {
			kgStatus( '\u2718 Generation failed: ' + e.message, 'error' );
		}
		$( this ).prop( 'disabled', false ).text( '\u26A1 Generate New Key Pair' );
	} );

	$( '#kg-toggle-priv' ).on( 'click', function () {
		if ( ! kgPrivKey ) { return; }
		kgPrivShown = ! kgPrivShown;
		var $el = $( '#kg-priv-display' );
		if ( kgPrivShown ) {
			$el.text( $el.attr( 'data-real' ) );
			$( this ).text( '\uD83D\uDE48 Hide' );
		} else {
			$el.text( '\u2588'.repeat( 64 ) );
			$( this ).text( '\uD83D\uDC41 Show' );
		}
	} );

	attachCopyBtn( '#kg-copy-priv', function () { return $( '#kg-priv-display' ).attr( 'data-real' ) || ''; } );
	attachCopyBtn( '#kg-copy-pub',  function () { return $( '#kg-pub-display' ).text(); } );
	attachCopyBtn( '#kg-copy-fp',   function () { return $( '#kg-fp-display' ).text(); } );

	$( '#kg-save-storage' ).on( 'click', async function () {
		if ( ! kgPrivKey ) { kgStatus( 'No key to save \u2014 generate one first.', 'warn' ); return; }
		sharedPrivKey = kgPrivKey;
		sharedPubKey  = kgPubKey;
		await saveKeyToSession( sharedPrivKey );
		kgMarkStep( 3 );
		kgStatus( '\u2714 Key saved to session storage. The Sign Posts page will load it automatically. Key will not persist after the tab is closed.', 'ok' );
	} );

	$( '#kg-export-json' ).on( 'click', function () {
		if ( ! kgPrivKey ) { kgStatus( 'No key to export.', 'warn' ); return; }
		var privHex = toHex( kgPrivKey );
		var pubHex  = toHex( kgPubKey );
		var blob = new Blob( [ JSON.stringify( {
			version:    'archiviotor-v1',
			privateKey: privHex,
			publicKey:  pubHex,
			exported:   new Date().toISOString(),
			warning:    'KEEP THIS FILE SECRET. Never share your private key.',
		}, null, 2 ) ], { type: 'application/json' } );
		var a    = document.createElement( 'a' );
		a.href   = URL.createObjectURL( blob );
		a.download = 'archiviotor-keypair-' + pubHex.slice( 0, 8 ) + '.json';
		a.click();
		URL.revokeObjectURL( a.href );
		kgMarkStep( 3 );
		kgStatus( '\u2714 Key file exported. Store it securely.', 'ok' );
	} );

	$( '#kg-wipe' ).on( 'click', function () {
		if ( ! confirm( 'Wipe all key material from this page\'s memory?\n\nMake sure you have exported or saved it first.' ) ) { return; }
		if ( kgPrivKey ) { kgPrivKey.fill( 0 ); }
		kgPrivKey = null; kgPubKey = null;
		clearSession();
		$( '#kg-priv-display' ).text( '(wiped)' ).attr( 'data-real', '' );
		$( '#kg-pub-display' ).text( '(wiped)' );
		$( '#kg-fp-display' ).text( '\u2014' );
		$( '#kg-key-panel' ).hide();
		kgMarkStep( 0 );
		kgStatus( 'Key material wiped from memory and session storage.', 'warn' );
	} );

	$( '#kg-import-json' ).on( 'click', function () {
		var input  = document.createElement( 'input' );
		input.type = 'file';
		input.accept = '.json,application/json';
		input.onchange = async function ( e ) {
			var file = e.target.files[ 0 ];
			if ( ! file ) { return; }
			kgStatus( 'Reading file\u2026', 'info' );
			try {
				var obj = JSON.parse( await file.text() );
				await importKeyFromObject( obj );
				await kgDisplayKeys( sharedPrivKey, sharedPubKey );
				kgStatus( '\u2714 Key pair imported and validated from file.', 'ok' );
			} catch ( err ) {
				kgStatus( '\u2718 Import failed: ' + err.message, 'error' );
			}
		};
		input.click();
	} );

	$( '#kg-load-storage' ).on( 'click', async function () {
		var priv = await loadKeyFromSession();
		if ( priv ) {
			sharedPrivKey = priv;
			sharedPubKey  = await ed.getPublicKeyAsync( priv );
			await kgDisplayKeys( sharedPrivKey, sharedPubKey );
			kgStatus( '\u2714 Key pair restored from session storage.', 'ok' );
		} else {
			kgStatus( '\u26A0 No saved key found in session storage. Generate or import one.', 'warn' );
		}
	} );

	$( '#kg-import-hex' ).on( 'click', function () {
		$( '#kg-hex-panel' ).show();
		$( '#kg-hex-input' ).focus();
	} );
	$( '#kg-cancel-hex' ).on( 'click', function () {
		$( '#kg-hex-panel' ).hide();
		$( '#kg-hex-input' ).val( '' );
	} );
	$( '#kg-do-import-hex' ).on( 'click', async function () {
		var hex = $( '#kg-hex-input' ).val().trim().toLowerCase();
		if ( ! /^[0-9a-f]{64}$/.test( hex ) ) {
			kgStatus( '\u2718 Invalid: expected exactly 64 hex characters.', 'error' );
			return;
		}
		$( this ).prop( 'disabled', true );
		kgStatus( 'Deriving public key\u2026', 'info' );
		try {
			var priv = fromHex( hex );
			var pub  = await ed.getPublicKeyAsync( priv );
			await kgDisplayKeys( priv, pub );
			$( '#kg-hex-panel' ).hide();
			$( '#kg-hex-input' ).val( '' );
			kgStatus( '\u2714 Key pair derived and loaded.', 'ok' );
		} catch ( e ) {
			kgStatus( '\u2718 Derivation failed: ' + e.message, 'error' );
		}
		$( this ).prop( 'disabled', false );
	} );

	// Standalone verifier on the Key Generator page.
	$( '#kg-fill-test' ).on( 'click', async function () {
		if ( ! kgPrivKey ) { kgStatus( 'Load or generate a key first.', 'warn' ); return; }
		var msg = 'archiviotor-v1\nTest post #1\nTest Post Title\ntest-post\nThis is the post content.\n2024-01-01 00:00:00';
		var sig = await ed.signAsync( new TextEncoder().encode( msg ), kgPrivKey );
		$( '#kg-v-message' ).val( msg );
		$( '#kg-v-pubkey' ).val( toHex( kgPubKey ) );
		$( '#kg-v-signature' ).val( toHex( sig ) );
		kgStatus( 'Test data filled \u2014 click Verify Signature to confirm.', 'info' );
	} );

	$( '#kg-do-verify' ).on( 'click', async function () {
		var msg    = $( '#kg-v-message' ).val().trim();
		var pubHex = $( '#kg-v-pubkey' ).val().trim().toLowerCase();
		var sigHex = $( '#kg-v-signature' ).val().trim().toLowerCase();
		var $res   = $( '#kg-verify-result' );

		$res.hide();
		if ( ! msg || ! pubHex || ! sigHex ) {
			kgStatus( 'Fill in all three fields before verifying.', 'warn' ); return;
		}
		if ( ! /^[0-9a-f]{64}$/.test( pubHex ) )  { kgStatus( 'Public key must be 64 hex chars.', 'error' ); return; }
		if ( ! /^[0-9a-f]{128}$/.test( sigHex ) ) { kgStatus( 'Signature must be 128 hex chars.', 'error' ); return; }

		$( this ).prop( 'disabled', true );
		kgStatus( 'Verifying\u2026', 'info' );
		try {
			var valid = await ed.verifyAsync( fromHex( sigHex ), new TextEncoder().encode( msg ), fromHex( pubHex ) );
			$res.show().removeClass( 'at-vr-ok at-vr-fail' )
				.addClass( valid ? 'at-vr-ok' : 'at-vr-fail' )
				.text( valid
					? '\u2714 SIGNATURE VALID \u2014 This message was signed by the holder of this public key.'
					: '\u2718 SIGNATURE INVALID \u2014 The message, public key, or signature does not match.' );
			kgStatus( valid ? '\u2714 Signature verified.' : '\u2718 Signature invalid.', valid ? 'ok' : 'error' );
		} catch ( e ) {
			$res.show().removeClass( 'at-vr-ok at-vr-fail' ).addClass( 'at-vr-fail' )
				.text( '\u2718 Error: ' + e.message );
			kgStatus( '\u2718 Verification error.', 'error' );
		}
		$( this ).prop( 'disabled', false );
	} );

	// =========================================================================
	//  SIGN POSTS PAGE — key management strip
	// =========================================================================

	function signPageStatus( msg, type ) {
		type = type || 'info';
		var colours = { ok: '#2ecc71', error: '#e74c3c', info: '#3498db', warn: '#f39c12' };
		$( '#at-key-status' ).css( 'color', colours[ type ] || colours.info ).text( msg );
	}

	async function updateSignPageKeyUI( msg ) {
		var has = !! sharedPrivKey;
		$( '#at-export-key, #at-clear-key' ).prop( 'disabled', ! has );
		if ( has ) {
			var pubHex = toHex( sharedPubKey );
			var fp     = await fingerprint( pubHex );
			$( '#at-pubkey-display' ).text( pubHex );
			$( '#at-fingerprint-display' ).text( fp );
			$( '#at-key-display' ).show();
			signPageStatus( msg || '\u2714 Key loaded \u2014 ready to sign.', 'ok' );
		} else {
			$( '#at-key-display' ).hide();
			signPageStatus( msg || 'No key loaded. Generate or import a key pair.', 'info' );
		}
	}

	$( '#at-gen-persistent' ).on( 'click', async function () {
		$( this ).prop( 'disabled', true ).text( 'Generating\u2026' );
		try {
			sharedPrivKey = ed.utils.randomSecretKey();
			sharedPubKey  = await ed.getPublicKeyAsync( sharedPrivKey );
			await saveKeyToSession( sharedPrivKey );
			await updateSignPageKeyUI( '\u2714 New key pair generated and saved to session storage.' );
		} catch ( e ) {
			signPageStatus( '\u2718 Error: ' + e.message, 'error' );
		}
		$( this ).prop( 'disabled', false ).text( '\u26A1 Generate New Key' );
	} );

	$( '#at-load-key' ).on( 'click', async function () {
		var priv = await loadKeyFromSession();
		if ( priv ) {
			sharedPrivKey = priv;
			sharedPubKey  = await ed.getPublicKeyAsync( priv );
			await updateSignPageKeyUI( '\u2714 Key pair restored from session storage.' );
		} else {
			signPageStatus( '\u26A0 No saved key found in session. Generate one or import from a key file.', 'warn' );
		}
	} );

	$( '#at-import-key' ).on( 'click', function () {
		var input  = document.createElement( 'input' );
		input.type = 'file';
		input.accept = '.json,application/json';
		input.onchange = async function ( e ) {
			var file = e.target.files[ 0 ];
			if ( ! file ) { return; }
			try {
				var obj = JSON.parse( await file.text() );
				await importKeyFromObject( obj );
				await saveKeyToSession( sharedPrivKey );
				await updateSignPageKeyUI( '\u2714 Key pair imported and validated.' );
			} catch ( err ) {
				signPageStatus( '\u2718 Import failed: ' + err.message, 'error' );
			}
		};
		input.click();
	} );

	$( '#at-export-key' ).on( 'click', function () {
		if ( ! sharedPrivKey ) { return; }
		var privHex = toHex( sharedPrivKey );
		var pubHex  = toHex( sharedPubKey );
		var blob = new Blob( [ JSON.stringify( {
			version:    'archiviotor-v1',
			privateKey: privHex,
			publicKey:  pubHex,
			exported:   new Date().toISOString(),
			warning:    'KEEP THIS FILE SECRET. Never share your private key.',
		}, null, 2 ) ], { type: 'application/json' } );
		var a    = document.createElement( 'a' );
		a.href   = URL.createObjectURL( blob );
		a.download = 'archiviotor-keypair-' + pubHex.slice( 0, 8 ) + '.json';
		a.click();
		URL.revokeObjectURL( a.href );
	} );

	$( '#at-clear-key' ).on( 'click', async function () {
		if ( ! confirm( 'Remove ArchivioTOR key from session storage?\n\nExport it first if you need it again.' ) ) { return; }
		clearSession();
		if ( sharedPrivKey ) { sharedPrivKey.fill( 0 ); }
		sharedPrivKey = null; sharedPubKey = null;
		await updateSignPageKeyUI( 'Key cleared from session storage.' );
	} );

	// =========================================================================
	//  SIGNING CORE
	// =========================================================================

	async function signMessage( message, privKey ) {
		var msgBytes = new TextEncoder().encode( message );
		var sigBytes = await ed.signAsync( msgBytes, privKey );
		var pubBytes = await ed.getPublicKeyAsync( privKey );
		return { signature: toHex( sigBytes ), pubkey: toHex( pubBytes ) };
	}

	async function saveSignature( postId, signature, pubkey, ephemeral ) {
		return new Promise( function ( resolve, reject ) {
			$.post(
				ArchivioTOR.ajaxurl,
				{
					action:    'archiviotor_save_signature',
					nonce:     ArchivioTOR.nonce,
					post_id:   postId,
					signature: signature,
					pubkey:    pubkey,
					ephemeral: ephemeral ? '1' : '0',
				},
				function ( resp ) {
					if ( resp.success ) { resolve( resp.data ); }
					else { reject( new Error( resp.data || 'AJAX error' ) ); }
				}
			).fail( function ( xhr ) {
				reject( new Error( 'HTTP ' + parseInt( xhr.status, 10 ) ) );
			} );
		} );
	}

	async function signOne( $btn, postId, message, ephemeral ) {
		ephemeral = !! ephemeral;
		var $card = $btn.closest( '.at-sign-card' );
		var $st   = $card.find( '.at-sc-sig-row' );
		var privKey;

		if ( ephemeral ) {
			privKey = ed.utils.randomSecretKey();
		} else {
			if ( ! sharedPrivKey ) {
				$st.html( '<span class="at-warn">\u26A0 Load a key first.</span>' );
				return;
			}
			privKey = sharedPrivKey;
		}

		$btn.prop( 'disabled', true ).text( 'Signing\u2026' );
		$st.html( '<span style="color:#888">\u23F3 Signing\u2026</span>' );

		try {
			var result = await signMessage( message, privKey );
			var sig    = result.signature;
			var pubkey = result.pubkey;
			await saveSignature( postId, sig, pubkey, ephemeral );
			var short = pubkey.slice( 0, 12 ) + '\u2026' + pubkey.slice( -8 );
			$st.html(
				'<span class="at-ok at-sc-sig-status">\u2714 Signed</span>'
				+ ( ephemeral ? ' <span class="at-eph-tag">ephemeral</span>' : '' )
				+ ' <code class="at-sc-pubkey" title="' + pubkey + '">' + short + '</code>'
			);
			$card.addClass( 'is-signed' );
			if ( ! $card.find( '.at-clear-one' ).length ) {
				$btn.after(
					' <button class="button at-sign-eph" data-post-id="' + parseInt( postId, 10 )
					+ '" data-message="' + $btn.data( 'message' ) + '">Ephemeral</button>'
					+ ' <button class="button at-clear-one" data-post-id="' + parseInt( postId, 10 ) + '">Clear</button>'
				);
			}
		} catch ( e ) {
			$st.html( '<span class="at-fail">\u2718 ' + e.message + '</span>' );
		}

		$btn.prop( 'disabled', false ).text( 'Sign' );
	}

	$( document ).on( 'click', '.at-sign-one', function () {
		signOne( $( this ), $( this ).data( 'post-id' ), $( this ).data( 'message' ), false );
	} );
	$( document ).on( 'click', '.at-sign-eph', function () {
		signOne( $( this ), $( this ).data( 'post-id' ), $( this ).data( 'message' ), true );
	} );
	$( document ).on( 'click', '.at-clear-one', function () {
		var $btn = $( this );
		var pid  = parseInt( $btn.data( 'post-id' ), 10 );
		if ( ! confirm( 'Remove signature from post #' + pid + '?' ) ) { return; }
		$.post(
			ArchivioTOR.ajaxurl,
			{ action: 'archiviotor_clear_signature', nonce: ArchivioTOR.nonce, post_id: pid },
			function ( resp ) {
				if ( ! resp.success ) { return; }
				var $card = $btn.closest( '.at-sign-card' );
				$card.removeClass( 'is-signed' );
				$card.find( '.at-sc-sig-row' ).html( '<span class="at-none at-sc-sig-status">\u2014 Unsigned</span>' );
				$btn.siblings( '.at-sign-eph' ).remove();
				$btn.remove();
			}
		);
	} );

	$( document ).on( 'click', '.at-vc-copy-key', function () {
		var key = $( this ).data( 'key' );
		var $b  = $( this ), orig = $b.text();
		navigator.clipboard.writeText( key ).then( function () {
			$b.text( 'Copied!' );
			setTimeout( function () { $b.text( orig ); }, 1500 );
		} );
	} );

	// Bulk select / sign.
	$( '#at-check-all' ).on( 'change', function () {
		$( '.at-post-check' ).prop( 'checked', this.checked );
		$( '#at-sign-selected' ).prop( 'disabled', ! this.checked );
	} );
	$( document ).on( 'change', '.at-post-check', function () {
		$( '#at-sign-selected' ).prop( 'disabled', ! $( '.at-post-check:checked' ).length );
		if ( ! this.checked ) { $( '#at-check-all' ).prop( 'checked', false ); }
	} );

	$( '#at-sign-selected' ).on( 'click', async function () {
		var ephemeral = $( '#at-ephemeral-bulk' ).is( ':checked' );
		if ( ! ephemeral && ! sharedPrivKey ) {
			$( '#at-bulk-status' ).css( 'color', '#f39c12' ).text( '\u26A0 Load a key first, or enable ephemeral mode.' );
			return;
		}
		var $checks = $( '.at-post-check:checked' );
		var total   = $checks.length;
		if ( ! total ) { return; }
		$( this ).prop( 'disabled', true );
		var done = 0, errors = 0;
		var checks = $checks.toArray();
		for ( var i = 0; i < checks.length; i++ ) {
			var pid  = $( checks[ i ] ).val();
			var msg  = $( '.at-sign-card[data-post-id="' + pid + '"]' ).data( 'message' );
			var $btn = $( '.at-sign-card[data-post-id="' + pid + '"] .at-sign-one' );
			try { await signOne( $btn, pid, msg, ephemeral ); done++; }
			catch ( e ) { errors++; }
			$( '#at-bulk-status' ).css( 'color', '#3498db' )
				.text( 'Signed ' + done + '/' + total + ( errors ? ' (' + errors + ' err)' : '' ) + '\u2026' );
		}
		$( '#at-bulk-status' ).css( 'color', errors ? '#f39c12' : '#2ecc71' )
			.text( '\u2714 Done: ' + done + ( errors ? ', Errors: ' + errors : '' ) );
		$( this ).prop( 'disabled', false );
	} );

	// =========================================================================
	//  VERIFY POSTS PAGE
	// =========================================================================

	$( document ).on( 'click', '.at-client-verify', async function () {
		var $btn = $( this ), $res = $btn.siblings( '.at-verify-result' );
		$btn.prop( 'disabled', true ).text( 'Verifying\u2026' );
		$res.css( 'color', '#888' ).text( '\u2026' );
		try {
			var valid = await ed.verifyAsync(
				fromHex( $btn.data( 'signature' ) ),
				new TextEncoder().encode( $btn.data( 'message' ) ),
				fromHex( $btn.data( 'pubkey' ) )
			);
			$res.css( 'color', valid ? '#2ecc71' : '#e74c3c' ).text( valid ? '\u2714 VALID' : '\u2718 INVALID' );
		} catch ( e ) {
			$res.css( 'color', '#e74c3c' ).text( '\u2718 ' + e.message );
		}
		$btn.prop( 'disabled', false ).text( '\uD83D\uDD0D Verify (Client)' );
	} );

	$( document ).on( 'click', '.at-server-verify', function () {
		var $btn = $( this ), $res = $btn.siblings( '.at-verify-result-server' );
		$btn.prop( 'disabled', true ).text( 'Verifying\u2026' );
		$res.css( 'color', '#888' ).text( '\u2026' );
		$.post(
			ArchivioTOR.ajaxurl,
			{ action: 'archiviotor_server_verify', nonce: ArchivioTOR.nonce, post_id: $btn.data( 'post-id' ) },
			function ( resp ) {
				var ok = resp.success && resp.data.valid;
				$res.css( 'color', ok ? '#2ecc71' : '#e74c3c' )
					.text( ok ? '\u2714 VALID (PHP)' : '\u2718 ' + ( resp.success ? 'INVALID (PHP)' : ( resp.data || 'Error' ) ) );
				$btn.prop( 'disabled', false ).text( '\uD83D\uDDA5 Verify (Server)' );
			}
		).fail( function () {
			$res.css( 'color', '#e74c3c' ).text( '\u2718 AJAX error' );
			$btn.prop( 'disabled', false ).text( '\uD83D\uDDA5 Verify (Server)' );
		} );
	} );

	// =========================================================================
	//  INIT — restore AES-GCM encrypted session key on page load
	// =========================================================================
	$( async function () {
		var priv = await loadKeyFromSession();
		if ( priv ) {
			sharedPrivKey = priv;
			sharedPubKey  = await ed.getPublicKeyAsync( priv );
		}

		if ( $( '#at-key-panel' ).length ) {
			await updateSignPageKeyUI( sharedPrivKey
				? '\u2714 Key pair restored from session storage.'
				: 'No key in session \u2014 generate or import one.'
			);
		}

		if ( $( '#kg-key-panel' ).length && sharedPrivKey ) {
			await kgDisplayKeys( sharedPrivKey, sharedPubKey );
			kgStatus( '\u2714 Key pair restored from session storage.', 'ok' );
		}
	} );

}( jQuery ) );
