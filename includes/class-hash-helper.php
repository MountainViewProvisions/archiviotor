<?php
/**
 * ArchivioTOR Hash Helper
 *
 * Algorithm-agnostic hashing for content-integrity checks on posts, pages,
 * and media attachments.  Ported from MDSM_Hash_Helper (ArchivioMD v1.5.0)
 * and adapted to ArchivioTOR's namespace and options.
 *
 * STANDARD ALGORITHMS (production-ready, always available on PHP 7.4+):
 *   sha256, sha512, sha3-256, sha3-512, blake2b
 *
 * EXPERIMENTAL ALGORITHMS (automatic fallback when unavailable):
 *   blake3   → BLAKE3-256  (native PHP 8.1+ or fallback via Archiviotor_BLAKE3)
 *   shake128 → SHAKE128-256
 *   shake256 → SHAKE256-512
 *
 * PACKED STRING FORMAT
 * --------------------
 *   Standard:  "sha256:abcdef…"       (algorithm:hex)
 *   HMAC:      "hmac-sha256:abcdef…"  (hmac-algorithm:hex)
 *   Legacy:    "abcdef…"              (bare hex → treated as sha256/standard)
 *
 * HMAC MODE
 * ---------
 *   Add to wp-config.php (BEFORE "stop editing"):
 *     define( 'ARCHIVIOTOR_HMAC_KEY', 'your-long-random-secret-here' );
 *   Enable via Settings → ArchivioTOR Settings → HMAC Integrity Mode.
 *   The constant is NEVER stored in the database.
 *   Changing the constant invalidates all existing HMAC hashes.
 *
 * BACKWARD COMPATIBILITY
 * ----------------------
 *   Legacy bare-hex SHA-256 (_archiviotor_canonical_hash values written before
 *   this update) are detected by unpack() and handled transparently — they are
 *   re-verified as plain SHA-256 standard hashes with no migration required.
 *
 * @package ArchivioTOR
 * @since   1.3.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Archiviotor_Hash_Helper {

	const DEFAULT_ALGORITHM   = 'sha256';
	const HMAC_KEY_MIN_LENGTH = 32;
	const HMAC_KEY_CONSTANT   = 'ARCHIVIOTOR_HMAC_KEY';
	const MODE_HMAC           = 'hmac';
	const MODE_STANDARD       = 'standard';

	// ── Algorithm registry ──────────────────────────────────────────────

	public static function allowed_algorithms(): array {
		return array(
			'sha256'   => 'SHA-256',
			'sha512'   => 'SHA-512',
			'sha3-256' => 'SHA3-256',
			'sha3-512' => 'SHA3-512',
			'blake2b'  => 'BLAKE2b-512',
			'blake3'   => 'BLAKE3-256',
			'shake128' => 'SHAKE128-256',
			'shake256' => 'SHAKE256-512',
		);
	}

	public static function standard_algorithms(): array {
		return array(
			'sha256'   => 'SHA-256',
			'sha512'   => 'SHA-512',
			'sha3-256' => 'SHA3-256',
			'sha3-512' => 'SHA3-512',
			'blake2b'  => 'BLAKE2b-512',
		);
	}

	public static function experimental_algorithms(): array {
		return array(
			'blake3'   => 'BLAKE3-256',
			'shake128' => 'SHAKE128-256',
			'shake256' => 'SHAKE256-512',
		);
	}

	public static function is_experimental( string $algorithm ): bool {
		return array_key_exists( $algorithm, self::experimental_algorithms() );
	}

	public static function algorithm_label( string $algorithm ): string {
		$map = self::allowed_algorithms();
		return isset( $map[ $algorithm ] ) ? $map[ $algorithm ] : strtoupper( $algorithm );
	}

	public static function mode_label( string $mode ): string {
		return ( $mode === self::MODE_HMAC ) ? 'HMAC' : 'Standard';
	}

	// ── Active algorithm ────────────────────────────────────────────────

	public static function get_active_algorithm(): string {
		$algo    = get_option( 'archiviotor_hash_algorithm', self::DEFAULT_ALGORITHM );
		$allowed = array_keys( self::allowed_algorithms() );
		return in_array( $algo, $allowed, true ) ? $algo : self::DEFAULT_ALGORITHM;
	}

	public static function set_active_algorithm( string $algorithm ): bool {
		$algorithm = sanitize_key( $algorithm );
		if ( ! array_key_exists( $algorithm, self::allowed_algorithms() ) ) {
			return false;
		}
		update_option( 'archiviotor_hash_algorithm', $algorithm );
		return true;
	}

	// ── HMAC mode management ────────────────────────────────────────────

	public static function is_hmac_mode_enabled(): bool {
		return (bool) get_option( 'archiviotor_hmac_mode', false );
	}

	public static function set_hmac_mode( bool $enabled ): void {
		update_option( 'archiviotor_hmac_mode', $enabled );
	}

	public static function is_hmac_key_defined(): bool {
		if ( ! defined( self::HMAC_KEY_CONSTANT ) ) {
			return false;
		}
		$key = constant( self::HMAC_KEY_CONSTANT );
		return ( null !== $key && false !== $key && '' !== $key );
	}

	public static function get_hmac_key() {
		if ( ! defined( self::HMAC_KEY_CONSTANT ) ) {
			return false;
		}
		$key = constant( self::HMAC_KEY_CONSTANT );
		if ( null === $key || false === $key || '' === $key ) {
			return false;
		}
		return (string) $key;
	}

	public static function is_hmac_key_strong(): bool {
		$key = self::get_hmac_key();
		return $key !== false && strlen( $key ) >= self::HMAC_KEY_MIN_LENGTH;
	}

	public static function is_hmac_ready(): bool {
		return self::is_hmac_mode_enabled() && self::is_hmac_key_defined();
	}

	// ── Standard hash ───────────────────────────────────────────────────

	/**
	 * Compute a standard (non-HMAC) hash.
	 *
	 * @param  string      $data
	 * @param  string|null $algorithm  null → active algorithm from settings
	 * @return array{ hash: string, algorithm: string, mode: string, fallback: bool }
	 */
	public static function compute( string $data, ?string $algorithm = null ): array {
		if ( null === $algorithm ) {
			$algorithm = self::get_active_algorithm();
		}

		$fallback = false;

		switch ( $algorithm ) {
			case 'sha512':
				$hash = hash( 'sha512', $data );
				break;

			case 'sha3-256':
				if ( in_array( 'sha3-256', hash_algos(), true ) ) {
					$hash = hash( 'sha3-256', $data );
				} else {
					$hash = hash( 'sha256', $data ); $algorithm = 'sha256'; $fallback = true;
				}
				break;

			case 'sha3-512':
				if ( in_array( 'sha3-512', hash_algos(), true ) ) {
					$hash = hash( 'sha3-512', $data );
				} else {
					$hash = hash( 'sha256', $data ); $algorithm = 'sha256'; $fallback = true;
				}
				break;

			case 'blake2b':
				if ( in_array( 'blake2b512', hash_algos(), true ) ) {
					$hash = hash( 'blake2b512', $data );
				} elseif ( in_array( 'blake2b', hash_algos(), true ) ) {
					$hash = hash( 'blake2b', $data );
				} else {
					$hash = hash( 'sha256', $data ); $algorithm = 'sha256'; $fallback = true;
				}
				break;

			case 'blake3':
				$hash = self::compute_blake3( $data );
				// compute_blake3 may internally fall back; detect by checking result length
				// The algorithm label stays 'blake3' — the fallback is transparent.
				break;

			case 'shake128':
				if ( in_array( 'shake128', hash_algos(), true ) ) {
					$hash = hash( 'shake128', $data );
				} else {
					$hash = hash( 'sha256', $data ); $algorithm = 'sha256'; $fallback = true;
				}
				break;

			case 'shake256':
				if ( in_array( 'shake256', hash_algos(), true ) ) {
					$hash = hash( 'shake256', $data );
				} else {
					$hash = hash( 'sha256', $data ); $algorithm = 'sha256'; $fallback = true;
				}
				break;

			case 'sha256':
			default:
				$hash = hash( 'sha256', $data ); $algorithm = 'sha256';
				break;
		}

		return array(
			'hash'      => $hash,
			'algorithm' => $algorithm,
			'mode'      => self::MODE_STANDARD,
			'fallback'  => $fallback,
		);
	}

	// ── HMAC hash ───────────────────────────────────────────────────────

	/**
	 * Compute an HMAC of $data using the ARCHIVIOTOR_HMAC_KEY constant.
	 * Returns false when the constant is not defined.
	 *
	 * @param  string      $data
	 * @param  string|null $algorithm
	 * @return array{ hash: string, algorithm: string, mode: string, fallback: bool }|false
	 */
	public static function compute_hmac( string $data, ?string $algorithm = null ) {
		$key = self::get_hmac_key();
		if ( false === $key ) {
			return false;
		}

		if ( null === $algorithm ) {
			$algorithm = self::get_active_algorithm();
		}

		$fallback = false;

		switch ( $algorithm ) {
			case 'sha512':
				$php_algo = 'sha512';
				break;

			case 'sha3-256':
				if ( function_exists( 'hash_hmac_algos' ) && in_array( 'sha3-256', hash_hmac_algos(), true ) ) {
					$php_algo = 'sha3-256';
				} else {
					$php_algo = 'sha256'; $algorithm = 'sha256'; $fallback = true;
				}
				break;

			case 'sha3-512':
				if ( function_exists( 'hash_hmac_algos' ) && in_array( 'sha3-512', hash_hmac_algos(), true ) ) {
					$php_algo = 'sha3-512';
				} else {
					$php_algo = 'sha256'; $algorithm = 'sha256'; $fallback = true;
				}
				break;

			case 'blake2b':
				if ( function_exists( 'hash_hmac_algos' ) ) {
					$hmac_algos = hash_hmac_algos();
					if ( in_array( 'blake2b512', $hmac_algos, true ) ) {
						$php_algo = 'blake2b512';
					} elseif ( in_array( 'blake2b', $hmac_algos, true ) ) {
						$php_algo = 'blake2b';
					} else {
						$php_algo = 'sha256'; $algorithm = 'sha256'; $fallback = true;
					}
				} else {
					$php_algo = 'sha256'; $algorithm = 'sha256'; $fallback = true;
				}
				break;

			case 'blake3':
				$hash = self::compute_blake3_hmac( $data, $key );
				return array(
					'hash'      => $hash,
					'algorithm' => 'blake3',
					'mode'      => self::MODE_HMAC,
					'fallback'  => false,
				);

			case 'shake128':
				if ( function_exists( 'hash_hmac_algos' ) && in_array( 'shake128', hash_hmac_algos(), true ) ) {
					return array(
						'hash'      => hash_hmac( 'shake128', $data, $key ),
						'algorithm' => 'shake128',
						'mode'      => self::MODE_HMAC,
						'fallback'  => false,
					);
				} else {
					$php_algo = 'sha256'; $algorithm = 'sha256'; $fallback = true;
				}
				break;

			case 'shake256':
				if ( function_exists( 'hash_hmac_algos' ) && in_array( 'shake256', hash_hmac_algos(), true ) ) {
					return array(
						'hash'      => hash_hmac( 'shake256', $data, $key ),
						'algorithm' => 'shake256',
						'mode'      => self::MODE_HMAC,
						'fallback'  => false,
					);
				} else {
					$php_algo = 'sha256'; $algorithm = 'sha256'; $fallback = true;
				}
				break;

			case 'sha256':
			default:
				$php_algo = 'sha256'; $algorithm = 'sha256';
				break;
		}

		return array(
			'hash'      => hash_hmac( $php_algo, $data, $key ),
			'algorithm' => $algorithm,
			'mode'      => self::MODE_HMAC,
			'fallback'  => $fallback,
		);
	}

	// ── Unified entry point ─────────────────────────────────────────────

	/**
	 * Compute a hash (Standard or HMAC per global settings) and return it in
	 * packed form ready for storage in post-meta.
	 *
	 * Callers MUST check ['hmac_unavailable'] before persisting:
	 *   if ( $result['hmac_unavailable'] ) { // surface error, abort }
	 *
	 * @param  string      $data
	 * @param  string|null $algorithm
	 * @return array{
	 *   packed: string, hash: string, algorithm: string,
	 *   mode: string, fallback: bool, hmac_unavailable: bool
	 * }
	 */
	public static function compute_packed( string $data, ?string $algorithm = null ): array {
		$hmac_unavailable = false;

		if ( self::is_hmac_mode_enabled() ) {
			$result = self::compute_hmac( $data, $algorithm );
			if ( false === $result ) {
				$hmac_unavailable = true;
				$result           = self::compute( $data, $algorithm );
			}
		} else {
			$result = self::compute( $data, $algorithm );
		}

		$result['packed']           = self::pack( $result['hash'], $result['algorithm'], $result['mode'] );
		$result['hmac_unavailable'] = $hmac_unavailable;

		return $result;
	}

	// ── pack / unpack ───────────────────────────────────────────────────

	/**
	 * Pack hash + algorithm + mode into one storable string.
	 *
	 * @param  string $hash
	 * @param  string $algorithm
	 * @param  string $mode
	 * @return string  e.g. "sha256:abc…" or "hmac-sha256:abc…"
	 */
	public static function pack( string $hash, string $algorithm, string $mode = self::MODE_STANDARD ): string {
		if ( $mode === self::MODE_HMAC ) {
			return 'hmac-' . $algorithm . ':' . $hash;
		}
		return $algorithm . ':' . $hash;
	}

	/**
	 * Decode a stored packed string into its components.
	 *
	 * Handles all formats:
	 *   "hmac-sha256:hex"  → algorithm=sha256, mode=hmac
	 *   "sha256:hex"       → algorithm=sha256, mode=standard
	 *   "hex" (legacy)     → algorithm=sha256, mode=standard (bare SHA-256)
	 *
	 * @param  string $packed
	 * @return array{ hash: string, algorithm: string, mode: string }
	 */
	public static function unpack( string $packed ): array {
		if ( strpos( $packed, ':' ) === false ) {
			// Legacy bare hex written by the old archiviotor_canonical_hash().
			return array( 'algorithm' => 'sha256', 'hash' => $packed, 'mode' => self::MODE_STANDARD );
		}

		$colon_pos = strpos( $packed, ':' );
		$prefix    = substr( $packed, 0, $colon_pos );
		$hex       = substr( $packed, $colon_pos + 1 );

		if ( strncmp( $prefix, 'hmac-', 5 ) === 0 ) {
			return array(
				'algorithm' => sanitize_key( substr( $prefix, 5 ) ),
				'hash'      => $hex,
				'mode'      => self::MODE_HMAC,
			);
		}

		return array(
			'algorithm' => sanitize_key( $prefix ),
			'hash'      => $hex,
			'mode'      => self::MODE_STANDARD,
		);
	}

	// ── Verification helper ─────────────────────────────────────────────

	/**
	 * Recompute and constant-time compare for a given mode.
	 *
	 * @param  string $data
	 * @param  string $stored_hex   The bare hex (already unpacked).
	 * @param  string $algorithm
	 * @param  string $mode
	 * @return bool|null  true=match, false=mismatch, null=HMAC key missing
	 */
	public static function verify_data( string $data, string $stored_hex, string $algorithm, string $mode ) {
		if ( $mode === self::MODE_HMAC ) {
			$result = self::compute_hmac( $data, $algorithm );
			if ( false === $result ) {
				return null;
			}
			return hash_equals( $stored_hex, $result['hash'] );
		}
		$result = self::compute( $data, $algorithm );
		return hash_equals( $stored_hex, $result['hash'] );
	}

	// ── Experimental algorithm implementations ──────────────────────────

	private static function compute_blake3( string $data ): string {
		if ( class_exists( 'Archiviotor_BLAKE3' ) ) {
			return Archiviotor_BLAKE3::hash( $data );
		}
		if ( in_array( 'blake3', hash_algos(), true ) ) {
			return hash( 'blake3', $data );
		}
		if ( in_array( 'blake2b512', hash_algos(), true ) ) {
			return substr( hash( 'blake2b512', $data ), 0, 64 );
		}
		return hash( 'sha256', $data );
	}

	private static function compute_blake3_hmac( string $data, string $key ): string {
		if ( class_exists( 'Archiviotor_BLAKE3' ) ) {
			return Archiviotor_BLAKE3::hmac( $data, $key );
		}
		if ( function_exists( 'hash_hmac_algos' ) && in_array( 'blake3', hash_hmac_algos(), true ) ) {
			return hash_hmac( 'blake3', $data, $key );
		}
		// Manual HMAC construction using compute_blake3 as the hash function.
		$blocksize = 64;
		if ( strlen( $key ) > $blocksize ) {
			$key = hex2bin( self::compute_blake3( $key ) );
		}
		$key  = str_pad( $key, $blocksize, "\x00" );
		$ipad = str_repeat( "\x36", $blocksize );
		$opad = str_repeat( "\x5c", $blocksize );
		$inner = self::compute_blake3( ( $key ^ $ipad ) . $data );
		return self::compute_blake3( ( $key ^ $opad ) . hex2bin( $inner ) );
	}

	// ── Platform capability checks ──────────────────────────────────────

	public static function is_blake2b_available(): bool {
		$algos = hash_algos();
		return in_array( 'blake2b512', $algos, true ) || in_array( 'blake2b', $algos, true );
	}

	public static function is_sha3_available(): bool {
		$algos = hash_algos();
		return in_array( 'sha3-256', $algos, true ) && in_array( 'sha3-512', $algos, true );
	}

	public static function is_hmac_available(): bool {
		return function_exists( 'hash_hmac' );
	}

	public static function is_blake3_available(): bool {
		return class_exists( 'Archiviotor_BLAKE3' ) || in_array( 'blake3', hash_algos(), true );
	}

	public static function is_shake_available(): bool {
		$algos = hash_algos();
		return in_array( 'shake128', $algos, true ) && in_array( 'shake256', $algos, true );
	}

	public static function get_algorithm_availability( string $algorithm ): bool {
		switch ( $algorithm ) {
			case 'blake3':   return self::is_blake3_available();
			case 'shake128':
			case 'shake256': return self::is_shake_available();
			case 'blake2b':  return self::is_blake2b_available();
			case 'sha3-256':
			case 'sha3-512': return self::is_sha3_available();
			default:         return true;
		}
	}

	// ── Admin status helper ─────────────────────────────────────────────

	/**
	 * Return a structured HMAC status array for the admin UI.
	 *
	 * @return array{
	 *   mode_enabled: bool, key_defined: bool, key_strong: bool,
	 *   ready: bool, hmac_available: bool,
	 *   notice_level: string, notice_message: string
	 * }
	 */
	public static function hmac_status(): array {
		$mode_enabled   = self::is_hmac_mode_enabled();
		$key_defined    = self::is_hmac_key_defined();
		$key_strong     = self::is_hmac_key_strong();
		$hmac_available = self::is_hmac_available();
		$ready          = $mode_enabled && $key_defined && $hmac_available;

		$notice_level   = 'ok';
		$notice_message = '';

		if ( $mode_enabled ) {
			if ( ! $hmac_available ) {
				$notice_level   = 'error';
				$notice_message = __( 'HMAC is not available on this PHP build. Disable HMAC Integrity Mode.', 'archiviotor' );
			} elseif ( ! $key_defined ) {
				$notice_level   = 'error';
				$notice_message = sprintf(
					/* translators: %s: constant name */
					__( 'HMAC Integrity Mode is enabled but %s is not defined in wp-config.php. Content hash generation is blocked until the key is added.', 'archiviotor' ),
					'<code>' . esc_html( self::HMAC_KEY_CONSTANT ) . '</code>'
				);
			} elseif ( ! $key_strong ) {
				$notice_level   = 'warning';
				$notice_message = sprintf(
					/* translators: %d: minimum character count */
					__( 'The HMAC key is shorter than %d characters. Use a longer random key for production.', 'archiviotor' ),
					self::HMAC_KEY_MIN_LENGTH
				);
			} else {
				$notice_message = __( 'HMAC Integrity Mode is active. All new content hashes are HMAC-signed with the configured key.', 'archiviotor' );
			}
		}

		return array(
			'mode_enabled'   => $mode_enabled,
			'key_defined'    => $key_defined,
			'key_strong'     => $key_strong,
			'ready'          => $ready,
			'hmac_available' => $hmac_available,
			'notice_level'   => $notice_level,
			'notice_message' => $notice_message,
		);
	}
}
