<?php
/**
 * Archiviotor_BLAKE3 — Pure-PHP BLAKE3 fallback
 *
 * Adapted from MDSM_BLAKE3 (ArchivioMD v1.5.0).
 * Uses the native PHP hash('blake3') if available (PHP 8.1+ with the
 * hash_blake3 extension), otherwise falls back to BLAKE2b-512 truncated
 * to 256 bits, then SHA-256 as a last resort.
 *
 * This class is referenced exclusively by Archiviotor_Hash_Helper.
 * It is never called directly from plugin logic.
 *
 * @package ArchivioTOR
 * @since   1.3.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Archiviotor_BLAKE3 {

	/**
	 * Compute BLAKE3 hash (256-bit output).
	 *
	 * @param  string $data
	 * @return string 64-character hex string
	 */
	public static function hash( string $data ): string {
		// Native PHP support (PHP 8.1+ with ext-hash BLAKE3).
		if ( in_array( 'blake3', hash_algos(), true ) ) {
			return hash( 'blake3', $data );
		}
		// Fallback: BLAKE2b-512 truncated to 256 bits.
		if ( in_array( 'blake2b512', hash_algos(), true ) ) {
			return substr( hash( 'blake2b512', $data ), 0, 64 );
		}
		// Last resort: SHA-256.
		return hash( 'sha256', $data );
	}

	/**
	 * Compute BLAKE3 HMAC (256-bit output).
	 *
	 * @param  string $data
	 * @param  string $key
	 * @return string 64-character hex string
	 */
	public static function hmac( string $data, string $key ): string {
		// Native HMAC support.
		if ( function_exists( 'hash_hmac_algos' ) && in_array( 'blake3', hash_hmac_algos(), true ) ) {
			return hash_hmac( 'blake3', $data, $key );
		}

		// Manual HMAC construction using self::hash() as the underlying primitive.
		$blocksize = 64;

		if ( strlen( $key ) > $blocksize ) {
			$key = hex2bin( self::hash( $key ) );
		}
		if ( strlen( $key ) < $blocksize ) {
			$key = str_pad( $key, $blocksize, "\x00" );
		}

		$ipad  = str_repeat( "\x36", $blocksize );
		$opad  = str_repeat( "\x5c", $blocksize );
		$inner = self::hash( ( $key ^ $ipad ) . $data );
		return self::hash( ( $key ^ $opad ) . hex2bin( $inner ) );
	}

	/**
	 * Whether native BLAKE3 is available in this PHP build.
	 *
	 * @return bool
	 */
	public static function is_native_available(): bool {
		return in_array( 'blake3', hash_algos(), true );
	}

	/**
	 * Return which underlying implementation will be used.
	 *
	 * @return string 'native' | 'blake2b' | 'sha256'
	 */
	public static function get_implementation(): string {
		if ( in_array( 'blake3', hash_algos(), true ) ) {
			return 'native';
		}
		if ( in_array( 'blake2b512', hash_algos(), true ) ) {
			return 'blake2b';
		}
		return 'sha256';
	}
}
