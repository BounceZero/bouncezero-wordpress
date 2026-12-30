<?php
/**
 * Uninstall cleanup for BounceZero Email Verification.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'bzev_settings' );
