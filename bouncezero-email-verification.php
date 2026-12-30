<?php
/**
 * Plugin Name:       BounceZero Email Verification
 * Plugin URI:        https://bouncezero.io
 * Description:       Real time SMTP, disposable, catch all, and MX email verification for WordPress registration, WooCommerce checkout, Contact Form 7, WPForms, and Elementor Forms. Unknown verdicts cost 0 credits.
 * Version:           1.0.1
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            BOUNCEZERO LTD
 * Author URI:        https://bouncezero.io
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       bouncezero-email-verification
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'BZEV_VERSION', '1.0.1' );
define( 'BZEV_API_URL', 'https://api.bouncezero.io/api/v1/verify' );

/**
 * Return sanitized plugin settings with defaults.
 *
 * @return array<string,mixed>
 */
function bzev_get_settings() {
	$defaults = array(
		'api_key'            => '',
		'block_disposable'   => 1,
		'block_catch_all'    => 0,
		'block_role_account' => 0,
		'protect_register'   => 1,
		'protect_comments'   => 0,
		'protect_woo'        => 1,
		'protect_cf7'        => 1,
		'protect_wpforms'    => 1,
		'protect_elementor'  => 1,
		'cache_ttl_hours'    => 24,
		'error_message'      => 'Please enter a valid, deliverable email address.',
	);
	$saved    = get_option( 'bzev_settings', array() );
	if ( ! is_array( $saved ) ) {
		$saved = array();
	}
	return wp_parse_args( $saved, $defaults );
}

/**
 * Sanitize settings array before saving to wp_options.
 *
 * @param mixed $input Raw form input.
 * @return array<string,mixed>
 */
function bzev_sanitize_settings( $input ) {
	if ( ! is_array( $input ) ) {
		$input = array();
	}
	$clean = array(
		'api_key'            => isset( $input['api_key'] ) ? sanitize_text_field( trim( (string) $input['api_key'] ) ) : '',
		'block_disposable'   => ! empty( $input['block_disposable'] ) ? 1 : 0,
		'block_catch_all'    => ! empty( $input['block_catch_all'] ) ? 1 : 0,
		'block_role_account' => ! empty( $input['block_role_account'] ) ? 1 : 0,
		'protect_register'   => ! empty( $input['protect_register'] ) ? 1 : 0,
		'protect_comments'   => ! empty( $input['protect_comments'] ) ? 1 : 0,
		'protect_woo'        => ! empty( $input['protect_woo'] ) ? 1 : 0,
		'protect_cf7'        => ! empty( $input['protect_cf7'] ) ? 1 : 0,
		'protect_wpforms'    => ! empty( $input['protect_wpforms'] ) ? 1 : 0,
		'protect_elementor'  => ! empty( $input['protect_elementor'] ) ? 1 : 0,
		'cache_ttl_hours'    => isset( $input['cache_ttl_hours'] ) ? max( 0, min( 168, absint( $input['cache_ttl_hours'] ) ) ) : 24,
		'error_message'      => isset( $input['error_message'] ) && '' !== trim( (string) $input['error_message'] )
			? sanitize_text_field( (string) $input['error_message'] )
			: 'Please enter a valid, deliverable email address.',
	);
	return $clean;
}

/**
 * Verify an email address via BounceZero API with transient caching and fail open safety.
 *
 * @param string $email Email address to check.
 * @return array{allowed:bool,reason:string}
 */
function bzev_check_email( $email ) {
	$settings = bzev_get_settings();
	$api_key  = (string) $settings['api_key'];

	if ( '' === $api_key ) {
		return array(
			'allowed' => true,
			'reason'  => 'unconfigured',
		);
	}

	$normalized = strtolower( trim( (string) $email ) );
	if ( '' === $normalized || ! is_email( $normalized ) ) {
		return array(
			'allowed' => false,
			'reason'  => 'invalid_syntax',
		);
	}

	$cache_key = 'bzev_v1_' . md5( $normalized );
	$ttl_hours = (int) $settings['cache_ttl_hours'];
	$data      = false;

	if ( $ttl_hours > 0 ) {
		$data = get_transient( $cache_key );
	}

	if ( ! is_array( $data ) ) {
		// Per visitor IP burst throttle (15 uncached lookups per 10 minutes, fail open) to prevent bot wallet drain.
		$visitor_ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['REMOTE_ADDR'] ) ) : '';
		if ( '' !== $visitor_ip ) {
			$rl_key   = 'bzev_rl_' . md5( $visitor_ip );
			$rl_count = (int) get_transient( $rl_key );
			if ( $rl_count >= 15 ) {
				return array(
					'allowed' => true,
					'reason'  => 'ip_rate_limit_fail_open',
				);
			}
			set_transient( $rl_key, $rl_count + 1, 10 * MINUTE_IN_SECONDS );
		}

		$response = wp_remote_post(
			BZEV_API_URL,
			array(
				'timeout' => 12,
				'headers' => array(
					'Content-Type' => 'application/json',
					'Accept'       => 'application/json',
					'X-API-Key'    => $api_key,
					'User-Agent'   => 'BounceZero-WordPress/' . BZEV_VERSION . ' (+' . home_url() . ')',
				),
				'body'    => wp_json_encode( array( 'email' => $normalized ) ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return array(
				'allowed' => true,
				'reason'  => 'network_fail_open',
			);
		}

		$status_code = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $status_code ) {
			return array(
				'allowed' => true,
				'reason'  => 'http_' . $status_code . '_fail_open',
			);
		}

		$decoded = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $decoded ) ) {
			return array(
				'allowed' => true,
				'reason'  => 'json_fail_open',
			);
		}

		$data          = $decoded;
		$cand_top      = isset( $data['classification'] ) ? strtolower( (string) $data['classification'] ) : 'unknown';
		$cand_internal = isset( $data['metadata']['internal_classification'] ) ? strtolower( (string) $data['metadata']['internal_classification'] ) : $cand_top;
		// Only cache definitive verdicts for the configured TTL; never cache transient unknown deferrals for 24h.
		if ( $ttl_hours > 0 && 'unknown' !== $cand_top && 'unknown' !== $cand_internal ) {
			set_transient( $cache_key, $data, $ttl_hours * HOUR_IN_SECONDS );
		}
	}

	$top_cls      = isset( $data['classification'] ) ? strtolower( (string) $data['classification'] ) : 'unknown';
	$internal_cls = isset( $data['metadata']['internal_classification'] )
		? strtolower( (string) $data['metadata']['internal_classification'] )
		: $top_cls;
	$checks       = isset( $data['checks'] ) && is_array( $data['checks'] ) ? $data['checks'] : array();

	if ( 'unknown' === $top_cls || 'unknown' === $internal_cls ) {
		return array(
			'allowed' => true,
			'reason'  => 'unknown_fail_open',
		);
	}

	$is_disposable = ( 'disposable' === $internal_cls )
		|| ( isset( $checks['not_disposable'] ) && false === $checks['not_disposable'] )
		|| ! empty( $data['is_disposable'] );
	if ( $is_disposable && ! empty( $settings['block_disposable'] ) ) {
		return array(
			'allowed' => false,
			'reason'  => 'disposable',
		);
	}

	if ( 'invalid' === $top_cls || 'invalid' === $internal_cls ) {
		return array(
			'allowed' => false,
			'reason'  => 'invalid',
		);
	}

	$is_catch_all = ( 'catch_all' === $internal_cls )
		|| ( isset( $checks['not_catch_all'] ) && false === $checks['not_catch_all'] )
		|| ! empty( $data['is_catch_all'] );
	if ( $is_catch_all && ! empty( $settings['block_catch_all'] ) ) {
		return array(
			'allowed' => false,
			'reason'  => 'catch_all',
		);
	}

	$is_role = ( isset( $checks['not_role_account'] ) && false === $checks['not_role_account'] )
		|| ! empty( $data['is_role_account'] );
	if ( $is_role && ! empty( $settings['block_role_account'] ) ) {
		return array(
			'allowed' => false,
			'reason'  => 'role_account',
		);
	}

	return array(
		'allowed' => true,
		'reason'  => 'valid',
	);
}

/**
 * WordPress core user registration hook.
 *
 * @param WP_Error $errors               Registration errors.
 * @param string   $sanitized_user_login Username.
 * @param string   $user_email           Email address.
 * @return WP_Error
 */
function bzev_validate_wp_registration( $errors, $sanitized_user_login, $user_email ) {
	$settings = bzev_get_settings();
	if ( empty( $settings['protect_register'] ) ) {
		return $errors;
	}
	$res = bzev_check_email( $user_email );
	if ( ! $res['allowed'] ) {
		$errors->add( 'bzev_invalid_email', esc_html( (string) $settings['error_message'] ) );
	}
	return $errors;
}
add_filter( 'registration_errors', 'bzev_validate_wp_registration', 10, 3 );

/**
 * WordPress comments hook.
 *
 * @param array<string,mixed> $commentdata Comment payload.
 * @return array<string,mixed>
 */
function bzev_validate_comment( $commentdata ) {
	$settings = bzev_get_settings();
	if ( empty( $settings['protect_comments'] ) || is_user_logged_in() ) {
		return $commentdata;
	}
	$email = isset( $commentdata['comment_author_email'] ) ? (string) $commentdata['comment_author_email'] : '';
	if ( '' !== $email ) {
		$res = bzev_check_email( $email );
		if ( ! $res['allowed'] ) {
			wp_die(
				esc_html( (string) $settings['error_message'] ),
				esc_html__( 'Email Verification Failed', 'bouncezero-email-verification' ),
				array( 'back_link' => true )
			);
		}
	}
	return $commentdata;
}
add_filter( 'preprocess_comment', 'bzev_validate_comment' );

/**
 * WooCommerce account registration hook.
 *
 * @param WP_Error $errors   Validation errors.
 * @param string   $username Username.
 * @param string   $email    Email address.
 * @return WP_Error
 */
function bzev_validate_woo_registration( $errors, $username, $email ) {
	$settings = bzev_get_settings();
	if ( empty( $settings['protect_woo'] ) ) {
		return $errors;
	}
	$res = bzev_check_email( $email );
	if ( ! $res['allowed'] ) {
		$errors->add( 'bzev_invalid_email', esc_html( (string) $settings['error_message'] ) );
	}
	return $errors;
}
add_filter( 'woocommerce_registration_errors', 'bzev_validate_woo_registration', 10, 3 );

/**
 * WooCommerce checkout billing email hook.
 *
 * @param array<string,mixed> $data   Posted checkout fields.
 * @param WP_Error            $errors Checkout errors.
 * @return void
 */
function bzev_validate_woo_checkout( $data, $errors ) {
	$settings = bzev_get_settings();
	if ( empty( $settings['protect_woo'] ) ) {
		return;
	}
	$email = isset( $data['billing_email'] ) ? (string) $data['billing_email'] : '';
	if ( '' !== $email ) {
		$res = bzev_check_email( $email );
		if ( ! $res['allowed'] && is_object( $errors ) && method_exists( $errors, 'add' ) ) {
			$errors->add( 'billing_email', esc_html( (string) $settings['error_message'] ) );
		}
	}
}
add_action( 'woocommerce_after_checkout_validation', 'bzev_validate_woo_checkout', 10, 2 );

/**
 * Contact Form 7 email field validation hook.
 *
 * @param mixed $result Validation result object.
 * @param mixed $tag    Form tag object.
 * @return mixed
 */
function bzev_validate_cf7_email( $result, $tag ) {
	$settings = bzev_get_settings();
	if ( empty( $settings['protect_cf7'] ) || ! is_object( $tag ) || empty( $tag->name ) ) {
		return $result;
	}
	$name = (string) $tag->name;
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Contact Form 7 verifies submission state prior to field filters.
	$raw_email = isset( $_POST[ $name ] ) ? sanitize_email( wp_unslash( (string) $_POST[ $name ] ) ) : '';
	if ( '' !== $raw_email ) {
		$res = bzev_check_email( $raw_email );
		if ( ! $res['allowed'] && is_object( $result ) && method_exists( $result, 'invalidate' ) ) {
			$result->invalidate( $tag, esc_html( (string) $settings['error_message'] ) );
		}
	}
	return $result;
}
add_filter( 'wpcf7_validate_email', 'bzev_validate_cf7_email', 20, 2 );
add_filter( 'wpcf7_validate_email*', 'bzev_validate_cf7_email', 20, 2 );

/**
 * WPForms email field validation hook.
 *
 * @param int                 $field_id     Field ID.
 * @param mixed               $field_submit Submitted value.
 * @param array<string,mixed> $form_data    Form configuration.
 * @return void
 */
function bzev_validate_wpforms_email( $field_id, $field_submit, $form_data ) {
	$settings = bzev_get_settings();
	if ( empty( $settings['protect_wpforms'] ) ) {
		return;
	}
	$email = is_array( $field_submit ) && isset( $field_submit['primary'] )
		? (string) $field_submit['primary']
		: (string) $field_submit;
	if ( '' !== $email ) {
		$res = bzev_check_email( $email );
		if ( ! $res['allowed'] && function_exists( 'wpforms' ) && isset( $form_data['id'] ) ) {
			wpforms()->obj( 'process' )->errors[ $form_data['id'] ][ $field_id ] = esc_html( (string) $settings['error_message'] );
		}
	}
}
add_action( 'wpforms_process_validate_email', 'bzev_validate_wpforms_email', 10, 3 );

/**
 * Elementor Pro Forms email validation hook.
 *
 * @param array<string,mixed> $field        Field data.
 * @param mixed               $record       Form record.
 * @param mixed               $ajax_handler Ajax handler.
 * @return void
 */
function bzev_validate_elementor_email( $field, $record, $ajax_handler ) {
	$settings = bzev_get_settings();
	if ( empty( $settings['protect_elementor'] ) ) {
		return;
	}
	$email = isset( $field['value'] ) ? (string) $field['value'] : '';
	if ( '' !== $email ) {
		$res = bzev_check_email( $email );
		if ( ! $res['allowed'] && is_object( $ajax_handler ) && method_exists( $ajax_handler, 'add_error' ) && isset( $field['id'] ) ) {
			$ajax_handler->add_error( $field['id'], esc_html( (string) $settings['error_message'] ) );
		}
	}
}
add_action( 'elementor_pro/forms/validation/email', 'bzev_validate_elementor_email', 10, 3 );

/**
 * Register settings and admin menu page.
 *
 * @return void
 */
function bzev_register_admin_settings() {
	register_setting(
		'bzev_settings_group',
		'bzev_settings',
		array(
			'type'              => 'array',
			'sanitize_callback' => 'bzev_sanitize_settings',
			'default'           => array(),
		)
	);
}
add_action( 'admin_init', 'bzev_register_admin_settings' );

/**
 * Add BounceZero page under Settings.
 *
 * @return void
 */
function bzev_add_settings_menu() {
	add_options_page(
		__( 'BounceZero Email Verification', 'bouncezero-email-verification' ),
		__( 'BounceZero', 'bouncezero-email-verification' ),
		'manage_options',
		'bouncezero-email-verification',
		'bzev_render_settings_page'
	);
}
add_action( 'admin_menu', 'bzev_add_settings_menu' );

/**
 * Render plugin settings screen.
 *
 * @return void
 */
function bzev_render_settings_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$s = bzev_get_settings();
	?>
	<div class="wrap">
		<h1><?php echo esc_html__( 'BounceZero Email Verification', 'bouncezero-email-verification' ); ?></h1>
		<p>
			<?php echo esc_html__( 'Protect your registrations, checkouts, and lead forms with real time SMTP, MX, catch all, and disposable email verification. Unknown verdicts cost 0 credits.', 'bouncezero-email-verification' ); ?>
			<a href="https://app.bouncezero.io/integration" target="_blank" rel="noopener noreferrer"><?php echo esc_html__( 'Get your free API key (100 monthly credits included)', 'bouncezero-email-verification' ); ?></a>
		</p>
		<form method="post" action="options.php">
			<?php settings_fields( 'bzev_settings_group' ); ?>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="bzev_api_key"><?php echo esc_html__( 'BounceZero API Key', 'bouncezero-email-verification' ); ?></label></th>
					<td>
						<input name="bzev_settings[api_key]" type="password" id="bzev_api_key" value="<?php echo esc_attr( (string) $s['api_key'] ); ?>" class="regular-text" autocomplete="off" placeholder="bz_live_..." />
					</td>
				</tr>
				<tr>
					<th scope="row"><?php echo esc_html__( 'Protected Forms', 'bouncezero-email-verification' ); ?></th>
					<td>
						<fieldset>
							<label><input type="checkbox" name="bzev_settings[protect_register]" value="1" <?php checked( 1, (int) $s['protect_register'] ); ?> /> <?php echo esc_html__( 'WordPress User Registration', 'bouncezero-email-verification' ); ?></label><br />
							<label><input type="checkbox" name="bzev_settings[protect_woo]" value="1" <?php checked( 1, (int) $s['protect_woo'] ); ?> /> <?php echo esc_html__( 'WooCommerce Checkout & Account Signup', 'bouncezero-email-verification' ); ?></label><br />
							<label><input type="checkbox" name="bzev_settings[protect_cf7]" value="1" <?php checked( 1, (int) $s['protect_cf7'] ); ?> /> <?php echo esc_html__( 'Contact Form 7', 'bouncezero-email-verification' ); ?></label><br />
							<label><input type="checkbox" name="bzev_settings[protect_wpforms]" value="1" <?php checked( 1, (int) $s['protect_wpforms'] ); ?> /> <?php echo esc_html__( 'WPForms', 'bouncezero-email-verification' ); ?></label><br />
							<label><input type="checkbox" name="bzev_settings[protect_elementor]" value="1" <?php checked( 1, (int) $s['protect_elementor'] ); ?> /> <?php echo esc_html__( 'Elementor Pro Forms', 'bouncezero-email-verification' ); ?></label><br />
							<label><input type="checkbox" name="bzev_settings[protect_comments]" value="1" <?php checked( 1, (int) $s['protect_comments'] ); ?> /> <?php echo esc_html__( 'Guest Comments', 'bouncezero-email-verification' ); ?></label>
						</fieldset>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php echo esc_html__( 'Blocking Rules', 'bouncezero-email-verification' ); ?></th>
					<td>
						<fieldset>
							<label><input type="checkbox" name="bzev_settings[block_disposable]" value="1" <?php checked( 1, (int) $s['block_disposable'] ); ?> /> <?php echo esc_html__( 'Block Disposable & Burner Email Domains', 'bouncezero-email-verification' ); ?></label><br />
							<label><input type="checkbox" name="bzev_settings[block_catch_all]" value="1" <?php checked( 1, (int) $s['block_catch_all'] ); ?> /> <?php echo esc_html__( 'Block Catch All Domains (Optional)', 'bouncezero-email-verification' ); ?></label><br />
							<label><input type="checkbox" name="bzev_settings[block_role_account]" value="1" <?php checked( 1, (int) $s['block_role_account'] ); ?> /> <?php echo esc_html__( 'Block Generic Role Inboxes (info@, admin@, support@)', 'bouncezero-email-verification' ); ?></label>
						</fieldset>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="bzev_cache_ttl"><?php echo esc_html__( 'Cache Duration (Hours)', 'bouncezero-email-verification' ); ?></label></th>
					<td>
						<input name="bzev_settings[cache_ttl_hours]" type="number" min="0" max="168" id="bzev_cache_ttl" value="<?php echo esc_attr( (string) $s['cache_ttl_hours'] ); ?>" class="small-text" />
						<p class="description"><?php echo esc_html__( 'Avoids duplicate credit usage when a visitor submits a form twice (0 to 168 hours).', 'bouncezero-email-verification' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="bzev_error_message"><?php echo esc_html__( 'Validation Error Message', 'bouncezero-email-verification' ); ?></label></th>
					<td>
						<input name="bzev_settings[error_message]" type="text" id="bzev_error_message" value="<?php echo esc_attr( (string) $s['error_message'] ); ?>" class="large-text" />
					</td>
				</tr>
			</table>
			<?php submit_button(); ?>
		</form>
	</div>
	<?php
}
