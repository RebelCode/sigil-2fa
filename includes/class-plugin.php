<?php

declare( strict_types=1 );

namespace Sigil;

defined( 'ABSPATH' ) || exit;

final class Plugin {

	private static ?Plugin $instance = null;

	public static function instance(): Plugin {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
	}

	public function load_textdomain(): void {
		load_plugin_textdomain( 'sigil-2fa', false, dirname( plugin_basename( SIGIL_FILE ) ) . '/languages' );
	}

	/**
	 * A logged-out visitor's page reads none of these. Sign-in and signed-in
	 * pages read most of them, one query each.
	 */
	public function prime_options(): void {
		if ( ! is_user_logged_in() && ! is_login() ) {
			return;
		}

		$keys = array(
			Policy::OPTION_KEY,
			Zero_Setup::OPTION,
			Wizard::OPTION,
			Review_Prompt::OPTION_ACTIVATED,
			Trusted_Devices::OPTION_ENABLED,
			Trusted_Devices::OPTION_DAYS,
			Trusted_Devices::OPTION_ROLES,
		);

		if ( Network::is_network() ) {
			Network::prime_options( $keys );
			return;
		}

		$keys[] = Frontend::PAGE_OPTION;
		if ( is_admin() && ! wp_using_ext_object_cache() ) {
			foreach ( array( Providers\TOTP::DRIFT_KEY, Providers\TOTP::UNREADABLE_KEY ) as $transient ) {
				$keys[] = '_transient_' . $transient;
				$keys[] = '_transient_timeout_' . $transient;
			}
		}

		Network::prime_options( $keys );
	}

	public function boot(): void {
		add_action( 'init', array( $this, 'load_textdomain' ), 0 );
		add_action( 'init', array( $this, 'prime_options' ), 1 );

		require_once SIGIL_DIR . 'includes/class-crypto.php';
		require_once SIGIL_DIR . 'includes/class-request.php';
		require_once SIGIL_DIR . 'includes/class-network.php';
		require_once SIGIL_DIR . 'includes/class-store.php';
		require_once SIGIL_DIR . 'includes/class-schema.php';
		Schema::instance();
		require_once SIGIL_DIR . 'includes/interface-provider.php';
		require_once SIGIL_DIR . 'includes/class-providers.php';
		require_once SIGIL_DIR . 'includes/class-policy.php';

		Providers::instance();

		require_once SIGIL_DIR . 'includes/class-rate-limit.php';
		Rate_Limit::schedule_purge();
		require_once SIGIL_DIR . 'includes/class-challenge.php';
		Challenge::instance();
		require_once SIGIL_DIR . 'includes/class-passwordless.php';
		Passwordless::instance();

		require_once SIGIL_DIR . 'includes/class-recovery.php';
		require_once SIGIL_DIR . 'includes/class-cli.php';
		Recovery::instance();
		CLI::instance();

		require_once SIGIL_DIR . 'includes/class-settings.php';
		require_once SIGIL_DIR . 'includes/class-users-column.php';
		require_once SIGIL_DIR . 'includes/class-app-passwords.php';
		require_once SIGIL_DIR . 'includes/class-login-guard.php';
		require_once SIGIL_DIR . 'includes/class-password-limit.php';

		Settings::instance();
		Users_Column::instance();
		App_Passwords::instance();
		Login_Guard::instance();
		Password_Limit::instance();

		require_once SIGIL_DIR . 'includes/class-step-up.php';
		require_once SIGIL_DIR . 'includes/class-credential-changes.php';
		Credential_Changes::instance();
		require_once SIGIL_DIR . 'includes/class-enrolment.php';
		Enrolment::instance();

		if ( is_admin() ) {
			require_once SIGIL_DIR . 'includes/class-authorize-screen.php';
			Authorize_Screen::instance();
		}

		require_once SIGIL_DIR . 'includes/class-alerts.php';
		Alerts::instance();

		require_once SIGIL_DIR . 'includes/class-review-prompt.php';
		Review_Prompt::instance();

		require_once SIGIL_DIR . 'includes/class-enforcement.php';
		Enforcement::instance();

		require_once SIGIL_DIR . 'includes/class-rest.php';
		REST::instance();

		require_once SIGIL_DIR . 'includes/class-frontend.php';
		Frontend::instance();

		require_once SIGIL_DIR . 'includes/class-import.php';
		require_once SIGIL_DIR . 'includes/class-two-factor-import.php';
		require_once SIGIL_DIR . 'includes/class-wp-2fa-import.php';
		require_once SIGIL_DIR . 'includes/class-wordfence-import.php';
		require_once SIGIL_DIR . 'includes/class-import-migration.php';
		Import_Migration::instance();

		require_once SIGIL_DIR . 'includes/class-trusted-devices.php';
		require_once SIGIL_DIR . 'includes/class-zero-setup.php';
		require_once SIGIL_DIR . 'includes/class-wizard.php';
		require_once SIGIL_DIR . 'includes/class-woocommerce.php';
		Trusted_Devices::instance();
		Zero_Setup::instance();
		Wizard::instance();

		// The account tab can only be added where there is an account page to put
		// it on, which cannot be known until every plugin has loaded.
		WooCommerce::boot();

		// Add-ons wait for this rather than guessing when the free plugin is ready.
		// Its absence is also how an add-on tells that the free plugin is missing
		// or too old to extend.
		do_action( 'sigil_loaded' );
	}
}
