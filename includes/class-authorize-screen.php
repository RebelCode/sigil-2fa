<?php

declare( strict_types=1 );

namespace Sigil;

defined( 'ABSPATH' ) || exit;

/**
 * The confirmation on wp-admin/authorize-application.php, where another
 * application asks for a password of its own.
 *
 * It is asked for on the screen itself and comes back to it, because the
 * address carries what the application asked for and where to send the answer.
 * Coming back is a plain visit, so WordPress checks those addresses again.
 */
final class Authorize_Screen {

	private const FIELD  = 'sigil_authorize';
	private const PARAMS = array( 'app_name', 'app_id', 'success_url', 'reject_url' );

	private static ?Authorize_Screen $instance = null;

	public static function instance(): Authorize_Screen {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		$this->register();
	}

	/**
	 * Hook registration, separate from construction so the test suite can
	 * apply it again after it restores the hook table.
	 */
	public function register(): void {
		add_action( 'load-authorize-application.php', array( $this, 'load' ) );
		add_filter( 'sigil_enrol_redirect', array( $this, 'return_from_step_up' ), 20, 3 );
	}

	/**
	 * Runs before WordPress handles the form, which is how the password is
	 * created when there is no JavaScript.
	 */
	public function load(): void {
		if ( ! Step_Up::required( get_current_user_id() ) ) {
			return;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- nothing is changed here; WordPress checks its nonce before it creates anything.
		if ( isset( $_POST['approve'] ) && ! isset( $_POST['reject'] ) && ! App_Passwords::may_create( get_current_user_id() ) ) {
			// WordPress prints these in its form with the slashes still on.
			wp_safe_redirect( self::url( self::params( wp_unslash( $_POST ) ) ) );
			exit;
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		add_action( 'admin_notices', array( $this, 'render' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );
	}

	public function render(): void {
		$user_id = (int) get_current_user_id();
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- display only.
		$status = isset( $_GET['sigil_status'] ) ? sanitize_key( wp_unslash( (string) $_GET['sigil_status'] ) ) : '';

		if ( App_Passwords::may_create( $user_id ) ) {
			if ( 'success' === $status ) {
				echo '<div class="notice notice-success"><p>' . esc_html__( 'Confirmed. You can approve the connection now.', 'sigil-2fa' ) . '</p></div>';
			}
			return;
		}

		$error = 'error' === $status ? Enrolment::take_message() : '';

		echo '<div class="notice notice-warning" style="padding:12px 16px;">';
		echo '<p>' . esc_html__( 'Confirm it is you first. You can approve the connection after that.', 'sigil-2fa' ) . '</p>';
		if ( '' !== $error ) {
			echo '<p><strong>' . esc_html( $error ) . '</strong></p>';
		}
		Enrolment::instance()->render_step_up_form( $user_id, '', array( self::FIELD => '1' ) + self::params( $_REQUEST ) );
		echo '</div>';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
	}

	/**
	 * With JavaScript the password is created over REST, which can be refused
	 * after the screen has been open for a while. Load it again to confirm,
	 * keeping the name if it was edited.
	 */
	public function enqueue(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
		$url = self::url( self::params( $_REQUEST ) );

		wp_add_inline_script(
			'auth-app',
			'wp.hooks.addAction( "wp_application_passwords_approve_app_request_error", "sigil-2fa", function ( error ) {
				if ( error && "sigil_step_up_required" === error.code ) {
					var url = new URL( ' . wp_json_encode( $url, JSON_HEX_TAG | JSON_UNESCAPED_SLASHES ) . ' );
					var name = document.getElementById( "app_name" );
					if ( name.value !== name.defaultValue ) {
						url.searchParams.set( "app_name", name.value );
					}
					window.location = url.href;
				}
			} );'
		);
	}

	/**
	 * @param string $url
	 * @param int    $user_id
	 * @param string $status
	 */
	public function return_from_step_up( $url, $user_id, $status ): string {
		unset( $user_id );

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified by the step-up handler that applies this filter.
		if ( empty( $_POST[ self::FIELD ] ) ) {
			return (string) $url;
		}

		return self::url( self::params( $_POST ) + array( 'sigil_status' => 'success' === $status ? 'success' : 'error' ) );
		// phpcs:enable WordPress.Security.NonceVerification.Missing
	}

	/**
	 * What the application asked for, exactly as it was sent. Only ever put
	 * back in this screen's own address or an escaped field.
	 *
	 * @param array<string, mixed> $source
	 * @return array<string, string>
	 */
	private static function params( array $source ): array {
		$params = array();
		foreach ( self::PARAMS as $name ) {
			if ( isset( $source[ $name ] ) && is_string( $source[ $name ] ) && '' !== $source[ $name ] ) {
				$params[ $name ] = wp_unslash( $source[ $name ] );
			}
		}

		return $params;
	}

	/**
	 * @param array<string, string> $params
	 */
	private static function url( array $params ): string {
		return add_query_arg( array_map( 'rawurlencode', $params ), admin_url( 'authorize-application.php' ) );
	}
}
