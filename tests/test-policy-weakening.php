<?php

declare( strict_types=1 );

/**
 * A hijacked administrator session could switch password limiting, passwordless
 * sign-in or enforcement off without anyone knowing. Loosening now needs fresh
 * proof from an administrator who has a method, and tells the site contact.
 */
class Test_Policy_Weakening extends WP_UnitTestCase {

	use Clears_Attempts;
	use Signed_In;

	private const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

	/** @var list<array<string, mixed>> */
	private array $sent = array();

	public function set_up(): void {
		parent::set_up();
		\Sigil\Alerts::instance();
		$this->sent = array();
		add_filter(
			'wp_mail',
			function ( $args ) {
				$this->sent[] = $args;
				return $args;
			}
		);
		\Sigil\Policy::update( array( 'enabled' => true, 'limit_passwords' => true, 'passwordless' => true ) );
		$this->sent = array();
	}

	public function tear_down(): void {
		$_POST    = array();
		$_REQUEST = array();
		parent::tear_down();
	}

	private function admin_with_totp(): int {
		$id = self::factory()->user->create( array( 'role' => 'administrator' ) );
		if ( is_multisite() ) {
			grant_super_admin( $id );
		}
		( new \Sigil\Providers\Totp() )->handle_enrol( $id, array( 'secret' => self::SECRET, 'code' => \Sigil\Providers\Totp::code_at( self::SECRET, time() ) ) );

		return $id;
	}

	/**
	 * @param array<string, string> $policy
	 */
	private function save_settings( array $policy ): string {
		$_POST                = array( 'sigil_policy' => $policy );
		$_REQUEST             = $_POST;
		$_REQUEST['_wpnonce'] = wp_create_nonce( 'sigil_save_settings' );

		add_filter(
			'wp_redirect',
			static function ( $location ) {
				throw new \RuntimeException( (string) $location );
			}
		);

		try {
			\Sigil\Settings::instance()->handle_save();
		} catch ( \RuntimeException $e ) {
			return $e->getMessage();
		}

		return '';
	}

	public function test_switching_a_protection_off_tells_the_site_contact(): void {
		\Sigil\Policy::update( array( 'limit_passwords' => false ) );

		$this->assertNotEmpty( $this->sent );
		$this->assertSame( get_bloginfo( 'admin_email' ), $this->sent[0]['to'] );
		$this->assertStringContainsString( 'Password attempt limits', $this->sent[0]['message'] );
	}

	public function test_switching_things_on_sends_nothing(): void {
		\Sigil\Policy::update( array( 'enforce_all' => true, 'grace_days' => 3 ) );

		$this->assertSame( array(), $this->sent );
	}

	public function test_loosening_from_a_stale_session_is_held_for_confirmation(): void {
		$admin = $this->admin_with_totp();
		$this->sign_in( $admin, HOUR_IN_SECONDS );

		$where = $this->save_settings( array( 'enabled' => '1', 'passwordless' => '1' ) );

		$this->assertStringContainsString( 'stepup=1', $where );
		$this->assertTrue( \Sigil\Policy::get()['limit_passwords'], 'nothing was saved' );
	}

	public function test_loosening_with_a_fresh_proof_goes_through(): void {
		$admin = $this->admin_with_totp();
		$this->sign_in( $admin, HOUR_IN_SECONDS );
		\Sigil\Step_Up::record( $admin, true );

		$this->save_settings( array( 'enabled' => '1', 'passwordless' => '1' ) );

		$this->assertFalse( \Sigil\Policy::get()['limit_passwords'] );
	}

	public function test_tightening_needs_no_confirmation(): void {
		$admin = $this->admin_with_totp();
		$this->sign_in( $admin, HOUR_IN_SECONDS );

		$this->save_settings( array( 'enabled' => '1', 'passwordless' => '1', 'limit_passwords' => '1', 'enforce_all' => '1' ) );

		$this->assertTrue( \Sigil\Policy::get()['enforce_all'] );
	}

	private function post_to( callable $handler, string $action, array $post = array() ): string {
		$_POST                = $post;
		$_REQUEST             = $post;
		$_REQUEST['_wpnonce'] = wp_create_nonce( $action );

		add_filter(
			'wp_redirect',
			static function ( $location ) {
				throw new \RuntimeException( (string) $location );
			}
		);

		try {
			$handler();
		} catch ( \RuntimeException $e ) {
			return $e->getMessage();
		}

		return '';
	}

	public function test_bringing_a_narrower_wp_2fa_policy_across_is_held(): void {
		$wp_2fa = array( 'enforcement-policy' => 'certain-roles-only', 'enforced_roles' => array( 'editor' ) );
		update_option( 'wp_2fa_policy', $wp_2fa );
		update_site_option( 'wp_2fa_policy', $wp_2fa );
		\Sigil\Policy::update( array( 'enforce_all' => true ) );
		$admin = $this->admin_with_totp();
		$this->sign_in( $admin, HOUR_IN_SECONDS );
		$handler = array( \Sigil\Import_Migration::instance(), 'handle_policy_post' );

		$this->assertStringContainsString( 'stepup=1', $this->post_to( $handler, 'sigil_import_wp_2fa_policy' ) );
		$this->assertTrue( \Sigil\Policy::get()['enforce_all'], 'nothing was saved' );

		\Sigil\Step_Up::record( $admin, true );
		$this->assertStringContainsString( 'updated=1', $this->post_to( $handler, 'sigil_import_wp_2fa_policy' ) );
		$this->assertFalse( \Sigil\Policy::get()['enforce_all'] );
		$this->assertTrue( \Sigil\Policy::get()['roles']['editor'] );
	}

	public function test_narrowing_the_policy_from_the_wizard_is_held(): void {
		\Sigil\Policy::update( array( 'enforce_all' => true ) );
		$admin = $this->admin_with_totp();
		$this->sign_in( $admin, HOUR_IN_SECONDS );
		$handler = array( \Sigil\Wizard::instance(), 'save_policy' );
		$post    = array( 'roles' => array( 'editor' => '1' ), 'grace_days' => '7' );

		$this->assertStringContainsString( 'stepup=1', $this->post_to( $handler, 'sigil_wizard_policy', $post ) );
		$this->assertTrue( \Sigil\Policy::get()['enforce_all'], 'nothing was saved' );

		\Sigil\Step_Up::record( $admin, true );
		$this->assertStringContainsString( 'updated=1', $this->post_to( $handler, 'sigil_wizard_policy', $post ) );
		$this->assertFalse( \Sigil\Policy::get()['enforce_all'] );
	}

	/**
	 * @param array<string, mixed> $extra
	 */
	private function save_with( array $extra ): string {
		$_POST                = array_merge( array( 'sigil_policy' => array( 'enabled' => '1', 'passwordless' => '1', 'limit_passwords' => '1' ) ), $extra );
		$_REQUEST             = $_POST;
		$_REQUEST['_wpnonce'] = wp_create_nonce( 'sigil_save_settings' );

		add_filter(
			'wp_redirect',
			static function ( $location ) {
				throw new \RuntimeException( (string) $location );
			}
		);

		try {
			\Sigil\Settings::instance()->handle_save();
		} catch ( \RuntimeException $e ) {
			return $e->getMessage();
		}

		return '';
	}

	/**
	 * @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}>
	 */
	public static function loosening_saves(): array {
		return array(
			'longer trust'      => array( array( 'trusted_days' => 30 ), array( 'sigil_trusted_days' => '365', 'sigil_trusted_enabled' => '1' ) ),
			'trusted devices on' => array( array( 'trusted_enabled' => false ), array( 'sigil_trusted_days' => '30', 'sigil_trusted_enabled' => '1' ) ),
			'more trusting roles' => array( array( 'trusted_roles' => array( 'editor' => true ) ), array( 'sigil_trusted_days' => '30', 'sigil_trusted_enabled' => '1', 'sigil_trusted_roles' => array( 'editor' => '1', 'author' => '1' ) ) ),
			'zero setup on'     => array( array(), array( 'sigil_zero_setup' => '1' ) ),
		);
	}

	/**
	 * @dataProvider loosening_saves
	 * @param array<string, mixed> $start
	 * @param array<string, mixed> $post
	 */
	public function test_loosening_the_switches_beside_the_policy_is_held_too( array $start, array $post ): void {
		\Sigil\Policy::update( array_merge( array( 'trusted_enabled' => true, 'trusted_days' => 30, 'trusted_roles' => array(), 'zero_setup' => false ), $start ) );
		$this->sent = array();
		$before     = \Sigil\Policy::protections();

		$admin = $this->admin_with_totp();
		$this->sign_in( $admin, HOUR_IN_SECONDS );

		$this->assertStringContainsString( 'stepup=1', $this->save_with( $post ) );
		$this->assertSame( $before, \Sigil\Policy::protections(), 'nothing was saved' );

		\Sigil\Step_Up::record( $admin, true );
		$this->save_with( $post );

		$this->assertNotSame( $before, \Sigil\Policy::protections() );
		$this->assertNotEmpty( $this->sent, 'the site contact is told' );
	}

	public function test_unblocking_application_passwords_and_narrowing_the_capability_count_as_loosening(): void {
		\Sigil\Policy::update( array( 'block_app_passwords' => array( 'editor' => true ), 'min_capability' => 'edit_posts' ) );

		$this->assertSame( array( 'Blocking application passwords for the editor role' ), \Sigil\Policy::weakened_by( array( 'block_app_passwords' => array() ) ) );
		$this->assertNotSame( array(), \Sigil\Policy::weakened_by( array( 'min_capability' => 'manage_options' ) ), 'fewer roles are covered' );
		$this->assertSame( array(), \Sigil\Policy::weakened_by( array( 'min_capability' => 'read' ) ), 'more roles are covered' );
	}

	public function test_allowing_more_wrong_passwords_or_shorter_pauses_counts_as_loosening(): void {
		\Sigil\Policy::update( array( 'password_limits' => array( 'attempts' => 5, 'ip_attempts' => 50, 'window' => 900, 'max_lockout' => 3600 ) ) );

		$this->assertSame( array( 'How many wrong passwords are allowed' ), \Sigil\Policy::weakened_by( array( 'password_limits' => array( 'attempts' => 6 ) ) ) );
		$this->assertSame( array( 'How many wrong passwords are allowed' ), \Sigil\Policy::weakened_by( array( 'password_limits' => array( 'ip_attempts' => 100 ) ) ) );
		$this->assertSame( array( 'How long a sign-in pause lasts' ), \Sigil\Policy::weakened_by( array( 'password_limits' => array( 'window' => 600 ) ) ) );
		$this->assertSame( array( 'How long a sign-in pause lasts' ), \Sigil\Policy::weakened_by( array( 'password_limits' => array( 'max_lockout' => 1800 ) ) ) );
		$this->assertSame( array(), \Sigil\Policy::weakened_by( array( 'password_limits' => array( 'attempts' => 3, 'window' => 1800, 'max_lockout' => 7200 ) ) ), 'stricter numbers' );
	}

	public function test_changing_the_numbers_while_limiting_is_off_is_not_loosening(): void {
		\Sigil\Policy::update( array( 'limit_passwords' => false ) );

		$this->assertSame( array(), \Sigil\Policy::weakened_by( array( 'password_limits' => array( 'attempts' => 50 ) ) ) );
	}

	public function test_raising_the_attempt_limit_from_a_stale_session_is_held(): void {
		$admin = $this->admin_with_totp();
		$this->sign_in( $admin, HOUR_IN_SECONDS );

		$where = $this->save_settings( array( 'enabled' => '1', 'passwordless' => '1', 'limit_passwords' => '1', 'password_limits' => array( 'attempts' => '20' ) ) );

		$this->assertStringContainsString( 'stepup=1', $where );
		$this->assertSame( 5, \Sigil\Policy::get()['password_limits']['attempts'], 'nothing was saved' );
	}

	/**
	 * @return array<string, array{0: string}>
	 */
	public static function policy_routes(): array {
		return array(
			'the settings screen' => array( 'settings' ),
			'REST'                => array( 'rest' ),
			'the wizard'          => array( 'wizard' ),
			'the WP 2FA policy'   => array( 'wp-2fa' ),
		);
	}

	/**
	 * Ask for a grace period of this many days, requiring it for editors.
	 *
	 * @return bool Whether it was held for confirmation.
	 */
	private function ask_for_grace( string $route, int $days ): bool {
		if ( 'rest' === $route ) {
			$request = new \WP_REST_Request( 'PUT', '/sigil/v1/policy' );
			$request->set_body_params( array( 'grace_days' => $days ) );
			$response = rest_do_request( $request );
			$this->assertContains( $response->get_status(), array( 200, 403 ) );

			return 403 === $response->get_status() && 'sigil_step_up_required' === $response->get_data()['code'];
		}

		if ( 'settings' === $route ) {
			$where = $this->save_settings( array( 'enabled' => '1', 'passwordless' => '1', 'limit_passwords' => '1', 'roles' => array( 'editor' => '1' ), 'grace_days' => (string) $days ) );
		} elseif ( 'wizard' === $route ) {
			$where = $this->post_to( array( \Sigil\Wizard::instance(), 'save_policy' ), 'sigil_wizard_policy', array( 'roles' => array( 'editor' => '1' ), 'grace_days' => (string) $days ) );
		} else {
			$wp_2fa = array( 'enforcement-policy' => 'certain-roles-only', 'enforced_roles' => array( 'editor' ), 'grace-period' => $days, 'grace-period-denominator' => 'days' );
			update_option( 'wp_2fa_policy', $wp_2fa );
			update_site_option( 'wp_2fa_policy', $wp_2fa );
			$where = $this->post_to( array( \Sigil\Import_Migration::instance(), 'handle_policy_post' ), 'sigil_import_wp_2fa_policy' );
		}
		$this->assertMatchesRegularExpression( '/(stepup|updated)=1/', $where );

		return false !== strpos( $where, 'stepup=1' );
	}

	/**
	 * @dataProvider policy_routes
	 */
	public function test_a_longer_grace_period_is_held_on_every_route( string $route ): void {
		\Sigil\Policy::update( array( 'roles' => array( 'editor' => true ), 'grace_days' => 7 ) );
		$admin = $this->admin_with_totp();
		$this->sign_in( $admin, HOUR_IN_SECONDS );
		$this->sent = array();

		$this->assertTrue( $this->ask_for_grace( $route, 30 ) );
		$this->assertSame( 7, \Sigil\Policy::get()['grace_days'], 'nothing was saved' );

		\Sigil\Step_Up::record( $admin, true );
		$this->assertFalse( $this->ask_for_grace( $route, 30 ) );
		$this->assertSame( 30, \Sigil\Policy::get()['grace_days'] );
		$this->assertStringContainsString( 'How long people have to set it up', $this->sent[0]['message'] ?? '', 'the site contact is told' );
	}

	/**
	 * @dataProvider policy_routes
	 */
	public function test_a_shorter_or_unchanged_grace_period_is_not_held( string $route ): void {
		\Sigil\Policy::update( array( 'roles' => array( 'editor' => true ), 'grace_days' => 400 ) );
		$this->sent = array();
		$this->sign_in( $this->admin_with_totp(), HOUR_IN_SECONDS );

		$this->assertFalse( $this->ask_for_grace( $route, 400 ) );
		$this->assertSame( 400, \Sigil\Policy::get()['grace_days'], 'a long period already chosen is kept' );
		$this->assertFalse( $this->ask_for_grace( $route, 3 ) );
		$this->assertSame( 3, \Sigil\Policy::get()['grace_days'] );
		$this->assertSame( array(), $this->sent );
	}

	/**
	 * @dataProvider policy_routes
	 */
	public function test_a_first_setup_may_choose_any_grace_period( string $route ): void {
		\Sigil\Network::delete_option( \Sigil\Policy::OPTION_KEY );
		$this->sign_in( $this->admin_with_totp(), HOUR_IN_SECONDS );

		$this->assertFalse( $this->ask_for_grace( $route, 90 ) );
		$this->assertSame( 90, \Sigil\Policy::get()['grace_days'] );
	}

	public function test_the_grace_period_only_counts_while_the_requirement_stays_on(): void {
		$this->assertSame( array( 'How long people have to set it up' ), \Sigil\Policy::weakened_by( array( 'grace_days' => 8 ) ) );
		$this->assertSame( array( 'Requiring two-factor authentication' ), \Sigil\Policy::weakened_by( array( 'enabled' => false, 'grace_days' => 30 ) ), 'listed once, as switched off' );

		\Sigil\Policy::update( array( 'enabled' => false ) );
		$this->assertSame( array(), \Sigil\Policy::weakened_by( array( 'grace_days' => 30 ) ) );
		$this->assertSame( array(), \Sigil\Policy::weakened_by( array( 'enabled' => true, 'grace_days' => 30 ) ) );
	}

	public function test_a_longer_grace_period_leaves_a_running_deadline_alone(): void {
		\Sigil\Policy::update( array( 'roles' => array( 'editor' => true ), 'grace_days' => 7 ) );
		$started = self::factory()->user->create( array( 'role' => 'editor' ) );
		$waiting = self::factory()->user->create( array( 'role' => 'editor' ) );
		$running = \Sigil\Policy::deadline_for( $started );

		\Sigil\Policy::update( array( 'grace_days' => 30 ) );

		$this->assertSame( $running, \Sigil\Policy::deadline_for( $started ) );
		$this->assertEqualsWithDelta( time() + 30 * DAY_IN_SECONDS, \Sigil\Policy::deadline_for( $waiting ), 5, 'not seen before the change' );
	}

	public function test_tightening_the_switches_beside_the_policy_needs_no_confirmation(): void {
		\Sigil\Policy::update( array( 'trusted_enabled' => true, 'trusted_days' => 30, 'trusted_roles' => array(), 'zero_setup' => true ) );
		$admin = $this->admin_with_totp();
		$this->sign_in( $admin, HOUR_IN_SECONDS );

		$this->save_with( array( 'sigil_trusted_days' => '7', 'sigil_trusted_enabled' => '1' ) );

		$this->assertSame( 7, \Sigil\Trusted_Devices::trust_days() );
		$this->assertFalse( \Sigil\Zero_Setup::is_enabled() );
	}
}
