<?php

declare( strict_types=1 );

use Sigil\App_Passwords;
use Sigil\Authorize_Screen;
use Sigil\Step_Up;

require_once dirname( __DIR__ ) . '/includes/class-authorize-screen.php';

/**
 * An application password skips the second factor and outlives the session, so
 * creating your own needs the same fresh proof as changing your password.
 */
class Test_App_Password_Confirm extends WP_UnitTestCase {

	use Clears_Attempts;
	use Signed_In;

	private const PASS  = 'correct horse battery';
	private const STALE = HOUR_IN_SECONDS;
	private const APP   = array(
		'app_name'    => "Zoë's app & more",
		'app_id'      => '5c8a3b1e-0d3f-4b7a-9f52-2f1f6b0c9d11',
		'success_url' => 'https://app.example.com/done?state=a%2Bb&next=1#top',
		'reject_url'  => 'myapp://cancelled?why=user',
	);

	private ?string $address = null;

	public function set_up(): void {
		parent::set_up();
		$this->address          = $_SERVER['REMOTE_ADDR'] ?? null;
		$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
		\Sigil\Credential_Changes::instance()->register();
		Authorize_Screen::instance()->register();
		$this->forget_app_password_sign_ins();
		add_filter(
			'wp_redirect',
			static function ( $location ) {
				throw new \RuntimeException( (string) $location );
			}
		);
	}

	public function tear_down(): void {
		$_GET     = array();
		$_POST    = array();
		$_REQUEST = array();
		unset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'], $_SERVER['REMOTE_ADDR'] );
		if ( null !== $this->address ) {
			$_SERVER['REMOTE_ADDR'] = $this->address;
		}
		$this->forget_app_password_sign_ins();
		parent::tear_down();
	}

	private function forget_app_password_sign_ins(): void {
		$seen = new ReflectionProperty( App_Passwords::class, 'app_password_users' );
		$seen->setAccessible( true );
		$seen->setValue( App_Passwords::instance(), array() );
	}

	private function user( bool $two_factor = true, string $role = 'editor' ): int {
		$user = (int) self::factory()->user->create(
			array(
				'role'      => $role,
				'user_pass' => self::PASS,
			)
		);
		if ( $two_factor ) {
			\Sigil\Store::set_method( $user, 'email', array( 'enrolled_at' => time() ) );
		}

		return $user;
	}

	private function create_over_rest( string $who ): WP_REST_Response {
		$request = new WP_REST_Request( 'POST', '/wp/v2/users/' . $who . '/application-passwords' );
		$request->set_param( 'name', 'App ' . wp_generate_password( 6, false ) );

		return rest_do_request( $request );
	}

	private function count_for( int $user ): int {
		return count( WP_Application_Passwords::get_user_application_passwords( $user ) );
	}

	/**
	 * Post one of the authorize screen's buttons, up to where WordPress would
	 * create the password.
	 *
	 * @param array<string, string> $fields
	 * @return string Where it was sent instead, or empty when it went through.
	 */
	private function post_authorize( array $fields ): string {
		// WordPress prints the name in its form with the slashes still on.
		$app      = array_merge( self::APP, array( 'app_name' => wp_slash( self::APP['app_name'] ) ) );
		$_POST    = wp_slash( array_merge( array( 'action' => 'authorize_application_password' ), $app, $fields ) );
		$_REQUEST = $_POST;

		try {
			do_action( 'load-authorize-application.php' );
		} catch ( \RuntimeException $e ) {
			return $e->getMessage();
		}

		return '';
	}

	/**
	 * Open an address the way a browser would.
	 */
	private function visit( string $url ): string {
		wp_parse_str( (string) wp_parse_url( $url, PHP_URL_QUERY ), $query );
		$_GET     = wp_slash( $query );
		$_POST    = array();
		$_REQUEST = $_GET;

		remove_all_actions( 'admin_notices' );
		do_action( 'load-authorize-application.php' );
		ob_start();
		do_action( 'admin_notices' );

		return (string) ob_get_clean();
	}

	/**
	 * Submit the confirm form that was on the screen.
	 */
	private function submit_confirm( string $html, string $password ): string {
		preg_match_all( '/<input type="hidden"[^>]* name="([^"]*)" value="([^"]*)"/', $html, $fields, PREG_SET_ORDER );
		$post = array( 'sigil_step_up_password' => $password );
		foreach ( $fields as $field ) {
			$post[ $field[1] ] = html_entity_decode( $field[2], ENT_QUOTES );
		}
		$this->assertSame( 'sigil_step_up', $post['action'] );

		$_GET     = array();
		$_POST    = wp_slash( $post );
		$_REQUEST = $_POST;

		try {
			\Sigil\Enrolment::instance()->handle_step_up_post();
		} catch ( \RuntimeException $e ) {
			return $e->getMessage();
		}

		return '';
	}

	/**
	 * @return array<string, array{0: string}>
	 */
	public static function rest_routes(): array {
		return array(
			'the authorize screen' => array( 'me' ),
			'the profile screen'   => array( 'id' ),
		);
	}

	/**
	 * @dataProvider rest_routes
	 */
	public function test_rest_is_refused_on_an_old_sign_in_and_allowed_after_confirming( string $who ): void {
		$user = $this->user();
		$who  = 'me' === $who ? 'me' : (string) $user;
		$this->sign_in( $user, self::STALE );

		$refused = $this->create_over_rest( $who );
		$this->assertSame( 403, $refused->get_status() );
		$this->assertSame( 'sigil_step_up_required', $refused->get_data()['code'] );
		$this->assertSame( 0, $this->count_for( $user ) );

		$this->assertTrue( Step_Up::prove( $user, array( 'password' => self::PASS ) ) );
		$this->assertSame( 201, $this->create_over_rest( $who )->get_status() );
		$this->assertSame( 1, $this->count_for( $user ) );
	}

	public function test_a_recent_sign_in_is_not_asked(): void {
		$user = $this->user();
		$this->sign_in( $user, MINUTE_IN_SECONDS );

		$this->assertSame( 201, $this->create_over_rest( 'me' )->get_status() );
	}

	public function test_naming_the_account_another_way_does_not_get_round_it(): void {
		$user = $this->user();
		$this->sign_in( $user, self::STALE );

		foreach ( array( '/WP/V2/USERS/me/application-passwords', '/wp/v2/users/ME/application-passwords', '/wp/v2/users/0' . $user . '/application-passwords' ) as $route ) {
			$request = new WP_REST_Request( 'POST', $route );
			$request->set_param( 'name', 'App' );
			$this->assertGreaterThanOrEqual( 400, rest_do_request( $request )->get_status(), $route );
		}

		$request = new WP_REST_Request( 'POST', '/wp/v2/users/' . ( $user + 1000 ) . '/application-passwords' );
		$request->set_header( 'Content-Type', 'application/json' );
		$request->set_body( (string) wp_json_encode( array( 'name' => 'App', 'user_id' => 'me' ) ) );
		$this->assertSame( 403, rest_do_request( $request )->get_status() );
		$this->assertSame( 0, $this->count_for( $user ) );
	}

	public function test_reading_renaming_and_revoking_are_not_asked(): void {
		$user = $this->user();
		list( , $item ) = WP_Application_Passwords::create_new_application_password( $user, array( 'name' => 'Old' ) );
		$this->sign_in( $user, self::STALE );
		$route = '/wp/v2/users/me/application-passwords';

		$this->assertSame( 200, rest_do_request( new WP_REST_Request( 'GET', $route ) )->get_status() );
		$rename = new WP_REST_Request( 'POST', $route . '/' . $item['uuid'] );
		$rename->set_param( 'name', 'New' );
		$this->assertSame( 200, rest_do_request( $rename )->get_status() );
		$this->assertSame( 200, rest_do_request( new WP_REST_Request( 'DELETE', $route . '/' . $item['uuid'] ) )->get_status() );
	}

	public function test_an_account_without_two_factor_is_not_asked(): void {
		$user = $this->user( false );
		$this->sign_in( $user, self::STALE );

		$this->assertSame( 201, $this->create_over_rest( 'me' )->get_status() );
		$this->assertSame( 201, $this->create_over_rest( (string) $user )->get_status() );
		$this->assertSame( '', $this->post_authorize( array( 'approve' => 'Yes' ) ) );
		$this->assertSame( '', $this->visit( add_query_arg( array_map( 'rawurlencode', self::APP ), admin_url( 'authorize-application.php' ) ) ) );
	}

	public function test_an_administrator_creating_someone_elses_is_not_asked(): void {
		$user  = $this->user();
		$admin = $this->user( true, 'administrator' );
		if ( is_multisite() ) {
			grant_super_admin( $admin );
		}
		$this->sign_in( $admin, self::STALE );

		$this->assertSame( 201, $this->create_over_rest( (string) $user )->get_status() );
	}

	/**
	 * Sign a request in with an application password through WordPress's own
	 * check of the Authorization header.
	 *
	 * @param string $cookie A session cookie sent with it, if any.
	 */
	private function request_with_app_password( int $user, string $password, string $cookie = '' ): void {
		$_SERVER['PHP_AUTH_USER'] = get_userdata( $user )->user_login;
		$_SERVER['PHP_AUTH_PW']   = $password;
		unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
		if ( '' !== $cookie ) {
			$_COOKIE[ LOGGED_IN_COOKIE ] = $cookie;
		}
		add_filter( 'application_password_is_api_request', '__return_true' );
		$this->forget_app_password_sign_ins();

		$GLOBALS['current_user'] = null;
		$this->assertSame( $user, get_current_user_id() );
	}

	public function test_a_request_signed_in_with_an_application_password_can_create_the_next_one(): void {
		$user = $this->user();
		list( $password ) = WP_Application_Passwords::create_new_application_password( $user, array( 'name' => 'Rotation' ) );
		$this->request_with_app_password( $user, $password );

		$this->assertTrue( App_Passwords::instance()->used_application_password( $user ) );
		$this->assertSame( 201, $this->create_over_rest( 'me' )->get_status() );
		$this->assertSame( 201, $this->create_over_rest( (string) $user )->get_status() );
	}

	public function test_a_session_gains_nothing_from_an_application_password_header(): void {
		$user = $this->user();
		list( $password ) = WP_Application_Passwords::create_new_application_password( $user, array( 'name' => 'Real' ) );
		$this->sign_in( $user, self::STALE );
		$cookie = $_COOKIE[ LOGGED_IN_COOKIE ];

		foreach ( array( 'a wrong one' => 'not the password', 'a right one' => $password ) as $label => $sent ) {
			$this->request_with_app_password( $user, $sent, $cookie );
			$this->assertSame( 403, $this->create_over_rest( 'me' )->get_status(), $label );
		}

		// Even where something else on the site checked the header.
		do_action( 'application_password_did_authenticate', get_userdata( $user ), array() );
		$this->assertTrue( App_Passwords::instance()->used_application_password( $user ) );
		$this->assertSame( 403, $this->create_over_rest( 'me' )->get_status() );
		$this->assertSame( 1, $this->count_for( $user ) );
	}

	public function test_someone_elses_application_password_exempts_nobody(): void {
		$user  = $this->user();
		$other = $this->user();
		$this->sign_in( $user, self::STALE );
		do_action( 'application_password_did_authenticate', get_userdata( $other ), array() );

		$this->assertSame( 403, $this->create_over_rest( 'me' )->get_status() );
	}

	public function test_approving_without_javascript_confirms_and_comes_back_with_everything(): void {
		$user = $this->user();
		$this->sign_in( $user, self::STALE );

		$back = $this->post_authorize( array( 'approve' => 'Yes' ) );
		$this->assertStringStartsWith( admin_url( 'authorize-application.php?' ), $back );

		$html = $this->visit( $back );
		$this->assertSame( self::APP, array_intersect_key( wp_unslash( $_GET ), self::APP ) );
		$this->assertStringContainsString( 'name="sigil_step_up_password"', $html );

		$wrong = $this->submit_confirm( $html, 'not it' );
		$html  = $this->visit( $wrong );
		$this->assertSame( self::APP, array_intersect_key( wp_unslash( $_GET ), self::APP ) );
		$this->assertStringContainsString( 'That did not confirm it is you', $html );

		$right = $this->submit_confirm( $html, self::PASS );
		$this->assertStringStartsWith( admin_url( 'authorize-application.php?' ), $right );
		$html = $this->visit( $right );
		$this->assertSame( self::APP, array_intersect_key( wp_unslash( $_GET ), self::APP ) );
		$this->assertStringNotContainsString( 'sigil_step_up_password', $html );
		$this->assertStringContainsString( 'You can approve the connection now', $html );

		$this->assertSame( '', $this->post_authorize( array( 'approve' => 'Yes' ) ), 'WordPress handles it from here' );
	}

	public function test_addresses_wordpress_refuses_are_still_refused_after_confirming(): void {
		require_once ABSPATH . 'wp-admin/includes/user.php';
		$user = $this->user();
		$this->sign_in( $user, self::STALE );

		foreach ( array( 'javascript:alert(1)', 'data:text/html,x', 'not-an-address' ) as $bad ) {
			$back = $this->post_authorize( array( 'approve' => 'Yes', 'success_url' => $bad ) );
			wp_parse_str( (string) wp_parse_url( $back, PHP_URL_QUERY ), $query );

			$this->assertSame( $bad, $query['success_url'] );
			$this->assertSame( wp_parse_url( admin_url(), PHP_URL_HOST ), wp_parse_url( $back, PHP_URL_HOST ) );
			$this->assertWPError( wp_is_authorize_application_password_request_valid( $query, get_userdata( $user ) ) );
		}
	}

	public function test_markup_in_what_the_application_sent_stays_text(): void {
		$user = $this->user();
		$this->sign_in( $user, self::STALE );

		$html = $this->visit( add_query_arg( 'app_name', rawurlencode( '"><script>alert(1)</script>' ), admin_url( 'authorize-application.php' ) ) );

		$this->assertStringContainsString( 'name="app_name"', $html );
		$this->assertStringNotContainsString( '<script>alert', $html );
	}

	public function test_rejecting_is_never_asked(): void {
		$user = $this->user();
		$this->sign_in( $user, self::STALE );

		$this->assertSame( '', $this->post_authorize( array( 'reject' => 'No' ) ) );
	}

	public function test_a_link_cannot_claim_it_was_confirmed(): void {
		$user = $this->user();
		$this->sign_in( $user, self::STALE );

		$html = $this->visit( add_query_arg( 'sigil_status', 'success', admin_url( 'authorize-application.php' ) ) );

		$this->assertStringNotContainsString( 'You can approve the connection now', $html );
		$this->assertStringContainsString( 'name="sigil_step_up_password"', $html );
	}

	public function test_code_that_creates_one_directly_is_unaffected(): void {
		$user = $this->user();
		$this->sign_in( $user, self::STALE );

		$this->assertNotWPError( WP_Application_Passwords::create_new_application_password( $user, array( 'name' => 'WP-CLI' ) ) );
	}
}
