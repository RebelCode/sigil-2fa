<?php

declare( strict_types=1 );

class Test_Settings_Screens extends WP_UnitTestCase {

	private int $admin;

	public function set_up(): void {
		parent::set_up();

		$this->admin = self::factory()->user->create( array( 'role' => 'administrator' ) );
		if ( is_multisite() ) {
			grant_super_admin( $this->admin );
		}
		wp_set_current_user( $this->admin );
	}

	private function require_editors( int $grace_days ): void {
		\Sigil\Policy::update( array( 'enabled' => true, 'roles' => array( 'editor' => true ), 'grace_days' => $grace_days ) );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
	}

	private function import_sections(): string {
		ob_start();
		\Sigil\Import_Migration::instance()->render_sections();
		return (string) ob_get_clean();
	}

	public function test_a_user_within_grace_gets_the_warning_on_the_front_end(): void {
		$this->require_editors( 7 );

		$html = \Sigil\Frontend::instance()->render();

		$this->assertStringContainsString( '7 days left to set it up', $html );
	}

	public function test_the_setup_link_is_only_added_when_asked_for(): void {
		$this->require_editors( 7 );
		$enforcement = \Sigil\Enforcement::instance();

		$this->assertStringContainsString( 'Set up 2FA now', $enforcement->grace_notice_body( true ) );
		$this->assertStringNotContainsString( 'Set up 2FA now', $enforcement->grace_notice_body( false ) );
	}

	public function test_no_warning_for_a_user_the_policy_does_not_cover(): void {
		$this->require_editors( 7 );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'subscriber' ) ) );

		$this->assertSame( '', \Sigil\Enforcement::instance()->grace_notice_body( true ) );
	}

	public function test_signed_out_visitors_get_a_sign_in_link(): void {
		wp_set_current_user( 0 );

		$this->assertStringContainsString( 'wp-login.php', \Sigil\Frontend::instance()->render() );
	}

	public function test_a_long_import_report_is_capped_and_counts_the_rest(): void {
		$users = array();
		for ( $i = 1; $i <= 1055; $i++ ) {
			$users[] = array( 'user_id' => $i, 'login' => 'member-' . $i . '-end', 'flags' => array(), 'needs_attention' => true );
		}
		\Sigil\Import::remember_report( 'two-factor', $this->admin, array( 'counts' => array( 'users' => 1055 ), 'users' => $users ), true );

		$html = $this->import_sections();

		$this->assertStringContainsString( 'member-50-end', $html );
		$this->assertStringNotContainsString( 'member-51-end', $html );
		$this->assertStringContainsString( 'And 1,005 more users.', $html );
		$this->assertStringContainsString( 'Users with data to look at: 1,055', $html );
	}

	public function test_the_wp_2fa_policy_sentence_uses_role_names_and_one_day(): void {
		add_role( 'shop_lead', 'Shop Lead' );
		update_site_option( 'wp_2fa_policy', array( 'enforcement-policy' => 'certain-roles-only', 'enforced_roles' => array( 'shop_lead' ), 'grace-period' => 1, 'grace-period-denominator' => 'days' ) );
		update_user_meta( $this->admin, 'wp_2fa_enabled_methods', 'totp' );

		$html = $this->import_sections();
		remove_role( 'shop_lead' );

		$this->assertStringContainsString( 'for these roles: Shop Lead, with 1 day to set it up', $html );
	}
}
