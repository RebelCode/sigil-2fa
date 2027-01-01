<?php

declare( strict_types=1 );

/**
 * WP-CLI consumes its global options before a command sees them, so a command that
 * declares one never receives the value.
 */
final class Test_CLI_Options extends WP_UnitTestCase {

	private const GLOBALS = [ 'path', 'url', 'ssh', 'http', 'user', 'skip-plugins', 'skip-themes', 'skip-packages', 'require', 'exec', 'context', 'color', 'no-color', 'debug', 'prompt', 'quiet' ];

	public function test_no_command_declares_a_global_option(): void {
		require_once dirname( __DIR__ ) . '/includes/class-cli.php';
		$class = new ReflectionClass( \Sigil\CLI::class );
		$seen  = 0;
		foreach ( $class->getMethods( ReflectionMethod::IS_PUBLIC ) as $method ) {
			preg_match_all( '/\[--([a-z-]+)(?:=<[^>]+>)?\]/', (string) $method->getDocComment(), $m );
			$seen += count( $m[1] );
			$this->assertSame( [], array_values( array_intersect( $m[1], self::GLOBALS ) ), $method->getName() );
		}
		$this->assertGreaterThan( 3, $seen );
	}
}
