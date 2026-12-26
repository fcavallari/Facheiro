<?php
// Assert real CLI results independently of the continuous/resumed comparison.
if ($argc !== 7) {
    fwrite(STDERR, "Usage: php tests/database-integration.php SINGLE NETWORK BAD_PASSWORD BAD_PREFIX LOG CHECKSUMS\n");
    exit(1);
}

function expect($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function scan($root, $exit, array $options)
{
    // The standalone CLI parses its key=value arguments as a query string.
    $args = array_merge(array(PHP_BINARY, __DIR__ . '/../bin/facheiro.php',
        'format=json', 'coverage=1', 'scandirectory=' . rawurlencode($root)), $options);
    // Capture CLI diagnostics separately from JSON for exit status failures.
    $stderr = tempnam(sys_get_temp_dir(), 'facheiro-cli-');
    expect(false !== $stderr, 'Could not create a CLI diagnostics file');
    try {
        exec(implode(' ', array_map('escapeshellarg', $args)) . ' 2>' . escapeshellarg($stderr), $lines, $status);
        expect($status === $exit, 'Expected exit ' . $exit . ', got ' . $status . "\n" . file_get_contents($stderr));
        expect(!empty($lines), 'No CLI events');
        $events = array();
        foreach ($lines as $line) {
            $event = json_decode($line, true);
            expect(isset($event['event']), 'Invalid CLI event: ' . $line);
            $events[] = $event;
        }
        return $events;
    } finally {
        unlink($stderr);
    }
}

function one_event(array $events, array $fields, $detail = '')
{
    $matches = array();
    foreach ($events as $event) {
        foreach ($fields as $key => $value) {
            if (!array_key_exists($key, $event) || $event[$key] !== $value) {
                continue 2;
            }
        }
        $matches[] = $event;
    }
    expect(count($matches) === 1, 'Expected exactly one matching event: ' . json_encode($fields));
    if ('' !== $detail) {
        expect(isset($matches[0]['detail']) && strpos($matches[0]['detail'], $detail) !== false,
            'Unexpected detail: ' . json_encode($matches[0]));
    }
}

function summary(array $events, $name, array $fields)
{
    one_event($events, array('event' => 'summary', 'scan' => $name) + $fields);
}

function finding(array $events, $severity, $type, $path, $detail = '')
{
    one_event($events, array('event' => 'finding', 'severity' => $severity, 'type' => $type, 'path' => $path), $detail);
}

function database_coverage(array $events, $selected, $checked, array $reasons = array())
{
    summary($events, 'coverage_database', array('unit' => 'queries', 'selected' => $selected, 'checked' => $checked,
        'omitted' => $selected - $checked, 'complete' => empty($reasons), 'reasons' => $reasons));
}

list(, $single, $network, $bad_password, $bad_prefix, $log, $checksums) = $argv;
$scanall = array('scanall=1', 'noselfcheck=1', 'checksumdir=' . rawurlencode($checksums));
try {
    $events = scan($single, 2, array('scandb=1'));
    finding($events, 'INFO', 'DB_ADMIN_USER', 'db:fixture_users:ID=3');
    finding($events, 'INFO', 'DB_SITE_URL', 'db:fixture_options:siteurl');
    finding($events, 'MEDIUM', 'DB_OPTION_IOC', 'db:fixture_options:fixture_notice');
    finding($events, 'MEDIUM', 'DB_POST_IOC', 'db:fixture_posts:ID=5');
    finding($events, 'MEDIUM', 'DB_POST_IOC', 'db:fixture_posts:ID=41');
    summary($events, 'database', array('ADMINS' => 2, 'OPTIONS' => 4, 'FLAGGED_OPTIONS' => 1, 'FLAGGED_POSTS' => 2));
    database_coverage($events, 3, 3);
    echo "PASS  CLI single-site MariaDB findings and coverage\n";

    $events = scan($network, 3, array_merge($scanall, array('scanlog=' . rawurlencode($log))));
    finding($events, 'INFO', 'DB_SUPER_ADMIN', 'db:fixture_sitemeta:site_admins');
    finding($events, 'INFO', 'DB_ADMIN_USER', 'db:fixture_users:ID=17', 'administrator of site 27');
    finding($events, 'MEDIUM', 'DB_OPTION_IOC', 'db:fixture_27_options:fixture_notice');
    finding($events, 'MEDIUM', 'DB_POST_IOC', 'db:fixture_27_posts:ID=41', 'Last subsite documentation');
    summary($events, 'database', array('SITES' => 27, 'SUPER_ADMINS' => 1, 'ADMINS' => 28,
        'OPTIONS' => 111, 'FLAGGED_OPTIONS' => 27, 'FLAGGED_POSTS' => 27));
    database_coverage($events, 84, 84);
    finding($events, 'MEDIUM', 'LOG_IOC', $log, 'access.wp-login.bruteforce: 50 hit(s)');
    finding($events, 'HIGH', 'LOG_FILE_CORRELATION', $network . '/wp-admin/fixture-correlate.php', '50 flagged requests in window');
    summary($events, 'coverage_scanlog', array('selected' => 1, 'checked' => 1, 'complete' => true,
        'metrics' => array('excluded_files' => 0, 'read_files' => 1, 'read_lines' => 1100, 'recognized_lines' => 1100)));
    echo "PASS  CLI multisite MariaDB pagination, access log and correlation\n";

    $events = scan($bad_password, 1, array('scandb=1'));
    one_event($events, array('event' => 'error'), 'could not connect');
    database_coverage($events, 0, 0, array('database_unavailable' => 1));
    $events = scan($bad_password, 2, $scanall);
    finding($events, 'ERROR', 'DB_UNAVAILABLE', $bad_password . '/wp-config.php', 'the database was NOT scanned');
    database_coverage($events, 0, 0, array('database_unavailable' => 1));
    echo "PASS  CLI wrong password retains distinct fatal and scanall exit codes\n";

    foreach (array(array('scandb=1'), $scanall) as $options) {
        $events = scan($bad_prefix, 2, $options);
        foreach (array('users', 'options', 'posts') as $table) {
            finding($events, 'ERROR', 'DB_QUERY_FAILED', 'db:absent_' . $table);
        }
        database_coverage($events, 3, 0, array('query_failed' => 3));
    }
    echo "PASS  CLI wrong prefix reports incomplete query coverage\n";
} catch (RuntimeException $error) {
    fwrite(STDERR, 'FAIL  ' . $error->getMessage() . "\n");
    exit(1);
}
