<?php
// Exercise the real WordPress admin AJAX job, its report, and its export.
// Usage: php tests/panel-integration.php FRESH_WORDPRESS_ROOT ACCESS_LOG
require_once __DIR__ . '/integration-http.php';

function expect_panel($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function panel_core_reference($root)
{
    $files = array();
    foreach (array('wp-admin', 'wp-includes') as $directory) {
        $paths = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/' . $directory, FilesystemIterator::SKIP_DOTS));
        foreach ($paths as $file) {
            if ($file->isFile()) {
                $files[] = $file->getPathname();
            }
        }
    }
    foreach (glob($root . '/*.php') as $file) {
        if ('wp-config.php' !== basename($file)) {
            $files[] = $file;
        }
    }
    $checksums = array();
    foreach ($files as $file) {
        $checksums[substr($file, strlen($root) + 1)] = md5_file($file);
    }
    expect_panel(false !== file_put_contents(dirname($root) . '/panel-core-checksums.json', json_encode(array('checksums' => $checksums))),
        'Could not write the panel fixture checksums.');
}

function panel_status(array $response, $expected_status, $action)
{
    expect_panel($expected_status === $response['status'], $action . ' returned HTTP ' . $response['status'] . '.');
    return $response['body'];
}

function panel_ajax(IntegrationHttp $http, $action, $nonce, array $fields = array(), $mode = '')
{
    $headers = '' === $mode ? array() : array('X-Facheiro-Panel-Mode: ' . $mode);
    $body = panel_status($http->request('/wp-admin/admin-ajax.php', array('action' => $action, 'nonce' => $nonce) + $fields, $headers), 200, $action);
    $data = json_decode($body, true);
    expect_panel(is_array($data) && !empty($data['success']) && is_array($data['data']), $action . ' did not return a successful AJAX response.');
    return $data['data'];
}

function panel_page(IntegrationHttp $http)
{
    return panel_status($http->request('/wp-admin/admin.php?page=facheiro'), 200, 'Open the Facheiro admin page');
}

function panel_nonce($page)
{
    expect_panel(1 === preg_match('/\bvar\s+facheiroAdmin\s*=\s*(\{[^\r\n]*\});/', $page, $match), 'The Facheiro panel did not enqueue its AJAX configuration.');
    $config = json_decode($match[1], true);
    expect_panel(!empty($config['nonce']), 'The Facheiro panel did not issue a scan nonce.');
    return $config['nonce'];
}

function panel_export(IntegrationHttp $http, $page)
{
    expect_panel(1 === preg_match('~href="([^"]*admin-post\.php\?[^"]*action=facheiro_export[^"]*format=json[^"]*)"~', $page, $match), 'The Facheiro report did not show its JSON export link.');
    $url = html_entity_decode($match[1], ENT_QUOTES, 'UTF-8');
    $base = $http->base_url();
    expect_panel(0 === strpos($url, $base . '/'), 'The export link is outside the fixture server.');
    $body = panel_status($http->request(substr($url, strlen($base))), 200, 'Download the Facheiro report');
    $findings = array();
    foreach (explode("\n", trim($body)) as $line) {
        $event = json_decode($line, true);
        expect_panel(is_array($event) && 'finding' === $event['event'], 'The Facheiro export contains a non-finding record.');
        $findings[] = $event;
    }
    return $findings;
}

function panel_has_finding(array $findings, $type, $text, $path = null)
{
    foreach ($findings as $finding) {
        if ($type === $finding['type'] && false !== strpos($finding['detail'], $text)
            && (null === $path || $path === $finding['path'])) {
            return true;
        }
    }
    return false;
}

function panel_scan(IntegrationHttp $http, $root, $log, $mode)
{
    $nonce = panel_nonce(panel_page($http));
    $status = panel_ajax($http, 'facheiro_start', $nonce, array('log' => $log));
    expect_panel('running' === $status['status'] && !$status['background'], 'The panel did not start a browser-driven job.');
    $start = panel_ajax($http, 'facheiro_panel_fixture_snapshot', $nonce);
    $database_paused = false;
    $log_paused = false;
    $step_count = 0;
    while ('running' === $status['status']) {
        expect_panel(++$step_count <= 100, 'The panel scan did not finish within 100 requests.');
        $status = panel_ajax($http, 'facheiro_step', $nonce, array(), $mode);
        $saved = panel_ajax($http, 'facheiro_panel_fixture_snapshot', $nonce);
        expect_panel($saved['id'] === $start['id'] && $saved['status'] === $status['status'] && $saved['counts'] === $status['counts'],
            'The next HTTP request did not see the job saved by the preceding step.');
        $database_paused = $database_paused || $saved['database_cursor'] > 0;
        $log_paused = $log_paused || $saved['log_cursor'] > 0;
        if ('continuous' === $mode) {
            expect_panel('done' === $status['status'], 'The continuous panel scan did not finish in one step.');
        }
    }
    expect_panel('done' === $status['status'] && 100 === $status['percent'] && '' === $status['error'], 'The panel scan did not complete.');
    expect_panel('resumed' !== $mode || ($step_count > 1 && $database_paused && $log_paused), 'The resumed panel scan did not persist both database and log cursors.');

    $summaries = $saved['summaries'];
    foreach (array('self', 'quickscan', 'integrity', 'timestamps', 'crontab', 'database', 'scanlog', 'correlate', 'signatures') as $stage) {
        expect_panel(isset($summaries['coverage_' . $stage]), 'The saved panel report lacks coverage for ' . $stage . '.');
    }
    foreach (array('database', 'scanlog', 'correlate') as $stage) {
        expect_panel(true === $summaries['coverage_' . $stage]['complete'], 'The saved panel report has incomplete fixture coverage for ' . $stage . '.');
    }
    expect_panel(3 === $summaries['coverage_database']['checked'], 'The panel did not check all fixture queries.');
    $log_metrics = $summaries['coverage_scanlog']['metrics'];
    expect_panel(1100 === $log_metrics['read_lines'] && 1100 === $log_metrics['recognized_lines'], 'The panel log coverage did not account for exactly 1100 fixture records.');
    expect_panel($summaries['coverage_integrity']['metrics']['hashes_compared'] > 0, 'The panel did not compare any reference hashes.');

    $page = panel_page($http);
    expect_panel(false !== strpos($page, 'id="facheiro-coverage"') && 1 === preg_match('~<li data-stage="database">(.*?)</li>~s', $page, $row)
        && 1 === preg_match('/[0-9]+ (?:of|de) [0-9]+ (?:checked|verificados)/', $row[1]),
        'The reloaded panel did not render database coverage.');
    $findings = panel_export($http, $page);
    expect_panel(panel_has_finding($findings, 'DB_OPTION_IOC', '', 'db:fixture_options:facheiro_fixture_notice')
        && panel_has_finding($findings, 'DB_POST_IOC', 'Panel documentation 1')
        && panel_has_finding($findings, 'DB_POST_IOC', 'Panel documentation 2')
        && panel_has_finding($findings, 'LOG_IOC', 'access.wp-login.bruteforce: 50 hit(s)')
        && panel_has_finding($findings, 'LOG_FILE_CORRELATION', '50 flagged requests in window', $root . '/wp-admin/fixture-correlate.php'),
        'The exported panel report is missing database or access-log fixture findings.');
    $counts = array_count_values(array_column($findings, 'severity'));
    $reported = $status['counts'];
    ksort($counts);
    ksort($reported);
    expect_panel($reported === $counts, 'The exported findings and the completed job severity counts differ.');
    // Export order can follow insert order within a severity. Sorting the
    // complete records preserves duplicate findings and evidence context.
    $events = array_map('serialize', $findings);
    sort($events, SORT_STRING);
    printf("panel %s: %d step(s), %d findings, %d summaries\n", $mode, $step_count, count($findings), count($summaries));
    return array('findings' => $events, 'summaries' => $summaries, 'counts' => $counts);
}

if (3 !== $argc) {
    fwrite(STDERR, "Usage: php tests/panel-integration.php FRESH_WORDPRESS_ROOT ACCESS_LOG\n");
    exit(1);
}

$http = null;
$result = 0;
try {
    list($root, $log) = integration_fixture($argv[1], $argv[2], 'panel');
    expect_panel(is_file($root . '/wp-load.php') && is_file($root . '/wp-content/plugins/facheiro/facheiro.php')
        && is_file($log), 'The panel fixture is missing WordPress, the plugin, or the access log.');
    $http = new IntegrationHttp($root);
    $base = $http->base_url();
    $_SERVER['HTTP_HOST'] = parse_url($base, PHP_URL_HOST) . ':' . parse_url($base, PHP_URL_PORT);
    $_SERVER['REQUEST_URI'] = '/';
    define('WP_INSTALLING', true);
    require $root . '/wp-load.php';
    expect_panel(defined('DB_NAME') && 'fixture_panel' === DB_NAME && 'fixture_' === $wpdb->prefix && !is_blog_installed(),
        'The panel integration only installs into the fresh fixture_panel database.');
    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    require_once ABSPATH . 'wp-admin/includes/plugin.php';

    $mu_dir = ABSPATH . 'wp-content/mu-plugins';
    expect_panel((is_dir($mu_dir) || mkdir($mu_dir, 0700)) && copy(__DIR__ . '/panel-integration-mu.php', $mu_dir . '/panel-integration-mu.php'),
        'Could not install the test-only MU plugin in the panel fixture.');
    panel_core_reference($root);
    add_filter('pre_wp_mail', '__return_true');
    $user = 'facheiro_fixture_admin';
    $password = wp_generate_password(32, false, false);
    wp_install('Facheiro panel fixture', $user, 'panel@example.test', false, '', $password, 'en_US');
    update_option('home', $base);
    update_option('siteurl', $base);
    expect_panel(!is_wp_error(activate_plugin('facheiro/facheiro.php')), 'Could not activate Facheiro in the panel fixture.');
    Facheiro_Settings::save(array('runner' => 'browser', 'log' => $log));

    add_option('facheiro_fixture_notice', 'Documentation example as plain text: String.fromCharCode(65)');
    for ($i = 1; $i <= 2; $i++) {
        $post = wp_insert_post(array('post_title' => 'Panel documentation ' . $i, 'post_status' => 'publish',
            'post_content' => 'Plain text about String.fromCharCode(65).'), true);
        expect_panel(!is_wp_error($post) && $post > 0, 'Could not seed a panel fixture post.');
    }

    panel_status($http->request('/wp-login.php'), 200, 'Open the WordPress login');
    panel_status($http->request('/wp-login.php', array('log' => $user, 'pwd' => $password, 'testcookie' => 1,
        'redirect_to' => $base . '/wp-admin/admin.php?page=facheiro')), 302, 'Sign in to WordPress');
    $continuous = panel_scan($http, $root, $log, 'continuous');
    $resumed = panel_scan($http, $root, $log, 'resumed');
    expect_panel($continuous['findings'] === $resumed['findings'], 'Panel findings differ after resumption.');
    expect_panel($continuous['summaries'] === $resumed['summaries'], 'Panel summaries or coverage differ after resumption.');
    expect_panel($continuous['counts'] === $resumed['counts'], 'Panel severity counts differ after resumption.');
    echo "PASS  WordPress panel continuous/resumed report parity\n";
    if ('1' === getenv('FACHEIRO_INTEGRATION_BROWSER')) {
        integration_browser('panel-reload.js', array('base' => $base, 'log' => $log, 'user' => $user, 'password' => $password));
    }
} catch (Throwable $error) {
    fwrite(STDERR, 'FAIL  ' . $error->getMessage() . "\n");
    $result = 1;
} finally {
    if (null !== $http) {
        $http->close();
    }
}
exit($result);
