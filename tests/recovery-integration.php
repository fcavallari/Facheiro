<?php
// Run the actual recovery HTTP flow against a disposable multisite fixture.
// Usage: php tests/recovery-integration.php NETWORK_ROOT ACCESS_LOG
require_once __DIR__ . '/integration-http.php';

function recovery_expect($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function recovery_job($state_dir, $root)
{
    $job_file = $state_dir . '/facheiro-recovery-' . substr(hash('sha256', $root), 0, 16) . '/job.php';
    $raw = is_file($job_file) ? file_get_contents($job_file) : false;
    recovery_expect(is_string($raw), 'The recovery HTTP step did not persist a job.');
    $parts = explode("\n", $raw, 2);
    recovery_expect(count($parts) === 2 && '<?php exit; ?>' === $parts[0], 'Invalid recovery state guard.');
    $job = json_decode($parts[1], true);
    recovery_expect(is_array($job), 'Invalid persisted recovery state JSON.');
    return $job;
}

function recovery_post(IntegrationHttp $server, $entry, array $fields, array $headers = array())
{
    $response = $server->request($entry, $fields, $headers);
    $body = json_decode($response['body'], true);
    recovery_expect(200 === $response['status'] && is_array($body) && !empty($body['ok']),
        'Recovery HTTP ' . $fields['do'] . ' failed (status ' . $response['status'] . '): ' . substr($response['body'], 0, 300));
    return $body;
}

function recovery_scan(IntegrationHttp $server, $entry, $token, $root, $log, $state_dir, $resume)
{
    $headers = $resume ? array('X-Facheiro-Fixture-Resume: 1') : array();
    $started = recovery_post($server, $entry, array('do' => 'start', 'token' => $token, 'log' => $log));
    recovery_expect('running' === $started['status'] && 0 === $started['percent'], 'Recovery did not start a fresh job.');
    $cursors = array('database' => false, 'sites' => false, 'logs' => false);
    for ($requests = 1; $requests <= 500; $requests++) {
        $status = recovery_post($server, $entry, array('do' => 'step', 'token' => $token), $headers);
        recovery_expect(in_array($status['status'], array('running', 'done'), true), 'Recovery scan failed: ' . $status['error']);
        $job = recovery_job($state_dir, $root);
        recovery_expect($status['status'] === $job['status'], 'HTTP response differs from persisted job status.');
        if ('done' === $status['status']) {
            break;
        }
        if (empty($job['queue']) || !isset($job['stages'][$job['stage_index']])) {
            continue;
        }
        $stage = $job['stages'][$job['stage_index']];
        $next = $job['queue'][0];
        if ('database' === $stage && !empty($next['after'])) {
            if ('sites' !== $next['table']) {
                $cursors['database'] = true;
            } elseif ($next['after'] > 1) {
                $cursors['sites'] = true;
            }
        }
        if ('logs' === $stage && !empty($next['offset'])) {
            $cursors['logs'] = true;
        }
    }

    recovery_expect('done' === $status['status'] && 100 === $status['percent'], 'Recovery did not complete within 500 HTTP steps.');
    if ($resume) {
        recovery_expect($requests > 1 && !in_array(false, $cursors, true), 'Recovery did not persist all required resume cursors: ' . json_encode($cursors));
    } else {
        recovery_expect(1 === $requests, 'Uninterrupted recovery baseline used more than one step.');
    }
    recovery_expect(0 === $job['dropped'] && $job['counts'] === $status['counts'], 'Recovery lost findings before export.');

    $response = $server->request($entry . '?export=1');
    recovery_expect(200 === $response['status'] && preg_match('/^Content-Type:\s*application\/x-ndjson\b/mi', $response['headers']),
        'Recovery did not return an NDJSON export.');
    $findings = array();
    foreach (explode("\n", trim($response['body'])) as $line) {
        $event = json_decode($line, true);
        recovery_expect(isset($event['event']) && 'finding' === $event['event'], 'Recovery export contains an invalid finding event.');
        unset($event['event']);
        $findings[] = $event;
    }
    recovery_expect($job['findings'] === $findings, 'The HTTP export differs from the persisted findings.');

    $page = $server->request($entry, null, array('Accept-Language: en'));
    recovery_expect(200 === $page['status'] && preg_match('~<section id="coverage">.*?</section>~s', $page['body'], $match),
        'The recovery page did not render coverage after completion.');
    foreach (array('database', 'logs', 'correlate') as $stage) {
        recovery_expect(false !== strpos($match[0], 'data-stage="' . $stage . '"'), 'Missing rendered coverage for ' . $stage . '.');
    }

    printf("Recovery %s: %d HTTP steps, %d findings, %d coverage summaries\n",
        $resume ? 'resumed' : 'uninterrupted', $requests, count($findings), count($job['coverage']));
    return array('findings' => $findings, 'counts' => $job['counts'], 'coverage' => $job['coverage'], 'rendered' => $match[0]);
}

function recovery_require_finding(array $findings, $type, $path, $detail = '')
{
    foreach ($findings as $finding) {
        if ($type === $finding['type'] && $path === $finding['path'] && false !== strpos($finding['detail'], $detail)) {
            return;
        }
    }
    throw new RuntimeException('Recovery export is missing ' . $type . ' at ' . $path . '.');
}

function recovery_remove_state($dir)
{
    $items = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($items as $item) {
        if ($item->isDir() && !$item->isLink()) {
            rmdir($item->getPathname());
        } else {
            unlink($item->getPathname());
        }
    }
    rmdir($dir);
}

if ($argc !== 3) {
    fwrite(STDERR, "Usage: php tests/recovery-integration.php NETWORK_ROOT ACCESS_LOG\n");
    exit(1);
}

$server = null;
$owns_key = false;
$owns_state = false;
try {
    list($root, $log) = integration_fixture($argv[1], $argv[2], 'network');
    $entry = '/wp-content/plugins/facheiro/recovery.php';
    recovery_expect(is_file($log) && is_file($root . $entry) && is_file($root . '/wp-admin/fixture-correlate.php'), 'Expected a disposable multisite root with the installed plugin and test access log.');
    $key_path = $root . '/wp-content/facheiro-recovery-key.php';
    $state_dir = dirname($root) . '/recovery-state-' . basename($root);
    recovery_expect(@mkdir($state_dir, 0700), 'Could not reserve a private recovery fixture state directory.');
    $owns_state = true;

    $bytes = function_exists('random_bytes') ? random_bytes(16) : openssl_random_pseudo_bytes(16, $strong);
    recovery_expect(is_string($bytes) && 16 === strlen($bytes), 'Could not generate a disposable recovery key.');
    $key = bin2hex($bytes);
    $key_file = @fopen($key_path, 'xb');
    recovery_expect(false !== $key_file, 'Could not reserve a fresh recovery key file for the fixture.');
    $owns_key = true;
    $guarded_key = '<?php exit; ?>' . "\n" . json_encode(array('hash' => hash('sha256', $key), 'created' => time()));
    $written = fwrite($key_file, $guarded_key);
    fclose($key_file);
    recovery_expect(strlen($guarded_key) === $written, 'Could not write the disposable recovery key.');

    $server = new IntegrationHttp($root, __DIR__ . '/recovery-integration-router.php');
    $page = $server->request($entry);
    recovery_expect(200 === $page['status'] && false !== strpos($page['body'], 'id="key"'), 'Expected the unauthenticated recovery login page.');
    $login = $server->request($entry, array('do' => 'login', 'key' => $key));
    recovery_expect(303 === $login['status'], 'Recovery key login did not redirect.');
    $page = $server->request($entry);
    recovery_expect(200 === $page['status'] && preg_match('/id="scan" data-token="([^"]+)"/', $page['body'], $token),
        'Could not read the recovery CSRF token after login.');

    $baseline = recovery_scan($server, $entry, $token[1], $root, $log, $state_dir, false);
    $resumed = recovery_scan($server, $entry, $token[1], $root, $log, $state_dir, true);
    foreach (array_keys($baseline) as $section) {
        recovery_expect($baseline[$section] === $resumed[$section], 'Recovery parity differs for ' . $section . '.');
    }
    recovery_require_finding($resumed['findings'], 'DB_POST_IOC', 'db:fixture_27_posts:ID=41', 'Last subsite documentation');
    recovery_require_finding($resumed['findings'], 'LOG_IOC', $log, '50 hit(s)');
    recovery_require_finding($resumed['findings'], 'LOG_FILE_CORRELATION', $root . '/wp-admin/fixture-correlate.php', '50 flagged requests in window');
    $coverage = $resumed['coverage'];
    recovery_expect(!empty($coverage['coverage_integrity']['complete']) && 2 === $coverage['coverage_integrity']['metrics']['hashes_compared'],
        'Recovery did not compare both core files using the offline reference.');
    recovery_expect(!empty($coverage['coverage_database']['complete']) && 84 === $coverage['coverage_database']['checked'],
        'Recovery database coverage omitted some of the multisite queries.');
    recovery_expect(!empty($coverage['coverage_scanlog']['complete']) && 1100 === $coverage['coverage_scanlog']['metrics']['recognized_lines'],
        'Recovery log coverage omitted records from the resumed log.');
    recovery_expect(!empty($coverage['coverage_correlate']['complete']) && 1 === $coverage['coverage_correlate']['metrics']['correlated_files'],
        'Recovery correlation coverage did not retain the known correlation.');
    echo "PASS  Recovery HTTP replay retained findings, coverage and rendered results\n";
    if ('1' === getenv('FACHEIRO_INTEGRATION_BROWSER')) {
        integration_browser('recovery-reload.js', array('base' => $server->base_url(), 'log' => $log, 'key' => $key));
    }
} catch (Exception $error) {
    $result = 1;
    fwrite(STDERR, 'FAIL  ' . $error->getMessage() . "\n");
} finally {
    if (null !== $server) {
        $server->close();
    }
    if ($owns_key) {
        unlink($key_path);
    }
    if ($owns_state) {
        recovery_remove_state($state_dir);
    }
}
exit(isset($result) ? $result : 0);
