<?php
// Exercise request-based log alerts and correlation using synthetic records.
require_once dirname(__DIR__) . '/includes/engine/load.php';

use Facheiro\Engine\BaseReporter;
use Facheiro\Engine\Context;
use Facheiro\Engine\Runner;
use Facheiro\Engine\Scanner;

class LogPrecisionReporter extends BaseReporter
{
    public $findings = array();
    public $summaries = array();

    public function finding($severity, $type, $path, $detail, $context = array(), $meta = array())
    {
        $this->track($severity);
        $this->findings[$type][] = array('path' => $path, 'detail' => $detail, 'context' => $context);
    }

    public function summary($scan, $data, $text)
    {
        $this->summaries[$scan] = $data;
    }

    public function progress($text)
    {
    }

    public function fatal($message)
    {
        throw new RuntimeException($message);
    }
}

function require_result($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function combined_record($ip, $time, $method, $target, $referer = '-', $agent = 'fixture', $offset = 0, $timezone = '+0000')
{
    return sprintf("%s - - [%s %s] \"%s %s HTTP/1.1\" 200 100 \"%s\" \"%s\"\n",
        $ip, gmdate('d/M/Y:H:i:s', $time + $offset), $timezone, $method, $target, $referer, $agent);
}

function scan_logs(array $options)
{
    $reporter = new LogPrecisionReporter();
    Runner::run_mode(new Context($options, $reporter), 'scanlog');
    return $reporter;
}

function scan_logs_resumed(array $options)
{
    $reporter = new LogPrecisionReporter();
    $ctx = new Context($options, $reporter);
    $scanner = Runner::make_stage($ctx, 'logs', array());
    $state = $scanner->init_state();
    $queue = $scanner->plan($state);
    $continued = false;
    while (count($queue) > 0) {
        $ctx = new Context($options, $reporter);
        $ctx->deadline = microtime(true) - 1;
        $scanner = Runner::make_stage($ctx, 'logs', array());
        $next = $scanner->run(array_shift($queue), $state);
        if (null !== $next) {
            $continued = true;
            $queue = array_merge(Scanner::as_unit_list($next), $queue);
        }
        // Round-trip through the recovery page's persistence format.
        list($queue, $state) = json_decode(json_encode(array($queue, $state)), true);
    }
    require_result($continued, 'the resumability fixture did not pause inside a log');
    $ctx = new Context($options, $reporter);
    $scanner = Runner::make_stage($ctx, 'logs', array());
    $scanner->finish($state);
    Scanner::run_all(Runner::make_stage($ctx, 'correlate', array('logs' => $state)));
    return $reporter;
}

$work = tempnam(sys_get_temp_dir(), 'facheiro-log-precision-');
unlink($work);
mkdir($work, 0700);
$logs = $work . '/logs';
$site = $work . '/site';
mkdir($logs);
mkdir($site);
$current = $logs . '/access.log';
$rotated = $logs . '/access.log.1';
$source = '192.0.2.10';
$second_source = '198.51.100.11';
$distant_source = '203.0.113.12';
$start = gmmktime(10, 4, 29, 12, 10, 2026);
$end = $start + 300;
$distant = $end + 3600;
$options = array('scanlog' => $logs, 'scandirectory' => $site);

try {
    $connector = '/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php';
    $reference = 'https://example.test' . $connector;
    $headers = combined_record($source, $start, 'GET', '/', $reference)
        . combined_record($source, $start, 'GET', '/', '-', 'fixture (' . $reference . ')')
        . combined_record($source, $start, 'GET', '/help?next=' . $connector);
    file_put_contents($current, $headers);
    $result = scan_logs($options);
    require_result(0 === $result->summaries['scanlog']['flagged_signatures'] && empty($result->findings['LOG_IOC']),
        'a connector path in a header or query value must not count as a request to that endpoint');
    file_put_contents($current, $headers . combined_record($second_source, $start, 'GET', $connector));
    $result = scan_logs($options);
    require_result(isset($result->findings['LOG_IOC']) && 1 === count($result->findings['LOG_IOC'])
        && 0 === strpos($result->findings['LOG_IOC'][0]['detail'], 'access.wp-file-manager.rce: 1 hit(s)'),
        'the requested connector should match once even when both headers also name it');

    $login = '/wp-login.php';
    $spread = '';
    for ($i = 0; $i < 50; $i++) {
        $spread .= combined_record($source, $start + 60 * $i, 'POST', $login);
    }
    file_put_contents($current, $spread);
    $result = scan_logs($options);
    require_result(0 === $result->summaries['scanlog']['flagged_signatures'] && empty($result->findings['LOG_IOC']),
        'fifty dispersed login requests must be below the moving threshold');

    // The two halves straddle a five-minute boundary and use different clock offsets.
    $early_login = combined_record($source, $start, 'POST', $login, '-', 'fixture', 5400, '+0130');
    $late_login = combined_record($second_source, $end, 'POST', $login, '-', 'fixture', -14400, '-0400');
    $distant_login = combined_record($distant_source, $distant, 'POST', $login);
    $filler = str_repeat(combined_record($source, $end, 'GET', '/'), 1200);
    file_put_contents($rotated, str_repeat($early_login, 25));
    file_put_contents($current, str_repeat($late_login, 12) . $filler . str_repeat($late_login, 12) . $distant_login);
    $result = scan_logs($options);
    require_result(0 === $result->summaries['scanlog']['flagged_signatures'] && empty($result->findings['LOG_IOC']),
        '49 requests in the window and one distant login must stay below the threshold');
    file_put_contents($current, $late_login, FILE_APPEND);

    $mtime_by_name = array('before.php' => $start - 300, 'after.php' => $end + 300,
        'too-early.php' => $start - 301, 'too-late.php' => $end + 301, 'distant.php' => $distant);
    foreach ($mtime_by_name as $name => $mtime) {
        $path = $site . '/' . $name;
        file_put_contents($path, '<?php /* benign fixture */');
        require_result(touch($path, $mtime), 'could not set fixture mtime');
    }
    $options['correlate'] = 1;
    $options['window'] = 300;
    $result = scan_logs($options);
    require_result(isset($result->findings['LOG_IOC']) && 1 === count($result->findings['LOG_IOC'])
        && 0 === strpos($result->findings['LOG_IOC'][0]['detail'], 'access.wp-login.bruteforce: 50 hit(s)'),
        'a 50-request burst must aggregate across offsets, rotated files, and source IPs');
    $ips = $result->summaries['scanlog']['top_ips'];
    require_result(2 === count($ips) && isset($ips[$source], $ips[$second_source])
        && 25 === $ips[$source] && 25 === $ips[$second_source], 'only IPs from the burst must count as flagged');
    require_result(isset($result->findings['LOG_FILE_CORRELATION']), 'the burst must correlate with the files on its boundary');
    $paths = array();
    foreach ($result->findings['LOG_FILE_CORRELATION'] as $finding) {
        $paths[] = basename($finding['path']);
        require_result(false !== strpos($finding['detail'], '(25 flagged requests in window)'),
            'each boundary file must correlate only with requests exactly 300 seconds away');
    }
    sort($paths);
    require_result(array('after.php', 'before.php') === $paths,
        'correlation must include both 300-second endpoints and exclude 301 seconds and distant logins');

    $resumed = scan_logs_resumed($options);
    require_result($result->findings === $resumed->findings && $result->summaries === $resumed->summaries,
        'the aggregates and correlations must survive a new scanner and checkpoint');

    $third_group = combined_record($source, $end + 300, 'POST', $login);
    file_put_contents($current, str_repeat($early_login, 25) . str_repeat($late_login, 25) . str_repeat($third_group, 25));
    unlink($rotated);
    unset($options['correlate']);
    $result = scan_logs($options);
    require_result(0 === strpos($result->findings['LOG_IOC'][0]['detail'], 'access.wp-login.bruteforce: 75 hit(s)'),
        'two qualifying windows must not count the shared requests twice');
    echo "log precision checks passed\n";
} finally {
    foreach (array($logs, $site) as $dir) {
        foreach (glob($dir . '/*') as $path) {
            unlink($path);
        }
        rmdir($dir);
    }
    rmdir($work);
}
