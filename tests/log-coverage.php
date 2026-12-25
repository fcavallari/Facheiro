<?php
// Run with: php tests/log-coverage.php
require_once dirname(__DIR__) . '/includes/engine/load.php';

use Facheiro\Engine\BaseReporter;
use Facheiro\Engine\Context;
use Facheiro\Engine\CorrelateScanner;
use Facheiro\Engine\LogScanner;
use Facheiro\Engine\Scanner;

class LogCoverageReporter extends BaseReporter
{
    public $summaries = array();

    public function finding($severity, $type, $path, $detail, $context = array(), $meta = array())
    {
        $this->track($severity);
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

function expect($condition, $description)
{
    if (!$condition) {
        throw new RuntimeException($description);
    }
}

function run_log($path, array $options = array('coverage' => 1))
{
    $reporter = new LogCoverageReporter();
    Scanner::run_all(new LogScanner(new Context($options, $reporter), $path));
    return $reporter;
}

$dir = tempnam(sys_get_temp_dir(), 'facheiro-log-coverage-');
unlink($dir);
mkdir($dir, 0700);
$line = '192.0.2.44 - - [20/Sep/2026:10:05:00 +0000] "GET /index.php HTTP/1.1" 200 210 "-" "QA-fixture"' . "\n";
$log = $dir . '/access.log';

try {
    $result = run_log($dir)->summaries['coverage_scanlog'];
    expect(0 === $result['selected'] && isset($result['reasons']['no_log_files']), 'no log files should be explicit');

    file_put_contents($log, $line);
    file_put_contents($dir . '/access.log.1', '{"request":"GET /index.php HTTP/1.1","status":200}' . "\n");
    file_put_contents($dir . '/error.log', 'excluded');
    $result = run_log($dir)->summaries['coverage_scanlog'];
    expect(!$result['complete'] && 2 === $result['selected'] && 1 === $result['checked'], 'unknown format must leave coverage incomplete');
    expect(1 === $result['omitted'] && 1 === $result['reasons']['unrecognized_log_lines'], 'unknown format count');
    expect(array('excluded_files' => 1, 'read_files' => 2, 'read_lines' => 2, 'recognized_lines' => 1) === $result['metrics'], 'directory log counts');
    expect(!isset(run_log($dir, array())->summaries['coverage_scanlog']), 'legacy scans should not emit coverage');

    file_put_contents($log, str_replace('20/Sep/', '20/Foo/', $line) . str_replace('20/Sep/', '31/Feb/', $line));
    $result = run_log($log)->summaries['coverage_scanlog'];
    expect(!$result['complete'] && 2 === $result['reasons']['invalid_log_timestamps'], 'invalid dates must leave coverage incomplete');

    file_put_contents($log, $line . str_repeat(' ', 80000) . "\n");
    $result = run_log($log)->summaries['coverage_scanlog'];
    expect(!$result['complete'] && 1 === $result['reasons']['truncated_log_lines'], 'truncated logical line should count as incomplete');

    file_put_contents($log, str_repeat($line, 1001));
    $reporter = new LogCoverageReporter();
    $context = new Context(array('coverage' => 1), $reporter);
    $scanner = new LogScanner($context, $log);
    $state = $scanner->init_state();
    $queue = $scanner->plan($state);
    $context->deadline = microtime(true) - 1;
    $next = $scanner->run($queue[0], $state);
    expect(1000 * strlen($line) === $next['offset'], 'deadline should produce a continuation');
    $context->deadline = null;
    $checkpoint = $state;
    $scanner->run($next, $state);
    $scanner->finish($state);
    $result = $reporter->summaries['coverage_scanlog'];
    expect($result['complete'] && 1001 === $result['metrics']['recognized_lines'], 'valid continuation should preserve coverage counts');

    $state = $checkpoint;
    unset($state['coverage'], $next['snapshot'], $next['file_coverage']);
    $scanner->run($next, $state);
    $scanner->finish($state);
    $result = $reporter->summaries['coverage_scanlog'];
    expect(!$result['complete'] && isset($result['reasons']['older_scan_state'], $result['reasons']['older_log_cursor']), 'legacy continuation should report unknown prefix');

    $context->deadline = microtime(true) - 1;
    $state = $scanner->init_state();
    $queue = $scanner->plan($state);
    $next = $scanner->run($queue[0], $state);
    rename($log, $dir . '/rotated');
    file_put_contents($log, $line);
    $context->deadline = null;
    $scanner->run($next, $state);
    $scanner->finish($state);
    $result = $reporter->summaries['coverage_scanlog'];
    expect(!$result['complete'] && 1 === $result['reasons']['log_changed'], 'rotation must invalidate a saved byte offset');

    if (function_exists('gzencode') && function_exists('inflate_get_status')) {
        $gzip = $dir . '/access.log.gz';
        $member = gzencode($line);
        file_put_contents($gzip, $member . $member);
        $result = run_log($gzip)->summaries['coverage_scanlog'];
        expect($result['complete'] && 2 === $result['metrics']['recognized_lines'], 'valid concatenated gzip members');
        file_put_contents($gzip, $member . substr($member, 0, -1));
        $result = run_log($gzip)->summaries['coverage_scanlog'];
        expect(!$result['complete'] && 1 === $result['reasons']['invalid_gzip_log'], 'truncated second gzip member');
        $member[strlen($member) - 8] = chr(ord($member[strlen($member) - 8]) ^ 1);
        file_put_contents($gzip, $member);
        $invalid = run_log($gzip);
        $result = $invalid->summaries['coverage_scanlog'];
        expect(!$result['complete'] && 1 === $result['reasons']['invalid_gzip_log'], 'invalid gzip checksum');
        expect(run_log($gzip, array())->exit_code() === $invalid->exit_code(), 'coverage should preserve the exit code');

        file_put_contents($gzip, gzencode($line));
        $context->deadline = microtime(true) - 1;
        Scanner::run_all(new LogScanner($context, $gzip));
        $result = $reporter->summaries['coverage_scanlog'];
        expect(!$result['complete'] && 1 === $result['reasons']['gzip_validation_budget'], 'gzip validation should respect the budget');
        $context->deadline = null;
    }

    $correlate = new CorrelateScanner($context, $dir, array(), 300);
    $state = $correlate->init_state();
    $queue = $correlate->plan($state);
    $correlate->run($queue[0], $state);
    $finish_reporter = new LogCoverageReporter();
    $finish_context = new Context(array('coverage' => 1), $finish_reporter);
    $correlate = new CorrelateScanner($finish_context, $dir, array(), 300);
    $correlate->finish($state);
    $result = $finish_reporter->summaries['coverage_correlate'];
    expect(!$result['complete'] && 0 === $result['selected'] && isset($result['reasons']['no_flagged_traffic']), 'correlation should record missing signal');
    echo "log coverage checks passed\n";
} finally {
    foreach (glob($dir . '/*') as $file) {
        unlink($file);
    }
    rmdir($dir);
}
