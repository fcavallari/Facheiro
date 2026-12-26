<?php
// Compare a continuous scanall with one persisted work unit per request.
// Usage: php tests/chunking.php /path/to/wp-root [logdir] [--coverage]
//        [--checksum-dir=/path] [--require-database] [--require-continuation=logs|sites]
require_once dirname(__DIR__) . '/includes/engine/load.php';

use Facheiro\Engine\BaseReporter;
use Facheiro\Engine\Context;
use Facheiro\Engine\CurlHttp;
use Facheiro\Engine\MysqliDb;
use Facheiro\Engine\Runner;
use Facheiro\Engine\Scanner;
use Facheiro\Engine\Signatures;

class CollectReporter extends BaseReporter
{
    public $findings = array();
    public $summaries = array();
    public $units = 0;
    public $continuations = array('database' => 0, 'sites' => 0, 'logs' => 0);

    public function finding($severity, $type, $path, $detail, $context = array(), $meta = array())
    {
        $this->track($severity);
        $this->findings[] = compact('severity', 'type', 'path', 'detail', 'context', 'meta');
    }

    public function summary($scan, $data, $text)
    {
        $this->summaries[] = compact('scan', 'data', 'text');
    }

    // A resumed query can describe the progress it already made.
    public function progress($text)
    {
    }

    public function fatal($message)
    {
        throw new RuntimeException($message);
    }
}

function scan_options(array $args)
{
    if (!isset($args[1]) || 0 === strpos($args[1], '--')) {
        throw new InvalidArgumentException('Usage: php tests/chunking.php /path/to/wp-root [logdir] [--coverage] [--checksum-dir=/path] [--require-database] [--require-continuation=logs|sites]');
    }
    $options = array('scandirectory' => $args[1], 'scanall' => 1, 'checksumdir' => sys_get_temp_dir());
    $required_continuations = array();
    foreach (array_slice($args, 2) as $arg) {
        if ('--coverage' === $arg) {
            $options['coverage'] = 1;
        } elseif ('--require-database' === $arg) {
            $required_continuations[] = 'database';
            $options['coverage'] = 1;
        } elseif (in_array($arg, array('--require-continuation=logs', '--require-continuation=sites'), true)) {
            $required_continuations[] = substr($arg, strlen('--require-continuation='));
        } elseif (0 === strpos($arg, '--checksum-dir=')) {
            $dir = substr($arg, strlen('--checksum-dir='));
            if (!is_dir($dir)) {
                throw new InvalidArgumentException('The offline checksum directory does not exist: ' . $dir);
            }
            $options['checksumdir'] = $dir;
        } elseif (0 !== strpos($arg, '--') && !isset($options['scanlog'])) {
            $options['scanlog'] = $arg;
        } else {
            throw new InvalidArgumentException('Unexpected chunking argument: ' . $arg);
        }
    }
    return array($options, $required_continuations);
}

function scan_context(array $options, CollectReporter $reporter)
{
    return new Context($options, $reporter, new CurlHttp(), new MysqliDb(), dirname(__DIR__));
}

function run_full(array $options)
{
    $reporter = new CollectReporter();
    Runner::run_mode(scan_context($options, $reporter), 'scanall');
    return $reporter;
}

function restore_checkpoint(array $job, $format)
{
    if ('PHP' === $format) {
        return unserialize(serialize($job));
    }
    $json = json_encode($job);
    if (false === $json) {
        $json = json_encode(BaseReporter::clean_utf8_deep($job));
    }
    $checkpoint = false === $json ? null : json_decode($json, true);
    if (!is_array($checkpoint)) {
        throw new RuntimeException('Cannot rehydrate the scan checkpoint from JSON.');
    }
    return $checkpoint;
}

function run_chunked(array $options, $format)
{
    $reporter = new CollectReporter();
    Signatures::lint();
    $ctx = Runner::scanall_context(scan_context($options, $reporter));
    $options = $ctx->options;
    $job = array('stages' => Runner::scanall_stages($ctx), 'stage_index' => 0, 'states' => array(), 'state' => array(), 'queue' => null);
    while ($job['stage_index'] < count($job['stages'])) {
        $job = restore_checkpoint($job, $format);
        $stage = $job['stages'][$job['stage_index']];
        if (++$reporter->units > 20000) {
            throw new RuntimeException($format . ' scan exceeded 20,000 requests at stage ' . $stage . '.');
        }

        $ctx = scan_context($options, $reporter);
        $scanner = Runner::make_stage($ctx, $stage, $job['states']);
        try {
            if (null === $job['queue']) {
                $job['state'] = $scanner->init_state();
                $job['queue'] = $scanner->plan($job['state']);
            } elseif (empty($job['queue'])) {
                $scanner->finish($job['state']);
                $job['states'][$stage] = $job['state'];
                $job['stage_index']++;
                $job['state'] = array();
                $job['queue'] = null;
            } else {
                $ctx->deadline = microtime(true) - 1;
                $unit = array_shift($job['queue']);
                if ('database' === $stage && (int) $unit['after'] > 0) {
                    if ('sites' !== $unit['table']) {
                        $reporter->continuations['database']++;
                    } elseif ((int) $unit['after'] > 1) {
                        // The initial multisite discovery already starts after site 1.
                        $reporter->continuations['sites']++;
                    }
                } elseif ('logs' === $stage && (int) $unit['offset'] > 0) {
                    $reporter->continuations['logs']++;
                }
                $next = $scanner->run($unit, $job['state']);
                if (null !== $next) {
                    $job['queue'] = array_merge(Scanner::as_unit_list($next), $job['queue']);
                }
            }
        } finally {
            $ctx->db->close();
        }
    }
    return $reporter;
}

function finding_counts(array $findings)
{
    // Findings may arrive in a different order. Comparing counts retains
    // duplicates and preserves the line order inside evidence and context.
    $counts = array_count_values(array_map('serialize', $findings));
    ksort($counts, SORT_STRING);
    return $counts;
}

function compare_reports(CollectReporter $full, CollectReporter $resumed, $format)
{
    $findings_match = finding_counts($full->findings) === finding_counts($resumed->findings);
    $summaries_match = $full->summaries === $resumed->summaries;
    $exit_matches = $full->exit_code() === $resumed->exit_code();
    if (!$findings_match || !$summaries_match || !$exit_matches) {
        printf("%s differs from the continuous scan (findings %s, summaries %s, exit %s).\n",
            $format, $findings_match ? 'match' : 'differ', $summaries_match ? 'match' : 'differ', $exit_matches ? 'matches' : 'differs');
        return false;
    }
    return true;
}

function require_database_coverage(CollectReporter $reporter, $mode)
{
    foreach ($reporter->summaries as $summary) {
        if ('coverage_database' === $summary['scan'] && !empty($summary['data']['complete'])) {
            return;
        }
    }
    throw new RuntimeException($mode . ' scan did not complete database coverage.');
}

try {
    list($options, $required_continuations) = scan_options($argv);
    $require_database = in_array('database', $required_continuations, true);
    $full = run_full($options);
    printf("full: %d findings, %d summaries, exit %d\n", count($full->findings), count($full->summaries), $full->exit_code());
    if ($require_database) {
        require_database_coverage($full, 'Continuous');
    }
    $identical = true;
    foreach (array('PHP', 'JSON') as $format) {
        $resumed = run_chunked($options, $format);
        printf("chunked (%s): %d findings, %d summaries, exit %d, %d requests, %d database, %d site and %d log continuations\n",
            $format, count($resumed->findings), count($resumed->summaries), $resumed->exit_code(), $resumed->units,
            $resumed->continuations['database'], $resumed->continuations['sites'], $resumed->continuations['logs']);
        if ($require_database) {
            require_database_coverage($resumed, $format);
        }
        foreach ($required_continuations as $stage) {
            if (0 === $resumed->continuations[$stage]) {
                throw new RuntimeException($format . ' scan did not resume the required ' . $stage . ' work.');
            }
        }
        if (!compare_reports($full, $resumed, $format)) {
            $identical = false;
        }
    }
    echo $identical ? "IDENTICAL\n" : "DIFFERENT\n";
    exit($identical ? 0 : 1);
} catch (Exception $error) {
    fwrite(STDERR, $error->getMessage() . "\n");
    exit(1);
}
