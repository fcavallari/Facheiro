<?php
namespace Facheiro\Engine;

////////////////
// Access log IoC scanning and log-to-file correlation.
//
// Logs are streamed line by line (never loaded whole) so rotated
// multi-hundred-MB logs stay within the memory limit. Hits accumulate
// across every file of a directory target, so a brute force split over
// rotations still crosses its signature's reporting threshold. A unit is
// one log file plus a byte offset, so a huge file can be resumed.
//////////////

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- an exception message is data, not output: the entry layer that catches it (CLI, WP-CLI, admin page, recovery page) escapes it for the place it shows it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- the engine also runs without WordPress (standalone CLI, recovery mode), where WP_Filesystem does not exist; it streams files and handles every failure itself.

class LogScanner extends Scanner
{
    const LINES_PER_TIME_CHECK = 1000;
    const BURST_WINDOW = 300;
    const MAX_EXAMPLES = 5;
    // Bound checkpoint size for long or heavily distributed logs.
    const MAX_TIMED_SECONDS = 125000;
    const MAX_RESUMABLE_SECONDS = 12000;
    const MAX_EXTRA_SOURCE_SLOTS = 30000;

    private $target;

    public function __construct(Context $ctx, $target)
    {
        parent::__construct($ctx);
        $this->target = $target;
    }

    public function name()
    {
        return ('scanlog');
    }

    public function init_state()
    {
        return array(
            'acc'     => self::new_accumulator(),
            'flagged_seconds' => array(),
            'logs'    => 0,
            'coverage' => self::new_coverage(),
        );
    }

    public function plan(array &$state)
    {
        if (is_file($this->target)) {
            $state['logs'] = 1;
            return array(array('file' => $this->target, 'offset' => 0, 'announce' => 0));
        }

        if (!is_dir($this->target) || !is_readable($this->target)) {
            $this->coverage('files', 0, 0, array('log_target_unreadable' => 1));
            throw new Fatal('cannot open log target ' . $this->target);
        }

        ///////////////
        // A directory target scans everything in it that looks like an access
        // log (access*, *.log, rotated *.log.N and *.log.N.gz) into ONE shared
        // accumulator, so a burst can span a rotation. Error logs are skipped.
        //////////////
        $units = array();
        $walk = new TreeWalk($this->target);
        foreach ($walk as $file) {
            $basename = $file->getFilename();
            if (preg_match('@error@i', $basename) || preg_match('@(?:access[^/]*|\.log(?:\.\d+)?(?:\.gz)?)$@i', $basename) !== 1) {
                $state['coverage']['metrics']['excluded_files']++;
                continue;
            }
            $units[] = array('file' => $file->getPathname(), 'offset' => 0, 'announce' => 1);
        }
        $this->report_walk($walk, 'NOT scanned for access logs');
        self::add_reason($state['coverage'], 'unreadable_directories', count($walk->unreadable));
        self::add_reason($state['coverage'], 'skipped_links', count($walk->refused));
        $state['logs'] = count($units);
        if (0 === count($units)) {
            $this->progress('No access log files found in ' . $this->target . "\n");
        }
        return ($units);
    }

    public function run(array $unit, array &$state)
    {
        self::require_current_state($state);
        if (!empty($unit['announce'])) {
            $this->progress('Scanning ' . $unit['file'] . "\n");
        }
        if (!isset($state['coverage'])) {
            $state['coverage'] = self::new_coverage();
            self::add_reason($state['coverage'], 'older_scan_state');
        }
        return ($this->scan_log($unit, $state['acc'], $state['coverage']));
    }

    public function finish(array &$state)
    {
        self::require_current_state($state);
        if (0 < $state['logs']) {
            $state['flagged_seconds'] = $this->report_findings($state['acc'], $this->target);
        }
        $tracking_limited = !empty($state['acc']['limit_reached']);
        unset($state['acc']);
        $coverage = isset($state['coverage']) ? $state['coverage'] : self::new_coverage();
        if (!isset($state['coverage'])) {
            self::add_reason($coverage, 'older_scan_state');
        }
        if (0 === $state['logs']) {
            self::add_reason($coverage, 'no_log_files');
        }
        if ($tracking_limited) {
            $this->report('ERROR', 'LOG_TRACKING_LIMIT', $this->target,
                'too many distinct request seconds or sources to track; burst counts, source totals or correlation are incomplete. Scan smaller date ranges.');
            self::add_reason($coverage, 'log_tracking_limit');
        }
        $state['correlation_incomplete'] = array() !== $coverage['reasons'];
        $this->coverage('files', $state['logs'], $coverage['checked'], $coverage['reasons'], $coverage['metrics']);
        unset($state['coverage']);
    }

    private static function new_coverage()
    {
        return array(
            'checked' => 0,
            'reasons' => array(),
            'metrics' => array('excluded_files' => 0, 'read_files' => 0, 'read_lines' => 0, 'recognized_lines' => 0),
        );
    }

    private static function add_reason(array &$coverage, $reason, $count = 1)
    {
        if ($count > 0) {
            $previous = isset($coverage['reasons'][$reason]) ? $coverage['reasons'][$reason] : 0;
            $coverage['reasons'][$reason] = $previous + $count;
        }
    }

    private static function new_accumulator()
    {
        return array('totals' => array(), 'seconds' => array(), 'samples' => array(), 'sources' => array(),
            'time_slots' => 0, 'extra_source_slots' => 0, 'limit_reached' => false);
    }

    private static function require_current_state(array $state)
    {
        if (!isset($state['acc']['time_slots'])) {
            throw new Fatal('the saved access log scan uses an older format; start a new scan');
        }
    }

    private function scan_log(array $unit, array &$acc, array &$coverage)
    {
        $log_path = $unit['file'];
        $offset = (int) $unit['offset'];
        $measure = $this->coverage_enabled();
        $time_limit = null === $this->ctx->deadline ? self::MAX_TIMED_SECONDS : self::MAX_RESUMABLE_SECONDS;
        $is_gzipped = ('gz' === strtolower(pathinfo($log_path, PATHINFO_EXTENSION)));
        if ($is_gzipped && !function_exists('gzopen')) {
            self::add_reason($coverage, 'missing_zlib');
            $this->report('ERROR', 'LOG_UNREADABLE', $log_path, 'compressed log NOT scanned: PHP zlib extension not available (decompress it first, or scan from a host with zlib)');
            return (null);
        }

        $fh = $is_gzipped ? @gzopen($log_path, 'r') : @fopen($log_path, 'r');
        if (false === $fh) {
            self::add_reason($coverage, 'log_open_failed');
            $this->report('ERROR', 'LOG_UNREADABLE', $log_path, 'log NOT scanned: cannot open it (permissions?)');
            return (null);
        }
        $snapshot = $measure ? self::file_snapshot($fh, $log_path, $is_gzipped) : false;
        if ($measure && isset($unit['snapshot']) && self::file_changed($unit['snapshot'], $snapshot, $is_gzipped)) {
            $is_gzipped ? gzclose($fh) : fclose($fh);
            self::add_reason($coverage, 'log_changed');
            return (null);
        }
        if ($offset > 0) {
            $seek = $is_gzipped ? @gzseek($fh, $offset) : @fseek($fh, $offset);
            if ($measure && (0 !== $seek || (!$is_gzipped && false !== $snapshot && $offset > $snapshot['size']))) {
                $is_gzipped ? gzclose($fh) : fclose($fh);
                self::add_reason($coverage, 'log_seek_failed');
                return (null);
            }
        }
        // An older continuation has no measurements from its previous chunks.
        $file = isset($unit['file_coverage']) ? $unit['file_coverage'] : array('read' => 0, 'recognized' => 0, 'truncated' => 0, 'invalid_timestamps' => 0);
        if ($measure && $offset > 0 && !isset($unit['file_coverage'])) {
            $file['unknown_prefix'] = true;
        }
        if ($measure && (false === $snapshot || (isset($unit['snapshot']) && false === $unit['snapshot']))) {
            $file['unknown_identity'] = true;
        }

        $signatures = Signatures::access_log();

        $lines = 0;
        while (true) {
            if ($lines > 0 && 0 === ($lines % self::LINES_PER_TIME_CHECK) && $this->ctx->out_of_time()) {
                $position = $is_gzipped ? gztell($fh) : ftell($fh);
                $checkpoint = $measure ? self::file_snapshot($fh, $log_path, $is_gzipped) : false;
                $is_gzipped ? gzclose($fh) : fclose($fh);
                if ($measure && self::file_changed($snapshot, $checkpoint, $is_gzipped)) {
                    self::add_reason($coverage, 'log_changed');
                    return (null);
                }
                if ($measure && (false === $position || $position <= $offset)) {
                    self::add_reason($coverage, 'log_seek_failed');
                    return (null);
                }
                $next = array('file' => $log_path, 'offset' => $position, 'announce' => 0);
                if ($measure) {
                    $next['snapshot'] = $checkpoint;
                    $next['file_coverage'] = $file;
                }
                return ($next);
            }
            $line = self::read_line($fh, $is_gzipped, $truncated);
            if (false === $line) {
                break;
            }
            $lines++;
            $record = self::parse_record($line);
            $timestamp = null;
            if ($measure) {
                $coverage['metrics']['read_lines']++;
                $file['read']++;
                if (null !== $record) {
                    $coverage['metrics']['recognized_lines']++;
                    $file['recognized']++;
                    $timestamp = self::timestamp($record['date']);
                    if (null === $timestamp) {
                        $file['invalid_timestamps']++;
                    }
                }
                if ($truncated) {
                    $file['truncated']++;
                }
            }
            if (null === $record || 1 !== preg_match('~^(\S+) +(\S+)(?: +HTTP/[0-9.]+)?$~D', $record['request'], $request)) {
                continue;
            }

            // Match only method and request target. For endpoint rules,
            // the same text in a query parameter is not a request to it.
            $target = '"' . $request[1] . ' ' . $request[2] . '"';
            $path = '"' . $request[1] . ' ' . explode('?', $request[2], 2)[0] . '"';
            $regex_error = false;
            foreach ($signatures as $signature) {
                $subject = empty($signature['path_only']) ? $target : $path;
                $matched = preg_match($signature['pattern'], $subject);
                if (false === $matched) {
                    $regex_error = true;
                }
                if (1 !== $matched) {
                    continue;
                }
                $timestamp = $measure ? $timestamp : self::timestamp($record['date']);
                self::record_hit($acc, $signature, $timestamp, $record['source'], $line, $time_limit);
                // First matching IoC wins for this record.
                break;
            }
            if ($regex_error) {
                $file['regex_errors'] = isset($file['regex_errors']) ? $file['regex_errors'] + 1 : 1;
            }
        }
        $eof = $is_gzipped ? gzeof($fh) : feof($fh);
        $final_snapshot = $measure ? self::file_snapshot($fh, $log_path, $is_gzipped) : false;
        $is_gzipped ? gzclose($fh) : fclose($fh);
        if ($measure) {
            $this->finish_log_coverage($log_path, $is_gzipped, $eof, $snapshot, $final_snapshot, $file, $coverage);
        }
        return (null);
    }

    private static function parse_record($line)
    {
        // The named fields come from the Common prefix of both log
        // formats. The optional Combined headers start after the byte count.
        $pattern = '~^(?<source>\S+) +\S+ +\S+ +\[(?<date>\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] +"(?<request>(?:[^"\\\\]++|\\\\.)*+)" +(?<status>\d{3}) +(?:\d+|-)(?:\s|$)~';
        return (1 === preg_match($pattern, $line, $fields) ? $fields : null);
    }

    private static function record_hit(array &$acc, array $signature, $timestamp, $source, $line, $time_limit)
    {
        $name = $signature['name'];
        $burst = $signature['threshold'] > 1;
        $sample = substr(trim($line), 0, 300);
        $ip = filter_var($source, FILTER_VALIDATE_IP);
        if (!$burst) {
            if (!isset($acc['totals'][$name])) {
                $acc['totals'][$name] = array('count' => 0, 'examples' => array(), 'ips' => array());
            }
            $total = &$acc['totals'][$name];
            $total['count']++;
            if (count($total['examples']) < self::MAX_EXAMPLES) {
                $total['examples'][] = $sample;
            }
            if (false !== $ip) {
                if (isset($total['ips'][$ip])) {
                    $total['ips'][$ip]++;
                } elseif ($acc['extra_source_slots'] < self::MAX_EXTRA_SOURCE_SLOTS) {
                    $acc['extra_source_slots']++;
                    $total['ips'][$ip] = 1;
                } else {
                    $acc['limit_reached'] = true;
                }
            }
        }
        if (null === $timestamp) {
            return;
        }

        $seconds = &$acc['seconds'][$name];
        if (!isset($seconds[$timestamp])) {
            if ($time_limit <= $acc['time_slots']) {
                $acc['limit_reached'] = true;
                return;
            }
            $acc['time_slots']++;
            $seconds[$timestamp] = 0;
            $acc['samples'][$name][$timestamp] = substr($sample, 0, 160);
        }
        $previous = $seconds[$timestamp]++;
        if ($burst) {
            self::record_timed_source($acc, $name, $timestamp, false === $ip ? '' : $ip, $previous);
        }
    }

    private static function record_timed_source(array &$acc, $name, $timestamp, $ip, $previous)
    {
        // Most seconds have one source. Store it as a string and create
        // a source map only when different clients hit in the same second.
        $sources = &$acc['sources'][$name][$timestamp];
        if (0 === $previous) {
            $sources = $ip;
            return;
        }
        if ($sources === $ip) {
            return;
        }
        if (is_array($sources) && isset($sources[$ip])) {
            $sources[$ip]++;
            return;
        }
        if (null === $sources) {
            return;
        }
        $cost = is_array($sources) ? 1 : 4;
        if ($acc['extra_source_slots'] + $cost > self::MAX_EXTRA_SOURCE_SLOTS) {
            $acc['limit_reached'] = true;
            // The known sources no longer account for all hits this second.
            // Discard this breakdown, while retaining the exact hit count.
            $sources = null;
            return;
        }
        $acc['extra_source_slots'] += $cost;
        if (is_string($sources)) {
            $sources = array($sources => $previous);
        }
        $sources[$ip] = 1;
    }

    private static function add_ip_count(array &$ips, $ip, $count)
    {
        $ips[$ip] = (isset($ips[$ip]) ? $ips[$ip] : 0) + $count;
    }

    private static function file_snapshot($fh, $path, $is_gzipped)
    {
        // PHP's zlib stream does not support fstat().
        if ($is_gzipped) {
            clearstatcache(true, $path);
            $stat = @stat($path);
        } else {
            $stat = @fstat($fh);
        }
        return false === $stat ? false : array_intersect_key($stat, array('dev' => true, 'ino' => true, 'size' => true, 'mtime' => true));
    }

    private static function file_changed($previous, $current, $is_gzipped)
    {
        return false !== $previous && false !== $current && ($previous['dev'] !== $current['dev']
            || $previous['ino'] !== $current['ino'] || $previous['size'] > $current['size']
            || ($is_gzipped && $previous !== $current));
    }

    private function finish_log_coverage($path, $is_gzipped, $eof, $snapshot, $final_snapshot, array $file, array &$coverage)
    {
        $reason = null;
        if (false === $snapshot || false === $final_snapshot || isset($file['unknown_identity'])) {
            $reason = 'log_identity_unknown';
        } elseif (self::file_changed($snapshot, $final_snapshot, $is_gzipped)) {
            $reason = 'log_changed';
        } elseif ($is_gzipped) {
            $reason = $this->validate_gzip($path, $final_snapshot);
        }
        if (null === $reason && !$eof) {
            $reason = 'log_read_failed';
        }
        if (null !== $reason) {
            self::add_reason($coverage, $reason);
        } else {
            $coverage['metrics']['read_files']++;
        }
        self::add_reason($coverage, 'unrecognized_log_lines', $file['read'] - $file['recognized']);
        self::add_reason($coverage, 'truncated_log_lines', $file['truncated']);
        self::add_reason($coverage, 'invalid_log_timestamps', $file['invalid_timestamps']);
        $regex_errors = isset($file['regex_errors']) ? $file['regex_errors'] : 0;
        self::add_reason($coverage, 'log_regex_errors', $regex_errors);
        if (isset($file['unknown_prefix'])) {
            self::add_reason($coverage, 'older_log_cursor');
        }
        if (null === $reason && $file['read'] === $file['recognized'] && 0 === $file['truncated']
            && 0 === $file['invalid_timestamps'] && 0 === $regex_errors && !isset($file['unknown_prefix'])) {
            $coverage['checked']++;
        }
    }

    private function validate_gzip($path, array $expected)
    {
        // gzgets()/gzeof() can return a clean-looking EOF for a truncated
        // member. Inflate the compressed bytes and require zlib to reach
        // and verify every trailer. Cap the work by the request deadline:
        // PHP cannot persist an inflater between scan steps.
        if (!function_exists('inflate_get_read_len') || !function_exists('inflate_get_status')) {
            return 'gzip_validation_unavailable';
        }
        $input = @fopen($path, 'rb');
        if (false === $input) {
            return 'log_open_failed';
        }
        try {
            $snapshot = self::file_snapshot($input, $path, false);
            if ($snapshot !== $expected) {
                return 'log_changed';
            }
            $inflater = null;
            $complete_member = false;
            while (!feof($input)) {
                if ($this->ctx->out_of_time()) {
                    return 'gzip_validation_budget';
                }
                // Bound the temporary decompressed output per call even for
                // files with a high compression ratio.
                $compressed = @fread($input, 1024);
                if (false === $compressed || ('' === $compressed && !feof($input))) {
                    return 'log_read_failed';
                }
                while ('' !== $compressed) {
                    if (null === $inflater) {
                        // phpcs:ignore PHPCompatibility.FunctionUse.NewFunctions.inflate_initFound, PHPCompatibility.Constants.NewConstants.zlib_encoding_gzipFound -- validation is gated on the PHP 7.2 inflate API above.
                        $inflater = inflate_init(ZLIB_ENCODING_GZIP);
                        if (false === $inflater) {
                            return 'gzip_validation_unavailable';
                        }
                    }
                    $consumed_before = inflate_get_read_len($inflater);
                    // phpcs:ignore PHPCompatibility.FunctionUse.NewFunctions.inflate_addFound, PHPCompatibility.Constants.NewConstants.zlib_sync_flushFound -- validation is gated on the PHP 7.2 inflate API above.
                    if (false === @inflate_add($inflater, $compressed, ZLIB_SYNC_FLUSH)) {
                        return 'invalid_gzip_log';
                    }
                    $complete_member = (ZLIB_STREAM_END === inflate_get_status($inflater));
                    if (!$complete_member) {
                        break;
                    }
                    $consumed = inflate_get_read_len($inflater) - $consumed_before;
                    if ($consumed <= 0) {
                        return 'invalid_gzip_log';
                    }
                    $compressed = substr($compressed, $consumed);
                    $inflater = null;
                }
            }
            if (self::file_snapshot($input, $path, false) !== $expected) {
                return 'log_changed';
            }
            return $complete_member ? null : 'invalid_gzip_log';
        } finally {
            fclose($input);
        }
    }

    public static function read_line($fh, $is_gzipped, &$truncated = null)
    {
        ///////////////
        // Return one whole logical line so a signature can never be evaded by
        // padding a request until the match straddles a read boundary. Lines
        // beyond 64KB are scanned truncated and the remainder discarded, so an
        // absurd line still cannot balloon memory.
        //////////////
        $max_line_length = 65536;
        $line = '';
        $truncated = false;
        while (true) {
            $chunk = $is_gzipped ? gzgets($fh, 8192) : fgets($fh, 8192);
            if (false === $chunk) {
                return ('' === $line) ? false : $line;
            }
            $line .= $chunk;
            if ("\n" === substr($chunk, -1)) {
                return ($line);
            }
            if (strlen($line) >= $max_line_length) {
                // Discard the rest of this oversized line.
                while (true) {
                    $chunk = $is_gzipped ? gzgets($fh, 8192) : fgets($fh, 8192);
                    $truncated = $truncated || false !== $chunk;
                    if (false === $chunk || "\n" === substr($chunk, -1)) {
                        return ($line);
                    }
                }
            }
        }
    }

    private static function timestamp($date)
    {
        $parsed = \DateTime::createFromFormat('d/M/Y:H:i:s O', $date);
        $errors = \DateTime::getLastErrors();
        return (false === $parsed || !empty($errors['warning_count']) || !empty($errors['error_count']))
            ? null : $parsed->getTimestamp();
    }

    private static function burst_seconds(array $seconds, $threshold)
    {
        // Rotations need not be read in chronological order. Walk the
        // sorted seconds with a sliding window, counting each qualifying
        // second once even when it belongs to several windows.
        $times = array_keys($seconds);
        sort($times, SORT_NUMERIC);
        $left = 0;
        $last_added = -1;
        $count = 0;
        $qualified = array();
        foreach ($times as $right => $time) {
            $count += $seconds[$time];
            while ($time - $times[$left] > self::BURST_WINDOW) {
                $count -= $seconds[$times[$left]];
                $left++;
            }
            if ($count < $threshold) {
                continue;
            }
            for ($i = max($left, $last_added + 1); $i <= $right; $i++) {
                $qualified[] = $times[$i];
            }
            $last_added = $right;
        }
        return ($qualified);
    }

    private function report_findings(array &$acc, $target_label)
    {
        $this->progress("== Access log IoC report: " . $target_label . " ==\n");

        $reported = 0;
        $reported_ips = array();
        $flagged = array();
        foreach (Signatures::access_log() as $signature) {
            $name = $signature['name'];
            $seconds = isset($acc['seconds'][$name]) ? $acc['seconds'][$name] : array();
            $samples = isset($acc['samples'][$name]) ? $acc['samples'][$name] : array();
            $sources = isset($acc['sources'][$name]) ? $acc['sources'][$name] : array();
            unset($acc['seconds'][$name], $acc['samples'][$name], $acc['sources'][$name]);
            $burst = $signature['threshold'] > 1;
            if ($burst) {
                $times = self::burst_seconds($seconds, $signature['threshold']);
                if (array() === $times) {
                    continue;
                }
                $total = self::burst_report($times, $seconds, $samples, $sources);
                if (count($times) < count($seconds)) {
                    $included = array_fill_keys($times, true);
                    $seconds = array_intersect_key($seconds, $included);
                    $samples = array_intersect_key($samples, $included);
                    unset($included);
                }
                unset($times);
            } elseif (isset($acc['totals'][$name])) {
                $total = $acc['totals'][$name];
            } else {
                continue;
            }

            $reported++;
            if (array() !== $seconds) {
                // Reuse the compact maps instead of building a second copy
                // of every qualifying event for the correlation stage.
                $flagged[$name] = array('seconds' => $seconds, 'samples' => $samples);
            }

            $severity = isset($signature['severity']) ? $signature['severity'] : 'MEDIUM';
            $context = array();
            foreach ($total['examples'] as $example) {
                $context[] = 'e.g. ' . $example;
            }
            $scope = $burst ? ' in qualifying ' . self::BURST_WINDOW . 's windows' : '';
            $this->report($severity, 'LOG_IOC', $target_label, $name . ': ' . $total['count'] . ' hit(s)' . $scope . ' - ' . $signature['description'], $context);
            foreach ($total['ips'] as $ip => $count) {
                self::add_ip_count($reported_ips, $ip, $count);
            }
        }

        if (0 === $reported) {
            $text = ($this->coverage_enabled() || $acc['limit_reached'])
                ? "No known IoCs found in the log records checked.\n" : "No known IoCs found.\n";
            $this->summary('scanlog', array('flagged_signatures' => 0), $text);
            return (array());
        }

        arsort($reported_ips);
        $top_ips = array_slice($reported_ips, 0, 10, true);
        $text = "Top source IPs on flagged requests:\n";
        foreach ($top_ips as $ip => $count) {
            $text .= "    " . $ip . " (" . $count . " hits)\n";
        }
        $this->summary('scanlog', array('flagged_signatures' => $reported, 'top_ips' => $top_ips), $text);

        return ($flagged);
    }
    private static function burst_report(array $times, array $seconds, array $samples, array $sources)
    {
        $total = array('count' => 0, 'examples' => array(), 'ips' => array());
        foreach ($times as $time) {
            $total['count'] += $seconds[$time];
            if (count($total['examples']) < self::MAX_EXAMPLES) {
                $total['examples'][] = $samples[$time];
            }
            $per_source = $sources[$time];
            if (is_string($per_source)) {
                $per_source = array($per_source => $seconds[$time]);
            }
            foreach ((array) $per_source as $ip => $count) {
                if ('' !== $ip) {
                    self::add_ip_count($total['ips'], $ip, $count);
                }
            }
        }
        return ($total);
    }

}

class CorrelateScanner extends Scanner
{
    private $root;
    private $flagged_seconds;
    private $window;
    private $incomplete_input;

    public function __construct(Context $ctx, $root, array $flagged_seconds, $window, $incomplete_input = false)
    {
        parent::__construct($ctx);
        $this->root = $root;
        $this->flagged_seconds = $flagged_seconds;
        $this->window = $window;
        $this->incomplete_input = $incomplete_input;
    }

    public function name()
    {
        return ('correlate');
    }

    public function plan(array &$state)
    {
        return array(array('correlate' => 1));
    }

    public function run(array $unit, array &$state)
    {
        ///////////////
        // Report files whose mtimes fall inside the window around flagged
        // requests. This is temporal evidence for incident triage.
        //////////////
        $flagged_seconds = $this->flagged_seconds;
        $window = $this->window;
        if (empty($flagged_seconds)) {
            $this->progress("Correlation: no flagged log traffic to correlate against.\n");
            $state['coverage'] = array('selected' => 0, 'checked' => 0,
                'reasons' => array('no_flagged_traffic' => 1), 'correlated' => 0);
            return (null);
        }
        if (!is_dir($this->root) || !is_readable($this->root)) {
            $this->coverage('files', 0, 0, array('correlation_root_unreadable' => 1));
            throw new Fatal('cannot open correlation directory ' . $this->root);
        }
        require_outside_tool($this->ctx, $this->root);

        $layout_gaps = 0;
        if (rtrim($this->root, '/') === $this->ctx->root() && is_wordpress_root($this->root)) {
            Layout::report_notes($this->ctx, false);
            $layout_gaps = $this->layout_gaps();
        }
        foreach ($flagged_seconds as &$hits) {
            $hits['times'] = array_keys($hits['seconds']);
            sort($hits['times'], SORT_NUMERIC);
        }
        unset($hits);
        $correlated = 0;
        $selected = 0;
        $checked = 0;
        // Report-only, so linked folders are followed.
        $walk = new TreeWalk(scan_roots($this->ctx, $this->root));
        foreach ($walk as $file) {
            if (!is_scannable_file($this->ctx, $file)) {
                continue;
            }
            $selected++;

            // filemtime, not SplFileInfo::getMTime - the latter throws (even
            // through @) when the file vanishes between listing and stat.
            $mtime = @filemtime($file->getPathname());
            if (false === $mtime) {
                continue;
            }
            $checked++;

            $in_window = self::events_in_window($flagged_seconds, $mtime - $window, $mtime + $window);
            if (0 === $in_window['count']) {
                continue;
            }

            $path = $file->getPathname();
            $severity = is_php_file($path) ? 'HIGH' : 'MEDIUM';
            $this->report($severity, 'LOG_FILE_CORRELATION', $path,
                'modified ' . local_time('Y-m-d H:i:s', $mtime) . ' within ' . $window . 's of flagged traffic: '
                . implode(' ', array_keys($in_window['names'])) . ' (' . $in_window['count'] . ' flagged requests in window)',
                array('e.g. ' . $in_window['example']));
            $correlated++;
        }
        $this->report_walk($walk, 'NOT compared with the flagged log traffic');

        $state['coverage'] = array('selected' => $selected, 'checked' => $checked, 'reasons' => array(
            'layout_gaps' => $layout_gaps,
            'unreadable_directories' => count($walk->unreadable),
            'skipped_links' => count($walk->refused),
            'mtime_unavailable' => $selected - $checked,
        ), 'correlated' => $correlated);
        return (null);
    }

    private static function events_in_window(array $series, $start, $end)
    {
        $result = array('count' => 0, 'names' => array(), 'example' => '');
        $earliest = null;
        foreach ($series as $name => $hits) {
            $times = $hits['times'];
            $first = self::first_at_or_after($times, $start);
            if (!isset($times[$first]) || $times[$first] > $end) {
                continue;
            }
            $result['names'][$name] = true;
            if (null === $earliest || $times[$first] < $earliest) {
                $earliest = $times[$first];
                $result['example'] = $hits['samples'][$earliest];
            }
            for ($i = $first; isset($times[$i]) && $times[$i] <= $end; $i++) {
                $result['count'] += $hits['seconds'][$times[$i]];
            }
        }
        return ($result);
    }

    private static function first_at_or_after(array $times, $start)
    {
        $left = 0;
        $right = count($times);
        while ($left < $right) {
            $middle = $left + (int) floor(($right - $left) / 2);
            if ($times[$middle] < $start) {
                $left = $middle + 1;
            } else {
                $right = $middle;
            }
        }
        return ($left);
    }

    public function finish(array &$state)
    {
        if (!isset($state['coverage'])) {
            $this->coverage('files', 0, 0, array('older_scan_state' => 1));
            return;
        }
        $coverage = $state['coverage'];
        $correlated = $coverage['correlated'];
        if ($this->incomplete_input) {
            $coverage['reasons']['source_log_incomplete'] = 1;
        }
        if (!isset($coverage['reasons']['no_flagged_traffic'])) {
            $this->summary('correlate', array('correlated' => $correlated, 'window_seconds' => $this->window),
                'Correlation complete: ' . $correlated . ' file(s) modified within ' . $this->window
                . "s of flagged traffic. Later edits or faked mtimes erase this link - a miss clears nothing.\n");
        }
        $this->coverage('files', $coverage['selected'], $coverage['checked'], $coverage['reasons'], array('correlated_files' => $correlated));
        unset($state['coverage']);
    }
}
