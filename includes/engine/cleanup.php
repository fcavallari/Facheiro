<?php
namespace Facheiro\Engine;

////////////////
// Signature-based malware detection and cleanup (the default scan mode).
//
// Files are collected first into a work file, then scanned in chunks so a
// web request can stop between chunks. The per-file logic is unchanged:
// a file is confirmed when its prefilter and every trigger match; the
// signature's action then removes the injection or deletes the file,
// unless dryrun is set, in which case nothing on disk changes.
//////////////

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- an exception message is data, not output: the entry layer that catches it (CLI, WP-CLI, admin page, recovery page) escapes it for the place it shows it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- the engine also runs without WordPress (standalone CLI, recovery mode), where WP_Filesystem does not exist; it streams files and handles every failure itself.

class SignatureScanner extends Scanner
{
    const CHUNK_FILES = 200;

    private $scan_dir;
    private $protected_roots;

    public function __construct(Context $ctx, $scan_dir)
    {
        parent::__construct($ctx);
        $this->scan_dir = $scan_dir;
    }

    public function name()
    {
        return ('signatures');
    }

    public function plan(array &$state)
    {
        if (!is_dir($this->scan_dir) || !is_readable($this->scan_dir)) {
            throw new Fatal('cannot open scan directory ' . $this->scan_dir);
        }
        require_outside_tool($this->ctx, $this->scan_dir);
        if (is_wordpress_root($this->scan_dir)) {
            Layout::report_notes($this->ctx, false);
        }
        return array(array('collect' => 1));
    }

    public function run(array $unit, array &$state)
    {
        if (isset($unit['collect'])) {
            return ($this->collect($state));
        }
        return ($this->scan_chunk($unit, $state));
    }

    private function collect(array &$state)
    {
        ///////////////
        // Walk the tree once and write every scannable path to a work file
        // (one base64-encoded path per line: filenames can contain newlines
        // and bytes that are not valid UTF-8).
        // Later chunks read from a byte offset, so no list sits in memory.
        //////////////
        $list_path = @tempnam($this->ctx->work_dir, 'facheiro-files');
        if (false === $list_path) {
            throw new Fatal('cannot create a work file in ' . $this->ctx->work_dir);
        }
        $fh = @fopen($list_path, 'w');
        if (false === $fh) {
            @unlink($list_path);
            throw new Fatal('cannot write the work file ' . $list_path);
        }

        // A run that can modify files stays inside the folders it was given:
        // a symbolic link can be planted by the web user, and the operator
        // may run the cleanup with more privileges. A report-only run
        // follows them, or everything behind a linked uploads folder would
        // go unread.
        $state['coverage'] = array('selected' => 0, 'checked' => 0, 'too_large' => 0,
            'unreadable' => 0, 'missing' => 0, 'regex_incomplete' => 0, 'walk_gaps' => 0,
            'layout_gaps' => 0, 'external_config' => 0, 'excluded_files' => 0);
        if (is_wordpress_root($this->scan_dir)) {
            $state['coverage']['layout_gaps'] = $this->layout_gaps();
            $root = TreeWalk::real($this->scan_dir);
            if (null !== $root && !is_file($root . '/wp-config.php') && is_file(dirname($root) . '/wp-config.php')) {
                $state['coverage']['external_config'] = 1;
            }
        }
        $files = new TreeWalk(scan_roots($this->ctx, $this->scan_dir), !Layout::may_write($this->ctx));
        foreach ($files as $file) {
            // Skip the tool itself and anything outside the risky-extension
            // list (allfiles=1 overrides) - shared with the correlate walk.
            if (!is_scannable_file($this->ctx, $file)) {
                $state['coverage']['excluded_files']++;
                continue;
            }
            $line = base64_encode($file->getPathname()) . "\n"; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- one path per line, whatever bytes the filename holds.
            if (fwrite($fh, $line) !== strlen($line)) {
                fclose($fh);
                @unlink($list_path);
                throw new Fatal('cannot write the signature scanner work file');
            }
            $state['coverage']['selected']++;
        }
        fclose($fh);
        $state['coverage']['walk_gaps'] = count($files->unreadable) + count($files->refused);
        $this->report_walk($files, 'NOT checked for malware signatures');

        $state['list'] = $list_path;
        return array('from' => 0);
    }

    private function scan_chunk(array $unit, array &$state)
    {
        if (!isset($state['list']) || !is_file($state['list'])) {
            throw new Fatal('the scan work file disappeared mid-scan');
        }
        $fh = @fopen($state['list'], 'r');
        if (false === $fh) {
            throw new Fatal('cannot read the scan work file ' . $state['list']);
        }
        fseek($fh, (int) $unit['from']);

        $processed = 0;
        while (true) {
            if ($processed >= self::CHUNK_FILES || ($processed > 0 && $this->ctx->out_of_time())) {
                $next = array('from' => ftell($fh));
                fclose($fh);
                return ($next);
            }
            $line = fgets($fh);
            if (false === $line) {
                break;
            }
            $target_file = base64_decode(rtrim($line, "\n"), true); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- see collect().
            if (!is_string($target_file) || '' === $target_file) {
                continue;
            }
            $processed++;
            $outcome = $this->scan_file($target_file);
            if (isset($state['coverage'])) {
                $state['coverage'][$outcome]++;
            }
        }
        fclose($fh);
        @unlink($state['list']);
        unset($state['list']);
        return (null);
    }

    public function finish(array &$state)
    {
        if (!$this->coverage_enabled()) {
            return;
        }
        if (!isset($state['coverage']['layout_gaps'])) {
            $this->coverage('files', 0, 0, array('not_recorded' => 1));
            return;
        }
        $c = $state['coverage'];
        $reasons = array_diff_key($c, array('selected' => 0, 'checked' => 0, 'excluded_files' => 0));
        $coverage = $this->coverage('files', $c['selected'], $c['checked'], $reasons, array('excluded_files' => $c['excluded_files']));
        // Keep the original opt-in NDJSON event for existing integrations.
        $c['complete'] = $coverage['complete'];
        $this->summary('signatures', $c, '');
    }

    private function scan_file($target_file)
    {
        // Gone since the walk, or a symlink pointing nowhere: nothing to read.
        if (!is_file($target_file)) {
            return 'missing';
        }
        $filesize = @filesize($target_file);
        if (false !== $filesize && $filesize > Signatures::FILESIZE_LIMIT) {
            $this->report_too_large($target_file, $filesize);
            return 'too_large';
        }
        $fh = @fopen($target_file, 'r');
        if (false === $fh) {
            $this->report('ERROR', 'FILE_UNREADABLE', $target_file, 'cannot open the file: NOT checked for malware signatures');
            return 'unreadable';
        }
        // One byte past the cap tells a file that grew since the stat from
        // one that fits: a cleanup must never write back a truncated read.
        $buffer = @fread($fh, Signatures::FILESIZE_LIMIT + 1);
        @fclose($fh);
        if (false === $buffer) {
            $this->report('ERROR', 'FILE_UNREADABLE', $target_file, 'cannot read the file: NOT checked for malware signatures');
            return 'unreadable';
        }
        if (strlen($buffer) > Signatures::FILESIZE_LIMIT) {
            $this->report_too_large($target_file, strlen($buffer));
            return 'too_large';
        }
        return ($this->cleanup($buffer, $target_file) ? 'checked' : 'regex_incomplete');
    }

    private function report_too_large($target_file, $size)
    {
        ///////////////
        // Never a silent skip. Large JavaScript bundles are normal (core's
        // own wp-includes/js/dist has several), so those stay INFO; PHP this
        // large is rare and is where a padded backdoor hides, so it is an
        // ERROR like any other check that could not run.
        //////////////
        $limit_mb = (int) (Signatures::FILESIZE_LIMIT / 1048576);
        $detail = 'larger than the ' . $limit_mb . ' MB signature scan limit (' . $size . ' bytes): NOT checked for malware signatures';
        if (is_php_file($target_file)) {
            $this->report('ERROR', 'FILE_TOO_LARGE', $target_file, $detail . ' - PHP this large is unusual, review it by hand');
            return;
        }
        $this->report('INFO', 'FILE_TOO_LARGE', $target_file, $detail);
    }

    private function cleanup($file_buffer, $file_path)
    {
        $failed = array();
        self::take_regex_error();

        // Order breaks severity ties. Only built-in detection rules can
        // match normalized bytes. Cleanup and custom rules use the original.
        $detection = Signatures::builtin_detection();
        $raw = self::matching_actions(Signatures::builtin_cleanup() + $detection, $file_buffer, $failed);
        $normalized = Signatures::normalize_code($file_buffer, $normalization_complete, $normalization_error);
        if (!$normalization_complete) {
            $failed['code normalization'] = $normalization_error;
        }
        $decoded = $normalized === $file_buffer ? array()
            : self::matching_actions(array_diff_key($detection, $raw), $normalized, $failed);
        $custom = Signatures::custom();
        $matches = $raw + $decoded + self::matching_actions($custom['cleanup'], $file_buffer, $failed);

        $priorities = array('LOW' => 1, 'MEDIUM' => 2, 'HIGH' => 3);
        $winner = null;
        $best = 0;
        foreach ($matches as $name => $action) {
            $severity = isset($action['detect']) ? $action['detect'] : (isset($action['report']) ? $action['report'] : 'HIGH');
            if ($priorities[$severity] > $best) {
                $winner = $name;
                $best = $priorities[$severity];
            }
        }

        if (null !== $winner) {
            if (isset($decoded[$winner])) {
                $this->report_detection($file_path, $winner, $decoded[$winner], ' after joining split strings and decoding escapes');
            } else {
                $this->apply_action($file_buffer, $file_path, $winner, $matches[$winner]);
            }
        }
        $this->report_regex_errors($file_path, $failed);
        return (array() === $failed);
    }

    private static function matching_actions(array $signatures, $buffer, array &$failed)
    {
        $actions = array();
        foreach ($signatures as $name => $signature) {
            if (self::signature_matches($buffer, $signature)) {
                $actions[$name] = $signature['action'];
            }
            $error = self::take_regex_error();
            if (0 !== $error && !isset($failed[$name])) {
                $failed[$name] = $error;
            }
        }
        return ($actions);
    }

    private function report_regex_errors($file_path, array $failed)
    {
        ///////////////
        // A regex the engine gives up on (backtrack, recursion or JIT stack
        // limit) is a check that did not run, not a clean result: say so,
        // like FILE_TOO_LARGE, instead of letting "no match" stand.
        //////////////
        if (array() === $failed) {
            return;
        }
        $parts = array();
        foreach ($failed as $signature_name => $error) {
            $parts[] = $signature_name . ' (' . self::regex_error_text($error) . ')';
        }
        $this->report('ERROR', 'SIGNATURE_ERROR', $file_path, 'the regex engine gave up on ' . implode(', ', $parts) . ': one or more checks did not complete - review the file by hand');
    }

    private static function regex_error_text($error)
    {
        if (PREG_BACKTRACK_LIMIT_ERROR === $error) {
            return ('backtrack limit, pcre.backtrack_limit');
        }
        if (PREG_RECURSION_LIMIT_ERROR === $error) {
            return ('recursion limit, pcre.recursion_limit');
        }
        if (defined('PREG_JIT_STACKLIMIT_ERROR') && constant('PREG_JIT_STACKLIMIT_ERROR') === $error) {
            return ('JIT stack limit');
        }
        if (PREG_BAD_UTF8_ERROR === $error || PREG_BAD_UTF8_OFFSET_ERROR === $error) {
            return ('the file is not valid UTF-8 for a /u pattern');
        }
        return ('regex engine error ' . (int) $error);
    }

    // The engine error of the last regex condition that failed to run since
    // the previous call (0 for none), then reset.
    private static $regex_error = 0;

    public static function take_regex_error()
    {
        $error = self::$regex_error;
        self::$regex_error = 0;
        return ($error);
    }

    private function report_detection($file_path, $signature_name, $action, $how)
    {
        $how = ('' === $how) ? '' : 'matched' . $how . '; ';
        $this->report($action['detect'], 'MALWARE_FOUND', $file_path, $signature_name . ': ' . $action['description'] . ' (' . $how . 'detection only: never cleaned automatically, review the file)');
    }

    public static function pattern_matches($condition, $file_buffer)
    {
        // A condition is array('string' => needle), array('regex' => pattern)
        // or, built-in only, array('absent' => needles).
        if (isset($condition['string'])) {
            return (false !== strpos($file_buffer, $condition['string']));
        }
        if (isset($condition['absent']) && is_array($condition['absent']) && array() !== $condition['absent']) {
            // Built-in only: true when none of the strings occurs.
            foreach ($condition['absent'] as $needle) {
                if ('' === $needle || false !== strpos($file_buffer, $needle)) {
                    return (false);
                }
            }
            return (true);
        }
        if (isset($condition['regex'])) {
            // preg_match returns false on engine errors (e.g. backtrack limit);
            // only an explicit 1 counts as a match so errors never flag a file.
            // The error is kept so the scan can report the file as unchecked.
            $result = preg_match($condition['regex'], $file_buffer);
            if (false === $result) {
                $error = preg_last_error();
                self::$regex_error = (PREG_NO_ERROR === $error) ? PREG_INTERNAL_ERROR : $error;
            }
            return (1 === $result);
        }
        // Unknown condition types never match, so a typo'd signature fails
        // closed instead of flagging files.
        return (false);
    }

    public static function signature_matches($file_buffer, $signature)
    {
        // The prefilter is the cheap first check and counts as confirmed
        // evidence; every additional trigger must ALSO match.
        if (!self::pattern_matches($signature['prefilter'], $file_buffer)) {
            return (false);
        }
        foreach ($signature['triggers'] as $trigger) {
            if (!self::pattern_matches($trigger, $file_buffer)) {
                return (false);
            }
        }
        return (true);
    }

    ///////////////
    // Apply a remove_regex. With a 'start' pattern the file is cut where
    // each injection begins and every stretch is cleaned on its own: the
    // removal patterns are greedy up to the campaign's closing sequence, and
    // on a file injected twice one match would otherwise run from the first
    // injection to the end of the second, taking the legitimate code between
    // them. Null when the regex engine gives up on any stretch.
    //////////////
    public static function remove_matches($file_buffer, $action)
    {
        if (!isset($action['start'])) {
            return (preg_replace($action['remove_regex'], '', $file_buffer));
        }
        $hits = array();
        $found = preg_match_all($action['start'], $file_buffer, $hits, PREG_OFFSET_CAPTURE);
        if (false === $found) {
            return (null);
        }
        if ($found < 2) {
            return (preg_replace($action['remove_regex'], '', $file_buffer));
        }
        // The first stretch runs from the top of the file to the second
        // start, the last one to the end of the file.
        $cleared = '';
        $from = 0;
        for ($i = 1; $i <= $found; $i++) {
            $to = ($i < $found) ? $hits[0][$i][1] : strlen($file_buffer);
            $piece = preg_replace($action['remove_regex'], '', substr($file_buffer, $from, $to - $from));
            if (null === $piece) {
                return (null);
            }
            $cleared .= $piece;
            $from = $to;
        }
        return ($cleared);
    }

    private function apply_action($file_buffer, $file_path, $signature_name, $action)
    {
        if (isset($action['remove_regex']) || isset($action['delete_file'])) {
            $this->clean_original($file_buffer, $file_path, $signature_name, $action);
            return;
        }

        if (isset($action['detect'])) {
            // Built-in detection set: report only, in dry and real runs
            // alike. A generic shape names no bytes to remove.
            $this->report_detection($file_path, $signature_name, $action, '');
            return;
        }

        if (isset($action['report'])) {
            // Custom signatures: detection only, identical in dry and real
            // runs.
            $about = (isset($action['description']) && '' !== $action['description']) ? ': ' . $action['description'] : '';
            $this->report($action['report'], 'SIGNATURE_MATCH', $file_path, $signature_name . $about . ' (custom signature, report only)');
            return;
        }

        $this->report('ERROR', 'CLEANUP_FAILED', $file_path, 'unknown action for signature ' . $signature_name);
    }
    private function clean_original($file_buffer, $file_path, $signature_name, array $action)
    {
        // A known signature on a leaf symlink is still a finding in both
        // modes. Neither mode plans to mutate the link or write through it.
        clearstatcache(true);
        if (is_link($file_path)) {
            $target = @realpath($file_path);
            $this->report('HIGH', 'MALWARE_FOUND', $file_path, $signature_name . ' (symbolic link'
                . (false === $target ? '' : ' to ' . $target) . ': never modified, clean the file it points to)');
            return;
        }

        $delete = isset($action['delete_file']);
        $cleaned = $delete ? null : self::remove_matches($file_buffer, $action);
        if (!$delete && (null === $cleaned || strlen($file_buffer) === strlen($cleaned))) {
            $this->report('ERROR', 'CLEANUP_FAILED', $file_path, $signature_name . ': cleanup regex removed nothing: ' . $action['remove_regex']);
            return;
        }

        $preview = $delete ? ' (dry run: file not deleted)' : ' (dry run: file not modified)';
        if ($this->ctx->has('scanall')) {
            // A full site scan reports detections. The explicit cleanup
            // preview also checks whether it can perform the mutation.
            $this->report('HIGH', 'MALWARE_FOUND', $file_path, $signature_name . $preview);
            return;
        }

        $dryrun = $this->ctx->has('dryrun');
        // A standalone preview can scan more paths for evidence, but it
        // must only propose changes the corresponding cleanup would allow.
        $write_ctx = $dryrun ? $this->ctx->with(array(), array('dryrun')) : $this->ctx;
        list($target, $error) = mutation_target($file_path, scan_roots($write_ctx, $this->scan_dir), false);
        if (null !== $error) {
            $this->report('HIGH', 'MALWARE_FOUND', $file_path, $signature_name . ' (cleanup refused: ' . $error . ')');
            return;
        }

        $expected = hash('sha256', $file_buffer);
        if (!mutation_original_matches($target, $expected)) {
            $this->report('ERROR', 'CLEANUP_FAILED', $file_path, $signature_name . ': the original changed or could not be read');
            return;
        }
        if (null === $this->protected_roots) {
            $this->protected_roots = quarantine_roots($this->ctx, $this->scan_dir);
        }
        list($destination, $error) = Quarantine::destination($this->ctx, $this->protected_roots);
        if (null !== $error) {
            $this->report('ERROR', 'CLEANUP_FAILED', $file_path, $signature_name . ': ' . $error);
            return;
        }

        if ($dryrun) {
            $this->report('HIGH', 'MALWARE_FOUND', $file_path, $signature_name . $preview);
            return;
        }

        list($evidence, $error) = Quarantine::preserve($destination, $target, $expected, $this->protected_roots);
        if (null !== $error) {
            $this->report('ERROR', 'CLEANUP_FAILED', $file_path, $signature_name . ': ' . $error);
            return;
        }
        $context = array('original saved to ' . $evidence);
        $changed = $delete
            ? TreeWalk::real(dirname($target)) === dirname($target) && mutation_original_matches($target, $expected) && @unlink($target)
            : write_cleaned_file($target, $cleaned, $expected);
        if (!$changed) {
            $detail = $delete ? 'could not delete the original file' : 'could not write the cleaned file';
            $this->report('ERROR', 'CLEANUP_FAILED', $file_path, $signature_name . ': ' . $detail, $context);
            return;
        }
        $this->report('HIGH', 'MALWARE_CLEANED', $file_path, $signature_name . ($delete ? ' (file deleted)' : ''), $context);
    }

}
