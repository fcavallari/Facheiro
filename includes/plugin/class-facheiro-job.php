<?php
/**
 * A resumable scanall job for the admin page.
 *
 * The job record (option facheiro_job) holds the stage list, the queue of
 * work units for the current stage and the scanner state, so each
 * admin-ajax request can run units for a few seconds, save, and let the
 * next request continue. Findings go to the findings table through
 * Facheiro_Store_Reporter; work files live under uploads/facheiro/<id>.
 *
 * @package Facheiro
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Thrown inside a step when the stored job is no longer the running job it
 * started with (cancelled from the page, by deactivation, or replaced), so
 * the step stops without writing its stale copy back.
 */
final class Facheiro_Job_Stopped extends RuntimeException
{
    // The job as stored now (null when none), for the caller to report.
    public $job = null;

    public static function with($job)
    {
        $stopped = new self('facheiro job stopped');
        $stopped->job = $job;
        return $stopped;
    }
}

final class Facheiro_Job
{
    const OPTION = 'facheiro_job';
    const LOCK_OPTION = 'facheiro_job_lock';
    const LOCK_SECONDS = 90;
    const MAX_BUDGET_SECONDS = 10;
    // A unit whose request died this many times (memory limit, server
    // timeout) fails the job instead of being retried forever.
    const MAX_ATTEMPTS = 3;

    // The job a step is running, until the step ends normally. The shutdown
    // handler uses it to record a fatal error that would otherwise leave the
    // job "running" with no message and a stale lock.
    private static $in_flight = null;
    private static $shutdown_registered = false;
    // Whether the last step() call got the lock and ran, as opposed to
    // finding another request at work.
    private static $last_step_ran = false;
    // True while step() runs units: every save first makes sure the stored
    // job is still this running job (see Facheiro_Job_Stopped).
    private static $stepping = false;

    public static function current()
    {
        $job = get_option(self::OPTION);
        return is_array($job) ? $job : null;
    }

    private static function save(array $job)
    {
        if (self::$stepping) {
            // Another request (cancel, deactivation, a new start) may have
            // changed the job since this step loaded it; read past the
            // per-request option cache before overwriting it.
            wp_cache_delete(self::OPTION, 'options');
            $stored = self::current();
            if (null === $stored || $stored['id'] !== $job['id'] || 'running' !== $stored['status']) {
                $stopped = Facheiro_Job_Stopped::with($stored);
                throw $stopped;
            }
        }
        $job['updated'] = time();
        update_option(self::OPTION, $job, false);
        return $job;
    }

    /**
     * Start a new report-only scanall. Only one job is kept: previous
     * findings are removed. Returns the job or a WP_Error.
     *
     * @param array     $options    Engine options (scanlog etc.).
     * @param string    $origin     'manual' (the page), 'schedule' or 'assistant' (an ability).
     * @param bool|null $background Run through WP-Cron after the page is
     *                              gone; null follows the runner setting.
     */
    public static function start(array $options, $origin = 'manual', $background = null)
    {
        global $wpdb;

        if (null === $background) {
            $settings = Facheiro_Settings::get();
            $background = ('background' === $settings['runner']);
        }

        $existing = self::current();
        if (null !== $existing && 'running' === $existing['status']) {
            return new WP_Error('facheiro_running', __('Já há uma varredura em andamento.', 'facheiro'));
        }

        $id = wp_generate_password(16, false, false);
        $work_dir = self::work_dir($id);
        if (!self::prepare_work_dir($work_dir)) {
            return new WP_Error('facheiro_workdir', __('Não foi possível criar a pasta de trabalho em wp-content/uploads.', 'facheiro'));
        }
        if (null !== $existing) {
            self::remove_work_dir(self::work_dir($existing['id']));
        }
        $wpdb->query('DELETE FROM `' . Facheiro_Plugin::findings_table() . '`'); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- the plugin's own table (name from the base prefix, never user input); one report is kept.

        $options['scanall'] = 1;
        $options['coverage'] = 1;
        $options['scandirectory'] = untrailingslashit(ABSPATH);
        $probe = Facheiro_Plugin::make_context($options, new Facheiro_Store_Reporter($id, array()), $work_dir);
        try {
            Facheiro\Engine\Signatures::lint();
            $ctx = Facheiro\Engine\Runner::scanall_context($probe);
        } catch (Facheiro\Engine\Fatal $e) {
            self::remove_work_dir($work_dir);
            return new WP_Error('facheiro_fatal', $e->getMessage());
        }

        $job = array(
            'id'          => $id,
            'status'      => 'running',
            'options'     => $ctx->options,
            'stages'      => Facheiro\Engine\Runner::scanall_stages($ctx),
            'stage_index' => 0,
            'queue'       => null,
            'state'       => array(),
            'states'      => array(),
            'counts'      => array(),
            'summaries'   => array(),
            'units_done'  => 0,
            'origin'      => in_array($origin, array('schedule', 'assistant'), true) ? $origin : 'manual',
            'background'  => (bool) $background,
            'started'     => time(),
            'finished'    => null,
            'message'     => '',
            'error'       => '',
        );
        return self::save($job);
    }

    /**
     * Run work units until the time budget is spent. Returns the job.
     *
     * @param float|null $stop_at Absolute microtime the step must not run
     *                            past, when the caller has its own limit.
     */
    public static function step($stop_at = null)
    {
        self::$last_step_ran = false;
        $job = self::current();
        if (null === $job || 'running' !== $job['status']) {
            return $job;
        }
        if (!self::acquire_lock()) {
            // Another request is stepping this job; report its state.
            return $job;
        }
        // Re-read under the lock: the copy above may predate a step that
        // finished (or a stale lock that was just taken over).
        $job = self::current();
        if (null === $job || 'running' !== $job['status']) {
            self::release_lock();
            return $job;
        }
        self::$last_step_ran = true;
        self::$stepping = true;

        wp_raise_memory_limit('admin');
        $budget = self::budget_seconds();
        $deadline = microtime(true) + $budget;
        if (null !== $stop_at && (float) $stop_at < $deadline) {
            $deadline = (float) $stop_at;
        }
        self::watch($job);

        $reporter = new Facheiro_Store_Reporter($job['id'], $job['counts']);
        $options = $job['options'];
        $options['coverage'] = 1;
        $ctx = Facheiro_Plugin::make_context($options, $reporter, self::work_dir($job['id']));

        try {
            while (microtime(true) < $deadline) {
                if ($job['stage_index'] >= count($job['stages'])) {
                    $job = self::complete($job, 'done');
                    break;
                }
                $stage = $job['stages'][$job['stage_index']];
                $ctx->deadline = $deadline;
                $scanner = Facheiro\Engine\Runner::make_stage($ctx, $stage, $job['states']);

                if (null === $job['queue']) {
                    $job['state'] = $scanner->init_state();
                    $job['queue'] = $scanner->plan($job['state']);
                    $job['message'] = $reporter->last_progress();
                    self::require_stored($reporter);
                }

                if (0 === count($job['queue'])) {
                    $ctx->deadline = null;
                    $scanner->finish($job['state']);
                    self::require_stored($reporter);
                    $job['states'][$stage] = $job['state'];
                    $job['summaries'] = array_merge($job['summaries'] ?? array(), $reporter->summaries());
                    $job['stage_index']++;
                    $job['queue'] = null;
                    $job['state'] = array();
                    $job['counts'] = $reporter->counts();
                    $job = self::save($job);
                    continue;
                }

                // The attempt is recorded (and the job saved) with the unit
                // still at the head of the queue: a request that dies must
                // retry the unit, not skip it.
                $unit = $job['queue'][0];
                $failure = self::record_attempt($job, $stage, $unit);
                if (null !== $failure) {
                    $job['error'] = $failure;
                    $job = self::complete($job, 'failed');
                    break;
                }
                self::$in_flight = $job;
                array_shift($job['queue']);
                $next = $scanner->run($unit, $job['state']);
                self::require_stored($reporter);
                if (null !== $next) {
                    $job['queue'] = array_merge(Facheiro\Engine\Scanner::as_unit_list($next), $job['queue']);
                }
                $job['units_done']++;
                $job['counts'] = $reporter->counts();
                if ('' !== $reporter->last_progress()) {
                    $job['message'] = $reporter->last_progress();
                }
                $job = self::save($job);
            }
        } catch (Facheiro_Job_Stopped $e) {
            // Cancelled or replaced while this step ran: its copy is stale,
            // the stored job is what the caller should see.
            $job = $e->job;
        } catch (Facheiro\Engine\Fatal $e) {
            $job['error'] = $e->getMessage();
            $job = self::finish_failed($job, $reporter);
        } catch (Throwable $e) { // phpcs:ignore PHPCompatibility.Classes.NewClasses.throwableFound -- plugin side requires PHP 7.2.
            $job['error'] = get_class($e) . ': ' . $e->getMessage();
            $job = self::finish_failed($job, $reporter);
        }

        self::$stepping = false;
        self::$in_flight = null;
        self::release_lock();
        return $job;
    }

    /**
     * A finding the table refused twice (the table is missing, the database
     * is failing) is one the report will not show: the scan stops as failed
     * instead of finishing with a report that looks cleaner than the site.
     * The message is engine-style English, like every stored scan error.
     */
    private static function require_stored(Facheiro_Store_Reporter $reporter)
    {
        global $wpdb;
        if ($reporter->not_stored() > 0) {
            $message = $reporter->not_stored() . ' finding(s) could not be saved to ' . Facheiro_Plugin::findings_table()
                . ('' === (string) $wpdb->last_error ? '' : ' (' . Facheiro\Engine\BaseReporter::clean_utf8(substr((string) $wpdb->last_error, 0, 300)) . ')')
                . ' - the report would be incomplete. Deactivate and activate Facheiro to recreate its table, or run wp facheiro scanall';
            throw new Facheiro\Engine\Fatal($message); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- an exception message is data: step() stores it on the job and the admin page escapes it where it prints it.
        }
    }

    private static function finish_failed(array $job, Facheiro_Store_Reporter $reporter)
    {
        $job['counts'] = $reporter->counts();
        $job['summaries'] = array_merge($job['summaries'] ?? array(), $reporter->summaries());
        try {
            return self::complete($job, 'failed');
        } catch (Facheiro_Job_Stopped $e) {
            return $e->job;
        }
    }

    /**
     * Whether the last step() call did the stepping itself (true) or found
     * another request holding the lock (false).
     */
    public static function last_step_ran()
    {
        return self::$last_step_ran;
    }

    /**
     * Count how often the same unit has been started. The record is saved
     * before the unit runs, so a request that dies without a trace (killed
     * by the web server) still leaves a mark; after MAX_ATTEMPTS the job
     * fails with an explanation instead of looping. Returns the failure
     * message or null.
     */
    private static function record_attempt(array &$job, $stage, array $unit)
    {
        $key = md5($stage . '|' . $job['stage_index'] . '|' . wp_json_encode($unit));
        if (isset($job['attempt']) && $job['attempt']['key'] === $key) {
            $job['attempt']['n']++;
        } else {
            $job['attempt'] = array('key' => $key, 'n' => 1);
        }
        if ($job['attempt']['n'] > self::MAX_ATTEMPTS) {
            return sprintf(
                /* translators: 1: stage name, 2: number of attempts */
                __('A etapa que rodava "%1$s" foi interrompida %2$d vezes sem terminar (limite de memória do PHP ou tempo esgotado no servidor). O log de erros do PHP tem os detalhes; o comando do WP-CLI para esta verificação roda sem os limites das requisições.', 'facheiro'),
                Facheiro_Plugin::stage_label($stage),
                self::MAX_ATTEMPTS
            );
        }
        $job = self::save($job);
        return null;
    }

    /**
     * Arrange for a step that dies to be recorded. WordPress's fatal error
     * handler is a shutdown function registered before any plugin loads and
     * it ends the process with wp_die(), so a shutdown function of our own
     * would never run after it; the wp_php_error_message filter fires inside
     * that handler, before it dies. The shutdown function stays as the
     * fallback for sites that disabled the WordPress handler.
     */
    private static function watch(array $job)
    {
        self::$in_flight = $job;
        if (!self::$shutdown_registered) {
            self::$shutdown_registered = true;
            add_filter('wp_php_error_message', array(__CLASS__, 'on_php_error'), 1, 2);
            register_shutdown_function(array(__CLASS__, 'on_shutdown'));
        }
    }

    public static function on_php_error($message, $error)
    {
        self::record_fatal(is_array($error) ? $error : null);
        return $message;
    }

    public static function on_shutdown()
    {
        self::record_fatal(error_get_last());
    }

    /**
     * If a step did not end normally and PHP recorded a fatal error, mark
     * the job failed with that message so the page shows it right away, and
     * release the lock instead of letting it expire 90 seconds later.
     */
    private static function record_fatal($error)
    {
        if (null === self::$in_flight) {
            return;
        }
        $job = self::$in_flight;
        self::$in_flight = null;
        // The step is over; the fresh read below replaces the stale-copy check.
        self::$stepping = false;
        $fatal = array(E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR);
        if (!is_array($error) || !isset($error['type']) || !in_array((int) $error['type'], $fatal, true)) {
            // Nothing recorded (for instance exit() elsewhere): leave the
            // attempt counter to decide on the next request.
            self::release_lock();
            return;
        }
        $current = self::current();
        if (null === $current || $current['id'] !== $job['id'] || 'running' !== $current['status']) {
            self::release_lock();
            return;
        }
        $message = isset($error['message']) ? (string) $error['message'] : '';
        $file = isset($error['file']) ? basename((string) $error['file']) : '';
        $current['error'] = sprintf(
            /* translators: 1: PHP error message, 2: file name, 3: line number */
            __('O PHP interrompeu a requisição: %1$s (%2$s:%3$d). O comando do WP-CLI para esta verificação roda sem os limites das requisições.', 'facheiro'),
            wp_strip_all_tags($message),
            $file,
            isset($error['line']) ? (int) $error['line'] : 0
        );
        self::complete($current, 'failed');
        self::release_lock();
    }

    public static function cancel()
    {
        $job = self::current();
        if (null === $job || 'running' !== $job['status']) {
            return $job;
        }
        return self::complete($job, 'cancelled');
    }

    private static function complete(array $job, $status)
    {
        $job['status'] = $status;
        $job['finished'] = time();
        $job['queue'] = null;
        $job['state'] = array();
        self::remove_work_dir(self::work_dir($job['id']));
        // A finished job leaves no pending background event behind.
        Facheiro_Cron::clear_step();
        return self::save($job);
    }

    /**
     * Fraction of the job done, from the stage index and the queue length.
     */
    public static function percent(array $job)
    {
        $stages = max(1, count($job['stages']));
        if ('running' !== $job['status']) {
            return 'done' === $job['status'] ? 100 : 0;
        }
        $within = 0.0;
        if (is_array($job['queue']) && count($job['queue']) > 0) {
            // Continuation units keep the queue from shrinking to zero on big
            // stages; cap the within-stage estimate so the bar still moves.
            $within = min(0.9, 1.0 / (count($job['queue']) + 1));
        }
        return (int) floor((($job['stage_index'] + $within) / $stages) * 100);
    }

    public static function stage_label(array $job)
    {
        if ('running' !== $job['status'] || $job['stage_index'] >= count($job['stages'])) {
            return '';
        }
        return Facheiro_Plugin::stage_label($job['stages'][$job['stage_index']]);
    }

    private static function budget_seconds()
    {
        $max = (int) ini_get('max_execution_time');
        $budget = self::MAX_BUDGET_SECONDS;
        if ($max > 0) {
            $budget = max(2, min(self::MAX_BUDGET_SECONDS, (int) floor($max * 0.6)));
        }
        /**
         * Seconds of work one admin-ajax step may do before it saves and
         * returns. Lower it on hosts that kill requests early.
         *
         * @param float $budget Seconds (default min(10, 0.6 x max_execution_time)).
         */
        $budget = (float) apply_filters('facheiro_step_budget_seconds', $budget);
        return ($budget > 0) ? $budget : (float) self::MAX_BUDGET_SECONDS;
    }

    // add_option is atomic on the option_name unique key, which makes it a
    // usable lock between two concurrent admin-ajax requests.
    private static function acquire_lock()
    {
        $held = get_option(self::LOCK_OPTION);
        if (false !== $held && (int) $held < time() - self::LOCK_SECONDS) {
            delete_option(self::LOCK_OPTION);
        }
        return add_option(self::LOCK_OPTION, (string) time(), '', false);
    }

    private static function release_lock()
    {
        delete_option(self::LOCK_OPTION);
    }

    public static function work_dir($id)
    {
        $uploads = wp_upload_dir(null, false);
        return trailingslashit($uploads['basedir']) . 'facheiro/' . preg_replace('/[^A-Za-z0-9]/', '', (string) $id);
    }

    private static function prepare_work_dir($dir)
    {
        if (!wp_mkdir_p($dir)) {
            return false;
        }
        $parent = dirname($dir);
        // Nothing in here is meant to be served: file lists and downloaded
        // package zips.
        $guards = array(
            $parent . '/.htaccess'  => "Require all denied\nDeny from all\n",
            $parent . '/web.config' => '<?xml version="1.0" encoding="UTF-8"?><configuration><system.webServer><authorization><deny users="*" /></authorization></system.webServer></configuration>',
            $parent . '/index.php'  => "<?php\n// Silence is golden.\n",
        );
        foreach ($guards as $path => $content) {
            if (!file_exists($path)) {
                @file_put_contents($path, $content); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.PHP.NoSilencedErrors.Discouraged -- tiny guard files in the plugin's own upload folder; a failure is caught by the writability check below.
            }
        }
        return is_dir($dir) && is_writable($dir); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- local directory check.
    }

    private static function remove_work_dir($dir)
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach ((array) @scandir($dir) as $entry) {
            if ('.' === $entry || '..' === $entry) {
                continue;
            }
            @unlink($dir . '/' . $entry); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- the plugin's own work files.
        }
        @rmdir($dir); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- the plugin's own work directory.
    }
}
