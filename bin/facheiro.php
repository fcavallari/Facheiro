<?php
////////////////
// Facheiro standalone CLI.
//
// Runs the scanning engine without WordPress: upload the plugin folder (or
// just bin/ and includes/engine/) to a host and run
//
//   php bin/facheiro.php scanall=1 scandirectory=/path/to/wp-root
//
// Options are key=value pairs, parsed like a URL query string. This file
// refuses to run over the web: use the WordPress admin page for that.
//////////////

// Command line only. Outside WordPress a web request is refused. Inside
// WordPress (something included this file) it does nothing at all: there
// the commands are `wp facheiro ...` and the Facheiro admin menu.
if (!defined('ABSPATH')) {
    if (PHP_SAPI !== 'cli') {
        if (!headers_sent()) {
            header('HTTP/1.1 403 Forbidden');
        }
        exit(1);
    }
} else {
    return;
}

require_once dirname(__DIR__) . '/includes/engine/load.php';

use Facheiro\Engine\Context;
use Facheiro\Engine\CurlHttp;
use Facheiro\Engine\Fatal;
use Facheiro\Engine\JsonReporter;
use Facheiro\Engine\MysqliDb;
use Facheiro\Engine\Runner;
use Facheiro\Engine\Signatures;
use Facheiro\Engine\TextReporter;

// Everything runs inside one function, so the script leaves no variables in
// the global scope. Returns the exit code.
function facheiro_cli_main(array $argv)
{
    /////////////////
    // Setting errors to show up, and limiting the script's runtime and memory
    ////////////////
    // phpcs:disable Squiz.PHP.DiscouragedFunctions.Discouraged, PluginCheck.CodeAnalysis.PHPErrorReporting, WordPress.PHP.DevelopmentFunctions.prevent_path_disclosure_error_reporting -- command line only (a web request never gets this far): errors belong on the operator's terminal, and the limits keep a scan from taking over a shared host.
    ini_set('display_errors', 1);
    ini_set('display_startup_errors', 1);
    error_reporting(E_ALL);
    ini_set('max_execution_time', 3000);
    ini_set('memory_limit', '96M');
    // phpcs:enable Squiz.PHP.DiscouragedFunctions.Discouraged, PluginCheck.CodeAnalysis.PHPErrorReporting, WordPress.PHP.DevelopmentFunctions.prevent_path_disclosure_error_reporting

    //////////////
    // Accepting key=value options through the command line
    /////////////
    $options = array();
    parse_str(implode('&', array_slice($argv, 1)), $options);

    // Scan directory defaults to the current working directory.
    if (!isset($options['scandirectory'])) {
        $options['scandirectory'] = getcwd();
    }

    ////////////
    // Usage / help screen
    ///////////
    if (isset($options['help'])) {
        echo "Facheiro - malware scanner and cleanup utility\n";
        echo "\n";
        echo "Usage:  php bin/facheiro.php [option=value ...]\n";
        echo "        (inside WordPress: wp facheiro <command>, or the Facheiro admin menu)\n";
        echo "\n";
        echo "Options:\n";
        echo "  scandirectory=/path   Directory to scan for malware (default: current directory)\n";
        echo "  allfiles=1            Scan every file, not just known-risky extensions\n";
        echo "  coverage=1            Report coverage and gaps for each scan stage\n";
        echo "  dryrun=1              Report what would be cleaned without writing any file\n";
        echo "  scancron=1            Scan the current user's crontab for known malicious entries\n";
        echo "  scanlog=/path         Scan an access log (file or directory of logs, .gz supported)\n";
        echo "                        for known indicators of compromise, then exit\n";
        echo "  correlate=1           With scanlog: also report files under scandirectory whose\n";
        echo "                        mtime falls within window (default 300s) of flagged traffic\n";
        echo "  window=seconds        Correlation window around flagged requests (min 60)\n";
        echo "  scanintegrity=1       Verify core, plugin and theme files against the official\n";
        echo "                        wordpress.org packages (themes need the PHP zip extension).\n";
        echo "                        scandirectory must be the WordPress root (default: current dir)\n";
        echo "  selfcheck=1           Verify Facheiro's own files (against wordpress.org, else the\n";
        echo "                        checksums.json it ships with). scanall and scanintegrity\n";
        echo "                        run it first; noselfcheck=1 skips it there\n";
        echo "  checksumdir=/path     Use pre-downloaded manifests and packages instead of the network\n";
        echo "                        (core-{version}.json, plugin-{slug}-{version}.json,\n";
        echo "                        theme-{slug}-{version}.zip; *.zip of core/plugins for restore)\n";
        echo "  contentdir=/path      Content folder (WP_CONTENT_DIR) when it is not\n";
        echo "                        scandirectory/wp-content and wp-config.php does not say\n";
        echo "                        where it is in a form Facheiro can read\n";
        echo "  plugindir=/path       Plugin folder (WP_PLUGIN_DIR), likewise\n";
        echo "  locale=xx_XX          Core locale for the checksum lookup (default: the one\n";
        echo "                        wp-includes/version.php names, else en_US)\n";
        echo "  restore=1             With scanintegrity: restore MODIFIED and MISSING files from\n";
        echo "                        the official package zips (byte-verified against the checksum\n";
        echo "                        manifest before writing; honors dryrun=1). EXTRA files are\n";
        echo "                        never touched. Take a backup first.\n";
        echo "  quarantinedir=/path   Preserve originals before cleanup or restore. Choose a private\n";
        echo "                        location outside scanned directories and webroots. Defaults\n";
        echo "                        to a private directory created under the system temp folder.\n";
        echo "  scantimes=1           Report timestamp anomalies (files modified apart from their\n";
        echo "                        package, possible faked mtimes). Report-only heuristics.\n";
        echo "                        scandirectory must be the WordPress root (default: current dir)\n";
        echo "  scandb=1              Scan the WordPress database (read-only, credentials from\n";
        echo "                        wp-config.php): administrator inventory and recent admins,\n";
        echo "                        injected options, siteurl/home hijacks, active_plugins\n";
        echo "                        tampering, script/PHP injections in posts\n";
        echo "  quickscan=1           Quick high-signal checks: PHP in uploads, auto_prepend_file\n";
        echo "                        directives, mu-plugins inventory, hidden PHP files.\n";
        echo "                        scandirectory must be the WordPress root (default: current dir)\n";
        echo "  scanall=1             Run every scanner (report-only) against the WordPress root\n";
        echo "                        and print one severity-sorted report. Add scanlog=/path to\n";
        echo "                        include log IoCs and correlation.\n";
        echo "  signatures=/file.json Add custom detection signatures (the format the plugin's\n";
        echo "                        signature editor exports). Report-only: they never clean.\n";
        echo "  format=json           Machine-readable output: one JSON event per line on stdout\n";
        echo "                        (findings and summaries); progress goes to stderr\n";
        echo "  help=1                Show this help\n";
        echo "\n";
        echo "Exit codes: 0 clean (or INFO-only findings), 1 usage/fatal error,\n";
        echo "            2 LOW/MEDIUM/ERROR findings, 3 HIGH findings\n";
        echo "\n";
        echo "Arguments are parsed like a URL query string: encode '+' as %2B and '%' as %25\n";
        echo "in paths, and quote paths containing spaces or '&'.\n";
        return (0);
    }

    $json = (isset($options['format']) && 'json' === strtolower($options['format']));
    $reporter = $json ? new JsonReporter() : new TextReporter();
    $ctx = new Context($options, $reporter, new CurlHttp(), new MysqliDb(), dirname(__DIR__));

    try {
        if ($ctx->has('signatures')) {
            $signature_file = (string) $ctx->get('signatures');
            $signature_json = @file_get_contents($signature_file);
            if (false === $signature_json) {
                throw new Fatal('cannot read signature file ' . $signature_file);
            }
            Signatures::set_custom(Signatures::from_definitions(Signatures::parse_file($signature_json)));
        }
        $mode = Runner::mode_from_options($ctx);
        Runner::run_mode($ctx, $mode);
    } catch (Fatal $e) {
        // Findings buffered by scanall still get printed before the error.
        if ($reporter instanceof TextReporter) {
            $reporter->flush_buffered();
        }
        $reporter->fatal($e->getMessage());
        return (1);
    }

    return ($reporter->exit_code());
}

exit((int) facheiro_cli_main($argv));
