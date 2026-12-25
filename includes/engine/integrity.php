<?php
namespace Facheiro\Engine;

////////////////
// Integrity checking against wordpress.org reference packages.
//
// Core and plugins are verified against the official checksum APIs;
// themes have no checksum API, so their manifest is built by hashing the
// official theme zip. With checksumdir= everything is read from
// pre-downloaded files instead of the network. restore=1 rewrites
// MODIFIED/MISSING files from the official zip, byte-verified against the
// manifest before any write; EXTRA files are never touched.
//
// Units: core, one per plugin directory, one per theme directory, then the
// single-file plugins; totals accumulate in $state.
//////////////

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- an exception message is data, not output: the entry layer that catches it (CLI, WP-CLI, admin page, recovery page) escapes it for the place it shows it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- the engine also runs without WordPress (standalone CLI, recovery mode), where WP_Filesystem does not exist; it streams files and handles every failure itself.

class IntegrityScanner extends Scanner
{
    public function name()
    {
        return ('integrity');
    }

    public function init_state()
    {
        $state = array('totals' => array('MODIFIED' => 0, 'MISSING' => 0, 'EXTRA' => 0, 'NO_REFERENCE' => 0, 'UNREADABLE' => 0));
        if ($this->coverage_enabled()) {
            $state['coverage'] = array('selected' => 0, 'checked' => 0, 'reasons' => array(), 'metrics' => self::comparison_metrics());
        }
        return ($state);
    }

    public function plan(array &$state)
    {
        $root = require_wordpress_root($this->ctx->root());

        if ($this->ctx->has('quarantinedir')) {
            $quarantine_real = @realpath($this->ctx->get('quarantinedir'));
            $root_real = @realpath($root);
            if (false !== $quarantine_real && false !== $root_real && 0 === strpos($quarantine_real . '/', $root_real . '/')) {
                $this->progress("Warning: quarantinedir is inside the scanned tree - move it outside the webroot so quarantined files cannot be served.\n");
            }
        }

        $layout = Layout::of($this->ctx);
        Layout::report_notes($this->ctx, false);
        $units = array(array('core' => 1));
        $own = $this->ctx->has('noselfcheck') ? array() : SelfCheckScanner::copies($this->ctx);
        foreach ($layout->plugin_dirs as $plugins) {
            foreach ($this->package_directories($plugins, $state) as $plugin_dir) {
                // Facheiro's own copy is the self-check's job.
                $real = @realpath($plugin_dir);
                if (false !== $real && in_array(rtrim(str_replace('\\', '/', $real), '/'), $own, true)) {
                    continue;
                }
                $units[] = array('plugin' => $plugin_dir);
            }
        }
        $theme_dirs = array();
        foreach ($layout->content_dirs as $content) {
            $theme_dirs = array_merge($theme_dirs, $this->package_directories($content . '/themes', $state));
        }
        if (count($theme_dirs) > 0 && !class_exists('ZipArchive')) {
            $units[] = array('themes_unavailable' => count($theme_dirs));
        } else {
            foreach ($theme_dirs as $theme_dir) {
                $units[] = array('theme' => $theme_dir);
            }
        }
        $units[] = array('loose' => 1);
        return ($units);
    }

    private function package_directories($root, array &$state)
    {
        if (isset($state['coverage']) && is_dir($root)) {
            $directories = @glob($root . '/*', GLOB_ONLYDIR | GLOB_ERR);
            if (false !== $directories) {
                return ($directories);
            }
            $reasons = &$state['coverage']['reasons'];
            $reasons['walk_gaps'] = (isset($reasons['walk_gaps']) ? $reasons['walk_gaps'] : 0) + 1;
        }
        return ((array) @glob($root . '/*', GLOB_ONLYDIR));
    }

    public function run(array $unit, array &$state)
    {
        $root = $this->ctx->root();
        $totals = &$state['totals'];
        $metrics = isset($state['coverage']) ? self::comparison_metrics() : null;
        $unreadable_before = $totals['UNREADABLE'];
        $selected = 1;
        $reasons = array();
        if (isset($unit['core'])) {
            $reason = $this->check_core($root, $totals, $metrics);
        } elseif (isset($unit['plugin'])) {
            $reason = $this->check_plugin($unit['plugin'], $totals, $metrics);
        } elseif (isset($unit['themes_unavailable'])) {
            $content = Layout::of($this->ctx)->content_dir();
            $this->report('ERROR', 'INTEGRITY_NO_REFERENCE', (null === $content ? $root . '/wp-content' : $content) . '/themes', 'themes: PHP zip extension not available, themes were NOT verified');
            $totals['NO_REFERENCE']++;
            $reason = 'zip_unavailable';
            $selected = $unit['themes_unavailable'];
        } elseif (isset($unit['theme'])) {
            $reason = $this->check_theme($unit['theme'], $totals, $metrics);
        } elseif (isset($unit['loose'])) {
            $reason = 'no_package_reference';
            $selected = 0;
            // Single-file plugins (e.g. hello.php) sit directly in the plugins dir
            // and carry no per-directory manifest.
            foreach (Layout::of($this->ctx)->plugin_dirs as $plugins) {
                foreach ((array) @glob($plugins . '/*.php') as $loose_plugin) {
                    if ('index.php' === basename($loose_plugin)) {
                        continue;
                    }
                    $this->report('INFO', 'INTEGRITY_NO_REFERENCE', $loose_plugin, 'single-file plugin: no checksum manifest to verify against');
                    $totals['NO_REFERENCE']++;
                    $selected++;
                }
            }
        } else {
            return (null);
        }
        if (null !== $metrics && $selected > 0) {
            if (null !== $reason) {
                $reasons[$reason] = $selected;
            }
            $this->record_package_coverage($state['coverage'], $metrics, $reasons, $totals['UNREADABLE'] - $unreadable_before, $selected);
        }
        return (null);
    }

    public function finish(array &$state)
    {
        $totals = $state['totals'];
        $this->summary('integrity', $totals,
            'Integrity scan complete: ' . $totals['MODIFIED'] . ' modified, ' . $totals['MISSING'] . ' missing, '
            . $totals['EXTRA'] . ' extra, ' . $totals['UNREADABLE'] . ' unreadable, '
            . $totals['NO_REFERENCE'] . " without reference checksums\n");
        $this->finish_package_coverage($state, 'packages', true);
    }

    protected static function comparison_metrics()
    {
        return array('manifest_entries' => 0, 'hashes_compared' => 0, 'missing_files' => 0, 'invalid_reference_entries' => 0);
    }

    protected function record_package_coverage(array &$coverage, array $metrics, array $reasons, $unreadable, $selected = 1)
    {
        if ($unreadable > 0) {
            $reasons['unreadable'] = $unreadable;
        }
        if ($metrics['invalid_reference_entries'] > 0) {
            $reasons['reference_entry_invalid'] = $metrics['invalid_reference_entries'];
        }
        if (empty($reasons) && 0 === $metrics['manifest_entries']) {
            $reasons['reference_error'] = $selected;
        }
        $coverage['selected'] += $selected;
        if (empty($reasons)) {
            $coverage['checked'] += $selected;
        }
        foreach ($metrics as $name => $count) {
            $coverage['metrics'][$name] += $count;
        }
        foreach ($reasons as $name => $count) {
            $coverage['reasons'][$name] = (isset($coverage['reasons'][$name]) ? $coverage['reasons'][$name] : 0) + $count;
        }
    }

    protected function finish_package_coverage(array $state, $unit, $wordpress_scope)
    {
        if (!$this->coverage_enabled()) {
            return;
        }
        if (!isset($state['coverage'])) {
            $this->coverage($unit, 0, 0, array('coverage_state_unavailable' => 1));
            return;
        }
        $coverage = $state['coverage'];
        if ($wordpress_scope && ($gaps = $this->layout_gaps()) > 0) {
            $coverage['reasons']['layout'] = $gaps;
        }
        $this->coverage($unit, $coverage['selected'], $coverage['checked'], $coverage['reasons'], $coverage['metrics']);
    }

    protected function reference_gap($status)
    {
        if ('notfound' === $status) {
            return ($this->ctx->has('checksumdir') ? 'offline_reference_missing' : 'remote_reference_missing');
        }
        return ('reference_error');
    }

    private function check_core($root, array &$totals, &$metrics)
    {
        ///////////////
        // Core: checksums come per version+locale. Bundled themes/plugins under
        // wp-content are legitimately deleted all the time, so core manifest
        // entries there are skipped (plugins are verified separately).
        // Extra-file detection covers wp-admin and wp-includes entirely, plus
        // root-level PHP files (a classic dropper spot) except wp-config.php.
        //////////////
        $version_file = $root . '/wp-includes/version.php';
        // A real version.php is under 2 KB; never slurp an unbounded file.
        $version_php = (string) @file_get_contents($version_file, false, null, 0, 65536);
        $wp_version = null;
        if (preg_match('/\$wp_version\s*=\s*\'([^\']+)\'/', $version_php, $matches)) {
            $wp_version = $matches[1];
        }
        if (null === $wp_version || !self::is_safe_version($wp_version)) {
            $this->report('ERROR', 'INTEGRITY_NO_REFERENCE', $version_file, 'could not read the core version');
            $totals['NO_REFERENCE']++;
            return ('package_version_unknown');
        }

        $locale = self::core_locale($this->ctx, $version_php);
        list($status, $data) = $this->fetch_reference_checksums(
            'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode($wp_version) . '&locale=' . rawurlencode($locale),
            'core-' . $wp_version . '.json'
        );
        if ('ok' !== $status || empty($data['checksums']) || !is_array($data['checksums'])) {
            ///////////////
            // A manifest that is simply not in checksumdir= is the operator's
            // choice of what to verify: INFO. Everything else means core was
            // meant to be verified and was not (no network, a broken answer,
            // or wordpress.org knowing no such version and locale, which is
            // also what an edited version.php produces): ERROR, so it shows
            // in the exit code.
            //////////////
            $why = ('ok' === $status) ? 'wordpress.org has no checksums for this version and locale' : $status;
            $this->report('notfound' === $status ? 'INFO' : 'ERROR', 'INTEGRITY_NO_REFERENCE', $root,
                'core ' . $wp_version . ' (' . $locale . '): no reference checksums available (' . $why . ')'
                . ('notfound' === $status ? '' : ' - core files were NOT verified'));
            $totals['NO_REFERENCE']++;
            return ($this->reference_gap($status));
        }

        $this->progress('Checking core ' . $wp_version . ('en_US' === $locale ? '' : ' ' . $locale) . ' (' . count($data['checksums']) . " files)\n");
        $manifest = array();
        foreach ($data['checksums'] as $relative_path => $expected) {
            if (0 === strpos($relative_path, 'wp-content/')) {
                continue;
            }
            $manifest[$relative_path] = $expected;
        }

        $present = array();
        foreach (array('wp-admin', 'wp-includes') as $core_dir) {
            if (is_dir($root . '/' . $core_dir)) {
                $present = array_merge($present, $this->package_files($root . '/' . $core_dir, $root, 'core ' . $wp_version, $totals));
            }
        }
        foreach ((array) @glob($root . '/*.php') as $root_file) {
            if ('wp-config.php' !== basename($root_file)) {
                $present[] = basename($root_file);
            }
        }
        $restorable = $this->verify_against_manifest($root, $manifest, 'core ' . $wp_version, $present, $totals, 'md5', 'LOW', $metrics);
        if ($this->ctx->has('restore') && count($restorable) > 0) {
            if ('en_US' !== $locale) {
                $this->progress("Restore of non-en_US core packages is not supported yet; skipping core restore.\n");
            } else {
                $this->restore_package_files($root,
                    'https://wordpress.org/wordpress-' . rawurlencode($wp_version) . '.zip',
                    'core-' . $wp_version . '.zip',
                    'wordpress/', $restorable, 'core ' . $wp_version);
            }
        }
    }

    private function check_plugin($plugin_dir, array &$totals, &$metrics)
    {
        ///////////////
        // Plugins: one manifest per slug+version. A 404 means the plugin or the
        // version is not in the wordpress.org archive (custom/premium plugin):
        // reported as NO_REFERENCE so "clean" never silently means "unchecked".
        //////////////
        $slug = basename($plugin_dir);
        $version = self::read_plugin_version($plugin_dir);
        if (null === $version) {
            $this->report('INFO', 'INTEGRITY_NO_REFERENCE', $plugin_dir, 'plugin ' . $slug . ': could not determine the installed version');
            $totals['NO_REFERENCE']++;
            return ('package_version_unknown');
        }

        list($status, $data) = $this->fetch_reference_checksums(
            'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode($slug) . '/' . rawurlencode($version) . '.json',
            'plugin-' . $slug . '-' . $version . '.json'
        );
        if ('notfound' === $status) {
            $this->report('INFO', 'INTEGRITY_NO_REFERENCE', $plugin_dir, 'plugin ' . $slug . ' ' . $version . ': not in the wordpress.org checksum archive (custom/premium plugin, or version not archived)');
            $totals['NO_REFERENCE']++;
            return ($this->reference_gap($status));
        }
        if ('ok' !== $status || empty($data['files']) || !is_array($data['files'])) {
            // Not "no such plugin" (that was the branch above): the lookup
            // itself failed, so the plugin was not verified.
            $this->report('ERROR', 'INTEGRITY_NO_REFERENCE', $plugin_dir, 'plugin ' . $slug . ' ' . $version . ': could not fetch reference checksums - its files were NOT verified');
            $totals['NO_REFERENCE']++;
            return ($this->reference_gap($status));
        }

        $this->progress('Checking plugin ' . $slug . ' ' . $version . ' (' . count($data['files']) . " files)\n");
        $manifest = array();
        foreach ($data['files'] as $relative_path => $sums) {
            $manifest[$relative_path] = isset($sums['md5']) ? $sums['md5'] : null;
        }
        $restorable = $this->verify_against_manifest($plugin_dir, $manifest, 'plugin ' . $slug . ' ' . $version,
            $this->package_files($plugin_dir, $plugin_dir, 'plugin ' . $slug . ' ' . $version, $totals), $totals, 'md5', 'LOW', $metrics);
        if ($this->ctx->has('restore') && count($restorable) > 0) {
            $this->restore_package_files($plugin_dir,
                'https://downloads.wordpress.org/plugin/' . rawurlencode($slug) . '.' . rawurlencode($version) . '.zip',
                'plugin-' . $slug . '-' . $version . '.zip',
                $slug . '/', $restorable, 'plugin ' . $slug . ' ' . $version);
        }
    }

    private function check_theme($theme_dir, array &$totals, &$metrics)
    {
        ///////////////
        // Themes: wordpress.org publishes no theme checksums, so the reference
        // manifest is built by hashing the official package zip's contents.
        // Custom, premium, and child themes 404 there: NO_REFERENCE.
        //////////////
        $slug = basename($theme_dir);
        $version = self::read_theme_version($theme_dir);
        if (null === $version) {
            $this->report('INFO', 'INTEGRITY_NO_REFERENCE', $theme_dir, 'theme ' . $slug . ': could not determine the installed version');
            $totals['NO_REFERENCE']++;
            return ('package_version_unknown');
        }

        list($zip_path, $is_temp, $status) = $this->acquire_package_zip(
            'https://downloads.wordpress.org/theme/' . rawurlencode($slug) . '.' . rawurlencode($version) . '.zip',
            'theme-' . $slug . '-' . $version . '.zip'
        );
        if ('notfound' === $status) {
            $this->report('INFO', 'INTEGRITY_NO_REFERENCE', $theme_dir, 'theme ' . $slug . ' ' . $version . ': not in the wordpress.org theme directory (custom/premium/child theme, or version not archived)');
            $totals['NO_REFERENCE']++;
            return ($this->reference_gap($status));
        }
        if ('ok' !== $status) {
            $this->report('ERROR', 'INTEGRITY_NO_REFERENCE', $theme_dir, 'theme ' . $slug . ' ' . $version . ': could not fetch the official theme package - its files were NOT verified');
            $totals['NO_REFERENCE']++;
            return ($this->reference_gap($status));
        }

        $unreadable_entries = 0;
        $manifest = self::manifest_from_zip($zip_path, $slug . '/', $unreadable_entries);
        if (null === $manifest || 0 === count($manifest)) {
            $this->report('ERROR', 'INTEGRITY_NO_REFERENCE', $theme_dir, 'theme ' . $slug . ' ' . $version . ': could not read the official theme package - its files were NOT verified');
            $totals['NO_REFERENCE']++;
        } else {
            $this->progress('Checking theme ' . $slug . ' ' . $version . ' (' . count($manifest) . " files)\n");
            $restorable = $this->verify_against_manifest($theme_dir, $manifest, 'theme ' . $slug . ' ' . $version,
                $this->package_files($theme_dir, $theme_dir, 'theme ' . $slug . ' ' . $version, $totals), $totals, 'md5', 'LOW', $metrics);
            if ($this->ctx->has('restore') && count($restorable) > 0) {
                $this->restore_items_from_zip($zip_path, $slug . '/', $theme_dir, $restorable, 'theme ' . $slug . ' ' . $version);
            }
        }
        if ($is_temp) {
            @unlink($zip_path);
        }
        if (null !== $metrics) {
            $metrics['manifest_entries'] += $unreadable_entries;
            $metrics['invalid_reference_entries'] += $unreadable_entries;
        }
        return (empty($manifest) ? 'reference_error' : null);
    }

    ///////////////
    // The locale of the core package: the locale= option, else what the
    // install says about itself. A localized package sets $wp_local_package
    // in wp-includes/version.php and ships translated copies of a few core
    // files, which only match that locale's checksums; an en_US core with a
    // language pack does not set it, and the en_US checksums are right. The
    // value comes from a file on the scanned host, so it is only used when
    // it has the shape of a locale.
    //////////////
    public static function core_locale(Context $ctx, $version_php)
    {
        if ($ctx->has('locale')) {
            return ((string) $ctx->get('locale'));
        }
        if (preg_match('/\$wp_local_package\s*=\s*[\'"]([^\'"]+)[\'"]/', $version_php, $matches) === 1
            && preg_match('/^[a-z]{2,3}(?:_[A-Z]{2})?(?:_[a-z0-9]{1,12})?$/', $matches[1]) === 1) {
            return ($matches[1]);
        }
        return ('en_US');
    }

    // The files in a package folder. A folder that cannot be listed leaves
    // its files unverified, and says so.
    protected function package_files($dir, $base, $label, array &$totals)
    {
        $unreadable = array();
        $files = list_files_recursive($dir, $base, $unreadable);
        foreach ($unreadable as $folder) {
            $this->report('ERROR', 'INTEGRITY_UNREADABLE', $folder, $label . ': cannot list the folder, so the files inside were NOT verified');
            $totals['UNREADABLE']++;
        }
        return ($files);
    }

    protected function fetch_reference_checksums($url, $offline_name)
    {
        ///////////////
        // checksumdir=/path switches to pre-downloaded manifests for hosts with
        // no outbound network: {checksumdir}/{offline_name} holds the same JSON
        // the wordpress.org API would have returned.
        //////////////
        if ($this->ctx->has('checksumdir')) {
            $offline_path = rtrim($this->ctx->get('checksumdir'), '/') . '/' . $offline_name;
            if (!is_file($offline_path)) {
                return array('notfound', null);
            }
            $body = @file_get_contents($offline_path);
            if (false === $body) {
                return array('error', null);
            }
        } else {
            if (null === $this->ctx->http) {
                return array('error', null);
            }
            list($status, $body) = $this->ctx->http->get($url);
            if (404 === $status) {
                return array('notfound', null);
            }
            if (200 !== $status || '' === $body) {
                return array('error', null);
            }
        }

        $decoded = json_decode($body, true);
        if (!is_array($decoded)) {
            return array('error', null);
        }
        return array('ok', $decoded);
    }

    private function acquire_package_zip($zip_url, $offline_zip_name)
    {
        ///////////////
        // Returns array($zip_path_or_null, $is_temp, $status) with $status one
        // of 'ok', 'notfound', 'error'. With checksumdir= the zip is read from
        // there instead of the network, mirroring the manifest naming.
        //////////////
        if ($this->ctx->has('checksumdir')) {
            $zip_path = rtrim($this->ctx->get('checksumdir'), '/') . '/' . $offline_zip_name;
            if (is_file($zip_path)) {
                return array($zip_path, false, 'ok');
            }
            return array(null, false, 'notfound');
        }
        if (null === $this->ctx->http) {
            return array(null, false, 'error');
        }

        $zip_path = @tempnam($this->ctx->work_dir, 'facheiro-zip');
        if (false === $zip_path) {
            return array(null, false, 'error');
        }
        $status = $this->ctx->http->download($zip_url, $zip_path);
        if (200 !== $status) {
            @unlink($zip_path);
            return array(null, false, (404 === $status) ? 'notfound' : 'error');
        }
        return array($zip_path, true, 'ok');
    }

    public static function manifest_from_zip($zip_path, $zip_prefix, &$unreadable_entries = 0)
    {
        if (!class_exists('ZipArchive')) {
            return (null);
        }
        $zip = new \ZipArchive();
        if (true !== $zip->open($zip_path)) {
            return (null);
        }

        $manifest = array();
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $entry_name = $zip->getNameIndex($i);
            if (0 !== strpos($entry_name, $zip_prefix) || '/' === substr($entry_name, -1)) {
                continue;
            }
            $content = $zip->getFromIndex($i);
            if (false === $content) {
                $unreadable_entries++;
                continue;
            }
            $manifest[substr($entry_name, strlen($zip_prefix))] = md5($content);
        }
        $zip->close();
        return ($manifest);
    }

    public static function md5_in_list($actual_md5, $expected)
    {
        // The plugin checksum API returns a string, or an array of valid
        // checksums when a release was ever repackaged.
        foreach ((array) $expected as $candidate) {
            if (null !== $candidate && hash_equals(strtolower((string) $candidate), $actual_md5)) {
                return (true);
            }
        }
        return (false);
    }

    protected function verify_against_manifest($base_dir, $manifest, $label, $present_files, array &$totals, $algo = 'md5', $missing_severity = 'LOW', &$metrics = null, $local_reference = null)
    {
        ///////////////
        // $manifest maps package-relative paths to expected hash(es) ($algo:
        // md5 for the wordpress.org APIs, sha256 for Facheiro's own list). Report
        // mismatches (MODIFIED), files gone from disk (MISSING), and files on
        // disk that the official package does not contain (EXTRA). Extra or
        // modified PHP is the classic dropped/backdoored webshell: HIGH.
        //////////////
        $known_benign_list = Signatures::known_benign();
        $restorable = array();
        foreach ($manifest as $relative_path => $expected) {
            ///////////////
            // A reference manifest (or the theme zip it was built from) is
            // trusted content, but a path in it still has to stay inside the
            // package: nothing outside $base_dir is ever read, reported or
            // restored because of an entry here.
            //////////////
            $safe_path = self::is_safe_relative_path($relative_path);
            // The self-check may compare its own manifest with a local hash,
            // which does not give that file independent coverage.
            $track_coverage = null !== $metrics && $relative_path !== $local_reference;
            if ($track_coverage) {
                $metrics['manifest_entries']++;
                $valid_reference = $safe_path && self::has_valid_digest($expected, $algo === 'sha256' ? 64 : 32);
                if (!$valid_reference) {
                    $metrics['invalid_reference_entries']++;
                }
            }
            if (!$safe_path) {
                $this->report('ERROR', 'INTEGRITY_NO_REFERENCE', $base_dir, $label . ': reference manifest entry "' . $relative_path . '" is not a plain relative path, ignored');
                $totals['NO_REFERENCE']++;
                continue;
            }
            $full_path = $base_dir . '/' . $relative_path;
            if (!is_file($full_path)) {
                $this->report($missing_severity, 'INTEGRITY_MISSING', $full_path, $label . ': file from the official package is missing');
                $totals['MISSING']++;
                if ($track_coverage && $valid_reference) {
                    $metrics['missing_files']++;
                }
                $restorable[] = array('rel' => $relative_path, 'expected' => $expected);
                continue;
            }

            // A file we cannot read is UNVERIFIED, not modified: saying
            // "checksum does not match" would be false, and restoring would
            // overwrite content the tool never saw.
            $actual_md5 = @hash_file($algo, $full_path);
            if (false === $actual_md5) {
                $this->report('ERROR', 'INTEGRITY_UNREADABLE', $full_path, $label . ': cannot read the file to verify its checksum');
                $totals['UNREADABLE']++;
                continue;
            }
            if ($track_coverage && $valid_reference) {
                $metrics['hashes_compared']++;
            }

            if (null === $expected || !self::md5_in_list($actual_md5, $expected)) {
                $severity = is_php_file($relative_path) ? 'HIGH' : 'MEDIUM';
                $this->report($severity, 'INTEGRITY_MODIFIED', $full_path, $label . ': checksum does not match the official package');
                $totals['MODIFIED']++;
                $restorable[] = array('rel' => $relative_path, 'expected' => $expected);
            }
        }

        foreach ($present_files as $relative_path) {
            if (!isset($manifest[$relative_path])) {
                $basename = basename($relative_path);
                $known_benign = isset($known_benign_list[$basename]);
                // wordfence-waf.php is only expected where Wordfence is installed;
                // anywhere else the name is camouflage.
                if ($known_benign && 'wordfence-waf.php' === $basename && !Layout::of($this->ctx)->has_plugin('wordfence')) {
                    $known_benign = false;
                }

                if ($known_benign) {
                    $this->report('INFO', 'INTEGRITY_EXTRA', $base_dir . '/' . $relative_path, $label . ': ' . $known_benign_list[$basename]);
                } else {
                    $detail = $label . ': file is not part of the official package';
                    // Hex-named PHP at the docroot is used both by dropped
                    // webshells and by migration/backup tooling: say so.
                    if (preg_match('/^[0-9a-f]{32,64}\.php$/i', $basename)) {
                        $detail .= ' (hex-named PHP is dropped by webshells AND by migration/backup tools such as BlogVault/MalCare or Duplicator - inspect the contents)';
                    }
                    $severity = is_php_file($relative_path) ? 'HIGH' : 'LOW';
                    $this->report($severity, 'INTEGRITY_EXTRA', $base_dir . '/' . $relative_path, $detail);
                }
                $totals['EXTRA']++;
            }
        }

        // MODIFIED and MISSING files can be restored from the official package
        // zip; EXTRA files are never touched - deleting unknown files is the
        // operator's call, not this tool's.
        return ($restorable);
    }

    private static function has_valid_digest($expected, $length)
    {
        foreach ((array) $expected as $digest) {
            if (is_string($digest) && strlen($digest) === $length && preg_match('/^[a-f0-9]+$/iD', $digest)) {
                return (true);
            }
        }
        return (false);
    }

    private function quarantine_original($target, $relative_path, $label)
    {
        ///////////////
        // Overwriting a backdoored file destroys the evidence an IR needs.
        // With quarantinedir= set, the original is copied there first, with a
        // .quarantine suffix so nothing serves or executes it.
        //////////////
        $quarantine_base = rtrim($this->ctx->get('quarantinedir'), '/');
        $quarantine_root = $quarantine_base . '/' . str_replace(' ', '-', $label);
        $dest = $quarantine_root . '/' . $relative_path . '.quarantine';
        $dest_dir = dirname($dest);
        if (!is_dir($dest_dir) && !@mkdir($dest_dir, 0700, true)) {
            return (false);
        }
        // The label and the path are checked before this point, but the
        // quarantine folder itself may hold a planted symlink: the copy only
        // goes where quarantinedir really is.
        if (!self::is_inside($dest_dir, $quarantine_base)) {
            return (false);
        }
        return (@copy($target, $dest));
    }

    private function restore_package_files($base_dir, $zip_url, $offline_zip_name, $zip_prefix, $items, $label)
    {
        if (!class_exists('ZipArchive')) {
            $this->report('ERROR', 'RESTORE_FAILED', $base_dir, $label . ': PHP zip extension not available, cannot restore');
            return;
        }

        list($zip_path, $is_temp, $status) = $this->acquire_package_zip($zip_url, $offline_zip_name);
        if ('ok' !== $status) {
            $this->report('ERROR', 'RESTORE_FAILED', $base_dir, $label . ': could not obtain the official package (' . $status . ')');
            return;
        }

        $this->restore_items_from_zip($zip_path, $zip_prefix, $base_dir, $items, $label);

        if ($is_temp) {
            @unlink($zip_path);
        }
    }

    private function restore_items_from_zip($zip_path, $zip_prefix, $base_dir, $items, $label)
    {
        $zip = new \ZipArchive();
        if (true !== $zip->open($zip_path)) {
            $this->report('ERROR', 'RESTORE_FAILED', $base_dir, $label . ': could not open the package zip');
            return;
        }

        foreach ($items as $item) {
            if (!self::is_safe_relative_path($item['rel'])) {
                $this->report('ERROR', 'RESTORE_FAILED', $base_dir, $label . ': "' . $item['rel'] . '" is not a plain relative path, refusing to restore');
                continue;
            }
            $target = $base_dir . '/' . $item['rel'];

            $content = $zip->getFromName($zip_prefix . $item['rel']);
            if (false === $content) {
                $this->report('ERROR', 'RESTORE_FAILED', $target, $label . ': file not found inside the package zip');
                continue;
            }

            ///////////////
            // Only byte-verified content is ever written: the packaged file must
            // match the reference manifest, so a tampered zip (or a manifest/zip
            // version mix-up) can never plant content.
            //////////////
            if (!self::md5_in_list(md5($content), $item['expected'])) {
                $this->report('ERROR', 'RESTORE_FAILED', $target, $label . ': packaged file does not match the reference checksum, refusing to restore');
                continue;
            }

            ///////////////
            // The write must land inside the package directory. A symlink
            // planted by the web user (the file itself, or a package
            // subfolder pointing elsewhere) would otherwise make a restore
            // run as a more privileged operator write outside the tree. The
            // link check is read-only, so the dry run reports it too; the
            // folder check comes after the folder exists, below.
            //////////////
            if (@is_link($target)) {
                $this->report('ERROR', 'RESTORE_FAILED', $target, $label . ': the file is a symbolic link, refusing to restore over it (remove the link first)');
                continue;
            }

            if ($this->ctx->has('dryrun')) {
                $this->report('INFO', 'INTEGRITY_RESTORABLE', $target, $label . ' (dry run: not restored)');
                continue;
            }

            if ($this->ctx->has('quarantinedir') && is_file($target) && !$this->quarantine_original($target, $item['rel'], $label)) {
                $this->report('ERROR', 'RESTORE_FAILED', $target, $label . ': could not quarantine the original, refusing to overwrite it');
                continue;
            }

            $target_dir = dirname($target);
            if (!is_dir($target_dir) && !@mkdir($target_dir, 0755, true)) {
                $this->report('ERROR', 'RESTORE_FAILED', $target, $label . ': could not create the target directory');
                continue;
            }
            if (!self::is_inside($target_dir, $base_dir)) {
                $this->report('ERROR', 'RESTORE_FAILED', $target, $label . ': the target folder resolves outside the package directory (symlink?), refusing to restore');
                continue;
            }
            if (!write_cleaned_file($target, $content)) {
                $this->report('ERROR', 'RESTORE_FAILED', $target, $label . ': could not write the restored file');
                continue;
            }
            $this->report('INFO', 'INTEGRITY_RESTORED', $target, $label . ': pristine copy restored from the official package');
        }

        $zip->close();
    }

    ///////////////
    // Versions read from headers on a compromised host go into URLs, file
    // names under checksumdir= and the quarantine folder name: only plain
    // version strings are accepted, anything else is "no reference".
    //////////////
    public static function is_safe_version($version)
    {
        return (is_string($version) && preg_match('/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/', $version) === 1);
    }

    ///////////////
    // A package-relative path as the manifests and zips carry them: no
    // absolute path, no "." or ".." segment, no backslash, no NUL byte.
    //////////////
    public static function is_safe_relative_path($path)
    {
        if (!is_string($path) || '' === $path || strlen($path) > 4096) {
            return (false);
        }
        if (false !== strpos($path, "\0") || false !== strpos($path, '\\') || '/' === $path[0]) {
            return (false);
        }
        foreach (explode('/', $path) as $segment) {
            if ('' === $segment || '.' === $segment || '..' === $segment) {
                return (false);
            }
        }
        return (true);
    }

    ///////////////
    // Whether $dir, once symlinks are resolved, is $base or lies under it.
    //////////////
    public static function is_inside($dir, $base)
    {
        $real_dir = @realpath($dir);
        $real_base = @realpath($base);
        if (false === $real_dir || false === $real_base) {
            return (false);
        }
        $real_dir = rtrim(str_replace('\\', '/', $real_dir), '/');
        $real_base = rtrim(str_replace('\\', '/', $real_base), '/');
        return ($real_dir === $real_base || 0 === strpos($real_dir, $real_base . '/'));
    }

    public static function read_theme_version($theme_dir)
    {
        $header = @file_get_contents($theme_dir . '/style.css', false, null, 0, 8192);
        if (false === $header || false === stripos($header, 'Theme Name:')) {
            return (null);
        }
        if (preg_match('/^[ \t\/*#@]*Version:\s*(\S+)/mi', $header, $matches)) {
            $version = trim($matches[1]);
            return (self::is_safe_version($version) ? $version : null);
        }
        return (null);
    }

    public static function read_plugin_version($plugin_dir)
    {
        // The main plugin file is whichever top-level PHP file carries the
        // "Plugin Name:" header; its "Version:" header is the installed version.
        foreach ((array) @glob($plugin_dir . '/*.php') as $candidate) {
            $header = @file_get_contents($candidate, false, null, 0, 8192);
            if (false === $header || false === stripos($header, 'Plugin Name:')) {
                continue;
            }
            if (preg_match('/^[ \t\/*#@]*Version:\s*(\S+)/mi', $header, $matches)) {
                $version = trim($matches[1]);
                return (self::is_safe_version($version) ? $version : null);
            }
        }
        return (null);
    }
}
