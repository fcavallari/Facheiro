<?php
namespace Facheiro\Engine;

////////////////
// Self-check: verifies Facheiro's own files, which every other scanner
// skips (the signature strings in the source would match themselves).
//
// Reference, best first: the wordpress.org plugin checksums for this
// version (or plugin-facheiro-{version}.json in checksumdir=), else the
// checksums.json shipped with the plugin. The shipped list is only as
// trustworthy as the copy it came with: it catches mass injectors and
// dropped files, not an attacker who rewrites the list too, and the
// finding text says so.
//
// After the files, the stage runs the entry layer's preflight checks
// ($ctx->preflight), so checks that must run once per scan (the plugin's
// sealed settings) share this single-unit stage.
//
// Units: one per Facheiro copy (the running one, plus the copy installed
// in the scanned site when the standalone CLI runs from another folder),
// then one for the preflight checks.
//////////////

class SelfCheckScanner extends IntegrityScanner
{
    const SLUG = 'facheiro';
    const MANIFEST = 'checksums.json';

    // Top-level names that a release never contains (.distignore). A git
    // checkout has them: their tracked files are listed under "dev" in
    // checksums.json and verified when present; nothing is skipped.
    private static $dev_only = array(
        '.git', '.github', '.gitignore', '.gitattributes', '.distignore', '.wordpress-org', '.claude',
        'CLAUDE.md', 'TESTPLAN.md', 'composer.json', 'composer.lock', 'phpcs.xml.dist',
        'tests', 'vendor', 'node_modules', 'build', 'site', 'dist',
    );

    // Folders whose content no checksum list can cover: git's own data and
    // installed development dependencies. They are never silently skipped:
    // PHP inside .git is reported as an extra file, and a dependency folder
    // is reported as unverified.
    private static $unlisted = array('.git', 'vendor', 'node_modules');

    public function name()
    {
        return ('self');
    }

    public function init_state()
    {
        $state = parent::init_state();
        $state['reference'] = array();
        if (isset($state['coverage'])) {
            $state['coverage']['metrics'] += array('remote_references' => 0, 'offline_references' => 0, 'bundled_references' => 0);
        }
        return ($state);
    }

    // The Facheiro copies to verify: the running one, and the one
    // installed in the scanned WordPress root if it is a different folder.
    public static function copies(Context $ctx)
    {
        $copies = array();
        if (null !== $ctx->plugin_dir && '' !== $ctx->plugin_dir && is_file($ctx->plugin_dir . '/facheiro.php')) {
            $copies[] = $ctx->plugin_dir;
        }
        // The copy installed in the scanned site, wherever its plugin folder is.
        $plugin_dirs = is_wordpress_root($ctx->root()) ? Layout::of($ctx)->plugin_dirs : array($ctx->root() . '/wp-content/plugins');
        foreach ($plugin_dirs as $plugins) {
            $installed = @realpath($plugins . '/' . self::SLUG);
            if (false !== $installed && is_file($installed . '/facheiro.php')) {
                $installed = rtrim(str_replace('\\', '/', $installed), '/');
                if (!in_array($installed, $copies, true)) {
                    $copies[] = $installed;
                }
            }
        }
        return ($copies);
    }

    public function plan(array &$state)
    {
        $units = array();
        foreach (self::copies($this->ctx) as $dir) {
            $units[] = array('copy' => $dir);
        }
        $units[] = array('preflight' => 1);
        return ($units);
    }

    public function run(array $unit, array &$state)
    {
        if (isset($unit['copy'])) {
            $metrics = isset($state['coverage']) ? self::comparison_metrics() : null;
            $reasons = array();
            $unreadable_before = $state['totals']['UNREADABLE'];
            $reference = $this->check_copy($unit['copy'], $state['totals'], $metrics, $reasons);
            $state['reference'][$unit['copy']] = $reference;
            if (null !== $metrics) {
                if ('wordpress.org' === $reference) {
                    $source = $this->ctx->has('checksumdir') ? 'offline_references' : 'remote_references';
                    $state['coverage']['metrics'][$source]++;
                } elseif ('bundled' === $reference) {
                    $state['coverage']['metrics']['bundled_references']++;
                }
                $this->record_package_coverage($state['coverage'], $metrics, $reasons, $state['totals']['UNREADABLE'] - $unreadable_before);
            }
        } elseif (isset($unit['preflight'])) {
            foreach ($this->ctx->preflight as $check) {
                call_user_func($check, $this->ctx->reporter);
            }
        }
        return (null);
    }

    public function finish(array &$state)
    {
        $totals = $state['totals'];
        $data = $totals;
        $data['reference'] = $state['reference'];
        $this->summary('self', $data,
            'Self-check complete: ' . $totals['MODIFIED'] . ' modified, ' . $totals['MISSING'] . ' missing, '
            . $totals['EXTRA'] . ' extra, ' . $totals['UNREADABLE'] . " unreadable\n");
        $this->finish_package_coverage($state, 'copies', is_wordpress_root($this->ctx->root()));
    }

    // Returns which reference was used: wordpress.org, bundled, or none.
    private function check_copy($dir, array &$totals, &$metrics, array &$reasons)
    {
        $version = self::read_plugin_version($dir);
        $name = 'Facheiro' . (null === $version ? '' : ' ' . $version);
        $present = array();
        $unlisted = array();
        foreach ($this->package_files($dir, $dir, $name, $totals) as $relative_path) {
            $top = strtok($relative_path, '/');
            if (in_array($top, self::$unlisted, true) && $top !== $relative_path) {
                $unlisted[$top][] = $relative_path;
                continue;
            }
            $present[] = $relative_path;
        }
        $unlisted_before = $totals['NO_REFERENCE'];
        $this->report_unlisted($dir, $name, $unlisted, $totals);
        if ($totals['NO_REFERENCE'] > $unlisted_before) {
            $reasons['unlisted_directories'] = $totals['NO_REFERENCE'] - $unlisted_before;
        }

        // Prefer the independent plugin checksum list when it is usable.
        $status = null;
        $manifest = null;
        if (null !== $version) {
            list($status, $wporg) = $this->fetch_reference_checksums(
                'https://downloads.wordpress.org/plugin-checksums/' . self::SLUG . '/' . rawurlencode($version) . '.json',
                'plugin-' . self::SLUG . '-' . $version . '.json'
            );
            if ('ok' === $status) {
                $candidate = self::plugin_manifest($wporg);
                if ($this->validate_reference($dir, $name . ' (preferred checksum list)', $candidate, 'md5', $totals, $metrics)) {
                    $manifest = $candidate;
                } else {
                    $reasons['reference_invalid'] = 1;
                }
            } elseif ('invalid' === $status) {
                $reason = $this->report_reference_problem($status, $dir, $name, $totals);
                $reasons[$reason] = 1;
            }
        }

        $label = $name . ' (its own checksum list; reinstall from wordpress.org to be sure)';
        $bundled = $this->read_bundled_manifest($dir, $label, $totals, $metrics, $reasons);
        $dev = null === $bundled ? array() : $bundled['dev'];

        if (null !== $manifest) {
            // Release checksums do not cover development files. Accept a
            // development file only if the validated bundled list matches it.
            $present = array_filter($present, function ($relative_path) use ($manifest, $dev, $dir) {
                if (isset($manifest[$relative_path])) {
                    return true;
                }
                if (self::MANIFEST === $relative_path) {
                    return false;
                }
                if (!isset($dev[$relative_path])) {
                    return true;
                }
                $actual = @hash_file('sha256', $dir . '/' . $relative_path);
                return !(false !== $actual && hash_equals(strtolower($dev[$relative_path]), $actual));
            });
            $this->progress('Checking ' . $name . ' against wordpress.org (' . count($manifest) . " files)\n");
            $this->verify_against_manifest($dir, $manifest, $name, $present, $totals, 'md5', 'INFO', $metrics);
            return ('wordpress.org');
        }

        if (null === $bundled) {
            if ('error' === $status) {
                $reason = $this->report_reference_problem($status, $dir, $name, $totals);
                $reasons[$reason] = 1;
            } elseif (!isset($reasons['reference_invalid']) && !isset($reasons['reference_error'])) {
                $this->report('INFO', 'INTEGRITY_NO_REFERENCE', $dir, $name . ': no checksum list to verify its own files against');
                $totals['NO_REFERENCE']++;
                $reference_gap = null === $status ? 'package_version_unknown' : $this->reference_gap($status);
                $reasons[$reference_gap] = 1;
            }
            return ('none');
        }

        $manifest = $bundled['files'];
        foreach ($dev as $relative_path => $sha256) {
            // A missing development file is normal (a release has none).
            if (is_file($dir . '/' . $relative_path)) {
                $manifest[$relative_path] = $sha256;
            }
        }
        if (!isset($manifest[self::MANIFEST])) {
            $present = array_diff($present, array(self::MANIFEST));
        }
        $this->progress('Checking ' . $name . ' against its own checksum list (' . count($manifest) . " files)\n");
        $this->verify_against_manifest($dir, $manifest, $label, $present, $totals, 'sha256', 'INFO', $metrics);
        return ('bundled');
    }

    private function read_bundled_manifest($dir, $label, array &$totals, &$metrics, array &$reasons)
    {
        $path = $dir . '/' . self::MANIFEST;
        $status = self::local_reference_status($path);
        if ('notfound' === $status) {
            return (null);
        }
        if ('invalid' === $status) {
            $this->validate_reference($dir, $label, null, 'sha256', $totals, $metrics);
            $reasons['reference_invalid'] = 1;
            return (null);
        }
        $contents = ('ok' === $status) ? @file_get_contents($path) : false;
        if (false === $contents) {
            $this->report('ERROR', 'INTEGRITY_NO_REFERENCE', $dir, $label . ': could not read the bundled checksum list');
            $totals['NO_REFERENCE']++;
            $reasons['reference_error'] = 1;
            return (null);
        }

        $data = json_decode($contents);
        $manifest = null;
        $files = array();
        $dev = array();
        if ($data instanceof \stdClass && isset($data->files) && $data->files instanceof \stdClass) {
            $files = (array) $data->files;
            $dev_value = property_exists($data, 'dev') ? $data->dev : array();
            $dev = (array) $dev_value;
            if (!empty($files) && ($dev_value instanceof \stdClass || array() === $dev_value)
                && array() === array_intersect_key($files, $dev)) {
                // Validate even development entries absent from this copy,
                // before any of their paths are used or their sums trusted.
                $manifest = $files + $dev;
                foreach ($manifest as &$hash) {
                    if (!is_string($hash)) {
                        $hash = null;
                    }
                }
                unset($hash);
            }
        }
        if (!$this->validate_reference($dir, $label, $manifest, 'sha256', $totals, $metrics)) {
            $reasons['reference_invalid'] = 1;
            return (null);
        }
        return (array('files' => $files, 'dev' => $dev));
    }

    private function report_unlisted($dir, $name, array $unlisted, array &$totals)
    {
        foreach ($unlisted as $top => $files) {
            if ('.git' === $top) {
                // Git never stores PHP files as such: one there is planted.
                foreach ($files as $relative_path) {
                    if (is_php_file($relative_path)) {
                        $this->report('HIGH', 'INTEGRITY_EXTRA', $dir . '/' . $relative_path, $name . ': PHP file inside the .git folder, which never holds one');
                        $totals['EXTRA']++;
                    }
                }
                continue;
            }
            $php = count(array_filter($files, __NAMESPACE__ . '\\is_php_file'));
            $this->report('MEDIUM', 'INTEGRITY_NO_REFERENCE', $dir . '/' . $top, $name . ': ' . $top . '/ holds ' . count($files) . ' files (' . $php
                . ' PHP) that no checksum list covers; a release has no such folder, so remove it from a live site');
            $totals['NO_REFERENCE']++;
        }
    }

    // The manifest format written by build/make-checksums.php, from the
    // given relative paths (git's tracked files): "files" is the release,
    // "dev" the development files a git checkout also has.
    public static function build_manifest($dir, $version, array $relative_paths)
    {
        $dir = rtrim($dir, '/');
        $files = array();
        $dev = array();
        foreach ($relative_paths as $relative_path) {
            $top = strtok($relative_path, '/');
            if (self::MANIFEST === $relative_path || !is_file($dir . '/' . $relative_path)
                || (in_array($top, self::$unlisted, true) && $top !== $relative_path)) {
                continue;
            }
            $hash = hash_file('sha256', $dir . '/' . $relative_path);
            if (in_array($top, self::$dev_only, true)) {
                $dev[$relative_path] = $hash;
            } else {
                $files[$relative_path] = $hash;
            }
        }
        ksort($files, SORT_STRING);
        ksort($dev, SORT_STRING);
        return array('plugin' => self::SLUG, 'version' => (string) $version, 'algorithm' => 'sha256', 'files' => $files, 'dev' => $dev);
    }

    public static function dev_only()
    {
        return (self::$dev_only);
    }
}
