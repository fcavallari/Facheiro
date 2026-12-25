<?php
namespace Facheiro\Engine;

////////////////
// Timestamp anomaly heuristics (report-only)
//
// Timestamps are leads, not proof: attackers fake mtimes (touch -t) and
// legitimate migrations rewrite them wholesale. Nothing here ever feeds a
// cleanup action, and every check looks for outliers WITHIN one package
// (core, a plugin, a theme) - never comparisons against a site-wide date,
// which drown in false positives after any migration or update.
//////////////

class TimestampScanner extends Scanner
{
    // mtimes closer together than this belong to one install/update event.
    const CLUSTER_TOLERANCE = 7200;
    // Groups smaller than this carry no statistics and are skipped.
    const MIN_GROUP_FILES = 10;
    // mtime this far before ctime suggests a faked mtime: touch can back-date
    // the content time, but the inode change time cannot be set without root.
    const TIMESTOMP_MIN_GAP = 2592000;

    public function name()
    {
        return ('timestamps');
    }

    public function init_state()
    {
        return array(
            'totals' => array('OUTLIER' => 0, 'TIMESTOMP' => 0),
            'coverage' => array('selected' => 0, 'checked' => 0, 'stat_failed' => 0, 'small_groups' => 0, 'walk_gaps' => 0),
        );
    }

    public function plan(array &$state)
    {
        require_wordpress_root($this->ctx->root());
        $units = array(array('core' => 1));
        $layout = Layout::of($this->ctx);
        $state['coverage']['layout_gaps'] = $this->layout_gaps();
        Layout::report_notes($this->ctx, false);
        $package_roots = array();
        foreach ($layout->plugin_dirs as $dir) {
            $package_roots[] = array($dir, 'plugin');
        }
        foreach ($layout->content_dirs as $dir) {
            $package_roots[] = array($dir . '/themes', 'theme');
        }
        foreach ($package_roots as $package_root) {
            $dirs = @glob($package_root[0] . '/*', GLOB_ONLYDIR | GLOB_ERR);
            if (false === $dirs) {
                $state['coverage']['walk_gaps']++;
                // Retain any directories the legacy listing can discover.
                $dirs = @glob($package_root[0] . '/*', GLOB_ONLYDIR);
            }
            foreach ((array) $dirs as $package_dir) {
                $units[] = array('package' => $package_dir, 'label' => $package_root[1] . ' ' . basename($package_dir));
            }
        }
        return ($units);
    }

    public function run(array $unit, array &$state)
    {
        $root = $this->ctx->root();
        $unreadable = array();
        if (isset($unit['core'])) {
            ///////////////
            // Core is one group: wp-admin, wp-includes, and root-level PHP files.
            // wp-config.php is excluded - editing it legitimately is routine and it
            // would flag on almost every site.
            //////////////
            $paths = array();
            foreach (array('wp-admin', 'wp-includes') as $core_dir) {
                if (is_dir($root . '/' . $core_dir)) {
                    $paths = array_merge($paths, list_files_absolute($root . '/' . $core_dir, $unreadable));
                }
            }
            $this->report_unreadable($unreadable);
            foreach ((array) @glob($root . '/*.php') as $root_file) {
                if ('wp-config.php' !== basename($root_file) && is_file($root_file)) {
                    $paths[] = $root_file;
                }
            }
            $observed = $this->analyze_group('core', $paths, $state['totals']);
        } else {
            $paths = list_files_absolute($unit['package'], $unreadable);
            $observed = $this->analyze_group($unit['label'], $paths, $state['totals']);
            $this->report_unreadable($unreadable);
        }
        if (isset($state['coverage'])) {
            $state['coverage']['selected'] += count($paths);
            $state['coverage']['stat_failed'] += count($paths) - $observed;
            $state['coverage']['walk_gaps'] += count($unreadable);
            if ($observed < self::MIN_GROUP_FILES) {
                $state['coverage']['small_groups']++;
            } else {
                $state['coverage']['checked'] += $observed;
            }
        }
        return (null);
    }

    private function report_unreadable(array $folders)
    {
        foreach ($folders as $folder) {
            $this->report('ERROR', 'FILE_UNREADABLE', $folder, 'cannot list the folder: the files inside were NOT checked for timestamp anomalies');
        }
    }

    public function finish(array &$state)
    {
        $totals = $state['totals'];
        $this->summary('timestamps', $totals,
            'Timestamp scan complete: ' . $totals['OUTLIER'] . ' outliers, ' . $totals['TIMESTOMP']
            . " possible timestomps. Timestamps are leads, not proof - a clean result does not clear a file.\n");
        if ($this->coverage_enabled()) {
            $c = isset($state['coverage']) ? $state['coverage'] : null;
            $this->coverage('files', $c ? $c['selected'] : 0, $c ? $c['checked'] : 0, $c ? array(
                'stat_failed' => $c['stat_failed'], 'small_groups' => $c['small_groups'],
                'walk_gaps' => $c['walk_gaps'], 'layout_gaps' => $c['layout_gaps'],
            ) : array('not_recorded' => 1));
        }
    }

    public static function outlier_limit($group_size)
    {
        // An install or update touches most of a package at once. A handful of
        // files changing on their own is the anomaly worth reporting.
        return (int) max(2, ceil($group_size * 0.05));
    }

    private function analyze_group($group_label, $file_paths, array &$totals)
    {
        $entries = array();
        foreach ($file_paths as $path) {
            $stat = @stat($path);
            if (false === $stat) {
                continue;
            }
            $entries[] = array('path' => $path, 'mtime' => $stat['mtime'], 'ctime' => $stat['ctime']);
        }
        if (count($entries) < self::MIN_GROUP_FILES) {
            return (count($entries));
        }

        ///////////////
        // Cluster the group's mtimes: sorted times closer than the tolerance
        // merge into one cluster. The dominant (largest) cluster is the last
        // legitimate install/update event for most of the package.
        //////////////
        usort($entries, function ($a, $b) {
            return $a['mtime'] - $b['mtime'];
        });

        $clusters = array();
        $current = array($entries[0]);
        $entry_count = count($entries);
        for ($i = 1; $i < $entry_count; $i++) {
            if (($entries[$i]['mtime'] - $entries[$i - 1]['mtime']) <= self::CLUSTER_TOLERANCE) {
                $current[] = $entries[$i];
            } else {
                $clusters[] = $current;
                $current = array($entries[$i]);
            }
        }
        $clusters[] = $current;

        $dominant_index = 0;
        foreach ($clusters as $i => $cluster) {
            if (count($cluster) > count($clusters[$dominant_index])) {
                $dominant_index = $i;
            }
        }
        $dominant = $clusters[$dominant_index];
        $dominant_time = $dominant[count($dominant) - 1]['mtime'];
        $outlier_limit = self::outlier_limit($entry_count);

        ///////////////
        // Files modified AFTER the dominant cluster, in numbers too small to be
        // an update, are the classic post-install edit (backdoored functions.php,
        // dropped loader). Older stragglers are not flagged here: preserved
        // mtimes from uploads/migrations are routine, and faked-old mtimes are
        // the timestomp check's job.
        //////////////
        foreach ($clusters as $i => $cluster) {
            if ($i <= $dominant_index || count($cluster) > $outlier_limit) {
                continue;
            }
            foreach ($cluster as $entry) {
                $severity = is_php_file($entry['path']) ? 'MEDIUM' : 'LOW';
                $this->report($severity, 'TIMESTAMP_OUTLIER', $entry['path'],
                    $group_label . ': modified ' . local_time('Y-m-d H:i', $entry['mtime'])
                    . ' but ' . count($dominant) . ' of ' . $entry_count . ' files cluster around ' . local_time('Y-m-d H:i', $dominant_time));
                $totals['OUTLIER']++;
            }
        }

        ///////////////
        // Timestomp: mtime far behind ctime. Migrations and rsync/cp -p make
        // that true for a whole tree at once, so it only means something when
        // few files in the group show it. PHP files only - a back-dated image
        // is not a lead worth the noise.
        //////////////
        $diverged = array();
        foreach ($entries as $entry) {
            if (($entry['ctime'] - $entry['mtime']) > self::TIMESTOMP_MIN_GAP) {
                $diverged[] = $entry;
            }
        }
        if (count($diverged) > 0 && count($diverged) <= $outlier_limit) {
            foreach ($diverged as $entry) {
                if (!is_php_file($entry['path'])) {
                    continue;
                }
                $this->report('MEDIUM', 'TIMESTAMP_TIMESTOMP', $entry['path'],
                    $group_label . ': content claims to be from ' . local_time('Y-m-d H:i', $entry['mtime'])
                    . ' but the inode changed ' . local_time('Y-m-d H:i', $entry['ctime']) . ' - the mtime may have been faked (touch -t)');
                $totals['TIMESTOMP']++;
            }
        }
        return ($entry_count);
    }
}
