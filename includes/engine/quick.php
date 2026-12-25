<?php
namespace Facheiro\Engine;

////////////////
// Quick checks: cheap, high-signal places attackers hide. PHP inside
// uploads, auto_prepend_file/auto_append_file directives, the mu-plugins
// inventory, and hidden dotfile PHP.
//
// Units: the files directly in the WordPress root, then each top-level
// directory (the content folder split into its own subdirectories, since
// uploads alone can be the bulk of a site), then any content or plugin
// folder that lives outside the root. A symbolic link to a folder is a
// unit too when the walk may go there (TreeWalk): a linked uploads folder
// holds the same dropped webshells as a real one.
//////////////

class QuickScanner extends Scanner
{
    public function name()
    {
        return ('quickscan');
    }

    public function init_state()
    {
        return array(
            'counts' => array('UPLOADS_PHP' => 0, 'PHP_PREPEND' => 0, 'MU_PLUGIN' => 0, 'HIDDEN_PHP' => 0),
            'coverage' => array('selected' => 0, 'checked' => 0, 'unreadable' => 0, 'config_truncated' => 0, 'walk_gaps' => 0),
        );
    }

    public function plan(array &$state)
    {
        $root = require_wordpress_root($this->ctx->root());
        $layout = Layout::of($this->ctx);
        $state['coverage']['layout_gaps'] = $this->layout_gaps();
        Layout::report_notes($this->ctx, true);
        $units = array(array('files' => $root));
        foreach ($this->subdirs($root, $state) as $dir) {
            if ($layout->is_content_dir($dir)) {
                $this->content_units($dir, $units, $state);
                continue;
            }
            $units[] = array('dir' => $dir);
        }
        // A content or plugin folder outside the root (split-core layouts)
        // is never reached from the root walk.
        foreach ($layout->outside_root as $dir) {
            if ($layout->is_content_dir($dir)) {
                $this->content_units($dir, $units, $state);
            } else {
                $units[] = array('dir' => $dir);
            }
        }
        return ($units);
    }

    private function content_units($dir, array &$units, array &$state)
    {
        $units[] = array('files' => $dir);
        foreach ($this->subdirs($dir, $state) as $sub) {
            $units[] = array('dir' => $sub);
        }
    }

    // The folders every unit together already covers: a link into one of
    // them is not walked a second time.
    private function covered()
    {
        return (array_merge(array($this->ctx->root()), Layout::of($this->ctx)->outside_root));
    }

    private function subdirs($dir, array &$state)
    {
        $dirs = array();
        $entries = @scandir($dir);
        if (false === $entries) {
            $state['coverage']['walk_gaps']++;
            $this->report('ERROR', 'FILE_UNREADABLE', $dir, 'cannot list the folder: the files inside were NOT checked by the quick scan');
            return ($dirs);
        }
        $dir_real = TreeWalk::real($dir);
        foreach ($entries as $entry) {
            if ('.' === $entry || '..' === $entry) {
                continue;
            }
            $path = $dir . '/' . $entry;
            if (!is_dir($path)) {
                continue;
            }
            if (is_link($path) && (null === $dir_real || null === TreeWalk::enterable($path, $dir_real, $this->covered()))) {
                continue;
            }
            $dirs[] = $path;
        }
        return ($dirs);
    }

    public function run(array $unit, array &$state)
    {
        $layout = Layout::of($this->ctx);
        if (isset($unit['files'])) {
            // Only the files directly inside this directory. A folder that
            // cannot be listed was reported when the units were planned.
            $entries = @scandir($unit['files']);
            if (false === $entries && isset($state['coverage'])) {
                $state['coverage']['walk_gaps']++;
            }
            foreach ((array) $entries as $entry) {
                $path = $unit['files'] . '/' . $entry;
                if ('.' === $entry || '..' === $entry || !is_file($path)) {
                    continue;
                }
                $this->scan_file($layout, $path, $entry, $state);
            }
            return (null);
        }

        $walk = new TreeWalk($unit['dir'], true, $this->covered());
        foreach ($walk as $file) {
            if (!$file->isFile()) {
                continue;
            }
            $this->scan_file($layout, $file->getPathname(), $file->getFilename(), $state);
        }
        $this->report_walk($walk, 'NOT checked by the quick scan');
        if (isset($state['coverage'])) {
            $state['coverage']['walk_gaps'] += count($walk->unreadable) + count($walk->refused);
        }
        return (null);
    }

    public function finish(array &$state)
    {
        $counts = $state['counts'];
        $this->summary('quickscan', $counts,
            'Quick scan complete: ' . $counts['UPLOADS_PHP'] . ' php-in-uploads, ' . $counts['PHP_PREPEND']
            . ' prepend/append directives, ' . $counts['MU_PLUGIN'] . ' mu-plugins, ' . $counts['HIDDEN_PHP'] . " hidden php files\n");
        if ($this->coverage_enabled()) {
            $c = isset($state['coverage']) ? $state['coverage'] : null;
            $this->coverage('files', $c ? $c['selected'] : 0, $c ? $c['checked'] : 0, $c ? array(
                'unreadable' => $c['unreadable'], 'config_truncated' => $c['config_truncated'],
                'walk_gaps' => $c['walk_gaps'], 'layout_gaps' => $c['layout_gaps'],
            ) : array('not_recorded' => 1));
        }
    }

    private function scan_file(Layout $layout, $path, $basename, array &$state)
    {
        $outcome = $this->check_file($layout, $path, $basename, $state['counts']);
        if (isset($state['coverage'])) {
            $state['coverage']['selected']++;
            $state['coverage'][null === $outcome ? 'checked' : $outcome]++;
        }
    }

    private function check_file(Layout $layout, $path, $basename, array &$counts)
    {
        // Uploads hold media, never code: PHP there is the classic dropped
        // webshell (plugins do scatter "Silence is golden" index.php files).
        if ($layout->in_content_subdir($path, 'uploads') && is_php_file($basename) && 'index.php' !== $basename) {
            $this->report('HIGH', 'UPLOADS_PHP', $path, 'executable PHP inside wp-content/uploads - usually a webshell dropped through an upload form');
            $counts['UPLOADS_PHP']++;
            return;
        }

        if (in_array($basename, array('.user.ini', 'php.ini', '.htaccess'), true)) {
            return ($this->check_prepend_directives($layout, $path, $counts));
        }

        // mu-plugins load on every request with no activation step: a
        // favorite persistence spot. Inventory, not accusation.
        if ($layout->in_content_subdir($path, 'mu-plugins') && is_php_file($basename)) {
            $this->report('INFO', 'MU_PLUGIN', $path, 'must-use plugin: loads on every request with no activation step - confirm it is intentional');
            $counts['MU_PLUGIN']++;
            return;
        }

        if ('.' === $basename[0] && is_php_file($basename)) {
            $this->report('MEDIUM', 'HIDDEN_PHP', $path, 'hidden PHP file (dotfile) - rarely legitimate');
            $counts['HIDDEN_PHP']++;
        }
    }

    private function check_prepend_directives(Layout $layout, $config_path, array &$counts)
    {
        ///////////////
        // auto_prepend_file / auto_append_file make PHP execute a file on EVERY
        // request - the mechanism behind both Wordfence's WAF and a whole class
        // of persistent backdoors.
        //////////////
        $limit = 65536;
        $content = @file_get_contents($config_path, false, null, 0, $limit + 1);
        if (false === $content) {
            return ('unreadable');
        }
        $outcome = strlen($content) > $limit ? 'config_truncated' : null;
        $content = substr($content, 0, $limit);
        // Leading [^;#] skips ini/htaccess comment lines.
        if (!preg_match_all('/^[^;#\r\n]*auto_(?:prepend|append)_file[^\r\n]*/mi', $content, $matches)) {
            return ($outcome);
        }

        foreach ($matches[0] as $directive_line) {
            $directive_line = trim($directive_line);
            $target = '';
            if (preg_match('/auto_(?:prepend|append)_file(?:\s*=|\s)\s*["\']?([^"\'\s]+)/i', $directive_line, $target_match)) {
                $target = $target_match[1];
            }
            if ('' === $target || 'none' === strtolower($target)) {
                continue;
            }

            if ('wordfence-waf.php' === basename($target) && $layout->has_plugin('wordfence')) {
                $this->report('INFO', 'PHP_PREPEND', $config_path, 'Wordfence WAF bootstrap prepend: ' . $directive_line . ' - verify the target only loads wordfence/waf/bootstrap.php');
            } else {
                $this->report('MEDIUM', 'PHP_PREPEND', $config_path, $target . ' is executed on EVERY php request via: ' . $directive_line . ' - verify this file');
            }
            $counts['PHP_PREPEND']++;
        }
        return ($outcome);
    }
}
