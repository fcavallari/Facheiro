<?php
// Helpers for the disposable panel integration site only.
if (!defined('ABSPATH') || !defined('DB_NAME') || 'fixture_panel' !== DB_NAME) {
    return;
}

add_filter('pre_http_request', function ($pre, $args, $url) {
    if (0 === strpos($url, 'https://api.wordpress.org/core/checksums/1.0/')) {
        $body = file_get_contents(dirname(ABSPATH) . '/panel-core-checksums.json');
        return array('headers' => array(), 'body' => $body, 'response' => array('code' => 200));
    }
    if (0 === strpos($url, 'https://downloads.wordpress.org/')) {
        return array('headers' => array(), 'body' => '', 'response' => array('code' => 404));
    }
    return new WP_Error('facheiro_panel_fixture_offline', 'The integration site uses offline references.');
}, 10, 3);

function facheiro_panel_fixture_mode()
{
    if (!wp_doing_ajax() || !isset($_POST['action']) || 'facheiro_step' !== $_POST['action']) {
        return '';
    }
    return isset($_SERVER['HTTP_X_FACHEIRO_PANEL_MODE']) ? $_SERVER['HTTP_X_FACHEIRO_PANEL_MODE'] : '';
}

add_filter('facheiro_step_budget_seconds', function ($budget) {
    $mode = facheiro_panel_fixture_mode();
    if ('continuous' === $mode) {
        return 60;
    }
    return 'resumed' === $mode ? 0.25 : $budget;
});

// The job persists the attempt before the scanner runs. Let its budget
// expire at that boundary, so the first options row and log block each
// save a real continuation even on a fast test host.
add_action('update_option_facheiro_job', function ($old, $job) {
    if ('resumed' !== facheiro_panel_fixture_mode() || empty($job['queue']) || empty($job['attempt'])
        || (isset($old['attempt']) && $old['attempt'] === $job['attempt'])) {
        return;
    }
    $stage = $job['stages'][$job['stage_index']];
    $unit = $job['queue'][0];
    if (('database' === $stage && 'options' === $unit['table'] && 0 === $unit['after'])
        || ('logs' === $stage && 0 === $unit['offset'])) {
        usleep(300000);
    }
}, 10, 2);

add_action('wp_ajax_facheiro_panel_fixture_snapshot', function () {
    check_ajax_referer(Facheiro_Admin::NONCE_SCAN, 'nonce');
    if (!Facheiro_Plugin::can_manage()) {
        wp_send_json_error(null, 403);
    }
    $job = Facheiro_Job::current();
    if (!is_array($job)) {
        wp_send_json_error(null, 404);
    }
    $stage = isset($job['stages'][$job['stage_index']]) ? $job['stages'][$job['stage_index']] : '';
    $unit = isset($job['queue'][0]) ? $job['queue'][0] : array();
    wp_send_json_success(array(
        'id' => $job['id'],
        'status' => $job['status'],
        'summaries' => $job['summaries'],
        'counts' => $job['counts'],
        'database_cursor' => 'database' === $stage && isset($unit['table']) && 'options' === $unit['table'] ? $unit['after'] : 0,
        'log_cursor' => 'logs' === $stage && isset($unit['offset']) ? $unit['offset'] : 0,
    ));
});
