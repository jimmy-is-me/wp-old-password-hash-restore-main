<?php
/**
 * Plugin Name: Old Password Hash Restore Panel
 * Description: Export old user password hashes and restore them into an existing target site by matching email/login. Only updates user_pass for existing users. No user creation, deletion, or other data changes.
 * Version: 1.0.0
 * Author: Perplexity
 */

if (!defined('ABSPATH')) {
    exit;
}

class OPHR_Panel {
    const CAP = 'manage_options';
    const NONCE_ACTION = 'ophr_action';
    const MENU_SLUG = 'ophr-panel';
    const OPTION_LAST_REPORT = 'ophr_last_report';
    const TRANSIENT_EXPORT = 'ophr_export_blob_';

    public function __construct() {
        add_action('admin_menu', [$this, 'admin_menu']);
        add_action('admin_post_ophr_export_json', [$this, 'handle_export_json']);
        add_action('admin_post_ophr_import_run', [$this, 'handle_import_run']);
    }

    public function admin_menu() {
    add_menu_page(
        'Password Restore Panel',
        'Password Restore Panel',
        self::CAP,
        self::MENU_SLUG,
        [$this, 'render_page'],
        'dashicons-shield',
        58
    );
}

    private function current_user_can_run() {
        return is_user_logged_in() && current_user_can(self::CAP);
    }

    private function get_users_payload() {
        global $wpdb;
        $rows = $wpdb->get_results(
            "SELECT ID, user_login, user_email, user_pass FROM {$wpdb->users} WHERE user_pass IS NOT NULL AND user_pass <> '' ORDER BY ID ASC",
            ARRAY_A
        );
        if (!is_array($rows)) {
            $rows = [];
        }
        return [
            'generated_at' => current_time('mysql'),
            'site_url' => home_url(),
            'site_name' => get_bloginfo('name'),
            'wp_prefix' => $wpdb->prefix,
            'total_users' => count($rows),
            'users' => array_values(array_map(function($r){
                return [
                    'ID' => (int) $r['ID'],
                    'user_login' => (string) $r['user_login'],
                    'user_email' => (string) $r['user_email'],
                    'user_pass' => (string) $r['user_pass'],
                ];
            }, $rows)),
        ];
    }

    public function handle_export_json() {
        if (!$this->current_user_can_run()) {
            wp_die('Permission denied.');
        }
        check_admin_referer(self::NONCE_ACTION);

        $payload = $this->get_users_payload();
        $json = wp_json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
        if (!$json) {
            wp_die('Export failed: could not encode JSON.');
        }

        nocache_headers();
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="old-password-export-' . gmdate('Ymd-His') . '.json"');
        header('Content-Length: ' . strlen($json));
        echo $json;
        exit;
    }

    private function parse_uploaded_json() {
        if (empty($_FILES['ophr_json']['tmp_name'])) {
            return new WP_Error('missing_file', '請先上傳 JSON 檔案。');
        }
        $raw = file_get_contents($_FILES['ophr_json']['tmp_name']);
        if ($raw === false || $raw === '') {
            return new WP_Error('read_failed', '無法讀取上傳檔案。');
        }
        $data = json_decode($raw, true);
        if (!is_array($data)) {
            return new WP_Error('invalid_json', '上傳檔案不是有效的 JSON。');
        }
        if (!isset($data['users']) || !is_array($data['users'])) {
            return new WP_Error('invalid_schema', 'JSON 缺少 users 陣列。');
        }
        return $data;
    }

    private function normalize_email($email) {
        return sanitize_email(strtolower(trim((string) $email)));
    }

    private function normalize_login($login) {
        return strtolower(trim((string) $login));
    }

    private function build_indexes($users) {
        $by_email = [];
        $by_login = [];
        foreach ($users as $u) {
            if (!is_array($u)) {
                continue;
            }
            $email = $this->normalize_email(isset($u['user_email']) ? $u['user_email'] : '');
            $login = $this->normalize_login(isset($u['user_login']) ? $u['user_login'] : '');
            if ($email !== '' && !isset($by_email[$email])) {
                $by_email[$email] = $u;
            }
            if ($login !== '' && !isset($by_login[$login])) {
                $by_login[$login] = $u;
            }
        }
        return [$by_email, $by_login];
    }

    private function analyze_import($source_users, $do_update = false, $limit = 5000) {
        global $wpdb;

        $target_rows = $wpdb->get_results(
            "SELECT ID, user_login, user_email, user_pass FROM {$wpdb->users} ORDER BY ID ASC LIMIT " . intval($limit),
            ARRAY_A
        );
        if (!is_array($target_rows)) {
            $target_rows = [];
        }

        list($source_by_email, $source_by_login) = $this->build_indexes($source_users);

        $report = [
            'mode' => $do_update ? 'restore' : 'dry-run',
            'ran_at' => current_time('mysql'),
            'site_url' => home_url(),
            'source_total' => count($source_users),
            'target_scanned' => count($target_rows),
            'matched_email' => 0,
            'matched_login' => 0,
            'already_same' => 0,
            'updated' => 0,
            'skipped_no_match' => 0,
            'failed' => 0,
            'rows' => [],
        ];

        foreach ($target_rows as $target) {
            $target_email = $this->normalize_email($target['user_email']);
            $target_login = $this->normalize_login($target['user_login']);
            $source = null;
            $match_type = '';

            if ($target_email !== '' && isset($source_by_email[$target_email])) {
                $source = $source_by_email[$target_email];
                $match_type = 'email';
                $report['matched_email']++;
            } elseif ($target_login !== '' && isset($source_by_login[$target_login])) {
                $source = $source_by_login[$target_login];
                $match_type = 'login';
                $report['matched_login']++;
            }

            if (!$source) {
                $report['skipped_no_match']++;
                $report['rows'][] = [
                    'target_id' => (int) $target['ID'],
                    'target_login' => (string) $target['user_login'],
                    'target_email' => (string) $target['user_email'],
                    'source_id' => null,
                    'match_type' => '-',
                    'status' => 'SKIPPED_NO_MATCH',
                ];
                continue;
            }

            $same = hash_equals((string) $target['user_pass'], (string) $source['user_pass']);
            if ($same) {
                $report['already_same']++;
                $report['rows'][] = [
                    'target_id' => (int) $target['ID'],
                    'target_login' => (string) $target['user_login'],
                    'target_email' => (string) $target['user_email'],
                    'source_id' => isset($source['ID']) ? (int) $source['ID'] : null,
                    'match_type' => $match_type,
                    'status' => 'ALREADY_SAME',
                ];
                continue;
            }

            if ($do_update) {
                $result = $wpdb->update(
                    $wpdb->users,
                    ['user_pass' => (string) $source['user_pass']],
                    ['ID' => (int) $target['ID']],
                    ['%s'],
                    ['%d']
                );
                if ($result === false) {
                    $report['failed']++;
                    $status = 'FAILED';
                } else {
                    $report['updated']++;
                    $status = 'UPDATED';
                    clean_user_cache((int) $target['ID']);
                }
            } else {
                $status = 'WILL_UPDATE';
            }

            $report['rows'][] = [
                'target_id' => (int) $target['ID'],
                'target_login' => (string) $target['user_login'],
                'target_email' => (string) $target['user_email'],
                'source_id' => isset($source['ID']) ? (int) $source['ID'] : null,
                'match_type' => $match_type,
                'status' => $status,
            ];
        }

        update_option(self::OPTION_LAST_REPORT, $report, false);
        return $report;
    }

    public function handle_import_run() {
        if (!$this->current_user_can_run()) {
            wp_die('Permission denied.');
        }
        check_admin_referer(self::NONCE_ACTION);

        $parsed = $this->parse_uploaded_json();
        if (is_wp_error($parsed)) {
            wp_safe_redirect(add_query_arg([
                'page' => self::MENU_SLUG,
                'ophr_notice' => rawurlencode($parsed->get_error_message()),
                'ophr_type' => 'error'
            ], admin_url('tools.php')));
            exit;
        }

        $mode = isset($_POST['ophr_mode']) ? sanitize_text_field(wp_unslash($_POST['ophr_mode'])) : 'dry-run';
        $confirm = isset($_POST['ophr_confirm']) ? sanitize_text_field(wp_unslash($_POST['ophr_confirm'])) : '';
        $do_update = ($mode === 'restore' && $confirm === 'RESTORE');

        $report = $this->analyze_import($parsed['users'], $do_update, 1000000);
        $msg = $do_update ? '密碼還原已執行。' : 'Dry run 已完成，尚未修改資料。';

        wp_safe_redirect(add_query_arg([
            'page' => self::MENU_SLUG,
            'ophr_notice' => rawurlencode($msg),
            'ophr_type' => 'success'
        ], admin_url('tools.php')));
        exit;
    }

    private function render_notice() {
        if (empty($_GET['ophr_notice'])) {
            return;
        }
        $class = (isset($_GET['ophr_type']) && $_GET['ophr_type'] === 'error') ? 'notice notice-error' : 'notice notice-success';
        echo '<div class="' . esc_attr($class) . '"><p>' . esc_html(wp_unslash($_GET['ophr_notice'])) . '</p></div>';
    }

    private function render_report_table($report) {
        if (empty($report['rows']) || !is_array($report['rows'])) {
            echo '<p>目前沒有報表資料。</p>';
            return;
        }

        echo '<h2>執行明細</h2>';
        echo '<div style="max-height:480px;overflow:auto;border:1px solid #ccd0d4;background:#fff;">';
        echo '<table class="widefat striped">';
        echo '<thead><tr>';
        echo '<th>Target ID</th><th>Login</th><th>Email</th><th>Source ID</th><th>Match</th><th>Status</th>';
        echo '</tr></thead><tbody>';
        foreach ($report['rows'] as $row) {
            echo '<tr>';
            echo '<td>' . esc_html($row['target_id']) . '</td>';
            echo '<td>' . esc_html($row['target_login']) . '</td>';
            echo '<td>' . esc_html($row['target_email']) . '</td>';
            echo '<td>' . esc_html(is_null($row['source_id']) ? '-' : $row['source_id']) . '</td>';
            echo '<td>' . esc_html($row['match_type']) . '</td>';
            echo '<td><code>' . esc_html($row['status']) . '</code></td>';
            echo '</tr>';
        }
        echo '</tbody></table>';
        echo '</div>';
    }

    public function render_page() {
        if (!$this->current_user_can_run()) {
            wp_die('Permission denied.');
        }
        $report = get_option(self::OPTION_LAST_REPORT, []);
        ?>
        <div class="wrap">
            <h1>Password Restore Panel</h1>
            <p>這是一個單一外掛：可安裝在舊網站做匯出，也可安裝在新網站做匯入。它只會處理 <code>wp_users.user_pass</code>，不建立會員、不刪會員、不修改訂單或其他資料。</p>
            <?php $this->render_notice(); ?>

            <div style="display:grid;grid-template-columns:1fr 1fr;gap:20px;align-items:start;">
                <div style="background:#fff;border:1px solid #ccd0d4;padding:20px;">
                    <h2>Step 1：舊網站匯出 JSON</h2>
                    <p>請在<strong>舊網站</strong>安裝此外掛，然後按下方按鈕下載 JSON。下載的是純 JSON，不是 HTML 頁面。</p>
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                        <?php wp_nonce_field(self::NONCE_ACTION); ?>
                        <input type="hidden" name="action" value="ophr_export_json" />
                        <p><button type="submit" class="button button-primary button-large">下載舊網站密碼 JSON</button></p>
                    </form>
                    <ul style="list-style:disc;padding-left:20px;">
                        <li>會匯出：ID、user_login、user_email、user_pass。</li>
                        <li>不會匯出：訂單、商品、文章、usermeta 以外資料。</li>
                        <li>檔案格式：JSON。</li>
                    </ul>
                </div>

                <div style="background:#fff;border:1px solid #ccd0d4;padding:20px;">
                    <h2>Step 2：新網站匯入並比對</h2>
                    <p>請在<strong>新網站</strong>安裝此外掛，上傳舊網站下載的 JSON。系統會優先用 <code>user_email</code> 比對，找不到時再用 <code>user_login</code>。</p>
                    <form method="post" enctype="multipart/form-data" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                        <?php wp_nonce_field(self::NONCE_ACTION); ?>
                        <input type="hidden" name="action" value="ophr_import_run" />
                        <table class="form-table" role="presentation">
                            <tr>
                                <th scope="row"><label for="ophr_json">舊網站 JSON</label></th>
                                <td><input type="file" id="ophr_json" name="ophr_json" accept="application/json,.json" required /></td>
                            </tr>
                            <tr>
                                <th scope="row">執行模式</th>
                                <td>
                                    <label><input type="radio" name="ophr_mode" value="dry-run" checked> Dry Run（只比對，不修改）</label><br>
                                    <label><input type="radio" name="ophr_mode" value="restore"> Restore（真的寫回密碼 hash）</label>
                                </td>
                            </tr>
                            <tr>
                                <th scope="row"><label for="ophr_confirm">安全確認</label></th>
                                <td>
                                    <input type="text" id="ophr_confirm" name="ophr_confirm" class="regular-text" placeholder="只有正式還原時輸入 RESTORE" />
                                    <p class="description">若選 Restore，請輸入 <code>RESTORE</code> 才會真的更新。</p>
                                </td>
                            </tr>
                        </table>
                        <p>
                            <button type="submit" class="button button-secondary">執行 Dry Run / Restore</button>
                        </p>
                    </form>
                    <ul style="list-style:disc;padding-left:20px;">
                        <li>只更新新網站已存在帳號的 <code>user_pass</code>。</li>
                        <li>新網站多出來的新會員，若在 JSON 找不到對應，會直接跳過。</li>
                        <li>舊網站有、新網站沒有的帳號，不會建立。</li>
                    </ul>
                </div>
            </div>

            <div style="margin-top:24px;background:#fff;border:1px solid #ccd0d4;padding:20px;">
                <h2>最後一次執行摘要</h2>
                <?php if (!empty($report)) : ?>
                    <table class="widefat striped" style="max-width:900px;">
                        <tbody>
                            <tr><th>模式</th><td><?php echo esc_html($report['mode']); ?></td></tr>
                            <tr><th>執行時間</th><td><?php echo esc_html($report['ran_at']); ?></td></tr>
                            <tr><th>來源使用者總數</th><td><?php echo esc_html($report['source_total']); ?></td></tr>
                            <tr><th>新網站掃描使用者數</th><td><?php echo esc_html($report['target_scanned']); ?></td></tr>
                            <tr><th>Email 匹配</th><td><?php echo esc_html($report['matched_email']); ?></td></tr>
                            <tr><th>Login 匹配</th><td><?php echo esc_html($report['matched_login']); ?></td></tr>
                            <tr><th>已相同</th><td><?php echo esc_html($report['already_same']); ?></td></tr>
                            <tr><th>已更新</th><td><?php echo esc_html($report['updated']); ?></td></tr>
                            <tr><th>無對應而跳過</th><td><?php echo esc_html($report['skipped_no_match']); ?></td></tr>
                            <tr><th>失敗</th><td><?php echo esc_html($report['failed']); ?></td></tr>
                        </tbody>
                    </table>
                    <?php $this->render_report_table($report); ?>
                <?php else : ?>
                    <p>尚未執行任何匯入或比對。</p>
                <?php endif; ?>
            </div>
        </div>
        <?php
    }
}

new OPHR_Panel();
