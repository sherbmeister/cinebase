<?php
require_once __DIR__ . '/config.php';

if (session_status() === PHP_SESSION_NONE) {
  session_name(SESSION_COOKIE_NAME);
  ini_set('session.gc_maxlifetime', (string)SESSION_LIFETIME_SECONDS);
  $secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
  session_set_cookie_params([
    'lifetime' => SESSION_LIFETIME_SECONDS,
    'path' => '/',
    'secure' => $secure,
    'httponly' => true,
    'samesite' => 'Lax',
  ]);
  session_start();
  if (session_id() !== '') {
    setcookie(session_name(), session_id(), [
      'expires' => time() + SESSION_LIFETIME_SECONDS,
      'path' => '/',
      'secure' => $secure,
      'httponly' => true,
      'samesite' => 'Lax',
    ]);
  }
}

function db(): PDO {
  static $pdo = null;
  if ($pdo) return $pdo;
  $pdo = new PDO('mysql:host='.DB_HOST.';dbname='.DB_NAME.';charset=utf8mb4', DB_USER, DB_PASS, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
  ]);
  migrate($pdo);
  return $pdo;
}

function migrate(PDO $pdo): void {
  $pdo->exec("CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    email VARCHAR(190) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('user','admin') NOT NULL DEFAULT 'user',
    avatar_url VARCHAR(255) NULL,
    notify_app TINYINT(1) NOT NULL DEFAULT 1,
    notify_email TINYINT(1) NOT NULL DEFAULT 0,
    email_verified_at DATETIME NULL,
    email_verify_token_hash CHAR(64) NULL,
    email_verify_expires_at DATETIME NULL,
    failed_login_count INT NOT NULL DEFAULT 0,
    last_login_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NULL DEFAULT NULL,
    INDEX idx_users_email_token (email_verify_token_hash)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS trusted_2fa_tokens (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    selector VARCHAR(64) NOT NULL UNIQUE,
    validator_hash VARCHAR(64) NOT NULL,
    expires_at DATETIME NOT NULL,
    last_used_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_trusted_2fa_user (user_id, expires_at),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS media_items (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    type ENUM('movie','series') NOT NULL DEFAULT 'movie',
    title VARCHAR(220) NOT NULL,
    original_title VARCHAR(220) NULL,
    overview TEXT NULL,
    poster_url VARCHAR(500) NULL,
    status ENUM('watchlist','watching','watched','collection','paused','dropped') NOT NULL DEFAULT 'watchlist',
    release_date DATE NULL,
    next_episode_date DATE NULL,
    current_season INT NOT NULL DEFAULT 0,
    current_episode INT NOT NULL DEFAULT 0,
    total_seasons INT NULL,
    total_episodes INT NULL,
    rating TINYINT NULL,
    notify_release TINYINT(1) NOT NULL DEFAULT 0,
    notify_episode TINYINT(1) NOT NULL DEFAULT 0,
    source VARCHAR(40) NULL,
    trakt_id VARCHAR(80) NULL,
    tmdb_id VARCHAR(80) NULL,
    imdb_id VARCHAR(80) NULL,
    hobi_id VARCHAR(80) NULL,
    cinetrak_id VARCHAR(80) NULL,
    notes TEXT NULL,
    cast_json JSON NULL,
    imdb_rating VARCHAR(20) NULL,
    rotten_tomatoes_rating VARCHAR(20) NULL,
    metacritic_rating VARCHAR(20) NULL,
    tmdb_rating DECIMAL(4,1) NULL,
    metadata_refreshed_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NULL DEFAULT NULL,
    INDEX idx_media_user_status (user_id, status),
    INDEX idx_media_user_dates (user_id, release_date, next_episode_date),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS source_accounts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    provider ENUM('trakt','hobi','cinetrak') NOT NULL,
    external_username VARCHAR(190) NULL,
    access_token TEXT NULL,
    refresh_token TEXT NULL,
    metadata JSON NULL,
    connected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NULL DEFAULT NULL,
    UNIQUE KEY uniq_source_user_provider (user_id, provider),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS import_runs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    provider VARCHAR(40) NOT NULL,
    status VARCHAR(40) NOT NULL,
    summary TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS notifications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    media_id INT NULL,
    kind ENUM('movie_release','episode_release','system') NOT NULL DEFAULT 'system',
    title VARCHAR(180) NOT NULL,
    body VARCHAR(255) NOT NULL,
    due_at DATETIME NULL,
    sent_email_at DATETIME NULL,
    seen_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_user_media_kind_due (user_id, media_id, kind, due_at),
    INDEX idx_notifications_user_seen (user_id, seen_at, id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (media_id) REFERENCES media_items(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  $pdo->exec("CREATE TABLE IF NOT EXISTS app_settings (
    name VARCHAR(80) PRIMARY KEY,
    value TEXT NULL,
    updated_at TIMESTAMP NULL DEFAULT NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

  ensure_column($pdo, 'media_items', 'cast_json', "`cast_json` JSON NULL");
  ensure_column($pdo, 'media_items', 'imdb_rating', "`imdb_rating` VARCHAR(20) NULL");
  ensure_column($pdo, 'media_items', 'rotten_tomatoes_rating', "`rotten_tomatoes_rating` VARCHAR(20) NULL");
  ensure_column($pdo, 'media_items', 'metacritic_rating', "`metacritic_rating` VARCHAR(20) NULL");
  ensure_column($pdo, 'media_items', 'tmdb_rating', "`tmdb_rating` DECIMAL(4,1) NULL");
  ensure_column($pdo, 'media_items', 'metadata_refreshed_at', "`metadata_refreshed_at` DATETIME NULL");
  ensure_column($pdo, 'users', 'two_factor_secret', "`two_factor_secret` VARCHAR(64) NULL");
  ensure_column($pdo, 'users', 'two_factor_enabled_at', "`two_factor_enabled_at` DATETIME NULL");
}

function ensure_column(PDO $pdo, string $table, string $column, string $definition): void {
  $stmt = $pdo->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?");
  $stmt->execute([$table, $column]);
  if (!$stmt->fetchColumn()) $pdo->exec("ALTER TABLE `$table` ADD COLUMN $definition");
}

function current_user(bool $refresh=false): ?array {
  if ($refresh && !empty($_SESSION['user']['id'])) {
    $stmt = db()->prepare("SELECT * FROM users WHERE id=?");
    $stmt->execute([(int)$_SESSION['user']['id']]);
    $user = $stmt->fetch();
    if ($user) $_SESSION['user'] = $user;
  }
  return $_SESSION['user'] ?? null;
}

function require_login(): array {
  $u = current_user(true);
  if (!$u) { header('Location: ?page=login'); exit; }
  return $u;
}

function require_admin(): array {
  $u = require_login();
  if (($u['role'] ?? 'user') !== 'admin') { http_response_code(403); exit('Forbidden'); }
  return $u;
}

function csrf_token(): string {
  if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));
  return $_SESSION['csrf'];
}

function check_csrf(): void {
  if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) exit('Bad CSRF token');
}

function h($value): string { return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8'); }

function redirect_to(string $page): void { header('Location: ?page=' . rawurlencode($page)); exit; }

function new_challenge(string $key): void {
  $a = random_int(3, 13);
  $b = random_int(2, 9);
  $_SESSION[$key] = ['q' => "$a + $b", 'a' => (string)($a + $b)];
}

function password_issues(string $password): array {
  $issues = [];
  if (strlen($password) < 10) $issues[] = '10+ characters';
  if (!preg_match('/[A-Z]/', $password)) $issues[] = 'uppercase letter';
  if (!preg_match('/[a-z]/', $password)) $issues[] = 'lowercase letter';
  if (!preg_match('/[0-9]/', $password)) $issues[] = 'number';
  if (!preg_match('/[^A-Za-z0-9]/', $password)) $issues[] = 'symbol';
  return $issues;
}

function secure_request(): bool {
  $forwardedProto = strtolower(trim(explode(',', (string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))[0]));
  return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || $forwardedProto === 'https' || str_contains((string)($_SERVER['HTTP_CF_VISITOR'] ?? ''), '"scheme":"https"');
}

function trusted_2fa_cookie_options(int $expires): array {
  return ['expires'=>$expires, 'path'=>'/', 'secure'=>secure_request(), 'httponly'=>true, 'samesite'=>'Lax'];
}

function clear_trusted_2fa_cookie(): void {
  setcookie('cinebase_trusted_2fa', '', trusted_2fa_cookie_options(time() - 3600));
}

function issue_trusted_2fa_token(array $user): void {
  $selector = bin2hex(random_bytes(9));
  $validator = bin2hex(random_bytes(32));
  $expires = time() + 60 * 60 * 24 * 21;
  db()->prepare("INSERT INTO trusted_2fa_tokens (user_id,selector,validator_hash,expires_at) VALUES (?,?,?,?)")
    ->execute([(int)$user['id'], hash('sha256',$selector), hash('sha256',$validator), gmdate('Y-m-d H:i:s',$expires)]);
  db()->prepare("DELETE FROM trusted_2fa_tokens WHERE user_id=? AND id NOT IN (SELECT id FROM (SELECT id FROM trusted_2fa_tokens WHERE user_id=? ORDER BY created_at DESC LIMIT 5) keepers)")
    ->execute([(int)$user['id'], (int)$user['id']]);
  setcookie('cinebase_trusted_2fa', $selector . ':' . $validator, trusted_2fa_cookie_options($expires));
}

function trusted_2fa_valid(array $user): bool {
  $cookie = (string)($_COOKIE['cinebase_trusted_2fa'] ?? '');
  if (!str_contains($cookie, ':')) return false;
  [$selector, $validator] = explode(':', $cookie, 2);
  if (!preg_match('/^[a-f0-9]{18}$/', $selector) || !preg_match('/^[a-f0-9]{64}$/', $validator)) return false;
  db()->prepare("DELETE FROM trusted_2fa_tokens WHERE expires_at<=NOW()")->execute();
  $stmt = db()->prepare("SELECT * FROM trusted_2fa_tokens WHERE selector=? AND expires_at>NOW()");
  $stmt->execute([hash('sha256',$selector)]);
  $token = $stmt->fetch();
  if (!$token || (int)$token['user_id'] !== (int)$user['id'] || !hash_equals((string)$token['validator_hash'], hash('sha256',$validator))) {
    clear_trusted_2fa_cookie();
    return false;
  }
  db()->prepare("UPDATE trusted_2fa_tokens SET last_used_at=NOW() WHERE id=?")->execute([(int)$token['id']]);
  return true;
}

function revoke_trusted_2fa_tokens(int $userId): void {
  db()->prepare("DELETE FROM trusted_2fa_tokens WHERE user_id=?")->execute([$userId]);
  clear_trusted_2fa_cookie();
}

function base32_secret(): string {
  $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  $bytes = random_bytes(20);
  $bits = '';
  foreach (str_split($bytes) as $b) $bits .= str_pad(decbin(ord($b)), 8, '0', STR_PAD_LEFT);
  $secret = '';
  foreach (str_split($bits, 5) as $chunk) $secret .= $alphabet[bindec(str_pad($chunk, 5, '0'))];
  return $secret;
}

function base32_decode_secret(string $secret): string {
  $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  $secret = strtoupper(preg_replace('/[^A-Z2-7]/', '', $secret));
  $bits = '';
  foreach (str_split($secret) as $char) {
    $pos = strpos($alphabet, $char);
    if ($pos === false) continue;
    $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
  }
  $out = '';
  foreach (str_split($bits, 8) as $byte) if (strlen($byte) === 8) $out .= chr(bindec($byte));
  return $out;
}

function totp_code(string $secret, ?int $slice=null): string {
  $slice ??= (int)floor(time() / 30);
  $hash = hash_hmac('sha1', pack('N*', 0, $slice), base32_decode_secret($secret), true);
  $offset = ord(substr($hash, -1)) & 0x0f;
  $value = unpack('N', substr($hash, $offset, 4))[1] & 0x7fffffff;
  return str_pad((string)($value % 1000000), 6, '0', STR_PAD_LEFT);
}

function totp_verify(?string $secret, string $code): bool {
  if (!$secret) return false;
  $code = preg_replace('/\D/', '', $code);
  $slice = (int)floor(time() / 30);
  foreach ([-1, 0, 1] as $window) if (hash_equals(totp_code($secret, $slice + $window), $code)) return true;
  return false;
}

function qr_url(string $otpauth): string {
  return 'https://api.qrserver.com/v1/create-qr-code/?size=260x260&data=' . urlencode($otpauth);
}

function send_mail_message(string $to, string $subject, string $body): bool {
  $headers = [
    'From: CineBase <' . MAIL_FROM . '>',
    'Reply-To: mariuserbanica@proton.me',
    'Content-Type: text/plain; charset=UTF-8',
    'X-Mailer: CineBase',
  ];
  return @mail($to, $subject, $body, implode("\r\n", $headers), '-f' . MAIL_FROM);
}

function send_verification_email(array $user, string $token): void {
  $host = $_SERVER['HTTP_HOST'] ?? 'cinebase.quantumnet.space';
  $link = 'https://' . $host . BASE_URL . '/?page=verify&token=' . rawurlencode($token);
  $body = "Hello {$user['name']},\n\nConfirm your CineBase email address:\n{$link}\n\nYour movie and series database stays on your own self-hosted CineBase server.\n\nMake sure to check your spam folder for emails from CineBase.";
  send_mail_message($user['email'], 'Confirm your CineBase email', $body);
}

function ensure_release_notifications(PDO $pdo, int $userId): void {
  $stmt = $pdo->prepare("SELECT * FROM media_items WHERE user_id=? AND ((notify_release=1 AND release_date IS NOT NULL AND release_date <= CURDATE()) OR (notify_episode=1 AND next_episode_date IS NOT NULL AND next_episode_date <= DATE_ADD(CURDATE(), INTERVAL 1 DAY)))");
  $stmt->execute([$userId]);
  $insert = $pdo->prepare("INSERT IGNORE INTO notifications (user_id, media_id, kind, title, body, due_at) VALUES (?,?,?,?,?,?)");
  foreach ($stmt as $item) {
    if (!empty($item['notify_release']) && !empty($item['release_date']) && $item['release_date'] <= date('Y-m-d')) {
      $insert->execute([$userId, (int)$item['id'], 'movie_release', $item['title'] . ' is out', 'The movie marked for release alerts is available today or already released.', $item['release_date'] . ' 09:00:00']);
    }
    if (!empty($item['notify_episode']) && !empty($item['next_episode_date']) && $item['next_episode_date'] <= date('Y-m-d', strtotime('+1 day'))) {
      $when = $item['next_episode_date'] <= date('Y-m-d') ? 'is out' : 'is out soon';
      $insert->execute([$userId, (int)$item['id'], 'episode_release', 'New episode ' . $when, $item['title'] . ' has a new episode due ' . date('d/m/Y', strtotime($item['next_episode_date'])) . '.', $item['next_episode_date'] . ' 09:00:00']);
    }
  }
}

function unseen_notifications(PDO $pdo, int $userId, int $limit=10): array {
  ensure_release_notifications($pdo, $userId);
  $stmt = $pdo->prepare("SELECT n.*, m.title media_title FROM notifications n LEFT JOIN media_items m ON m.id=n.media_id WHERE n.user_id=? AND n.seen_at IS NULL ORDER BY n.id DESC LIMIT " . (int)$limit);
  $stmt->execute([$userId]);
  return $stmt->fetchAll();
}

function import_rows(PDO $pdo, int $userId, string $provider, array $rows, string $importType = 'generic_auto'): string {
  $count = 0;
  $created = 0;
  $updated = 0;
  $skipped = 0;
  $skipExamples = [];
  foreach ($rows as $row) {
    if (!is_array($row)) {
      $skipped++;
      if (count($skipExamples) < 3) $skipExamples[] = 'Row was not structured data.';
      continue;
    }
    $row = normalize_import_row($row);
    if ($provider === 'cinetrak' && $importType !== 'generic_auto') {
      $row = normalize_cinetrak_import_row($row, $importType);
    }
    $title = import_value($row, ['title', 'name', 'movie', 'show', 'movie_title', 'movie_name', 'movie_original_title', 'show_title', 'show_name', 'show_original_name', 'series_title', 'series_name', 'tv_show', 'movie_title_title', 'show_title_title', 'column_1']);
    if ($title === '') {
      $skipped++;
      if (count($skipExamples) < 3) $skipExamples[] = 'Missing title. Columns found: ' . implode(', ', array_slice(array_keys($row), 0, 10)) . '. First values: ' . implode(', ', array_slice(array_map(fn($value) => is_scalar($value) ? (string)$value : '[complex]', array_values($row)), 0, 5));
      continue;
    }
    $type = strtolower(import_value($row, ['type', 'media_type'], 'movie'));
    $type = strpos($type, 'show') !== false || strpos($type, 'series') !== false || strpos($type, 'tv') !== false ? 'series' : 'movie';
    $status = strtolower(import_value($row, ['status', 'state'], 'watchlist'));
    if (!in_array($status, ['watchlist','watching','watched','collection','paused','dropped'], true)) $status = !empty($row['watched']) ? 'watched' : 'watchlist';
    $release = normalize_date(import_value($row, ['release_date', 'released']));
    $next = normalize_date(import_value($row, ['next_episode_date', 'airs_at', 'air_date']));
    $ratingRaw = import_value($row, ['rating', 'score', 'user_rating']);
    $rating = $ratingRaw !== '' && is_numeric($ratingRaw) ? max(0, min(10, (int)round((float)$ratingRaw))) : null;
    $season = (int)import_value($row, ['season', 'current_season'], '0');
    $episode = (int)import_value($row, ['episode', 'current_episode'], '0');
    $payload = [
      'user_id' => $userId,
      'type' => $type,
      'title' => $title,
      'overview' => import_value($row, ['overview', 'description']),
      'poster_url' => import_value($row, ['poster_url', 'poster']),
      'status' => $status,
      'release_date' => $release,
      'next_episode_date' => $next,
      'current_season' => $season,
      'current_episode' => $episode,
      'rating' => $rating,
      'notify_release' => !empty($row['notify_release']) ? 1 : 0,
      'notify_episode' => !empty($row['notify_episode']) ? 1 : 0,
      'source' => $provider,
      'trakt_id' => import_value($row, ['trakt_id']),
      'tmdb_id' => import_value($row, ['tmdb_id']),
      'imdb_id' => import_value($row, ['imdb_id']),
      'hobi_id' => import_value($row, ['hobi_id']),
      'cinetrak_id' => import_value($row, ['cinetrak_id', 'id']),
      'notes' => import_notes($row, $importType),
    ];
    if (save_imported_media($pdo, $payload)) $updated++; else $created++;
    $count++;
  }
  $label = import_type_label($importType);
  $summary = "Imported {$count} titles from {$provider}" . ($label ? " ({$label})" : "") . ". {$created} created, {$updated} updated";
  if ($skipped > 0) $summary .= ", {$skipped} skipped" . ($skipExamples ? " (" . implode(' / ', $skipExamples) . ")" : "");
  $summary .= ".";
  $pdo->prepare("INSERT INTO import_runs (user_id, provider, status, summary) VALUES (?,?,?,?)")->execute([$userId, $provider, 'complete', $summary]);
  return $summary;
}

function trakt_api_get(string $path, string $clientId, string $accessToken = ''): ?array {
  $headers = [
    'Content-Type: application/json',
    'trakt-api-version: 2',
    'trakt-api-key: ' . $clientId,
  ];
  if ($accessToken !== '') $headers[] = 'Authorization: Bearer ' . $accessToken;
  return http_json('https://api.trakt.tv' . $path, $headers);
}

function trakt_import_user(PDO $pdo, int $userId, string $username, string $accessToken = ''): string {
  $clientId = trim((string)app_setting($pdo, 'trakt_client_id', ''));
  $username = trim($username);
  if ($clientId === '') return 'Add your Trakt Client ID in Admin before importing from Trakt.';
  if ($username === '') return 'Enter your Trakt username.';

  $rows = [];
  $safeUser = rawurlencode($username);
  $watchedMovies = trakt_api_get('/users/' . $safeUser . '/watched/movies?extended=full', $clientId, $accessToken) ?? [];
  foreach ($watchedMovies as $entry) {
    $movie = $entry['movie'] ?? [];
    if (!$movie) continue;
    $ids = $movie['ids'] ?? [];
    $rows[] = [
      'title' => $movie['title'] ?? '',
      'type' => 'movie',
      'status' => 'watched',
      'overview' => $movie['overview'] ?? '',
      'release_date' => $movie['released'] ?? ($movie['year'] ?? ''),
      'rating' => '',
      'trakt_id' => $ids['trakt'] ?? '',
      'tmdb_id' => $ids['tmdb'] ?? '',
      'imdb_id' => $ids['imdb'] ?? '',
      'watched_at' => $entry['last_watched_at'] ?? '',
      'source' => 'trakt',
    ];
  }

  $watchedShows = trakt_api_get('/users/' . $safeUser . '/watched/shows?extended=full', $clientId, $accessToken) ?? [];
  foreach ($watchedShows as $entry) {
    $show = $entry['show'] ?? [];
    if (!$show) continue;
    $ids = $show['ids'] ?? [];
    $season = 0;
    $episode = 0;
    foreach (($entry['seasons'] ?? []) as $seasonRow) {
      $season = max($season, (int)($seasonRow['number'] ?? 0));
      foreach (($seasonRow['episodes'] ?? []) as $episodeRow) $episode = max($episode, (int)($episodeRow['number'] ?? 0));
    }
    $rows[] = [
      'title' => $show['title'] ?? '',
      'type' => 'series',
      'status' => 'watched',
      'overview' => $show['overview'] ?? '',
      'release_date' => $show['first_aired'] ?? ($show['year'] ?? ''),
      'current_season' => $season,
      'current_episode' => $episode,
      'trakt_id' => $ids['trakt'] ?? '',
      'tmdb_id' => $ids['tmdb'] ?? '',
      'imdb_id' => $ids['imdb'] ?? '',
      'source' => 'trakt',
    ];
  }

  foreach (['movies' => 'movie', 'shows' => 'series'] as $kind => $type) {
    $watchlist = trakt_api_get('/users/' . $safeUser . '/watchlist/' . $kind . '?extended=full', $clientId, $accessToken) ?? [];
    foreach ($watchlist as $entry) {
      $item = $entry[$type === 'movie' ? 'movie' : 'show'] ?? [];
      if (!$item) continue;
      $ids = $item['ids'] ?? [];
      $rows[] = [
        'title' => $item['title'] ?? '',
        'type' => $type,
        'status' => 'watchlist',
        'overview' => $item['overview'] ?? '',
        'release_date' => $type === 'series' ? ($item['first_aired'] ?? ($item['year'] ?? '')) : ($item['released'] ?? ($item['year'] ?? '')),
        'trakt_id' => $ids['trakt'] ?? '',
        'tmdb_id' => $ids['tmdb'] ?? '',
        'imdb_id' => $ids['imdb'] ?? '',
        'source' => 'trakt',
      ];
    }
  }

  foreach (['movies' => 'movie', 'shows' => 'series'] as $kind => $type) {
    $ratings = trakt_api_get('/users/' . $safeUser . '/ratings/' . $kind . '?extended=full', $clientId, $accessToken) ?? [];
    foreach ($ratings as $entry) {
      $item = $entry[$type === 'movie' ? 'movie' : 'show'] ?? [];
      if (!$item) continue;
      $ids = $item['ids'] ?? [];
      $rows[] = [
        'title' => $item['title'] ?? '',
        'type' => $type,
        'status' => 'watchlist',
        'rating' => $entry['rating'] ?? '',
        'release_date' => $type === 'series' ? ($item['first_aired'] ?? ($item['year'] ?? '')) : ($item['released'] ?? ($item['year'] ?? '')),
        'trakt_id' => $ids['trakt'] ?? '',
        'tmdb_id' => $ids['tmdb'] ?? '',
        'imdb_id' => $ids['imdb'] ?? '',
        'source' => 'trakt',
      ];
    }
  }

  if (!$rows) {
    return 'No Trakt rows were returned. If the profile is private, add an OAuth access token or export the files from Trakt and upload them.';
  }
  return import_rows($pdo, $userId, 'trakt', $rows, 'trakt_sync');
}

function save_imported_media(PDO $pdo, array $data): bool {
  $stmt = $pdo->prepare("SELECT id, rating, status, current_season, current_episode FROM media_items WHERE user_id=? AND type=? AND LOWER(title)=LOWER(?) ORDER BY id LIMIT 1");
  $stmt->execute([(int)$data['user_id'], $data['type'], $data['title']]);
  $existing = $stmt->fetch();
  if ($existing) {
    $status = merge_status($existing['status'], $data['status']);
    $season = max((int)$existing['current_season'], (int)$data['current_season']);
    $episode = max((int)$existing['current_episode'], (int)$data['current_episode']);
    $rating = $data['rating'] === null ? $existing['rating'] : $data['rating'];
    $pdo->prepare("UPDATE media_items SET status=?, overview=COALESCE(NULLIF(?,''), overview), poster_url=COALESCE(NULLIF(?,''), poster_url), release_date=COALESCE(?, release_date), next_episode_date=COALESCE(?, next_episode_date), current_season=?, current_episode=?, rating=?, notify_release=GREATEST(notify_release, ?), notify_episode=GREATEST(notify_episode, ?), source=?, trakt_id=COALESCE(NULLIF(?,''), trakt_id), tmdb_id=COALESCE(NULLIF(?,''), tmdb_id), imdb_id=COALESCE(NULLIF(?,''), imdb_id), hobi_id=COALESCE(NULLIF(?,''), hobi_id), cinetrak_id=COALESCE(NULLIF(?,''), cinetrak_id), notes=COALESCE(NULLIF(?,''), notes), updated_at=NOW() WHERE id=? AND user_id=?")
      ->execute([$status, $data['overview'], $data['poster_url'], $data['release_date'], $data['next_episode_date'], $season, $episode, $rating, $data['notify_release'], $data['notify_episode'], $data['source'], $data['trakt_id'], $data['tmdb_id'], $data['imdb_id'], $data['hobi_id'], $data['cinetrak_id'], $data['notes'], (int)$existing['id'], (int)$data['user_id']]);
    return true;
  }
  $pdo->prepare("INSERT INTO media_items (user_id,type,title,overview,poster_url,status,release_date,next_episode_date,current_season,current_episode,rating,notify_release,notify_episode,source,trakt_id,tmdb_id,imdb_id,hobi_id,cinetrak_id,notes,updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NOW())")
    ->execute([$data['user_id'],$data['type'],$data['title'],$data['overview'],$data['poster_url'],$data['status'],$data['release_date'],$data['next_episode_date'],$data['current_season'],$data['current_episode'],$data['rating'],$data['notify_release'],$data['notify_episode'],$data['source'],$data['trakt_id'],$data['tmdb_id'],$data['imdb_id'],$data['hobi_id'],$data['cinetrak_id'],$data['notes']]);
  return false;
}

function merge_status(string $old, string $new): string {
  $rank = ['watchlist'=>1,'collection'=>2,'paused'=>3,'watching'=>4,'watched'=>5,'dropped'=>0];
  return ($rank[$new] ?? 0) >= ($rank[$old] ?? 0) ? $new : $old;
}

function normalize_import_row(array $row): array {
  $normalized = [];
  foreach ($row as $key => $value) {
    $clean = strtolower(trim((string)$key));
    $clean = preg_replace('/([a-z])([A-Z])/', '$1_$2', trim((string)$key));
    $clean = strtolower($clean);
    $clean = preg_replace('/[^a-z0-9]+/', '_', $clean);
    $clean = trim($clean, '_');
    if (is_array($value)) {
      foreach (flatten_import_array($value, $clean) as $nestedKey => $nestedValue) {
        $normalized[$nestedKey] = $nestedValue;
      }
      if (in_array($clean, ['movie','show','series','episode'], true)) {
        foreach (flatten_import_array($value, '') as $nestedKey => $nestedValue) {
          if (!isset($normalized[$nestedKey])) $normalized[$nestedKey] = $nestedValue;
        }
      }
    } else {
      $normalized[$clean] = $value;
    }
  }
  return $normalized;
}

function flatten_import_array(array $value, string $prefix = ''): array {
  $out = [];
  foreach ($value as $key => $nested) {
    $clean = preg_replace('/([a-z])([A-Z])/', '$1_$2', trim((string)$key));
    $clean = strtolower($clean);
    $clean = trim(preg_replace('/[^a-z0-9]+/', '_', $clean), '_');
    $name = $prefix !== '' && $clean !== '' ? $prefix . '_' . $clean : $clean;
    if (is_array($nested)) {
      foreach (flatten_import_array($nested, $name) as $nestedKey => $nestedValue) $out[$nestedKey] = $nestedValue;
    } else {
      $out[$name] = $nested;
    }
  }
  return $out;
}

function import_value(array $row, array $keys, string $default = ''): string {
  foreach ($keys as $key) {
    if (isset($row[$key]) && trim((string)$row[$key]) !== '') return trim((string)$row[$key]);
  }
  return $default;
}

function normalize_cinetrak_import_row(array $row, string $importType): array {
  $title = import_value($row, ['title','movie_title','movie_name','movie_original_title','show_title','show_name','show_original_name','series_title','series_name','name','movie','show','tv_show','column_1']);
  $row['title'] = humanize_import_title($title);
  $row['source'] = 'cinetrak';
  if (strpos($importType, 'movies') !== false) $row['type'] = 'movie';
  if (strpos($importType, 'episodes') !== false || strpos($importType, 'shows') !== false) $row['type'] = 'series';

  if ($importType === 'cinetrak_watched_movies') $row['status'] = 'watched';
  if ($importType === 'cinetrak_watched_episodes') {
    $row['status'] = 'watching';
    $row['notify_episode'] = 1;
  }
  if ($importType === 'cinetrak_ratings_movies') {
    $row['status'] = import_value($row, ['status'], 'watched');
    $row['rating'] = import_value($row, ['rating','score','user_rating','stars']);
  }
  if ($importType === 'cinetrak_ratings_episodes') {
    $row['status'] = 'watching';
    $row['rating'] = import_value($row, ['rating','score','user_rating','stars']);
    $row['notify_episode'] = 1;
  }
  if ($importType === 'cinetrak_watchlist_movies') {
    $row['status'] = 'watchlist';
    $row['notify_release'] = 1;
  }
  if ($importType === 'cinetrak_watching_shows') {
    $row['status'] = 'watching';
    $row['notify_episode'] = 1;
  }

  $row['season'] = import_value($row, ['season','season_number','current_season','column_3'], '0');
  $row['episode'] = import_value($row, ['episode','episode_number','current_episode'], '0');
  $row['release_date'] = import_value($row, ['release_date','released','movie_release_date']);
  $row['next_episode_date'] = import_value($row, ['next_episode_date','air_date','airs_at','episode_air_date']);
  $row['cinetrak_id'] = import_value($row, ['cinetrak_id','id','movie_id','show_id','episode_id']);
  $dateGuess = first_import_date($row);
  if ($dateGuess && empty($row['release_date']) && in_array($importType, ['cinetrak_watchlist_movies'], true)) $row['release_date'] = $dateGuess;
  if ($dateGuess && empty($row['next_episode_date']) && in_array($importType, ['cinetrak_watched_episodes','cinetrak_ratings_episodes','cinetrak_watching_shows'], true)) $row['next_episode_date'] = $dateGuess;
  if (in_array($importType, ['cinetrak_ratings_movies','cinetrak_ratings_episodes'], true) && import_value($row, ['rating','score','user_rating','stars']) === '') {
    $ratingGuess = first_import_rating($row);
    if ($ratingGuess !== null) $row['rating'] = (string)$ratingGuess;
  }
  return $row;
}

function humanize_import_title(string $title): string {
  $title = trim($title);
  if ($title === '') return '';
  if (preg_match('/^[a-z0-9_\\-]+$/', $title) && (strpos($title, '_') !== false || strpos($title, '-') !== false)) {
    $title = str_replace(['_', '-'], ' ', $title);
    $title = preg_replace('/\\s+/', ' ', $title);
    return ucwords($title);
  }
  return $title;
}

function first_import_date(array $row): ?string {
  foreach ($row as $value) {
    if (!is_scalar($value)) continue;
    $text = trim((string)$value);
    if ($text === '' || is_numeric($text)) continue;
    $date = normalize_date($text);
    if ($date) return $date;
  }
  return null;
}

function first_import_rating(array $row): ?int {
  foreach (['rating','score','user_rating','stars','column_3','column_4','column_5'] as $key) {
    if (!isset($row[$key]) || !is_numeric($row[$key])) continue;
    $value = (float)$row[$key];
    if ($value >= 0 && $value <= 10) return (int)round($value);
  }
  return null;
}

function import_notes(array $row, string $importType): string {
  $parts = [];
  $watchedAt = import_value($row, ['watched_at','watched_date','last_watched']);
  if ($watchedAt !== '') $parts[] = 'Watched: ' . $watchedAt;
  $episodeTitle = import_value($row, ['episode_title','episode_name']);
  if ($episodeTitle !== '') $parts[] = 'Episode: ' . $episodeTitle;
  $notes = import_value($row, ['notes','note']);
  if ($notes !== '') $parts[] = $notes;
  $label = import_type_label($importType);
  if ($label) $parts[] = 'Imported from ' . $label . '.';
  return implode("\n", $parts);
}

function import_type_label(string $importType): string {
  $labels = [
    'cinetrak_watched_movies' => 'CineTrak watched history movies',
    'cinetrak_watched_episodes' => 'CineTrak watched history episodes',
    'cinetrak_ratings_movies' => 'CineTrak ratings movies',
    'cinetrak_ratings_episodes' => 'CineTrak ratings episodes',
    'cinetrak_watchlist_movies' => 'CineTrak watchlist movies',
    'cinetrak_watching_shows' => 'CineTrak watching shows',
    'trakt_sync' => 'Trakt direct sync',
  ];
  return $labels[$importType] ?? '';
}

function normalize_date($value): ?string {
  if (!$value) return null;
  $time = strtotime((string)$value);
  return $time ? date('Y-m-d', $time) : null;
}

function parse_import_file(string $path, string $name): array {
  $content = file_get_contents($path);
  $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
  if (in_array($ext, ['zip'], true)) return parse_zip_import_file($path);
  if (in_array($ext, ['db', 'sqlite', 'sqlite3'], true)) {
    $sqliteRows = parse_sqlite_import_file($path);
    if ($sqliteRows) return $sqliteRows;
    return parse_delimited_import_content($content);
  }
  if ($ext === 'json') {
    $data = json_decode($content, true);
    if (!is_array($data)) return [];
    return extract_import_rows_from_json($data);
  }
  return parse_delimited_import_content($content);
}

function parse_delimited_import_content(string $content): array {
  $lines = preg_split('/\r\n|\r|\n/', trim($content));
  if (!$lines) return [];
  $firstValues = str_getcsv(array_shift($lines), ',', '"', '\\');
  $headers = array_map(function($header) {
    $clean = trim((string)$header);
    $clean = preg_replace('/^\xEF\xBB\xBF/', '', $clean);
    return $clean;
  }, $firstValues);
  if (!$headers || count(array_filter($headers, fn($header) => $header !== '')) === 0) return [];
  $normalizedHeaders = array_map(function($header) {
    $header = preg_replace('/([a-z])([A-Z])/', '$1_$2', (string)$header);
    $header = strtolower(trim(preg_replace('/[^a-z0-9]+/', '_', $header), '_'));
    return $header;
  }, $headers);
  $known = ['title','name','movie_title','movie_name','show_title','show_name','series_title','season','episode','rating','watched_at','watched_date','release_date','next_episode_date'];
  $looksHeaderless = count(array_intersect($normalizedHeaders, $known)) === 0;
  if ($looksHeaderless) {
    $headers = [];
    foreach ($firstValues as $i => $_) $headers[] = 'column_' . ($i + 1);
    array_unshift($lines, implode(',', array_map('csv_escape_value', $firstValues)));
  }
  $rows = [];
  foreach ($lines as $line) {
    if (trim($line) === '') continue;
    $values = str_getcsv($line, ',', '"', '\\');
    $values = array_slice(array_pad($values, count($headers), null), 0, count($headers));
    $combined = array_combine($headers, $values);
    if (is_array($combined)) $rows[] = $combined;
  }
  return $rows;
}

function csv_escape_value($value): string {
  $value = (string)$value;
  if (strpbrk($value, "\",\r\n") !== false) return '"' . str_replace('"', '""', $value) . '"';
  return $value;
}

function extract_import_rows_from_json(array $data): array {
  if (array_is_list($data)) return $data;
  foreach (['items','data','results','movies','shows','episodes','watchlist','history','ratings','watched','watching'] as $key) {
    if (isset($data[$key]) && is_array($data[$key])) return extract_import_rows_from_json($data[$key]);
  }
  $rows = [];
  foreach ($data as $value) {
    if (is_array($value)) {
      $candidate = extract_import_rows_from_json($value);
      if ($candidate) $rows = array_merge($rows, $candidate);
    }
  }
  return $rows ?: [$data];
}

function parse_zip_import_file(string $path): array {
  if (!class_exists('ZipArchive')) return [];
  $zip = new ZipArchive();
  if ($zip->open($path) !== true) return [];
  $rows = [];
  for ($i = 0; $i < $zip->numFiles; $i++) {
    $name = $zip->getNameIndex($i);
    if (!$name || preg_match('#/$#', $name)) continue;
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    if (!in_array($ext, ['json','csv','db','sqlite','sqlite3'], true)) continue;
    $tmp = tempnam(sys_get_temp_dir(), 'cinebase-zip-');
    file_put_contents($tmp, $zip->getFromIndex($i));
    $rows = array_merge($rows, parse_import_file($tmp, $name));
    unlink($tmp);
  }
  $zip->close();
  return $rows;
}

function parse_sqlite_import_file(string $path): array {
  if (!class_exists('SQLite3')) return [];
  $rows = [];
  try {
    $db = new SQLite3($path, SQLITE3_OPEN_READONLY);
    $tables = $db->query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'");
    while ($table = $tables->fetchArray(SQLITE3_ASSOC)) {
      $tableName = $table['name'];
      $columns = [];
      $pragma = $db->query('PRAGMA table_info("' . str_replace('"', '""', $tableName) . '")');
      while ($col = $pragma->fetchArray(SQLITE3_ASSOC)) $columns[] = strtolower((string)$col['name']);
      $hasUsefulColumn = (bool)array_intersect($columns, ['title','name','movie_title','show_title','original_title','original_name']);
      if (!$hasUsefulColumn && !preg_grep('/title|name|movie|show|episode|rating|watch/i', $columns)) continue;
      $result = $db->query('SELECT * FROM "' . str_replace('"', '""', $tableName) . '" LIMIT 20000');
      while ($row = $result->fetchArray(SQLITE3_ASSOC)) {
        $row['_source_table'] = $tableName;
        $rows[] = $row;
      }
    }
    $db->close();
  } catch (Exception $e) {
    return [];
  }
  return $rows;
}

function app_setting(PDO $pdo, string $name, ?string $default=null): ?string {
  $stmt = $pdo->prepare("SELECT value FROM app_settings WHERE name=?");
  $stmt->execute([$name]);
  $value = $stmt->fetchColumn();
  return $value === false ? $default : $value;
}

function http_json(string $url, array $headers = []): ?array {
  $opts = [
    'http' => [
      'method' => 'GET',
      'timeout' => 5,
      'ignore_errors' => true,
      'header' => implode("\r\n", array_merge(['Accept: application/json', 'User-Agent: CineBase/1.0'], $headers)),
    ],
  ];
  $raw = @file_get_contents($url, false, stream_context_create($opts));
  if ($raw === false || trim($raw) === '') return null;
  $json = json_decode($raw, true);
  return is_array($json) ? $json : null;
}

function tmdb_url(string $path, array $params, string $key): string {
  $params['api_key'] = $key;
  return 'https://api.themoviedb.org/3' . $path . '?' . http_build_query($params);
}

function tmdb_json(string $path, array $params, string $key): ?array {
  $key = trim($key);
  $headers = [];
  if (preg_match('/^[a-f0-9]{32}$/i', $key)) {
    $params['api_key'] = $key;
  } else {
    $headers[] = 'Authorization: Bearer ' . $key;
  }
  return http_json('https://api.themoviedb.org/3' . $path . '?' . http_build_query($params), $headers);
}

function enrich_media_item(PDO $pdo, int $itemId): array {
  try {
    $stmt = $pdo->prepare("SELECT * FROM media_items WHERE id=?");
    $stmt->execute([$itemId]);
    $item = $stmt->fetch();
    if (!$item) return ['ok'=>false, 'message'=>'Title not found.'];

    $tmdbKey = trim((string)app_setting($pdo, 'tmdb_api_key', ''));
    $omdbKey = trim((string)app_setting($pdo, 'omdb_api_key', ''));
    if ($tmdbKey === '' && $omdbKey === '') return ['ok'=>false, 'message'=>'Add TMDB and/or OMDb API keys in Admin first.'];

    $updates = [];
    $params = [];
    $imdbId = trim((string)($item['imdb_id'] ?? ''));
    $tmdbId = trim((string)($item['tmdb_id'] ?? ''));

    if ($tmdbKey !== '') {
      $year = '';
      if (!empty($item['release_date'])) $year = date('Y', strtotime($item['release_date']));
      $searchPath = $item['type'] === 'series' ? '/search/tv' : '/search/movie';
      $searchParams = ['query' => $item['title'], 'include_adult' => 'false', 'language' => 'en-US', 'page' => 1];
      if ($year !== '') $searchParams[$item['type'] === 'series' ? 'first_air_date_year' : 'year'] = $year;
      $search = tmdb_json($searchPath, $searchParams, $tmdbKey);
      $result = $search['results'][0] ?? null;
      if ($result) {
        $tmdbId = (string)$result['id'];
        $detailPath = $item['type'] === 'series' ? '/tv/' . rawurlencode($tmdbId) : '/movie/' . rawurlencode($tmdbId);
        $append = $item['type'] === 'series' ? 'aggregate_credits,external_ids' : 'credits,external_ids';
        $detail = tmdb_json($detailPath, ['append_to_response'=>$append, 'language'=>'en-US'], $tmdbKey);
        if ($detail) {
          $title = $item['type'] === 'series' ? ($detail['name'] ?? $item['title']) : ($detail['title'] ?? $item['title']);
          $overview = $detail['overview'] ?? '';
          $poster = !empty($detail['poster_path']) ? 'https://image.tmdb.org/t/p/w500' . $detail['poster_path'] : '';
          $release = $item['type'] === 'series' ? ($detail['first_air_date'] ?? null) : ($detail['release_date'] ?? null);
          $castRows = $item['type'] === 'series' ? ($detail['aggregate_credits']['cast'] ?? []) : ($detail['credits']['cast'] ?? []);
          $cast = [];
          foreach (array_slice($castRows, 0, 12) as $person) {
            $cast[] = [
              'name' => $person['name'] ?? '',
              'character' => $person['character'] ?? (($person['roles'][0]['character'] ?? '') ?: ''),
              'profile_url' => !empty($person['profile_path']) ? 'https://image.tmdb.org/t/p/w185' . $person['profile_path'] : '',
            ];
          }
          $external = $detail['external_ids'] ?? [];
          if (!empty($external['imdb_id'])) $imdbId = $external['imdb_id'];
          $updates['title'] = $title ?: $item['title'];
          if ($overview !== '') $updates['overview'] = $overview;
          if ($poster !== '') $updates['poster_url'] = $poster;
          if ($release) $updates['release_date'] = normalize_date($release);
          $updates['tmdb_id'] = $tmdbId;
          if ($imdbId !== '') $updates['imdb_id'] = $imdbId;
          $updates['tmdb_rating'] = isset($detail['vote_average']) ? round((float)$detail['vote_average'], 1) : null;
          $updates['cast_json'] = json_encode($cast);
        }
      }
    }

    if ($omdbKey !== '') {
      $omdbParams = ['apikey'=>$omdbKey, 'plot'=>'short', 'r'=>'json'];
      if ($imdbId !== '') $omdbParams['i'] = $imdbId;
      else {
        $omdbParams['t'] = $item['title'];
        if (!empty($item['release_date'])) $omdbParams['y'] = date('Y', strtotime($item['release_date']));
        $omdbParams['type'] = $item['type'] === 'series' ? 'series' : 'movie';
      }
      $omdb = http_json('https://www.omdbapi.com/?' . http_build_query($omdbParams));
      if ($omdb && ($omdb['Response'] ?? '') !== 'False') {
        if (!empty($omdb['imdbID'])) $updates['imdb_id'] = $omdb['imdbID'];
        if (!empty($omdb['Poster']) && $omdb['Poster'] !== 'N/A' && empty($updates['poster_url'])) $updates['poster_url'] = $omdb['Poster'];
        if (!empty($omdb['Plot']) && $omdb['Plot'] !== 'N/A' && empty($updates['overview'])) $updates['overview'] = $omdb['Plot'];
        if (!empty($omdb['imdbRating']) && $omdb['imdbRating'] !== 'N/A') $updates['imdb_rating'] = $omdb['imdbRating'];
        if (!empty($omdb['Metascore']) && $omdb['Metascore'] !== 'N/A') $updates['metacritic_rating'] = $omdb['Metascore'];
        foreach (($omdb['Ratings'] ?? []) as $rating) {
          if (($rating['Source'] ?? '') === 'Rotten Tomatoes') $updates['rotten_tomatoes_rating'] = $rating['Value'];
          if (($rating['Source'] ?? '') === 'Internet Movie Database') $updates['imdb_rating'] = $rating['Value'];
          if (($rating['Source'] ?? '') === 'Metacritic') $updates['metacritic_rating'] = $rating['Value'];
        }
      }
    }

    if (!$updates) return ['ok'=>false, 'message'=>'No metadata found for ' . $item['title'] . '.'];
    $updates['metadata_refreshed_at'] = date('Y-m-d H:i:s');
    $set = [];
    foreach ($updates as $key => $value) {
      if ($value === null || $value === '') continue;
      $set[] = "`$key`=?";
      $params[] = $value;
    }
    if (!$set) return ['ok'=>false, 'message'=>'No usable metadata found for ' . $item['title'] . '.'];
    $params[] = $itemId;
    $pdo->prepare("UPDATE media_items SET " . implode(',', $set) . ", updated_at=NOW() WHERE id=?")->execute($params);
    return ['ok'=>true, 'message'=>'Metadata updated for ' . $item['title'] . '.'];
  } catch (Throwable $e) {
    error_log('CineBase metadata failed for item ' . $itemId . ': ' . $e->getMessage());
    return ['ok'=>false, 'message'=>'Metadata lookup failed for one title.'];
  }
}

function enrich_user_media(PDO $pdo, int $userId, int $limit = 25): string {
  $stmt = $pdo->prepare("SELECT id FROM media_items WHERE user_id=? AND (metadata_refreshed_at IS NULL OR poster_url IS NULL OR poster_url='' OR cast_json IS NULL) ORDER BY metadata_refreshed_at IS NULL DESC, id DESC LIMIT " . (int)$limit);
  $stmt->execute([$userId]);
  $ok = 0;
  $fail = 0;
  foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $id) {
    try {
      $result = enrich_media_item($pdo, (int)$id);
      if ($result['ok']) $ok++; else $fail++;
    } catch (Throwable $e) {
      error_log('CineBase batch metadata failed for item ' . (int)$id . ': ' . $e->getMessage());
      $fail++;
    }
    usleep(60000);
  }
  return "Enriched {$ok} titles" . ($fail ? ", {$fail} not found or skipped" : "") . ".";
}
?>
