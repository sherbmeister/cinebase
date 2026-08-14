<?php
define('APP_NAME', 'CineBase');
define('APP_VERSION', '1.0.6');
define('BASE_URL', getenv('CINEBASE_BASE_URL') ?: '');
define('DB_HOST', getenv('CINEBASE_DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('CINEBASE_DB_NAME') ?: 'cinebase');
define('DB_USER', getenv('CINEBASE_DB_USER') ?: 'cinebase');
define('DB_PASS', getenv('CINEBASE_DB_PASS') ?: '');
define('MAIL_FROM', getenv('CINEBASE_MAIL_FROM') ?: 'cinebase@example.com');
define('UPLOAD_DIR', __DIR__ . '/uploads');
define('UPLOAD_URL', BASE_URL . '/uploads');
define('SESSION_COOKIE_NAME', 'cinebase_session');
define('SESSION_LIFETIME_SECONDS', 60 * 60 * 24 * 30);
?>
