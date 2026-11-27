<?php
require_once __DIR__ . '/support.php';
require_once __DIR__ . '/lib.php';
$pdo = db();
$page = $_GET['page'] ?? (current_user() ? 'dashboard' : 'login');
$msg = null;
$err = null;
$showResendConfirmation = false;

if ($page === 'api_notifications') {
  $u = require_login();
  header('Content-Type: application/json');
  $items = unseen_notifications($pdo, (int)$u['id'], 12);
  echo json_encode(['ok'=>true, 'notify_app'=>!empty($u['notify_app']), 'notifications'=>$items]);
  exit;
}

if ($page === 'mark_notifications') {
  $u = require_login();
  check_csrf();
  $pdo->prepare("UPDATE notifications SET seen_at=NOW() WHERE user_id=? AND seen_at IS NULL")->execute([(int)$u['id']]);
  redirect_to('dashboard');
}

if ($page === 'logout') {
  $_SESSION = [];
  if (session_id() !== '') session_destroy();
  header('Location: ?page=login');
  exit;
}

if ($page === 'verify') {
  $token = $_GET['token'] ?? '';
  if (preg_match('/^[a-f0-9]{64}$/', $token)) {
    $stmt = $pdo->prepare("SELECT * FROM users WHERE email_verify_token_hash=? AND email_verify_expires_at > NOW()");
    $stmt->execute([hash('sha256', $token)]);
    $user = $stmt->fetch();
    if ($user) {
      $pdo->prepare("UPDATE users SET email_verified_at=NOW(), email_verify_token_hash=NULL, email_verify_expires_at=NULL, updated_at=NOW() WHERE id=?")->execute([(int)$user['id']]);
      unset($_SESSION['cinebase_registered_email']);
      $msg = 'Email confirmed. You can now sign in.';
    }
  }
  if (!$msg) $err = 'Verification link is invalid or expired.';
}

if ($page === 'register' && $_SERVER['REQUEST_METHOD'] === 'POST') {
  check_csrf();
  if (empty($_SESSION['register_challenge'])) new_challenge('register_challenge');
  $name = trim($_POST['name'] ?? '');
  $email = strtolower(trim($_POST['email'] ?? ''));
  $pass = $_POST['password'] ?? '';
  $confirm = $_POST['password_confirm'] ?? '';
  $answer = trim($_POST['human_code'] ?? '');
  $issues = password_issues($pass);
  if (!hash_equals((string)($_SESSION['register_challenge']['a'] ?? ''), $answer)) $err = 'Human verification code was not correct.';
  elseif ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) $err = 'Enter a valid name and email.';
  elseif ($pass !== $confirm) $err = 'Passwords do not match.';
  elseif ($issues) $err = 'Use a stronger password with ' . implode(', ', $issues) . '.';
  else {
    try {
      $role = ((int)$pdo->query("SELECT COUNT(*) FROM users")->fetchColumn()) === 0 ? 'admin' : 'user';
      $token = bin2hex(random_bytes(32));
      $pdo->prepare("INSERT INTO users (name,email,password_hash,role,email_verify_token_hash,email_verify_expires_at,updated_at) VALUES (?,?,?,?,?,DATE_ADD(NOW(), INTERVAL 2 DAY),NOW())")
        ->execute([$name,$email,password_hash($pass, PASSWORD_BCRYPT),$role,hash('sha256',$token)]);
      send_verification_email(['name'=>$name,'email'=>$email], $token);
      unset($_SESSION['register_challenge']);
      $_SESSION['cinebase_registered_email'] = $email;
      $msg = 'Account created. Check your email to confirm your account. Make sure to check your spam folder for emails from CineBase.';
      $showResendConfirmation = true;
      $page = 'login';
    } catch (Exception $e) {
      $err = 'That email address may already be registered.';
      new_challenge('register_challenge');
    }
  }
}

if ($page === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
  check_csrf();
  if (empty($_SESSION['login_failures'])) $_SESSION['login_failures'] = 0;
  if ((int)$_SESSION['login_failures'] >= 2 && empty($_SESSION['login_challenge'])) new_challenge('login_challenge');
  $email = strtolower(trim($_POST['email'] ?? ''));
  if (isset($_POST['resend_verification'])) {
    $showResendConfirmation = true;
    $stmt = $pdo->prepare("SELECT * FROM users WHERE email=?");
    $stmt->execute([$email]);
    $user = $stmt->fetch();
    if ($user && empty($user['email_verified_at'])) {
      $token = bin2hex(random_bytes(32));
      $pdo->prepare("UPDATE users SET email_verify_token_hash=?, email_verify_expires_at=DATE_ADD(NOW(), INTERVAL 2 DAY), updated_at=NOW() WHERE id=?")->execute([hash('sha256',$token),(int)$user['id']]);
      send_verification_email($user, $token);
    }
    $msg = 'If that account is registered and unconfirmed, a new confirmation email was sent. Check your spam folder for emails from CineBase.';
  } else {
    if ((int)($_SESSION['login_failures'] ?? 0) >= 2 && !hash_equals((string)($_SESSION['login_challenge']['a'] ?? ''), trim($_POST['human_code'] ?? ''))) {
      $err = 'Human verification code was not correct.';
      new_challenge('login_challenge');
    } else {
      $stmt = $pdo->prepare("SELECT * FROM users WHERE email=?");
      $stmt->execute([$email]);
      $user = $stmt->fetch();
      if ($user && password_verify($_POST['password'] ?? '', $user['password_hash'])) {
        if (empty($user['email_verified_at'])) {
          $err = 'Confirm your email before signing in. Check your spam folder for emails from CineBase.';
          $_SESSION['cinebase_registered_email'] = $email;
          $showResendConfirmation = true;
        }
        else {
          if (!empty($user['two_factor_enabled_at']) && !empty($user['two_factor_secret']) && !trusted_2fa_valid($user)) {
            session_regenerate_id(true);
            $_SESSION['pending_2fa_user_id'] = (int)$user['id'];
            redirect_to('twofactor');
          }
          session_regenerate_id(true);
          $_SESSION['user'] = $user;
          $_SESSION['login_failures'] = 0;
          unset($_SESSION['login_challenge']);
          $pdo->prepare("UPDATE users SET failed_login_count=0, last_login_at=NOW() WHERE id=?")->execute([(int)$user['id']]);
          redirect_to('dashboard');
        }
      } else {
        $_SESSION['login_failures'] = (int)($_SESSION['login_failures'] ?? 0) + 1;
        if ($user) $pdo->prepare("UPDATE users SET failed_login_count=failed_login_count+1 WHERE id=?")->execute([(int)$user['id']]);
        if ((int)$_SESSION['login_failures'] >= 2) new_challenge('login_challenge');
        $err = 'Invalid credentials.';
      }
    }
  }
}

if ($page === 'twofactor') {
  if (current_user()) redirect_to('dashboard');
  $id = (int)($_SESSION['pending_2fa_user_id'] ?? 0);
  $stmt = $pdo->prepare("SELECT * FROM users WHERE id=?");
  $stmt->execute([$id]);
  $pendingUser = $stmt->fetch();
  if (!$pendingUser) redirect_to('login');
  if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    check_csrf();
    if (totp_verify($pendingUser['two_factor_secret'] ?? '', $_POST['code'] ?? '')) {
      session_regenerate_id(true);
      unset($_SESSION['pending_2fa_user_id']);
      $_SESSION['user'] = $pendingUser;
      $_SESSION['login_failures'] = 0;
      unset($_SESSION['login_challenge']);
      issue_trusted_2fa_token($pendingUser);
      $pdo->prepare("UPDATE users SET failed_login_count=0, last_login_at=NOW() WHERE id=?")->execute([(int)$pendingUser['id']]);
      redirect_to('dashboard');
    }
    $err = 'Invalid authentication code.';
  }
}

$u = current_user(true);
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $u && in_array($page, ['save_item','delete_item','bulk_items','settings','imports','admin','enrich_item','enrich_library','clear_library'], true)) {
  check_csrf();
  if ($page === 'save_item') {
    $id = (int)($_POST['id'] ?? 0);
    $data = [
      'type' => ($_POST['type'] ?? 'movie') === 'series' ? 'series' : 'movie',
      'title' => trim($_POST['title'] ?? ''),
      'overview' => trim($_POST['overview'] ?? ''),
      'poster_url' => trim($_POST['poster_url'] ?? ''),
      'status' => ($_POST['status'] ?? '') === 'watched' ? 'watched' : 'watchlist',
      'release_date' => normalize_date($_POST['release_date'] ?? null),
      'next_episode_date' => normalize_date($_POST['next_episode_date'] ?? null),
      'current_season' => (int)($_POST['current_season'] ?? 0),
      'current_episode' => (int)($_POST['current_episode'] ?? 0),
      'total_seasons' => ($_POST['total_seasons'] ?? '') === '' ? null : (int)$_POST['total_seasons'],
      'total_episodes' => ($_POST['total_episodes'] ?? '') === '' ? null : (int)$_POST['total_episodes'],
      'rating' => ($_POST['rating'] ?? '') === '' ? null : max(0, min(10, (int)$_POST['rating'])),
      'notify_release' => isset($_POST['notify_release']) ? 1 : 0,
      'notify_episode' => isset($_POST['notify_episode']) ? 1 : 0,
      'notes' => trim($_POST['notes'] ?? ''),
    ];
    if ($data['title'] === '') $err = 'Title is required.';
    elseif ($id) {
      $stmt = $pdo->prepare("UPDATE media_items SET type=?,title=?,overview=?,poster_url=?,status=?,release_date=?,next_episode_date=?,current_season=?,current_episode=?,total_seasons=?,total_episodes=?,rating=?,notify_release=?,notify_episode=?,notes=?,updated_at=NOW() WHERE id=? AND user_id=?");
      $stmt->execute(array_merge(array_values($data), [$id,(int)$u['id']]));
      header('Location: ?page=item&id='.$id); exit;
    } else {
      $stmt = $pdo->prepare("INSERT INTO media_items (user_id,type,title,overview,poster_url,status,release_date,next_episode_date,current_season,current_episode,total_seasons,total_episodes,rating,notify_release,notify_episode,notes,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NOW())");
      $stmt->execute(array_merge([(int)$u['id']], array_values($data)));
      $newId = (int)$pdo->lastInsertId();
      enrich_media_item($pdo, $newId);
      header('Location: ?page=item&id='.$newId); exit;
    }
  } elseif ($page === 'delete_item') {
    $pdo->prepare("DELETE FROM media_items WHERE id=? AND user_id=?")->execute([(int)$_POST['id'], (int)$u['id']]);
    redirect_to('library');
  } elseif ($page === 'bulk_items') {
    $type = ($_POST['type'] ?? '') === 'series' ? 'series' : 'movie';
    $action = $_POST['bulk_action'] ?? '';
    $targetStatus = $action === 'mark_watched' ? 'watched' : ($action === 'mark_unwatched' ? 'watchlist' : '');
    $ids = array_values(array_unique(array_filter(array_map('intval', $_POST['item_ids'] ?? []), fn($id) => $id > 0)));
    if ($targetStatus === '' || !$ids) {
      $_SESSION['flash'] = 'Select at least one title and choose an action.';
    } else {
      $placeholders = implode(',', array_fill(0, count($ids), '?'));
      $params = array_merge([$targetStatus, (int)$u['id'], $type], $ids);
      $pdo->prepare("UPDATE media_items SET status=?, updated_at=NOW() WHERE user_id=? AND type=? AND id IN ($placeholders)")->execute($params);
      $_SESSION['flash'] = count($ids) . ' ' . ($type === 'series' ? 'TV shows' : 'movies') . ' marked as ' . ($targetStatus === 'watched' ? 'watched' : 'unwatched') . '.';
    }
    header('Location: ?page=library&type=' . rawurlencode($type) . ($targetStatus ? '&status=' . rawurlencode($targetStatus) : '')); exit;
  } elseif ($page === 'enrich_item') {
    require_admin();
    $itemId = (int)($_POST['id'] ?? 0);
    $check = $pdo->prepare("SELECT id FROM media_items WHERE id=? AND user_id=?");
    $check->execute([$itemId, (int)$u['id']]);
    if ($check->fetch()) {
      $result = enrich_media_item($pdo, $itemId);
      $_SESSION['flash'] = $result['message'];
    }
    header('Location: ?page=item&id=' . $itemId); exit;
  } elseif ($page === 'enrich_library') {
    require_admin();
    $_SESSION['flash'] = enrich_user_media($pdo, (int)$u['id'], 8) . ' Run it again to process the next batch.';
    if (($_POST['return_page'] ?? '') === 'admin') redirect_to('admin');
    redirect_to('library');
  } elseif ($page === 'clear_library') {
    $confirm = trim($_POST['clear_confirm'] ?? '');
    $password = $_POST['clear_password'] ?? '';
    if (!password_verify($password, $u['password_hash'])) {
      $err = 'Current password is incorrect.';
      $page = 'imports';
    } elseif ($confirm !== 'CLEAR') {
      $err = 'Type CLEAR to confirm wiping your CineBase library.';
      $page = 'imports';
    } else {
      $pdo->beginTransaction();
      try {
        $pdo->prepare("DELETE FROM notifications WHERE user_id=?")->execute([(int)$u['id']]);
        $pdo->prepare("DELETE FROM import_runs WHERE user_id=?")->execute([(int)$u['id']]);
        $pdo->prepare("DELETE FROM media_items WHERE user_id=?")->execute([(int)$u['id']]);
        $pdo->commit();
        $_SESSION['flash'] = 'Your CineBase library, import history and notifications were cleared. Your account and saved source details were kept.';
        redirect_to('imports');
      } catch (Throwable $e) {
        $pdo->rollBack();
        $err = 'Could not clear the library. Please try again.';
        $page = 'imports';
      }
    }
  } elseif ($page === 'settings') {
    if (isset($_POST['start_2fa'])) {
      $_SESSION['twofa_setup_secret'] = base32_secret();
      $msg = 'Scan the QR code, then enter a code to enable 2FA.';
    } elseif (isset($_POST['confirm_2fa'])) {
      $secret = $_SESSION['twofa_setup_secret'] ?? '';
      if (!$secret || !totp_verify($secret, $_POST['code'] ?? '')) $err = 'That authenticator code is invalid or expired.';
      else {
        $pdo->prepare("UPDATE users SET two_factor_secret=?, two_factor_enabled_at=NOW(), updated_at=NOW() WHERE id=?")->execute([$secret,(int)$u['id']]);
        unset($_SESSION['twofa_setup_secret']);
        $u = current_user(true);
        $msg = 'Two-factor authentication is enabled.';
      }
    } elseif (isset($_POST['disable_2fa'])) {
      if (!password_verify($_POST['current_password'] ?? '', $u['password_hash'])) $err = 'Current password is incorrect.';
      else {
        $pdo->prepare("UPDATE users SET two_factor_secret=NULL, two_factor_enabled_at=NULL, updated_at=NOW() WHERE id=?")->execute([(int)$u['id']]);
        revoke_trusted_2fa_tokens((int)$u['id']);
        unset($_SESSION['twofa_setup_secret']);
        $u = current_user(true);
        $msg = 'Two-factor authentication disabled.';
      }
    } else {
      $name = trim($_POST['name'] ?? '');
      $email = strtolower(trim($_POST['email'] ?? ''));
      $notifyApp = isset($_POST['notify_app']) ? 1 : 0;
      $notifyEmail = isset($_POST['notify_email']) ? 1 : 0;
      if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) $err = 'Enter a valid name and email.';
      else {
        $emailChanged = strtolower($email) !== strtolower($u['email']);
        if ($emailChanged) {
          $token = bin2hex(random_bytes(32));
          $pdo->prepare("UPDATE users SET name=?, email=?, notify_app=?, notify_email=?, email_verified_at=NULL, email_verify_token_hash=?, email_verify_expires_at=DATE_ADD(NOW(), INTERVAL 2 DAY), updated_at=NOW() WHERE id=?")
            ->execute([$name,$email,$notifyApp,$notifyEmail,hash('sha256',$token),(int)$u['id']]);
          send_verification_email(['name'=>$name,'email'=>$email], $token);
          $msg = 'Settings saved. Confirm your new email before your next sign-in.';
        } else {
          $pdo->prepare("UPDATE users SET name=?, notify_app=?, notify_email=?, updated_at=NOW() WHERE id=?")->execute([$name,$notifyApp,$notifyEmail,(int)$u['id']]);
          $msg = 'Settings saved.';
        }
        if (!empty($_POST['new_password'])) {
          $issues = password_issues($_POST['new_password']);
          if (!password_verify($_POST['current_password'] ?? '', $u['password_hash'])) $err = 'Current password is incorrect.';
          elseif ($issues) $err = 'Use a stronger password with ' . implode(', ', $issues) . '.';
          elseif ($_POST['new_password'] !== ($_POST['new_password_confirm'] ?? '')) $err = 'New passwords do not match.';
          else {
            $pdo->prepare("UPDATE users SET password_hash=?, updated_at=NOW() WHERE id=?")->execute([password_hash($_POST['new_password'], PASSWORD_BCRYPT),(int)$u['id']]);
            revoke_trusted_2fa_tokens((int)$u['id']);
          }
        }
        $u = current_user(true);
      }
    }
  } elseif ($page === 'imports') {
    if (isset($_POST['import_trakt'])) {
      $username = trim($_POST['trakt_username'] ?? '');
      $accessToken = trim($_POST['trakt_access_token'] ?? '');
      if ($username !== '') {
        $pdo->prepare("INSERT INTO source_accounts (user_id,provider,external_username,access_token,metadata,updated_at) VALUES (?,?,?,?,?,NOW()) ON DUPLICATE KEY UPDATE external_username=VALUES(external_username), access_token=VALUES(access_token), metadata=VALUES(metadata), updated_at=NOW()")
          ->execute([(int)$u['id'], 'trakt', $username, $accessToken, json_encode(['method'=>'api_sync'])]);
      }
      $msg = trakt_import_user($pdo, (int)$u['id'], $username, $accessToken);
    } elseif (isset($_POST['save_source'])) {
      $provider = in_array($_POST['provider'] ?? '', ['trakt','hobi','cinetrak'], true) ? $_POST['provider'] : 'trakt';
      $pdo->prepare("INSERT INTO source_accounts (user_id,provider,external_username,access_token,refresh_token,metadata,updated_at) VALUES (?,?,?,?,?,?,NOW()) ON DUPLICATE KEY UPDATE external_username=VALUES(external_username), access_token=VALUES(access_token), refresh_token=VALUES(refresh_token), metadata=VALUES(metadata), updated_at=NOW()")
        ->execute([(int)$u['id'],$provider,trim($_POST['external_username'] ?? ''),trim($_POST['access_token'] ?? ''),trim($_POST['refresh_token'] ?? ''),json_encode(['note'=>trim($_POST['note'] ?? '')])]);
      $msg = ucfirst($provider) . ' account details saved.';
    } elseif (isset($_FILES['import_file']) && ($_FILES['import_file']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
      try {
        @set_time_limit(180);
        @ini_set('memory_limit', '512M');
        $provider = in_array($_POST['provider'] ?? '', ['trakt','hobi','cinetrak'], true) ? $_POST['provider'] : 'trakt';
        $importType = $_POST['import_type'] ?? 'generic_auto';
        if (strpos($importType, 'cinetrak_') === 0) $provider = 'cinetrak';
        $rows = parse_import_file($_FILES['import_file']['tmp_name'], $_FILES['import_file']['name']);
        if (!$rows) {
          $err = 'No importable rows were found in that file.';
        } else {
          $msg = import_rows($pdo, (int)$u['id'], $provider, $rows, $importType);
          if (($u['role'] ?? 'user') === 'admin' && !empty($_POST['auto_enrich'])) $msg .= ' ' . enrich_user_media($pdo, (int)$u['id'], 10);
        }
      } catch (Throwable $e) {
        error_log('CineBase import failed: ' . $e->getMessage());
        $err = 'Import failed, but the site stayed online. The file may have an unexpected format or be too large.';
      }
    }
  } elseif ($page === 'admin') {
    require_admin();
    if (isset($_POST['save_user'])) {
      $pdo->prepare("UPDATE users SET role=?, notify_app=?, notify_email=?, email_verified_at=IF(?=1,COALESCE(email_verified_at,NOW()),NULL), updated_at=NOW() WHERE id=?")
        ->execute([($_POST['role'] ?? 'user') === 'admin' ? 'admin' : 'user', isset($_POST['notify_app'])?1:0, isset($_POST['notify_email'])?1:0, isset($_POST['email_verified'])?1:0, (int)$_POST['user_id']]);
      $msg = 'User updated.';
    } elseif (isset($_POST['delete_user']) && (int)$_POST['user_id'] !== (int)$u['id']) {
      $pdo->prepare("DELETE FROM users WHERE id=?")->execute([(int)$_POST['user_id']]);
      $msg = 'User deleted.';
    } elseif (isset($_POST['save_tmdb'])) {
      $pdo->prepare("INSERT INTO app_settings (name,value,updated_at) VALUES ('tmdb_api_key',?,NOW()) ON DUPLICATE KEY UPDATE value=VALUES(value), updated_at=NOW()")->execute([trim($_POST['tmdb_api_key'] ?? '')]);
      $pdo->prepare("INSERT INTO app_settings (name,value,updated_at) VALUES ('omdb_api_key',?,NOW()) ON DUPLICATE KEY UPDATE value=VALUES(value), updated_at=NOW()")->execute([trim($_POST['omdb_api_key'] ?? '')]);
      $pdo->prepare("INSERT INTO app_settings (name,value,updated_at) VALUES ('trakt_client_id',?,NOW()) ON DUPLICATE KEY UPDATE value=VALUES(value), updated_at=NOW()")->execute([trim($_POST['trakt_client_id'] ?? '')]);
      $msg = 'API settings saved.';
    }
  }
}
$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

function header_view(?array $u): void {
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="theme-color" content="#111827">
  <?php if($u): ?><meta name="cinebase-csrf" content="<?= h(csrf_token()) ?>"><?php endif; ?>
  <title><?= APP_NAME ?></title>
  <link rel="icon" href="assets/icon.png?v=106">
  <link rel="apple-touch-icon" href="assets/icon.png?v=106">
  <link rel="stylesheet" href="assets/style.css?v=107">
<link rel="stylesheet" href="assets/support.css?v=20261127-below5"></head>
<body <?= $u ? 'data-user-id="'.(int)$u['id'].'" data-notify-app="'.(!empty($u['notify_app'])?'1':'0').'"' : '' ?>>
<header class="topbar">
  <a class="brand" href="?page=dashboard"><img src="assets/icon.png?v=106" alt=""><span>CineBase</span></a>
  <nav>
    <?php if($u): ?>
      <a href="?page=dashboard">Home</a><a href="?page=library&type=movie">Movies</a><a href="?page=library&type=series">TV Shows</a><a href="?page=calendar">Calendar</a><a href="?page=imports">Imports</a><a href="?page=settings"><?= h($u['name']) ?></a>
      <?php if(($u['role'] ?? 'user') === 'admin'): ?><a href="?page=admin">Admin</a><?php endif; ?>
      <a href="?page=logout">Sign Out</a>
    <?php else: ?>
      <a href="?page=login">Login</a><a href="?page=register">Register</a>
    <?php endif; ?>
  </nav>
</header>
<main>
<?php }

function footer_view(): void { ?>
</main>
<footer class="footer">
  <div class="footer-brand"><img src="assets/icon.png?v=106" alt=""><span>&copy; 2026 CineBase v<?= APP_VERSION ?></span></div>
  <div class="footer-links"><a href="mailto:mariuserbanica@proton.me">mariuserbanica@proton.me</a><span>&middot;</span><a href="https://mariusserbanica.co.uk/" target="_blank" rel="noopener">mariusserbanica.co.uk</a></div>
<div class="app-coffee-footer-line"><?= app_coffee_support_html('CineBase') ?></div></footer>
<script src="assets/app.js?v=107" defer></script>
</body></html>
<?php }

header_view($u);
if ($msg) echo '<div class="notice ok">'.h($msg).'</div>';
if ($flash) echo '<div class="notice ok">'.h($flash).'</div>';
if ($err) echo '<div class="notice bad">'.h($err).'</div>';

if ($page === 'verify'): ?>
  <section class="panel narrow"><h1>Email verification</h1><p><?= h($msg ?: $err ?: '') ?></p><a class="btn primary" href="?page=login">Go to login</a></section>
<?php elseif ($page === 'register'):
  if (empty($_SESSION['register_challenge'])) new_challenge('register_challenge'); ?>
  <section class="panel narrow">
    <h1>Create your CineBase</h1><p class="muted">Your movie and series watch history, watchlist, ratings, calendar and reminders stay on your own server.</p>
    <form method="post" class="form-grid">
      <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
      <label>Name<input name="name" required></label><label>Email<input name="email" type="email" required></label>
      <label>Password<input name="password" type="password" required></label><label>Confirm password<input name="password_confirm" type="password" required></label>
      <p class="hint">Use 10+ characters with uppercase, lowercase, number and symbol.</p>
      <label>Human check: <?= h($_SESSION['register_challenge']['q']) ?><input name="human_code" inputmode="numeric" required></label>
      <button class="btn primary">Create account</button>
    </form>
  </section>
<?php elseif ($page === 'login'):
  if (!empty($_SESSION['cinebase_registered_email'])) $showResendConfirmation = true;
  if ((int)($_SESSION['login_failures'] ?? 0) >= 2 && empty($_SESSION['login_challenge'])) new_challenge('login_challenge'); ?>
  <section class="panel narrow">
    <h1>Login</h1>
    <form method="post" class="form-grid">
      <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
      <label>Email<input name="email" type="email" required></label><label>Password<input name="password" type="password" required></label>
      <?php if((int)($_SESSION['login_failures'] ?? 0) >= 2): ?><label>Human check: <?= h($_SESSION['login_challenge']['q']) ?><input name="human_code" inputmode="numeric" required></label><?php endif; ?>
      <div class="actions"><button class="btn primary">Sign in</button><?php if($showResendConfirmation): ?><button class="btn ghost" name="resend_verification" value="1">Resend confirmation</button><?php endif; ?></div>
    </form>
    <div class="register-callout">
      <p>New here? <a class="register-link" href="?page=register">Register</a></p>
      <p class="muted">Check your spam folder for emails from CineBase.</p>
    </div>
  </section>
<?php elseif ($page === 'twofactor'): ?>
  <section class="panel narrow">
    <h1>Two-factor authentication</h1>
    <p class="muted">Enter the 6-digit code from your authenticator app.</p>
    <form method="post" class="form-grid">
      <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
      <label>Authenticator code<input name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus></label>
      <button class="btn primary">Verify</button>
    </form>
  </section>
<?php elseif ($u):
  ensure_release_notifications($pdo, (int)$u['id']);
  if ($page === 'dashboard'):
    $mediaCounts = ['movie'=>0, 'series'=>0];
    $countStmt = $pdo->prepare("SELECT type, COUNT(*) total FROM media_items WHERE user_id=? GROUP BY type");
    $countStmt->execute([(int)$u['id']]);
    foreach ($countStmt as $row) $mediaCounts[$row['type']] = (int)$row['total'];
    $watchlistStmt = $pdo->prepare("SELECT type, COUNT(*) total FROM media_items WHERE user_id=? AND status='watchlist' GROUP BY type");
    $watchlistStmt->execute([(int)$u['id']]);
    $pendingCounts = ['movie'=>0, 'series'=>0];
    foreach ($watchlistStmt as $row) $pendingCounts[$row['type']] = (int)$row['total'];
    $watchedStmt = $pdo->prepare("SELECT type, COUNT(*) total FROM media_items WHERE user_id=? AND status='watched' GROUP BY type");
    $watchedStmt->execute([(int)$u['id']]);
    $watchedCounts = ['movie'=>0, 'series'=>0];
    foreach ($watchedStmt as $row) $watchedCounts[$row['type']] = (int)$row['total'];
    $up = $pdo->prepare("SELECT * FROM media_items WHERE user_id=? AND ((release_date IS NOT NULL AND release_date >= CURDATE()) OR (next_episode_date IS NOT NULL AND next_episode_date >= CURDATE())) ORDER BY COALESCE(next_episode_date, release_date) ASC LIMIT 8"); $up->execute([(int)$u['id']]);
    $notices = unseen_notifications($pdo, (int)$u['id'], 6); ?>
    <section class="app-launch"><div class="launch-mark"><span></span><img src="assets/icon.png?v=106" alt=""></div><div class="launch-copy"><h1>CineBase</h1><p>Choose a side of your library.</p></div><div class="launch-actions"><a class="launch-card movie" href="?page=library&type=movie"><span class="launch-kicker">Movies</span><strong><?= (int)$mediaCounts['movie'] ?></strong><small><?= (int)$pendingCounts['movie'] ?> unwatched · <?= (int)$watchedCounts['movie'] ?> watched</small></a><a class="launch-card series" href="?page=library&type=series"><span class="launch-kicker">TV Shows</span><strong><?= (int)$mediaCounts['series'] ?></strong><small><?= (int)$pendingCounts['series'] ?> unwatched · <?= (int)$watchedCounts['series'] ?> watched</small></a></div><div class="actions launch-extra"><a class="btn primary" href="?page=edit">Add title</a><a class="btn ghost" href="?page=imports">Import database</a></div></section>
    <?php if($notices): ?><section class="panel alert"><div class="split"><h2>Attention</h2><form method="post" action="?page=mark_notifications"><input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>"><button class="btn ghost">Mark read</button></form></div><?php foreach($notices as $n): ?><a class="notice-row" href="?page=item&id=<?= (int)$n['media_id'] ?>"><strong><?= h($n['title']) ?></strong><span><?= h($n['body']) ?></span></a><?php endforeach; ?></section><?php endif; ?>
    <section class="panel"><div class="split"><h2>Coming up</h2><a href="?page=calendar">Calendar</a></div><div class="cards"><?php foreach($up as $item) card($item); ?></div></section>
  <?php elseif ($page === 'library'):
    $status = $_GET['status'] ?? ''; $type = $_GET['type'] ?? ''; $q = trim($_GET['q'] ?? '');
    if (!in_array($type, ['movie','series'], true)): ?>
      <section class="app-launch compact"><div class="launch-mark"><span></span><img src="assets/icon.png?v=106" alt=""></div><div class="launch-copy"><h1>Choose Library</h1><p>Movies and TV Shows are kept as separate views.</p></div><div class="launch-actions"><a class="launch-card movie" href="?page=library&type=movie"><span class="launch-kicker">Movies</span><strong>Browse</strong><small>Watchlist, watched and ratings</small></a><a class="launch-card series" href="?page=library&type=series"><span class="launch-kicker">TV Shows</span><strong>Browse</strong><small>Episodes, seasons and reminders</small></a></div></section>
    <?php else:
    $where = ["user_id=?","type=?"]; $params=[(int)$u['id'],$type];
    if (in_array($status, ['watchlist','watched'], true)) { $where[]='status=?'; $params[]=$status; }
    if ($q !== '') { $where[]='title LIKE ?'; $params[]='%'.$q.'%'; }
    $heading = $type === 'series' ? 'TV Shows' : 'Movies';
    $stmt=$pdo->prepare("SELECT * FROM media_items WHERE ".implode(' AND ',$where)." ORDER BY updated_at DESC, id DESC"); $stmt->execute($params); $items=$stmt->fetchAll(); ?>
    <section class="split page-head"><div><p class="eyebrow"><?= h($heading) ?></p><h1><?= h($heading) ?></h1></div><div class="actions"><a class="btn primary" href="?page=edit&type=<?= h($type) ?>">Add <?= $type === 'series' ? 'TV show' : 'movie' ?></a></div></section>
    <form class="filters separated"><input name="page" type="hidden" value="library"><input name="type" type="hidden" value="<?= h($type) ?>"><input name="q" value="<?= h($q) ?>" placeholder="Search <?= h(strtolower($heading)) ?>"><select name="status"><option value="">All <?= h(strtolower($heading)) ?></option><option value="watchlist" <?= $status==='watchlist'?'selected':'' ?>>Unwatched</option><option value="watched" <?= $status==='watched'?'selected':'' ?>>Watched</option></select><button class="btn ghost">Filter</button></form>
    <form method="post" action="?page=bulk_items" class="bulk-form" data-selection-form><input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>"><input type="hidden" name="type" value="<?= h($type) ?>"><div class="bulk-bar"><button class="btn ghost" type="button" data-selection-toggle>Select titles</button><div class="bulk-controls"><label class="check"><input type="checkbox" data-select-all> Select all</label><div class="actions"><button class="btn ghost" type="button" data-selection-cancel>Cancel</button><button class="btn ghost" name="bulk_action" value="mark_unwatched">Mark unwatched</button><button class="btn primary" name="bulk_action" value="mark_watched">Mark watched</button></div></div></div><div class="cards selectable"><?php foreach($items as $item) selectable_card($item); ?></div></form>
    <?php endif; ?>
  <?php elseif ($page === 'calendar'):
    $stmt=$pdo->prepare("SELECT * FROM media_items WHERE user_id=? AND (release_date IS NOT NULL OR next_episode_date IS NOT NULL) ORDER BY COALESCE(next_episode_date, release_date) ASC"); $stmt->execute([(int)$u['id']]); ?>
    <section class="panel"><h1>Release Calendar</h1><div class="timeline"><?php foreach($stmt as $item): $date=$item['type']==='series' && $item['next_episode_date'] ? $item['next_episode_date'] : $item['release_date']; ?><a href="?page=item&id=<?= (int)$item['id'] ?>"><time><?= $date ? date('d/m/Y', strtotime($date)) : '' ?></time><strong><?= h($item['title']) ?></strong><span><?= h($item['type']) ?> · <?= h(status_label($item['status'])) ?></span></a><?php endforeach; ?></div></section>
  <?php elseif ($page === 'item'):
    $stmt=$pdo->prepare("SELECT * FROM media_items WHERE id=? AND user_id=?"); $stmt->execute([(int)($_GET['id'] ?? 0),(int)$u['id']]); $item=$stmt->fetch(); if(!$item){ echo '<section class="panel">Not found.</section>'; } else { ?>
      <section class="detail"><div class="poster"><?= poster($item) ?></div><div><p class="eyebrow"><?= h($item['type']) ?> · <?= h(status_label($item['status'])) ?></p><h1><?= h($item['title']) ?></h1><p><?= nl2br(h($item['overview'])) ?></p><div class="meta"><span>Your rating <?= $item['rating'] === null ? '-' : (int)$item['rating'].'/10' ?></span><span>IMDb <?= h($item['imdb_rating'] ?: '-') ?></span><span>Rotten Tomatoes <?= h($item['rotten_tomatoes_rating'] ?: '-') ?></span><span>Metacritic <?= h($item['metacritic_rating'] ?: '-') ?></span><span>TMDB <?= h($item['tmdb_rating'] ?: '-') ?></span><span>Release <?= $item['release_date'] ? date('d/m/Y', strtotime($item['release_date'])) : '-' ?></span><span>Next episode <?= $item['next_episode_date'] ? date('d/m/Y', strtotime($item['next_episode_date'])) : '-' ?></span><span>S<?= (int)$item['current_season'] ?> E<?= (int)$item['current_episode'] ?></span></div><?php $cast=json_decode($item['cast_json'] ?? '[]', true); if(is_array($cast) && $cast): ?><h2>Cast</h2><div class="cast-grid"><?php foreach(array_slice($cast,0,12) as $person): ?><div class="cast-card"><?php if(!empty($person['profile_url'])): ?><img src="<?= h($person['profile_url']) ?>" alt=""><?php endif; ?><strong><?= h($person['name'] ?? '') ?></strong><span><?= h($person['character'] ?? '') ?></span></div><?php endforeach; ?></div><?php endif; ?><div class="actions"><?php if(($u['role'] ?? 'user') === 'admin'): ?><form method="post" action="?page=enrich_item"><input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= (int)$item['id'] ?>"><button class="btn ghost">Grab metadata</button></form><?php endif; ?><a class="btn primary" href="?page=edit&id=<?= (int)$item['id'] ?>">Edit</a><form method="post" action="?page=delete_item" onsubmit="return confirm('Delete this title?');"><input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= (int)$item['id'] ?>"><button class="btn danger">Delete</button></form></div></div></section>
    <?php } ?>
  <?php elseif ($page === 'edit'):
    $defaultType = ($_GET['type'] ?? '') === 'series' ? 'series' : 'movie';
    $item = ['id'=>0,'type'=>$defaultType,'title'=>'','overview'=>'','poster_url'=>'','status'=>'watchlist','release_date'=>'','next_episode_date'=>'','current_season'=>0,'current_episode'=>0,'total_seasons'=>'','total_episodes'=>'','rating'=>'','notify_release'=>0,'notify_episode'=>0,'notes'=>''];
    if (!empty($_GET['id'])) { $stmt=$pdo->prepare("SELECT * FROM media_items WHERE id=? AND user_id=?"); $stmt->execute([(int)$_GET['id'],(int)$u['id']]); $item=$stmt->fetch() ?: $item; } ?>
    <section class="panel"><h1><?= $item['id'] ? 'Edit title' : 'Add title' ?></h1><form method="post" action="?page=save_item" class="form-grid wide"><input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= (int)$item['id'] ?>">
      <label>Title<input name="title" required value="<?= h($item['title']) ?>"></label><label>Type<select name="type"><option value="movie" <?= $item['type']==='movie'?'selected':'' ?>>Movie</option><option value="series" <?= $item['type']==='series'?'selected':'' ?>>Series</option></select></label>
      <label>Status<select name="status"><option value="watchlist" <?= $item['status']!=='watched'?'selected':'' ?>>Unwatched</option><option value="watched" <?= $item['status']==='watched'?'selected':'' ?>>Watched</option></select></label><label>Rating 0-10<input name="rating" type="number" min="0" max="10" value="<?= h($item['rating']) ?>"></label>
      <label>Movie release date<input name="release_date" type="date" value="<?= h($item['release_date']) ?>"></label><label>Next episode date<input name="next_episode_date" type="date" value="<?= h($item['next_episode_date']) ?>"></label>
      <label>Current season<input name="current_season" type="number" min="0" value="<?= h($item['current_season']) ?>"></label><label>Current episode<input name="current_episode" type="number" min="0" value="<?= h($item['current_episode']) ?>"></label>
      <label>Total seasons<input name="total_seasons" type="number" min="0" value="<?= h($item['total_seasons']) ?>"></label><label>Total episodes<input name="total_episodes" type="number" min="0" value="<?= h($item['total_episodes']) ?>"></label>
      <label class="full">Poster URL<input name="poster_url" value="<?= h($item['poster_url']) ?>"></label><label class="full">Overview<textarea name="overview"><?= h($item['overview']) ?></textarea></label>
      <label class="check"><input type="checkbox" name="notify_release" <?= $item['notify_release']?'checked':'' ?>> Notify me when movie is out</label><label class="check"><input type="checkbox" name="notify_episode" <?= $item['notify_episode']?'checked':'' ?>> Notify me when new episode is out</label>
      <label class="full">Notes<textarea name="notes"><?= h($item['notes']) ?></textarea></label><button class="btn primary">Save title</button></form></section>
  <?php elseif ($page === 'imports'):
    $accountsStmt=$pdo->prepare("SELECT * FROM source_accounts WHERE user_id=? ORDER BY provider"); $accountsStmt->execute([(int)$u['id']]); $accounts=$accountsStmt->fetchAll();
    $runsStmt=$pdo->prepare("SELECT * FROM import_runs WHERE user_id=? ORDER BY id DESC LIMIT 10"); $runsStmt->execute([(int)$u['id']]); $runs=$runsStmt->fetchAll(); ?>
    <?php $traktAccount = null; foreach($accounts as $a) if($a['provider']==='trakt') $traktAccount = $a; ?>
    <section class="admin-grid imports-grid">
      <div class="admin-card feature-card">
        <div class="admin-card-head"><div><span class="eyebrow">Direct sync</span><h1>Trakt import</h1></div><span class="status-pill"><?= app_setting($pdo,'trakt_client_id','') ? 'API ready' : 'Needs Client ID' ?></span></div>
        <p class="muted">Enter your Trakt username to pull watched movies, watched shows, watchlist and ratings. Private profiles need an OAuth access token from Trakt.</p>
        <form method="post" class="form-grid">
          <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
          <label>Trakt username<input name="trakt_username" value="<?= h($traktAccount['external_username'] ?? '') ?>" placeholder="your-trakt-name"></label>
          <label>OAuth access token, optional<input name="trakt_access_token" value="<?= h($traktAccount['access_token'] ?? '') ?>" placeholder="Only needed for private Trakt accounts"></label>
          <button name="import_trakt" value="1" class="btn primary">Import from Trakt</button>
        </form>
      </div>
      <div class="admin-card">
        <div class="admin-card-head"><div><span class="eyebrow">Export files</span><h2>Hobi and CineTrak</h2></div></div>
        <p class="muted">Hobi and CineTrak do not expose a reliable public username/password import API. Export your files from those apps, then upload them here.</p>
        <form method="post" enctype="multipart/form-data" class="form-grid">
          <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
          <label>Source<select name="provider"><option value="cinetrak">CineTrak</option><option value="trakt">Trakt export</option><option value="hobi">Hobi export</option></select></label>
          <label>Export type<select name="import_type"><option value="generic_auto">Generic / auto-detect</option><option value="cinetrak_watched_movies">CineTrak - Watched history (movies)</option><option value="cinetrak_watched_episodes">CineTrak - Watched history (episodes)</option><option value="cinetrak_ratings_movies">CineTrak - Ratings (movies)</option><option value="cinetrak_ratings_episodes">CineTrak - Ratings (episodes)</option><option value="cinetrak_watchlist_movies">CineTrak - Watchlist (movies)</option><option value="cinetrak_watching_shows">CineTrak - Watching / watchlist (shows)</option></select></label>
          <input type="file" name="import_file" accept=".json,.csv,.zip,.db,.sqlite,.sqlite3" required>
          <button class="btn primary">Import database file</button>
        </form>
      </div>
    </section>
    <section class="panel"><h2>Connected sources</h2><?php foreach($accounts as $a): ?><div class="row"><strong><?= h(ucfirst($a['provider'])) ?></strong><span><?= h($a['external_username']) ?></span></div><?php endforeach; ?><h2>Recent imports</h2><?php foreach($runs as $r): ?><div class="row"><strong><?= h($r['provider']) ?></strong><span><?= h($r['summary']) ?></span></div><?php endforeach; ?></section>
    <section class="panel danger-zone"><h2>Clear CineBase library</h2><p class="muted">This removes your imported titles, watch states, import history and notifications so you can import again cleanly. Your account and saved source details stay in place.</p><form method="post" action="?page=clear_library" class="form-grid narrow" onsubmit="return confirm('Clear your CineBase library and import history? This cannot be undone.');"><input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>"><label>Current password<input name="clear_password" type="password" required></label><label>Type CLEAR<input name="clear_confirm" autocomplete="off" required></label><button class="btn danger">Clear my library</button></form></section>
  <?php elseif ($page === 'settings'):
    $setupSecret = $_SESSION['twofa_setup_secret'] ?? '';
    $otpauth = $setupSecret ? 'otpauth://totp/CineBase:' . rawurlencode($u['email']) . '?secret=' . rawurlencode($setupSecret) . '&issuer=CineBase&algorithm=SHA1&digits=6&period=30' : '';
  ?>
    <section class="panel narrow"><h1>Settings</h1><form method="post" class="form-grid"><input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>"><label>Name<input name="name" value="<?= h($u['name']) ?>"></label><label>Email<input name="email" type="email" value="<?= h($u['email']) ?>"></label><label class="check"><input type="checkbox" name="notify_app" <?= $u['notify_app']?'checked':'' ?>> App/web popup notifications</label><label class="check"><input type="checkbox" name="notify_email" <?= $u['notify_email']?'checked':'' ?>> Email notifications</label><label>Current password<input name="current_password" type="password"></label><label>New password<input name="new_password" type="password"></label><label>Confirm new password<input name="new_password_confirm" type="password"></label><button class="btn primary">Save settings</button></form></section>
    <section class="panel narrow">
      <h2>Two-factor authentication</h2>
      <?php if (!empty($u['two_factor_enabled_at'])): ?>
        <p class="muted">2FA is enabled. Browsers that pass 2FA are trusted for about three weeks.</p>
        <form method="post" class="form-grid">
          <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
          <label>Current password<input name="current_password" type="password" required></label>
          <button class="btn danger" name="disable_2fa" value="1">Disable 2FA</button>
        </form>
      <?php elseif ($setupSecret): ?>
        <p class="muted">Scan the QR code, then enter a 6-digit code.</p>
        <img class="qr" src="<?= h(qr_url($otpauth)) ?>" alt="CineBase 2FA QR code">
        <form method="post" class="form-grid">
          <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
          <label>Authenticator code<input name="code" inputmode="numeric" autocomplete="one-time-code" required></label>
          <button class="btn primary" name="confirm_2fa" value="1">Enable 2FA</button>
        </form>
        <p class="muted">Manual secret: <code><?= h($setupSecret) ?></code></p>
      <?php else: ?>
        <p class="muted">Protect your account with an authenticator code when signing in.</p>
        <form method="post"><input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>"><button class="btn primary" name="start_2fa" value="1">Set up 2FA</button></form>
      <?php endif; ?>
    </section>
  <?php elseif ($page === 'admin'):
    require_admin();
    $users=$pdo->query("SELECT u.*, COUNT(m.id) titles FROM users u LEFT JOIN media_items m ON m.user_id=u.id GROUP BY u.id ORDER BY u.created_at DESC")->fetchAll();
    $total=(int)$pdo->query("SELECT COUNT(*) FROM media_items")->fetchColumn();
    $movies=(int)$pdo->query("SELECT COUNT(*) FROM media_items WHERE type='movie'")->fetchColumn();
    $shows=(int)$pdo->query("SELECT COUNT(*) FROM media_items WHERE type='series'")->fetchColumn();
    $needsMeta=(int)$pdo->query("SELECT COUNT(*) FROM media_items WHERE metadata_refreshed_at IS NULL OR poster_url IS NULL OR poster_url='' OR cast_json IS NULL")->fetchColumn();
    $unseen=(int)$pdo->query("SELECT COUNT(*) FROM notifications WHERE seen_at IS NULL")->fetchColumn();
    $verified=count(array_filter($users, fn($row) => !empty($row['email_verified_at'])));
  ?>
    <section class="admin-hero">
      <div>
        <span class="eyebrow">CineBase control room</span>
        <h1>Admin Panel</h1>
        <p>Manage metadata APIs, imports, users and library maintenance from one cleaner workspace.</p>
      </div>
      <form method="post" action="?page=enrich_library" class="admin-hero-action">
        <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
        <input type="hidden" name="return_page" value="admin">
        <button class="btn primary">Grab next metadata batch</button>
        <small>Processes 8 titles per click to avoid timeouts.</small>
      </form>
    </section>
    <section class="stats admin-stats">
      <a><span>Users</span><strong><?= count($users) ?></strong><small><?= $verified ?> verified</small></a>
      <a><span>Total titles</span><strong><?= $total ?></strong><small><?= $movies ?> movies · <?= $shows ?> shows</small></a>
      <a><span>Metadata queue</span><strong><?= $needsMeta ?></strong><small>Need posters, cast or ratings</small></a>
      <a><span>Unseen alerts</span><strong><?= $unseen ?></strong><small>Release notifications</small></a>
    </section>
    <section class="admin-grid">
      <div class="admin-card">
        <div class="admin-card-head"><div><span class="eyebrow">Metadata</span><h2>API Keys</h2></div><span class="status-pill"><?= app_setting($pdo,'tmdb_api_key','') ? 'TMDB set' : 'TMDB missing' ?></span></div>
        <form method="post" class="form-grid">
          <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
          <label>TMDB API key<input name="tmdb_api_key" value="<?= h(app_setting($pdo,'tmdb_api_key','')) ?>" autocomplete="off"></label>
          <label>OMDb API key<input name="omdb_api_key" value="<?= h(app_setting($pdo,'omdb_api_key','')) ?>" autocomplete="off"></label>
          <label>Trakt Client ID<input name="trakt_client_id" value="<?= h(app_setting($pdo,'trakt_client_id','')) ?>" autocomplete="off"></label>
          <p class="muted">TMDB grabs posters, cast, overview and TMDB scores. OMDb adds IMDb, Rotten Tomatoes and Metacritic ratings. Trakt Client ID enables direct Trakt imports.</p>
          <button name="save_tmdb" class="btn primary">Save API settings</button>
        </form>
      </div>
      <div class="admin-card">
        <div class="admin-card-head"><div><span class="eyebrow">Maintenance</span><h2>Metadata Queue</h2></div><span class="status-pill"><?= $needsMeta ?> pending</span></div>
        <p class="muted">The batch tool updates a small set each run, which keeps the page responsive even if TMDB or OMDb is slow.</p>
        <form method="post" action="?page=enrich_library" class="admin-tool">
          <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
          <input type="hidden" name="return_page" value="admin">
          <button class="btn ghost">Grab posters, ratings and cast</button>
        </form>
        <div class="admin-note">Titles with no poster, no cast, or no refresh date are selected first.</div>
      </div>
    </section>
    <section class="admin-card user-admin-card">
      <div class="admin-card-head"><div><span class="eyebrow">Access</span><h2>Registered Users</h2></div><span class="status-pill"><?= count($users) ?> accounts</span></div>
      <div class="admin-users">
      <?php foreach($users as $user): ?>
        <form method="post" class="admin-user">
          <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
          <input type="hidden" name="user_id" value="<?= (int)$user['id'] ?>">
          <div class="admin-user-main">
            <strong><?= h($user['name']) ?></strong>
            <span><?= h($user['email']) ?></span>
            <small><?= (int)$user['titles'] ?> titles · <?= $user['email_verified_at'] ? 'verified' : 'not verified' ?></small>
          </div>
          <select name="role"><option value="user" <?= $user['role']==='user'?'selected':'' ?>>User</option><option value="admin" <?= $user['role']==='admin'?'selected':'' ?>>Admin</option></select>
          <label class="check"><input type="checkbox" name="email_verified" <?= $user['email_verified_at']?'checked':'' ?>> Verified</label>
          <label class="check"><input type="checkbox" name="notify_app" <?= $user['notify_app']?'checked':'' ?>> App</label>
          <label class="check"><input type="checkbox" name="notify_email" <?= $user['notify_email']?'checked':'' ?>> Email</label>
          <div class="admin-user-actions"><button name="save_user" class="btn ghost">Save</button><button name="delete_user" class="btn danger" onclick="return confirm('Delete this user?');">Delete</button></div>
        </form>
      <?php endforeach; ?>
      </div>
    </section>
  <?php endif; ?>
<?php endif;
footer_view();

function poster(array $item): string {
  if (!empty($item['poster_url'])) return '<img src="'.h($item['poster_url']).'" alt="">';
  return '<div class="poster-fallback">'.h(substr($item['title'],0,1)).'</div>';
}

function status_label(string $status): string {
  return $status === 'watched' ? 'Watched' : 'Unwatched';
}

function selectable_card(array $item): void { ?>
  <div class="select-card">
    <label class="select-box"><input type="checkbox" name="item_ids[]" value="<?= (int)$item['id'] ?>"><span>Select</span></label>
    <?php card($item); ?>
  </div>
<?php }

function card(array $item): void { ?>
  <a class="card" href="?page=item&id=<?= (int)$item['id'] ?>"><div class="thumb"><?= poster($item) ?></div><div><span><?= h($item['type']) ?> · <?= h(status_label($item['status'])) ?></span><strong><?= h($item['title']) ?></strong><small><?php if($item['type']==='series'): ?>S<?= (int)$item['current_season'] ?> E<?= (int)$item['current_episode'] ?><?php else: ?><?= $item['release_date'] ? date('d/m/Y', strtotime($item['release_date'])) : 'No date' ?><?php endif; ?></small></div></a>
<?php }
?>
