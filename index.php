<?php
// Bitcoin Voyage Statistik – Dashboard (passwortgeschützt)
require __DIR__ . '/lib.php';
session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => !empty($_SERVER['HTTPS']), 'httponly' => true, 'samesite' => 'Strict']);
session_start();
header('Cache-Control: no-store'); header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; form-action 'self'; connect-src 'self'; frame-ancestors 'none'");
$cfg = bv_cfg(); $msg = '';
if (!$cfg && isset($_POST['neu'])) {                       // Ersteinrichtung: Passwort festlegen
  $pw = (string)$_POST['neu'];
  if (strlen($pw) < 12 || $pw !== ($_POST['neu2'] ?? '')) $msg = 'Mindestens 12 Zeichen, beide Felder gleich.';
  else { bv_save(['hash' => password_hash($pw, PASSWORD_DEFAULT)]); session_regenerate_id(true); $_SESSION['ok'] = 1; header('Location: ./'); exit; }
}
// Login-Sperre: nach 5 Fehlversuchen 15 Minuten gesperrt (ohne IP-Speicherung, gilt für alle)
$lf = bv_dir() . '/login.json'; $lk = json_decode((string)@file_get_contents($lf), true) ?: ['n' => 0, 'u' => 0];
if ($cfg && isset($_POST['pw'])) {
  if ($lk['u'] > time()) $msg = 'Zu viele Fehlversuche. Bitte in ' . ceil(($lk['u'] - time()) / 60) . ' Min. erneut versuchen.';
  elseif (password_verify((string)$_POST['pw'], $cfg['hash']) && (empty($cfg['totp']) || bv_totp_ok($cfg['totp'], $_POST['code'] ?? ''))) { @unlink($lf); session_regenerate_id(true); $_SESSION['ok'] = 1; header('Location: ./'); exit; }
  else { $lk['n']++; if ($lk['n'] >= 5) $lk = ['n' => 0, 'u' => time() + 900]; @file_put_contents($lf, json_encode($lk), LOCK_EX);
    sleep(2); $msg = $lk['u'] > time() ? 'Zu viele Fehlversuche. Login für 15 Minuten gesperrt.' : 'Passwort oder Code falsch. Noch ' . (5 - $lk['n']) . ' Versuche.'; }
}
if (isset($_GET['logout'])) { $_SESSION = []; session_destroy(); header('Location: ./'); exit; }
$in = $cfg && !empty($_SESSION['ok']);
if ($in) $selfuntil = bv_self_mark();   // eingeloggt = dieses Gerät 24 h nicht mitzählen
if ($in && !isset($_GET['csv'])) { require_once __DIR__ . '/logs.php'; $logmsg = bv_logs_run(); }   // Server-Protokolle beim Öffnen frisch auswerten
if ($in && empty($_SESSION['tok'])) $_SESSION['tok'] = bin2hex(random_bytes(16));
$note = '';
if ($in && isset($_POST['act']) && hash_equals($_SESSION['tok'], (string)($_POST['tok'] ?? ''))) {   // Einstellungen
  if ($_POST['act'] === 'del') {
    $w = $_POST['was'] ?? '';
    if (trim((string)($_POST['ok'] ?? '')) !== 'LÖSCHEN') $note = '❌ Bitte zur Bestätigung LÖSCHEN eintippen.';
    else { $db = bv_db();
      if ($w === 'heute') $db->prepare('DELETE FROM hits WHERE day=?')->execute([date('Y-m-d')]);
      elseif ($w === 'alles') { $db->exec('DELETE FROM hits; DELETE FROM titles;'); $db->exec('VACUUM'); }
      $sf = bv_dir() . '/logs.json'; $lst = json_decode((string)@file_get_contents($sf), true) ?: []; $lst['reset'] = time(); file_put_contents($sf, json_encode($lst), LOCK_EX);   // gelöscht bleibt gelöscht (Besucherzahl wird nicht aus alten Protokollen neu berechnet)
      $note = $w === 'heute' ? '✅ Die Zahlen von heute wurden gelöscht.' : '✅ Alle Statistikdaten wurden gelöscht.'; }
  } elseif ($_POST['act'] === 'pw') {
    $n = (string)($_POST['neu'] ?? '');
    if (!password_verify((string)($_POST['alt'] ?? ''), $cfg['hash'])) { sleep(2); $note = '❌ Altes Passwort falsch.'; }
    elseif (strlen($n) < 12 || $n !== ($_POST['neu2'] ?? '')) $note = '❌ Neues Passwort: mindestens 12 Zeichen, beide Felder gleich.';
    else { bv_save(['hash' => password_hash($n, PASSWORD_DEFAULT)] + $cfg); $note = '✅ Passwort geändert.'; }
  } elseif ($_POST['act'] === 'tf_on' && empty($cfg['totp']) && !empty($_SESSION['tfs'])) {      // 2-Faktor einschalten
    if (bv_totp_ok($_SESSION['tfs'], $_POST['code'] ?? '')) { bv_save($cfg + ['totp' => $_SESSION['tfs']]); unset($_SESSION['tfs']); $note = '✅ 2-Faktor ist an. Ab jetzt brauchst du beim Login zusätzlich den Code aus der App.'; }
    else $note = '❌ Code falsch. Prüfe, ob die Uhrzeit am Handy stimmt, und versuche den nächsten Code.';
  } elseif ($_POST['act'] === 'tf_off' && !empty($cfg['totp'])) {                                 // 2-Faktor ausschalten
    if (bv_totp_ok($cfg['totp'], $_POST['code'] ?? '')) { unset($cfg['totp']); bv_save($cfg); $note = '✅ 2-Faktor ist aus.'; } else { sleep(2); $note = '❌ Code falsch.'; }
  }
  $_SESSION['note'] = $note; header('Location: ./' . (isset($_GET['r']) ? '?r=' . (int)$_GET['r'] : '') . '#note'); exit;
}
if (!empty($_SESSION['note'])) { $note = $_SESSION['note']; unset($_SESSION['note']); }
if ($in && isset($_GET['live'])) {                         // Live-Werte für heute (alle 60 s abgefragt)
  $db = bv_db(); $d = date('Y-m-d'); $q = $db->prepare("SELECT kind,k,n FROM hits WHERE day=? AND kind IN ('pv','visit','uniq')"); $q->execute([$d]);
  $o = ['pv' => 0, 'visit' => 0, 'uniq' => 0]; foreach ($q->fetchAll(PDO::FETCH_NUM) as [$kd, $k, $n]) $o[$kd] = (int)$n;
  header('Content-Type: application/json'); echo json_encode($o + ['t' => date('H:i')]); exit;
}
if ($in && isset($_GET['csv'])) {                          // Export als CSV (Excel-tauglich, Semikolon)
  $n = max(1, min(3650, (int)($_GET['r'] ?? 30))); $f = date('Y-m-d', strtotime('-' . ($n - 1) . ' days')); $db = bv_db();
  header('Content-Type: text/csv; charset=utf-8'); header('Content-Disposition: attachment; filename="bitcoinvoyage-statistik-' . date('Y-m-d') . '.csv"');
  $o = fopen('php://output', 'w'); fwrite($o, "\xEF\xBB\xBF"); fputcsv($o, ['Datum', 'Art', 'Schlüssel', 'Anzahl'], ';');
  $q = $db->prepare('SELECT day,kind,k,n FROM hits WHERE day >= ? ORDER BY day,kind,n DESC'); $q->execute([$f]);
  $art = ['pv' => 'Aufrufe', 'visit' => 'Besuche', 'page' => 'Seite', 'ref' => 'Herkunft', 'camp' => 'Kampagne', 'dev' => 'Gerät', 'lang' => 'Sprache', 'ev' => 'Ereignis', 'hour' => 'Stunde', 'uniq' => 'Besucher (Geräte)'];
  foreach ($q->fetchAll(PDO::FETCH_NUM) as [$d, $kd, $k, $n2]) fputcsv($o, [$d, $art[$kd] ?? $kd, $k, $n2], ';'); exit;
}
?><!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Bitcoin Voyage · Statistik</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Crect width='16' height='16' rx='4' fill='%23f7931a'/%3E%3Cpath d='M3 12V8m3.3 4V5m3.4 7V7M13 12V3' stroke='%230b0f2a' stroke-width='2' stroke-linecap='round'/%3E%3C/svg%3E">
<style>
:root{--bg:#0b0f2a;--card:#141a3d;--line:#262f63;--ink:#eef1ff;--muted:#98a0cc;--gold:#f7931a;--sea:#5fd3c8;--pink:#ff7aa8}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1200px 500px at 80% -10%,#1c2a6b55,transparent),var(--bg);color:var(--ink);font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;min-height:100vh}
.w{max-width:1120px;margin:0 auto;padding:18px 14px 40px}
header{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:16px}
header h1{font-size:20px;margin:0;flex:1;min-width:180px;font-weight:900;letter-spacing:-.01em}header h1 span{color:var(--gold)}
.rg{display:flex;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:3px}
.rg a{color:var(--muted);text-decoration:none;padding:6px 11px;border-radius:9px;font-weight:700;font-size:13px}
.rg a.on{background:var(--gold);color:#1b1200}
.out{color:var(--muted);font-size:13px;text-decoration:none;padding:6px 8px}
.kpi{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-bottom:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:14px 16px;min-width:0}
.kpi small{display:block;color:var(--muted);font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.06em}
.kpi b{display:block;font-size:28px;font-weight:900;line-height:1.15;margin-top:2px;font-variant-numeric:tabular-nums}
.bars{display:flex;align-items:flex-end;gap:3px;height:90px;margin:6px 0 4px}.bars div{flex:1;height:100%;display:flex;flex-direction:column;justify-content:flex-end;align-items:center}.bars u{display:block;width:100%;min-height:2px;border-radius:3px 3px 0 0;background:#5fd3c866}.bars u.top{background:var(--gold)}.bars small{font-size:10px;color:var(--muted);height:13px;line-height:13px}
.rate{margin:0 0 8px;color:var(--muted);font-size:13px}.rate b{color:var(--ink)}
.kpi i{font-style:normal;font-size:12px;color:var(--muted)} .kpi .up{color:#5fe39a}.kpi .dn{color:var(--pink)}
h2{font-size:14px;margin:0 0 10px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;display:flex;align-items:center;gap:8px}
h2 .lg{margin-left:auto;display:flex;gap:12px;text-transform:none;letter-spacing:0;font-weight:600;font-size:12px}
.lg i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:5px;vertical-align:-1px}
.chart{position:relative}.chart svg{display:block;width:100%;height:230px}
.tip{position:absolute;pointer-events:none;background:#0b0f2aee;border:1px solid var(--line);border-radius:10px;padding:7px 10px;font-size:13px;white-space:nowrap;transform:translate(-50%,-110%);display:none}
.grid{display:grid;grid-template-columns:1.4fr 1fr;gap:12px;margin-top:12px;align-items:start}.grid3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-top:12px}
.row{position:relative;display:flex;gap:10px;align-items:center;padding:7px 10px;border-radius:9px;margin-bottom:4px;overflow:hidden}
.row u{position:absolute;inset:0 auto 0 0;background:linear-gradient(90deg,#f7931a33,#f7931a14);border-radius:9px}
.row.s u{background:linear-gradient(90deg,#5fd3c833,#5fd3c814)}
.row span{position:relative;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row span em{display:block;font-style:normal;color:var(--muted);font-size:12px;overflow:hidden;text-overflow:ellipsis}
.row b{position:relative;font-variant-numeric:tabular-nums}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}.chips button{background:transparent;border:1px solid var(--line);color:var(--muted);border-radius:99px;padding:4px 10px;font:600 12px inherit;cursor:pointer}
.chips button.on{border-color:var(--gold);color:var(--gold)}
.empty{color:var(--muted);font-size:13px;padding:6px 2px}
.donut{display:flex;align-items:center;gap:14px}.donut svg{flex:none;width:96px;height:96px}.donut ul{list-style:none;margin:0;padding:0;font-size:14px}.donut li{margin:3px 0}
.more{background:none;border:0;color:var(--gold);font:700 13px inherit;cursor:pointer;padding:6px 10px}
.login{max-width:360px;margin:12vh auto;text-align:center}.login input{width:100%;padding:12px;border-radius:12px;border:1px solid var(--line);background:var(--bg);color:var(--ink);font-size:16px;margin:6px 0}
.login button{width:100%;padding:12px;border:0;border-radius:12px;background:var(--gold);color:#1b1200;font-weight:900;font-size:16px;margin-top:6px;cursor:pointer}.err{color:var(--pink)}
.set{margin-top:12px}.set summary{cursor:pointer;list-style:none}.set summary::-webkit-details-marker{display:none}.sf{display:flex;flex-direction:column;gap:8px;margin-top:14px;max-width:420px}.sf h3{margin:6px 0 0;font-size:16px}.muted{color:var(--muted);margin:0;font-size:13px}
.sf label{display:flex;gap:8px;align-items:center}.sf input:not([type=radio]){padding:11px;border-radius:12px;border:1px solid var(--line);background:var(--bg);color:var(--ink);font-size:16px}
.sf button{padding:11px;border:0;border-radius:12px;background:var(--gold);color:#1b1200;font-weight:900;font-size:15px;cursor:pointer}.sf .danger{background:var(--pink);color:#2a0010}.note{margin-top:12px;font-weight:700}
.live{margin:-6px 0 12px;color:var(--muted);font-size:12px}.live i{display:inline-block;width:8px;height:8px;border-radius:50%;background:#5fe39a;margin-right:4px;animation:pl 2s infinite}@keyframes pl{50%{opacity:.3}}.empty b{color:var(--ink)}
footer{color:var(--muted);font-size:12px;text-align:center;margin-top:22px}
@media(max-width:860px){.kpi{grid-template-columns:repeat(2,minmax(0,1fr))}.grid,.grid3{grid-template-columns:minmax(0,1fr)}}
@media(max-width:360px){.kpi b{font-size:23px}.rg a{padding:6px 8px}}
</style></head><body><div class="w">
<?php if (!$in): ?>
<form class="login card" method="post"><h1 style="margin:4px 0 2px;font-size:22px">📊 Bitcoin <span style="color:var(--gold)">Voyage</span></h1>
<?php if (!$cfg): ?><p>Erster Start: Lege dein Dashboard-Passwort fest.</p>
<input type="password" name="neu" placeholder="Neues Passwort (mind. 12 Zeichen)" autocomplete="new-password" required><input type="password" name="neu2" placeholder="Passwort wiederholen" autocomplete="new-password" required><button>Festlegen</button>
<?php else: ?><p style="color:var(--muted)">Statistik</p><input type="password" name="pw" placeholder="Passwort" autocomplete="current-password" required autofocus><?php if (!empty($cfg['totp'])): ?><input name="code" placeholder="6-stelliger Code aus der App" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required><?php endif; ?><button>Anmelden</button><?php endif; ?>
<?php if ($msg): ?><p class="err"><?= h($msg) ?></p><?php endif; ?></form>
<?php else:
$R = [7 => '7 T', 30 => '30 T', 90 => '90 T', 365 => '1 J']; $days = (int)($_GET['r'] ?? 30); if (!isset($R[$days])) $days = 30;
$to = new DateTime('today'); $from = (clone $to)->modify('-' . ($days - 1) . ' days'); $f = $from->format('Y-m-d'); $t = $to->format('Y-m-d');
$pf = (clone $from)->modify("-$days days")->format('Y-m-d'); $pt = (clone $from)->modify('-1 day')->format('Y-m-d');
$db = bv_db();
$q = function($sql, $a) use ($db) { $s = $db->prepare($sql); $s->execute($a); return $s->fetchAll(PDO::FETCH_NUM); };
$sum = function($kind, $k, $a, $b) use ($db) { $s = $db->prepare('SELECT COALESCE(SUM(n),0) FROM hits WHERE kind=? AND k=? AND day BETWEEN ? AND ?'); $s->execute([$kind, $k, $a, $b]); return (int)$s->fetchColumn(); };
$ser = []; for ($d = clone $from; $d <= $to; $d->modify('+1 day')) $ser[$d->format('Y-m-d')] = [0, 0, 0, 0];
foreach ($q("SELECT day,kind,k,n FROM hits WHERE day BETWEEN ? AND ? AND (kind IN ('pv','visit') OR (kind='ev' AND k IN ('nutzer/aktiv-tag','nutzer/neu')))", [$f, $t]) as [$d, $kd, $k, $n])
  $ser[$d][$kd === 'pv' ? 0 : ($kd === 'visit' ? 3 : ($k === 'nutzer/neu' ? 2 : 1))] = (int)$n;
$grp = fn($kind, $lim = 200) => $q("SELECT k,SUM(n) s FROM hits WHERE kind=? AND day BETWEEN ? AND ? GROUP BY k ORDER BY s DESC LIMIT $lim", [$kind, $f, $t]);
$titles = []; foreach ($db->query('SELECT k,t FROM titles')->fetchAll(PDO::FETCH_NUM) as [$k, $tt]) $titles[$k] = $tt;
$ev = $grp('ev', 500);
$data = [
  'days' => $days, 'series' => $ser,
  'pv' => [$sum('pv', '', $f, $t), $sum('pv', '', $pf, $pt)], 'today' => $sum('pv', '', $t, $t),
  'vis' => [$sum('visit', '', $f, $t), $sum('visit', '', $pf, $pt)], 'vtoday' => $sum('visit', '', $t, $t), 'utoday' => $sum('uniq', '', $t, $t), 'uyest' => $sum('uniq', '', (clone $to)->modify('-1 day')->format('Y-m-d'), (clone $to)->modify('-1 day')->format('Y-m-d')), 'uavg' => $sum('uniq', '', $f, $t), 'udays' => (function() use ($db, $f, $t) { $q = $db->prepare("SELECT COUNT(*) FROM hits WHERE kind='uniq' AND day BETWEEN ? AND ?"); $q->execute([$f, $t]); return max(1, (int)$q->fetchColumn()); })(), 'vyest' => $sum('visit', '', (clone $to)->modify('-1 day')->format('Y-m-d'), (clone $to)->modify('-1 day')->format('Y-m-d')),
  'hours' => $grp('hour', 24),
  'act' => [$sum('ev', 'nutzer/aktiv-tag', $t, $t), $sum('ev', 'nutzer/aktiv-woche', (clone $to)->modify('-6 days')->format('Y-m-d'), $t), $sum('ev', 'nutzer/aktiv-monat', $to->format('Y-m-01'), $t)],
  'neu' => [$sum('ev', 'nutzer/neu', $f, $t), $sum('ev', 'nutzer/neu', $pf, $pt)], 'wieder' => $sum('ev', 'nutzer/wiederkehrend', $f, $t),
  'pages' => $grp('page'), 'titles' => $titles, 'refs' => $grp('ref', 30), 'camp' => $grp('camp', 30), 'dev' => $grp('dev'), 'lang' => $grp('lang'), 'ev' => $ev,
];
?>
<header><h1>📊 Bitcoin <span>Voyage</span> · Statistik</h1>
<nav class="rg"><?php foreach ($R as $k => $l): ?><a href="?r=<?= $k ?>" class="<?= $k === $days ? 'on' : '' ?>"><?= $l ?></a><?php endforeach; ?></nav>
<a class="out" href="?csv=1&amp;r=<?= $days ?>">⬇️ CSV</a><a class="out" href="https://bitcoinvoyage.de/?ich=<?= h(bv_owner_token()) ?>" title="Website öffnen; dieses Gerät meldet sich danach bei jedem Besuch selbst ab">🌊 Zur Website</a><a class="out" href="?logout=1">Abmelden</a></header>
<p class="live"><i></i> Live · aktualisiert <span id="lt"><?= date('H:i') ?></span></p>
<section class="kpi" id="kpi"></section>
<section class="card"><h2>Verlauf <span class="lg"><span><i style="background:var(--gold)"></i>Besuche</span><span><i style="background:#f7931a55"></i>Aufrufe</span></span></h2>
<div class="chart" id="ch"><svg id="sv" preserveAspectRatio="none"></svg><div class="tip" id="tip"></div></div></section>
<div class="grid"><section class="card"><h2>Top-Seiten</h2><div class="chips" id="wf"></div><div id="pages"></div></section>
<section class="card"><h2>Herkunft</h2><div id="refs"></div></section></div>
<div class="grid"><section class="card"><h2>🛒 Klicks auf Herstellerlinks</h2><p class="rate" id="krate"></p><div id="klick"></div></section><section class="card"><h2>Geräte</h2><div id="dev"></div></section></div>
<div class="grid"><section class="card"><h2>📣 Kampagnen <span class="lg">Link mit ?von=…</span></h2><div id="camp"></div></section></div>
<div class="grid"><section class="card"><h2>🕐 Wann sind Besucher da? <span class="lg">Seitenaufrufe je Stunde und Wochentag</span></h2><div id="when"></div></section><section class="card"><h2>🔗 Tote Links (404) <span class="lg">Aufgerufene Adressen, die es nicht gibt</span></h2><div id="f404"></div></section></div>
<section class="card" style="margin-top:12px"><h2>👍 Level-Bewertungen <span class="lg">Was gefällt, was nicht? Schlechteste oben</span></h2><div id="bew"></div></section>
<details class="card set"><summary><h2 style="margin:0">🔍 Diagnose: letzte Seitenaufrufe</h2></summary>
<?php $ipn = function_exists('bv_ip') ? bv_ip() : ($_SERVER['REMOTE_ADDR'] ?? ''); $sh = fn($ip) => strpos($ip, ':') !== false ? implode(':', array_slice(explode(':', $ip), 0, 2)) . ':…' : implode('.', array_slice(explode('.', $ip), 0, 2)) . '.…'; ?>
<p class="muted">Dein Gerät hier: IP <?= h($sh($ipn)) ?> · Gerät <?= h(substr(md5((function_exists('bv_net') ? bv_net($ipn) : $ipn) . '|' . ($_SERVER['HTTP_USER_AGENT'] ?? '')), 0, 4)) ?> · REMOTE_ADDR <?= h($sh($_SERVER['REMOTE_ADDR'] ?? '')) ?><?= !empty($_SERVER['HTTP_X_REAL_IP']) ? ' · X-Real-IP ' . h($sh($_SERVER['HTTP_X_REAL_IP'])) : '' ?><?= !empty($_SERVER['HTTP_X_FORWARDED_FOR']) ? ' · XFF ' . h($sh($_SERVER['HTTP_X_FORWARDED_FOR'])) : '' ?></p>
<div style="overflow-x:auto"><table style="font-size:12px;border-collapse:collapse;width:100%"><tr><th>Zeit</th><th>Log</th><th>Pfad</th><th>St.</th><th>IP</th><th>Gerät</th><th>Eigen?</th><th>Browser</th></tr>
<?php $dbg = []; try { $dbg = function_exists('bv_logs_debug') ? bv_logs_debug() : [['', 'logs.php ist noch die alte Version – bitte neu hochladen']]; } catch (Throwable $e) { $dbg = [['', 'Fehler: ' . $e->getMessage()]]; } ?>
<?php foreach ($dbg as $r): ?><tr><?php foreach (array_slice($r, 1) as $c): ?><td style="padding:3px 5px;border-top:1px solid #262f63;white-space:nowrap"><?= h($c) ?></td><?php endforeach; ?></tr><?php endforeach; ?>
</table></div></details>
<?php if ($note): ?><p class="card note" id="note"><?= h($note) ?></p><?php endif; ?>
<details class="card set" <?= $note ? 'open' : '' ?>><summary><h2 style="margin:0">⚙️ Einstellungen</h2></summary>
<form method="post" class="sf" onsubmit="return confirm('Wirklich löschen? Das kann nicht rückgängig gemacht werden.')"><input type="hidden" name="act" value="del"><input type="hidden" name="tok" value="<?= h($_SESSION['tok']) ?>">
<h3>🗑️ Statistikdaten löschen</h3><p class="muted">Zum Beispiel Testaufrufe. Gelöschte Zahlen kommen nicht zurück.</p>
<label><input type="radio" name="was" value="heute" checked> Nur die Zahlen von heute</label><label><input type="radio" name="was" value="alles"> Alles (kompletter Neustart)</label>
<input name="ok" placeholder="Zur Bestätigung LÖSCHEN eintippen" autocomplete="off" required><button class="danger">Löschen</button></form>
<form method="post" class="sf"><input type="hidden" name="act" value="pw"><input type="hidden" name="tok" value="<?= h($_SESSION['tok']) ?>">
<h3>🔑 Passwort ändern</h3><input type="password" name="alt" placeholder="Altes Passwort" autocomplete="current-password" required>
<input type="password" name="neu" placeholder="Neues Passwort (mind. 12 Zeichen)" autocomplete="new-password" required><input type="password" name="neu2" placeholder="Neues Passwort wiederholen" autocomplete="new-password" required><button>Ändern</button></form>
<?php if (empty($cfg['totp'])): $_SESSION['tfs'] = $_SESSION['tfs'] ?? bv_b32new(); ?>
<form method="post" class="sf" id="tf"><input type="hidden" name="act" value="tf_on"><input type="hidden" name="tok" value="<?= h($_SESSION['tok']) ?>">
<h3>🛡️ 2-Faktor einschalten <span class="muted">(aus)</span></h3><p class="muted">1. Auf dem Handy <a style="color:var(--gold);font-weight:700" href="otpauth://totp/Bitcoin%20Voyage%20Statistik?secret=<?= h($_SESSION['tfs']) ?>&amp;issuer=Bitcoin%20Voyage">hier tippen</a> (öffnet die Authenticator-App) oder den Schlüssel in der App unter „Schlüssel eingeben“ eintragen:</p>
<p><code style="font-size:14px;word-break:break-all;user-select:all"><?= h(implode(' ', str_split($_SESSION['tfs'], 4))) ?></code></p><p class="muted">2. Den angezeigten 6-stelligen Code hier eintippen:</p>
<input name="code" placeholder="Code aus der App" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required><button>Einschalten</button></form>
<?php else: ?>
<form method="post" class="sf" id="tf"><input type="hidden" name="act" value="tf_off"><input type="hidden" name="tok" value="<?= h($_SESSION['tok']) ?>">
<h3>🛡️ 2-Faktor <span style="color:#3ecf8e">an</span></h3><p class="muted">Zum Ausschalten den aktuellen Code eintippen.</p>
<input name="code" placeholder="Code aus der App" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required><button class="danger">Ausschalten</button></form>
<?php endif; ?>
</details>
<footer>Gezählt aus den Server-Protokollen (alle Besucher, ohne Bots) · nur Tageszahlen, keine IP-Adressen · <?= h($logmsg ?? '') ?><br>📵 Dieses Gerät wird nicht mitgezählt (bis <?= date('d.m. H:i', $selfuntil ?? time()) ?>, verlängert sich bei jedem Öffnen · Verbindung: <?= strpos(function_exists('bv_ip') ? bv_ip() : ($_SERVER['REMOTE_ADDR'] ?? ''), ':') !== false ? 'IPv6' : 'IPv4' ?>)</footer>
<script>
const D = <?= json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG) ?>;
const $ = id => document.getElementById(id), fmt = n => Number(n).toLocaleString("de-DE"), esc = s => String(s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const W = {"w1-geld":"Welt 1 · Geld","w2-warum":"Welt 2 · Warum","w3-technik":"Welt 3 · Technik","w4-sicher":"Welt 4 · Sicher","w5-bezahlen":"Welt 5 · Bezahlen","w6-handeln":"Welt 6 · Handeln"};
const delta = (a, b) => !b ? "" : (a >= b ? `<i class="up">▲ ${Math.round((a - b) / b * 100)} %</i>` : `<i class="dn">▼ ${Math.round((b - a) / b * 100)} %</i>`);
$("kpi").innerHTML = [["Besucher heute", D.utoday, delta(D.utoday, D.uyest) + `<i>${D.uyest ? " ggü. gestern (" + fmt(D.uyest) + ") · " : ""}verschiedene Geräte</i>`],
  ["Besuche heute", D.vtoday, delta(D.vtoday, D.vyest) + `<i>${fmt(D.today)} Aufrufe</i>`],
  [`Besuche ${D.days} Tage`, D.vis[0], delta(D.vis[0], D.vis[1]) + (D.vis[1] ? `<i> ggü. den ${D.days} Tagen davor</i><br>` : "") + ` <i>${fmt(D.pv[0])} Aufrufe${D.vis[0] ? " · " + (D.pv[0] / D.vis[0]).toLocaleString("de-DE", {maximumFractionDigits: 1}) + " je Besuch" : ""}</i>`],
  ["Besucher Ø pro Tag", Math.round(D.uavg / D.udays * 10) / 10, `<i>über ${D.udays} Tag${D.udays > 1 ? "e" : ""} mit Daten</i>`]]   // Besucher = verschiedene Geräte je Tag (aus den Server-Protokollen)
  .map(([l, v, s]) => `<div class="card"><small>${l}</small><b>${fmt(v)}</b>${s || "<i>&nbsp;</i>"}</div>`).join("");
// Diagramm
const S = Object.entries(D.series), sv = $("sv"), tip = $("tip");
function draw(){ const w = sv.clientWidth || 600, h = 230, pl = 34, pb = 22, pt = 8, n = S.length;
  const mx = Math.max(4, ...S.map(s => Math.max(s[1][0], s[1][1]))), nice = Math.pow(10, Math.floor(Math.log10(mx))), top = Math.ceil(mx / nice * 1.1) * nice;
  const x = i => pl + (i + .5) * (w - pl) / n, y = v => pt + (h - pt - pb) * (1 - v / top), bw = Math.max(1.5, (w - pl) / n * .62);
  let g = ""; for (let k = 0; k <= 4; k++){ const v = top * k / 4, yy = y(v); g += `<line x1="${pl}" x2="${w}" y1="${yy}" y2="${yy}" stroke="#262f63"/><text x="${pl - 6}" y="${yy + 4}" fill="#98a0cc" font-size="11" text-anchor="end">${fmt(Math.round(v))}</text>`; }
  const step = Math.ceil(n / (w < 500 ? 5 : 9));
  S.forEach(([d, v], i) => { const r = Math.min(4, bw / 3); g += `<rect x="${x(i) - bw / 2}" y="${y(v[0])}" width="${bw}" height="${Math.max(0, h - pb - y(v[0]))}" rx="${r}" fill="#f7931a33"/><rect x="${x(i) - bw / 2}" y="${y(v[3])}" width="${bw}" height="${Math.max(0, h - pb - y(v[3]))}" rx="${r}" fill="url(#gd)"/>`;
    if (i % step === 0 || i === n - 1 && n < 10) g += `<text x="${x(i)}" y="${h - 5}" fill="#98a0cc" font-size="11" text-anchor="middle">${d.slice(8)}.${d.slice(5, 7)}.</text>`; });
  g += `<line id="hl" y1="${pt}" y2="${h - pb}" stroke="#ffffff33" style="display:none"/>`;
  sv.setAttribute("viewBox", `0 0 ${w} ${h}`); sv.innerHTML = `<defs><linearGradient id="gd" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f7931a"/><stop offset="1" stop-color="#f7931a66"/></linearGradient></defs>` + g;
  const mv = e => { const r = sv.getBoundingClientRect(), cx = (e.touches ? e.touches[0].clientX : e.clientX) - r.left, i = Math.min(n - 1, Math.max(0, Math.floor((cx - pl) / ((w - pl) / n))));
    const [d, v] = S[i], hl = sv.querySelector("#hl"); hl.setAttribute("x1", x(i)); hl.setAttribute("x2", x(i)); hl.style.display = "";
    tip.style.display = "block"; tip.style.left = Math.min(r.width - 80, Math.max(80, x(i))) + "px"; tip.style.top = y(Math.max(v[0], v[1])) + "px";
    tip.innerHTML = `<b>${new Date(d + "T12:00").toLocaleDateString("de-DE", {weekday:"short", day:"numeric", month:"short"})}</b><br><span style="color:#f7931a">${fmt(v[3])} Besuche</span> · ${fmt(v[0])} Aufrufe`; };
  sv.onmousemove = sv.ontouchstart = sv.ontouchmove = mv; sv.onmouseleave = () => { tip.style.display = "none"; const hl = sv.querySelector("#hl"); if (hl) hl.style.display = "none"; }; }
draw(); let rt; addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(draw, 120); });
// Listen
const list = (el, rows, opt = {}) => { const lim = opt.lim || 8, mx = Math.max(1, ...rows.map(r => r[1]));
  const html = (all) => rows.length ? rows.slice(0, all ? 999 : lim).map(([k, n]) => `<div class="row${opt.s ? " s" : ""}"><u style="width:${(n / mx * 100).toFixed(1)}%"></u><span>${opt.lab ? opt.lab(k) : esc(k)}</span><b>${fmt(n)}</b></div>`).join("")
    + (!all && rows.length > lim ? `<button class="more">Alle ${rows.length} zeigen</button>` : "") : `<div class="empty">Noch keine Daten in diesem Zeitraum.</div>`;
  el.innerHTML = html(false); el.onclick = e => { if (e.target.classList.contains("more")) el.innerHTML = html(true); }; };
const pageLab = k => { const t = D.titles[k] || "", w = (k.match(/^\/(w\d-[a-z]+)\//) || [])[1], p = w ? k.slice(w.length + 1) : k;
  const nm = t.replace(/\s*[·|–-]\s*Bitcoin Voyage$/, "") || (k === "/" ? "🏠 Startseite" : p);
  return `${esc(nm)}<em>${esc(w ? W[w] + (nm !== p ? " · " + p : "") : (nm !== k ? k : "Seite"))}</em>`; };
let wf = ""; const wrows = () => D.pages.filter(([k]) => !wf || k.startsWith("/" + wf + "/"));
$("wf").innerHTML = `<button data-w="" class="on">Alle</button>` + Object.keys(W).map(k => `<button data-w="${k}">${k.slice(0, 2).toUpperCase()}</button>`).join("");
$("wf").onclick = e => { const b = e.target.closest("button"); if (!b) return; wf = b.dataset.w; [...$("wf").children].forEach(x => x.classList.toggle("on", x === b)); list($("pages"), wrows(), {lab: pageLab, lim: 10}); };
list($("pages"), wrows(), {lab: pageLab, lim: 10});
list($("refs"), D.refs.map(([k, n]) => [k || "", n]), {lab: k => k ? esc(k) : "Direkt / unbekannt", s: 1});
const donut = (el, rows, names, cols) => { const tot = rows.reduce((a, r) => a + r[1], 0); if (!tot) return el.innerHTML = `<div class="empty">Noch keine Daten.</div>`;
  let a = 0, arcs = ""; rows.forEach(([k, n], i) => { const f = n / tot, a2 = a + f * 2 * Math.PI, la = f > .5 ? 1 : 0, P = t => `${(48 + 38 * Math.sin(t)).toFixed(2)} ${(48 - 38 * Math.cos(t)).toFixed(2)}`;
    arcs += f >= .999 ? `<circle cx="48" cy="48" r="38" fill="none" stroke="${cols[k] || "#98a0cc"}" stroke-width="14"/>` : `<path d="M${P(a)}A38 38 0 ${la} 1 ${P(a2)}" fill="none" stroke="${cols[k] || "#98a0cc"}" stroke-width="14"/>`; a = a2; });
  el.innerHTML = `<div class="donut"><svg viewBox="0 0 96 96">${arcs}</svg><ul>${rows.map(([k, n]) => `<li><i style="display:inline-block;width:10px;height:10px;border-radius:3px;background:${cols[k] || "#98a0cc"};margin-right:6px"></i>${names[k] || "Unbekannt"} <b>${Math.round(n / tot * 100)} %</b></li>`).join("")}</ul></div>`; };
donut($("dev"), D.dev, {m: "📱 Handy", t: "📟 Tablet", d: "💻 Desktop"}, {m: "#f7931a", t: "#ff7aa8", d: "#5fd3c8"});
const evl = (pre, lab) => D.ev.filter(([k]) => k.startsWith(pre)).map(([k, n]) => [k.slice(pre.length), n]);
const evLab = k => { const [w, l] = k.split("/"), wn = W[w] || (w === "finale" ? "🐉 Finale" : w); return l ? `${esc(l[0].toUpperCase() + l.slice(1))}<em>${esc(wn)}</em>` : esc(wn); };
const HW = {bitbox: "BitBox02 Nova", bitbox02: "BitBox02", trezor: "Trezor Safe 3", trezor5: "Trezor Safe 5", trezor7: "Trezor Safe 7", seedor: "Seedor (VOYAGE)", bbsteel: "BitBox Steelwallet", bbbags: "BitBox Bags", b21: "21bitcoin", coinfinity: "Coinfinity", pocket: "Pocket"};
// Level-Bewertungen: bew/<level>/gut|schlecht → je Level 👍 und 👎, schlechteste Quote zuerst (dort lohnt sich Nacharbeit)
{ const R = {}; evl("bew/").forEach(([k, n]) => { const [id, v] = k.split("/"); R[id] = R[id] || [0, 0]; R[id][v === "gut" ? 0 : 1] += n; });
  const rows = Object.entries(R).map(([id, [u, d]]) => [id, u, d, u / (u + d)]).sort((a, b) => a[3] - b[3] || (b[1] + b[2]) - (a[1] + a[2]));
  $("bew").innerHTML = rows.length ? rows.map(([id, u, d, q]) => `<div class="row"><u style="width:${(q * 100).toFixed(1)}%;background:${q >= .7 ? "#34d98255" : q >= .4 ? "#ffc94d55" : "#ff5c7355"}"></u><span>${esc(D.titles["bew/" + id] || id)}<em>${esc(id)}</em></span><b>👍 ${fmt(u)} · 👎 ${fmt(d)} · ${Math.round(q * 100)} %</b></div>`).join("")
    : `<div class="empty">Noch keine Bewertungen in diesem Zeitraum.</div>`; }
// Klickrate: Klicks auf Herstellerlinks je Aufruf von Ausrüstung und Kaufen
{ const kl = evl("klick/").reduce((a, [, n]) => a + n, 0), pv = D.pages.filter(([k]) => /\/(ausruestung|kaufen)\/$/.test(k)).reduce((a, [, n]) => a + n, 0);
  $("krate").innerHTML = pv ? `Klickrate <b>${(kl / pv * 100).toLocaleString("de-DE", {maximumFractionDigits: 1})} %</b> · ${fmt(kl)} Klicks bei ${fmt(pv)} Aufrufen von Ausrüstung und Kaufen` : "Klickrate: noch keine Aufrufe von Ausrüstung oder Kaufen."; }
// Wann: Stunden (0–23) und Wochentage (Mo–So) als kleine Balken
{ const H = Array(24).fill(0); D.hours.forEach(([h, n]) => H[+h] = n); const WD = Array(7).fill(0); Object.entries(D.series).forEach(([d, v]) => WD[(new Date(d + "T12:00").getDay() + 6) % 7] += v[0]);
  const bars = (a, lab) => { const mx = Math.max(1, ...a), top = a.indexOf(Math.max(...a)); return `<div class="bars">${a.map((n, i) => `<div title="${lab[i]}: ${fmt(n)}"><u style="height:${(n / mx * 100).toFixed(0)}%" class="${i === top && n ? "top" : ""}"></u><small>${lab[i]}</small></div>`).join("")}</div>`; };
  const sum = H.reduce((a, b) => a + b, 0), bh = H.indexOf(Math.max(...H)), bw = WD.indexOf(Math.max(...WD)), WN = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"];
  $("when").innerHTML = sum ? bars(H, H.map((_, i) => i % 3 ? "" : String(i))) + `<p class="rate">Am meisten los: <b>${bh}–${bh + 1} Uhr</b>${WD.some(Boolean) ? ` · <b>${["Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag", "Sonntag"][bw]}</b>` : ""}</p>` + bars(WD, WN)
    : `<div class="empty">Noch keine Daten in diesem Zeitraum (Stunden werden ab jetzt gezählt).</div>`; }
list($("f404"), evl("404/"), {lab: k => esc("/" + k), lim: 8});
list($("klick"), evl("klick/"), {lab: k => `${esc(HW[k] || k)}<em>${esc(D.titles["klick/" + k] || "")}</em>`, lim: 10});
const camp = $("camp"); D.camp.length ? list(camp, D.camp, {lab: esc, s: 1}) : camp.innerHTML = `<div class="empty">Noch keine. Tipp: In Instagram-Bio und Posts <b>bitcoinvoyage.de/?von=insta</b> verlinken, bei TikTok <b>?von=tiktok</b>, bei YouTube <b>?von=youtube</b>.</div>`;
// Live: Kacheln „heute“ jede Minute aktualisieren (nur solange die Seite sichtbar ist)
setInterval(() => { if (document.hidden) return; fetch("?live=1", {cache: "no-store"}).then(r => r.ok ? r.json() : null).then(o => { if (!o) return;
  const b = $("kpi").querySelectorAll("b"); b[0].textContent = fmt(o.uniq); b[1].textContent = fmt(o.visit); $("lt").textContent = o.t;
  const i = $("kpi").querySelector("div i"); if (i) i.textContent = fmt(o.pv) + " Seitenaufrufe"; }).catch(() => {}); }, 60000);
</script>
<?php endif; ?>
</div></body></html>
