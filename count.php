<?php
// Zählpunkt für Ereignisse aus dem Browser. Heute nur noch Level-Bewertungen: count.php?p=bew/<level>/gut|schlecht&t=Titel&e=1
// (Seitenaufrufe zählt logs.php aus den Server-Protokollen.) Speichert nur Tagessummen, keine IP, keine Cookies.
require __DIR__ . '/lib.php';
header('Access-Control-Allow-Origin: https://bitcoinvoyage.de'); header('Cache-Control: no-store'); header('Content-Type: image/gif');
$gif = base64_decode('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7');
$bot = preg_match('/bot|crawl|spider|slurp|preview|headless|lighthouse/i', $_SERVER['HTTP_USER_AGENT'] ?? '');
// Gerät des Betreibers: die Website meldet sich mit dem Schlüssel (nur auf seinem Gerät gespeichert) → dieses Netz + Browser 24 h nicht zählen
if (!empty($_GET['own'])) { try { if (hash_equals(bv_owner_token(), (string)$_GET['own'])) bv_self_mark(); } catch (Throwable $e) { } echo $gif; exit; }
$p = substr((string)($_GET['p'] ?? ''), 0, 120);
if (!$bot && !empty($_GET['e']) && preg_match('~^bew/([\w\-]{1,40})/(gut|schlecht)$~', $p, $m)) try {
  $db = bv_db(); $db->beginTransaction(); $day = date('Y-m-d');
  // Schutz gegen Müll-Anfragen: pro Tag höchstens 300 verschiedene Einträge, danach landet alles Neue unter „(weitere)“
  $q = $db->prepare("SELECT COUNT(*) FROM hits WHERE day=? AND kind='ev'"); $q->execute([$day]);
  if ((int)$q->fetchColumn() >= 300) { $e = $db->prepare("SELECT 1 FROM hits WHERE day=? AND kind='ev' AND k=?"); $e->execute([$day, $p]); if (!$e->fetchColumn()) $p = '(weitere)'; }
  bv_add($day, 'ev', $p);
  $t = trim(substr((string)($_GET['t'] ?? ''), 0, 120));
  if ($t !== '' && $p !== '(weitere)') $db->prepare('INSERT INTO titles VALUES(?,?) ON CONFLICT(k) DO UPDATE SET t=excluded.t')->execute(["bew/$m[1]", $t]);
  $db->commit();
} catch (Throwable $e) { }
echo $gif;
