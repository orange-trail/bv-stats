<?php
// Bitcoin Voyage Statistik – Auswertung der Server-Protokolle (ohne Skript im Browser, ohne Einwilligung nötig).
// Liest die Plesk-Zugriffsprotokolle von bitcoinvoyage.de, zählt echte Seitenaufrufe und speichert NUR Tagessummen
// (keine IP-Adressen, keine Profile). Aufruf: stündlich als geplante Aufgabe ("php logs.php") und beim Öffnen des Dashboards.
require_once __DIR__ . '/lib.php';

$bvBot = '~bot|crawl|spider|wayback|archive|ia_archiver|slurp|preview|headless|lighthouse|pagespeed|facebookexternalhit|whatsapp|telegram|discord|curl|wget|python|go-http|java/|okhttp|httpclient|axios|node-fetch|scan|check|monitor|uptime|feed|validator|semrush|ahrefs|mj12|dotbot|petal|bytespider|gptbot|claude|perplexity|^-?$~i';   // Programme, Vorschauen, Archive, Prüf-Dienste
// Echte Browser laden zum Seitenaufruf das Spiel-Skript bzw. die Gestaltung mit (auch mit Offline-Funktion, die fragt beim Server nach).
// Scanner, Prüf-Dienste und Archive holen meist nur die HTML-Seite. Ein Aufruf zählt nur, wenn dasselbe Gerät so eine Datei geladen hat.
function bv_isbrowser($path){ return $path === '/hi.txt'; }   // nur echte Menschen: lern.js ruft hi.txt erst nach Tippen/Scrollen ab (Crawler tun das nicht)
function bv_hashum($hum, $dk, $t = 0){ return !empty($hum[$dk]); }   // irgendwann in den vorhandenen Protokollen (auch wenn der Browser die Dateien später aus dem Zwischenspeicher nimmt)
function bv_logs_run(){
  $root = dirname(__DIR__, 2);                                    // Webspace (…/hosting…/)
  $dir = "$root/logs/bitcoinvoyage.de"; $site = "$root/bitcoinvoyage.de/httpdocs";
  $files = []; foreach (['access_ssl_log', 'proxy_access_ssl_log'] as $b) foreach (["$b.processed.1", "$b.processed", $b] as $f) if (@is_readable("$dir/$f")) $files[] = "$dir/$f";
  if (!$files) return 'Keine Protokolle lesbar (' . $dir . ')';
  $lock = fopen(bv_dir() . '/logs.lock', 'c'); if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) return 'läuft bereits';
  $sf = bv_dir() . '/logs.json'; $st = json_decode((string)@file_get_contents($sf), true) ?: ['ts' => 0];
  if (!$st['ts']) $st['ts'] = time() - 3600;                       // beim ersten Lauf nur die letzte Stunde (davor zählte der alte Zähler)
  if (($st['v'] ?? 0) < 4) {   // einmalig: Crawler-Zahlen seit Start (23.12.) löschen, heute neu auswerten (nur Geräte mit Interaktion, hi.txt)
    $today = strtotime('today'); bv_db()->prepare("DELETE FROM hits WHERE day>=? AND (kind IN ('pv','page','hour','visit','ref','camp','dev','uniq') OR (kind='ev' AND k LIKE '404%'))")->execute(['2026-12-23']);   // Bewertungen/Ereignisse aus count.php bleiben
    $st['ts'] = max($today, (int)($st['reset'] ?? 0)); $st['reset'] = $st['ts']; $st['v'] = 4; }

  // Welten-Zuordnung wie im Browser-Zähler: /w3-technik/mining/ bzw. /w3-technik/profi/merkle/
  $W = ['w1-geld', 'w2-warum', 'w3-technik', 'w4-sicher', 'w5-bezahlen', 'w6-handeln']; $map = [];
  $js = (string)@file_get_contents("$site/lern.js");
  if (preg_match('/const CHAPTERS = \[(.*?)\n  \];/s', $js, $m) && preg_match_all('/\[("[\w-]+"(?:, "[\w-]+")*)\]\],?\s*$/m', $m[1], $c))
    foreach ($c[1] as $i => $ids) foreach (json_decode("[$ids]") as $id) $map[$id] = '/' . $W[$i];
  if (preg_match('/const PRO = (\[\[.*?\]\]);/', $js, $m)) foreach ((array)json_decode($m[1]) as $i => $ids) foreach ($ids as $id) $map[$id] = '/' . $W[$i] . '/profi';

  global $bvBot; $bot = $bvBot;
  $asset = '~\.(css|js|mjs|png|jpe?g|gif|webp|avif|svg|ico|json|webmanifest|woff2?|ttf|mp3|mp4|ogg|wav|txt|xml|pdf|map|zip)$~i';
  $self = json_decode((string)@file_get_contents(bv_dir() . '/self.json'), true) ?: [];   // Geräte des Betreibers (eingeloggt im Dashboard)
  $seen = []; $rows = []; $max = $st['ts']; $own = 0; $ipOnly = 0; $dc = 0; $noJs = 0; $hum = []; $now = time();
  foreach ($files as $f) { $h = @fopen($f, 'r'); if (!$h) continue;
    while (($l = fgets($h)) !== false) {
      // Kombiniertes Format: IP - - [22/Dec/2026:19:54:41 +0100] "GET /pfad HTTP/2.0" 200 123 "Referer" "User-Agent"
      if (!preg_match('~^(\S+) \S+ \S+ \[([^\]]+)\] "(GET|HEAD) (\S+) [^"]*" (\d{3}) \S+ "([^"]*)" "([^"]*)"~', $l, $m)) continue;
      $t = strtotime(str_replace('/', ' ', preg_replace('~:~', ' ', $m[2], 1))); if (!$t || $t > $now - 120) continue;
      if (bv_isbrowser(explode('?', $m[4], 2)[0])) { if ($m[5] < 400) $hum[md5(bv_net($m[1]) . "|$m[7]")] = 1; continue; }   // Browser-Merkmal aus allen vorhandenen Zeilen
      if ($t <= $st['ts'] - 1800) continue;   // die letzten 2 Min. erst beim nächsten Lauf (Browser lädt Dateien nach)
      $old = $t <= $st['ts'];   // die 30 Min. davor nur als Zusammenhang (schon gezählt)
      $sig = md5("$t|$m[1]|$m[4]|$m[7]"); if (isset($seen[$sig])) continue; $seen[$sig] = 1;   // gleiche Anfrage in beiden Protokollen nur einmal
      if (!$old && $t > $max) $max = $t;
      [$path, $qs] = array_pad(explode('?', $m[4], 2), 2, ''); $path = rawurldecode($path); parse_str($qs, $q);
      if ($m[3] !== 'GET' || isset($q['sw']) || preg_match($bot, $m[7]) || preg_match($asset, $path)) continue;   // sw=1: Vorab-Laden durch die Offline-Funktion
      if (preg_match('~^/(dev|\.well-known)/~', $path)) continue;
      if (bv_datacenter($m[1])) { if (!$old) $dc++; continue; }   // Rechenzentrum, kein Mensch
      if ($self && ($sh = $self[bv_selfhash($m[1], $m[7])] ?? null) && $t >= $sh[0] - 43200 && $t <= $sh[1]) { if (!$old) $own++; continue; }   // eigener Besuch (bis 12 h vor dem Einloggen)
      if (!$old && $self && in_array(bv_selfhash($m[1], ''), array_column($self, 2), true)) $ipOnly++;   // Diagnose: gleiche IP, anderer Browser
      $rows[] = [$t, (int)$m[5], $path, $q, $m[6], $m[7], $m[1], $old];
    }
    fclose($h); }
  usort($rows, fn($a, $b) => $a[0] <=> $b[0]);

  $db = bv_db(); $db->beginTransaction(); $n = 0;
  $cnt = $db->prepare('SELECT COUNT(*) FROM hits WHERE day=? AND kind=?'); $has = $db->prepare('SELECT 1 FROM hits WHERE day=? AND kind=? AND k=?');
  $cap = function($day, $kind, $k) use ($cnt, $has) { $cnt->execute([$day, $kind]); if ((int)$cnt->fetchColumn() < 300) return $k;   // Schutz gegen Müll
    $has->execute([$day, $kind, $k]); return $has->fetchColumn() ? $k : '(weitere)'; };
  $tq = $db->prepare('SELECT 1 FROM titles WHERE k=?'); $ti = $db->prepare('INSERT INTO titles VALUES(?,?) ON CONFLICT(k) DO NOTHING');
  // Ein Besuch = Aufrufe desselben Geräts (IP + Browser) ohne 30 Min. Pause. Neu laden derselben Seite im Besuch zählt nicht nochmal.
  // Die Zuordnung passiert nur im Arbeitsspeicher während dieses Laufs, gespeichert wird davon nichts.
  $last = []; $lastPage = [];
  foreach ($rows as [$t, $code, $path, $q, $ref, $ua, $ip, $old]) {
    $day = date('Y-m-d', $t); $dk = md5(bv_net($ip) . "|$ua");
    if (!bv_hashum($hum, $dk)) { if (!$old) $noJs++; continue; }   // nur echte Browser: laden das Spiel-Skript mit
    if ($code === 404) { if ($old) continue; if (preg_match('~\.(?!html$)\w{1,5}$|wp-|xmlrpc|\.env|cgi-bin|phpmyadmin~i', $path)) continue; $k = '404' . preg_replace('~[^\w\-/]~', '', $path); if (strlen($k) > 4 && strlen($k) < 120) { bv_add($day, 'ev', $cap($day, 'ev', $k)); $n++; } continue; }
    if ($code !== 200 && $code !== 304) continue;
    if (!preg_match('~^/[\w\-./]*$~', $path)) continue;
    if (substr($path, -11) === '/index.html') $path = substr($path, 0, -10);
    $visit = !isset($last[$dk]) || $t - $last[$dk] > 1800; $again = !$visit && isset($lastPage["$dk$path"]) && $t - $lastPage["$dk$path"] <= 1800;
    $last[$dk] = $t; $lastPage["$dk$path"] = $t;
    if ($old || $again) continue;
    $id = explode('/', trim($path, '/'))[0]; $key = $cap($day, 'page', ($map[$id] ?? '') . $path);
    bv_add($day, 'pv', ''); bv_add($day, 'page', $key); bv_add($day, 'hour', date('G', $t));
    if ($visit) {   // Beginn eines Besuchs: Herkunft, Kampagne, Gerät
      $rh = strtolower((string)parse_url($ref, PHP_URL_HOST)); $rh = preg_replace('/^www\./', '', $rh);
      bv_add($day, 'visit', ''); bv_add($day, 'ref', $rh !== 'bitcoinvoyage.de' && preg_match('/^[a-z0-9.-]+\.[a-z]{2,}$/', $rh) ? $rh : '');
      $c = strtolower((string)($q['von'] ?? '')); if (preg_match('/^[a-z0-9-]{1,30}$/', $c)) bv_add($day, 'camp', $c);
      bv_add($day, 'dev', preg_match('~iPad|Tablet|Android(?!.*Mobile)~i', $ua) ? 't' : (preg_match('~Mobi|iPhone|Android~i', $ua) ? 'm' : 'd')); }
    if ($key !== '(weitere)') { $tq->execute([$key]); if (!$tq->fetchColumn() && preg_match('~<title>([^<]{1,120})</title>~', (string)@file_get_contents("$site$path" . (substr($path, -1) === '/' ? 'index.html' : ''), false, null, 0, 4000), $tm))
      $ti->execute([$key, html_entity_decode(trim($tm[1]), ENT_QUOTES, 'UTF-8')]); }
    $n++;
  }
  $db->commit(); $uq = bv_uniq($dir, $bot, $asset, $self, (int)($st['reset'] ?? 0)); $st['ts'] = $max; $st['last'] = date('Y-m-d H:i'); file_put_contents($sf, json_encode($st), LOCK_EX);
  flock($lock, LOCK_UN); return "$n Einträge gezählt · $uq Besucher heute · $own eigene ausgelassen · $dc aus Rechenzentren ausgelassen · $noJs Abruf(e) ohne Browser ausgelassen" . ($ipOnly ? " · $ipOnly mit deiner IP, aber anderem Browser" : "");
}
// Besucher pro Tag = verschiedene Geräte (Netz + Browser). Wird bei jedem Lauf direkt aus den vorhandenen Protokollen neu gezählt;
// gespeichert wird nur die Zahl je Tag (für heute und gestern, nie kleiner als vorher, weil ältere Protokolle wegrotieren).
function bv_uniq($dir, $bot, $asset, $self, $reset = 0){   // $reset: nach „Löschen“ im Dashboard nichts Älteres neu zählen
  $days = []; $hum = [];
  foreach (['access_ssl_log', 'proxy_access_ssl_log'] as $b) foreach (["$b.processed.1", "$b.processed", $b] as $f) { $h = @fopen("$dir/$f", 'r'); if (!$h) continue;
    while (($l = fgets($h)) !== false) {
      if (!preg_match('~^(\S+) \S+ \S+ \[([^\]]+)\] "GET (\S+) [^"]*" (200|304) \S+ "[^"]*" "([^"]*)"~', $l, $m)) continue;
      [$path, $qs] = array_pad(explode('?', $m[3], 2), 2, '');
      if (bv_isbrowser($path)) { $hum[md5(bv_net($m[1]) . '|' . $m[5])][] = strtotime(str_replace('/', ' ', preg_replace('~:~', ' ', $m[2], 1))); continue; }
      if (strpos($qs, 'sw=1') !== false || preg_match($bot, $m[5]) || preg_match($asset, $path) || preg_match('~^/(dev|\.well-known)/~', $path) || bv_datacenter($m[1])) continue;
      $t = strtotime(str_replace('/', ' ', preg_replace('~:~', ' ', $m[2], 1))); if (!$t || $t < $reset || $t > time() - 120) continue;   // wie die Besuche: die letzten 2 Min. erst beim nächsten Lauf
      if ($self && ($sh = $self[bv_selfhash($m[1], $m[5])] ?? null) && $t >= $sh[0] - 43200 && $t <= $sh[1]) continue;
      $days[date('Y-m-d', $t)][md5(bv_net($m[1]) . '|' . $m[5])][] = $t; }
    fclose($h); }
  foreach ($days as $d => $devs) $days[$d] = array_filter($devs, function($ts, $dk) use ($hum) { foreach ($ts as $t) if (bv_hashum($hum, $dk, $t)) return true; return false; }, ARRAY_FILTER_USE_BOTH);
  $set = bv_db()->prepare("INSERT INTO hits VALUES(?, 'uniq', '', ?) ON CONFLICT(day,kind,k) DO UPDATE SET n=MAX(n, excluded.n)");
  foreach ([date('Y-m-d'), date('Y-m-d', strtotime('-1 day'))] as $d) if (!empty($days[$d])) $set->execute([$d, count($days[$d])]);
  return count($days[date('Y-m-d')] ?? []);
}
// Diagnose für das Dashboard: die letzten Seitenaufrufe roh anzeigen (nur für den eingeloggten Betreiber, nichts wird gespeichert)
function bv_logs_debug($n = 25){
  $root = dirname(__DIR__, 2); $dir = "$root/logs/bitcoinvoyage.de"; $out = [];
  $self = json_decode((string)@file_get_contents(bv_dir() . '/self.json'), true) ?: []; $hum = []; $rows = [];
  foreach (['access_ssl_log' => 'Apache', 'proxy_access_ssl_log' => 'nginx'] as $f => $src) {
    $lines = @file("$dir/$f") ?: []; $lines = array_slice($lines, -3000);
    foreach ($lines as $l) {
      if (!preg_match('~^(\S+) \S+ \S+ \[([^\]]+)\] "(GET|HEAD) (\S+) [^"]*" (\d{3}) \S+ "([^"]*)" "([^"]*)"~', $l, $m)) continue;
      $path = explode('?', $m[4], 2)[0]; $t = strtotime(str_replace('/', ' ', preg_replace('~:~', ' ', $m[2], 1)));
      if (bv_isbrowser($path)) $hum[md5(bv_net($m[1]) . "|$m[7]")][] = $t;
      if (strpos($m[4], 'sw=1') !== false) continue;   // Vorab-Laden ausblenden
      if (preg_match('~\.(css|js|png|jpe?g|gif|webp|svg|ico|json|webmanifest|woff2?|mp3|txt|xml)$~i', $path)) continue;
      $ip = $m[1]; $short = strpos($ip, ':') !== false ? implode(':', array_slice(explode(':', $ip), 0, 2)) . ':…' : implode('.', array_slice(explode('.', $ip), 0, 2)) . '.…';
      $dk = md5(bv_net($ip) . "|$m[7]"); $rows[] = [$t, $src, $m[4], $m[5], $short, $dk, $ip, $m[7]];
    } }
  global $bvBot;
  foreach ($rows as [$t, $src, $p, $code, $short, $dk, $ip, $ua]) $out[] = [$t, date('H:i:s', $t), $src, $p, $code, $short, substr($dk, 0, 4),
    isset($self[bv_selfhash($ip, $ua)]) ? 'ja' : (bv_datacenter($ip) ? 'RZ' : (preg_match($bvBot, $ua) || !bv_hashum($hum, $dk, $t) ? 'Bot' : 'nein')), substr($ua, 0, 40)];
  usort($out, fn($a, $b) => $b[0] <=> $a[0]); return array_slice($out, 0, $n);
}
if (PHP_SAPI === 'cli' && realpath(get_included_files()[0]) === __FILE__) echo bv_logs_run(), "\n";   // direkt aufgerufen (geplante Aufgabe)
