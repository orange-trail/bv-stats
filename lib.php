<?php
// Bitcoin Voyage Statistik – gemeinsame Funktionen. Speichert nur Tageszahlen, keine IP, keine Cookies beim Zählen.
date_default_timezone_set('Europe/Berlin');
function bv_dir(){ $d = dirname(__DIR__) . '/bvdata';              // außerhalb von httpdocs
  if (!is_dir($d)) @mkdir($d, 0700, true);
  // Kein Ausweichen in den Web-Ordner (dort wären Daten evtl. abrufbar): lieber klar abbrechen
  if (!is_dir($d) || !is_writable($d)) { http_response_code(503); exit('Datenordner bvdata nicht erreichbar. In Plesk unter PHP bei open_basedir {WEBSPACEROOT}… wählen.'); }
  return $d; }
function bv_db(){ static $db; if ($db) return $db;
  $db = new PDO('sqlite:' . bv_dir() . '/stats.sqlite'); $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
  $db->exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000;
    CREATE TABLE IF NOT EXISTS hits(day TEXT, kind TEXT, k TEXT, n INTEGER, PRIMARY KEY(day,kind,k)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS titles(k TEXT PRIMARY KEY, t TEXT) WITHOUT ROWID;');
  return $db; }
function bv_add($day, $kind, $k){ static $st; $st = $st ?: bv_db()->prepare('INSERT INTO hits VALUES(?,?,?,1) ON CONFLICT(day,kind,k) DO UPDATE SET n=n+1');
  $st->execute([$day, $kind, $k]); }
function bv_cfg(){ $f = bv_dir() . '/config.php'; return file_exists($f) ? include $f : null; }
// Konfiguration speichern (Passwort-Hash und ggf. 2-Faktor-Schlüssel)
function bv_save($cfg){ $f = bv_dir() . '/config.php'; file_put_contents($f, "<?php return " . var_export($cfg, true) . ";\n", LOCK_EX); @chmod($f, 0600);
  if (function_exists('opcache_invalidate')) @opcache_invalidate($f, true); }
// 2-Faktor (TOTP, RFC 6238) – kompatibel mit Google Authenticator, Aegis, 2FAS, Proton Pass usw.
function bv_b32new(){ $a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $s = ''; for ($i = 0; $i < 32; $i++) $s .= $a[random_int(0, 31)]; return $s; }
function bv_totp($sec, $t){ $a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $b = ''; foreach (str_split($sec) as $c) $b .= str_pad(decbin(strpos($a, $c)), 5, '0', STR_PAD_LEFT);
  $k = ''; foreach (str_split($b, 8) as $x) if (strlen($x) === 8) $k .= chr(bindec($x));
  $hm = hash_hmac('sha1', pack('N*', 0, $t), $k, true); $o = ord($hm[19]) & 15;
  return str_pad((string)((unpack('N', substr($hm, $o, 4))[1] & 0x7fffffff) % 1000000), 6, '0', STR_PAD_LEFT); }
function bv_totp_ok($sec, $code){ $code = preg_replace('/\D/', '', (string)$code); if (strlen($code) !== 6) return false;
  $t = intdiv(time(), 30); $lf = bv_dir() . '/totp_last'; $last = (int)@file_get_contents($lf);   // jeder Code nur einmal gültig
  for ($i = -1; $i <= 1; $i++) if ($t + $i > $last && hash_equals(bv_totp($sec, $t + $i), $code)) { @file_put_contents($lf, (string)($t + $i), LOCK_EX); return true; }
  return false; }
// Eigenes Gerät nicht mitzählen: Hash aus IP + Browser + geheimem Salz (nur der Hash wird gespeichert, für 24 h)
// Gerät = Netz + Browser. IPv6: nur die ersten 4 Blöcke (/64), weil Handys die hinteren Stellen ständig wechseln (Privacy-Adressen)
function bv_net($ip){ if (strpos($ip, ':') === false) return $ip; $b = @inet_pton($ip); return $b === false ? $ip : bin2hex(substr($b, 0, 8)); }
// Rechenzentren (Vorschau-Dienste, Scanner, Cloud-Bots) – echte Menschen surfen fast nie von dort
function bv_datacenter($ip){
  static $v6 = ['2001:41d0:', '2a01:4f8:', '2a01:4f9:', '2a01:4ff:', '2600:1f', '2a05:d0', '2001:4860:', '2600:1900:', '2a03:2880:', '2a02:6b8:', '2620:10f:', '2604:a880:', '2a03:b0c0:', '2400:cb00:', '2606:4700:', '2a06:98c0:'];
  static $v4 = ['3.', '13.', '18.', '34.', '35.', '52.', '54.', '44.', '15.', '16.', '51.38.', '51.68.', '51.75.', '51.77.', '51.83.', '51.89.', '51.91.', '51.161.', '51.178.', '51.195.', '51.210.', '51.254.', '137.74.', '141.94.', '141.95.', '145.239.', '147.135.', '149.202.', '178.32.', '178.33.', '188.165.', '193.70.', '213.32.', '5.39.', '37.59.', '37.187.', '46.105.', '87.98.', '91.121.', '92.222.', '94.23.', '135.125.', '162.19.', '164.132.', '176.31.', '144.76.', '136.243.', '138.201.', '148.251.', '159.69.', '162.55.', '167.235.', '168.119.', '176.9.', '178.63.', '188.40.', '195.201.', '65.108.', '65.109.', '95.216.', '95.217.', '135.181.', '157.90.', '116.202.', '116.203.', '49.12.', '49.13.', '78.46.', '78.47.', '88.198.', '88.99.', '5.9.', '46.4.', '213.133.', '159.89.', '165.227.', '167.99.', '206.189.', '64.225.', '134.122.', '142.93.', '143.198.', '157.245.', '161.35.', '164.90.', '68.183.', '104.248.', '139.59.', '128.199.', '174.138.', '188.166.', '178.62.', '46.101.', '37.139.', '45.55.', '107.170.'];
  $p = strtolower($ip); foreach (strpos($p, ':') !== false ? $v6 : $v4 as $x) if (strpos($p, $x) === 0) return true; return false; }
function bv_selfhash($ip, $ua){ $ip = bv_net($ip); $f = bv_dir() . '/salt'; $salt = @file_get_contents($f);
  if (!$salt) { $salt = bin2hex(random_bytes(16)); @file_put_contents($f, $salt, LOCK_EX); @chmod($f, 0600); }
  return hash('sha256', "$ip|$ua|$salt"); }
// Echte Besucher-IP (hinter dem nginx-Proxy von Plesk steht sonst evtl. die Server-Adresse in REMOTE_ADDR)
function bv_ip(){ $r = $_SERVER['REMOTE_ADDR'] ?? '';
  if ((!filter_var($r, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) || $r === ($_SERVER['SERVER_ADDR'] ?? '')) && !empty($_SERVER['HTTP_X_REAL_IP'])) $r = $_SERVER['HTTP_X_REAL_IP'];
  return $r; }
// Persönlicher Schlüssel des Betreibers (aus dem geheimen Salz abgeleitet): steht im „Zur Website“-Link und im Browser des Betreibers
function bv_owner_token(){ bv_selfhash('', ''); return substr(hash_hmac('sha256', 'ich', (string)@file_get_contents(bv_dir() . '/salt')), 0, 24); }
function bv_self_mark(){ $f = bv_dir() . '/self.json'; $now = time(); $all = json_decode((string)@file_get_contents($f), true) ?: [];
  $all = array_filter($all, fn($v) => $v[1] > $now - 86400);   // abgelaufene entfernen (1 Tag Nachlauf für die Auswertung)
  $ip = bv_ip(); $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
  $k = bv_selfhash($ip, $ua); $all[$k] = [$all[$k][0] ?? $now, $now + 86400, bv_selfhash($ip, '')];
  @file_put_contents($f, json_encode($all), LOCK_EX); return $now + 86400; }
function h($s){ return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
