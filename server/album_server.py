#!/usr/bin/env python3
"""フォトアルバム用の小さなサーバー（Python 標準ライブラリだけで動作）

外付けHDDなどのフォルダを、iPhone などのブラウザからアルバム形式で見るためのもの。
- 127.0.0.1 だけで待ち受ける（外からは Tailscale の serve 経由でのみ届く想定）
- 写真・動画の追加（アップロード）、フォルダの作成、移動、名前の変更ができる。上書きはしない
  （同じ名前があれば「名前 (2).jpg」のように別名にする）
- 削除はすぐには消さず、HDDの「.album-trash」（ゴミ箱）に移す。アプリのゴミ箱から元に戻せる
- サムネイルは macOS 標準の sips / qlmanage で作り、キャッシュフォルダに保存する

使い方:
  python3 album_server.py --root "/Volumes/Family_ハードディスク" --app ./app --port 8787
"""
import argparse, base64, hashlib, hmac, json, mimetypes, os, re, secrets, shutil, subprocess, sys, tempfile, threading, time, unicodedata, urllib.parse
import urllib.request
import signal
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

IMG_EXT = {'jpg', 'jpeg', 'jpe', 'png', 'gif', 'webp', 'bmp', 'avif', 'heic', 'heif'}
VID_EXT = {'mp4', 'mov', 'm4v', 'webm', '3gp'}
SKIP_DIRS = {'$RECYCLE.BIN', 'System Volume Information'}
EXTRA_TYPES = {'.heic': 'image/heic', '.heif': 'image/heif', '.mov': 'video/quicktime', '.m4v': 'video/x-m4v',
               '.mp4': 'video/mp4', '.webmanifest': 'application/manifest+json', '.js': 'text/javascript',
               '.svg': 'image/svg+xml', '.mkv': 'video/x-matroska', '.3gp': 'video/3gpp'}
CHUNK = 256 * 1024
PW_ITER = 300000
SESSION_DAYS = 180
LOCK_FAILS, LOCK_SECONDS = 5, 15 * 60
COOKIE = 'albsess'
FREE_MARGIN = 1024 ** 3          # 追加後もHDDに最低1GBは空きを残す
MAX_UPLOAD = 64 * 1024 ** 3      # 1ファイルの上限（64GB）
NAME_LOCK = threading.Lock()
TRASH = '.album-trash'           # ゴミ箱（HDDのいちばん上の隠しフォルダ）     # 保存名の決定と確定を同時に行わないための鍵

def clean_name(n):
    """保存するファイル名・フォルダ名を安全な形にする。使えない名前なら空文字"""
    n = unicodedata.normalize('NFC', str(n)).strip()
    n = re.sub(r'[\x00-\x1f/\\:]', '_', n)
    if not n or n.startswith('.') or len(n.encode('utf-8')) > 240:
        return ''
    return n

def pw_hash(pw, salt=None, it=PW_ITER):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), bytes.fromhex(salt), it).hex()
    return {'salt': salt, 'hash': h, 'iter': it}

def pw_check(pw, rec):
    if not rec:
        return False
    h = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), bytes.fromhex(rec['salt']), rec['iter']).hex()
    return hmac.compare_digest(h, rec['hash'])

class Auth:
    """家族ごとのログイン。users.json（人ごとの見られるフォルダ・パスワードのハッシュ・招待コードのハッシュ）を使う"""
    def __init__(self, path):
        self.path = path
        self.sess_path = os.path.join(os.path.dirname(path), 'sessions.json')
        self.lock = threading.Lock()
        self.fails = {}   # user -> [回数, 最初の失敗時刻]
        self.data = json.load(open(path, encoding='utf-8'))
        try:
            self.sessions = json.load(open(self.sess_path, encoding='utf-8'))
        except (OSError, ValueError):
            self.sessions = {}

    def _save(self):
        for path, obj in ((self.path, self.data), (self.sess_path, self.sessions)):
            tmp = path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(obj, f, ensure_ascii=False, indent=1)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)

    def users_public(self):
        return [{'id': k, 'name': u['display'], 'ready': bool(u.get('pw'))} for k, u in self.data['users'].items()]

    def user_of(self, token):
        if not token:
            return None
        th = hashlib.sha256(token.encode()).hexdigest()
        with self.lock:
            s = self.sessions.get(th)
            if not s or s['exp'] < time.time() or s['user'] not in self.data['users']:
                return None
            return s['user']

    def folders(self, uid):
        return list(self.data['users'][uid].get('folders', []))

    def _locked(self, uid):
        f = self.fails.get(uid)
        return bool(f and f[0] >= LOCK_FAILS and time.time() - f[1] < LOCK_SECONDS)

    def _fail(self, uid):
        f = self.fails.get(uid)
        if not f or time.time() - f[1] >= LOCK_SECONDS:
            f = [0, time.time()]
        f[0] += 1
        self.fails[uid] = f

    def _new_session(self, uid):
        token = secrets.token_urlsafe(32)
        now = time.time()
        self.sessions = {k: v for k, v in self.sessions.items() if v['exp'] > now}
        self.sessions[hashlib.sha256(token.encode()).hexdigest()] = {'user': uid, 'exp': now + SESSION_DAYS * 86400}
        self._save()
        return token

    def login(self, uid, pw):
        with self.lock:
            u = self.data['users'].get(uid)
            if not u:
                return None, '名前が見つかりません'
            if self._locked(uid):
                return None, '続けて間違えたため、15分ほど待ってからやり直してください'
            if not u.get('pw'):
                return None, 'まだパスワードが設定されていません（「はじめて使う」から設定してください）'
            if not pw_check(pw, u['pw']):
                self._fail(uid)
                return None, 'パスワードが違います'
            self.fails.pop(uid, None)
            return self._new_session(uid), ''

    def setup(self, uid, invite, pw):
        with self.lock:
            u = self.data['users'].get(uid)
            if not u:
                return None, '名前が見つかりません'
            if u.get('pw'):
                return None, 'この名前はパスワード設定済みです。ログインしてください'
            if self._locked(uid):
                return None, '続けて間違えたため、15分ほど待ってからやり直してください'
            if len(pw) < 8:
                return None, 'パスワードは8文字以上にしてください'
            code = re.sub(r'[\s-]', '', invite or '').upper()
            if not pw_check(code, u.get('invite')):
                self._fail(uid)
                return None, '招待コードが違います'
            u['pw'] = pw_hash(pw)
            u.pop('invite', None)
            self.fails.pop(uid, None)
            return self._new_session(uid), ''

    def logout(self, token):
        with self.lock:
            if token:
                self.sessions.pop(hashlib.sha256(token.encode()).hexdigest(), None)
                self._save()
THUMB = 480
VIEW = 2048                       # 写真を開いたときに送る大きさ（長い辺の画素数）。元の写真は「保存」で取り出す
thumb_sem = threading.Semaphore(3)
view_sem = threading.Semaphore(2)  # 表示用の画像はサムネイル作りの列に並ばせない

def cache_path(cache_dir, full, size=THUMB):
    """サムネイル・表示用画像のキャッシュの置き場所（元ファイルの場所・大きさ・更新日時で決まる）"""
    st = os.stat(full)
    tag = '' if size == THUMB else f'|{size}'
    key = hashlib.sha1(f'{full}|{st.st_size}|{st.st_mtime}{tag}'.encode('utf-8')).hexdigest()
    return os.path.join(cache_dir, key[:2], key + '.jpg')

def ext_of(name):
    i = name.rfind('.')
    return name[i + 1:].lower() if i >= 0 else ''

def kind_of(name):
    if name.startswith('.'):
        return None
    e = ext_of(name)
    return 'image' if e in IMG_EXT else 'video' if (e in VID_EXT or e in CONV_EXT) else None

# ---- 再生できない形式の動画（DVDレコーダーのVRO、AVI など）を MP4 に変換する ----
# 元のファイルは読むだけ。作ったMP4は Mac 本体のキャッシュに置き、HDDには書き込まない
CONV_EXT = {'vro', 'vob', 'mpg', 'mpeg', 'm2ts', 'mts', 'avi', 'wmv', 'flv', 'mkv', 'mod', 'tod', 'divx', 'asf'}

def find_tool(name):
    for p in (f'/opt/homebrew/bin/{name}', f'/usr/local/bin/{name}', shutil.which(name)):
        if p and os.path.exists(p):
            return p
    return None

def is_scrambled(path):
    """DVDの録画（VRO・VOB）がコピー制限（CPRM/CSS）で暗号化されているか。
    MPEGのPESヘッダにある「スクランブル」の印を、ファイルのいくつかの場所で数えて判定する（読むだけ）"""
    try:
        size = os.path.getsize(path)
        tot = scr = 0
        with open(path, 'rb') as f:
            for pos in (0.1, 0.3, 0.5, 0.7, 0.9):
                f.seek(int(size * pos) // 2048 * 2048)
                for _ in range(200):
                    b = f.read(2048)
                    if len(b) < 2048:
                        break
                    if b[:4] != b'\x00\x00\x01\xba':
                        continue
                    i = 14 + (b[13] & 7)
                    if b[i:i + 3] == b'\x00\x00\x01' and b[i + 3] in (0xe0, 0xbd, 0xc0):
                        tot += 1
                        if (b[i + 6] >> 4) & 3:
                            scr += 1
        return tot >= 50 and scr / tot > 0.8
    except OSError:
        return False

# ---- 予定（iCloudカレンダーの公開リンク）から、日付に合う場所の候補を出す ----
# 設定は users.json と同じ場所の calendars.json（GitHubには載せない）：
#   {"calendars": [{"name": "share", "url": "https://p..-caldav.icloud.com/published/2/...", "users": ["u1", "u2"]}]}
# カレンダーごとに、候補を見られる人を決める。読むだけで、カレンダーは変更しない
# （古い形 {"user": "u1", "urls": [...]} も読める）
import datetime as _dt
import urllib.request as _ur

class Calendar:
    def __init__(self, path):
        self.path = path
        self.cache = (0, [])
        self.lock = threading.Lock()

    def conf(self):
        try:
            return json.load(open(self.path, encoding='utf-8'))
        except (OSError, ValueError):
            return None

    @staticmethod
    def _unfold(text):
        return re.sub(r'\r?\n[ \t]', '', text).splitlines()

    @staticmethod
    def _unesc(v):
        return v.replace('\\n', '\n').replace('\\N', '\n').replace('\\,', ',').replace('\\;', ';').replace('\\\\', '\\')

    @staticmethod
    def _date(prop, val):
        v = val.strip()
        if 'VALUE=DATE' in prop and len(v) == 8:
            return _dt.date(int(v[:4]), int(v[4:6]), int(v[6:8])), True
        d = _dt.datetime.strptime(v[:15], '%Y%m%dT%H%M%S')
        if v.endswith('Z'):
            d = d + _dt.timedelta(hours=9)       # 日本時間にそろえる
        return d.date(), False

    def calendars(self):
        c = self.conf() or {}
        if c.get('calendars'):
            return [x for x in c['calendars'] if x.get('url')]
        return [{'name': '', 'url': u, 'users': [c.get('user')]} for u in c.get('urls', [])]

    def events(self):
        cals = self.calendars()
        if not cals:
            return []
        with self.lock:
            if time.time() - self.cache[0] < 600:
                return self.cache[1]
            out = []
            for cal in cals:
                url = cal['url']
                # 最後に読めた内容を残しておき、読めないとき（通信の不調・アカウントが使えなくなったとき）はそれを使う
                keep = os.path.join(os.path.dirname(os.path.abspath(self.path)), 'calendar-cache',
                                    hashlib.sha1(url.encode('utf-8')).hexdigest()[:16] + '.ics')
                try:
                    with _ur.urlopen(url, timeout=20) as r:
                        text = r.read().decode('utf-8', 'replace')
                    if 'BEGIN:VCALENDAR' in text:
                        try:
                            os.makedirs(os.path.dirname(keep), mode=0o700, exist_ok=True)
                            tmp = keep + '.tmp'
                            with open(tmp, 'w', encoding='utf-8') as f:
                                f.write(text)
                            os.chmod(tmp, 0o600)
                            os.replace(tmp, keep)
                        except OSError:
                            pass
                except Exception:
                    try:
                        text = open(keep, encoding='utf-8').read()
                    except OSError:
                        continue
                ev = None
                for line in self._unfold(text):
                    if line == 'BEGIN:VEVENT':
                        ev = {}
                    elif line == 'END:VEVENT' and ev is not None:
                        if 'start' in ev and 'RRULE' not in ev:
                            s, allday = ev['start']
                            e = ev.get('end', (s, allday))[0]
                            if allday and e > s:
                                e = e - _dt.timedelta(days=1)   # 終日の終わりの日は「次の日」で書かれている
                            loc = self._unesc(ev.get('LOCATION', '')).strip()
                            raw_end = ev.get('end', (s, allday))[0]
                            out.append({'cal': url, 'title': self._unesc(ev.get('SUMMARY', '')).strip(),
                                        'place': loc.split('\n')[0].strip(), 'start': s.isoformat(),
                                        'end': max(s, e).isoformat(), 'loc': loc, 'allday': allday,
                                        'raw_end': raw_end.isoformat(), 'geo': ev.get('GEO')})
                        ev = None
                    elif ev is not None and ':' in line:
                        prop, val = line.split(':', 1)
                        key = prop.split(';')[0]
                        try:
                            if key == 'DTSTART':
                                ev['start'] = self._date(prop, val)
                            elif key == 'DTEND':
                                ev['end'] = self._date(prop, val)
                            elif key in ('SUMMARY', 'LOCATION', 'RRULE'):
                                ev[key] = val
                            elif key == 'X-APPLE-STRUCTURED-LOCATION':   # 地図アプリで選んだ場所の座標（geo:緯度,経度）
                                m = re.search(r'geo:(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)', val)
                                if m:
                                    ev['GEO'] = [float(m.group(1)), float(m.group(2))]
                        except ValueError:
                            pass
            self.cache = (time.time(), out)
            return out

    def mine(self, uid):
        """その人が使えるカレンダー（ログインなしで動かしているときは全部）"""
        return {c['url'] for c in self.calendars() if uid is None or uid in (c.get('users') or [])}

    def find(self, uid, start, end):
        mine = {c['url'] for c in self.calendars() if uid in (c.get('users') or [])}
        if not mine:
            return None
        hits = [e for e in self.events() if e['cal'] in mine and e['start'] <= end and e['end'] >= start and (e['place'] or e['title'])]
        hits.sort(key=lambda e: (not e['place'], e['start'] != start, e['start']))
        return [{k: v for k, v in e.items() if k != 'cal'} for e in hits[:12]]

# ---- 重複チェック：同じ写真・動画がすでにHDDにあるか ----
# 指紋 = sha256("大きさ:" + 先頭1MB + 末尾1MB)。アプリ側も同じ計算をして、追加する前に問い合わせる
FP_CHUNK = 1024 * 1024

def fingerprint(path, size=None):
    size = os.path.getsize(path) if size is None else size
    h = hashlib.sha256(f'{size}:'.encode())
    with open(path, 'rb') as f:
        h.update(f.read(FP_CHUNK))
        if size > FP_CHUNK:
            f.seek(max(FP_CHUNK, size - FP_CHUNK))
            h.update(f.read(FP_CHUNK))
    return h.hexdigest()

class DupIndex:
    """見られるフォルダの中のファイルを大きさで引けるようにし、同じ大きさのものだけ指紋を計算する"""
    def __init__(self):
        self.lock = threading.Lock()
        self.sizes = {}        # top -> (作った時刻, {大きさ: [実パス]})
        self.fps = {}          # (実パス, 大きさ, 更新時刻) -> 指紋

    def _sizes(self, root, top):
        now = time.time()
        with self.lock:
            c = self.sizes.get(top)
            if c and now - c[0] < 60:
                return c[1]
        m = {}
        for d, dirs, files in os.walk(os.path.join(root, top)):
            dirs[:] = [x for x in dirs if not x.startswith('.') and x not in SKIP_DIRS]
            for f in files:
                if f.startswith('.'):
                    continue
                p = os.path.join(d, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if st.st_size > 0 and not os.path.islink(p):
                    m.setdefault(st.st_size, []).append(p)
        with self.lock:
            self.sizes[top] = (now, m)
        return m

    def forget(self):
        with self.lock:
            self.sizes.clear()

    def find(self, root, tops, size, fp):
        for top in tops:
            for p in self._sizes(root, top).get(size, []):
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                k = (p, st.st_size, st.st_mtime)
                with self.lock:
                    v = self.fps.get(k)
                if v is None:
                    try:
                        v = fingerprint(p, st.st_size)
                    except OSError:
                        continue
                    with self.lock:
                        self.fps[k] = v
                if v == fp:
                    return os.path.relpath(p, root).replace(os.sep, '/')
        return None

# ---- 撮影日時：写真・動画の中の記録（EXIF など）を exiftool で読み、キャッシュする ----
# 優先順：AppleのCreationDate（iPhoneの動画）→ 写真のDateTimeOriginal → GoProのCreationDate → QuickTimeのCreateDate
# どれもなければ、ファイルの更新日時で並べる。元のファイルは読むだけ
# （-fast は付けない：GoProなどは動画本体のあとに日時の記録があり、-fast だと読み飛ばされる）
TAKEN_TAGS = ['Keys:CreationDate', 'SubSecDateTimeOriginal', 'DateTimeOriginal', 'OffsetTimeOriginal',
              'GoPro:CreationDate', 'QuickTime:CreateDate']

def _parse_dt(v, off=None):
    m = re.match(r'^(\d{4}):(\d{2}):(\d{2}) (\d{2}):(\d{2}):(\d{2})(\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?', str(v or ''))
    if not m or m.group(1) == '0000':
        return None
    import datetime as dt
    tz = m.group(8) or off or '+09:00'       # 時差の記録がなければ日本時間とみなす
    if tz == 'Z':
        tz = '+00:00'
    sign = 1 if tz[0] == '+' else -1
    tz = tz[1:].replace(':', '')
    t = dt.datetime(*[int(m.group(i)) for i in range(1, 7)], tzinfo=dt.timezone(sign * dt.timedelta(hours=int(tz[:2]), minutes=int(tz[2:4]))))
    ms = int(t.timestamp() * 1000)
    if m.group(7):
        ms += int(float(m.group(7)) * 1000)
    return ms

class TakenIndex:
    def __init__(self, cache_dir):
        self.path = os.path.join(cache_dir, 'media-info.json')   # 値は [撮影日時ms or 0, 緯度, 経度]
        self.lock = threading.Lock()
        try:
            self.data = json.load(open(self.path, encoding='utf-8'))
        except (OSError, ValueError):
            self.data = {}
        self.dirty = 0
        self.geo = None

    @staticmethod
    def key(full, st):
        return f'{full}|{st.st_size}|{int(st.st_mtime)}'

    def _save(self):
        tmp = self.path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(self.data, f)
        os.replace(tmp, self.path)
        self.dirty = 0

    def read(self, paths, low=False):
        """[(実パス, stat)] のうち、まだ読んでいないものを exiftool でまとめて読む（low=True は裏で控えめに）"""
        tool = find_tool('exiftool')
        todo = [(p, st) for p, st in paths if self.key(p, st) not in self.data]
        if not todo or not tool:
            return
        for i in range(0, len(todo), 200):
            part = todo[i:i + 200]
            try:
                r = subprocess.run([tool, '-j', '-G1', '-api', 'QuickTimeUTC', '-charset', 'filename=utf8']
                                   + ['-' + t for t in TAKEN_TAGS] + ['-GPSLatitude#', '-GPSLongitude#'] + [p for p, _ in part],
                                   capture_output=True, text=True, timeout=600,
                                   preexec_fn=(lambda: os.nice(15)) if low else None)
                rows = json.loads(r.stdout or '[]')
            except (subprocess.SubprocessError, ValueError, OSError):
                rows = []
            got = {}
            for row in rows:
                src = row.get('SourceFile')
                off = row.get('ExifIFD:OffsetTimeOriginal')
                ms = None
                for k in ('Keys:CreationDate', 'Composite:SubSecDateTimeOriginal', 'ExifIFD:DateTimeOriginal',
                          'GoPro:CreationDate', 'QuickTime:CreateDate'):
                    if row.get(k):
                        ms = _parse_dt(row[k], off if k.startswith('ExifIFD') else None)
                        if ms:
                            break
                lat, lon = row.get('Composite:GPSLatitude'), row.get('Composite:GPSLongitude')
                ok = isinstance(lat, (int, float)) and isinstance(lon, (int, float)) and (lat or lon)
                got[src] = [ms or 0, lat if ok else None, lon if ok else None]
            with self.lock:
                for p, st in part:
                    self.data[self.key(p, st)] = got.get(p, [0, None, None])
                self.dirty += len(part)
                self._save()

    def get(self, full, st):
        v = self.data.get(self.key(full, st))
        return (v[0] if isinstance(v, list) else v) or None

    def gps(self, full, st):
        v = self.data.get(self.key(full, st))
        return (v[1], v[2]) if isinstance(v, list) and v[1] is not None else None

    def warm(self, root):
        def run():
            batch = []
            for d, dirs, files in os.walk(root):
                dirs[:] = [x for x in dirs if not x.startswith('.') and x not in SKIP_DIRS]
                for f in files:
                    if kind_of(f):
                        p = os.path.realpath(os.path.join(d, f))
                        try:
                            batch.append((p, os.stat(p)))
                        except OSError:
                            pass
                if len(batch) >= 200:
                    self.read(batch, low=True); batch = []
            self.read(batch, low=True)
            if self.geo:   # 撮影日時・位置情報を読み終えたら、アルバムの地域も先に調べておく
                for top in sorted(os.listdir(root)):
                    tp = os.path.join(root, top)
                    if top.startswith('.') or not os.path.isdir(tp):
                        continue
                    for n in sorted(os.listdir(tp)):
                        if not n.startswith('.') and os.path.isdir(os.path.join(tp, n)):
                            try:
                                album_region(os.path.join(tp, n), n, self, self.geo)
                            except Exception:
                                pass
        threading.Thread(target=run, daemon=True).start()

# ---- 地域：写真の位置情報 → 都道府県（国土地理院の逆ジオコーダ）。海外は国名（OpenStreetMap Nominatim）----
PREFS = ['北海道', '青森県', '岩手県', '宮城県', '秋田県', '山形県', '福島県', '茨城県', '栃木県', '群馬県', '埼玉県',
         '千葉県', '東京都', '神奈川県', '新潟県', '富山県', '石川県', '福井県', '山梨県', '長野県', '岐阜県', '静岡県',
         '愛知県', '三重県', '滋賀県', '京都府', '大阪府', '兵庫県', '奈良県', '和歌山県', '鳥取県', '島根県', '岡山県',
         '広島県', '山口県', '徳島県', '香川県', '愛媛県', '高知県', '福岡県', '佐賀県', '長崎県', '熊本県', '大分県',
         '宮崎県', '鹿児島県', '沖縄県']   # 順番は都道府県コード（01〜47）の順
COLL_NAME = '.album-collections.json'   # 人物フォルダごとの「アルバム集」（結びの日だけ、など）。アルバムは動かさず名前だけを持つ
META_NAME = '.album-meta.json'   # アルバムごとの手動設定（地域）。隠しファイルなので一覧には出ない

# よく知られた地名 → 都道府県（または国）。どこにあるか紛れのないものだけ（「富士」のように複数の県にまたがるものは入れない）
PLACE_HINTS = [('宮古島', '沖縄県'), ('石垣', '沖縄県'), ('那覇', '沖縄県'), ('古宇利', '沖縄県'), ('熱海', '静岡県'), ('伊豆', '静岡県'),
               ('箱根', '神奈川県'), ('軽井沢', '長野県'), ('琵琶湖', '滋賀県'), ('淡路', '兵庫県'), ('姫路', '兵庫県'), ('神戸', '兵庫県'),
               ('尾道', '広島県'), ('鞆の浦', '広島県'), ('伊勢', '三重県'), ('鳥羽', '三重県'), ('伊根', '京都府'), ('赤目四十八滝', '三重県'),
               ('ワイキキ', 'アメリカ合衆国'), ('ハワイ', 'アメリカ合衆国'), ('サンディエゴ', 'アメリカ合衆国'), ('ロサンゼルス', 'アメリカ合衆国'),
               ('ニューヨーク', 'アメリカ合衆国'), ('済州', '大韓民国'), ('明洞', '大韓民国'), ('ソウル', '大韓民国'), ('カンヌン', '大韓民国')]

def pref_from_title(title):
    """アルバム名に都道府県名（「沖縄」「京都」のように県・府・都を省いた形も）が入っていれば、それを返す"""
    for p in PREFS:
        if p in title:
            return p
    for p in PREFS:
        base = p if p == '北海道' else p[:-1]
        i = title.find(base)
        while i >= 0:
            after = title[i + len(base):]
            if not (base == '京都' and i > 0 and title[i - 1] == '東') \
                    and not after.startswith(('さん', '様', 'くん', '君', 'ちゃん', '先生', '家', '氏')):   # 「東京都」の京都、「山口さん」のような名字は除く
                return p
            i = title.find(base, i + 1)
    for k, v in PLACE_HINTS:
        if k in title:
            return v
    return None

class Geo:
    def __init__(self, cache_dir):
        self.path = os.path.join(cache_dir, 'geo.json')
        self.lock = threading.Lock()
        self.osm_lock = threading.Lock()
        self.osm_last = 0.0
        self.errors = 0   # 通信に失敗した回数（宿泊データを早めに作り直す目安）
        self.osm_pause = 0.0   # OpenStreetMap に断られたら、しばらく問い合わせない（相手に負担をかけないため）
        try:
            self.data = json.load(open(self.path, encoding='utf-8'))
        except (OSError, ValueError):
            self.data = {}

    def _get(self, url, ua=False):
        req = urllib.request.Request(url, headers={'User-Agent': 'FamilyAlbumServer/1.0 (pru.atsu@gmail.com)'} if ua else {})
        with urllib.request.urlopen(req, timeout=8) as r:
            return json.loads(r.read().decode('utf-8'))

    def _put(self, k, res):
        """調べた結果を保存。ほかの処理が同時に書いた分を消さないよう、保存の前にファイルを読み直して合わせる"""
        with self.lock:
            self.data[k] = res
            try:
                disk = json.load(open(self.path, encoding='utf-8'))
                if isinstance(disk, dict):
                    disk.update(self.data); self.data = disk
            except (OSError, ValueError):
                pass
            tmp = self.path + f'.{os.getpid()}.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(self.data, f, ensure_ascii=False)
            os.replace(tmp, self.path)

    def search(self, q, how):
        """住所や施設名から [緯度, 経度]。how='gsi'（国土地理院の住所検索）/'osm'（OpenStreetMap の住所）/'name'（OpenStreetMap で施設名）。
        施設名は宿泊・キャンプ施設として登録されたものだけを使い、同じ名前が離れた場所に複数あるときは「分からない」とする"""
        q = (q or '').strip()[:200]
        if not q:
            return None
        k = ('osm2' if how == 'osm' else how) + ':' + q
        if k in self.data:
            v = self.data[k]
            return v or None
        try:
            if how == 'gsi':
                j = self._get('https://msearch.gsi.go.jp/address-search/AddressSearch?q=' + urllib.parse.quote(q))
                res = [j[0]['geometry']['coordinates'][1], j[0]['geometry']['coordinates'][0]] if j else []
            else:
                if time.time() < self.osm_pause:
                    self.errors += 1
                    return None
                with self.osm_lock:   # Nominatim の利用条件：1秒に1回まで
                    wait = 1.1 - (time.time() - self.osm_last)
                    if wait > 0:
                        time.sleep(wait)
                    self.osm_last = time.time()
                    j = self._get('https://nominatim.openstreetmap.org/search?format=jsonv2&limit=3&accept-language=ja&q=' + urllib.parse.quote(q), ua=True)
                if how == 'name':
                    j = [x for x in j if x.get('category') in ('tourism', 'leisure') or x.get('type') in ('hotel', 'guest_house', 'camp_site', 'hostel', 'motel', 'resort', 'chalet')]
                pts = [(float(x['lat']), float(x['lon'])) for x in j]
                far = len(pts) > 1 and (abs(pts[0][0] - pts[1][0]) > 0.3 or abs(pts[0][1] - pts[1][1]) > 0.3)
                res = list(pts[0]) if pts and not far else []   # 離れた候補が複数 → どれか分からない
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            self.errors += 1
            if how != 'gsi':
                self.osm_pause = time.time() + 3600   # 1時間は問い合わせない
            return None   # 通信できないときは保存しない（次回また調べる）
        self._put(k, res)
        return res or None

    def lookup(self, lat, lon):
        """{'pref': '沖縄県', 'country': '日本'} / {'country': 'アメリカ合衆国'} / None（調べられなかった）"""
        k = f"{lat:.2f},{lon:.2f}"   # 外部に送る位置は小数2桁（約1km単位）に丸める
        if k in self.data:
            return self.data[k]
        res = None
        try:
            j = self._get(f'https://mreversegeocoder.gsi.go.jp/reverse-geocoder/LonLatToAddress?lat={lat:.2f}&lon={lon:.2f}')
            code = str((j.get('results') or {}).get('muniCd') or '')
            if len(code) >= 4 and code[:2].isdigit() and 1 <= int(code[:2]) <= 47:
                res = {'pref': PREFS[int(code[:2]) - 1], 'country': '日本'}
        except (OSError, ValueError):
            self.errors += 1
            return None   # 通信できないときは保存しない（次回また調べる）
        if not res:   # 国内の住所にならない地点（海外・海の上など）
            if time.time() < self.osm_pause:
                self.errors += 1
                return None
            with self.osm_lock:   # Nominatim の利用条件：1秒に1回まで
                wait = 1.1 - (time.time() - self.osm_last)
                if wait > 0:
                    time.sleep(wait)
                self.osm_last = time.time()
                try:
                    j = self._get(f'https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat={lat:.2f}&lon={lon:.2f}&zoom=5&accept-language=ja', ua=True)
                except (OSError, ValueError):
                    self.errors += 1
                    self.osm_pause = time.time() + 3600
                    return None
            ad = j.get('address') or {}
            if ad.get('country_code') == 'jp':
                name = ad.get('province') or ad.get('state') or ''
                res = {'pref': name, 'country': '日本'} if name in PREFS else {'country': '日本'}
            elif ad.get('country'):
                res = {'country': ad['country']}
            else:
                res = {}
        self._put(k, res)
        return res

def coll_clean(cols):
    out, ids = [], set()
    for c in cols:
        if not isinstance(c, dict): continue
        name = clean_name(str(c.get('name', '')))[:60]
        if not name: continue
        cid = re.sub(r'[^0-9a-z]', '', str(c.get('id', '')))[:24] or secrets.token_hex(6)
        if cid in ids: cid = secrets.token_hex(6)
        ids.add(cid)
        lst = lambda k: [str(x)[:300] for x in (c.get(k) or []) if isinstance(x, str) and x and not x.startswith('.') and '..' not in x][:2000]
        out.append({'id': cid, 'name': name, 'keyword': str(c.get('keyword', '')).strip()[:60], 'refs': lst('refs'), 'exclude': lst('exclude')})
    return out

def coll_load(root, top):
    try:
        j = json.load(open(os.path.join(root, top, COLL_NAME), encoding='utf-8'))
        return coll_clean(j.get('collections') or [])
    except (OSError, ValueError, AttributeError):
        return []

def coll_write(root, top, cols):
    p = os.path.join(root, top, COLL_NAME)
    tmp = p + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'collections': cols}, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)

def coll_rename(root, old_rel, new_rel):
    """アルバムの名前変更・移動に合わせて、アルバム集の中の名前も書き換える（別の人物フォルダへ移したら外す）"""
    try:
        ot, _, orest = old_rel.partition('/')
        nt, _, nrest = (new_rel or '').partition('/')
        if not orest: return
        with NAME_LOCK:
            cols = coll_load(root, ot)
            if not cols: return
            ch = False
            for c in cols:
                for k in ('refs', 'exclude'):
                    new = []
                    for r in c[k]:
                        if r == orest or r.startswith(orest + '/'):
                            ch = True
                            if nt == ot and nrest: new.append(nrest + r[len(orest):])
                        else: new.append(r)
                    c[k] = list(dict.fromkeys(new))
            if ch: coll_write(root, ot, cols)
    except OSError:
        pass

def album_region(full, name, tk, geo):
    """アルバムの地域。手動設定 → 写真の位置情報 → アルバム名の都道府県名 の順。わからなければ None"""
    try:
        meta = json.load(open(os.path.join(full, META_NAME), encoding='utf-8'))
        r = meta.get('region')   # 1か所なら {pref, country}、旅程が複数の県にまたがるときは [{...}, {...}]
        items = [x for x in (r if isinstance(r, list) else [r]) if isinstance(x, dict) and (x.get('pref') or x.get('country'))]
        if items:
            out = {'pref': items[0].get('pref') or '', 'country': items[0].get('country') or '', 'source': items[0].get('source') or 'manual'}
            if len(items) > 1:
                out['list'] = [{'pref': x.get('pref') or '', 'country': x.get('country') or ''} for x in items]
            if items[0].get('note'):
                out['note'] = str(items[0]['note'])[:200]
            return out
    except (OSError, ValueError, AttributeError):
        pass
    pts = []
    if tk:
        files = []
        for d, dirs, fs in os.walk(full):
            dirs[:] = [x for x in dirs if not x.startswith('.')] if d.count(os.sep) - full.count(os.sep) < 2 else []
            files += [os.path.join(d, f) for f in fs if not f.startswith('.') and kind_of(f)]
        stats = []
        for f in files:
            try:
                stats.append((os.path.realpath(f), os.stat(f)))
            except OSError:
                pass
        tk.read(stats)
        pts = [g for g in (tk.gps(p, st) for p, st in stats) if g]
    if pts and geo:
        step = max(1, len(pts) // 7)
        votes = {}
        for lat, lon in pts[::step][:7]:
            r = geo.lookup(lat, lon)
            if r and (r.get('pref') or r.get('country')):
                key = (r.get('pref') or '', r.get('country') or '')
                votes[key] = votes.get(key, 0) + 1
        if votes:
            (pref, country), _ = max(votes.items(), key=lambda kv: kv[1])
            return {'pref': pref, 'country': country, 'source': 'gps'}
    title = re.sub(r'^\d{6}(-\d{2,4})?_', '', name)
    p = pref_from_title(title)
    if p:
        return {'pref': p, 'country': '日本', 'source': 'name'} if p in PREFS else {'pref': '', 'country': p, 'source': 'name'}
    return None


# ---- 宿泊データ：カレンダーの予定から自動で作る（ファイルの読み込み不要）----
# 宿泊らしい予定だけを拾う。病院・フライト・ゴルフ・食事などは除く。位置は
# ①予定に付いている地図の座標 → ②住所（国内は国土地理院、海外はOpenStreetMap）→ ③施設名で検索（推定）の順
STAY_WORDS = re.compile(r'宿泊|泊|ホテル|旅館|温泉|荘|リゾート|ヴィラ|villa|hotel|inn\b|suite|キャンプ|camp|グランピング|邸|庵|リトリート|ロッジ|コテージ|民宿|ペンション|hostel|ゲストハウス', re.I)
STAY_HINT = re.compile(r'宿泊|泊|キャンプ|camp|チェックイン|check ?in|\d{1,2}[:：]\d{2}\s*in', re.I)
NOT_STAY = re.compile(r'病院|医療|入院|検査|採血|手術|診察|クリニック|歯科|フライト|レンタカー|ゴルフ|車検|移動|誕生日|記念日|回収|立ち会い|wi-?fi|^予約[:：]|（仮）|\(仮\)|undefined|ランチ|ディナー|会食|食事|セミナー|会議|打合|打ち合わせ|面談|研修|懇親', re.I)
CAMP_WORDS = re.compile(r'キャンプ|camp|グランピング', re.I)

def _place_part(loc):
    """「おたる宏楽園 〒047-0152, 北海道小樽市…」→「おたる宏楽園」"""
    first = loc.split('\n')[0].strip()
    if re.match(r'(〒|\d{3}-\d{4}|' + '|'.join(map(re.escape, PREFS)) + ')', first):
        return ''   # 住所だけで、施設名が書かれていない
    cut = len(first)
    for pat in (r'〒', r'\d{3}-\d{4}', r'[（(]', '|'.join(map(re.escape, PREFS))):
        m = re.search(pat, first)
        if m and m.start() > 0:
            cut = min(cut, m.start())
    return re.sub(r'[\s　,，]+$', '', first[:cut]).strip()

def stay_name(title, loc):
    t = re.sub(r'^.*?宿泊[:：]\s*', '', title) if re.search(r'宿泊[:：]', title) else title
    t = t.replace('\n', ' ')
    t = re.split(r'\s*(?:\d{1,2}[:：]\d{2}|予約済|現地決済|チェックイン|check ?in|MAP\s|【)', t, flags=re.I)[0]
    t = re.sub(r'\d泊(\d日)?|\s(in|IN)\d*$|\s宿泊$', ' ', t)   # 「2泊3日」「in」などの書き込みを除く
    t = re.sub(r'[\s　]+', ' ', t).strip(' 　（(')
    place = _place_part(loc) if loc else ''
    if place and (not t or re.match(r'(宿泊|キャンプ|camp|泊)', t, re.I)):
        t = place   # 「キャンプ」「宿泊」だけの件名は、場所の名前を使う
    return t or title.strip()

class Stays:
    def __init__(self, cal, geo, taken=None, fix_path=None):
        self.cal, self.geo, self.taken = cal, geo, taken
        self.fix_path = fix_path
        self.lock = threading.Lock()
        self.cache = {}   # カレンダーの組 -> (作った時刻, データ)

    def _address(self, loc):
        """住所から位置。国内（都道府県名を含む）は国土地理院の住所検索、それ以外は OpenStreetMap"""
        first = ' '.join(x.strip() for x in loc.split('\n') if x.strip())   # 施設名と住所が別の行のこともある
        hit = [(first.find(p), p) for p in PREFS if p in first]
        if hit:
            i = min(hit)[0]
            q = re.sub(r'[\s　,，、]+', '', first[i:])
            q = re.split(r'[（(）)]', q)[0]
            r = self.geo.search(q, 'gsi')
            if r:
                return r
        return self.geo.search(first, 'osm')

    def photo_pos(self, checkin, checkout):
        """泊まった夜（チェックイン日15時〜チェックアウト日10時）に撮った写真・動画の位置の真ん中。
        写真がまとまっていないとき（移動中など）は使わない"""
        tk = self.taken
        if not tk:
            return None
        jst = _dt.timezone(_dt.timedelta(hours=9))
        a = _dt.datetime.combine(_dt.date.fromisoformat(checkin), _dt.time(15), jst).timestamp() * 1000
        b = _dt.datetime.combine(_dt.date.fromisoformat(checkout), _dt.time(10), jst).timestamp() * 1000
        pts = [(v[1], v[2]) for v in list(tk.data.values()) if isinstance(v, list) and v[1] is not None and v[0] and a <= v[0] <= b]
        if not pts:
            return None
        lat = sorted(p[0] for p in pts)[len(pts) // 2]
        lng = sorted(p[1] for p in pts)[len(pts) // 2]
        near = sum(1 for p in pts if abs(p[0] - lat) < 0.2 and abs(p[1] - lng) < 0.2)
        return [lat, lng] if near * 3 >= len(pts) * 2 else None   # 3分の2以上が近くに集まっているとき

    def build(self, urls):
        today = _dt.date.today().isoformat()
        rows = []
        for e in self.cal.events():
            if e['cal'] not in urls:
                continue
            title, loc = e['title'], e.get('loc') or ''
            text = title + ' ' + loc.split('\n')[0]
            if NOT_STAY.search(title) or not STAY_WORDS.search(text):
                continue
            start = _dt.date.fromisoformat(e['start'])
            raw_end = _dt.date.fromisoformat(e.get('raw_end') or e['end'])
            checkout = raw_end if raw_end > start else start + _dt.timedelta(days=1)
            if raw_end <= start and not STAY_HINT.search(title):
                continue   # 日帰りの予定で、泊まりの言葉もないものは除く
            if start.isoformat() > today:
                continue   # これからの予定は入れない（泊まった記録だけ）
            rows.append({'checkin': start.isoformat(), 'checkout': checkout.isoformat(),
                         'name': stay_name(title, loc), 'kind': 'camp' if CAMP_WORDS.search(text) else 'hotel',
                         '_loc': loc, '_geo': e.get('geo')})
        rows.sort(key=lambda r: (r['checkin'], r['name']))
        merged = []
        for r in rows:   # 同じ宿の続きの日（1日ずつ入っている予定など）は1件にまとめる
            p = merged[-1] if merged else None
            if p and p['name'] == r['name'] and r['checkin'] <= p['checkout']:
                p['checkout'] = max(p['checkout'], r['checkout'])
                p['_loc'] = p['_loc'] or r['_loc']; p['_geo'] = p['_geo'] or r['_geo']
                continue
            if p and p['checkin'] == r['checkin'] and p['checkout'] == r['checkout'] and (p['_loc'] or '') == (r['_loc'] or '') and r['_loc']:
                continue   # 同じ宿の予定が2つ入っているとき
            merged.append(r)
        # 手で確かめた補足（stay-fixes.json：予定に場所が無い宿の住所、予定の名前の打ち間違い、拾えなかった宿泊）
        fixes = {}
        try:
            fixes = json.load(open(self.fix_path, encoding='utf-8')) if self.fix_path else {}
        except (OSError, ValueError):
            fixes = {}
        for fx in fixes.get('fix', []):
            for r in merged:
                if r['checkin'] == fx.get('checkin') and fx.get('match', '') in r['name']:
                    if fx.get('name'): r['name'] = fx['name']
                    r['_fix'] = fx
        for fx in fixes.get('add', []):
            if fx.get('checkin', '') > today or any(r['checkin'] == fx['checkin'] and r['name'] == fx.get('name') for r in merged):
                continue
            merged.append({'checkin': fx['checkin'], 'checkout': fx.get('checkout') or fx['checkin'], 'name': fx.get('name', ''),
                           'kind': fx.get('kind', 'hotel'), '_loc': '', '_geo': None, '_fix': fx})
        merged.sort(key=lambda r: (r['checkin'], r['name']))
        for r in merged:
            pos, how = None, None
            fx = r.get('_fix')
            if fx and isinstance(fx.get('lat'), (int, float)) and isinstance(fx.get('lng'), (int, float)):   # 位置を直接（写真の位置情報など）
                pos, how = (float(fx['lat']), float(fx['lng'])), 'lookup'
                if fx.get('note'):
                    r['note'] = fx['note']
            elif fx and (fx.get('address') or fx.get('q')):
                a = fx.get('address') or ''
                if any(p in a for p in PREFS):
                    pos = self.geo.search(re.sub(r'[\s　,，、]+', '', a), 'gsi')
                if not pos:
                    pos = self.geo.search(fx.get('q') or a, 'osm')
                how = 'area' if fx.get('area') else 'lookup'
                if fx.get('note'):
                    r['note'] = fx['note']
            if pos:
                pass
            elif r['_geo']:
                pos, how = r['_geo'], 'calendar'
            elif r['_loc']:
                pos, how = self._address(r['_loc']), 'address'
            if not pos:
                pos, how = self.photo_pos(r['checkin'], r['checkout']), 'photo'
            if pos:
                r['lat'], r['lng'] = round(pos[0], 5), round(pos[1], 5)
                r['pos'] = how   # lookup（住所を調べて登録）/ area（町・市までしか分からない）も   # calendar（予定の地図）/ address（住所）/ photo（その夜の写真）/ name（施設名で検索）
                if how in ('name', 'photo', 'area'):
                    r['approx'] = True
        # 位置が分からない宿は、同じ宿の別の予定（位置が分かっているもの）から借りる
        core = lambda n: re.sub(r'[（(][^）)]*[）)]|オートキャンプ場?|キャンプ場?|camp|泊|旅行|トリップ|trip|xmas|クリスマス|area|温泉|[\s　・]|[\u2460-\u24ff]|[^\w]', '', n, flags=re.I)
        known = [(core(r['name']), r) for r in merged if 'lat' in r]
        for r in merged:
            if 'lat' in r:
                continue
            c = core(r['name'])
            if len(c) < 3:
                continue
            hit = [k for kc, k in known if len(kc) >= 3 and (c in kc or kc in c)]
            if hit and all(abs(h['lat'] - hit[0]['lat']) < 0.05 and abs(h['lng'] - hit[0]['lng']) < 0.05 for h in hit):
                r['lat'], r['lng'], r['pos'], r['approx'] = hit[0]['lat'], hit[0]['lng'], 'same', True
        # それでも分からないものだけ、施設名で検索する（短い名前・ありふれた名前は、同じ名前の別の宿を拾いやすいので使わない）
        for r in merged:
            if 'lat' in r or len(core(r['name'])) < 5 or re.match(r'(宿泊|キャンプ|camp)', r['name'], re.I):
                continue
            pos = self.geo.search(r['name'], 'name')
            if pos:
                r['lat'], r['lng'], r['pos'], r['approx'] = round(pos[0], 5), round(pos[1], 5), 'name', True
        for r in merged:
            r.pop('_loc', None); r.pop('_geo', None); r.pop('_fix', None)
        return merged

    def get(self, urls, refresh=False):
        key = tuple(sorted(urls))
        with self.lock:
            c = self.cache.get(key)
            if c and not refresh and time.time() - c[0] < 3 * 3600:
                return c[1]
            err0 = self.geo.errors
            data = {'stays': self.build(urls), 'builtAt': int(time.time())}
            # 位置の検索で通信に失敗したものがあれば、3時間ではなく15分後に作り直して、また調べる
            self.cache[key] = (time.time() - (3 * 3600 - 900 if self.geo.errors > err0 else 0), data)
            return data

def probe_video(full):
    """動画の形式・大きさ・ビットレート。調べられなければ None"""
    probe = find_tool('ffprobe')
    if not probe:
        return None
    try:
        r = subprocess.run([probe, '-v', 'error', '-select_streams', 'v:0', '-show_entries', 'stream=codec_name,width,height,pix_fmt:format=bit_rate',
                            '-of', 'json', full], capture_output=True, text=True, timeout=60)
        j = json.loads(r.stdout or '{}')
        st = (j.get('streams') or [{}])[0]
        return {'codec': st.get('codec_name') or '', 'w': int(st.get('width') or 0), 'h': int(st.get('height') or 0), 'pix': st.get('pix_fmt') or '',
                'br': float((j.get('format') or {}).get('bit_rate') or 0)}
    except (subprocess.SubprocessError, ValueError, OSError):
        return None

_vt = None
def has_videotoolbox():
    global _vt
    if _vt is None:
        try:
            r = subprocess.run([find_tool('ffmpeg'), '-hide_banner', '-encoders'], capture_output=True, text=True, timeout=30)
            _vt = 'h264_videotoolbox' in r.stdout
        except (subprocess.SubprocessError, OSError, TypeError):
            _vt = False
    return _vt

# ---- GoPro動画の向きの直し ----
# GoPro は「撮り始めた瞬間」のカメラの向きで、動画に回転の情報（90°・180°）を書き込む。
# 撮り始めだけ傾いていて、そのあとまっすぐ持った動画は、再生すると横倒し・逆さになる。
# 動画の中のセンサー記録（重力の向き GRAV）の平均から本当の向きを求め、回転の情報と食い違うものだけ直す。
# 元の動画は書き換えない（軽い版とサムネイルを、直した向きで作る）
_GP_SIZES = {'b': 1, 'B': 1, 's': 2, 'S': 2, 'l': 4, 'L': 4, 'f': 4, 'd': 8}
_GP_FMT = {'b': 'b', 'B': 'B', 's': 'h', 'S': 'H', 'l': 'i', 'L': 'I', 'f': 'f', 'd': 'd'}

def _gpmf_grav(buf):
    import struct
    acc = [0.0, 0.0, 0.0]; n = [0]; scal = [None]
    def walk(b):
        i = 0
        while i + 8 <= len(b):
            key = b[i:i + 4]; typ = chr(b[i + 4]); ss = b[i + 5]; rep_ = struct.unpack('>H', b[i + 6:i + 8])[0]
            ln = ss * rep_; data = b[i + 8:i + 8 + ln]; i += 8 + ((ln + 3) & ~3)
            if typ == '\x00':
                walk(data); continue
            if typ not in _GP_FMT:
                continue
            c = _GP_SIZES[typ]
            if key == b'SCAL':
                scal[0] = [struct.unpack('>' + _GP_FMT[typ], data[k:k + c])[0] for k in range(0, len(data) - c + 1, c)]
            elif key == b'GRAV':
                per = ss // c
                vals = [struct.unpack('>' + _GP_FMT[typ], data[k:k + c])[0] for k in range(0, len(data) - c + 1, c)]
                sc = scal[0] or [1]
                for st in range(0, len(vals) - per + 1, per):
                    for a in range(3):
                        acc[a] += vals[st + a] / (sc[a] if len(sc) > a else sc[0])
                    n[0] += 1
    walk(buf)
    return [x / n[0] for x in acc] if n[0] else None

def video_rotation(full):
    """動画に書かれた回転（0/90/-90/180）"""
    probe = find_tool('ffprobe')
    try:
        r = subprocess.run([probe, '-v', 'error', '-select_streams', 'v:0', '-show_entries', 'stream_side_data=rotation',
                            '-of', 'json', full], capture_output=True, text=True, timeout=60)
        for st in json.loads(r.stdout or '{}').get('streams', []):
            for d in st.get('side_data_list', []):
                if 'rotation' in d:
                    return int(d['rotation'])
    except (subprocess.SubprocessError, ValueError, OSError, TypeError):
        pass
    return 0

# 重力センサーの向きの決め方を、映像で確かめたファームウェアだけ自動で直す。
# H24.01.02.10.00 以降は記録の仕方が違い（表示後の向きで記録されているらしく、正しい縦動画も「直す」と判定してしまった：赤目四十八滝_02）、自動では直さない
GRAV_FW_OK = ('H24.01.01.30.00', 'H24.01.02.02.00')

def gopro_fw(full):
    tool = find_tool('exiftool')
    if not tool:
        return ''
    try:
        return subprocess.run([tool, '-q', '-q', '-m', '-s3', '-FirmwareVersion', full], capture_output=True, text=True, timeout=120).stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return ''

# 直す向き（表示したい回転）→ 回転情報を使わずに読んだ映像にかけるフィルタ
TURN = {180: 'hflip,vflip,', 270: 'transpose=1,', 90: 'transpose=2,'}

def grav_want(g):
    """GoProの重力センサー（撮影中の平均）から、正しい向きを決める。はっきりしないときは None
    y が大きい → 横向きに構えていた（正位置 0／逆さま 180）、x が大きい → 縦向きに構えていた（270／90）"""
    if not g:
        return None
    x, y = g[0], g[1]
    if abs(y) > 0.35 and abs(y) >= abs(x) * 1.7:
        return 0 if y > 0 else 180
    if abs(x) > 0.35 and abs(x) >= abs(y) * 1.7:
        return 270 if x > 0 else 90
    return None   # カメラを真上・真下に向けていたなど

class Orient:
    """GoPro動画ごとに「直す向き」を調べて覚えておく。直さないものは None
    （GoProは録画を始めた瞬間の向きを書き込むので、途中で持ち替えたり、向きの判定がずれたりすると横倒し・逆さまになる）"""
    def __init__(self, cache_dir):
        self.path = os.path.join(cache_dir, 'orient3.json')   # 3：ファームウェアで絞る版   # 2：回転情報が0の動画・縦向き（90度）も調べる版
        self.lock = threading.Lock()
        try:
            self.data = json.load(open(self.path, encoding='utf-8'))
        except (OSError, ValueError):
            self.data = {}

    def fix(self, full):
        try:
            st = os.stat(full)
        except OSError:
            return None
        k = f'{full}|{st.st_size}|{int(st.st_mtime)}'
        if k in self.data:
            return self.data[k]
        res = None
        rot = video_rotation(full)
        if True:   # GoProの動画（センサー記録 gpmd がある）はすべて確かめる
            try:
                probe = find_tool('ffprobe')
                r = subprocess.run([probe, '-v', 'error', '-show_entries', 'stream=index,codec_tag_string', '-of', 'json', full],
                                   capture_output=True, text=True, timeout=60)
                idx = [x['index'] for x in json.loads(r.stdout or '{}').get('streams', []) if x.get('codec_tag_string') == 'gpmd']
                if idx and gopro_fw(full) in GRAV_FW_OK:
                    b = subprocess.run([find_tool('ffmpeg'), '-v', 'error', '-i', full, '-map', f'0:{idx[0]}', '-c', 'copy', '-f', 'data', '-'],
                                       capture_output=True, timeout=300).stdout
                    want = grav_want(_gpmf_grav(b))
                    if want is not None and want != rot % 360:
                        res = want
            except (subprocess.SubprocessError, ValueError, OSError, TypeError):
                return None   # 調べられなかったときは保存しない
        with self.lock:
            self.data[k] = res
            tmp = self.path + f'.{os.getpid()}.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(self.data, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        return res

    # ---- 写真：GoProの写真も「向き」の書き込みがずれることがある。重力センサーの記録（GravityVector）から正しい向きを決める ----
    GOPRO_PHOTO = re.compile(r'^(GOPR|GP|G0|GX)\d.*\.jpe?g$', re.I)
    EXIF_OF = {0: 1, 270: 6, 90: 8, 180: 3}   # 表示したい回転 → EXIF の Orientation の値

    def photo(self, full):
        """GoProの写真で、書き込まれた向きが違っていれば正しい Orientation の値を返す。直さないものは None"""
        if not self.GOPRO_PHOTO.match(os.path.basename(full)):
            return None
        try:
            st = os.stat(full)
        except OSError:
            return None
        k = f'p|{full}|{st.st_size}|{int(st.st_mtime)}'
        if k in self.data:
            return self.data[k]
        res = None
        tool = find_tool('exiftool')
        if not tool:
            return None
        try:
            r = subprocess.run([tool, '-q', '-q', '-m', '-j', '-n', '-b', '-Orientation', '-GravityVector', '-FirmwareVersion', full],
                               capture_output=True, text=True, timeout=60)
            j = (json.loads(r.stdout or '[]') or [{}])[0]
            g = j.get('GravityVector')
            if isinstance(g, str) and g.startswith('base64:'):
                g = base64.b64decode(g[7:]).decode('ascii', 'ignore')
            v = [float(x) for x in str(g or '').split()]
            if len(v) >= 3 and abs(v[2]) < 0.8 and str(j.get('FirmwareVersion', '')) in GRAV_FW_OK:   # 真下・真上に向けて撮ったもの（どちらが上か決まらない）は直さない
                want = grav_want(v)
                if want is not None and self.EXIF_OF[want] != int(j.get('Orientation') or 1):
                    res = self.EXIF_OF[want]
        except (subprocess.SubprocessError, ValueError, OSError, TypeError):
            return None
        with self.lock:
            self.data[k] = res
            tmp = self.path + f'.{os.getpid()}.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(self.data, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        return res

ORIENT = None   # 起動時に作る

# 最後に家族がアプリを使った時刻。動画の軽い版づくりは、使われている間は一時停止して表示を優先する
ACTIVITY = {'t': 0.0}
QUIET = 20   # 最後の操作からこの秒数たったら、裏の変換を再開する

class Converter:
    """mode='full'：再生できない形式（VROなど）をMP4に。mode='light'：重い動画（4K・HEVC）を
    ネット越しでも止まらない軽い版（長い辺1920・H.264・約6Mbps）に。元の動画には触れない"""
    def __init__(self, cache_dir, mode='full'):
        self.mode = mode
        self.dir = os.path.join(cache_dir, 'conv' if mode == 'full' else 'light')
        os.makedirs(self.dir, exist_ok=True)
        self.lock = threading.Lock()
        self.q = []                 # 変換待ち（実パス）
        self.urgent = set()         # 家族が今見ようとしている動画（止めずに作る）
        self.queued = set()         # 変換待ち・変換中のキー
        self.pct = {}               # キー -> 進み具合（0〜100）
        self.cv = threading.Condition(self.lock)
        threading.Thread(target=self._loop, daemon=True).start()

    @staticmethod
    def key(full):
        # 移動・名前変更をしても作り直さなくて済むよう、場所ではなくファイルそのもの（inode・大きさ・更新日時）で決める
        st = os.stat(full)
        return hashlib.sha1(f'{st.st_dev}|{st.st_ino}|{st.st_size}|{st.st_mtime}'.encode()).hexdigest()

    def out(self, k):
        return os.path.join(self.dir, k[:2], k + '.mp4')

    def status(self, full):
        """('ready'|'queued'|'converting'|'failed'|'unavailable', 進み具合)"""
        if not find_tool('ffmpeg'):
            return 'unavailable', None
        k = self.key(full)
        if os.path.exists(self.out(k)):
            return 'ready', 100
        if os.path.exists(self.out(k)[:-4] + '.skip'):
            return 'original', None   # もともと軽い動画なので、そのまま再生する
        fail = self.out(k)[:-4] + '.fail'
        if os.path.exists(fail):
            try:
                if open(fail, encoding='utf-8').read(10).startswith('PROTECTED'):
                    return 'protected', None
            except OSError:
                pass
            return 'failed', None
        with self.lock:
            if k in self.pct:
                return 'converting', self.pct[k]
            if k in self.queued:
                return 'queued', None
        return 'none', None

    def request(self, full, front=False):
        st, _ = self.status(full)
        if st not in ('none', 'queued'):
            return
        k = self.key(full)
        with self.cv:
            if k not in self.queued:
                self.queued.add(k); self.q.append(full); self.cv.notify()
            if front:
                self.urgent.add(k)
                if full in self.q:   # 今見ようとしている動画は先に作る
                    self.q.remove(full); self.q.insert(0, full)

    def _loop(self):
        while True:
            with self.cv:
                while not self.q:
                    self.cv.wait()
                full = self.q.pop(0)
            if self.mode == 'light':   # 裏で作る分は、アプリが使われていない間だけ
                try:
                    k = self.key(full)
                except OSError:
                    k = None
                while k not in self.urgent and time.time() - ACTIVITY['t'] < QUIET:
                    time.sleep(2)
            try:
                self._convert(full)
            except Exception:
                pass

    def _convert(self, full):
        try:
            k = self.key(full)
        except OSError:
            return
        out = self.out(k)
        try:
            if os.path.exists(out):
                return
            os.makedirs(os.path.dirname(out), exist_ok=True)
            fix = ORIENT.fix(full) if (self.mode == 'light' and ORIENT) else None
            if self.mode == 'light':
                info = probe_video(full)
                if fix is None and info and info['codec'] == 'h264' and max(info['w'], info['h']) <= 1920 and info['br'] <= 10e6:
                    open(out[:-4] + '.skip', 'w').close()   # もともと軽いので作らない
                    return
            if self.mode == 'full' and ext_of(full) in ('vro', 'vob') and is_scrambled(full):
                with open(out[:-4] + '.fail', 'w', encoding='utf-8') as f:
                    f.write('PROTECTED コピー制限で暗号化された録画')
                return
            dur = None
            probe = find_tool('ffprobe')
            if probe:
                r = subprocess.run([probe, '-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', full],
                                   capture_output=True, text=True, timeout=120)
                try: dur = float(r.stdout.strip())
                except ValueError: dur = None
            with self.lock:
                self.pct[k] = 0
            tmp = out[:-4] + '.part.mp4'
            urgent = k in self.urgent   # 追加した直後・今見ようとしている動画は、止めず・優先度も下げずに急いで作る

            def light_cmd(gpu):
                hw = has_videotoolbox()   # Mac の動画用ハードウェアで変換（速い）。なければソフトで
                # taskpolicy -b：macOS の「バックグラウンド」扱い。HDDの読み込みも控えめになり、写真の表示を邪魔しない（急ぎの分は使わない）
                bg = ['/usr/sbin/taskpolicy', '-b'] if (os.path.exists('/usr/sbin/taskpolicy') and not urgent) else []
                pre = bg + ['nice', '-n', '5' if urgent else '15', find_tool('ffmpeg'), '-nostdin', '-y', '-v', 'error']
                tail = ['-fpsmax', '60',   # 240fpsなどのスロー撮影も、再生用は60fpsまでで十分
                        '-c:v', 'h264_videotoolbox', '-b:v', '6M', '-maxrate', '8M', '-bufsize', '12M', '-profile:v', 'high'] if hw else [
                        '-fpsmax', '60', '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '23', '-maxrate', '8M', '-bufsize', '12M']
                if gpu:   # 縮小もMacのGPUで行う（いちばん速い）
                    sc = min(1.0, 1920 / max(info['w'], info['h']))
                    tw, th = int(info['w'] * sc) // 2 * 2, int(info['h'] * sc) // 2 * 2
                    return pre + ['-hwaccel', 'videotoolbox', '-hwaccel_output_format', 'videotoolbox_vld', '-i', full,
                                  '-map', '0:v:0', '-map', '0:a:0?', '-vf', f'scale_vt=w={tw}:h={th}'] + tail + [
                                  '-c:a', 'aac', '-b:a', '128k', '-movflags', '+faststart', '-progress', 'pipe:1', tmp]
                turn = '' if fix is None else TURN.get(fix, '')
                return pre + (['-hwaccel', 'videotoolbox'] if hw else []) + (['-noautorotate'] if fix is not None else []) + [
                       '-i', full, '-map', '0:v:0', '-map', '0:a:0?'] + ([] if urgent else ['-threads', '2', '-filter_threads', '2']) + [
                       '-vf', turn + "scale='if(gt(iw,ih),min(1920,iw),-2)':'if(gt(iw,ih),-2,min(1920,ih))'"] + tail + [
                       '-pix_fmt', 'yuv420p', '-c:a', 'aac', '-b:a', '128k', '-movflags', '+faststart', '-progress', 'pipe:1', tmp]

            if self.mode == 'light':
                # GPUで縮小できるのは：回転の情報がなく（横向きのまま）、向きも直さない、8bitの動画
                gpu_ok = bool(has_videotoolbox() and fix is None and info and info['w'] and info['h']
                              and info.get('pix') in ('yuv420p', 'yuvj420p', 'nv12') and video_rotation(full) % 360 == 0)
                tries = [True, False] if gpu_ok else [False]
            else:
                tries = [None]
            for gpu in tries:
                if self.mode == 'light':
                    cmd = light_cmd(gpu)
                else:
                    cmd = ['nice', '-n', '10', find_tool('ffmpeg'), '-nostdin', '-y', '-v', 'error', '-i', full,
                       '-map', '0:v:0', '-map', '0:a:0?', '-vf', 'yadif=deint=interlaced',
                       '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '21', '-pix_fmt', 'yuv420p',
                       '-c:a', 'aac', '-b:a', '160k', '-movflags', '+faststart', '-progress', 'pipe:1', tmp]
                p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                if self.mode == 'light':
                    def pacer():   # 家族がアプリを使っている間は一時停止（今見たい動画・追加した直後の動画の分は止めない）
                        paused = False
                        while p.poll() is None:
                            busy = k not in self.urgent and time.time() - ACTIVITY['t'] < QUIET
                            try:
                                if busy and not paused: p.send_signal(signal.SIGSTOP); paused = True
                                elif not busy and paused: p.send_signal(signal.SIGCONT); paused = False
                            except OSError:
                                break
                            time.sleep(1)
                    threading.Thread(target=pacer, daemon=True).start()
                for line in p.stdout:
                    if line.startswith('out_time_us=') and dur:
                        try:
                            sec = int(line.split('=')[1]) / 1e6
                            with self.lock:
                                self.pct[k] = max(0, min(99, int(sec / dur * 100)))
                        except ValueError:
                            pass
                p.wait()
                if p.returncode == 0 and os.path.exists(tmp) and os.path.getsize(tmp) > 0:
                    break   # できた（GPUで失敗したときだけ、次のやり方で作り直す）
            err = p.stderr.read() if p.stderr else ''
            if p.returncode == 0 and os.path.exists(tmp) and os.path.getsize(tmp) > 0:
                os.replace(tmp, out)
            else:
                try: os.remove(tmp)
                except OSError: pass
                with open(out[:-4] + '.fail', 'w', encoding='utf-8') as f:
                    f.write(err[-2000:])
        finally:
            with self.lock:
                self.pct.pop(k, None); self.queued.discard(k); self.urgent.discard(k)

    def scan(self, root):
        """起動時に、HDDの中の変換が必要な動画をまとめて順番待ちに入れる"""
        def run():
            for d, dirs, files in os.walk(root):
                dirs[:] = [x for x in dirs if not x.startswith('.') and x not in SKIP_DIRS]
                for f in files:
                    if not f.startswith('.') and ext_of(f) in CONV_EXT:
                        try: self.request(os.path.realpath(os.path.join(d, f)))
                        except OSError: pass
        threading.Thread(target=run, daemon=True).start()

SYS_FILES = {'thumbs.db', 'desktop.ini', 'icon\r'}
# ブラウザで直接開くと危険な種類（HTML・SVG など）。開かずにダウンロード扱いにする
RISKY_EXT = {'html', 'htm', 'xhtml', 'shtml', 'svg', 'svgz', 'xml', 'xsl', 'xslt', 'js', 'mjs', 'php', 'swf'}


def file_ok(name):
    """一覧・追加・変更の対象にしてよい普通のファイルか（隠しファイルやシステムのファイルは除く）"""
    return bool(name) and not name.startswith('.') and name.lower() not in SYS_FILES


def ctype(path):
    e = os.path.splitext(path)[1].lower()
    return EXTRA_TYPES.get(e) or mimetypes.guess_type(path)[0] or 'application/octet-stream'

class Handler(BaseHTTPRequestHandler):
    server_version = 'AlbumServer/1'
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):  # 通常のアクセスログは出さない（ファイル名を残さないため）
        pass

    # ---- 共通 ----
    def send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def send_err(self, code, msg=''):
        body = msg.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def token(self):
        for part in (self.headers.get('Cookie') or '').split(';'):
            k, _, v = part.strip().partition('=')
            if k == COOKIE:
                return v
        return ''

    def current_user(self):
        a = self.server.auth
        return a.user_of(self.token()) if a else None

    def allowed(self, rel):
        """ログイン中の人がこのパスを見てよいか（先頭のフォルダで判定）。ログイン機能なしなら常に許可"""
        a = self.server.auth
        if not a:
            return True
        uid = self.current_user()
        if not uid:
            return False
        top = [p for p in rel.split('/') if p][:1]
        return (not top) or top[0] in a.folders(uid)

    def secure_cookie(self):
        host = (self.headers.get('Host') or '').split(':')[0]
        return host.endswith('.ts.net') or self.headers.get('X-Forwarded-Proto') == 'https'

    def set_cookie(self, token, max_age):
        c = f'{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}'
        if self.secure_cookie():
            c += '; Secure'
        self.send_header('Set-Cookie', c)

    def read_json(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n <= 0 or n > 2000000:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode('utf-8'))
        except ValueError:
            return {}

    def same_origin(self):
        """ほかのサイトからの書き込み要求を断る"""
        o = self.headers.get('Origin')
        if not o:
            return True
        return urllib.parse.urlsplit(o).netloc == (self.headers.get('Host') or '')

    def do_POST(self):
        ACTIVITY['t'] = time.time()
        a = self.server.auth
        u = urllib.parse.urlsplit(self.path)
        path = u.path
        if not self.same_origin():
            self.close_connection = True
            return self.send_json({'error': 'このページからは操作できません'}, 403)
        try:
            if path == '/api/upload':
                return self.api_upload(urllib.parse.parse_qs(u.query))
            if path == '/api/mkdir':
                return self.api_mkdir(self.read_json())
            if path == '/api/dupcheck':
                return self.api_dupcheck(self.read_json())
            if path == '/api/trash':
                return self.api_trash(self.read_json())
            if path == '/api/trash/restore':
                return self.api_trash_act(self.read_json(), restore=True)
            if path == '/api/trash/purge':
                return self.api_trash_act(self.read_json(), restore=False)
            if path == '/api/move':
                return self.api_move(self.read_json())
            if path == '/api/rename':
                return self.api_rename(self.read_json())
            if path == '/api/region':
                return self.api_set_region(self.read_json())
            if path == '/api/collections':
                return self.api_save_collections(self.read_json())
        except (BrokenPipeError, ConnectionResetError):
            return
        if not a or path not in ('/api/login', '/api/setup', '/api/logout'):
            self.close_connection = True
            return self.send_err(404, 'not found')
        body = self.read_json()
        if path == '/api/logout':
            a.logout(self.token())
            body = b'{"ok": true}'
            self.send_response(200); self.set_cookie('', 0)
            self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(body))); self.end_headers()
            self.wfile.write(body); return
        uid = str(body.get('user', ''))
        if path == '/api/login':
            token, err = a.login(uid, str(body.get('password', '')))
        else:
            token, err = a.setup(uid, str(body.get('invite', '')), str(body.get('password', '')))
        if not token:
            return self.send_json({'error': err}, 403)
        out = json.dumps({'ok': True, 'me': {'id': uid, 'name': a.data['users'][uid]['display']}}, ensure_ascii=False).encode('utf-8')
        self.send_response(200); self.set_cookie(token, 180 * 86400)
        self.send_header('Content-Type', 'application/json; charset=utf-8'); self.send_header('Content-Length', str(len(out)))
        self.send_header('Cache-Control', 'no-store'); self.end_headers()
        self.wfile.write(out)

    def write_dir(self, rel):
        """書き込んでよいフォルダの実パスを返す。だめなら (None, (status, message))"""
        a = self.server.auth
        if a and not self.current_user():
            return None, (401, 'ログインしてください')
        parts = [p for p in rel.split('/') if p]
        if a and (not parts or not self.allowed(rel)):
            return None, (403, 'このフォルダには追加できません')
        if not os.path.isdir(self.server.root):
            return None, (503, 'HDDが見つかりません（接続されているか確認してください）')
        d = self.safe_path(rel, self.server.root)
        if not d or not os.path.isdir(d) or (parts and parts[0] in SKIP_DIRS):
            return None, (404, 'フォルダが見つかりません')
        return d, None

    def api_upload(self, q):
        self.close_connection = True       # 途中で断った場合に本文が残らないよう、毎回接続を閉じる
        d, err = self.write_dir(q.get('path', [''])[0])
        if err:
            return self.send_json({'error': err[1]}, err[0])
        name = clean_name(q.get('name', [''])[0])
        if not name or not file_ok(name):
            return self.send_json({'error': 'このファイル名は使えません'}, 400)
        try:
            n = int(self.headers.get('Content-Length') or -1)
        except ValueError:
            n = -1
        if n < 0:
            return self.send_json({'error': 'ファイルの大きさがわかりません'}, 411)
        if n > MAX_UPLOAD:
            return self.send_json({'error': 'ファイルが大きすぎます'}, 413)
        if shutil.disk_usage(d).free < n + FREE_MARGIN:
            return self.send_json({'error': 'HDDの空き容量が足りません'}, 507)
        tmp = os.path.join(d, '.upload-' + secrets.token_hex(8) + '.part')
        try:
            left = n
            with open(tmp, 'xb') as f:
                while left > 0:
                    buf = self.rfile.read(min(CHUNK, left))
                    if not buf:
                        raise ConnectionError('途中で切れました')
                    f.write(buf)
                    left -= len(buf)
                f.flush(); os.fsync(f.fileno())
            try:
                mt = int(q.get('mtime', ['0'])[0]) / 1000
            except ValueError:
                mt = 0
            if 0 < mt < time.time() + 86400:
                os.utime(tmp, (mt, mt))
            stem, ext = os.path.splitext(name)
            with NAME_LOCK:
                final, i = name, 2
                while os.path.lexists(os.path.join(d, final)):
                    final = f'{stem} ({i}){ext}'; i += 1
                os.rename(tmp, os.path.join(d, final))
        except Exception as e:
            try: os.remove(tmp)
            except OSError: pass
            if isinstance(e, (BrokenPipeError, ConnectionResetError)):
                raise
            return self.send_json({'error': '保存できませんでした（' + type(e).__name__ + '）'}, 500)
        st = os.stat(os.path.join(d, final))
        self.server.dups.forget()
        # 動画は追加したその場で軽い版（再生用）を作り始める（アプリを使っている間も止めずに作る）
        try:
            fp = os.path.realpath(os.path.join(d, final))
            if kind_of(final) == 'video':
                if ext_of(final) in CONV_EXT and self.server.conv:
                    self.server.conv.request(fp, front=True)
                elif self.server.light:
                    self.server.light.request(fp, front=True)
        except OSError:
            pass
        self.send_json({'ok': True, 'name': final, 'size': st.st_size, 'mtime': int(st.st_mtime * 1000)})

    def api_dupcheck(self, body):
        """追加しようとしている写真・動画が、見られるフォルダの中にすでにあるか（他の人の個人フォルダは調べない）"""
        a = self.server.auth
        uid = self.current_user() if a else None
        if a and not uid:
            return self.send_json({'error': 'ログインしてください'}, 401)
        root = os.path.realpath(self.server.root)
        if not os.path.isdir(root):
            return self.send_json({'error': 'HDDが見つかりません'}, 503)
        if a:
            tops = [t for t in a.folders(uid) if os.path.isdir(os.path.join(root, t))]
        else:
            tops = [x for x in os.listdir(root) if not x.startswith('.') and x not in SKIP_DIRS and os.path.isdir(os.path.join(root, x))]
        items = body.get('files') or []
        if not isinstance(items, list) or len(items) > 5000:
            return self.send_json({'error': '件数が多すぎます'}, 400)
        out = []
        for it in items:
            try:
                size, fp = int(it.get('size')), str(it.get('fp', ''))
            except (TypeError, ValueError):
                out.append(None); continue
            out.append(self.server.dups.find(root, tops, size, fp) if re.match(r'^[0-9a-f]{64}$', fp) else None)
        self.send_json({'found': out})

    def api_mkdir(self, body):
        d, err = self.write_dir(str(body.get('path', '')))
        if err:
            return self.send_json({'error': err[1]}, err[0])
        name = clean_name(body.get('name', ''))
        if not name or name in SKIP_DIRS:
            return self.send_json({'error': 'この名前は使えません'}, 400)
        with NAME_LOCK:
            full = os.path.join(d, name)
            if os.path.lexists(full):
                return self.send_json({'error': '同じ名前のフォルダ（またはファイル）がすでにあります'}, 409)
            try:
                os.mkdir(full)
            except OSError as e:
                return self.send_json({'error': '作れませんでした（' + type(e).__name__ + '）'}, 500)
        self.send_json({'ok': True, 'name': name})

    # ---- 削除（ゴミ箱）・移動・名前変更 ----
    def item_path(self, rel):
        """変更してよい既存の写真・動画・フォルダの実パス。だめなら (None, (status, message))"""
        a = self.server.auth
        if a and not self.current_user():
            return None, (401, 'ログインしてください')
        parts = [p for p in str(rel).split('/') if p]
        if not parts or (a and len(parts) < 2):
            return None, (403, 'いちばん上のフォルダは変更できません')
        if not self.allowed('/'.join(parts)):
            return None, (403, 'このフォルダは変更できません')
        if not os.path.isdir(self.server.root):
            return None, (503, 'HDDが見つかりません（接続されているか確認してください）')
        full = self.safe_path('/'.join(parts), self.server.root)
        raw = os.path.join(self.server.root, *parts)
        if not full or not os.path.lexists(raw) or os.path.islink(raw) or parts[0] in SKIP_DIRS:
            return None, (404, '見つかりません')
        if os.path.isfile(full) and not file_ok(parts[-1]):
            return None, (403, 'このファイルは変更できません')
        return full, None

    def trash_dir(self):
        return os.path.join(self.server.root, TRASH)

    def free_name(self, d, name, isdir):
        stem, ext = (name, '') if isdir else os.path.splitext(name)
        final, i = name, 2
        while os.path.lexists(os.path.join(d, final)):
            final = f'{stem} ({i}){ext}'; i += 1
        return final

    def rel_of(self, full):
        return os.path.relpath(full, os.path.realpath(self.server.root)).replace(os.sep, '/')

    def api_trash(self, body):
        items = body.get('items') or []
        if not isinstance(items, list) or not 0 < len(items) <= 2000:
            return self.send_json({'error': '対象がありません'}, 400)
        done, errors = [], []
        uid = self.current_user()
        for rel in items:
            full, err = self.item_path(rel)
            if err:
                errors.append(f'{rel}：{err[1]}'); continue
            tid = time.strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(4)
            box = os.path.join(self.trash_dir(), tid)
            try:
                with NAME_LOCK:
                    os.makedirs(box)
                    isdir = os.path.isdir(full)
                    size = 0 if isdir else os.path.getsize(full)
                    name = os.path.basename(full)
                    os.rename(full, os.path.join(box, name))
                    meta = {'orig': self.rel_of(full), 'name': name, 'kind': 'dir' if isdir else (kind_of(name) or 'file'),
                            'size': size, 'at': int(time.time() * 1000), 'by': uid}
                    with open(os.path.join(self.trash_dir(), tid + '.json'), 'w', encoding='utf-8') as f:
                        json.dump(meta, f, ensure_ascii=False)
                done.append(rel)
            except OSError as e:
                errors.append(f'{rel}：ゴミ箱に移せませんでした（{type(e).__name__}）')
        self.send_json({'ok': True, 'done': done, 'errors': errors})

    def trash_items(self):
        """見てよいゴミ箱の中身 [(id, meta)]（新しい順）"""
        out = []
        t = self.trash_dir()
        if not os.path.isdir(t):
            return out
        for fn in os.listdir(t):
            if not fn.endswith('.json'):
                continue
            tid = fn[:-5]
            try:
                with open(os.path.join(t, fn), encoding='utf-8') as f:
                    m = json.load(f)
            except (OSError, ValueError):
                continue
            if self.allowed(m.get('orig', '')) and os.path.lexists(os.path.join(t, tid, m.get('name', ''))):
                out.append((tid, m))
        out.sort(key=lambda x: -x[1].get('at', 0))
        return out

    def api_trash_list(self):
        a = self.server.auth
        if a and not self.current_user():
            return self.send_json({'error': 'ログインしてください'}, 401)
        names = {k: v['display'] for k, v in a.data['users'].items()} if a else {}
        items = [{'id': tid, 'name': m['name'], 'orig': m['orig'], 'kind': m.get('kind'), 'size': m.get('size', 0),
                  'at': m.get('at', 0), 'by': names.get(m.get('by'), '')} for tid, m in self.trash_items()]
        self.send_json({'items': items})

    def api_trash_act(self, body, restore):
        a = self.server.auth
        if a and not self.current_user():
            return self.send_json({'error': 'ログインしてください'}, 401)
        want = set(body.get('ids') or [])
        done, errors = [], []
        t = self.trash_dir()
        for tid, m in self.trash_items():
            if tid not in want:
                continue
            src = os.path.join(t, tid, m['name'])
            try:
                with NAME_LOCK:
                    if restore:
                        parts = [p for p in m['orig'].split('/') if p]
                        parent = os.path.join(self.server.root, *parts[:-1])
                        if not self.safe_path('/'.join(parts[:-1]), self.server.root):
                            raise OSError('戻し先が不正です')
                        os.makedirs(parent, exist_ok=True)
                        final = self.free_name(parent, m['name'], os.path.isdir(src))
                        os.rename(src, os.path.join(parent, final))
                    else:
                        if os.path.isdir(src) and not os.path.islink(src):
                            shutil.rmtree(src)
                        else:
                            os.remove(src)
                    os.remove(os.path.join(t, tid + '.json'))
                    try: os.rmdir(os.path.join(t, tid))
                    except OSError: pass
                done.append(tid)
            except OSError as e:
                errors.append(f'{m["name"]}：{e}')
        self.send_json({'ok': True, 'done': done, 'errors': errors})

    def api_move(self, body):
        dest, err = self.write_dir(str(body.get('dest', '')))
        if err:
            return self.send_json({'error': err[1]}, err[0])
        items = body.get('items') or []
        if not isinstance(items, list) or not 0 < len(items) <= 2000:
            return self.send_json({'error': '対象がありません'}, 400)
        done, errors, renamed, moved = [], [], [], []
        dest_rel = os.path.relpath(dest, self.server.root).replace(os.sep, '/')
        if dest_rel == '.': dest_rel = ''
        for rel in items:
            full, e = self.item_path(rel)
            if e:
                errors.append(f'{rel}：{e[1]}'); continue
            name = os.path.basename(full)
            if os.path.dirname(full) == dest:
                errors.append(f'{name}：すでにこのフォルダにあります'); continue
            if os.path.isdir(full) and (dest == full or dest.startswith(full + os.sep)):
                errors.append(f'{name}：フォルダをその中には移せません'); continue
            try:
                with NAME_LOCK:
                    final = self.free_name(dest, name, os.path.isdir(full))
                    os.rename(full, os.path.join(dest, final))
                done.append(rel)
                moved.append({'from': rel, 'to': (dest_rel + '/' if dest_rel else '') + final})   # 「元に戻す」用
                if os.path.isdir(os.path.join(dest, final)):
                    coll_rename(self.server.root, rel, (dest_rel + '/' if dest_rel else '') + final)
                if final != name:
                    renamed.append(f'{name} → {final}')
            except OSError as ex:
                errors.append(f'{name}：移せませんでした（{type(ex).__name__}）')
        self.send_json({'ok': True, 'done': done, 'errors': errors, 'renamed': renamed, 'moved': moved})

    def api_rename(self, body):
        full, err = self.item_path(body.get('path', ''))
        if err:
            return self.send_json({'error': err[1]}, err[0])
        name = clean_name(body.get('name', ''))
        isdir = os.path.isdir(full)
        if not name or (isdir and name in SKIP_DIRS):
            return self.send_json({'error': 'この名前は使えません'}, 400)
        if not isdir and os.path.splitext(name)[1].lower() != os.path.splitext(full)[1].lower():
            return self.send_json({'error': '拡張子（.jpg や .pdf など）は変えられません'}, 400)
        new = os.path.join(os.path.dirname(full), name)
        with NAME_LOCK:
            if os.path.lexists(new) and not os.path.samefile(new, full):
                return self.send_json({'error': '同じ名前がすでにあります'}, 409)
            try:
                os.rename(full, new)
            except OSError as e:
                return self.send_json({'error': '名前を変えられませんでした（' + type(e).__name__ + '）'}, 500)
        if isdir:
            old_rel = '/'.join(p for p in str(body.get('path', '')).split('/') if p)
            coll_rename(self.server.root, old_rel, '/'.join(old_rel.split('/')[:-1] + [name]))
        self.send_json({'ok': True, 'name': name})

    def api_save_collections(self, body):
        top = str(body.get('path', '')).strip('/')
        if not top or '/' in top:
            return self.send_json({'error': '人物のフォルダを選んでください'}, 400)
        d, err = self.write_dir(top)
        if err:
            return self.send_json({'error': err[1]}, err[0])
        cols = body.get('collections')
        if not isinstance(cols, list) or len(cols) > 200:
            return self.send_json({'error': '内容が正しくありません'}, 400)
        out = coll_clean(cols)
        with NAME_LOCK:
            coll_write(self.server.root, top, out)
        self.send_json({'ok': True, 'collections': out})

    def safe_path(self, rel, base):
        """base の中にあるパスだけを許可する（.. や隠しファイル、シンボリックリンクでの抜け出しを防ぐ）"""
        parts = [p for p in rel.split('/') if p not in ('', '.')]
        if any(p == '..' or p.startswith('.') for p in parts):
            return None
        full = os.path.realpath(os.path.join(base, *parts))
        real_base = os.path.realpath(base)
        if full != real_base and not full.startswith(real_base + os.sep):
            return None
        return full

    def do_HEAD(self):
        self.do_GET(head=True)

    def do_GET(self, head=False):
        ACTIVITY['t'] = time.time()
        u = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(u.path)
        q = urllib.parse.parse_qs(u.query)
        try:
            if path == '/api/info':
                root = self.server.root
                info = {'app': 'photo-album-server', 'version': 2, 'name': os.path.basename(root.rstrip('/')),
                        'available': os.path.isdir(root), 'auth': bool(self.server.auth)}
                if self.server.auth:
                    uid = self.current_user()
                    info['users'] = self.server.auth.users_public()
                    info['me'] = {'id': uid, 'name': self.server.auth.data['users'][uid]['display']} if uid else None
                return self.send_json(info)
            if path == '/api/list':
                rel = q.get('path', [''])[0]
                if not self.allowed(rel):
                    return self.send_json({'error': 'ログインしてください'}, 401)
                return self.api_list(rel)
            if path == '/api/trash':
                return self.api_trash_list()
            if path == '/api/places':
                return self.api_places(q)
            if path == '/api/stays':
                return self.api_stays(q)
            if path == '/api/collections':
                rel = q.get('path', [''])[0]
                if not rel or '/' in rel.strip('/') or not self.allowed(rel):
                    return self.send_json({'error': 'ログインしてください'}, 401)
                return self.send_json({'collections': coll_load(self.server.root, rel.strip('/'))})
            if path == '/api/regions':
                rel = q.get('path', [''])[0]
                if not self.allowed(rel):
                    return self.send_json({'error': 'ログインしてください'}, 401)
                return self.api_regions(rel)
            if path.startswith('/trashthumb/'):
                tid = path.split('/', 2)[2]
                for t, m in self.trash_items():
                    if t == tid and m.get('kind') in ('image', 'video'):
                        return self.send_thumb(os.path.join(self.trash_dir(), t, m['name']), head)
                return self.send_err(404, 'not found')
            if path.startswith('/light/'):
                rel = path.split('/', 2)[2]
                if not self.allowed(rel) or not [p for p in rel.split('/') if p][1:]:
                    return self.send_err(401, 'login required')
                return self.api_light(self.safe_path(rel, self.server.root), head, 'status' in q)
            if path.startswith('/play/'):
                rel = path.split('/', 2)[2]
                if not self.allowed(rel) or not [p for p in rel.split('/') if p][1:]:
                    return self.send_err(401, 'login required')
                return self.api_play(self.safe_path(rel, self.server.root), head, 'dl' in q, 'status' in q)
            if path.startswith('/media/') or path.startswith('/thumb/') or path.startswith('/view/'):
                rel = path.split('/', 2)[2]
                if not self.allowed(rel) or not [p for p in rel.split('/') if p][1:]:
                    return self.send_err(401, 'login required')
                if path.startswith('/media/'):
                    return self.send_file(self.safe_path(rel, self.server.root), head, media=True, dl='dl' in q)
                if path.startswith('/view/'):
                    return self.send_thumb(self.safe_path(rel, self.server.root), head, size=VIEW)
                return self.send_thumb(self.safe_path(rel, self.server.root), head)
            rel = path.lstrip('/') or 'index.html'
            if rel.endswith('/'):
                rel += 'index.html'
            return self.send_file(self.safe_path(rel, self.server.app), head, media=False)
        except (BrokenPipeError, ConnectionResetError):
            pass

    # ---- 地域（アルバム一覧の「地域別」表示） ----
    def api_regions(self, rel):
        root = self.server.root
        full = self.safe_path(rel, root)
        if not full or not os.path.isdir(full):
            return self.send_json({'error': 'フォルダが見つかりません'}, 404)
        out = {}
        try:
            names = [e.name for e in os.scandir(full) if e.is_dir(follow_symlinks=False) and not e.name.startswith('.') and e.name not in SKIP_DIRS]
        except OSError:
            names = []
        for n in names:
            if not rel.strip('/') and not self.allowed(n):
                continue
            r = album_region(os.path.join(full, n), n, self.server.taken, self.server.geo)
            if r:
                out[n] = r
        self.send_json({'regions': out, 'prefs': PREFS})

    def api_set_region(self, body):
        full, err = self.item_path(body.get('path', ''))
        if err:
            return self.send_json({'error': err[1]}, err[0])
        if not os.path.isdir(full):
            return self.send_json({'error': 'アルバム（フォルダ）ではありません'}, 400)
        pref = str(body.get('pref') or '')
        country = str(body.get('country') or '').strip()[:40]
        if pref and pref not in PREFS:
            return self.send_json({'error': '都道府県名が正しくありません'}, 400)
        mp = os.path.join(full, META_NAME)
        try:
            meta = json.load(open(mp, encoding='utf-8'))
            if not isinstance(meta, dict):
                meta = {}
        except (OSError, ValueError):
            meta = {}
        if pref or country:
            meta['region'] = {'pref': pref, 'country': '日本' if pref else country}
        else:
            meta.pop('region', None)   # 「自動に戻す」
        try:
            if meta:
                tmp = mp + '.tmp'
                with open(tmp, 'w', encoding='utf-8') as f:
                    json.dump(meta, f, ensure_ascii=False)
                os.replace(tmp, mp)
            elif os.path.exists(mp):
                os.remove(mp)
        except OSError as e:
            return self.send_json({'error': '保存できませんでした（' + type(e).__name__ + '）'}, 500)
        self.send_json({'ok': True})

    # ---- フォルダ一覧 ----
    def api_list(self, rel):
        root = self.server.root
        if not os.path.isdir(root):
            return self.send_json({'error': 'HDDが見つかりません（接続されているか確認してください）'}, 503)
        full = self.safe_path(rel, root)
        if not full or not os.path.isdir(full):
            return self.send_json({'error': 'フォルダが見つかりません'}, 404)
        dirs, files, media = [], [], []
        try:
            with os.scandir(full) as it:
                for e in it:
                    if e.name.startswith('.'):
                        continue
                    try:
                        if e.is_dir(follow_symlinks=False):
                            if e.name not in SKIP_DIRS and (rel.strip('/') or self.allowed(e.name)):
                                dirs.append(e.name)
                        elif e.is_file(follow_symlinks=False) and file_ok(e.name) and (rel.strip('/') or not self.server.auth):
                            st = e.stat()
                            item = {'name': e.name, 'size': st.st_size, 'mtime': int(st.st_mtime * 1000)}
                            if kind_of(e.name):
                                media.append((item, os.path.realpath(e.path), st))
                                if ORIENT and kind_of(e.name) == 'image' and ORIENT.data.get(f'p|{os.path.realpath(e.path)}|{st.st_size}|{int(st.st_mtime)}'):
                                    item['fixrot'] = 2   # 向きを直した写真（サムネイルを作り直したので、URLを変えて古いものを使わせない）
                            if ext_of(e.name) in CONV_EXT and self.server.conv:
                                fp = os.path.realpath(e.path)
                                self.server.conv.request(fp)
                                item['conv'] = self.server.conv.status(fp)[0]
                            elif self.server.light and kind_of(e.name) == 'video':
                                try:
                                    if self.server.light.status(os.path.realpath(e.path))[0] == 'ready':
                                        item['light'] = 1   # 軽い版ができている
                                    if ORIENT and ORIENT.data.get(f'{os.path.realpath(e.path)}|{st.st_size}|{int(st.st_mtime)}') is not None:
                                        item['fixrot'] = 2   # 向きを直した動画
                                except OSError:
                                    pass
                            files.append(item)
                    except OSError:
                        continue
        except PermissionError:
            return self.send_json({'error': 'このフォルダは開けません（アクセス権がありません）'}, 403)
        if media and self.server.taken:
            self.server.taken.read([(p, st) for _, p, st in media])
            for item, p, st in media:
                t = self.server.taken.get(p, st)
                if t:
                    item['taken'] = t
                g = self.server.taken.gps(p, st)
                if g:
                    item['gps'] = [round(g[0], 5), round(g[1], 5)]   # 振り分けで「同じ場所の写真」をまとめるため
        self.send_json({'dirs': dirs, 'files': files})

    # ---- ファイル送信（動画の途中再生に必要な Range 要求に対応） ----
    def api_stays(self, q):
        a = self.server.auth
        uid = self.current_user() if a else None
        if a and not uid:
            return self.send_json({'error': 'ログインしてください'}, 401)
        st = self.server.stays
        urls = st.cal.mine(uid) if st else set()
        if not urls:
            return self.send_json({'available': False})   # 宿泊データを見られるカレンダーがない人
        data = st.get(urls, refresh=q.get('refresh', [''])[0] == '1')
        self.send_json({'available': True, 'stays': data['stays'], 'builtAt': data['builtAt'],
                        'calendars': [c.get('name') or '' for c in st.cal.calendars() if c['url'] in urls]})

    def api_places(self, q):
        a = self.server.auth
        uid = self.current_user() if a else None
        if a and not uid:
            return self.send_json({'error': 'ログインしてください'}, 401)
        start = (q.get('from', [''])[0])[:10]
        end = (q.get('to', [''])[0] or start)[:10]
        if not re.match(r'^\d{4}-\d{2}-\d{2}$', start) or not re.match(r'^\d{4}-\d{2}-\d{2}$', end):
            return self.send_json({'error': '日付の形が違います'}, 400)
        cal = self.server.calendar
        hits = cal.find(uid, start, end) if cal else None
        self.send_json({'available': hits is not None, 'events': hits or []})

    def api_light(self, full, head, only_status):
        """重い動画の軽い版。?status=1 は状態だけ（まだなら先に作るよう頼む）"""
        c = self.server.light
        if not c or not full or not os.path.isfile(full) or kind_of(os.path.basename(full)) != 'video' or ext_of(full) in CONV_EXT:
            return self.send_err(404, 'not found')
        st, pct = c.status(full)
        if only_status:
            if st in ('none', 'queued'):
                c.request(full, front=True); st = 'queued' if st == 'none' else st
            return self.send_json({'status': st, 'pct': pct})
        if st == 'ready':
            return self.send_file(c.out(c.key(full)), head, media=True)
        self.send_err(404, 'not ready')

    def api_play(self, full, head, dl, only_status=False):
        if not full or not os.path.isfile(full) or ext_of(full) not in CONV_EXT or not self.server.conv:
            return self.send_err(404, 'not found')
        c = self.server.conv
        st, pct = c.status(full)
        if only_status:
            if st == 'none':
                c.request(full); st = 'queued'
            return self.send_json({'status': st, 'pct': pct})
        if st == 'ready':
            name = os.path.splitext(os.path.basename(full))[0] + '.mp4'
            return self.send_file(c.out(c.key(full)), head, media=True, dl=dl, dl_name=name)
        if st == 'none':
            c.request(full); st = 'queued'
        msg = {'queued': 'MP4への変換を待っています', 'converting': 'MP4に変換しています',
               'failed': 'この動画は変換できませんでした（コピー制限のある録画や、壊れたファイルの可能性があります）',
               'unavailable': '変換ソフト（ffmpeg）がこのMacに入っていません',
               'protected': 'コピー制限（CPRM）で暗号化された録画のため、再生・変換できません'}[st]
        self.send_json({'status': st, 'pct': pct, 'message': msg}, 202 if st in ('queued', 'converting') else 409)

    def send_file(self, full, head, media, dl=False, dl_name=None):
        if not full or not os.path.isfile(full) or (media and not file_ok(os.path.basename(full))):
            return self.send_err(404, 'not found')
        risky = media and ext_of(os.path.basename(full)) in RISKY_EXT
        if risky:
            dl = True
        size = os.path.getsize(full)
        start, end = 0, size - 1
        rng = self.headers.get('Range')
        status = 200
        if rng:
            m = re.match(r'bytes=(\d*)-(\d*)$', rng.strip())
            if not m or (m.group(1) == '' and m.group(2) == ''):
                self.send_response(416); self.send_header('Content-Range', f'bytes */{size}'); self.send_header('Content-Length', '0'); self.end_headers(); return
            if m.group(1) == '':
                n = int(m.group(2)); start = max(0, size - n)
            else:
                start = int(m.group(1))
                if m.group(2):
                    end = min(int(m.group(2)), size - 1)
            if start > end or start >= size:
                self.send_response(416); self.send_header('Content-Range', f'bytes */{size}'); self.send_header('Content-Length', '0'); self.end_headers(); return
            status = 206
        length = end - start + 1
        self.send_response(status)
        self.send_header('Content-Type', 'application/octet-stream' if risky else ctype(full))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Accept-Ranges', 'bytes')
        self.send_header('Content-Length', str(length))
        if status == 206:
            self.send_header('Content-Range', f'bytes {start}-{end}/{size}')
        if dl:
            self.send_header('Content-Disposition', "attachment; filename*=UTF-8''" + urllib.parse.quote(dl_name or os.path.basename(full)))
        self.send_header('Cache-Control', 'private, max-age=3600' if media else 'no-cache')
        self.end_headers()
        if head:
            return
        with open(full, 'rb') as f:
            f.seek(start)
            left = length
            while left > 0:
                buf = f.read(min(CHUNK, left))
                if not buf:
                    break
                self.wfile.write(buf)
                left -= len(buf)

    # ---- サムネイル ----
    def send_thumb(self, full, head, size=THUMB):
        if not full or not os.path.isfile(full):
            return self.send_err(404, 'not found')
        k = kind_of(os.path.basename(full))
        if not k or (size != THUMB and k != 'image'):
            return self.send_err(404, 'not found')
        cache = cache_path(self.server.cache, full, size)
        if not os.path.exists(cache):
            with (thumb_sem if size == THUMB else view_sem):
                if not os.path.exists(cache):
                    ok = make_thumb(full, k, cache, size)
                    if not ok:
                        return self.send_err(404, 'thumbnail failed')
        with open(cache, 'rb') as f:
            data = f.read()
        self.send_response(200)
        self.send_header('Content-Type', 'image/jpeg')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'private, max-age=31536000, immutable')
        self.end_headers()
        if not head:
            self.wfile.write(data)

def make_thumb(src, kind, out, size=THUMB):
    """macOS の sips（画像）/ qlmanage（動画）でサムネイルを作る。どちらも元ファイルは変更しない"""
    os.makedirs(os.path.dirname(out), exist_ok=True)
    tmpdir = tempfile.mkdtemp(prefix='albumthumb-')
    try:
        if kind == 'image' and shutil.which('sips'):
            tmp = os.path.join(tmpdir, 't.jpg')
            r = subprocess.run(['sips', '-s', 'format', 'jpeg', '-s', 'formatOptions', '80' if size == THUMB else '85', '-Z', str(size), src, '--out', tmp],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
            if r.returncode == 0 and os.path.exists(tmp):
                o = ORIENT.photo(src) if ORIENT else None
                if o and find_tool('exiftool'):   # 向きを直す写真：縮小した画像の「向き」だけを書き換える（元の写真には触れない）
                    subprocess.run([find_tool('exiftool'), '-q', '-m', '-n', '-overwrite_original', f'-Orientation={o}', tmp],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
                shutil.move(tmp, out); return True
        fix = ORIENT.fix(src) if (kind == 'video' and ORIENT and ext_of(src) not in CONV_EXT) else None
        if fix is not None and find_tool('ffmpeg'):   # GoProの向きを直す動画
            tmp = os.path.join(tmpdir, 't.jpg')
            for ss in ('3', '0'):
                subprocess.run([find_tool('ffmpeg'), '-nostdin', '-v', 'error', '-noautorotate', '-ss', ss, '-i', src, '-frames:v', '1',
                                '-vf', TURN.get(fix, '') + f"scale='if(gt(iw,ih),{size},-2)':'if(gt(iw,ih),-2,{size})'", '-q:v', '4', tmp],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
                if os.path.exists(tmp) and os.path.getsize(tmp) > 0:
                    shutil.move(tmp, out); return True
            return False
        if kind == 'video' and ext_of(src) in CONV_EXT and find_tool('ffmpeg'):
            tmp = os.path.join(tmpdir, 't.jpg')
            for ss in ('8', '0'):
                subprocess.run([find_tool('ffmpeg'), '-nostdin', '-v', 'error', '-ss', ss, '-i', src, '-frames:v', '1',
                                '-vf', f'yadif=deint=interlaced,scale={size}:-2', '-q:v', '4', tmp],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
                if os.path.exists(tmp) and os.path.getsize(tmp) > 0:
                    shutil.move(tmp, out); return True
            return False
        if kind == 'video' and shutil.which('qlmanage'):
            subprocess.run(['qlmanage', '-t', '-s', str(THUMB), '-o', tmpdir, src],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
            pngs = [f for f in os.listdir(tmpdir) if f.endswith('.png')]
            if pngs:
                png = os.path.join(tmpdir, pngs[0]); tmp = os.path.join(tmpdir, 't.jpg')
                r = subprocess.run(['sips', '-s', 'format', 'jpeg', '-s', 'formatOptions', '80', png, '--out', tmp],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
                if r.returncode == 0 and os.path.exists(tmp):
                    shutil.move(tmp, out); return True
        # macOS 以外（テスト用）：画像は元ファイルをそのまま使う
        if kind == 'image' and not shutil.which('sips') and ext_of(src) in ('jpg', 'jpeg', 'png'):
            shutil.copyfile(src, out); return True
        return False
    except (subprocess.TimeoutExpired, OSError):
        return False
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', required=True, help='アルバムとして見せるフォルダ（外付けHDDなど）')
    ap.add_argument('--app', required=True, help='アプリ（index.html など）のフォルダ')
    ap.add_argument('--port', type=int, default=8787)
    ap.add_argument('--host', default='127.0.0.1', help='待ち受けるアドレス。カンマ区切りで複数可')
    ap.add_argument('--cache', default=os.path.expanduser('~/Library/Caches/AlbumServer'))
    ap.add_argument('--users', default='', help='家族ごとのログイン設定（users.json）。指定するとログインが必要になる')
    a = ap.parse_args()
    auth = Auth(a.users) if a.users else None
    os.makedirs(a.cache, exist_ok=True)
    conv = Converter(a.cache)
    global ORIENT
    ORIENT = Orient(a.cache)
    light = Converter(a.cache, 'light')
    def warm_light():   # 30分ごとに、まだないサムネイルと軽い版を探して作る（Finderで直接入れた動画も拾う）
        time.sleep(20)
        while True:
            try:
                warm_once()
            except Exception:
                pass
            time.sleep(1800)
    def warm_once():   # 重い動画の軽い版を、裏で少しずつ作っておく（1本ずつ・優先度低め）
        # データの場所に light-rush という空ファイルがあれば、残っている分をアプリ使用中も止めずに一気に作る（1回きり）
        flag = os.path.join(os.path.dirname(os.path.abspath(a.users)), 'light-rush') if a.users else ''
        rush = bool(flag) and os.path.exists(flag)
        if rush:
            try: os.remove(flag)
            except OSError: pass
        # その前に、まだないサムネイルを作っておく（新しく追加した写真もすぐ一覧に出るように）
        made = 0
        for d, dirs, files in os.walk(os.path.abspath(a.root)):
            dirs[:] = sorted(x for x in dirs if not x.startswith('.') and x not in SKIP_DIRS)
            for f in sorted(files):
                k = kind_of(f)
                if f.startswith('.') or k not in ('image', 'video'):
                    continue
                try:
                    full = os.path.realpath(os.path.join(d, f))
                    out = cache_path(a.cache, full, THUMB)
                    if os.path.exists(out) or os.path.exists(out + '.fail'):
                        continue
                    os.makedirs(os.path.dirname(out), exist_ok=True)
                    with thumb_sem:
                        if make_thumb(full, k, out, THUMB):
                            made += 1
                    time.sleep(0.05)
                except Exception:
                    pass
        print(f'サムネイルの準備：{made}件作成', flush=True)
        for d, dirs, files in os.walk(os.path.abspath(a.root)):
            dirs[:] = sorted(x for x in dirs if not x.startswith('.') and x not in SKIP_DIRS)
            for f in sorted(files):
                if not f.startswith('.') and kind_of(f) == 'video' and ext_of(f) not in CONV_EXT:
                    try:
                        light.request(os.path.realpath(os.path.join(d, f)), front=rush)
                    except OSError:
                        pass
    threading.Thread(target=warm_light, daemon=True).start()
    dups = DupIndex()
    taken = TakenIndex(a.cache)
    geo = Geo(a.cache)
    taken.geo = geo
    calendar = Calendar(os.path.join(os.path.dirname(os.path.abspath(a.users)), 'calendars.json')) if a.users else None
    stays = Stays(calendar, geo, taken, os.path.join(os.path.dirname(os.path.abspath(a.users)), 'stay-fixes.json')) if calendar else None
    if stays:
        def warm_stays():   # 起動しておいて、宿泊データを先に作っておく（位置の検索に少し時間がかかるため）
            time.sleep(5)
            try:
                for uid in sorted({u for c in calendar.calendars() for u in (c.get('users') or []) if u}):
                    stays.get(calendar.mine(uid))
            except Exception as e:
                print('宿泊データの準備に失敗:', type(e).__name__, flush=True)
        threading.Thread(target=warm_stays, daemon=True).start()
    taken.warm(os.path.abspath(a.root))
    conv.scan(os.path.abspath(a.root))
    servers = []
    for host in [h.strip() for h in a.host.split(',') if h.strip()]:   # 例：--host 127.0.0.1,100.x.x.x
        srv = ThreadingHTTPServer((host, a.port), Handler)
        srv.daemon_threads = True
        srv.root = os.path.abspath(a.root)
        srv.app = os.path.abspath(a.app)
        srv.cache = a.cache
        srv.auth = auth
        srv.conv = conv
        srv.light = light
        srv.dups = dups
        srv.taken = taken
        srv.geo = geo
        srv.calendar = calendar
        srv.stays = stays
        servers.append(srv)
        print(f'AlbumServer: http://{host}:{a.port}/  root={srv.root}', flush=True)
    for srv in servers[1:]:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    servers[0].serve_forever()

if __name__ == '__main__':
    main()
