#!/usr/bin/env python3
"""飲食店ホームページ向け 共通セキュリティチェック（静的サイト用）

使い方（リポジトリの一番上で実行）:
  python tools/security/security_check.py check            # 公開前チェック（ファイル）
  python tools/security/security_check.py check --history  # 全コミット履歴の秘密情報も検査
  python tools/security/security_check.py csp              # CSP を自動生成して HTML に書き込む
  python tools/security/security_check.py strip-meta       # 画像の位置情報・メタデータを消す
  python tools/security/security_check.py live             # 公開後チェック（本番URLを読むだけ）

設定は同じフォルダの security.json に書く。外部への攻撃や負荷をかける診断はしない。
終了コード: 0=問題なし / 1=要修正(HIGH以上) / 2=設定エラー
"""
import base64, hashlib, json, os, re, socket, ssl, subprocess, sys, datetime, urllib.request, urllib.error
from html.parser import HTMLParser

HERE = os.path.dirname(os.path.abspath(__file__))
CONF_PATH = os.path.join(HERE, "security.json")
ROOT = os.getcwd()
SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
findings = []


def add(sev, code, msg, where=""):
    findings.append((sev, code, msg, where))


def load_conf():
    try:
        with open(CONF_PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        print(f"[設定エラー] {CONF_PATH}: {e}")
        sys.exit(2)


# ---------- 秘密情報 ----------
SECRET_PATTERNS = [
    ("PRIVATE_KEY", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("GITHUB_TOKEN", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("AWS_KEY", r"\bAKIA[0-9A-Z]{16}\b"),
    ("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("OPENAI_ANTHROPIC_KEY", r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{24,}\b"),
    ("SLACK_TOKEN", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    ("STRIPE_KEY", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    ("LINE_TOKEN", r"(?i)channel[_-]?(?:access[_-]?)?token\s*[:=]\s*['\"][A-Za-z0-9+/=]{40,}"),
    ("GENERIC_SECRET", r"(?i)\b(?:api[_-]?key|secret|passw(?:or)?d|access[_-]?token)\b\s*[:=]\s*['\"][^'\"\s]{12,}['\"]"),
]
SECRET_RE = [(n, re.compile(p)) for n, p in SECRET_PATTERNS]
FORBIDDEN_FILES = re.compile(r"(^|/)(\.env(\..*)?|id_rsa|id_ed25519|.*\.pem|.*\.key|.*\.p12|.*\.pfx|credentials\.json|service[-_]account.*\.json|\.npmrc|\.pypirc)$", re.I)
TEXT_EXT = {".html", ".htm", ".js", ".mjs", ".css", ".json", ".txt", ".xml", ".md", ".yml", ".yaml", ".py", ".svg", ".webmanifest", ""}


def scan_text(text, where):
    for name, rx in SECRET_RE:
        for m in rx.finditer(text):
            frag = m.group(0)
            add("CRITICAL", "SECRET", f"{name} らしき文字列: {frag[:6]}…", where)


def iter_files(conf):
    skip = set(conf.get("skip_dirs", [])) | {".git", "node_modules"}
    for dp, dns, fns in os.walk(ROOT):
        dns[:] = [d for d in dns if d not in skip]
        for fn in fns:
            yield os.path.relpath(os.path.join(dp, fn), ROOT).replace(os.sep, "/")


def check_files(conf):
    max_mb = conf.get("max_file_mb", 10)
    for rel in iter_files(conf):
        if FORBIDDEN_FILES.search(rel):
            add("CRITICAL", "FORBIDDEN_FILE", "公開してはいけない種類のファイル", rel)
        p = os.path.join(ROOT, rel)
        size = os.path.getsize(p)
        if size > max_mb * 1024 * 1024:
            add("MEDIUM", "LARGE_FILE", f"{size/1048576:.1f}MB（表示が遅くなる）", rel)
        if os.path.splitext(rel)[1].lower() in TEXT_EXT and size < 5_000_000:
            if rel.endswith("security_check.py"):
                continue
            try:
                scan_text(open(p, encoding="utf-8", errors="ignore").read(), rel)
            except Exception:
                pass


def check_history():
    try:
        revs = subprocess.run(["git", "rev-list", "--all"], capture_output=True, text=True, check=True).stdout.split()
    except Exception:
        add("LOW", "HISTORY_SKIP", "git の履歴を読めなかった（git が無いか、浅い clone）")
        return
    seen = set()
    for rev in revs:
        out = subprocess.run(["git", "ls-tree", "-r", rev], capture_output=True, text=True).stdout
        for line in out.splitlines():
            meta, path = line.split("\t", 1)
            blob = meta.split()[2]
            if FORBIDDEN_FILES.search(path):
                add("CRITICAL", "FORBIDDEN_FILE_HISTORY", "過去のコミットに公開してはいけないファイル", f"{rev[:7]}:{path}")
            if blob in seen or os.path.splitext(path)[1].lower() not in TEXT_EXT or path.endswith("security_check.py"):
                continue
            seen.add(blob)
            data = subprocess.run(["git", "cat-file", "-p", blob], capture_output=True).stdout
            if len(data) < 5_000_000:
                scan_text(data.decode("utf-8", "ignore"), f"{rev[:7]}:{path}")
    add("INFO", "HISTORY", f"コミット {len(revs)} 件・ファイル {len(seen)} 種類を検査")


# ---------- 画像・動画のメタデータ ----------
IMG_EXT = {".jpg", ".jpeg", ".png", ".webp", ".heic", ".tif", ".tiff"}
VID_EXT = {".mp4", ".mov", ".m4v", ".webm"}


def image_meta(path):
    flags = []
    try:
        from PIL import Image
        im = Image.open(path)
        ex = im.getexif()
        if ex:
            if ex.get_ifd(0x8825):
                flags.append("GPS")
            if any(k in ex for k in (0x010F, 0x0110, 0x0131)):
                flags.append("機種・ソフト名")
            if ex.get_ifd(0x8769):
                flags.append("撮影情報")
    except Exception:
        pass
    raw = open(path, "rb").read(200_000)
    if b"GPSLatitude" in raw or b"GPSInfo" in raw:
        flags.append("GPS")
    if b"<x:xmpmeta" in raw:
        flags.append("XMP")
    return sorted(set(flags))


def check_media(conf):
    for rel in iter_files(conf):
        ext = os.path.splitext(rel)[1].lower()
        p = os.path.join(ROOT, rel)
        if ext in IMG_EXT:
            f = image_meta(p)
            if "GPS" in f:
                add("HIGH", "IMG_GPS", "画像に位置情報（GPS）が残っている → strip-meta で消す", rel)
            elif f:
                add("LOW", "IMG_META", "画像にメタデータ: " + "・".join(f), rel)
        elif ext in VID_EXT:
            try:
                out = subprocess.run(["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format", p], capture_output=True, text=True).stdout
                tags = json.loads(out or "{}").get("format", {}).get("tags", {})
                keys = " ".join(tags).lower()
                if "location" in keys or "iso6709" in keys:
                    add("HIGH", "VID_GPS", "動画に位置情報が残っている", rel)
                elif any(k in keys for k in ("make", "model", "software")):
                    add("LOW", "VID_META", "動画に機種名などのメタデータ", rel)
            except FileNotFoundError:
                add("INFO", "VID_SKIP", "ffprobe が無いので動画のメタデータは未検査", rel)


def strip_meta(conf):
    from PIL import Image, ImageOps
    n = 0
    for rel in iter_files(conf):
        ext = os.path.splitext(rel)[1].lower()
        if ext not in {".jpg", ".jpeg", ".png", ".webp"}:
            continue
        p = os.path.join(ROOT, rel)
        if not image_meta(p):
            continue
        im = ImageOps.exif_transpose(Image.open(p))
        clean = Image.frombytes(im.mode, im.size, im.tobytes())
        kw = {"quality": 88, "optimize": True, "progressive": True} if ext in {".jpg", ".jpeg"} else {}
        clean.save(p, **kw)
        n += 1
        print("消した:", rel)
    print(f"メタデータを消した画像: {n} 枚")


# ---------- HTML ----------
class Scan(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts, self.ext_scripts, self.tags = [], [], []
        self._in, self._buf, self._type = False, [], ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a, self.getpos()))
        if tag == "script":
            if a.get("src"):
                self.ext_scripts.append(a)
            else:
                self._in, self._buf, self._type = True, [], (a.get("type") or "").lower()

    def handle_endtag(self, tag):
        if tag == "script" and self._in:
            self.scripts.append((self._type, "".join(self._buf)))
            self._in = False

    def handle_data(self, d):
        if self._in:
            self._buf.append(d)


def raw_inline_scripts(html):
    """ハッシュ計算用に、ブラウザと同じ「そのままの中身」を取り出す"""
    out = []
    for m in re.finditer(r"<script(?P<a>[^>]*)>(?P<b>.*?)</script>", html, re.S | re.I):
        attrs = m.group("a")
        if re.search(r"\bsrc\s*=", attrs):
            continue
        t = re.search(r"type\s*=\s*['\"]([^'\"]+)", attrs)
        typ = (t.group(1).lower() if t else "")
        if typ and typ not in ("text/javascript", "module", "application/javascript"):
            continue  # JSON-LD などのデータは実行されないので CSP の対象外
        out.append(m.group("b"))
    return out


def sha(s):
    return "'sha256-" + base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode() + "'"


def build_csp(conf, html, rel=""):
    c = dict(conf["csp"])
    c.update(conf.get("csp_per_file", {}).get(rel, {}))
    hashes = sorted(set(sha(s) for s in raw_inline_scripts(html)))
    d = {
        "default-src": ["'self'"],
        "script-src": ["'self'"] + hashes + c.get("script_src", []),
        "style-src": ["'self'"] + c.get("style_src", []),
        "font-src": ["'self'"] + c.get("font_src", []),
        "img-src": ["'self'"] + c.get("img_src", []),
        "media-src": ["'self'"] + c.get("media_src", []),
        "connect-src": ["'self'"] + c.get("connect_src", []),
        "frame-src": c.get("frame_src", ["'none'"]),
        "object-src": ["'none'"],
        "base-uri": ["'self'"],
        "form-action": c.get("form_action", ["'none'"]),
    }
    for k in c.get("omit", []):
        d.pop(k, None)
    parts = [k + " " + " ".join(v) for k, v in d.items()]
    parts.append("upgrade-insecure-requests")
    return "; ".join(parts)


CSP_RE = re.compile(r'<meta http-equiv="Content-Security-Policy" content="[^"]*">\n?')
REF_RE = re.compile(r'<meta name="referrer" content="[^"]*">\n?')


def write_csp(conf):
    for rel in conf["html_files"]:
        p = os.path.join(ROOT, rel)
        html = open(p, encoding="utf-8").read()
        html = CSP_RE.sub("", html)
        html = REF_RE.sub("", html)
        csp = build_csp(conf, html, rel)
        tag = f'<meta http-equiv="Content-Security-Policy" content="{csp}">\n<meta name="referrer" content="{conf.get("referrer", "strict-origin-when-cross-origin")}">\n'
        html = re.sub(r'(<meta charset="[^"]*">\n?)', lambda m: m.group(1) + tag, html, count=1)
        if "Content-Security-Policy" not in html:
            print(f"[失敗] {rel}: <meta charset> の後ろに入れられなかった")
            sys.exit(2)
        open(p, "w", encoding="utf-8").write(html)
        print(f"CSP を更新: {rel}（スクリプトのハッシュ {csp.count('sha256-')} 件）")


def host_of(url):
    m = re.match(r"https?://([^/:?#]+)", url)
    return m.group(1).lower() if m else ""


def check_html(conf):
    allow_res = set(h.lower() for h in conf.get("allowed_resource_hosts", []))
    allow_link = set(h.lower() for h in conf.get("allowed_link_hosts", []))
    for rel in conf["html_files"]:
        p = os.path.join(ROOT, rel)
        if not os.path.exists(p):
            add("HIGH", "MISSING", "security.json に書いた HTML が無い", rel)
            continue
        html = open(p, encoding="utf-8").read()
        sc = Scan()
        sc.feed(html)
        m = CSP_RE.search(html)
        if not m:
            add("HIGH", "CSP_MISSING", "CSP（Content-Security-Policy）が無い → csp コマンドで作る", rel)
        else:
            want = build_csp(conf, CSP_RE.sub("", REF_RE.sub("", html)), rel)
            got = re.search(r'content="([^"]*)"', m.group(0)).group(1)
            if got != want:
                add("HIGH", "CSP_STALE", "CSP が今のスクリプトと合っていない（スクリプトを変えたら csp を再実行）", rel)
            if "'unsafe-eval'" in got or re.search(r"script-src[^;]*'unsafe-inline'", got):
                add("HIGH", "CSP_WEAK", "script-src に unsafe-inline / unsafe-eval がある", rel)
        if not REF_RE.search(html):
            add("LOW", "REFERRER", "Referrer-Policy の meta が無い", rel)
        for tag, a, (ln, _) in sc.tags:
            where = f"{rel}:{ln}"
            for k, v in a.items():
                if k.startswith("on"):
                    add("HIGH", "INLINE_HANDLER", f"<{tag} {k}=…> のイベント属性（CSP で動かなくなる）", where)
                if k in ("href", "src", "action", "formaction") and v and v.strip().lower().startswith("javascript:"):
                    add("HIGH", "JS_URL", "javascript: の URL", where)
            if tag == "a" and a.get("target") == "_blank" and "noopener" not in (a.get("rel") or ""):
                add("MEDIUM", "NOOPENER", "target=_blank に rel=noopener が無い", where)
            url = a.get("src") or (a.get("href") if tag == "link" else None)
            if url and url.startswith("http://") and "www.w3.org" not in url:
                add("HIGH", "MIXED", "http:// で読み込んでいる（暗号化されない）", where)
            if url and url.startswith("https://") and tag in ("script", "link", "img", "source", "video", "audio", "iframe"):
                if a.get("rel") in ("canonical", "alternate"):
                    continue
                h = host_of(url)
                if h not in allow_res and h != conf.get("site_host", ""):
                    add("MEDIUM", "UNKNOWN_HOST", f"許可リストに無い外部の読み込み: {h}", where)
            if tag == "a" and (a.get("href") or "").startswith("http"):
                h = host_of(a["href"])
                if h not in allow_link and h != conf.get("site_host", ""):
                    add("LOW", "EXT_LINK", f"許可リストに無い外部リンク: {h}", where)
            if tag == "script" and a.get("src", "").startswith("https://") and not a.get("integrity"):
                add("MEDIUM", "NO_SRI", "外部スクリプトに integrity（改ざん検知）が無い", where)
            if tag == "iframe":
                add("LOW", "IFRAME", "iframe がある（CSP の frame-src も確認）", where)
        for typ, body in sc.scripts:
            if typ in ("application/ld+json",):
                continue
            if re.search(r"\.innerHTML\s*=|outerHTML\s*=|insertAdjacentHTML|document\.write", body):
                add("MEDIUM", "DOM_SINK", "innerHTML などで HTML を差し込んでいる（入力を入れていないか確認）", rel)
            if re.search(r"\beval\s*\(|new Function\s*\(|setTimeout\s*\(\s*['\"]", body):
                add("HIGH", "EVAL", "eval / new Function / 文字列の setTimeout", rel)
        for rule in conf.get("required_snippets", []):
            if rule.get("files") and rel not in rule["files"]:
                continue
            if rule["text"] not in html:
                add(rule.get("severity", "MEDIUM"), "REQUIRED", rule["why"], rel)


# ---------- 公開後（本番を読むだけ） ----------
def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "restaurant-security-check/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode("utf-8", "ignore")


def check_live(conf):
    url = conf["live_url"].rstrip("/") + "/"
    host = host_of(url)
    try:
        st, h, body = fetch(url)
    except Exception as e:
        add("HIGH", "LIVE_DOWN", f"本番に届かない: {e}", url)
        return
    if st != 200:
        add("HIGH", "LIVE_STATUS", f"ステータス {st}", url)
    if "strict-transport-security" not in h:
        add("MEDIUM", "HSTS", "HSTS ヘッダーが無い", url)
    if "Content-Security-Policy" not in body:
        add("HIGH", "LIVE_CSP", "本番の HTML に CSP が無い", url)
    for rel in conf["html_files"][:1]:
        local = os.path.join(ROOT, rel)
        if os.path.exists(local):
            lm, bm = CSP_RE.search(open(local, encoding="utf-8").read()), CSP_RE.search(body)
            if lm and bm and lm.group(0).strip() != bm.group(0).strip():
                add("LOW", "LIVE_LAG", "本番の CSP が手元と違う（反映待ちなら数分後に再確認）", url)
    try:
        r = urllib.request.urlopen(urllib.request.Request("http://" + host + "/", headers={"User-Agent": "x"}), timeout=20)
        if not r.geturl().startswith("https://"):
            add("HIGH", "NO_HTTPS_REDIRECT", "http から https に転送されない", url)
    except Exception:
        pass
    for path in conf.get("must_404", ["/.git/HEAD", "/.env"]):
        try:
            s, _, _ = fetch(url.rstrip("/") + path)
            add("HIGH", "EXPOSED", f"{path} が見えてしまう（{s}）", url)
        except urllib.error.HTTPError as e:
            if e.code != 404:
                add("LOW", "EXPOSED_CHECK", f"{path} が {e.code}", url)
        except Exception:
            pass
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=15) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
        end = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days = (end - datetime.datetime.utcnow()).days
        if days < 14:
            add("HIGH", "CERT_EXPIRY", f"SSL 証明書の残りが {days} 日", host)
        else:
            add("INFO", "CERT", f"SSL 証明書は有効（残り {days} 日）", host)
    except Exception as e:
        add("MEDIUM", "CERT_CHECK", f"SSL 証明書を確認できなかった: {e}", host)
    for m in re.finditer(r'(?:src|href)="(http://[^"]+)"', body):
        if "www.w3.org" not in m.group(1):
            add("HIGH", "LIVE_MIXED", "本番に http:// の読み込み", m.group(1))


# ---------- 出力 ----------
def report(title, conf=None):
    acc = (conf or {}).get("accepted", {})
    for i, (sev, code, msg, where) in enumerate(findings):
        if code in acc and sev not in ("CRITICAL",):
            findings[i] = ("INFO", code, f"{msg}（受け入れ済み: {acc[code]}）", where)
    order = sorted(findings, key=lambda f: -SEV[f[0]])
    print(f"\n=== {title} ===")
    if not [f for f in order if f[0] != "INFO"]:
        print("問題は見つかりませんでした。")
    for sev, code, msg, where in order:
        print(f"[{sev:8}] {code:20} {msg}  {where}")
    worst = max([SEV[f[0]] for f in findings] or [0])
    out = os.environ.get("SECURITY_REPORT")
    if out:
        json.dump([dict(severity=a, code=b, message=c, where=d) for a, b, c, d in order], open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    return 1 if worst >= SEV["HIGH"] else 0


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("check", "csp", "strip-meta", "live"):
        print(__doc__)
        sys.exit(2)
    conf = load_conf()
    cmd = sys.argv[1]
    if cmd == "csp":
        write_csp(conf)
        return
    if cmd == "strip-meta":
        strip_meta(conf)
        return
    if cmd == "live":
        check_live(conf)
        sys.exit(report(f"公開後チェック {conf['live_url']}", conf))
    check_files(conf)
    check_media(conf)
    check_html(conf)
    if "--history" in sys.argv:
        check_history()
    sys.exit(report(f"公開前チェック {conf.get('site_name', '')}", conf))


if __name__ == "__main__":
    main()
