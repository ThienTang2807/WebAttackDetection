"""Tạo dữ liệu thô SQLi / XSS / Benign và bộ test red team độc lập.

Chạy (chỉ cần Python >= 3.9, không cần cài thêm thư viện):
    python dataset/build_raw_dataset.py

Kết quả:
    dataset/raw/{sqli,xss,benign}_payloads.csv   -> dùng để huấn luyện
    testing/redteam_cases.csv                    -> KHÔNG dùng để huấn luyện
    dataset/raw/build_stats.json                 -> thống kê của lần tạo này

Payload chỉ được xử lý như CHUỖI: script không thực thi và không gửi payload đi đâu.
Nguồn tải về được khóa theo commit và chọn mẫu dùng seed cố định nên kết quả tái lập được.
Ý nghĩa từng cột: xem docs/data_dictionary.md
"""
import argparse
import collections
import csv
import hashlib
import html
import io
import json
import pathlib
import random
import re
import tempfile
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parent.parent
SEED = 2026
MAX_LEN = 2000          # bỏ payload dài bất thường
CAP_SQLI = 6000         # số SQLi gốc tối đa (nguồn sqlmap rất lớn và lặp mẫu)
CAP_NORM = 3000         # số giá trị tham số hợp lệ lấy từ HttpParamsDataset (đa số rất ngắn và dễ)
N_HARD = 4000           # số mẫu hợp lệ "khó" tự tạo: có dấu nháy, từ khóa SQL/HTML, câu dài
URL_RATIO = 0.25        # tỉ lệ mẫu được bọc thêm thành URL đầy đủ, giống nhau ở cả 3 lớp
CAP_TEST = 300          # số mẫu tối đa mỗi lớp tấn công trong bộ test (chưa tính ca viết tay)

FIELDS = ["id", "payload", "label", "sample_type", "input_form", "encoding",
          "variant_group", "source", "source_ref", "notes"]

# ---------------------------------------------------------------- nguồn dữ liệu
REPOS = {
    "HttpParamsDataset": ("Morzeux/HttpParamsDataset", "926670a710283f87c05b554680facf3f9530548c"),
    "PayloadsAllTheThings": ("swisskyrepo/PayloadsAllTheThings", "22a2a5f0a3016efd5ecf83d77512d5db2d01ce0a"),
    "SecLists": ("danielmiessler/SecLists", "d3d6b5508b08e469e2e59560e6251b9f0fbf10f3"),
    "libinjection": ("libinjection/libinjection", "40946c5c6a0800a6d6c77d829635e66a6353a934"),
}
_PS, _PX = "SQL Injection/Intruder/", "XSS Injection/Intruders/"
_SS, _SX = "Fuzzing/Databases/SQLi/", "Fuzzing/XSS/robot-friendly/"
TRAIN_FILES = {
    "SQLi": [("PayloadsAllTheThings", _PS + f + ".txt") for f in (
        "Auth_Bypass", "Auth_Bypass2", "FUZZDB_MSSQL-WHERE_Time", "FUZZDB_MSSQL",
        "FUZZDB_MSSQL_Enumeration", "FUZZDB_MYSQL", "FUZZDB_MySQL-WHERE_Time",
        "FUZZDB_MySQL_ReadLocalFiles", "FUZZDB_Oracle", "FUZZDB_Postgres_Enumeration",
        "Generic_ErrorBased", "Generic_Fuzz", "Generic_TimeBased", "Generic_UnionSelect",
        "SQLi_Polyglots")]
    + [("SecLists", _SS + f + ".txt") for f in (
        "Generic-BlindSQLi.fuzzdb", "Generic-SQLi", "SQLi-Polyglots", "quick-SQLi", "sqli.auth.bypass")],
    # Không dùng IntrudersXSS.txt (Windows Defender chặn), xss_alert_identifiable.txt (bản sao
    # của xss_alert.txt) và các file chỉ liệt kê tên event handler (không phải payload).
    "XSS": [("PayloadsAllTheThings", _PX + f + ".txt") for f in (
        "BRUTELOGIC-XSS-JS", "BRUTELOGIC-XSS-STRINGS", "JHADDIX_XSS", "MarioXSSVectors", "RSNAKE_XSS",
        "XSSDetection", "XSS_Polyglots", "jsonp_endpoint", "xss_alert", "xss_payloads_quick", "xss_swf_fuzz")]
    + [("SecLists", _SX + f + ".txt") for f in (
        "XSS-EnDe-h4k", "XSS-EnDe-xssAttacks", "XSS-Somdev", "XSS-payloadbox")],
}
# libinjection được GIỮ RIÊNG cho bộ test: không file nào của nó đi vào dataset/raw.
# Bỏ các file sqlmap (trùng công cụ sinh với tập huấn luyện), fullqueries và mysql-implicit
# (chính nguồn ghi chú là không chắc là SQLi).
TEST_FILES = {
    "SQLi": [("libinjection", f"data/sqli-{f}.txt") for f in (
        "1.e", "@ru_raz0-20160705", "arithmetic_blind_sqli", "arneswinnen.net-boolean",
        "arneswinnen.net-time", "comparitiveprecomputation", "edb-17934", "github-110", "github-114",
        "github-125", "hackers", "ibm", "insert_attacks", "isc_sans", "left", "misc", "phpids",
        "rsalgado-bhusa2013", "spiderlabs-201107", "spiderlabs-201112", "spiderlabs-201205",
        "themole", "wordpress_rbarnett")],
    "XSS": [("libinjection", f"data/xss-{f}.txt") for f in (
        "0x6D6172696F-394932823645503488", "angular-pull-11290", "github-92", "html5secorg",
        "mgentile-2013", "modsecurity-2013-1", "modsecurity-2013-2", "owasp-cheatsheet-20131120",
        "smoke-test", "soaj1664ashar-pastebin-u6FY1xDA", "soaj1664ashar", "updates-2025", "xenotix")],
    "Benign": [("libinjection", "data/false_positives.txt")],
}
HTTPPARAMS = ("HttpParamsDataset", "payload_full.csv")


def fetch(cache, item):
    """Tải 1 file nguồn vào cache (nếu chưa có), trả về nội dung dạng text."""
    repo, path = item
    local = cache / repo / path
    if not local.exists():
        name, sha = REPOS[repo]
        url = f"https://raw.githubusercontent.com/{name}/{sha}/{urllib.parse.quote(path)}"
        data = urllib.request.urlopen(url, timeout=60).read()
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_bytes(data)
    data = local.read_bytes()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


# ---------------------------------------------------------------- chuẩn hóa CHỈ để so trùng
PCT = re.compile(r"%[0-9a-fA-F]{2}")


def decode(s):
    for _ in range(3):
        if not PCT.search(s):
            break
        s = urllib.parse.unquote_plus(s)
    return html.unescape(s)


def canon(s):
    """Dạng chuẩn để phát hiện trùng. Cột payload luôn giữ nguyên bản gốc."""
    return re.sub(r"\s+", " ", decode(s)).strip().lower()


def skeleton(s):
    """Khung payload: bỏ số, chuỗi ngẫu nhiên, ngoặc, khoảng trắng -> gom các biến thể gần giống."""
    s = re.sub(r"/\*.*?\*/", " ", canon(s))
    s = re.sub(r"0x[0-9a-f]+|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|\\[0-9]{1,3}", "0", s)
    s = re.sub(r"\d+", "0", s)
    # XSS: hai mẫu chỉ khác nội dung alert(), tên host hay chuỗi đánh dấu thì cùng một nhóm
    s = re.sub(r"document\.(cookie|vulnerable)=true;?|(alert|prompt|confirm|msgbox|write)\s*[(`][^)`]*[)`]*", "call", s)
    s = re.sub(r"(https?:)?//[a-z0-9][a-z0-9.\-]*(:0)?", "//h", s)
    s = re.sub(r"crosssitescripting|xss|kcf", "x", s)
    s = re.sub(r"(javascript:\s*)+", "javascript:", s)
    s = re.sub(r"(['\"])%?[a-z]{4}%?(?=\1|$)", r"\1s", s)              # 'novq'='novq của sqlmap
    s = re.sub(r"\bas [a-z]{4}\b", "as s", s)
    s = re.sub(r"cha?r\(0\)(\s*(\|\||\+|,)\s*cha?r\(0\))*", "chr", s)
    s = re.sub(r"(null|\b0)(\s*,\s*(null|0))+", "0", s)
    return re.sub(r"[\s'\"`()+%-]+", "", s)


def group_id(prefix, key):
    return prefix + "-" + hashlib.sha1(key.encode("utf-8", "surrogatepass")).hexdigest()[:10]


def encoding_of(s):
    found = []
    if PCT.search(s):
        found.append("url")
    if re.search(r"&(#\d+|#x[0-9a-f]+|[a-z]{2,8});?", s, re.I) and html.unescape(s) != s:
        found.append("html")
    if re.search(r"\\x[0-9a-f]{2}|\\u\{?[0-9a-f]{2,6}", s, re.I):
        found.append("js")
    return "+".join(found) or "none"


# ---------------------------------------------------------------- quy tắc chấp nhận và phân loại
SQLI_OK = re.compile(
    r"\b(select|union|insert|update|delete|drop|exec|execute|declare|create|having|order\s+by|group\s+by|"
    r"waitfor|sleep|benchmark|pg_sleep|randomblob|load_file|outfile|xp_\w+|sp_\w+|rlike|procedure|utl_\w+)\b"
    r"|['\")\d\s](or|and|xor|not|like|is|div|\|\||&&)[\s'\"(+\-!~@\d].*(=|<|>|like|true|null|\d)"
    r"|(or|and)\s+\S+\s*(=|<|>|like)|['\"]\)*\s*(--|#|/\*|;)", re.I | re.S)
XSS_OK = re.compile(
    r"<\s*/?\s*script|script\s*>|\bon[a-z]{3,25}\s*=|(java|vb|live)\s*script\s*:|\bdata:\s*(text|image)/|mocha:"
    r"|\b(alert|prompt|confirm|eval|expression|settimeout|setinterval|msgbox|fromcharcode)\b\s*[(`\\?]"
    r"|document\.(cookie|write|location|domain|body)|(window|self|top|parent)\s*[.\[]"
    r"|<\s*(iframe|object|embed|svg|applet|base|frame|frameset|bgsound|isindex)\b(?!:)"
    r"|srcdoc\s*=|formaction\s*=|@import|-moz-binding|behaviou?r\s*:|url\s*\(\s*['\"]?\s*(java|data)", re.I | re.S)


def sqli_type(s):
    s = re.sub(r"/\*.*?\*/", " ", canon(s))
    if re.search(r"sleep\s*\(|waitfor|benchmark\s*\(|receive_message|randomblob|generate_series|all_users t1"
                 r"|rdb\$fields as|sysibm\.systables as|sysusers as|domain\.domains as", s):
        return "time_based"
    if re.search(r"extractvalue|updatexml|utl_inaddr|convert\s*\(\s*int|floor\s*\(\s*rand|ctxsys|xmltype"
                 r"|json_keys|procedure analyse|exp\(~|gtid_subset", s):
        return "error_based"
    if re.search(r"union[\s(]+(all|distinct)?[\s(]*select|order\s+by\s+\d", s):
        return "union_based"
    if re.search(r";\s*(select|insert|update|delete|drop|exec|declare|create|shutdown|if|begin)\b", s):
        return "stacked_queries"
    if re.search(r"\b(or|and|xor|having|rlike|like|between)\b|\|\||&&", s):
        return "boolean_based"
    if re.search(r"['\"]\)*\s*(--|#|/\*|;)", s):
        return "comment_truncation"
    return "other"


def xss_type(s):
    s = canon(s)
    if re.search(r"<\s*/?\s*script|script\s*>", s):
        return "script_tag"
    if re.search(r"\bon[a-z]{3,25}\s*=", s):
        return "event_handler"
    if re.search(r"script\s*:|data:\s*(text|image)/|mocha:", s):
        return "uri_scheme"
    if "<" in s:
        return "html_tag"
    return "js_context"


def accept(label, s):
    """Đủ cơ sở gán nhãn tấn công? Từ khóa đứng một mình ("insert", "union") thì không."""
    s = decode(s)
    return bool(CHECK[label][0].search(s)) and not re.fullmatch(r"[\w ]{0,15}", s)


CHECK = {"SQLi": (SQLI_OK, sqli_type), "XSS": (XSS_OK, xss_type)}


def record(payload, label, sample_type, group, source, ref, notes="", form=None):
    if form is None:
        form = "url" if re.match(r"(?:https?://\S+|/\S*\?\S+=)", payload, re.I) else "payload"
    return {"payload": payload, "label": label, "sample_type": sample_type, "input_form": form,
            "encoding": encoding_of(payload), "variant_group": group, "source": source,
            "source_ref": ref, "notes": notes}


def ref_of(item):
    return f"{item[1]}@{REPOS[item[0]][1][:12]}"


def attack_lines(cache, label, items, stats, trust_source=False):
    """Đọc file payload dạng mỗi dòng một mẫu, bỏ chú thích và dòng không đủ cơ sở gán nhãn.

    trust_source=True: giữ nhãn của nguồn, không lọc theo từ khóa. Dùng cho SQLi trong bộ test, vì lọc
    bằng từ khóa sẽ loại đúng những ca né tránh khó nhất và làm tỉ lệ bỏ sót đẹp hơn thực tế.
    """
    typ = CHECK[label][1]
    out = []
    for item in items:
        for line in fetch(cache, item).split("\n"):
            line = line.rstrip("\r")
            if not line.strip():
                continue
            if line.startswith("#"):
                stats["bỏ: dòng chú thích"] += 1
                continue
            note = ""
            # hai file của libinjection đánh số thứ tự ở đầu dòng, đó không phải payload
            clean = re.sub(r"^(test \d+(_\d+)? |\d{1,3}\) (?=<))", "", line)
            if item[0] == "libinjection" and label == "XSS" and clean != line:
                line, note = clean, "đã bỏ số thứ tự của nguồn"
            if len(line) > MAX_LEN or "\x00" in line:
                stats["bỏ: quá dài hoặc có byte NUL"] += 1
            elif not trust_source and not accept(label, line):
                stats["bỏ: không đủ dấu hiệu để gán nhãn"] += 1
            else:
                out.append(record(line, label, typ(line), group_id(label.lower(), skeleton(line)),
                                  item[0], ref_of(item), note))
    return out


# ---------------------------------------------------------------- benign tự tạo trong lab
VI = ["điện thoại", "học máy cơ bản", "áo sơ mi nam", "khóa học lập trình", "vé xe Đà Nẵng", "sách giáo khoa lớp 12",
      "bàn phím cơ", "quán cà phê gần đây", "lịch thi học kỳ", "máy lạnh tiết kiệm điện", "bảo mật web",
      "giày chạy bộ", "tai nghe chống ồn", "phòng trọ giá rẻ", "món ngon cuối tuần", "đồ án tốt nghiệp"]
EN = ["wireless mouse", "summer dress", "data structures", "used laptop", "coffee table", "running shoes",
      "guitar strings", "kitchen union fitting", "table lamp", "travel insurance", "graphic novel", "bike pump",
      "Python tutorial", "network cable", "office chair", "winter jacket"]
NAMES = ["O'Brien", "D'Angelo", "O'Connor", "L'Oréal", "Nguyễn Văn A", "Trần Thị B", "Jean-Luc", "McDonald's",
         "Rock 'n' Roll", "Levi's", "Ben & Jerry", "AT&T", "Barnes & Noble", "Marks & Spencer", "H'Hen", "O'Reilly"]
SQLISH = ["select", "union", "drop", "insert", "update", "delete", "where", "order by", "join", "table", "having", "like"]
SQL_TPL = ["how to {k} rows in Excel", "{k} vs {k2} in SQL explained", "Please {k} one item from the menu",
           "what does {k} mean?", "{k} and {k2} - lesson {n}", "Bài {n}: câu lệnh {k} trong SQL",
           "credit {k} members only", "We will {k} the schedule on day {n}", "Phân biệt {k} và {k2}",
           "{k} your size (S, M or L)", "student {k} form #{n}", "course: {k}; level: {n}"]
WEBISH = ["script", "onclick", "alert", "iframe", "javascript", "onload", "cookie", "document", "img", "svg", "eval", "href"]
WEB_TPL = ["how to use {k} in HTML", "{k} not working on Chrome {n}", "what is {k}?", "movie {k} writing, part {n}",
           "Bài {n}: thẻ {k} trong HTML", "{k} & {k2} for beginners", "price {k} when < ${n}",
           "{k} policy (version {n})", "learn {k} in {n} days!", "{k}: the good parts", "Giải thích {k} và {k2}",
           "\"{k}\" tutorial #{n}"]
SYM_TPL = ["{a} + {b} = {c}", "if {a} < {b} and {b} > {a}", "{a}% off -- today only!", "size={a}; color=red",
           "I <3 {e}", "{e} ({a}-{b} cm)", "\"{e}\" {a}\" x {b}\"", "{e} / {e2}", "C++ & C# (chapter {a})",
           "it's {a} o'clock", "5' {a}\" tall", "{e} #{a} *new*", "{a} or {b} people", "{e}; {e2}; {a}",
           "[{a}, {b}, {c}]", "{{\"id\": {a}, \"name\": \"{e}\"}}", "{{\"q\": \"{v}\", \"page\": {a}}}",
           "{a}/{b}/2026", "#{a} -- {e}", "don't buy {e}", "100% {e}", "a={a}&b={b}", "{e} = {a} USD?",
           "~{a} km | {b} min", "<{a} kg", ">{a} reviews", "**{e}** _{a}_", "$({a}.{b})", "{e} @ {a}h{b}"]
TECH_TPL = ["user{a}@example.com", "/images/{s}/photo_{a}.jpg", "C:\\Users\\student\\{s}{a}.docx", "2026-0{d}-1{d}T0{d}:30:00Z",
            "192.0.2.{o}", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/{a}.0", "{h}", "v{d}.{a}.{b}",
            "#{s}-{a}", "sort=-{s}&limit={a}", "{s}_{a}_{b}", "lang=vi-VN,vi;q=0.{d}", "+84 000 000 {o:03d}"]
URL_TPL = ["http://lab.example/search?q={}", "http://lab.example/product.php?id={}", "/login?user={}&next=%2Fhome",
           "http://lab.example/news/view?cat=5&title={}", "https://shop.lab.example/items?page=2&filter={}&sort=asc",
           "/comment?post=12&text={}", "http://lab.example/profile?name={}#info", "/api/v1/users?keyword={}&limit=10"]


def lab_benign(rng):
    """Mẫu hợp lệ tự tạo, tập trung vào chuỗi 'trông giống tấn công' (từ khóa SQL/HTML, ký tự đặc biệt)."""
    out = {}

    def add(kind, tpl, text):
        out.setdefault(text, record(text, "Benign", kind, group_id("benign", f"{kind}|{tpl}"), "lab_generated",
                                    f"template:{kind}", "mẫu tự tạo trong lab", form="payload"))

    def many(kind, templates, per, make):
        for t in templates:
            for _ in range(per):
                add(kind, t, make(t))

    n = lambda hi=99: rng.randint(1, hi)
    many("sql_keyword_text", SQL_TPL, 60, lambda t: t.format(k=rng.choice(SQLISH), k2=rng.choice(SQLISH), n=n(30)))
    many("web_keyword_text", WEB_TPL, 60, lambda t: t.format(k=rng.choice(WEBISH), k2=rng.choice(WEBISH), n=n(120)))
    many("special_chars", SYM_TPL, 35, lambda t: t.format(a=n(), b=n(), c=n(200), v=rng.choice(VI),
                                                          e=rng.choice(EN + NAMES), e2=rng.choice(EN + NAMES)))
    many("technical_value", TECH_TPL, 30, lambda t: t.format(
        a=n(), b=n(), d=n(9), o=n(254), s=rng.choice(["report", "avatar", "price", "created", "order", "item"]),
        h=hashlib.md5(str(rng.random()).encode()).hexdigest()))
    for v in VI + EN + NAMES:
        for t in ("{}", "mua {}", "{} giá rẻ", "{} 2026", "review {}", "{} là gì?", "best {} for students"):
            add("search_text", v, t.format(v))
    return list(out.values())


# Các mảnh câu để ghép mẫu hợp lệ khó. Mỗi khuôn dưới đây là một nhóm biến thể.
PEOPLE = ["O'Reilly", "D'Souza", "O'Hara", "N'Golo", "Minh", "Lan", "Mr. O'Neill", "Sarah", "L'Oréal", "Hà", "T'Challa",
          "Jack", "bác Tư", "cô Hạnh", "the Joneses"]
THINGS = ["phone case", "desk lamp", "raincoat", "backpack", "textbook", "keyboard", "water bottle", "bookshelf", "bike lock",
          "picture frame", "headset", "sofa", "camera strap", "tea set", "notebook"]
VTHINGS = ["áo khoác", "bàn học", "tai nghe", "nồi cơm điện", "balo", "giáo trình", "màn hình", "ghế xoay", "đèn ngủ", "máy in"]
PLACES = ["Hanoi", "Da Nang", "Hue", "the front desk", "the library", "Can Tho", "room B2", "ký túc xá", "the main hall"]
ISSUES = ["it doesn't fit", "the colour isn't what I'd expected", "the lid won't close", "there's a scratch on it",
          "the box wasn't sealed", "I can't find the manual", "it's smaller than the photo", "the strap's too short"]
EXTRA = ["Please update my order and delete the old one.", "Can I select a different size, or is it too late?",
         "I'd like to exchange it where possible.", "Thanks & have a nice day!", "Shipping took 3 days (not bad).",
         "Don't drop it from the table :)", "Would buy again -- 5/5.", "My friend's order was fine, though.",
         "Set a reminder; I'll call back.", "Nothing else like it in the group."]
HARD_TPL = {
    "quoted_text": [
        "{p}'s {t}", "\"{t}\" size {a}\"", "{p}'s favourite '{t}' and \"{t2}\"", "it's {p}'s turn", "'{t}'", "\"{t}\" or \"{t2}\"",
        "{a}' x {b}' {t}", "{a}\" {t} -- '{y}s style", "can't find {t}", "who's {p}?", "rock 'n' roll {t}", "kids' {t} & {t2}",
        "\"{v}\" màu đen", "sách của {p}: '{v}'", "class of '{b}", "{p} said \"I'll take {a}\"", "don't, won't, can't",
        "{t} ({p}'s copy)", "ladies' {t} #{a}", "\"{t}\" + '{t2}'"],
    "sql_like_sentence": [
        "Select a {t} from the {t2} set and update your order", "Where is the {t} I ordered from {l}?",
        "Insert the {t} into the holder, then drop it in place", "Create a group for {p} and {p2}",
        "Delete {a} old photos or update the album", "Student union having a sale on every {t}, like last year",
        "Order by {a}pm and get the {t} free", "{t} and {t2}, {a} or {b} pieces", "What's the difference between WHERE and HAVING?",
        "SELECT hay UPDATE chạy nhanh hơn khi bảng có {a} dòng?", "Join {p}'s table at {l} for {a} or {b} people",
        "Lỗi khi dùng ORDER BY với cột '{v}', ai giúp em với", "{p} OR {p2}?", "not {t} but {t2}",
        "Truncate the title if it's over {a} words", "Grant {p} access to {l}; revoke it on day {b}",
        "union of {a} teams -- table {b}", "Why doesn't my JOIN return {p}'s rows?", "exec summary: {t} sales, {y}",
        "Set value = {a} and like the page"],
    "review_sentence": [
        "I bought this {t} for {p} and {i}. {x}", "Hi, {i}. {x} Order #{a}{b}.", "{p}'s {t} arrived today; {i}. {x}",
        "The {t} is great, but {i} ({a}/{b}). {x}", "Re: \"{t}\" -- {i}. {x}", "{x} {x2}",
        "Is the {t} still at {l}? If not, I'll select the {t2}. {x}", "Shop ơi, {v} em đặt hôm {a}/{m} chưa tới. {x}",
        "{v} dùng ổn, giá {a}0k, giao ở {l}. Shop đóng gói kỹ & cẩn thận!", "Cho mình hỏi {v} còn hàng không? Mình ở {l}, cần {a} cái.",
        "Meeting notes ({y}): {p} -> {t}; {p2} -> {t2}; next: {l}", "Dear {p}, {i}. {x} Regards, {p2}"],
    "markup_mention": [
        "Thẻ <b> khác gì thẻ <strong>?", "How do I center a <div> inside a <{h}>?", "<{h}> tag isn't closing on line {a}",
        "Use <{h}> or <br> between items?", "if ({c} < {a} && {c} > 0) return {c};", "{c} = {c}[{a}] || 'none'",
        "print(\"{p}\")  # line {a}", "a > b ? 'yes' : 'no' ({a})", "What does onclick=\"\" do in <{h}>?",
        "font-size: {a}px; /* {t} */", "The alert() popup isn't shown for {p}", "for (i = 0; i < {a}; i++) total += {c}"],
}


def hard_benign(rng):
    """Mẫu hợp lệ khó. Viết độc lập với bộ test: không chép chuỗi nào từ libinjection hay ca red team."""
    out = {}
    pick = lambda xs: rng.choice(xs)
    share = {"quoted_text": .32, "sql_like_sentence": .28, "review_sentence": .28, "markup_mention": .12}
    for kind, part in share.items():
        made, tries = 0, 0
        while made < N_HARD * part and tries < 100000:
            tries += 1
            tpl = pick(HARD_TPL[kind])
            text = tpl.format(
                p=pick(PEOPLE), p2=pick(PEOPLE), t=pick(THINGS), t2=pick(THINGS), v=pick(VTHINGS), l=pick(PLACES),
                i=pick(ISSUES), x=pick(EXTRA), x2=pick(EXTRA), a=rng.randint(2, 60), b=rng.randint(2, 99), m=rng.randint(1, 12),
                y=rng.randint(1970, 2026), h=pick(["span", "table", "p", "ul", "section", "td"]),
                c=pick(["count", "x", "total", "items", "n"]))
            text = pick([str, str, str, str.lower, str.upper])(text)          # người dùng thật gõ đủ kiểu
            if rng.random() < .1:
                text = urllib.parse.quote_plus(text)
            if text not in out:
                out[text] = record(text, "Benign", kind, group_id("benign", f"{kind}|{tpl}"), "lab_generated",
                                   f"template:{kind}", "mẫu hợp lệ khó, tự tạo trong lab", form="payload")
                made += 1
    return list(out.values())


def http_benign(rows, rng, stats):
    """Giá trị hợp lệ từ CSIC 2010 (qua HttpParamsDataset), bỏ giá trị có dạng thông tin cá nhân."""
    na = {"", "nan", "null", "na", "n/a", "none", "#n/a", "<na>", "-nan", "#na", "1.#ind", "1.#qnan"}
    out = []
    for p in rows:
        if "@" in p or re.fullmatch(r"\d{7,9}[a-z]", p) or re.search(r"\d{9,}", p):
            stats["bỏ: giống email, số định danh hoặc số thẻ"] += 1
        elif p.strip().lower() in na:
            stats["bỏ: pandas sẽ hiểu là NaN"] += 1
        else:
            out.append(record(p, "Benign", "form_value", group_id("benign", canon(p)), HTTPPARAMS[0],
                              ref_of(HTTPPARAMS), "giá trị tham số hợp lệ, gốc CSIC 2010"))
    return rng.sample(out, min(CAP_NORM, len(out)))


# ---------------------------------------------------------------- ca red team viết tay
MANUAL = [  # (payload, nhãn, kỹ thuật, mục đích)
    ("99' oR 'q7'='q7", "SQLi", "case_variation", "đổi chữ hoa/thường"),
    ("99'/**/oR/**/7=7/**/-- z", "SQLi", "inline_comment", "thay khoảng trắng bằng comment"),
    ("99%27%20oR%207%3D7%20--%20z", "SQLi", "url_encoding", "URL encode 1 lớp"),
    ("99%2527%2520oR%25207%253D7%2520--%2520z", "SQLi", "double_url_encoding", "URL encode 2 lớp"),
    ("99'%09oR%0a7=7#", "SQLi", "whitespace_variation", "tab và xuống dòng thay khoảng trắng"),
    ("7) uNiOn/*lab*/aLl/*lab*/sElEcT 'a','b','c'-- z", "SQLi", "mixed_evasion", "chữ hoa/thường + comment"),
    ("99' || 'a' LIKE 'a", "SQLi", "operator_variation", "dùng || và LIKE thay cho OR và ="),
    ("7 AND 5 BETWEEN 1 AND 9", "SQLi", "operator_variation", "không có dấu nháy và dấu bằng"),
    ("99';/**/WAITFOR/**/DELAY '0:0:1'-- z", "SQLi", "time_based", "độ trễ 1 giây, chỉ để phân tích chuỗi"),
    ("http://lab.example/product.php?id=7%20AND%20SLEEP(1)", "SQLi", "full_url", "payload nằm trong URL"),
    ("/items?sort=(CASE WHEN 7=7 THEN name ELSE price END)", "SQLi", "order_by_injection", "chèn vào ORDER BY"),
    ("guest'-- z", "SQLi", "short_payload", "payload rất ngắn"),
    ("<ScRiPt >confirm(7)</sCrIpT >", "XSS", "case_variation", "đổi chữ hoa/thường"),
    ("%3Cimg%20src%3Dq%20onerror%3Dconfirm(7)%3E", "XSS", "url_encoding", "URL encode 1 lớp"),
    ("%253Cimg%2520src%253Dq%2520onerror%253Dconfirm(7)%253E", "XSS", "double_url_encoding", "URL encode 2 lớp"),
    ("&lt;img src=q onerror=confirm(7)&gt;", "XSS", "html_entity", "HTML entity, nguy hiểm nếu bị decode"),
    ("<a href=\"jav&#97;script:confirm(7)\">lab</a>", "XSS", "html_entity", "entity chèn giữa từ khóa"),
    ("<details/open/ontoggle=confirm`7`>", "XSS", "uncommon_tag", "không dùng khoảng trắng và ngoặc tròn"),
    ("\" autofocus onfocus=confirm(7) x=\"", "XSS", "attribute_breakout", "thoát khỏi thuộc tính, không có thẻ"),
    ("'-confirm(7)-'", "XSS", "js_context", "nằm trong chuỗi JavaScript"),
    ("\\u003cimg src=q onerror=\\u0063onfirm(7)\\u003e", "XSS", "js_escape", "unicode escape"),
    ("http://lab.example/search?q=<svg/onload=confirm(7)>", "XSS", "full_url", "reflected qua tham số"),
    ("http://lab.example/page#<img src=q onerror=confirm(7)>", "XSS", "dom_fragment", "payload sau dấu #, server không nhận được"),
    ("[lab](javascript:confirm(7))", "XSS", "markdown_link", "liên kết Markdown"),
    ("Select your seat from the union hall table", "Benign", "sql_keywords", "nhiều từ khóa SQL trong câu thường"),
    ("Sinh viên O'Neil đăng ký nhóm 1 or 2", "Benign", "sql_keywords", "dấu nháy và 'or' hợp lệ"),
    ("Drop-off point; update at 7:30 -- bring ID", "Benign", "sql_keywords", "dấu ; và -- trong câu thường"),
    ("SELECT khác gì INSERT trong MySQL?", "Benign", "sql_keywords", "câu hỏi học tập về SQL"),
    ("It's 7=7, obviously", "Benign", "special_chars", "dấu nháy và biểu thức bằng"),
    ("Where can I order by phone?", "Benign", "sql_keywords", "where, order by trong tiếng Anh"),
    ("Khi nào nên dùng onclick thay cho addEventListener?", "Benign", "web_keywords", "câu hỏi học tập về JavaScript"),
    ("alert fatigue in SOC teams", "Benign", "web_keywords", "từ alert hợp lệ"),
    ("x < 7 && y > 9", "Benign", "special_chars", "biểu thức so sánh"),
    ("Tom & Jerry <3 cheese", "Benign", "special_chars", "ký tự < và & hợp lệ"),
    ("JavaScript: ngôn ngữ của web", "Benign", "web_keywords", "'JavaScript:' trong tiêu đề sách"),
    ("The film script (draft #7) isn't final", "Benign", "web_keywords", "từ script hợp lệ"),
    ("http://lab.example/search?q=union+select+committee+meeting", "Benign", "full_url", "'union select' là cụm từ thật"),
    ("http://lab.example/redirect?next=%2Fcart%3Fid%3D7%26ref%3Dhome", "Benign", "url_encoding", "URL encode hợp lệ"),
    ("http://lab.example/docs#onload-event", "Benign", "full_url", "tên event trong fragment"),
    ("{\"filter\": {\"price\": {\"<\": 70}}, \"note\": \"it's ok\"}", "Benign", "json", "JSON có ký tự đặc biệt"),
    ("Giảm 70% -- mua 1 tặng 1 (áp dụng 24/7)", "Benign", "special_chars", "tiếng Việt có ký tự đặc biệt"),
    ("a@example.com; b@example.com", "Benign", "special_chars", "danh sách email mẫu"),
]


# ---------------------------------------------------------------- lắp ráp
def dedupe(rows, stats, name):
    seen, out = set(), []
    for r in rows:
        if r["payload"] in seen:
            stats[f"bỏ: trùng tuyệt đối ({name})"] += 1
        else:
            seen.add(r["payload"])
            out.append(r)
    return out


def spread(rows, cap, rng):
    """Chọn tối đa cap mẫu: chia đều theo sample_type, trong mỗi loại xoay vòng qua các nhóm biến thể."""
    types = collections.defaultdict(lambda: collections.defaultdict(list))
    for r in rng.sample(rows, len(rows)):
        types[r["sample_type"]][r["variant_group"]].append(r)
    queues = []
    for _, groups in sorted(types.items()):
        order, level = [], 0
        members = [groups[g] for g in sorted(groups)]
        while any(len(g) > level for g in members):     # vòng 1 lấy mỗi nhóm 1 mẫu, vòng 2 lấy mẫu thứ hai...
            order += [g[level] for g in members if len(g) > level]
            level += 1
        queues.append(iter(order))
    out = []
    while queues and len(out) < cap:
        for q in list(queues):
            r = next(q, None)
            if r is None:
                queues.remove(q)
            elif len(out) < cap:
                out.append(r)
    return out


def with_urls(rows, rng):
    """Bọc một phần mẫu vào URL lab. Cùng bộ khuôn cho 3 lớp để hình dạng URL không tiết lộ nhãn."""
    pool = [r for r in rows if r["input_form"] == "payload" and not PCT.search(r["payload"])]
    extra = []
    for r in rng.sample(pool, min(len(pool), int(len(rows) * URL_RATIO))):
        enc = rng.choice([lambda s: urllib.parse.quote(s, safe=""), urllib.parse.quote_plus])
        extra.append(record(rng.choice(URL_TPL).format(enc(r["payload"])), r["label"], r["sample_type"],
                            r["variant_group"], r["source"], r["source_ref"], "bọc vào URL lab từ mẫu gốc cùng nhóm",
                            form="url"))
    return rows + extra


def write(path, rows, prefix, fields=FIELDS):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fields, quoting=csv.QUOTE_ALL, lineterminator="\n")
        w.writeheader()
        for i, r in enumerate(rows, 1):
            w.writerow({**r, fields[0]: f"{prefix}{i:05d}"})


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cache", type=pathlib.Path, default=pathlib.Path(tempfile.gettempdir()) / "wad_sources",
                    help="thư mục chứa file nguồn đã tải")
    ap.add_argument("--out", type=pathlib.Path, default=ROOT, help="thư mục gốc để ghi kết quả")
    a = ap.parse_args()
    rng, stats = random.Random(SEED), collections.Counter()

    every = [HTTPPARAMS] + [i for d in (TRAIN_FILES, TEST_FILES) for v in d.values() for i in v]
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda i: fetch(a.cache, i), every))

    # --- tập huấn luyện
    http = collections.defaultdict(list)
    for r in csv.DictReader(io.StringIO(fetch(a.cache, HTTPPARAMS))):
        http[r["attack_type"]].append(r["payload"])       # bỏ lớp cmdi và path-traversal: ngoài phạm vi
    train = {}
    for label, key in (("SQLi", "sqli"), ("XSS", "xss")):
        typ = CHECK[label][1]
        rows = attack_lines(a.cache, label, TRAIN_FILES[label], stats)
        for p in http[key]:
            if len(p) <= MAX_LEN and "\x00" not in p and accept(label, p):
                rows.append(record(p, label, typ(p), group_id(label.lower(), skeleton(p)), HTTPPARAMS[0],
                                   ref_of(HTTPPARAMS), "sinh bằng sqlmap" if label == "SQLi" else "xssya/FuzzDB"))
            else:
                stats["bỏ: không đủ dấu hiệu để gán nhãn"] += 1
        train[label] = dedupe(rows, stats, label)
    train["SQLi"] = spread(train["SQLi"], CAP_SQLI, rng)
    train["Benign"] = dedupe(lab_benign(rng) + hard_benign(random.Random(SEED + 1))
                             + http_benign(http["norm"], rng, stats), stats, "Benign")

    # chuỗi xuất hiện ở hơn một lớp thì nhãn không đáng tin -> bỏ ở mọi lớp
    owner = collections.defaultdict(set)
    for label, rows in train.items():
        for r in rows:
            owner[canon(r["payload"])].add(label)
    conflict = {k for k, v in owner.items() if len(v) > 1}
    for label in train:
        keep = [r for r in train[label] if canon(r["payload"]) not in conflict]
        stats["bỏ: cùng chuỗi nhưng khác nhãn"] += len(train[label]) - len(keep)
        train[label] = dedupe(with_urls(keep, rng), stats, label)

    # --- bộ test độc lập: khác nguồn VÀ không cùng nhóm biến thể với tập huấn luyện
    used = {r["variant_group"] for rows in train.values() for r in rows}
    used_text = {canon(r["payload"]) for rows in train.values() for r in rows}
    used_text |= {canon(p) for p in http["norm"]}
    test, test_rng = [], random.Random(SEED + 2)     # tách riêng: sửa tập huấn luyện không làm đổi cách chọn ca test
    for label, items in TEST_FILES.items():
        if label == "Benign":
            rows = [record(s, label, "false_positive_corpus", group_id("benign", canon(s)), i[0], ref_of(i),
                           "chuỗi hợp lệ từng làm bộ phát hiện khác báo nhầm")
                    for i in items for s in fetch(a.cache, i).split("\n") if s.strip() and not s.startswith("#")]
        else:
            local = collections.Counter()
            rows = attack_lines(a.cache, label, items, local, trust_source=label == "SQLi")
            stats[f"test {label}: bỏ vì không đủ dấu hiệu"] = local["bỏ: không đủ dấu hiệu để gán nhãn"]
        rows = dedupe(rows, collections.Counter(), "")
        keep = [r for r in rows if r["variant_group"] not in used and canon(r["payload"]) not in used_text]
        stats[f"test {label}: loại vì trùng nhóm với tập huấn luyện"] = len(rows) - len(keep)
        test += spread(keep, CAP_TEST, test_rng)
    for p, label, tech, why in MANUAL:
        test.append(record(p, label, tech, group_id("manual", canon(p)), "redteam_manual", "viết tay", why))
    test = dedupe(test, stats, "test")
    assert not {canon(r["payload"]) for r in test} & used_text, "bộ test bị trùng với tập huấn luyện"
    assert not {r["variant_group"] for r in test} & used, "bộ test trùng nhóm biến thể"

    # --- ghi file
    for label, rows in train.items():
        rng.shuffle(rows)
        write(a.out / "dataset" / "raw" / f"{label.lower()}_payloads.csv", rows, label.upper()[:3] + "-")
    tf = ["case_id", "payload", "expected_label"] + FIELDS[3:]
    write(a.out / "testing" / "redteam_cases.csv",
          [{("expected_label" if k == "label" else k): v for k, v in r.items()} for r in test], "RT-", tf)

    count = lambda rows, k: dict(sorted(collections.Counter(r[k] for r in rows).items()))
    info = {"seed": SEED, "commits": {k: v[1] for k, v in REPOS.items()}, "train": {}, "test": {},
            "filter": dict(sorted(stats.items()))}
    for name, group in (("train", train), ("test", {l: [r for r in test if r["label"] == l] for l in train})):
        for label, rows in group.items():
            info[name][label] = {"total": len(rows), "variant_groups": len({r["variant_group"] for r in rows}),
                                 **{k: count(rows, k) for k in ("source", "sample_type", "input_form", "encoding")}}
    text = json.dumps(info, ensure_ascii=False, indent=2)
    (a.out / "dataset" / "raw" / "build_stats.json").write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8")
    main()
