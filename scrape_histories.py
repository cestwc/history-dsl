import os
import re
import time
import json
import sqlite3
import hashlib
from pathlib import Path
from urllib.parse import quote

import requests
from tqdm import tqdm

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
if not GITHUB_TOKEN:
    raise SystemExit("Missing GITHUB_TOKEN environment variable.")

# ---- Config ----
OUT_DIR = Path("data")
RAW_DIR = OUT_DIR / "raw"
DB_PATH = OUT_DIR / "histories.sqlite3"

# GitHub Search Code has limitations; keep queries simple and paginate carefully.
QUERIES = [
    'filename:.bash_history',
    'filename:.zsh_history',
    'filename:.zhistory',
    'path:.bash_history',   # sometimes not exact filename
    'path:.zsh_history'
]

PER_PAGE = 100
MAX_PAGES_PER_QUERY = 10          # adjust (be mindful of API limits)
SLEEP_BETWEEN_REQUESTS = 1.0      # be nice to GitHub

CONTEXT_WINDOW = 3               # lines before/after to store as context

# Basic redaction patterns (extend as needed)
SECRET_PATTERNS = [
    re.compile(r'AKIA[0-9A-Z]{16}'),  # AWS Access Key ID
    re.compile(r'ghp_[A-Za-z0-9]{30,}'),  # GitHub token
    re.compile(r'AIza[0-9A-Za-z\-_]{35}'),  # Google API key
    re.compile(r'-----BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY-----'),
    re.compile(r'(?i)\b(password|passwd|pwd)\b\s*=\s*\S+'),
    re.compile(r'(?i)\btoken\b\s*=\s*\S+'),
]

HEADERS = {
    "Authorization": f"token {GITHUB_TOKEN}",
    "Accept": "application/vnd.github+json",
    "User-Agent": "unix-history-scraper"
}


# ---- SQLite setup ----
def init_db():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("""
    CREATE TABLE IF NOT EXISTS files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        repo_full_name TEXT NOT NULL,
        html_url TEXT,
        api_url TEXT,
        path TEXT NOT NULL,
        sha TEXT NOT NULL,
        raw_path TEXT NOT NULL,
        fetched_at INTEGER NOT NULL,
        file_hash TEXT NOT NULL,
        UNIQUE(repo_full_name, path, sha)
    );
    """)
    conn.execute("""
    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_id INTEGER NOT NULL,
        line_no INTEGER NOT NULL,
        raw_line TEXT NOT NULL,
        command TEXT NOT NULL,
        ts INTEGER,                 -- extracted timestamp when available (zsh extended history)
        context_before TEXT,
        context_after TEXT,
        FOREIGN KEY(file_id) REFERENCES files(id)
    );
    """)
    return conn


# ---- Helpers ----
def sanitize_line(line: str) -> str:
    s = line.rstrip("\n")
    for pat in SECRET_PATTERNS:
        if pat.search(s):
            return "[REDACTED_POTENTIAL_SECRET]"
    return s

def stable_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()

def request_json(url, params=None):
    while True:
        resp = requests.get(url, headers=HEADERS, params=params)
        # Handle rate limit
        if resp.status_code == 403 and "rate limit" in resp.text.lower():
            reset = resp.headers.get("X-RateLimit-Reset")
            if reset:
                wait = max(0, int(reset) - int(time.time()) + 5)
                print(f"Rate limited. Sleeping {wait}s...")
                time.sleep(wait)
                continue
        resp.raise_for_status()
        return resp.json(), resp

def github_search_code(query, page):
    url = "https://api.github.com/search/code"
    params = {"q": query, "per_page": PER_PAGE, "page": page}
    data, _ = request_json(url, params=params)
    return data

def fetch_file_content(item):
    """
    For search/code results, item["url"] is the content API URL.
    """
    api_url = item["url"]
    data, _ = request_json(api_url)
    # Use download_url (raw) if present
    download_url = data.get("download_url")
    if not download_url:
        # fallback: use API content (base64)
        import base64
        content_b64 = data.get("content", "")
        raw = base64.b64decode(content_b64).decode("utf-8", errors="ignore")
        return raw, download_url, data
    raw_text = requests.get(download_url, headers=HEADERS).text
    return raw_text, download_url, data

def parse_history_lines(raw_text: str):
    """
    Returns list of dict events with optional timestamp.
    Supports:
    - bash history: plain lines
    - zsh extended history: ': 1712345678:0;command...'
    """
    lines = raw_text.splitlines()
    events = []
    zsh_ext = re.compile(r"^: (\d+):\d+;(.*)$")
    for i, line in enumerate(lines, start=1):
        ts = None
        cmd = line
        m = zsh_ext.match(line)
        if m:
            ts = int(m.group(1))
            cmd = m.group(2)

        raw_line = line
        cmd_s = sanitize_line(cmd)
        raw_s = sanitize_line(raw_line)

        # Very common noise filters (optional; keep conservative)
        if cmd_s.strip() == "":
            continue

        events.append({
            "line_no": i,
            "raw_line": raw_s,
            "command": cmd_s,
            "ts": ts
        })
    return lines, events

def get_context(lines, line_no, window=CONTEXT_WINDOW):
    # line_no is 1-indexed
    idx = line_no - 1
    before = lines[max(0, idx-window): idx]
    after = lines[idx+1: idx+1+window]
    # sanitize context too
    before = [sanitize_line(x) for x in before]
    after = [sanitize_line(x) for x in after]
    return "\n".join(before), "\n".join(after)

def safe_path_component(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)


# ---- Main scraping ----
def save_raw(repo_full_name, sha, path, raw_text):
    repo_dir = RAW_DIR / safe_path_component(repo_full_name)
    repo_dir.mkdir(parents=True, exist_ok=True)
    fname = f"{sha}__{safe_path_component(path)}.txt"
    fpath = repo_dir / fname
    fpath.write_text(raw_text, encoding="utf-8", errors="ignore")
    return str(fpath)

def insert_file(conn, repo_full_name, html_url, api_url, path, sha, raw_path, raw_text):
    fetched_at = int(time.time())
    file_hash = stable_hash(raw_text)
    cur = conn.cursor()
    cur.execute("""
        INSERT OR IGNORE INTO files
        (repo_full_name, html_url, api_url, path, sha, raw_path, fetched_at, file_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (repo_full_name, html_url, api_url, path, sha, raw_path, fetched_at, file_hash))
    conn.commit()

    cur.execute("""
        SELECT id FROM files WHERE repo_full_name=? AND path=? AND sha=?
    """, (repo_full_name, path, sha))
    row = cur.fetchone()
    return row[0] if row else None

def insert_events(conn, file_id, lines, events):
    cur = conn.cursor()
    for ev in events:
        before, after = get_context(lines, ev["line_no"], CONTEXT_WINDOW)
        cur.execute("""
            INSERT INTO events
            (file_id, line_no, raw_line, command, ts, context_before, context_after)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (file_id, ev["line_no"], ev["raw_line"], ev["command"], ev["ts"], before, after))
    conn.commit()

def run():
    conn = init_db()
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    for q in QUERIES:
        print(f"\n=== Query: {q} ===")
        for page in range(1, MAX_PAGES_PER_QUERY + 1):
            data = github_search_code(q, page)
            items = data.get("items", [])
            if not items:
                break

            for item in tqdm(items, desc=f"{q} p{page}", leave=False):
                repo = item["repository"]["full_name"]
                path = item["path"]
                sha = item["sha"]
                html_url = item.get("html_url")
                api_url = item.get("url")

                # Skip extremely large files (GitHub search may include big ones)
                if item.get("size", 0) > 2_000_000:  # 2MB
                    continue

                # Fetch content
                try:
                    raw_text, download_url, content_meta = fetch_file_content(item)
                except Exception as e:
                    # avoid dying on individual fetch errors
                    continue

                # Store raw on disk
                raw_path = save_raw(repo, sha, path, raw_text)

                # Insert file row (dedup by repo/path/sha)
                file_id = insert_file(conn, repo, html_url, api_url, path, sha, raw_path, raw_text)
                if not file_id:
                    continue  # already have it

                # Parse + store events
                lines, events = parse_history_lines(raw_text)
                insert_events(conn, file_id, lines, events)

                time.sleep(SLEEP_BETWEEN_REQUESTS)

            # Light pause between pages
            time.sleep(SLEEP_BETWEEN_REQUESTS)

    conn.close()
    print("\nDone. Database:", DB_PATH)

if __name__ == "__main__":
    run()
