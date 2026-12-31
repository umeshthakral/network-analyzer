"""SQLite-backed password wordlist database for efficient storage and querying."""

import os
import sqlite3
import urllib.request
import urllib.error
from contextlib import closing
from datetime import datetime


class WordlistManager:
    def __init__(self, wordlist_dir):
        self.wordlist_dir = wordlist_dir
        os.makedirs(wordlist_dir, exist_ok=True)
        self.db_path = os.path.join(wordlist_dir, 'passwords.db')
        self._init_db()

    def _init_db(self):
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute('''CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password TEXT NOT NULL UNIQUE, length INTEGER,
                source TEXT, date_added TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
            conn.execute('''CREATE TABLE IF NOT EXISTS sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE, url TEXT,
                password_count INTEGER DEFAULT 0,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_pw ON passwords(password)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_len ON passwords(length)')
            conn.commit()

    def count(self):
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            return conn.execute('SELECT COUNT(*) FROM passwords').fetchone()[0]

    def get_passwords(self, limit=None):
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            sql = 'SELECT password FROM passwords ORDER BY id' + (' LIMIT ?' if limit else '')
            rows = conn.execute(sql, (limit,) if limit else ()).fetchall()
            passwords = [r[0] for r in rows]
        if not passwords:
            return _BUILTIN_WORDLIST
        return passwords

    def get_candidate_passwords(self, limit):
        """Read only passphrase-sized entries from the existing local database."""
        if not 1 <= limit <= 5_000:
            raise ValueError("Candidate count must be between 1 and 5,000")
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            rows = conn.execute(
                'SELECT password FROM passwords WHERE length BETWEEN 8 AND 63 '
                'ORDER BY id LIMIT ?', (limit,),
            ).fetchall()
        return [row[0] for row in rows]

    def has_wordlists(self):
        return self.count() > 0

    def get_stats(self):
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            total = conn.execute('SELECT COUNT(*) FROM passwords').fetchone()[0]
            sources = conn.execute(
                'SELECT name, password_count, last_updated FROM sources ORDER BY name').fetchall()
            lengths = conn.execute(
                'SELECT length, COUNT(*) as cnt FROM passwords GROUP BY length ORDER BY cnt DESC LIMIT 5').fetchall()
        return {'total': total, 'sources': sources, 'top_lengths': lengths}

    def download_wordlist(self, url, source_name, log_callback=None):
        def log(msg):
            if log_callback: log_callback(msg)
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            existing = conn.execute(
                'SELECT last_updated FROM sources WHERE name=?', (source_name,)).fetchone()
            if existing:
                log(f"   Source '{source_name}' already imported on {existing[0]}")
                return self.count()

        log(f"   Fetching from: {url[:80]}...")
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=60) as response:
                data = response.read().decode('utf-8', errors='ignore')
            lines = [l.strip() for l in data.splitlines() if l.strip() and len(l.strip()) >= 8]
            log(f"   Downloaded {len(lines)} lines, importing to database...")
            imported = self._import_passwords(lines, source_name, log)
            log(f"   Imported {imported} unique passwords from {source_name}")
            return self.count()
        except Exception as e:
            log(f"   Download failed: {str(e)[:80]}")
            raise

    def update_source(self, source_name, log_callback=None):
        def log(msg):
            if log_callback: log_callback(msg)
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            row = conn.execute('SELECT url FROM sources WHERE name=?', (source_name,)).fetchone()
            if not row:
                log(f"   Source '{source_name}' not found")
                return 0
            url = row[0]
            conn.execute('DELETE FROM passwords WHERE source=?', (source_name,))
            conn.execute('DELETE FROM sources WHERE name=?', (source_name,))
            conn.commit()
        log(f"   Updating '{source_name}' from {url[:80]}...")
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=60) as response:
                data = response.read().decode('utf-8', errors='ignore')
            lines = [l.strip() for l in data.splitlines() if l.strip() and len(l.strip()) >= 8]
            imported = self._import_passwords(lines, source_name, log)
            log(f"   Updated: {imported} passwords from {source_name}")
            return imported
        except Exception as e:
            log(f"   Update failed: {str(e)[:80]}")
            raise

    def _import_passwords(self, passwords, source_name, log_callback=None):
        def log(msg):
            if log_callback: log_callback(msg)
        imported = 0
        batch = []
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            for pw in passwords:
                batch.append((pw, len(pw), source_name))
                if len(batch) >= 5000:
                    for item in batch:
                        try:
                            conn.execute(
                                'INSERT OR IGNORE INTO passwords(password,length,source) VALUES(?,?,?)', item)
                            if conn.total_changes > imported:
                                imported += 1
                        except: pass
                    conn.commit()
                    if log_callback: log(f"   Progress: {imported} imported...")
                    batch = []
            if batch:
                for item in batch:
                    try:
                        conn.execute(
                            'INSERT OR IGNORE INTO passwords(password,length,source) VALUES(?,?,?)', item)
                        if conn.total_changes > imported:
                            imported += 1
                    except: pass
                conn.commit()
            conn.execute(
                'INSERT OR REPLACE INTO sources(name,url,password_count,last_updated) VALUES(?,?,?,?)',
                (source_name, '', imported, datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
            conn.commit()
        return imported

    def load_local_file(self, filepath):
        if not os.path.exists(filepath):
            return 0
        source_name = os.path.basename(filepath)
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines = [l.strip() for l in f if l.strip() and len(l.strip()) >= 8]
            return self._import_passwords(lines, source_name)
        except:
            return 0

    def search_password(self, password):
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            row = conn.execute(
                'SELECT password, source, date_added FROM passwords WHERE password=?', (password,)).fetchone()
            return {'password': row[0], 'source': row[1], 'date_added': row[2]} if row else None


_BUILTIN_WORDLIST = [
    "12345678", "password", "123456789", "1234567890", "admin", "qwerty123",
    "password123", "admin123", "123456", "qwerty", "letmein", "welcome",
    "iloveyou", "sunshine", "princess", "football", "monkey", "dragon",
    "master", "shadow", "11111111", "00000000", "12341234", "qwertyuiop",
    "password1", "passw0rd", "p@ssword", "abc123", "123123", "trustno1",
    "adminadmin", "passwordpassword", "india123", "iloveindia", "delhi123",
    "mumbai123", "pass123", "india@123", "password@123", "asdfghjkl",
    "zxcvbnm123", "1q2w3e4r", "qazwsxedc", "123456789a", "9876543210",
    "0987654321", "12121212", "11223344", "12344321", "charlie", "donald",
    "michael", "andrew", "jennifer", "michelle", "baseball", "starwars",
]


def builtin_candidates():
    return list(_BUILTIN_WORDLIST)
