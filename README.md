# Task 4 — Password Cracking Lab (Local Pipeline)

## Safety
- Server binds to `127.0.0.1:8000` only (never 0.0.0.0)
- Synthetic classroom accounts only — no real credentials
- Max 1,000 attempts per run
- `--confirm` flag required to run any attack

## Setup (run on Kali Linux)

```bash
cd ~/task4lab
pip install -r requirements.txt --break-system-packages
```

## Usage — 3 terminals

### Terminal 1 — Start the server
```bash
uvicorn server:app --host 127.0.0.1 --port 8000
```

### Terminal 2 — Run attacks
```bash
# Dictionary attack on MD5
python attacker.py --mode dictionary --hash md5 --user labuser --wordlist ~/task4/wordlists/top1000.txt --confirm

# Dictionary attack on SHA-512
python attacker.py --mode dictionary --hash sha512 --user labuser --wordlist ~/task4/wordlists/top1000.txt --confirm

# Dictionary attack on bcrypt
python attacker.py --mode dictionary --hash bcrypt --user labuser --wordlist ~/task4/wordlists/top1000.txt --confirm

# Brute force attack (max 3 chars)
python attacker.py --mode brute_force --hash md5 --user labuser --maxlen 3 --confirm
```

### Terminal 3 — Live dashboard
```bash
streamlit run dashboard.py
```
Then open: http://localhost:8501

## Project Structure
- `server.py` — FastAPI synthetic auth server (port 8000)
- `attacker.py` — Dictionary + brute-force attack simulator
- `storage.py` — SQLite logging of all attempts and runs
- `dashboard.py` — Streamlit live dashboard (port 8501)
- `lab_results.db` — Auto-created SQLite database

## Hash types tested
| Algorithm | Format | Speed | Strength |
|-----------|--------|-------|----------|
| MD5 | Plain hex | 1,920/s | Weak |
| SHA-512crypt | $6$salt$hash | 1,200/s | Medium |
| bcrypt | $2b$12$... | 31/s | Strong |
