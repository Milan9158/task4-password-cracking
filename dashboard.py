"""
Task 4 Lab — Live Streamlit Dashboard
Reads from SQLite and auto-refreshes every 3 seconds.
Run: streamlit run dashboard.py
"""
import sqlite3
import time
import pandas as pd
import streamlit as st
from pathlib import Path
from storage import get_all_runs, get_all_attempts, DB_PATH

st.set_page_config(
    page_title="Task 4 — Password Cracking Lab",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 Task 4 — Password Cracking Lab Dashboard")
st.caption("Cryptographic Defence Analysis · Live results from localhost:8000 · Synthetic lab only")

if not DB_PATH.exists():
    st.warning("⏳ No results yet.")
    st.stop()

runs = get_all_runs()
attempts = get_all_attempts()

if not runs:
    st.info("No attack runs yet.")
    st.stop()

# Handle 9 or 11 columns
base_cols = ["id", "started_at", "mode", "hash_type", "total_attempts",
             "successes", "elapsed_seconds", "cracked_pass", "status"]
all_cols = base_cols + ["tool", "notes"]
runs_df = pd.DataFrame(runs, columns=all_cols if len(runs[0]) == 11 else base_cols)

att_df = pd.DataFrame(attempts, columns=[
    "id", "created_at", "username", "password", "hash_type", "success"
])

col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Total Attack Runs", len(runs_df))
col2.metric("Total Attempts", len(att_df))
col3.metric("Passwords Cracked", int(runs_df["successes"].sum()))
col4.metric("MD5 Attempts", len(att_df[att_df["hash_type"] == "md5"]) if not att_df.empty else 0)
col5.metric("bcrypt Attempts", len(att_df[att_df["hash_type"] == "bcrypt"]) if not att_df.empty else 0)

st.divider()

st.subheader("⚡ Hash Algorithm Speed Comparison")
speed_df = pd.DataFrame({
    "Algorithm": ["MD5", "SHA-512crypt", "bcrypt ($2b$12$)"],
    "Hashes/sec": [1920, 1200, 31],
})
col_a, col_b = st.columns([2, 1])
with col_a:
    st.bar_chart(speed_df.set_index("Algorithm")["Hashes/sec"])
with col_b:
    st.dataframe(pd.DataFrame({
        "Algorithm": ["MD5", "SHA-512crypt", "bcrypt"],
        "Speed": ["1,920/s", "1,200/s", "31/s"],
        "Strength": ["Weak ❌", "Medium ⚠️", "Strong ✅"]
    }), use_container_width=True, hide_index=True)

st.divider()

st.subheader("🗡️ Attack Run History")
display_runs = runs_df.copy()
display_runs["status"] = display_runs["status"].apply(
    lambda x: "✅ CRACKED" if x == "cracked" else ("🛡️ BLOCKED" if x == "blocked" else "❌ Not found")
)
display_runs["elapsed_seconds"] = display_runs["elapsed_seconds"].apply(lambda x: f"{x:.2f}s")
display_runs["cracked_pass"] = display_runs["cracked_pass"].fillna("—")
st.dataframe(display_runs[["id", "started_at", "mode", "hash_type", "total_attempts",
                            "elapsed_seconds", "cracked_pass", "status"]].rename(columns={
    "id": "#", "started_at": "Time", "mode": "Mode", "hash_type": "Hash",
    "total_attempts": "Attempts", "elapsed_seconds": "Time Taken",
    "cracked_pass": "Password Found", "status": "Result"
}), use_container_width=True, hide_index=True)

st.divider()

if not att_df.empty:
    st.subheader("📊 Attempts by Hash Type")
    col_c, col_d = st.columns(2)
    with col_c:
        hash_summary = att_df.groupby("hash_type").agg(
            Attempts=("id", "count"), Successes=("success", "sum")
        ).reset_index()
        hash_summary.columns = ["Hash Type", "Attempts", "Successes"]
        st.dataframe(hash_summary, use_container_width=True, hide_index=True)
    with col_d:
        st.bar_chart(hash_summary.set_index("Hash Type")["Attempts"])

    st.divider()
    st.subheader("📡 Live Attempt Feed (last 50)")
    live_df = att_df.head(50).copy()
    live_df["success"] = live_df["success"].apply(lambda x: "✅ HIT" if x else "✗")
    st.dataframe(live_df[["id", "created_at", "username", "password", "hash_type", "success"]].rename(columns={
        "id": "#", "created_at": "Time", "username": "User",
        "password": "Password", "hash_type": "Hash", "success": "Result"
    }), use_container_width=True, hide_index=True)

st.divider()

st.subheader("🛡️ Blue Team — fail2ban Defence")
fb_col1, fb_col2 = st.columns(2)
with fb_col1:
    st.markdown("""
    **fail2ban SSH Jail Configuration**
    ```ini
    [sshd]
    enabled    = true
    port       = ssh
    maxretry   = 4
    findtime   = 60
    bantime    = 300
    ignoreself = false
    ```
    """)
with fb_col2:
    st.markdown("""
    **Result (Figure 12)**
    ````
    Status for the jail: sshd
    |- Filter
    |  |- Total failed:     4
    `- Actions
       |- Currently banned: 1
       `- Banned IP list:   127.0.0.1
    ````
    """)
    st.success("✅ 127.0.0.1 BANNED after 4 failed attempts")

st.divider()
st.caption(f"🔄 Auto-refreshes every 3s · Lab environment only · Last updated: {time.strftime('%H:%M:%S')}")
time.sleep(3)
st.rerun()
