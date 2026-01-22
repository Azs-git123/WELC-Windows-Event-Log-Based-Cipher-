import streamlit as st
import hashlib
import re
import base64
from pathlib import Path

# ==========================================
# KONFIGURASI
# ==========================================
DEFAULT_LIMIT_MB = 2.0

# ==========================================
# 1. LOGIC EKSTRAKSI (LOOSE PARSING)
# ==========================================
def extract_log_seed_from_text(content, limit_mb):
    limit_bytes = int(limit_mb * 1024 * 1024)
    content = content[:limit_bytes]

    list_event_id = re.findall(r'"EventID":\s*(\d+)', content)
    list_time = re.findall(r'"SystemTime":\s*"([^"]+)"', content)
    list_record_id = re.findall(r'"EventRecordID":\s*(\d+)', content)

    min_len = min(len(list_event_id), len(list_time), len(list_record_id))

    if min_len == 0:
        raise ValueError("Regex gagal total. Format log tidak sesuai.")

    seed_string = ""
    for i in range(min_len):
        seed_string += f"{list_record_id[i]}|{list_event_id[i]}|{list_time[i]}|"

    return seed_string.encode("utf-8"), min_len


# ==========================================
# 2. CORE CRYPTO
# ==========================================
def derive_master_key(log_bytes, password):
    log_hash = hashlib.sha256(log_bytes).digest()
    combined = log_hash + password.encode("utf-8")
    return hashlib.sha256(combined).digest()


def process_xor(data_bytes, master_key):
    keystream = b""
    counter = 0

    while len(keystream) < len(data_bytes):
        ctr = counter.to_bytes(4, "big")
        keystream += hashlib.sha256(master_key + ctr).digest()
        counter += 1

    keystream = keystream[:len(data_bytes)]
    return bytes(a ^ b for a, b in zip(data_bytes, keystream))


# ==========================================
# STREAMLIT UI
# ==========================================
st.set_page_config(page_title="Log Stream Cipher", layout="centered")
st.title("🔐 Log Stream Cipher")

mode = st.radio("Mode Operasi", ["Enkripsi", "Dekripsi"])

uploaded_file = st.file_uploader("Upload File Log (JSON)", type=["json", "txt"])
limit_mb = st.number_input("Limit Baca File (MB)", min_value=0.1, value=DEFAULT_LIMIT_MB)
password = st.text_input("Password", type="password")

if mode == "Enkripsi":
    input_text = st.text_area("Plaintext")
else:
    input_text = st.text_area("Ciphertext (Base64)")

if st.button("Proses"):
    if not uploaded_file or not password or not input_text:
        st.error("Semua field wajib diisi.")
        st.stop()

    try:
        log_content = uploaded_file.read().decode("utf-8", errors="ignore")
        seed_bytes, count = extract_log_seed_from_text(log_content, limit_mb)

        st.info(f"Record valid digunakan: **{count}**")

        master_key = derive_master_key(seed_bytes, password)

        if mode == "Enkripsi":
            data_bytes = input_text.encode("utf-8")
            result = process_xor(data_bytes, master_key)
            output = base64.b64encode(result).decode("utf-8")
            st.success("Enkripsi berhasil")
            st.text_area("Ciphertext (Base64)", output, height=150)

        else:
            data_bytes = base64.b64decode(input_text)
            result = process_xor(data_bytes, master_key)
            try:
                output = result.decode("utf-8")
                st.success("Dekripsi berhasil")
                st.text_area("Plaintext", output, height=150)
            except:
                st.warning("Gagal decode UTF-8")
                st.code(result.hex())

    except Exception as e:
        st.error(str(e))
