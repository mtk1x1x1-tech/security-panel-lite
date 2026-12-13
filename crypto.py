#!/usr/bin/env python3
"""
共用加密模組 — 機密欄位加密（選用性 AEAD + 向後相容 XOR 混淆）

統一各模組（EASM / Email / OTX / LLM）的機密欄位加密，避免重複實作。
不同模組透過 namespace 使用不同 master key 尾綴，防止資料互相誤解。

儲存格式（解密按序嘗試）：
- aead:<token>   — Fernet AES-128-CBC + HMAC（需 cryptography 套件）。安裝後
                   新寫入一律使用此格式；真正有認證性的加密。
- <base64>       — 舊版 XOR 混淆（v2：PBKDF2 + salt；v1：SHA-256）。
                   僅為「混淆」而非「加密」：金鑰由主機名稱衍生，能讀到設定檔
                   的人可離線還原。真正的防線是檔案系統權限；若可安裝套件，
                   請 pip install cryptography 以啟用 AEAD（新資料自動採用）。

用法：
    from crypto import encrypt_value, decrypt_value
    enc = encrypt_value("secret", namespace="easm")
    dec = decrypt_value(enc, namespace="easm")
"""

import base64
import hashlib
import logging
import socket

_logger = logging.getLogger("crypto")

_ITERATIONS = 100000
_AEAD_PREFIX = "aead:"

# namespace → Fernet 實例（PBKDF2 10 萬次迭代，避免每次呼叫重算）
_fernet_cache = {}


def _derive_key(master_key: str, salt: bytes) -> bytes:
    """PBKDF2-HMAC-SHA256 衍生金鑰"""
    return hashlib.pbkdf2_hmac("sha256", master_key.encode(), salt, _ITERATIONS, dklen=32)


def _legacy_salt(namespace: str = "") -> str:
    # 舊版（純 SHA-256）固定 salt，向後相容。格式與歷史一致：
    # namespace="easm" → "hermes-easm-secure-salt-2026"
    return "hermes-" + namespace + "-secure-salt-2026" if namespace else "hermes-secure-salt-2026"


def _master(namespace: str = "") -> str:
    return socket.gethostname() + ("hermes-" + namespace + "-key-2026" if namespace else "hermes-key-2026")


def _fernet_for(namespace: str = ""):
    """取得 namespace 對應的 Fernet（cryptography 未安裝時回 None）。

    金鑰仍由主機名稱衍生（零外部設定）：AEAD 提供的是「認證性 + 抗 XOR 分析」，
    主機名稱外洩 + 設定檔外洩仍可解密 — 檔案系統權限仍是第一道防線。
    """
    if namespace in _fernet_cache:
        return _fernet_cache[namespace]
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        _fernet_cache[namespace] = None
        return None
    key = _derive_key(_master(namespace), ("aead-" + namespace).encode())
    f = Fernet(base64.urlsafe_b64encode(key))
    _fernet_cache[namespace] = f
    return f


def is_encrypted_format(value):
    """判斷無前綴的值是否為本模組的加密輸出格式（crypto v2：base64，前 32 bytes 為 hex salt）。

    供「enc: 前綴 + 向後相容舊密文」的解密慣例使用：
    有前綴 → 解密；無前綴但為加密格式 → 解密；其餘 → 視為明文。
    """
    import base64 as _b64

    try:
        raw = _b64.b64decode(value, validate=True)
        return len(raw) >= 33 and all(c in b"0123456789abcdefABCDEF" for c in raw[:32])
    except Exception:
        return False


def encrypt_value(plaintext: str, namespace: str = "") -> str:
    """加密字串 → Base64（每次產生不同密文）。cryptography 可用時採用 Fernet AEAD。"""
    if not plaintext:
        return ""
    f = _fernet_for(namespace)
    if f is not None:
        try:
            return _AEAD_PREFIX + f.encrypt(plaintext.encode("utf-8")).decode("ascii")
        except Exception as e:
            _logger.warning("Fernet 加密失敗，回退 XOR 混淆：%s", e)
    import secrets as _sec

    salt = _sec.token_hex(16)  # 隨機 salt
    iv = _sec.token_hex(16)  # 隨機 IV
    key = _derive_key(_master(namespace), salt.encode())
    combined = iv.encode() + plaintext.encode()
    cipher = bytearray()
    for i, ch in enumerate(combined):
        cipher.append(ch ^ key[i % len(key)])
    return base64.b64encode(salt.encode() + bytes(cipher)).decode()


def decrypt_value(ciphertext: str, namespace: str = "") -> str:
    """解密 Base64 → 字串。相容 aead:（Fernet）與舊（XOR v2/v1）格式，失敗回空字串。"""
    if not ciphertext:
        return ""
    if ciphertext.startswith(_AEAD_PREFIX):
        f = _fernet_for(namespace)
        if f is None:
            _logger.warning("密文為 aead 格式但 cryptography 未安裝，無法解密")
            return ""
        try:
            return f.decrypt(ciphertext[len(_AEAD_PREFIX):].encode("ascii")).decode("utf-8")
        except Exception as e:
            _logger.warning("Fernet 解密失敗: %s", e)
            return ""
    r = _decrypt_v2(ciphertext, namespace)
    if r is not None:
        return r
    return _decrypt_v1(ciphertext, namespace)


def _decrypt_v2(ciphertext: str, namespace: str) -> str | None:
    """舊版（PBKDF2 + salt + IV）解密，失敗回傳 None"""
    try:
        raw = base64.b64decode(ciphertext)
        if len(raw) < 33:
            return None
        salt = raw[:32].decode("utf-8", errors="replace")
        body = raw[32:]
        key = _derive_key(_master(namespace), salt.encode())
        decrypted = bytearray()
        for i, ch in enumerate(body):
            decrypted.append(ch ^ key[i % len(key)])
        result = decrypted.decode("utf-8", errors="replace")
        return result[32:]  # 跳過 32-byte iv hex
    except Exception:
        return None


def _decrypt_v1(ciphertext: str, namespace: str = "") -> str:
    """舊版（SHA-256，無 PBKDF2）相容解密"""
    try:
        key = hashlib.sha256((_legacy_salt(namespace) + socket.gethostname()).encode()).digest()
        raw = base64.b64decode(ciphertext)
        decrypted = bytearray()
        for i, ch in enumerate(raw):
            decrypted.append(ch ^ key[i % len(key)])
        return decrypted.decode("utf-8", errors="replace")
    except Exception as e:
        _logger.warning("decrypt_v1 失敗: %s", e)
        return ""


def encrypt_otx(plaintext: str) -> str:
    return encrypt_value(plaintext, namespace="otx")


def decrypt_otx(ciphertext: str) -> str:
    return decrypt_value(ciphertext, namespace="otx")
