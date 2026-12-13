"""
crypto_utils.py — криптографические функции программы.

  * AES-256-GCM — шифрование с одновременной проверкой целостности
    (аутентифицированное шифрование: любое изменение файла обнаруживается);
  * PBKDF2-HMAC-SHA256 — получение 256-битного ключа из пароля
    (соль + 600 000 итераций замедляют подбор пароля);
  * SHA-256 — хэши файлов для контроля целостности.

Формат зашифрованного файла:
    MAGIC (4 байта) | SALT (16 байт) | NONCE (12 байт) | ШИФРТЕКСТ + ТЕГ GCM (16 байт)
Заголовок (MAGIC+SALT+NONCE) передаётся в GCM как дополнительные данные (AAD),
поэтому его подмена тоже обнаруживается.
"""

import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"SBK1"            # сигнатура формата "Secure BacKup v1"
SALT_SIZE = 16             # байт
NONCE_SIZE = 12            # байт (рекомендуемый размер для GCM)
KEY_SIZE = 32              # байт = 256 бит
KDF_ITERATIONS = 600_000   # рекомендация OWASP для PBKDF2-SHA256

HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE
TAG_SIZE = 16


class DecryptionError(Exception):
    """Неверный пароль, повреждённый или подменённый файл."""


def derive_key(password: str, salt: bytes) -> bytes:
    """Получает ключ AES-256 из пароля и соли (PBKDF2-HMAC-SHA256)."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt(data: bytes, password: str) -> bytes:
    """Шифрует данные. Для каждого файла генерируются новые соль и nonce."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    header = MAGIC + salt + nonce
    ciphertext = AESGCM(key).encrypt(nonce, data, header)
    return header + ciphertext


def decrypt(blob: bytes, password: str) -> bytes:
    """Расшифровывает данные и проверяет их целостность (тег GCM)."""
    if len(blob) < HEADER_SIZE + TAG_SIZE or not blob.startswith(MAGIC):
        raise DecryptionError("Файл не является резервной копией этой программы")
    header = blob[:HEADER_SIZE]
    salt = header[len(MAGIC):len(MAGIC) + SALT_SIZE]
    nonce = header[len(MAGIC) + SALT_SIZE:]
    key = derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, blob[HEADER_SIZE:], header)
    except InvalidTag:
        raise DecryptionError(
            "Неверный пароль, или файл копии повреждён либо изменён"
        ) from None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path, chunk_size: int = 1024 * 1024) -> str:
    """SHA-256 файла, читается блоками, чтобы не загружать большой файл целиком."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def password_strength_issues(password: str) -> list:
    """Простая проверка надёжности пароля; возвращает список замечаний."""
    issues = []
    if len(password) < 8:
        issues.append("короче 8 символов")
    if not any(c.isdigit() for c in password):
        issues.append("нет цифр")
    if not any(c.isalpha() for c in password):
        issues.append("нет букв")
    if password.lower() == password or password.upper() == password:
        issues.append("нет букв разного регистра")
    return issues
