import re
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

# Generate a fixed key once using Fernet.generate_key() and keep it here for testing
AES_KEY = b'8vB7xQ2mN9pL4kR1tW6yZ3cV5bN8mQ0wE4rT7yU1iO0='
cipher = Fernet(AES_KEY)

def is_strong_password(password: str) -> bool:
    pattern = r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&.#_-])[A-Za-z\d@$!%*?&.#_-]{8,}$'
    return bool(re.match(pattern, password))

def hash_password(password: str) -> str:
    return generate_password_hash(password, method='pbkdf2:sha256', salt_length=16)

def verify_password(stored_hash: str, password: str) -> bool:
    return check_password_hash(stored_hash, password)

def encrypt_medical_notes(text: str) -> bytes:
    return cipher.encrypt(text.encode('utf-8'))

def decrypt_medical_notes(encrypted_bytes: bytes) -> str:
    return cipher.decrypt(bytes(encrypted_bytes)).decode('utf-8')