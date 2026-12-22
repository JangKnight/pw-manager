import os
import json
import base64
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


class MyVault:
    # OWASP recommended params
    TIME_COST = 3
    MEMORY_COST = 65536
    PARALLELISM = 4
    HASH_LEN = 32        # 256-bit key (AES-256)
    SALT_LEN = 16        # 128-bit salt
    RAND_NUM_LEN = 12       # 96-bit (AES-GCM)

    @classmethod
    def get_key(cls, master_password: str, salt: bytes) -> bytes:
        """Gets a 32-byte AES key from the master password and a salt."""
        return hash_secret_raw(
            secret=master_password.encode("utf-8"),
            salt=salt,
            time_cost=cls.TIME_COST,
            memory_cost=cls.MEMORY_COST,
            parallelism=cls.PARALLELISM,
            hash_len=cls.HASH_LEN,
            type=Type.ID,
        )

    @classmethod
    def encrypt_pw(cls, plaintext_pw: str, master_pw: str) -> str:
        """Encrypts a secret and returns a JSON payload."""
        salt = os.urandom(cls.SALT_LEN)
        rand_num = os.urandom(cls.RAND_NUM_LEN)
        key = cls.get_key(master_pw, salt)

        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(rand_num, plaintext_pw.encode("utf-8"), None)

        # salt, rand_num, and ciphertext (base64)
        payload = {
            "salt": base64.b64encode(salt).decode("utf-8"),
            "rand_num": base64.b64encode(rand_num).decode("utf-8"),
            "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        }
        return json.dumps(payload)


    @classmethod
    def decrypt_pw(cls, encrypted_json: str, master_password: str) -> str:
        """Decrypts a JSON payload using the master password."""
        payload = json.loads(encrypted_json)
        salt = base64.b64decode(payload["salt"])
        rand_num = base64.b64decode(payload["rand_num"])
        ciphertext = base64.b64decode(payload["ciphertext"])

        key = cls.get_key(master_password, salt)
        aesgcm = AESGCM(key)

        try:
            plaintext_bytes = aesgcm.decrypt(rand_num, ciphertext, None)
            return plaintext_bytes.decode("utf-8")
        except InvalidTag:
            raise ValueError("Decryption failed: Wrong master password or corrupted data.")

if __name__ == "__main__": # A TEST
    master_pw = "Correct-Horse-Battery-Staple-99!" # JUST A DEMO MASTER PASSWORD FOR TESTING PURPOSES
    saved_db_password = "SuperSecretDBPassword123!"

    encrypted_record = MyVault.encrypt_pw(saved_db_password, master_pw)
    print("Stored Payload:\n", encrypted_record)

    recovered = MyVault.decrypt_pw(encrypted_record, master_pw)
    assert recovered == saved_db_password
    print("\nRecovered Secret:", recovered)

    try:
        MyVault.decrypt_pw(encrypted_record, "WrongPassword")
    except ValueError as e:
        print("Expected Security Block:", e)
