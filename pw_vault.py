import os
import json
from pathlib import Path
from pw_manager import MyVault

class VaultLock:
    def __init__(self, filepath: str = "vault.enc"):
        self.filepath = Path(filepath)

    def save_vault(self, vault_data: dict, master_password: str) -> None:
        """Serializes the vault dict, encrypts it as one blob, and writes safely."""
        plaintext_json = json.dumps(vault_data)
        encrypted_blob = MyVault.encrypt_pw(plaintext_json, master_password)

        # Write to a temp file first, then atomically replace the vault file
        temp_path = self.filepath.with_suffix(".tmp")
        temp_path.write_text(encrypted_blob, encoding="utf-8")
        os.chmod(temp_path, 0o600)  # Restrict file permissions to owner read/write only
        os.replace(temp_path, self.filepath)

    def load_vault(self, master_password: str) -> dict:
        """Reads the encrypted vault file and returns the decrypted Python dict."""
        if not self.filepath.exists():
            return {"version": 1, "entries": {}}

        encrypted_blob = self.filepath.read_text(encoding="utf-8")
        plaintext_json = MyVault.decrypt_pw(encrypted_blob, master_password)
        return json.loads(plaintext_json)
