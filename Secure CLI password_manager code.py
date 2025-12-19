#!/usr/bin/env env python3
"""
Secure CLI Password Manager
Uses AES-256-GCM for encryption and Argon2id for key derivation
"""

import os
import sys
import json
import secrets
import string
import getpass
import base64
from pathlib import Path
from typing import Optional, Dict, List
from dataclasses import dataclass, asdict
from datetime import datetime

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import argon2
except ImportError as e:
    print(f"Error: Required library not installed: {e}")
    print("Install with: pip install cryptography argon2-cffi")
    sys.exit(1)


# Security constants
SALT_SIZE = 32  # 256 bits
KEY_SIZE = 32   # 256 bits for AES-256
NONCE_SIZE = 12 # 96 bits (recommended for GCM)
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # 64 MB
ARGON2_PARALLELISM = 4

# File paths
DEFAULT_VAULT_PATH = Path.home() / ".secure_vault"
VAULT_FILE = "vault.enc"
METADATA_FILE = "vault.meta"


@dataclass
class VaultMetadata:
    """Metadata stored alongside encrypted vault"""
    version: str = "1.0"
    kdf: str = "argon2id"
    kdf_params: Dict = None
    created_at: str = ""
    modified_at: str = ""
    
    def __post_init__(self):
        if self.kdf_params is None:
            self.kdf_params = {
                "time_cost": ARGON2_TIME_COST,
                "memory_cost": ARGON2_MEMORY_COST,
                "parallelism": ARGON2_PARALLELISM
            }
        if not self.created_at:
            self.created_at = datetime.now().isoformat()


@dataclass
class PasswordEntry:
    """Individual password entry"""
    name: str
    username: str
    password: str
    url: str = ""
    notes: str = ""
    created_at: str = ""
    modified_at: str = ""
    
    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now().isoformat()
        if not self.modified_at:
            self.modified_at = self.created_at


class CryptoManager:
    """Handles all cryptographic operations"""
    
    @staticmethod
    def derive_key(master_password: str, salt: bytes, 
                   kdf_params: Dict) -> bytes:
        """
        Derive encryption key from master password using Argon2id
        
        Args:
            master_password: User's master password
            salt: Random salt
            kdf_params: KDF parameters
            
        Returns:
            32-byte encryption key
        """
        try:
            key = argon2.low_level.hash_secret_raw(
                secret=master_password.encode('utf-8'),
                salt=salt,
                time_cost=kdf_params.get('time_cost', ARGON2_TIME_COST),
                memory_cost=kdf_params.get('memory_cost', ARGON2_MEMORY_COST),
                parallelism=kdf_params.get('parallelism', ARGON2_PARALLELISM),
                hash_len=KEY_SIZE,
                type=argon2.low_level.Type.ID
            )
            return key
        except Exception as e:
            raise ValueError(f"Key derivation failed: {e}")
    
    @staticmethod
    def encrypt_vault(data: bytes, key: bytes) -> bytes:
        """
        Encrypt vault data using AES-256-GCM
        
        Args:
            data: Plaintext data to encrypt
            key: 32-byte encryption key
            
        Returns:
            nonce + ciphertext + tag (concatenated)
        """
        aesgcm = AESGCM(key)
        nonce = os.urandom(NONCE_SIZE)
        ciphertext = aesgcm.encrypt(nonce, data, None)
        return nonce + ciphertext
    
    @staticmethod
    def decrypt_vault(encrypted_data: bytes, key: bytes) -> bytes:
        """
        Decrypt vault data using AES-256-GCM
        
        Args:
            encrypted_data: nonce + ciphertext + tag
            key: 32-byte encryption key
            
        Returns:
            Decrypted plaintext data
        """
        if len(encrypted_data) < NONCE_SIZE:
            raise ValueError("Invalid encrypted data")
        
        nonce = encrypted_data[:NONCE_SIZE]
        ciphertext = encrypted_data[NONCE_SIZE:]
        
        aesgcm = AESGCM(key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext, None)
            return plaintext
        except Exception as e:
            raise ValueError("Decryption failed - incorrect password or corrupted data")
    
    @staticmethod
    def generate_salt() -> bytes:
        """Generate cryptographically secure random salt"""
        return os.urandom(SALT_SIZE)
    
    @staticmethod
    def zeroize(data: bytearray):
        """Attempt to zero out sensitive data in memory"""
        if isinstance(data, bytearray):
            for i in range(len(data)):
                data[i] = 0


class PasswordGenerator:
    """Generate secure random passwords"""
    
    @staticmethod
    def generate(length: int = 16, 
                use_uppercase: bool = True,
                use_lowercase: bool = True, 
                use_digits: bool = True,
                use_symbols: bool = True) -> str:
        """
        Generate a cryptographically secure random password
        
        Args:
            length: Password length (minimum 8)
            use_uppercase: Include uppercase letters
            use_lowercase: Include lowercase letters
            use_digits: Include digits
            use_symbols: Include symbols
            
        Returns:
            Generated password string
        """
        if length < 8:
            raise ValueError("Password length must be at least 8 characters")
        
        charset = ""
        if use_lowercase:
            charset += string.ascii_lowercase
        if use_uppercase:
            charset += string.ascii_uppercase
        if use_digits:
            charset += string.digits
        if use_symbols:
            charset += "!@#$%^&*()_+-=[]{}|;:,.<>?"
        
        if not charset:
            raise ValueError("At least one character class must be selected")
        
        # Use secrets module for cryptographically secure random selection
        password = ''.join(secrets.choice(charset) for _ in range(length))
        return password


class VaultManager:
    """Manages the encrypted password vault"""
    
    def __init__(self, vault_path: Path = DEFAULT_VAULT_PATH):
        self.vault_path = vault_path
        self.vault_file = vault_path / VAULT_FILE
        self.metadata_file = vault_path / METADATA_FILE
        self.salt: Optional[bytes] = None
        self.metadata: Optional[VaultMetadata] = None
        self.entries: Dict[str, PasswordEntry] = {}
    
    def init_vault(self, master_password: str):
        """
        Initialize a new vault
        
        Args:
            master_password: Master password to protect vault
        """
        if self.vault_file.exists():
            raise FileExistsError("Vault already exists. Use a different path or delete existing vault.")
        
        # Create vault directory
        self.vault_path.mkdir(parents=True, exist_ok=True)
        
        # Generate salt
        self.salt = CryptoManager.generate_salt()
        
        # Create metadata
        self.metadata = VaultMetadata()
        
        # Save empty vault
        self.entries = {}
        self._save_vault(master_password)
        
        print(f"✓ Vault initialized at {self.vault_path}")
        print("⚠ IMPORTANT: Back up your vault files and remember your master password!")
        print("  If you lose your master password, your data CANNOT be recovered.")
    
    def load_vault(self, master_password: str):
        """
        Load and decrypt vault
        
        Args:
            master_password: Master password
        """
        if not self.vault_file.exists():
            raise FileNotFoundError(f"Vault not found at {self.vault_path}")
        
        # Load metadata and salt
        self._load_metadata()
        
        # Derive key from master password
        key = CryptoManager.derive_key(
            master_password, 
            self.salt, 
            self.metadata.kdf_params
        )
        
        # Load and decrypt vault
        with open(self.vault_file, 'rb') as f:
            encrypted_data = f.read()
        
        try:
            decrypted_data = CryptoManager.decrypt_vault(encrypted_data, key)
            vault_json = json.loads(decrypted_data.decode('utf-8'))
            
            # Parse entries
            self.entries = {}
            for name, entry_dict in vault_json.items():
                self.entries[name] = PasswordEntry(**entry_dict)
            
            # Zeroize key
            key_array = bytearray(key)
            CryptoManager.zeroize(key_array)
            
        except Exception as e:
            raise ValueError(f"Failed to decrypt vault: {e}")
    
    def _save_vault(self, master_password: str):
        """Save and encrypt vault"""
        # Update metadata
        self.metadata.modified_at = datetime.now().isoformat()
        
        # Serialize entries
        vault_dict = {name: asdict(entry) for name, entry in self.entries.items()}
        vault_json = json.dumps(vault_dict, indent=2)
        
        # Derive key
        key = CryptoManager.derive_key(
            master_password,
            self.salt,
            self.metadata.kdf_params
        )
        
        # Encrypt
        encrypted_data = CryptoManager.encrypt_vault(
            vault_json.encode('utf-8'),
            key
        )
        
        # Write encrypted vault
        with open(self.vault_file, 'wb') as f:
            f.write(encrypted_data)
        
        # Write metadata (includes salt)
        metadata_dict = asdict(self.metadata)
        metadata_dict['salt'] = base64.b64encode(self.salt).decode('utf-8')
        
        with open(self.metadata_file, 'w') as f:
            json.dump(metadata_dict, f, indent=2)
        
        # Zeroize key
        key_array = bytearray(key)
        CryptoManager.zeroize(key_array)
    
    def _load_metadata(self):
        """Load metadata and salt from disk"""
        with open(self.metadata_file, 'r') as f:
            metadata_dict = json.load(f)
        
        # Extract salt
        self.salt = base64.b64decode(metadata_dict.pop('salt'))
        
        # Create metadata object
        self.metadata = VaultMetadata(**metadata_dict)
    
    def add_entry(self, master_password: str, name: str, username: str, 
                  password: str, url: str = "", notes: str = ""):
        """Add new password entry"""
        if name in self.entries:
            raise ValueError(f"Entry '{name}' already exists")
        
        entry = PasswordEntry(
            name=name,
            username=username,
            password=password,
            url=url,
            notes=notes
        )
        
        self.entries[name] = entry
        self._save_vault(master_password)
        print(f"✓ Entry '{name}' added successfully")
    
    def get_entry(self, name: str) -> Optional[PasswordEntry]:
        """Retrieve password entry"""
        return self.entries.get(name)
    
    def delete_entry(self, master_password: str, name: str):
        """Delete password entry"""
        if name not in self.entries:
            raise ValueError(f"Entry '{name}' not found")
        
        del self.entries[name]
        self._save_vault(master_password)
        print(f"✓ Entry '{name}' deleted successfully")
    
    def list_entries(self) -> List[str]:
        """List all entry names"""
        return sorted(self.entries.keys())
    
    def change_master_password(self, old_password: str, new_password: str):
        """Change master password"""
        # Verify old password by attempting to load
        self.load_vault(old_password)
        
        # Generate new salt
        self.salt = CryptoManager.generate_salt()
        
        # Save with new password
        self._save_vault(new_password)
        print("✓ Master password changed successfully")


class CLI:
    """Command-line interface"""
    
    def __init__(self):
        self.vault_manager = None
    
    def run(self, args: List[str]):
        """Main CLI entry point"""
        if len(args) < 1:
            self.print_help()
            return
        
        command = args[0]
        
        try:
            if command == "init":
                self.cmd_init()
            elif command == "add":
                self.cmd_add()
            elif command == "get":
                if len(args) < 2:
                    print("Error: Entry name required")
                    return
                self.cmd_get(args[1])
            elif command == "delete":
                if len(args) < 2:
                    print("Error: Entry name required")
                    return
                self.cmd_delete(args[1])
            elif command == "list":
                self.cmd_list()
            elif command == "generate":
                self.cmd_generate()
            elif command == "change-master":
                self.cmd_change_master()
            else:
                print(f"Unknown command: {command}")
                self.print_help()
        except Exception as e:
            print(f"Error: {e}")
            sys.exit(1)
    
    def cmd_init(self):
        """Initialize new vault"""
        print("=== Initialize New Vault ===")
        master_password = self._get_master_password(confirm=True)
        
        self.vault_manager = VaultManager()
        self.vault_manager.init_vault(master_password)
    
    def cmd_add(self):
        """Add new password entry"""
        print("=== Add New Entry ===")
        master_password = self._get_master_password()
        
        self.vault_manager = VaultManager()
        self.vault_manager.load_vault(master_password)
        
        name = input("Entry name: ").strip()
        username = input("Username: ").strip()
        
        generate = input("Generate password? (y/n): ").lower() == 'y'
        if generate:
            length = int(input("Password length (default 16): ") or "16")
            password = PasswordGenerator.generate(length)
            print(f"Generated password: {password}")
        else:
            password = getpass.getpass("Password: ")
        
        url = input("URL (optional): ").strip()
        notes = input("Notes (optional): ").strip()
        
        self.vault_manager.add_entry(
            master_password, name, username, password, url, notes
        )
    
    def cmd_get(self, name: str):
        """Retrieve and display entry"""
        master_password = self._get_master_password()
        
        self.vault_manager = VaultManager()
        self.vault_manager.load_vault(master_password)
        
        entry = self.vault_manager.get_entry(name)
        if not entry:
            print(f"Entry '{name}' not found")
            return
        
        print(f"\n=== {entry.name} ===")
        print(f"Username: {entry.username}")
        print(f"Password: {entry.password}")
        if entry.url:
            print(f"URL: {entry.url}")
        if entry.notes:
            print(f"Notes: {entry.notes}")
        print(f"Created: {entry.created_at}")
        print(f"Modified: {entry.modified_at}")
    
    def cmd_delete(self, name: str):
        """Delete entry"""
        master_password = self._get_master_password()
        
        self.vault_manager = VaultManager()
        self.vault_manager.load_vault(master_password)
        
        confirm = input(f"Delete '{name}'? (yes/no): ")
        if confirm.lower() != 'yes':
            print("Cancelled")
            return
        
        self.vault_manager.delete_entry(master_password, name)
    
    def cmd_list(self):
        """List all entries"""
        master_password = self._get_master_password()
        
        self.vault_manager = VaultManager()
        self.vault_manager.load_vault(master_password)
        
        entries = self.vault_manager.list_entries()
        if not entries:
            print("No entries in vault")
            return
        
        print(f"\n=== Vault Entries ({len(entries)}) ===")
        for name in entries:
            entry = self.vault_manager.get_entry(name)
            print(f"  • {name} ({entry.username})")
    
    def cmd_generate(self):
        """Generate random password"""
        print("=== Password Generator ===")
        length = int(input("Length (default 16): ") or "16")
        use_symbols = input("Include symbols? (Y/n): ").lower() != 'n'
        
        password = PasswordGenerator.generate(
            length=length,
            use_symbols=use_symbols
        )
        print(f"\nGenerated password: {password}")
    
    def cmd_change_master(self):
        """Change master password"""
        print("=== Change Master Password ===")
        old_password = getpass.getpass("Current master password: ")
        new_password = self._get_master_password(confirm=True, prompt="New master password: ")
        
        self.vault_manager = VaultManager()
        self.vault_manager.change_master_password(old_password, new_password)
    
    def _get_master_password(self, confirm: bool = False, 
                            prompt: str = "Master password: ") -> str:
        """Securely prompt for master password"""
        password = getpass.getpass(prompt)
        
        if confirm:
            password2 = getpass.getpass("Confirm password: ")
            if password != password2:
                raise ValueError("Passwords do not match")
            
            if len(password) < 8:
                raise ValueError("Master password must be at least 8 characters")
        
        return password
    
    def print_help(self):
        """Print usage information"""
        print("""
Secure CLI Password Manager

Usage:
  python password_manager.py <command> [arguments]

Commands:
  init                Initialize a new vault
  add                 Add a new password entry
  get <name>          Retrieve a password entry
  delete <name>       Delete a password entry
  list                List all entries
  generate            Generate a random password
  change-master       Change master password

Examples:
  python password_manager.py init
  python password_manager.py add
  python password_manager.py get github
  python password_manager.py list
        """)


def main():
    cli = CLI()
    cli.run(sys.argv[1:])


if __name__ == "__main__":
    main()
