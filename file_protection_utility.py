"""
File Protection Utility
-----------------------
Locks (encrypts) any file with a password and restores (decrypts) it later.

How it protects data:
  1. Your password is turned into a 256-bit key with PBKDF2-HMAC-SHA256
     (600,000 iterations + a random salt), which makes guessing very slow.
  2. The file is encrypted with Fernet (AES + HMAC authentication), so a wrong
     password OR any tampering with the locked file is detected on restore.
  3. The original file name is stored INSIDE the encrypted data, so it is
     hidden and restored automatically.

Locked file layout:  MAGIC (4 bytes) | salt (16 bytes) | Fernet token

Requires:  pip install cryptography

Usage:
    python file_protection_utility.py lock   secret.txt        # -> secret.txt.locked
    python file_protection_utility.py unlock secret.txt.locked # -> secret.txt
    python file_protection_utility.py                          # interactive menu
    python file_protection_utility.py lock notes.pdf --remove-original
"""

import argparse
import base64
import getpass
import os
import sys
from pathlib import Path

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    sys.exit("This tool needs the 'cryptography' package.\n"
             "Install it with:  pip install cryptography")

MAGIC = b"FPU1"          # identifies files made by this tool (also a format version)
SALT_SIZE = 16
ITERATIONS = 600_000
LOCKED_EXT = ".locked"


# --------------------------------------------------------------------------
# Core functions
# --------------------------------------------------------------------------
def derive_key(password: str, salt: bytes) -> bytes:
    """Turn a password + salt into a Fernet key."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def lock_file(src, password: str, dest=None, force: bool = False,
              remove_original: bool = False) -> Path:
    """Encrypt src into a .locked file and return its path."""
    src = Path(src)
    if not src.is_file():
        raise FileNotFoundError(f"File not found: {src}")
    dest = Path(dest) if dest else src.with_name(src.name + LOCKED_EXT)
    if dest.exists() and not force:
        raise FileExistsError(f"{dest} already exists (use --force to overwrite).")

    name = src.name.encode("utf-8")
    payload = len(name).to_bytes(2, "big") + name + src.read_bytes()

    salt = os.urandom(SALT_SIZE)
    token = Fernet(derive_key(password, salt)).encrypt(payload)
    dest.write_bytes(MAGIC + salt + token)

    if remove_original:
        src.unlink()
    return dest


def unlock_file(src, password: str, dest=None, force: bool = False,
                remove_locked: bool = False) -> Path:
    """Decrypt a .locked file and return the restored file's path."""
    src = Path(src)
    if not src.is_file():
        raise FileNotFoundError(f"File not found: {src}")

    blob = src.read_bytes()
    if len(blob) < len(MAGIC) + SALT_SIZE or not blob.startswith(MAGIC):
        raise ValueError("This is not a file locked by this utility.")
    salt = blob[len(MAGIC):len(MAGIC) + SALT_SIZE]
    token = blob[len(MAGIC) + SALT_SIZE:]

    try:
        payload = Fernet(derive_key(password, salt)).decrypt(token)
    except InvalidToken:
        raise PermissionError("Wrong password, or the file was damaged / modified.") from None

    name_len = int.from_bytes(payload[:2], "big")
    original_name = os.path.basename(payload[2:2 + name_len].decode("utf-8")) or "restored_file"
    content = payload[2 + name_len:]

    dest = Path(dest) if dest else src.with_name(original_name)
    if dest.exists() and not force:
        raise FileExistsError(f"{dest} already exists (use --force or -o to choose another name).")
    dest.write_bytes(content)

    if remove_locked:
        src.unlink()
    return dest


# --------------------------------------------------------------------------
# Command-line interface
# --------------------------------------------------------------------------
def ask_password(confirm: bool) -> str:
    password = getpass.getpass("Password: ")
    if not password:
        sys.exit("Password cannot be empty.")
    if confirm:
        if len(password) < 8:
            print("Warning: short passwords are easier to crack. Use 12+ characters.")
        if getpass.getpass("Confirm password: ") != password:
            sys.exit("Passwords do not match.")
    return password


def run_action(action: str, path: str, output=None, force=False, remove=False) -> None:
    try:
        if action == "lock":
            password = ask_password(confirm=True)
            result = lock_file(path, password, output, force, remove)
            print(f"\n[OK] Locked   -> {result}")
            print("     Keep the password safe: without it the file cannot be recovered.")
        else:
            password = ask_password(confirm=False)
            result = unlock_file(path, password, output, force, remove)
            print(f"\n[OK] Restored -> {result}")
    except (FileNotFoundError, FileExistsError, ValueError, PermissionError) as err:
        sys.exit(f"\n[ERROR] {err}")


def interactive_menu() -> None:
    print("=== File Protection Utility ===")
    print("1) Lock (encrypt) a file")
    print("2) Unlock (restore) a file")
    print("3) Exit")
    choice = input("Choose an option: ").strip()
    if choice == "1":
        run_action("lock", input("File to lock: ").strip().strip('"'))
    elif choice == "2":
        run_action("unlock", input("File to unlock: ").strip().strip('"'))
    else:
        print("Goodbye!")


def main() -> None:
    parser = argparse.ArgumentParser(description="Lock and restore files with a password.")
    sub = parser.add_subparsers(dest="command")

    p_lock = sub.add_parser("lock", help="encrypt a file")
    p_lock.add_argument("file")
    p_lock.add_argument("-o", "--output", help="name of the locked file")
    p_lock.add_argument("--force", action="store_true", help="overwrite existing output")
    p_lock.add_argument("--remove-original", action="store_true",
                        help="delete the original file after locking")

    p_unlock = sub.add_parser("unlock", help="restore a locked file")
    p_unlock.add_argument("file")
    p_unlock.add_argument("-o", "--output", help="name of the restored file")
    p_unlock.add_argument("--force", action="store_true", help="overwrite existing output")
    p_unlock.add_argument("--remove-locked", action="store_true",
                          help="delete the .locked file after restoring")

    args = parser.parse_args()
    if args.command == "lock":
        run_action("lock", args.file, args.output, args.force, args.remove_original)
    elif args.command == "unlock":
        run_action("unlock", args.file, args.output, args.force, args.remove_locked)
    else:
        interactive_menu()


if __name__ == "__main__":
    main()
