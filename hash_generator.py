"""
hash_generator.py
Calculates MD5 and SHA-256 hashes for a given file. Used to verify file
integrity for evidence handling (hash the file at collection time, and
again later, to prove it hasn't been tampered with).
"""

import hashlib
import os

CHUNK_SIZE = 65536  # read in 64KB chunks so large files don't blow up memory


def hash_file(file_path):
    """
    Returns a dict: {"md5": ..., "sha256": ..., "file": ..., "size_bytes": ...}
    Returns None if the file doesn't exist.
    """
    if not os.path.isfile(file_path):
        print(f"[!] File not found: {file_path}")
        return None

    md5 = hashlib.md5()
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            md5.update(chunk)
            sha256.update(chunk)

    return {
        "file": file_path,
        "size_bytes": os.path.getsize(file_path),
        "md5": md5.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def print_hash(result):
    print("File Hash")
    print("-" * 9)
    if not result:
        print("  (no file hashed)")
        return
    print(f"  File   : {result['file']}")
    print(f"  Size   : {result['size_bytes']} bytes")
    print(f"  MD5    : {result['md5']}")
    print(f"  SHA256 : {result['sha256']}")
    print()


if __name__ == "__main__":
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else __file__
    result = hash_file(target)
    print_hash(result)
