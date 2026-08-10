import re
import math
from typing import Dict, Any

HASH_PATTERNS = [
    (r"^[a-fA-F0-9]{32}$", "MD5 / NTLM"),
    (r"^[a-fA-F0-9]{40}$", "SHA-1 / MySQL4.1"),
    (r"^[a-fA-F0-9]{56}$", "SHA-224"),
    (r"^[a-fA-F0-9]{64}$", "SHA-256"),
    (r"^[a-fA-F0-9]{96}$", "SHA-384"),
    (r"^[a-fA-F0-9]{128}$", "SHA-512"),
    (r"^\$2[ayb]\$.{56}$", "Bcrypt"),
    (r"^\$6\$.{16,100}$", "SHA-512 Crypt (Linux /etc/shadow)")
]

def identify_hash(input_text: str) -> Dict[str, Any]:
    text = input_text.strip()
    possible_types = []
    for pattern, hash_name in HASH_PATTERNS:
        if re.match(pattern, text):
            possible_types.append(hash_name)

    if not possible_types:
        possible_types.append("Unknown / Custom String")

    return {
        "input": text,
        "length": len(text),
        "identified_types": possible_types
    }

def calculate_entropy(password: str) -> Dict[str, Any]:
    if not password:
        return {"entropy": 0, "rating": "Empty"}

    pool_size = 0
    if re.search(r"[a-z]", password): pool_size += 26
    if re.search(r"[A-Z]", password): pool_size += 26
    if re.search(r"[0-9]", password): pool_size += 10
    if re.search(r"[^a-zA-Z0-9]", password): pool_size += 32

    if pool_size == 0:
        pool_size = 26

    entropy = len(password) * math.log2(pool_size)

    if entropy < 30:
        rating = "VERY WEAK 🚨"
    elif entropy < 50:
        rating = "WEAK ⚠️"
    elif entropy < 75:
        rating = "GOOD ✅"
    else:
        rating = "STRONG 🔥"

    return {
        "password_length": len(password),
        "character_pool_size": pool_size,
        "entropy_bits": round(entropy, 2),
        "strength_rating": rating
    }
