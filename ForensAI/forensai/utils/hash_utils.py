import hashlib, time, random, string

def generate_hashes(items: list) -> dict:
    """
    Generate real SHA-256 and MD5 from evidence items + unique salt.
    Returns dict with sha256, md5, timestamp, case_id.
    """
    salt = str(time.time()) + ''.join(
        random.choices(string.ascii_letters, k=8)
    )
    payload = ",".join(items) + "|salt:" + salt
    encoded = payload.encode("utf-8")
    sha256  = hashlib.sha256(encoded).hexdigest()
    md5     = hashlib.md5(encoded).hexdigest()
    return {
        "sha256":    sha256,
        "md5":       md5,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "case_id":   "CASE-" + ''.join(
            random.choices(string.ascii_uppercase + string.digits, k=8)
        ),
        "items":     items,
    }
