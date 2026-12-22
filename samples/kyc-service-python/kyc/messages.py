"""User-facing and log messages. Mentions algorithms only as text."""

ROTATION_MSG = "Rotating RSA keys for partner channel"


def describe(alg: str) -> str:
    print("using RSA for", alg)
    return f"{alg} via ECDSA fallback"
