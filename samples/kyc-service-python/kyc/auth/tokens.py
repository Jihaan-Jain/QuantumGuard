import jwt

ALGORITHM = "RS256"


def issue(claims: dict, private_key) -> str:
    return jwt.encode(claims, private_key, algorithm=ALGORITHM)


def verify(token: str, public_key) -> dict:
    return jwt.decode(token, public_key, algorithms=["RS256", "ES256"])


def issue_internal(claims: dict, secret: str) -> str:
    return jwt.encode(claims, secret)
