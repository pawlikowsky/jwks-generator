import base64
from cryptography.hazmat.primitives.asymmetric import rsa, ec

EC_CURVE_BYTE_LENGTHS = {
    "P-256": 32,
    "P-384": 48,
    "P-521": 66,
}

ALG_TO_CURVE = {
    "ES256": "P-256",
    "ES384": "P-384",
    "ES512": "P-521",
}


def int_to_base64url(n: int, byte_length: int | None = None) -> str:
    if byte_length is None:
        byte_length = max(1, (n.bit_length() + 7) // 8)
    b = n.to_bytes(byte_length, "big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def rsa_public_jwk(key, alg: str, use: str, kid: str) -> dict:
    if isinstance(key, rsa.RSAPrivateKey):
        pub_key = key.public_key()
    else:
        pub_key = key
    pub_nums = pub_key.public_numbers()
    return {
        "kty": "RSA",
        "n": int_to_base64url(pub_nums.n),
        "e": int_to_base64url(pub_nums.e),
        "alg": alg,
        "use": use,
        "kid": kid,
    }


def rsa_private_jwk(key, alg: str, use: str, kid: str) -> dict:
    priv_nums = key.private_numbers()
    pub_nums = priv_nums.public_numbers
    return {
        "kty": "RSA",
        "n": int_to_base64url(pub_nums.n),
        "e": int_to_base64url(pub_nums.e),
        "d": int_to_base64url(priv_nums.d),
        "p": int_to_base64url(priv_nums.p),
        "q": int_to_base64url(priv_nums.q),
        "dp": int_to_base64url(priv_nums.dmp1),
        "dq": int_to_base64url(priv_nums.dmq1),
        "qi": int_to_base64url(priv_nums.iqmp),
        "alg": alg,
        "use": use,
        "kid": kid,
    }


def ec_public_jwk(key, alg: str, use: str, kid: str) -> dict:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        pub_key = key.public_key()
    else:
        pub_key = key
    pub_nums = pub_key.public_numbers()
    curve_name = ALG_TO_CURVE[alg]
    byte_len = EC_CURVE_BYTE_LENGTHS[curve_name]
    return {
        "kty": "EC",
        "crv": curve_name,
        "x": int_to_base64url(pub_nums.x, byte_len),
        "y": int_to_base64url(pub_nums.y, byte_len),
        "alg": alg,
        "use": use,
        "kid": kid,
    }


def ec_private_jwk(key, alg: str, use: str, kid: str) -> dict:
    priv_nums = key.private_numbers()
    pub_nums = priv_nums.public_numbers
    curve_name = ALG_TO_CURVE[alg]
    byte_len = EC_CURVE_BYTE_LENGTHS[curve_name]
    return {
        "kty": "EC",
        "crv": curve_name,
        "x": int_to_base64url(pub_nums.x, byte_len),
        "y": int_to_base64url(pub_nums.y, byte_len),
        "d": int_to_base64url(priv_nums.private_value, byte_len),
        "alg": alg,
        "use": use,
        "kid": kid,
    }


def public_jwk(key, alg: str, use: str, kid: str) -> dict:
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return rsa_public_jwk(key, alg, use, kid)
    elif isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return ec_public_jwk(key, alg, use, kid)
    else:
        raise TypeError(f"Unsupported key type: {type(key)}")


def private_jwk(key, alg: str, use: str, kid: str) -> dict:
    if isinstance(key, rsa.RSAPrivateKey):
        return rsa_private_jwk(key, alg, use, kid)
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        return ec_private_jwk(key, alg, use, kid)
    else:
        raise TypeError(f"Unsupported key type: {type(key)}")


def build_jwk_set(key, alg: str, use: str, kid: str) -> dict:
    priv = private_jwk(key, alg, use, kid)
    pub = public_jwk(key, alg, use, kid)
    return {
        "keypair": priv,
        "keypair_set": {"keys": [priv]},
        "public_key": pub,
        "public_key_set": {"keys": [pub]},
    }
