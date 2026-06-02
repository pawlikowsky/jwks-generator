from cryptography.hazmat.primitives.asymmetric import rsa, ec

RSA_ALGORITHMS = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
EC_ALGORITHMS = {"ES256", "ES384", "ES512"}

VALID_RSA_KEY_SIZES = {2048, 3072, 4096}

EC_ALG_TO_CURVE = {
    "ES256": ec.SECP256R1,
    "ES384": ec.SECP384R1,
    "ES512": ec.SECP521R1,
}


def generate_rsa_key(key_size: int):
    if key_size not in VALID_RSA_KEY_SIZES:
        raise ValueError(
            f"Invalid RSA key size: {key_size}. "
            f"Valid sizes: {', '.join(str(s) for s in sorted(VALID_RSA_KEY_SIZES))}"
        )
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def generate_ec_key(alg: str):
    curve_class = EC_ALG_TO_CURVE.get(alg)
    if curve_class is None:
        raise ValueError(f"Invalid EC algorithm: {alg}")
    return ec.generate_private_key(curve_class())


def generate_key(key_type: str, alg: str, key_size: int):
    if key_type == "rsa":
        if alg not in RSA_ALGORITHMS:
            raise ValueError(
                f"Algorithm '{alg}' is not an RSA algorithm. "
                f"Valid RSA algorithms: {', '.join(sorted(RSA_ALGORITHMS))}"
            )
        return generate_rsa_key(key_size)
    elif key_type == "ec":
        if alg not in EC_ALGORITHMS:
            raise ValueError(
                f"Algorithm '{alg}' is not an EC algorithm. "
                f"Valid EC algorithms: {', '.join(sorted(EC_ALGORITHMS))}"
            )
        return generate_ec_key(alg)
    else:
        raise ValueError(f"Unknown key type: {key_type}")
