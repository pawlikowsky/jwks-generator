import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec

from jwks_generator.keygen import generate_key

MESSAGE = b"test message for algorithmic verification"


RSA_SIG_PARAMS = {
    "RS256": {"pad": padding.PKCS1v15(), "hash": hashes.SHA256, "is_pss": False},
    "RS384": {"pad": padding.PKCS1v15(), "hash": hashes.SHA384, "is_pss": False},
    "RS512": {"pad": padding.PKCS1v15(), "hash": hashes.SHA512, "is_pss": False},
    "PS256": {"hash": hashes.SHA256, "is_pss": True},
    "PS384": {"hash": hashes.SHA384, "is_pss": True},
    "PS512": {"hash": hashes.SHA512, "is_pss": True},
}

EC_SIG_PARAMS = {
    "ES256": hashes.SHA256,
    "ES384": hashes.SHA384,
    "ES512": hashes.SHA512,
}


def _sign(priv, alg: str):
    if alg in RSA_SIG_PARAMS:
        cfg = RSA_SIG_PARAMS[alg]
        h = cfg["hash"]()
        if cfg["is_pss"]:
            pad = padding.PSS(mgf=padding.MGF1(h), salt_length=h.digest_size)
        else:
            pad = cfg["pad"]
        return priv.sign(MESSAGE, pad, h)
    elif alg in EC_SIG_PARAMS:
        h = EC_SIG_PARAMS[alg]()
        return priv.sign(MESSAGE, ec.ECDSA(h))
    else:
        raise ValueError(f"Unknown algorithm: {alg}")


def _verify(pub, signature: bytes, alg: str) -> bool:
    if alg in RSA_SIG_PARAMS:
        cfg = RSA_SIG_PARAMS[alg]
        h = cfg["hash"]()
        if cfg["is_pss"]:
            pad = padding.PSS(mgf=padding.MGF1(h), salt_length=h.digest_size)
        else:
            pad = cfg["pad"]
        try:
            pub.verify(signature, MESSAGE, pad, h)
            return True
        except Exception:
            return False
    elif alg in EC_SIG_PARAMS:
        h = EC_SIG_PARAMS[alg]()
        try:
            pub.verify(signature, MESSAGE, ec.ECDSA(h))
            return True
        except Exception:
            return False
    else:
        raise ValueError(f"Unknown algorithm: {alg}")


class TestRsaSignatureVerification:
    @pytest.mark.parametrize("alg", list(RSA_SIG_PARAMS))
    def test_sign_and_verify(self, alg):
        key = generate_key("rsa", alg, 2048)
        pub = key.public_key()
        sig = _sign(key, alg)
        assert _verify(pub, sig, alg) is True

    @pytest.mark.parametrize("alg", list(RSA_SIG_PARAMS))
    def test_tampered_message_fails(self, alg):
        key = generate_key("rsa", alg, 2048)
        pub = key.public_key()
        sig = _sign(key, alg)
        bad_sig = bytes(b ^ 0x01 for b in sig)
        assert _verify(pub, bad_sig, alg) is False


class TestEcSignatureVerification:
    @pytest.mark.parametrize("alg", list(EC_SIG_PARAMS))
    def test_sign_and_verify(self, alg):
        key = generate_key("ec", alg, 0)
        pub = key.public_key()
        sig = _sign(key, alg)
        assert _verify(pub, sig, alg) is True

    @pytest.mark.parametrize("alg", list(EC_SIG_PARAMS))
    def test_tampered_message_fails(self, alg):
        key = generate_key("ec", alg, 0)
        pub = key.public_key()
        sig = _sign(key, alg)
        bad_sig = bytes(b ^ 0x01 for b in sig)
        assert _verify(pub, bad_sig, alg) is False


class TestRsaEncryptionVerification:
    def test_encrypt_decrypt_rsa(self):
        key = generate_key("rsa", "RS256", 2048)
        pub = key.public_key()
        ciphertext = pub.encrypt(
            MESSAGE,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        plaintext = key.decrypt(
            ciphertext,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        assert plaintext == MESSAGE

    def test_encrypt_decrypt_4096(self):
        key = generate_key("rsa", "PS512", 4096)
        pub = key.public_key()
        ciphertext = pub.encrypt(
            MESSAGE,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA512()), algorithm=hashes.SHA512(), label=None),
        )
        plaintext = key.decrypt(
            ciphertext,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA512()), algorithm=hashes.SHA512(), label=None),
        )
        assert plaintext == MESSAGE
