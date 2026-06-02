import base64
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa, ec

from jwks_generator.jwk import (
    int_to_base64url,
    rsa_public_jwk,
    rsa_private_jwk,
    ec_public_jwk,
    ec_private_jwk,
    public_jwk,
    private_jwk,
    build_jwk_set,
)


def b64_to_int(s):
    s += "=" * (4 - len(s) % 4) if len(s) % 4 else ""
    return int.from_bytes(base64.urlsafe_b64decode(s), "big")


class TestIntToBase64Url:
    def test_basic_value(self):
        assert int_to_base64url(1) == "AQ"
        assert int_to_base64url(255) == "_w"
        assert int_to_base64url(256) == "AQA"

    def test_zero(self):
        assert int_to_base64url(0) == "AA"

    def test_no_padding(self):
        result = int_to_base64url(65537)
        assert "=" not in result

    def test_explicit_byte_length(self):
        result = int_to_base64url(1, byte_length=4)
        assert len(base64.urlsafe_b64decode(result + "==")) == 4
        assert b64_to_int(result) == 1

    def test_roundtrip(self):
        for n in [0, 1, 255, 65537, 2**256 - 1, 2**512]:
            encoded = int_to_base64url(n)
            assert b64_to_int(encoded) == n


class TestRsaJwk:
    @pytest.fixture(scope="class")
    def rsa_key(self):
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def test_public_jwk_fields(self, rsa_key):
        jwk = rsa_public_jwk(rsa_key, "RS256", "sig", "kid-1")
        assert jwk["kty"] == "RSA"
        assert jwk["alg"] == "RS256"
        assert jwk["use"] == "sig"
        assert jwk["kid"] == "kid-1"
        assert "n" in jwk
        assert "e" in jwk
        assert "d" not in jwk

    def test_private_jwk_fields(self, rsa_key):
        jwk = rsa_private_jwk(rsa_key, "RS256", "sig", "kid-1")
        assert jwk["kty"] == "RSA"
        for field in ["n", "e", "d", "p", "q", "dp", "dq", "qi"]:
            assert field in jwk

    def test_rsa_numbers_match(self, rsa_key):
        priv = rsa_private_jwk(rsa_key, "RS256", "sig", "k")
        n = b64_to_int(priv["n"])
        e = b64_to_int(priv["e"])
        p = b64_to_int(priv["p"])
        q = b64_to_int(priv["q"])
        d = b64_to_int(priv["d"])
        dp = b64_to_int(priv["dp"])
        dq = b64_to_int(priv["dq"])
        qi = b64_to_int(priv["qi"])

        assert p * q == n
        from math import lcm

        lam = lcm(p - 1, q - 1)
        assert (e * d) % lam == 1
        assert dp == d % (p - 1)
        assert dq == d % (q - 1)
        assert (q * qi) % p == 1

    def test_public_jwk_accepts_public_key(self):
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = priv.public_key()
        jwk = rsa_public_jwk(pub, "RS256", "sig", "k")
        assert jwk["kty"] == "RSA"
        assert "d" not in jwk

    def test_private_jwk_rejects_public_key(self):
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = priv.public_key()
        with pytest.raises(AttributeError):
            rsa_private_jwk(pub, "RS256", "sig", "k")


class TestEcJwk:
    @pytest.fixture(scope="class")
    def ec_key_p256(self):
        return ec.generate_private_key(ec.SECP256R1())

    @pytest.fixture(scope="class")
    def ec_key_p384(self):
        return ec.generate_private_key(ec.SECP384R1())

    @pytest.fixture(scope="class")
    def ec_key_p521(self):
        return ec.generate_private_key(ec.SECP521R1())

    def test_public_jwk_fields(self, ec_key_p256):
        jwk = ec_public_jwk(ec_key_p256, "ES256", "sig", "ec-1")
        assert jwk["kty"] == "EC"
        assert jwk["crv"] == "P-256"
        assert jwk["alg"] == "ES256"
        assert jwk["use"] == "sig"
        assert jwk["kid"] == "ec-1"
        assert "x" in jwk
        assert "y" in jwk
        assert "d" not in jwk

    def test_private_jwk_fields(self, ec_key_p256):
        jwk = ec_private_jwk(ec_key_p256, "ES256", "sig", "ec-1")
        assert jwk["kty"] == "EC"
        for field in ["crv", "x", "y", "d"]:
            assert field in jwk

    def test_curve_name_mapping_es384(self, ec_key_p384):
        jwk = ec_public_jwk(ec_key_p384, "ES384", "sig", "ec-2")
        assert jwk["crv"] == "P-384"

    def test_curve_name_mapping_es512(self, ec_key_p521):
        jwk = ec_public_jwk(ec_key_p521, "ES512", "sig", "ec-3")
        assert jwk["crv"] == "P-521"

    @pytest.mark.parametrize(
        "alg,curve,byte_len",
        [
            ("ES256", "P-256", 32),
            ("ES384", "P-384", 48),
            ("ES512", "P-521", 66),
        ],
    )
    def test_coordinate_byte_lengths(self, alg, curve, byte_len):
        curve_obj = {
            "P-256": ec.SECP256R1,
            "P-384": ec.SECP384R1,
            "P-521": ec.SECP521R1,
        }[curve]()
        key = ec.generate_private_key(curve_obj)
        jwk = ec_public_jwk(key, alg, "sig", "k")
        x_bytes = base64.urlsafe_b64decode(jwk["x"] + "==")
        y_bytes = base64.urlsafe_b64decode(jwk["y"] + "==")
        assert len(x_bytes) == byte_len
        assert len(y_bytes) == byte_len

    def test_public_jwk_accepts_public_key(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        pub = priv.public_key()
        jwk = ec_public_jwk(pub, "ES256", "sig", "k")
        assert jwk["kty"] == "EC"


class TestPublicPrivateJwkDispatchers:
    def test_public_jwk_rsa(self):
        key = rsa.generate_private_key(65537, 2048)
        jwk = public_jwk(key, "RS256", "sig", "k")
        assert jwk["kty"] == "RSA"

    def test_public_jwk_ec(self):
        key = ec.generate_private_key(ec.SECP256R1())
        jwk = public_jwk(key, "ES256", "sig", "k")
        assert jwk["kty"] == "EC"

    def test_public_jwk_unknown_type(self):
        with pytest.raises(TypeError, match="Unsupported key type"):
            public_jwk("not_a_key", "RS256", "sig", "k")

    def test_private_jwk_rsa(self):
        key = rsa.generate_private_key(65537, 2048)
        jwk = private_jwk(key, "RS256", "sig", "k")
        assert jwk["kty"] == "RSA"
        assert "d" in jwk

    def test_private_jwk_ec(self):
        key = ec.generate_private_key(ec.SECP256R1())
        jwk = private_jwk(key, "ES256", "sig", "k")
        assert jwk["kty"] == "EC"
        assert "d" in jwk

    def test_private_jwk_rejects_public_key(self):
        pub = rsa.generate_private_key(65537, 2048).public_key()
        with pytest.raises(TypeError, match="Unsupported key type"):
            private_jwk(pub, "RS256", "sig", "k")


class TestBuildJwkSet:
    def test_all_segments_present(self):
        key = rsa.generate_private_key(65537, 2048)
        result = build_jwk_set(key, "RS256", "sig", "my-kid")
        assert set(result.keys()) == {
            "keypair",
            "keypair_set",
            "public_key",
            "public_key_set",
        }

    def test_keypair_is_private(self):
        key = ec.generate_private_key(ec.SECP256R1())
        result = build_jwk_set(key, "ES256", "sig", "k")
        assert "d" in result["keypair"]

    def test_public_key_is_public(self):
        key = rsa.generate_private_key(65537, 2048)
        result = build_jwk_set(key, "RS256", "sig", "k")
        assert "d" not in result["public_key"]

    def test_sets_wrap_in_keys_array(self):
        key = rsa.generate_private_key(65537, 2048)
        result = build_jwk_set(key, "RS256", "sig", "k")
        assert result["keypair_set"] == {"keys": [result["keypair"]]}
        assert result["public_key_set"] == {"keys": [result["public_key"]]}

    def test_kid_propagated(self):
        key = rsa.generate_private_key(65537, 2048)
        result = build_jwk_set(key, "RS256", "sig", "custom-kid-42")
        for segment in result.values():
            if "keys" in segment:
                assert segment["keys"][0]["kid"] == "custom-kid-42"
            else:
                assert segment["kid"] == "custom-kid-42"
