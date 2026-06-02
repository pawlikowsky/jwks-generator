import pytest
from cryptography.hazmat.primitives.asymmetric import rsa, ec

from jwks_generator.keygen import (
    generate_rsa_key,
    generate_ec_key,
    generate_key,
    RSA_ALGORITHMS,
    EC_ALGORITHMS,
)


class TestGenerateRsaKey:
    @pytest.mark.parametrize("size", [2048, 3072, 4096])
    def test_valid_sizes(self, size):
        key = generate_rsa_key(size)
        assert isinstance(key, rsa.RSAPrivateKey)
        assert key.key_size == size

    @pytest.mark.parametrize("size", [512, 1024, 8192])
    def test_invalid_size_raises(self, size):
        with pytest.raises(ValueError, match="Invalid RSA key size"):
            generate_rsa_key(size)


class TestGenerateEcKey:
    @pytest.mark.parametrize("alg", ["ES256", "ES384", "ES512"])
    def test_valid_algorithms(self, alg):
        key = generate_ec_key(alg)
        assert isinstance(key, ec.EllipticCurvePrivateKey)

    def test_invalid_algorithm_raises(self):
        with pytest.raises(ValueError, match="Invalid EC algorithm"):
            generate_ec_key("RS256")

    def test_es256_produces_p256(self):
        key = generate_ec_key("ES256")
        assert key.key_size == 256

    def test_es384_produces_p384(self):
        key = generate_ec_key("ES384")
        assert key.key_size == 384

    def test_es512_produces_p521(self):
        key = generate_ec_key("ES512")
        assert key.key_size == 521


class TestGenerateKeyDispatcher:
    def test_rsa_dispatches_correctly(self):
        key = generate_key("rsa", "RS256", 2048)
        assert isinstance(key, rsa.RSAPrivateKey)

    def test_ec_dispatches_correctly(self):
        key = generate_key("ec", "ES256", 2048)
        assert isinstance(key, ec.EllipticCurvePrivateKey)

    def test_rsa_with_ec_alg_raises(self):
        with pytest.raises(ValueError, match="not an RSA algorithm"):
            generate_key("rsa", "ES256", 2048)

    def test_ec_with_rsa_alg_raises(self):
        with pytest.raises(ValueError, match="not an EC algorithm"):
            generate_key("ec", "RS256", 2048)

    def test_unknown_key_type_raises(self):
        with pytest.raises(ValueError, match="Unknown key type"):
            generate_key("hmac", "HS256", 256)

    def test_all_rsa_algorithms_work(self):
        for alg in sorted(RSA_ALGORITHMS):
            key = generate_key("rsa", alg, 2048)
            assert isinstance(key, rsa.RSAPrivateKey)

    def test_all_ec_algorithms_work(self):
        for alg in sorted(EC_ALGORITHMS):
            key = generate_key("ec", alg, 2048)
            assert isinstance(key, ec.EllipticCurvePrivateKey)
