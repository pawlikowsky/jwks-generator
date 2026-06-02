import json
import sys
import pytest

from jwks_generator.cli import main


def run_cli(*args):
    old_argv = sys.argv
    old_stdout = sys.stdout
    old_stderr = sys.stderr
    try:
        sys.argv = ["jwks-gen"] + list(args)
        from io import StringIO

        out_captured = StringIO()
        err_captured = StringIO()
        sys.stdout = out_captured
        sys.stderr = err_captured
        try:
            main()
            exit_code = 0
        except SystemExit as e:
            exit_code = e.code
        return exit_code, out_captured.getvalue(), err_captured.getvalue()
    finally:
        sys.argv = old_argv
        sys.stdout = old_stdout
        sys.stderr = old_stderr


class TestCliHelp:
    def test_help_exits_zero(self):
        with pytest.raises(SystemExit) as exc:
            sys.argv = ["jwks-gen", "--help"]
            main()
        assert exc.value.code == 0


class TestCliSuccess:
    def test_generate_rsa_key(self, tmp_path):
        out = tmp_path / "rsa.json"
        exit_code, stdout, stderr = run_cli(
            "-t",
            "rsa",
            "-a",
            "RS256",
            "-s",
            "2048",
            "-u",
            "sig",
            "-k",
            "k1",
            "-o",
            str(out),
        )
        assert exit_code == 0
        assert out.exists()
        data = json.loads(out.read_text())
        assert set(data.keys()) == {
            "keypair",
            "keypair_set",
            "public_key",
            "public_key_set",
        }
        assert data["keypair"]["kty"] == "RSA"

    def test_generate_ec_key(self, tmp_path):
        out = tmp_path / "ec.json"
        exit_code, stdout, stderr = run_cli(
            "-t",
            "ec",
            "-a",
            "ES384",
            "-u",
            "sig",
            "-k",
            "ec1",
            "-o",
            str(out),
        )
        assert exit_code == 0
        data = json.loads(out.read_text())
        assert data["keypair"]["kty"] == "EC"
        assert data["keypair"]["crv"] == "P-384"

    def test_enc_use(self, tmp_path):
        out = tmp_path / "enc.json"
        exit_code, stdout, stderr = run_cli(
            "-t",
            "rsa",
            "-a",
            "RS256",
            "-s",
            "2048",
            "-u",
            "enc",
            "-k",
            "enc-key",
            "-o",
            str(out),
        )
        assert exit_code == 0
        data = json.loads(out.read_text())
        assert data["keypair"]["use"] == "enc"

    def test_ps_algorithm(self, tmp_path):
        out = tmp_path / "ps.json"
        exit_code, stdout, stderr = run_cli(
            "-t",
            "rsa",
            "-a",
            "PS512",
            "-s",
            "3072",
            "-u",
            "sig",
            "-k",
            "ps",
            "-o",
            str(out),
        )
        assert exit_code == 0
        data = json.loads(out.read_text())
        assert data["keypair"]["alg"] == "PS512"

    def test_auto_generated_kid(self, tmp_path):
        out = tmp_path / "auto.json"
        exit_code, stdout, stderr = run_cli(
            "-t",
            "ec",
            "-a",
            "ES256",
            "-u",
            "sig",
            "-o",
            str(out),
        )
        assert exit_code == 0
        assert "Generated random kid:" in stdout
        data = json.loads(out.read_text())
        kid = data["keypair"]["kid"]
        assert len(kid) == 16
        assert all(c in "0123456789abcdef" for c in kid)


class TestCliErrors:
    def test_file_exists_warning(self, tmp_path):
        out = tmp_path / "existing.json"
        out.write_text("{}")
        exit_code, stdout, stderr = run_cli(
            "-t",
            "rsa",
            "-a",
            "RS256",
            "-s",
            "2048",
            "-u",
            "sig",
            "-k",
            "k1",
            "-o",
            str(out),
        )
        assert exit_code == 1
        assert "already exists" in stderr
        assert out.read_text() == "{}"

    def test_force_overwrites(self, tmp_path):
        out = tmp_path / "existing.json"
        out.write_text("{}")
        exit_code, stdout, stderr = run_cli(
            "-t",
            "rsa",
            "-a",
            "RS256",
            "-s",
            "2048",
            "-u",
            "sig",
            "-k",
            "k1",
            "-o",
            str(out),
            "--force",
        )
        assert exit_code == 0
        data = json.loads(out.read_text())
        assert "keypair" in data

    def test_invalid_algorithm_for_key_type(self, tmp_path):
        exit_code, stdout, stderr = run_cli(
            "-t",
            "ec",
            "-a",
            "RS256",
            "-u",
            "sig",
            "-k",
            "k1",
            "-o",
            str(tmp_path / "nope.json"),
        )
        assert exit_code == 1
        assert "not an EC algorithm" in stderr

    def test_invalid_rsa_key_size(self, tmp_path):
        exit_code, stdout, stderr = run_cli(
            "-t",
            "rsa",
            "-a",
            "RS256",
            "-s",
            "1024",
            "-u",
            "sig",
            "-k",
            "k1",
            "-o",
            str(tmp_path / "nope.json"),
        )
        assert exit_code == 1
        assert "Invalid RSA key size" in stderr

    def test_rsa_key_size_not_validated_for_ec(self, tmp_path):
        out = tmp_path / "ec.json"
        exit_code, stdout, stderr = run_cli(
            "-t",
            "ec",
            "-a",
            "ES256",
            "-s",
            "1024",
            "-u",
            "sig",
            "-k",
            "k1",
            "-o",
            str(out),
        )
        assert exit_code == 0
        assert json.loads(out.read_text())["keypair"]["kty"] == "EC"
