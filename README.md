# JWKS Generator

CLI tool for generating JWK (JSON Web Key) and JWKS (JSON Web Key Set) key pairs.
Supports RSA and EC asymmetric algorithms.

## Installation

```bash
pip install -e .
```

Requires Python 3.10+. Only external dependency is `cryptography`.

For development (with tests):

```bash
pip install -e ".[dev]"
```

## Usage

```bash
jwks-gen -t <rsa|ec> -a <ALG> [-s KEY_SIZE] -u <sig|enc> -k <KID> -o <OUTPUT> [-f]
```

Or via the module:

```bash
python -m jwks_generator -t rsa -a RS256 ...
```

### Arguments

| Flag | Long | Required | Description |
|------|------|----------|-------------|
| `-t` | `--key-type` | Yes | `rsa` or `ec` |
| `-a` | `--alg` | Yes | Algorithm (e.g. RS256, ES384) |
| `-s` | `--key-size` | No | RSA key size: 2048, 3072, 4096 (default: 2048). Ignored for EC. |
| `-u` | `--use` | Yes | Key use: `sig` (signature) or `enc` (encryption) |
| `-k` | `--kid` | Yes | Key ID |
| `-o` | `--output` | Yes | Output file path |
| `-f` | `--force` | No | Overwrite existing file |

### Supported Algorithms

**RSA**: RS256, RS384, RS512, PS256, PS384, PS512

**EC** (curve auto-selected from algorithm):

| Algorithm | Curve |
|-----------|-------|
| ES256 | P-256 |
| ES384 | P-384 |
| ES512 | P-521 |

## Examples

```bash
# RSA 2048-bit key for signing
jwks-gen -t rsa -a RS256 -s 2048 -u sig -k my-rsa-key -o keys.json

# EC P-384 key for signing
jwks-gen -t ec -a ES384 -u sig -k my-ec-key -o ec-keys.json

# RSA 4096-bit key for encryption, overwrite existing file
jwks-gen -t rsa -a RS256 -s 4096 -u enc -k encryption-key -o enc.json --force
```

## Output Format

A single JSON file with four segments:

```json
{
  "keypair": {
    "kty": "RSA",
    "n": "...",
    "e": "...",
    "d": "...",
    "p": "...",
    "q": "...",
    "dp": "...",
    "dq": "...",
    "qi": "...",
    "alg": "RS256",
    "use": "sig",
    "kid": "my-key"
  },
  "keypair_set": {
    "keys": [ { "kty": "RSA", ... } ]
  },
  "public_key": {
    "kty": "RSA",
    "n": "...",
    "e": "...",
    "alg": "RS256",
    "use": "sig",
    "kid": "my-key"
  },
  "public_key_set": {
    "keys": [ { "kty": "RSA", ... } ]
  }
}
```
## Running Tests

```bash
pip install -e ".[dev]"
pytest
```
