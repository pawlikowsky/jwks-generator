import argparse
import json
import os
import secrets
import sys

from .keygen import generate_key, RSA_ALGORITHMS, EC_ALGORITHMS, VALID_RSA_KEY_SIZES
from .jwk import build_jwk_set


def main():
    parser = argparse.ArgumentParser(
        prog="jwks-gen",
        description="Generate JWK/JWKS key pairs (RSA, EC)",
    )
    parser.add_argument(
        "-t",
        "--key-type",
        required=True,
        choices=["rsa", "ec"],
        help="Key type: rsa or ec",
    )
    parser.add_argument(
        "-a",
        "--alg",
        required=True,
        help="Algorithm (e.g., RS256, ES384)",
    )
    parser.add_argument(
        "-s",
        "--key-size",
        type=int,
        default=2048,
        help="Key size for RSA (2048, 3072, 4096). Ignored for EC.",
    )
    parser.add_argument(
        "-u",
        "--use",
        required=True,
        choices=["sig", "enc"],
        help="Key use: sig (signature) or enc (encryption)",
    )
    parser.add_argument(
        "-k",
        "--kid",
        default=None,
        help="Key ID (auto-generated if not provided)",
    )
    parser.add_argument(
        "-o",
        "--output",
        required=True,
        help="Output file path",
    )
    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Overwrite existing file",
    )

    args = parser.parse_args()
    alg_upper = args.alg.upper()

    if args.key_type == "rsa" and alg_upper not in RSA_ALGORITHMS:
        print(
            f"Error: Algorithm '{args.alg}' is not an RSA algorithm. "
            f"Valid RSA algorithms: {', '.join(sorted(RSA_ALGORITHMS))}",
            file=sys.stderr,
        )
        sys.exit(1)
    if args.key_type == "ec" and alg_upper not in EC_ALGORITHMS:
        print(
            f"Error: Algorithm '{args.alg}' is not an EC algorithm. "
            f"Valid EC algorithms: {', '.join(sorted(EC_ALGORITHMS))}",
            file=sys.stderr,
        )
        sys.exit(1)

    if args.key_type == "rsa" and args.key_size not in VALID_RSA_KEY_SIZES:
        print(
            f"Error: Invalid RSA key size '{args.key_size}'. "
            f"Valid sizes: {', '.join(str(s) for s in sorted(VALID_RSA_KEY_SIZES))}",
            file=sys.stderr,
        )
        sys.exit(1)

    if not args.force and os.path.exists(args.output):
        print(
            f"Warning: File '{args.output}' already exists. Use --force to overwrite.",
            file=sys.stderr,
        )
        sys.exit(1)

    kid = args.kid if args.kid else secrets.token_hex(8)
    if args.kid is None:
        print(f"Generated random kid: {kid}")

    try:
        private_key = generate_key(args.key_type, alg_upper, args.key_size)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    result = build_jwk_set(private_key, alg_upper, args.use, kid)

    with open(args.output, "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")

    print(f"JWK key set written to '{args.output}'")


if __name__ == "__main__":
    main()
