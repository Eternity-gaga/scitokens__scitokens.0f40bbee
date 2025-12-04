
"""
Generate a SciToken from command-line inputs (and a local signing key).
"""

import argparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

import scitokens

import scitokens.utils.demo


def add_args():
    """
    Generate the ArgumentParser object for the CLI.
    """
    parser = argparse.ArgumentParser(description="Generate a SciToken from command-line inputs")
    parser.add_argument("--demo", action="store_true",
                       help="Use demo mode (generates token with test key)")
    parser.add_argument("--keyfile", type=str,
                       help="Path to private key file")
    parser.add_argument("--key_id", type=str, required=True,
                       help="Key identifier")
    parser.add_argument("--issuer", type=str, required=True,
                       help="Issuer name")
    parser.add_argument("--lifetime", type=int, default=3600,
                       help="Token lifetime in seconds (default: 3600)")
    parser.add_argument("--claims", action="append", required=True,
                       help="Token claims in key=value format (can be specified multiple times)")
    return parser.parse_args()


def main():
    """
    Given a set of command line parameters, generate a corresponding SciToken.
    """
    args = add_args()
    # If the demo option is called
    if args.demo:
        payload = {}
        for claim in args.claims:
            (key, value) = claim.split('=', 1)
            payload[key] = value
        print(scitokens.utils.demo.token(payload))

    else:
        with open(args.keyfile, "r") as file_pointer:
            private_key_contents = file_pointer.read()

        loaded_private_key = serialization.load_pem_private_key(
            private_key_contents.encode(),
            password=None, # Hey, it's a sample file committed to disk...
            backend=default_backend()
        )

        token = scitokens.SciToken(key=loaded_private_key, key_id=args.key_id)

        for claim in args.claims:
            (key, value) = claim.split('=', 1)
            token.update_claims({key: value})

        serialized_token = token.serialize(issuer=args.issuer, lifetime=args.lifetime)
        print(serialized_token.decode())


if __name__ == "__main__":
    main()
