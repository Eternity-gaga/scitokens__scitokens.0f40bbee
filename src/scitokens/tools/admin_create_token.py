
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
    parser = argparse.ArgumentParser(description='Create a new SciToken')
    parser.add_argument('--demo', action='store_true', help='The payload that needs encrypting')
    parser.add_argument('claims', metavar='C', type=str, nargs='+',
                        help='Claims in the format key=value')
    parser.add_argument('--keyfile',
                        help='Location of the private key file')
    parser.add_argument('--key_id', help='The string key identifier')
    parser.add_argument('--issuer', help="Issuer for the token")
    parser.add_argument('--lifetime', help="Lifetime of the token, in seconds from now. Default: 1200 seconds (20 minutes)",
                        type=int, default=1200)

    args = parser.parse_args()
    return args


def main():
    """
    Given a set of command line parameters, generate a corresponding SciToken.
    """
    args = add_args()
    
    if args.demo:
        # Use demo mode
        token = scitokens.utils.demo.generate_demo_token()
        print(token.serialize())
        return
    
    # Parse claims from command line
    claims = {}
    for claim in args.claims:
        if '=' not in claim:
            continue
        key, value = claim.split('=', 1)
        claims[key] = value
    
    # Load private key
    with open(args.keyfile, 'rb') as key_file:
        private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=None,
            backend=default_backend()
        )
    
    # Create token
    token = scitokens.SciToken(key=private_key, key_id=args.key_id)
    
    # Add claims
    for key, value in claims.items():
        token[key] = value
    
    # Set issuer if provided
    if args.issuer:
        token['iss'] = args.issuer
    
    # Set expiration
    token.update_expires(args.lifetime)
    
    # Serialize and print token
    print(token.serialize())


if __name__ == "__main__":
    main()
