
"""
Create the oauth2 certs file from a given private or public key.  The resulting format
should be something like:

{
    "keys": [
        {
            "alg": "RS256",
            "e": "AQAB",
            "kid": "ca78d4d8011b0442025c05885efba3f83764b436961d5cf09cec408ac6c675f2",
            "kty": "RSA",
            "n": "07llFSVsW8cXjy0kG2jHYm084QaSEZcrtw02fHbo30gxgdp6h-maIwNkj_xB-N29kUAe0McoJaL_P4P29rZfh_gh06f9fu60g_GPfVXBuKI61k1FfseaHLtwk2l20WOYHnx92v69UeylJEyNVVYNEhPUHEZdWWqzOjMUIC7XBnQ_GRiGu_9y7JFY-sIS28Iv36r7HKxv1k_i_B5LpOcZ0wUVxmk2WsflgSLg94iUAs8EU2ugI0ea8HG8hP6lPvcWdz4xIQlPYaovrLV_PgTOxVouye979BGIiWgkC7v0hYn5TV7xoIu_3ytm-MKFfas3MZ0cnGBWjlBqVNf-wNguSQ==",
            "use": "sig"
        }
    ]
}

"""

import sys
import cryptography.utils
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa, ec
import base64
import binascii
import json
import argparse
from scitokens.utils import string_from_long, bytes_from_long




def add_args():
    """
    Generate the ArgumentParser object for the CLI.
    """
    parser = argparse.ArgumentParser(description='Format a given public key (or create one from a private key) in the format needed for OAuth2 issuer')
    
    # Mutual exclude.  Either give the private keyfile, or public, but not both, and at least 1
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--private-keyfile',
                        help='Location of the unencrypted private key file')
    group.add_argument('--public-keyfile',
                        help='Location of a public key file')
    group.add_argument('--create-keys',
                        help='Create the private and public keys',
                        action='store_true')
    
    parser.add_argument('--jwks-public', help='Print the JWK formatted public key', action='store_true')
    parser.add_argument('--jwks-private', help='Print the JWK formatted private key', action='store_true')
    parser.add_argument('--pem-private', help='Print the PEM formatted private key', action='store_true')
    parser.add_argument('--pem-public', help='Print the PEM formatted public key', action='store_true')
    parser.add_argument('--ec', help='Use eliptical curve cryptograph', action='store_true')

    args = parser.parse_args()
    return args


def main():
    """
    Given a set of command line parameters, generate a corresponding oauth2 certs file.
    """
    args = add_args()
    
    private_key = None
    public_key = None
    
    if args.create_keys:
        if args.ec:
            private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        else:
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=default_backend()
            )
        public_key = private_key.public_key()
    elif args.private_keyfile:
        with open(args.private_keyfile, "rb") as key_file:
            private_key = serialization.load_pem_private_key(
                key_file.read(),
                password=None,
                backend=default_backend()
            )
        public_key = private_key.public_key()
    elif args.public_keyfile:
        with open(args.public_keyfile, "rb") as key_file:
            public_key = serialization.load_pem_public_key(
                key_file.read(),
                backend=default_backend()
            )
    
    # Handle PEM output requests
    if args.pem_private and private_key:
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        print(pem.decode('utf-8'))
    
    if args.pem_public and public_key:
        pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        print(pem.decode('utf-8'))
    
    # Handle JWK output requests
    if (args.jwks_public or args.jwks_private) and public_key:
        if isinstance(public_key, rsa.RSAPublicKey):
            numbers = public_key.public_numbers()
            jwk = {
                "kty": "RSA",
                "alg": "RS256",
                "n": base64.urlsafe_b64encode(
                    bytes_from_long(numbers.n)
                ).decode('utf-8').rstrip("="),
                "e": base64.urlsafe_b64encode(
                    bytes_from_long(numbers.e)
                ).decode('utf-8').rstrip("="),
                "use": "sig"
            }
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            numbers = public_key.public_numbers()
            jwk = {
                "kty": "EC",
                "alg": "ES256",
                "crv": "P-256",
                "x": base64.urlsafe_b64encode(
                    bytes_from_long(numbers.x)
                ).decode('utf-8').rstrip("="),
                "y": base64.urlsafe_b64encode(
                    bytes_from_long(numbers.y)
                ).decode('utf-8').rstrip("="),
                "use": "sig"
            }
        
        # Add key ID (kid) based on public key fingerprint
        pub_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
        digest.update(pub_bytes)
        kid = digest.finalize().hex()
        jwk["kid"] = kid
        
        if args.jwks_public:
            print(json.dumps({"keys": [jwk]}, indent=2))
        
        if args.jwks_private and private_key:
            if isinstance(private_key, rsa.RSAPrivateKey):
                private_numbers = private_key.private_numbers()
                jwk.update({
                    "d": base64.urlsafe_b64encode(
                        bytes_from_long(private_numbers.d)
                    ).decode('utf-8').rstrip("="),
                    "p": base64.urlsafe_b64encode(
                        bytes_from_long(private_numbers.p)
                    ).decode('utf-8').rstrip("="),
                    "q": base64.urlsafe_b64encode(
                        bytes_from_long(private_numbers.q)
                    ).decode('utf-8').rstrip("="),
                    "dp": base64.urlsafe_b64encode(
                        bytes_from_long(private_numbers.dmp1)
                    ).decode('utf-8').rstrip("="),
                    "dq": base64.urlsafe_b64encode(
                        bytes_from_long(private_numbers.dmq1)
                    ).decode('utf-8').rstrip("="),
                    "qi": base64.urlsafe_b64encode(
                        bytes_from_long(private_numbers.iqmp)
                    ).decode('utf-8').rstrip("="),
                })
            elif isinstance(private_key, ec.EllipticCurvePrivateKey):
                private_numbers = private_key.private_numbers()
                jwk.update({
                    "d": base64.urlsafe_b64encode(
                        bytes_from_long(private_numbers.private_value)
                    ).decode('utf-8').rstrip("="),
                })
            print(json.dumps({"keys": [jwk]}, indent=2))


if __name__ == "__main__":
    main()
