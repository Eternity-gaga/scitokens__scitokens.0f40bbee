"""
Verify a SciToken from command-line inputs.
"""

import argparse
import scitokens
from scitokens.utils.errors import InvalidTokenFormat
from scitokens.utils.errors import MissingIssuerException
from scitokens.utils.errors import MissingKeyException
from scitokens.utils.errors import NonHTTPSIssuer
from scitokens.utils.errors import SciTokensException
from scitokens.utils.errors import UnableToCreateCache
from scitokens.utils.errors import UnsupportedKeyException


def add_args():
    """
    Generate the ArgumentParser object for the CLI.
    """
    parser = argparse.ArgumentParser(description='Verify a new SciToken')
    parser.add_argument('token', type=str, nargs=1, help='The serialized string of SciToken')
    parser.add_argument('-v', '--verbose', action='store_true')

    args = parser.parse_args()
    return args


def main():
    """
    Given a serialized SciToken, verify it and return an error message in case of failure.
    """
    args = add_args()
    token_str = args.token[0]
    
    try:
        # Create the validator object and verify the token
        validator = scitokens.SciToken()
        validator.deserialize(token_str)
        
        if args.verbose:
            print("Token successfully verified")
        return 0
    except InvalidTokenFormat as itf:
        print(f"Invalid token format: {itf}")
        return 1
    except MissingIssuerException as mie:
        print(f"Missing issuer in token: {mie}")
        return 1
    except MissingKeyException as mke:
        print(f"Missing key for verification: {mke}")
        return 1
    except NonHTTPSIssuer as nhi:
        print(f"Issuer must use HTTPS: {nhi}")
        return 1
    except UnsupportedKeyException as uke:
        print(f"Unsupported key type: {uke}")
        return 1
    except UnableToCreateCache as utcc:
        print(f"Unable to create cache: {utcc}")
        return 1
    except SciTokensException as ste:
        print(f"SciToken verification failed: {ste}")
        return 1
    except Exception as e:
        print(f"Unexpected error occurred: {e}")
        return 1


if __name__ == "__main__":
    main()
