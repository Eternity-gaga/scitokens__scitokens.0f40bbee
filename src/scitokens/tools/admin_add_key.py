import argparse
from scitokens.utils.keycache import KeyCache

def add_args():
    """
    Generate the ArgumentParser object for the CLI.
    """
    parser = argparse.ArgumentParser(description='Add a key to the key cache')
    parser.add_argument('--issuer', required=True, help='Issuer of the token')
    parser.add_argument('--key-id', required=True, help='Key ID of the token')
    parser.add_argument('--force', action='store_true', help='Force refresh of the key')
    return parser.parse_args()

def main():
    args = add_args()
    keycache = KeyCache()
    res = keycache.add_key(args.issuer, args.key_id, force_refresh=args.force)
    if res != None:
        print("Successfully added token with issuer = {} and key_id = {}!".format(args.issuer, args.key_id))
        print(res)
    else:
        print("Cannot add issuer = {} and key_id = {} !".format(args.issuer, args.key_id))

if __name__ == "__main__":
    main()
