from scitokens.utils.keycache import KeyCache

def main():
    """Initialize a KeyCache instance and demonstrate basic operations"""
    try:
        # Create a new KeyCache instance
        key_cache = KeyCache()
        print("KeyCache initialized successfully")
        
        # Example of adding a key (using a mock URL and key)
        issuer = "https://example.com/issuer"
        key_id = "key1"
        public_key = "-----BEGIN PUBLIC KEY-----\nMIIBI...\n-----END PUBLIC KEY-----"
        
        key_cache.add_key(issuer, key_id, public_key)
        print(f"Added key {key_id} for issuer {issuer}")
        
        # Example of retrieving a key
        retrieved_key = key_cache.get_key(issuer, key_id)
        if retrieved_key:
            print(f"Successfully retrieved key {key_id}")
        else:
            print(f"Key {key_id} not found")
            
    except Exception as e:
        print(f"Error occurred: {str(e)}")

if __name__ == "__main__":
    main()
