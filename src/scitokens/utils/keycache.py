
"""
A module for effectively caching the public keys of various token issuer endpoints.
"""

import os
import sqlite3
import time
import re
import logging
from urllib.error import URLError

try:
    import urllib.request as request
except ImportError:
    import urllib2 as request

try:
    import urlparse
except ImportError:
    import urllib.parse as urlparse

import json

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
import cryptography.hazmat.backends as backends
import cryptography.hazmat.primitives.asymmetric.ec as ec
import cryptography.hazmat.primitives.asymmetric.rsa as rsa
from scitokens.utils.errors import SciTokensException, MissingKeyException, NonHTTPSIssuer, UnableToCreateCache, UnsupportedKeyException
from scitokens.utils import long_from_bytes
import scitokens.utils.config as config
from cryptography.hazmat.primitives import serialization
from urllib.error import URLError


CACHE_FILENAME = "scitokens_keycache.sqllite"
KEYCACHE_INSTANCE = None

class UnableToWriteKeyCache(SciTokensException):
    """
    For whatever reason, unable to write to the Key Cache
    """
    pass

class KeyCache(object):
    """
    Object that persistently caches signing keys associated with a token issuer endpoint.
    """

    def __init__(self):
        """Initialize the KeyCache instance"""
        self._cache_file = self._get_cache_file()
        self._conn = None
        try:
            if not os.path.exists(self._cache_file):
                self._initialize_cachedb(self._cache_file)
            self._conn = sqlite3.connect(self._cache_file)
        except Exception as e:
            raise UnableToCreateCache("Unable to create or open cache file: {}".format(str(e)))

    @staticmethod
    def getinstance():
        """
        Return the singleton instance of the KeyCache.
        """
        global KEYCACHE_INSTANCE
        if KEYCACHE_INSTANCE is None:
            KEYCACHE_INSTANCE = KeyCache()
        return KEYCACHE_INSTANCE

    def addkeyinfo(self, issuer, key_id, public_key, cache_timer=0, next_update=0):
        """
        Add a single, known public key to the cache.
        """
        try:
            curs = self._conn.cursor()
            self._addkeyinfo(curs, issuer, key_id, public_key, cache_timer, next_update)
            self._conn.commit()
        except Exception as e:
            self._conn.rollback()
            raise UnableToWriteKeyCache("Unable to write to key cache: {}".format(str(e)))

    @staticmethod
    def _addkeyinfo(curs, issuer, key_id, public_key, cache_timer=0, next_update=0):
        """
        Given an open database cursor to a key cache, insert a key.
        """
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            key_type = "EC"
            key_data = public_key.public_bytes(
                Encoding.PEM,
                PublicFormat.SubjectPublicKeyInfo
            ).decode('utf-8')
        elif isinstance(public_key, rsa.RSAPublicKey):
            key_type = "RSA"
            key_data = public_key.public_bytes(
                Encoding.PEM,
                PublicFormat.SubjectPublicKeyInfo
            ).decode('utf-8')
        else:
            raise UnsupportedKeyException("Unsupported key type")

        curs.execute(
            "INSERT OR REPLACE INTO keycache (issuer, key_id, key_type, key_data, cache_timer, next_update) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (issuer, key_id, key_type, key_data, cache_timer, next_update)
        )

    def _parse_key_data(self, issuer, kid, keydata):
        """
        Parse key data from JSON and return encoded public key.
        """
        try:
            key_info = json.loads(keydata)
            if 'kty' not in key_info:
                return None

            if key_info['kty'] == 'RSA':
                public_key = rsa.RSAPublicNumbers(
                    long_from_bytes(key_info['e']),
                    long_from_bytes(key_info['n'])
                ).public_key(backends.default_backend())
            elif key_info['kty'] == 'EC':
                curve = {
                    'P-256': ec.SECP256R1,
                    'P-384': ec.SECP384R1,
                    'P-521': ec.SECP521R1
                }.get(key_info['crv'])
                if not curve:
                    return None
                public_key = ec.EllipticCurvePublicNumbers(
                    long_from_bytes(key_info['x']),
                    long_from_bytes(key_info['y']),
                    curve()
                ).public_key(backends.default_backend())
            else:
                return None

            return public_key.public_bytes(
                Encoding.PEM,
                PublicFormat.SubjectPublicKeyInfo
            ).decode('utf-8')
        except Exception:
            return None

    def _delete_cache_entry(self, issuer, key_id):
        """
        Delete a cache entry.
        """
        try:
            curs = self._conn.cursor()
            curs.execute(
                "DELETE FROM keycache WHERE issuer = ? AND key_id = ?",
                (issuer, key_id)
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def _add_negative_cache_entry(self, issuer, key_id, cache_retry_interval):
        """
        Add a negative cache entry.
        """
        try:
            curs = self._conn.cursor()
            curs.execute(
                "INSERT OR REPLACE INTO keycache (issuer, key_id, key_type, key_data, cache_timer, next_update) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (issuer, key_id, "NEGATIVE", "", cache_retry_interval, int(time.time()) + cache_retry_interval)
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def _download_and_add_key(self, issuer, key_id, insecure, force_refresh, cache_retry_interval):
        """
        Download key data and add key to cache.
        """
        try:
            public_key, cache_timer = self._get_issuer_publickey(issuer, key_id, insecure)
            self.addkeyinfo(issuer, key_id, public_key, cache_timer, int(time.time()) + cache_timer)
            return public_key
        except MissingKeyException:
            self._add_negative_cache_entry(issuer, key_id, cache_retry_interval)
            return None
        except Exception:
            self._add_negative_cache_entry(issuer, key_id, cache_retry_interval)
            return None

    def getkeyinfo(self, issuer, key_id=None, insecure=False, force_refresh=False, cache_retry_interval=300):
        """
        Get the key information from cache or download it.
        """
        if not force_refresh:
            try:
                curs = self._conn.cursor()
                curs.execute(
                    "SELECT key_type, key_data, cache_timer, next_update FROM keycache "
                    "WHERE issuer = ? AND key_id = ?",
                    (issuer, key_id if key_id else "")
                )
                row = curs.fetchone()
                if row:
                    key_type, key_data, cache_timer, next_update = row
                    if key_type == "NEGATIVE":
                        if next_update > time.time():
                            return None
                        else:
                            self._delete_cache_entry(issuer, key_id)
                    else:
                        if not self._check_validity((key_type, key_data, cache_timer, next_update)):
                            return None
                        if key_type in ["EC", "RSA"]:
                            return load_pem_public_key(key_data.encode('utf-8'), backend=backends.default_backend())
            except Exception:
                pass

        return self._download_and_add_key(issuer, key_id, insecure, force_refresh, cache_retry_interval)

    @classmethod
    def _check_validity(cls, key_info):
        """
        Check if the key is still valid.
        """
        key_type, key_data, cache_timer, next_update = key_info
        if next_update < time.time():
            return False
        return True

    @staticmethod
    def _get_issuer_publickey(issuer, key_id=None, insecure=False):
        """
        Download public key from issuer.
        """
        if not insecure and not issuer.lower().startswith("https://"):
            raise NonHTTPSIssuer("Issuer must use HTTPS")

        try:
            parsed_url = urlparse.urlparse(issuer)
            if not parsed_url.path.endswith("/"):
                issuer = issuer + "/"
            jwks_url = urlparse.urljoin(issuer, ".well-known/openid-configuration")
            
            with request.urlopen(jwks_url) as response:
                config_data = json.loads(response.read().decode('utf-8'))
                jwks_uri = config_data.get('jwks_uri')
                if not jwks_uri:
                    raise MissingKeyException("No jwks_uri in openid-configuration")

            with request.urlopen(jwks_uri) as response:
                jwks_data = json.loads(response.read().decode('utf-8'))
                keys = jwks_data.get('keys', [])
                if not keys:
                    raise MissingKeyException("No keys in jwks_uri response")

                cache_timer = 3600  # Default cache time
                if 'Cache-Control' in response.headers:
                    cache_control = response.headers['Cache-Control']
                    max_age_match = re.search(r'max-age=(\d+)', cache_control)
                    if max_age_match:
                        cache_timer = int(max_age_match.group(1))

                if key_id:
                    for key in keys:
                        if key.get('kid') == key_id:
                            return KeyCache._parse_key_data(issuer, key_id, json.dumps(key)), cache_timer
                    raise MissingKeyException("Key ID not found in jwks_uri response")
                else:
                    if len(keys) > 0:
                        return KeyCache._parse_key_data(issuer, keys[0].get('kid', ''), json.dumps(keys[0])), cache_timer
                    raise MissingKeyException("No usable keys in jwks_uri response")
        except URLError as e:
            raise MissingKeyException("Unable to fetch key from issuer: {}".format(str(e)))

    def _get_cache_file(self):
        """
        Get the cache file location.
        """
        cache_dir = None
        # Check configuration first
        if config.get('cache_location'):
            cache_dir = config.get('cache_location')
        # Then XDG_CACHE_HOME
        elif os.environ.get('XDG_CACHE_HOME'):
            cache_dir = os.environ.get('XDG_CACHE_HOME')
        # Finally default to ~/.cache
        else:
            cache_dir = os.path.join(os.path.expanduser("~"), ".cache")

        if not os.path.exists(cache_dir):
            os.makedirs(cache_dir, mode=0o700)

        return os.path.join(cache_dir, CACHE_FILENAME)

    @staticmethod
    def _initialize_cachedb(sql_file):
        """
        Initialize the cache database.
        """
        conn = sqlite3.connect(sql_file)
        try:
            curs = conn.cursor()
            curs.execute(
                "CREATE TABLE keycache ("
                "issuer TEXT NOT NULL, "
                "key_id TEXT NOT NULL, "
                "key_type TEXT NOT NULL, "
                "key_data TEXT NOT NULL, "
                "cache_timer INTEGER NOT NULL, "
                "next_update INTEGER NOT NULL, "
                "PRIMARY KEY (issuer, key_id)"
                ")"
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def list_keys(self):
        """
        List all keys in the cache.
        """
        try:
            curs = self._conn.cursor()
            curs.execute("SELECT issuer, key_id, key_type FROM keycache")
            return curs.fetchall()
        except Exception:
            return []

    def remove_key(self, issuer, key_id):
        """
        Remove a specific key from the cache.
        """
        self._delete_cache_entry(issuer, key_id)

    def add_key(self, issuer, key_id, force_refresh=False):
        """
        Add or update a key in the cache.
        """
        return self.getkeyinfo(issuer, key_id, force_refresh=force_refresh)

    def update_all_keys(self, force_refresh=False):
        """
        Update all keys in the cache.
        """
        keys = self.list_keys()
        for issuer, key_id, _ in keys:
            self.add_key(issuer, key_id, force_refresh)
