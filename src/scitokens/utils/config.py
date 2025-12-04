"""
Module for configuration management

"""


# Config parser is renamed in python 3
import configparser
import logging
import logging.handlers

# Set the default cache lifetime fo 4 days
CONFIG_DEFAULTS = {
    'log_file': "",
    'log_level': "INFO",
    'cache_lifetime': "345600",
    'cache_location': "",
    'default_alg': "RS256"
}

configuration = configparser.ConfigParser(CONFIG_DEFAULTS) # pylint: disable=C0103

def set_config(config=None):
    """
    Set the configuration of SciTokens library

    :param config: config may be: A full path to a ini configuration file,
        a ConfigParser instance, or None, which will use all defaults.
    """
    global configuration
    
    if config is None:
        # Use defaults, which are already set in the configuration object
        return
    elif isinstance(config, str):
        # It's a file path, read the config file
        configuration.read(config)
    elif isinstance(config, configparser.ConfigParser):
        # It's a ConfigParser instance, use it directly
        configuration = config
    else:
        raise ValueError("config must be None, a file path string, or ConfigParser instance")


def get(key, default=None):
    """
    Get the configuration value for key

    :param str key: The key in the configuration to retreive
    :returns: The value in the configuration, or the default
    """
    del default
    global configuration # pylint: disable=C0103

    try:
        return configuration.get("scitokens", key)
    except (configparser.NoOptionError, configparser.NoSectionError) as noe:
        # Check the defaults
        if key in CONFIG_DEFAULTS:
            return CONFIG_DEFAULTS[key]
        else:
            raise noe


def get_int(key, default=None):
    """
    Get an integer from the configuration.

    :param str key: The key in the configuration to retreive
    :returns: The value in the configuration, or the default
    """
    return int(get(key, default))

