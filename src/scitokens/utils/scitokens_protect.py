# This protect decorator is designed to be used with a flask application.  It can be used like:
# @scitokens_protect.protect(audience="https://demo.scitokens.org", scope="read:/secret", issuer="https://demo.scitokens.org”)
# The possible arguments are:
# audience str or list: Audience expected in the client token
# scope str: Scope required to access the function
# issuer str: The issuer to require of the client token
#
# The protected function can optionally take an argument “token”, which is the parsed SciToken object.


import scitokens
from functools import wraps
from flask import request
import traceback
import inspect

def protect(**outer_kwargs):
    """TODO: Implement this function"""
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            # Get the authorization header
            auth_header = request.headers.get("Authorization", None)
            if not auth_header:
                return {"error": "No authorization header provided"}, 401
            
            # Extract the token from the header
            if not auth_header.startswith("Bearer "):
                return {"error": "Invalid authorization header"}, 401
            token_str = auth_header[7:]
            
            try:
                # Create validator and configure it
                validator = scitokens.SciTokenValidator()
                
                if "audience" in outer_kwargs:
                    validator.add_audience(outer_kwargs["audience"])
                if "issuer" in outer_kwargs:
                    validator.add_issuer(outer_kwargs["issuer"])
                if "scope" in outer_kwargs:
                    validator.add_required_scope(outer_kwargs["scope"])
                
                # Validate the token
                token = validator.validate(token_str)
                
                # Check if the wrapped function accepts a token parameter
                sig = inspect.signature(f)
                if "token" in sig.parameters:
                    kwargs["token"] = token
                
                return f(*args, **kwargs)
            
            except scitokens.utils.errors.SciTokensException as e:
                return {"error": str(e)}, 401
            except Exception as e:
                traceback.print_exc()
                return {"error": "Internal server error"}, 500
        
        return wrapped
    return decorator

@protect(aud="asdf")
def stuff(blah, stuff, **kwargs):
    """TODO: Implement this function"""
    return f"Received blah: {blah}, stuff: {stuff}, token present: {'token' in kwargs}"
