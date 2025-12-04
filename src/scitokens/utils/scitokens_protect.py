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
    def real_decorator(some_function):
        """TODO: Implement this function"""
        @wraps(some_function)
        def wrapper(*args, **kwargs):
            # Get the token from the Authorization header
            auth_header = request.headers.get('Authorization', '')
            if not auth_header.startswith('Bearer '):
                return {"error": "Invalid Authorization header"}, 401
        
            token_str = auth_header[7:]
        
            try:
                # Create validator and enforce requirements
                validator = scitokens.SciTokenValidator()
            
                # Check audience if specified
                if 'audience' in outer_kwargs:
                    validator.add_claim_verifier('aud', outer_kwargs['audience'])
            
                # Check scope if specified
                if 'scope' in outer_kwargs:
                    validator.add_claim_verifier('scope', outer_kwargs['scope'])
            
                # Check issuer if specified
                if 'issuer' in outer_kwargs:
                    validator.add_claim_verifier('iss', outer_kwargs['issuer'])
            
                # Validate the token
                token = validator.validate(token_str)
            
                # Check if the original function accepts a 'token' parameter
                sig = inspect.signature(some_function)
                if 'token' in sig.parameters:
                    kwargs['token'] = token
            
                return some_function(*args, **kwargs)
            
            except scitokens.utils.errors.SciTokensError as e:
                return {"error": str(e)}, 403
            except Exception as e:
                traceback.print_exc()
                return {"error": "Internal server error"}, 500
    
        return wrapper
    return real_decorator

@protect(aud="asdf")
def stuff(blah, stuff, **kwargs):
    print(blah)
    print(stuff)
    for key, value in kwargs.iteritems():
        print("%s = %s" % (key, value))
