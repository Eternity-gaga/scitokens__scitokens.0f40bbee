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
        @wraps(some_function)
        def wrapper(*args, **kwargs):
            """TODO: Implement this function"""
            # Get the authorization header
            auth_header = request.headers.get("Authorization", None)
            if not auth_header:
                return {"error": "No authorization header provided"}, 401
    
            # Extract the token from the header
            try:
                token = auth_header.split()[1]
            except IndexError:
                return {"error": "Malformed authorization header"}, 401
    
            # Validate the token
            try:
                scitoken = scitokens.SciToken.deserialize(token)
        
                # Check issuer if specified
                if 'issuer' in outer_kwargs:
                    if scitoken['iss'] != outer_kwargs['issuer']:
                        return {"error": "Invalid token issuer"}, 403
        
                # Check audience if specified
                if 'audience' in outer_kwargs:
                    if isinstance(outer_kwargs['audience'], list):
                        if scitoken['aud'] not in outer_kwargs['audience']:
                            return {"error": "Invalid token audience"}, 403
                    elif scitoken['aud'] != outer_kwargs['audience']:
                        return {"error": "Invalid token audience"}, 403
        
                # Check scope if specified
                if 'scope' in outer_kwargs:
                    if outer_kwargs['scope'] not in scitoken['scope']:
                        return {"error": "Insufficient scope"}, 403
        
                # If the wrapped function accepts a token parameter, pass it
                if 'token' in inspect.signature(some_function).parameters:
                    kwargs['token'] = scitoken
            
            except Exception as e:
                traceback.print_exc()
                return {"error": "Invalid token: {}".format(str(e))}, 403
    
            # Call the original function
            return some_function(*args, **kwargs)
        return wrapper
    return real_decorator

@protect(aud="asdf")
def stuff(blah, stuff, **kwargs):
    print(blah)
    print(stuff)
    for key, value in kwargs.iteritems():
        print("%s = %s" % (key, value))
