
"""
Useful tools for manipulating pieces of the URL according to the various RFCs.

Original implementation is from the following repo:

   https://github.com/rbaier/python-urltools

and used here with the MIT License, as posted here:

   https://github.com/rbaier/python-urltools/blob/master/LICENSE

Copyright is Roderick Baier, 2014.
The implementations are from git SHA-1 76bf599aeb4cb463df8e38367aa40a7d8ec7d9a1
"""

import posixpath


_HEXTOCHR = dict(('%02x' % i, chr(i)) for i in range(256))


def unquote(text, exceptions=''):
    """Unquote a text but ignore the exceptions.
    >>> unquote('foo%23bar')
    'foo#bar'
    >>> unquote('foo%23bar', ['#'])
    'foo%23bar'

    Unmodified function from python-urltools
    """
    result = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '%' and i + 2 < n:
            hex_code = text[i+1:i+3].lower()
            if hex_code in _HEXTOCHR:
                decoded_char = _HEXTOCHR[hex_code]
                if decoded_char not in exceptions:
                    result.append(decoded_char)
                    i += 3
                    continue
        result.append(c)
        i += 1
    return ''.join(result)


def normalize_path(path):
    """Normalize path: collapse etc.
    >>> normalize_path('/a/b///c')
    '/a/b/c'

    Modified function from python-urltools to include reducing the starting slashes, ie
    "//a/b/c" -> "/a/b/c"

    """
    if path in ['//', '/', '']:
        return '/'
    npath = posixpath.normpath(unquote(path, exceptions='/?+#'))
    if path[-1] == '/' and npath != '/':
        npath += '/'
    while npath.startswith("//"):
        npath = npath[1:]
    return npath
