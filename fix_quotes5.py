with open('灴螃蟹.py', 'rb') as f:
    content = f.read()

# Fix the remaining problem: r"...[\'\"]?..." is still broken because in raw string,
# the quote cannot be escaped. We should NOT use raw string for regex containing quotes.
# Instead use normal string with escaped backslashes.

# Replace r"..." with "..." and escape backslashes properly
# Old: r"api[_\\-]?key\\s*[:=]\\s*[\\'\\\"]?[a-zA-Z0-9_-]{16,}"
# New: "api[_\\\\-]?key\\\\s*[:=]\\\\s*['\\\\\"]?[a-zA-Z0-9_-]{16,}"

# Let's fix block 1 (around 1634)
old1 = b'''            '"api_key": r"api[_\\-]?key\\s*[:=]\\s*[\\'\\\"]?[a-zA-Z0-9_-]{16,}",',
            '"aws_key": r"AKIA[0-9A-Z]{16}",',
            '"firebase": r"AIza[0-9A-Za-z_-]{35}",',
            '"private_key": r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",','''

new1 = b'''            '"api_key": "api[_\\\\-]?key\\\\s*[:=]\\\\s*[\'\\\\\"]?[a-zA-Z0-9_-]{16,}",',
            '"aws_key": "AKIA[0-9A-Z]{16}",',
            '"firebase": "AIza[0-9A-Za-z_-]{35}",',
            '"private_key": "-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",','''

if old1 in content:
    content = content.replace(old1, new1)
    print('Fixed block 1')
else:
    print('Block 1 not found')
    idx = content.find(b'"api_key": r"api[_')
    if idx != -1:
        print('Context:', content[idx-10:idx+120])

# Fix block 2 (around 1917)
old2 = b'''                '"api_key": r"api[_\\-]?key\\s*[:=]\\s*[\\'\\\"]?[a-zA-Z0-9_-]{16,}",',
                '"secret_key": r"secret[_\\-]?key\\s*[:=]\\s*[\\'\\\"]?[a-zA-Z0-9_-]{16,}",',
                '"access_key": r"access[_\\-]?key\\s*[:=]\\s*[\\'\\\"]?[a-zA-Z0-9_-]{16,}",',
                '"aws_key": r"AKIA[0-9A-Z]{16}",',
                '"firebase": r"AIza[0-9A-Za-z_-]{35}",',
                '"stripe_live": r"sk_live_[0-9a-zA-Z]{24,}",',
                '"private_key": r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",','''

new2 = b'''                '"api_key": "api[_\\\\-]?key\\\\s*[:=]\\\\s*[\'\\\\\"]?[a-zA-Z0-9_-]{16,}",',
                '"secret_key": "secret[_\\\\-]?key\\\\s*[:=]\\\\s*[\'\\\\\"]?[a-zA-Z0-9_-]{16,}",',
                '"access_key": "access[_\\\\-]?key\\\\s*[:=]\\\\s*[\'\\\\\"]?[a-zA-Z0-9_-]{16,}",',
                '"aws_key": "AKIA[0-9A-Z]{16}",',
                '"firebase": "AIza[0-9A-Za-z_-]{35}",',
                '"stripe_live": "sk_live_[0-9a-zA-Z]{24,}",',
                '"private_key": "-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",','''

if old2 in content:
    content = content.replace(old2, new2)
    print('Fixed block 2')
else:
    print('Block 2 not found')
    idx = content.find(b'"secret_key": r"secret[_')
    if idx != -1:
        print('Context:', content[idx-10:idx+120])

with open('灴螃蟹.py', 'wb') as f:
    f.write(content)
print('Done')
