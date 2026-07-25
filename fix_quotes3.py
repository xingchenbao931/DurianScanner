with open('灴螃蟹.py', 'rb') as f:
    content = f.read()

# We need to replace the broken lines in the file
# The byte sequences contain the broken patterns

# Fix block 1 (around line 1634) - js_secret_probe in generated script
old_block1 = b'''            '"api_key": r"api[_\\-]?key\\s*[:=]\\s*["\']?[a-zA-Z0-9_-]{16,}",',
            '"aws_key": r"AKIA[0-9A-Z]{16}",',
            '"firebase": r"AIza[0-9A-Za-z_-]{35}",',
            '"private_key": r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",','''

new_block1 = b'''            '"api_key": r"api[_\\-]?key\\s*[:=]\\s*[\\'\\\"]?[a-zA-Z0-9_-]{16,}",',
            '"aws_key": r"AKIA[0-9A-Z]{16}",',
            '"firebase": r"AIza[0-9A-Za-z_-]{35}",',
            '"private_key": r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",','''

if old_block1 in content:
    content = content.replace(old_block1, new_block1)
    print('Fixed block 1')
else:
    print('Block 1 not found, trying partial match')
    # Find and print surrounding bytes for debugging
    idx = content.find(b'"api_key": r"api[_')
    if idx != -1:
        print('Found partial at index', idx)
        print('Surrounding:', content[idx-20:idx+80])

# Fix block 2 (around line 1917) - reverse script JS_SECRET_PATTERNS
old_block2 = b'''                '"api_key": r"api[_\\-]?key\\s*[:=]\\s*["\']?[a-zA-Z0-9_-]{16,}",',
                '"secret_key": r"secret[_\\-]?key\\s*[:=]\\s*["\']?[a-zA-Z0-9_-]{16,}",',
                '"access_key": r"access[_\\-]?key\\s*[:=]\\s*["\']?[a-zA-Z0-9_-]{16,}",',
                '"aws_key": r"AKIA[0-9A-Z]{16}",',
                '"firebase": r"AIza[0-9A-Za-z_-]{35}",',
                '"stripe_live": r"sk_live_[0-9a-zA-Z]{24,}",',
                '"private_key": r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",','''

new_block2 = b'''                '"api_key": r"api[_\\-]?key\\s*[:=]\\s*[\\'\\\"]?[a-zA-Z0-9_-]{16,}",',
                '"secret_key": r"secret[_\\-]?key\\s*[:=]\\s*[\\'\\\"]?[a-zA-Z0-9_-]{16,}",',
                '"access_key": r"access[_\\-]?key\\s*[:=]\\s*[\\'\\\"]?[a-zA-Z0-9_-]{16,}",',
                '"aws_key": r"AKIA[0-9A-Z]{16}",',
                '"firebase": r"AIza[0-9A-Za-z_-]{35}",',
                '"stripe_live": r"sk_live_[0-9a-zA-Z]{24,}",',
                '"private_key": r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",','''

if old_block2 in content:
    content = content.replace(old_block2, new_block2)
    print('Fixed block 2')
else:
    print('Block 2 not found, trying partial match')
    idx = content.find(b'"secret_key": r"secret[_')
    if idx != -1:
        print('Found partial at index', idx)
        print('Surrounding:', content[idx-20:idx+80])

with open('灴螃蟹.py', 'wb') as f:
    f.write(content)
print('Done')
