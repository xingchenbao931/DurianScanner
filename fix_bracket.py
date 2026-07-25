with open('灴螃蟹.py', 'rb') as f:
    content = f.read()

# Replace the problematic regex char class with an equivalent group
# Current bytes: [\'\\"]  (7 bytes: [ \ ' \ \ " ])
# New bytes: (\'|\\\")  (7 bytes: ( \ ' | \ \ " ))

old_seq = b'[\\\\\'\\\\"]'
new_seq = b'(\\\\\'|\\\\\\")'

print('old_seq hex:', old_seq.hex())
print('new_seq hex:', new_seq.hex())
print('old_seq len:', len(old_seq))
print('new_seq len:', len(new_seq))

count = content.count(old_seq)
print(f'Found {count} occurrences')

if count > 0:
    content = content.replace(old_seq, new_seq)
    with open('灴螃蟹.py', 'wb') as f:
        f.write(content)
    print('Done')
else:
    print('Sequence not found, trying to locate manually')
    idx = content.find(b'"api_key": "api[_')
    if idx != -1:
        snippet = content[idx:idx+120]
        print('Snippet around api_key:', snippet)
