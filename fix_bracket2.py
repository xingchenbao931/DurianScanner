with open('灴螃蟹.py', 'rb') as f:
    content = f.read()

# The actual bytes in the file for the problematic regex char class
old_seq = b"[\\'\\\\\"]"

# Replace with group form (\'|\\\") which is equivalent
new_seq = b"(\\\\'|\\\\\\\")"

print('old_seq:', old_seq)
print('old_seq hex:', old_seq.hex())
print('old_seq len:', len(old_seq))
print('new_seq:', new_seq)
print('new_seq hex:', new_seq.hex())
print('new_seq len:', len(new_seq))

count = content.count(old_seq)
print(f'Found {count} occurrences')

if count > 0:
    content = content.replace(old_seq, new_seq)
    with open('灴螃蟹.py', 'wb') as f:
        f.write(content)
    print('Done')
else:
    print('Sequence not found')
