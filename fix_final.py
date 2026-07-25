with open('灴螃蟹.py', 'rb') as f:
    content = f.read()

# The problem bytes: [\\'\\"] in single-quoted string lines
# We replace [\\'\\"] with [\\"\\'] which is the same regex but avoids unescaped single quote
# In the file bytes, the sequence is: [\\'\\"]
# We want: [\\"\\']

old_seq = b'[\\\\\'\\\\"]'
new_seq = b'[\\\\"\\\\\']'

count = content.count(old_seq)
print(f'Found {count} occurrences')
content = content.replace(old_seq, new_seq)

with open('灴螃蟹.py', 'wb') as f:
    f.write(content)
print('Done')
