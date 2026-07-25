with open('灴螃蟹.py', 'rb') as f:
    content = f.read()

# Fix all occurrences of the broken pattern
# Pattern: r"...["']?..."  inside ' string -> the " inside closes the r" string

# We replace: r"...["']?..."  with  r"...[\\'\\\"]?..."
# In the source file bytes, the sequence is:
# r"api[_\\-]?key\\s*[:=]\\s*["\']?[a-zA-Z0-9_-]{16,}",
# We want:
# r"api[_\\-]?key\\s*[:=]\\s*[\\'\\\"]?[a-zA-Z0-9_-]{16,}",

old_pat = b'["\']?[a-zA-Z0-9_-]{16,}",'
new_pat = b'[\\\'\\\"]?[a-zA-Z0-9_-]{16,}",'

count = content.count(old_pat)
print(f'Found {count} occurrences of old pattern')
content = content.replace(old_pat, new_pat)

with open('灴螃蟹.py', 'wb') as f:
    f.write(content)
print('Done')
