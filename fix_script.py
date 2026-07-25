with open(r'e:\ass\DurianScanner\灴螃蟹.py', 'rb') as f:
    content_bytes = f.read()

# The problematic byte sequence: two backslashes + single quote = 5c5c27
# We need: three backslashes + single quote = 5c5c5c27
old_bytes = b'\x5c\x5c\x27'
new_bytes = b'\x5c\x5c\x5c\x27'

# But we need to be careful to only replace inside the script content strings.
# Let's count occurrences.
count = content_bytes.count(old_bytes)
print(f"Found {count} occurrences of {old_bytes.hex()} (two backslashes + single quote)")

# Let's see where they are
idx = 0
occurrences = []
while True:
    idx = content_bytes.find(old_bytes, idx)
    if idx == -1:
        break
    # Get surrounding context
    start = max(0, idx - 10)
    end = min(len(content_bytes), idx + 20)
    context = content_bytes[start:end]
    print(f"  At byte {idx}: {context.hex()} -> {repr(context.decode('utf-8', errors='replace'))}")
    occurrences.append(idx)
    idx += 1

# Replace all occurrences
content_bytes = content_bytes.replace(old_bytes, new_bytes)
new_count = content_bytes.count(new_bytes)
print(f"\nAfter replacement: {new_count} occurrences of {new_bytes.hex()} (three backslashes + single quote)")

# Also fix the missed newline joins
# The pattern in bytes: = "\n" where \n is actual newline 0x0a
# But the file uses CRLF, so it's actually = "\r\n"
# Wait, the actual pattern was: something = "<newline>".join(...)
# In bytes: 3d 20 22 0d 0a 22 2e 6a 6f 69 6e
old_newline = b'= "\r\n".join('
new_newline = b'= "\\n".join('

nl_count = content_bytes.count(old_newline)
print(f"\nFound {nl_count} occurrences of literal newline in join")
content_bytes = content_bytes.replace(old_newline, new_newline)

# Also check for LF-only variant
old_newline2 = b'= "\n".join('
new_newline2 = b'= "\\n".join('
nl_count2 = content_bytes.count(old_newline2)
print(f"Found {nl_count2} occurrences of LF-only newline in join")
content_bytes = content_bytes.replace(old_newline2, new_newline2)

# Check for wrong variable names in leak_loop and db_loop
# These were supposed to be fixed by a previous run but let's verify
content = content_bytes.decode('utf-8')
if 'leak_loop = "\\n".join(admin_lines)' in content:
    print("WARNING: leak_loop still references admin_lines")
    content = content.replace('leak_loop = "\\n".join(admin_lines)', 'leak_loop = "\\n".join(leak_lines)')
if 'db_loop = "\\n".join(admin_lines)' in content:
    print("WARNING: db_loop still references admin_lines")
    content = content.replace('db_loop = "\\n".join(admin_lines)', 'db_loop = "\\n".join(db_lines)')

with open(r'e:\ass\DurianScanner\灴螃蟹.py', 'w', encoding='utf-8') as f:
    f.write(content)

print("\nChecking syntax...")
import ast
try:
    ast.parse(content)
    print("Syntax OK!")
except SyntaxError as e:
    print(f"SyntaxError at line {e.lineno}: {e.msg}")
    if e.text:
        print(f"Text: {repr(e.text)}")
