with open(r'e:\ass\DurianScanner\灴螃蟹.py', 'rb') as f:
    lines = f.readlines()

line = lines[1633]
print("Raw hex:")
print(line.hex())
print()
print("Repr:")
print(repr(line))
print()

# Let's decode and check for unterminated string issues
decoded = line.decode('utf-8')
# Count quotes in the line (excluding the outer delimiters)
# The line should be: '...content...',
if decoded.startswith("'") and decoded.rstrip().endswith("',"):
    inner = decoded[1:-2]  # remove leading ' and trailing ',
    single_quotes = inner.count("'")
    escaped_quotes = inner.count("\\'")
    print(f"Inner single quotes: {single_quotes}")
    print(f"Escaped single quotes: {escaped_quotes}")
    print(f"Effective unescaped quotes: {single_quotes - escaped_quotes}")
    if single_quotes - escaped_quotes != 0:
        print("ERROR: There are unescaped single quotes inside the string!")
    else:
        print("OK: All inner single quotes are properly escaped")
else:
    print("Line does not match expected format")

# Also check if there's an odd number of double quotes inside
inner = decoded[1:-2] if decoded.startswith("'") and decoded.rstrip().endswith("',") else decoded
# But double quotes inside a single-quoted string don't need escaping, so they don't affect parsing
