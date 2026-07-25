# Exact line from the file as it appears in text
line = "            '            \"api_key\": \"api[_\\\\-]?key\\\\s*[:=]\\\\s*(\\\\'|\\\\\\")?[a-zA-Z0-9_-]{16,}\","

print('line:', line)
print('repr:', repr(line))
try:
    r = eval(line)
    print('OK:', repr(r))
except SyntaxError as e:
    print('Error:', e)
