# Test what the problematic string looks like
s = '(\\\\\'|\\\\\\")?[a-zA-Z0-9_-]{16,}'
print(repr(s))
print(s)
