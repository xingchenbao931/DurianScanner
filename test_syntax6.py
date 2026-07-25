with open('灴螃蟹.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

# Try to parse just lines 1630-1640 as a script
snippet = ''.join(lines[1630:1640])
print('Snippet:')
print(snippet)
print('---')

try:
    compile(snippet, '<string>', 'exec')
    print('Compile OK')
except SyntaxError as e:
    print('SyntaxError:', e)
    print('lineno:', e.lineno)
    print('offset:', e.offset)
