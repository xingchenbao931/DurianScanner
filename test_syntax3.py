with open('灴螃蟹.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

line = lines[1633].rstrip('\n')
print('Line text:', line)
print('Line repr:', repr(line))

try:
    result = eval(line)
    print('Eval OK, result repr:', repr(result))
except SyntaxError as e:
    print('SyntaxError:', e)
