with open('灴螃蟹.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

line = lines[1633].rstrip('\n')

# Find the position of (\
idx = line.find('(\\\\')
if idx != -1:
    print('Found (\\\\ at', idx)
    snippet = line[idx:idx+20]
    print('Snippet:', repr(snippet))
    for i, ch in enumerate(snippet):
        print(i, repr(ch), ord(ch))
else:
    print('(\\\\ not found')
    idx = line.find('(')
    if idx != -1:
        print('Found ( at', idx)
        snippet = line[idx:idx+20]
        print('Snippet:', repr(snippet))
