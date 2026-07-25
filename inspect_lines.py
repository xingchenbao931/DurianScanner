with open('灴螃蟹.py','r',encoding='utf-8') as f:
    lines=f.readlines()
for i in range(1630, 1640):
    line = lines[i].rstrip('\n')
    print(i+1, line.startswith("'"), line.endswith("',"), repr(line[:30]))
