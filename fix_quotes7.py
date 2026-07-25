with open('灴螃蟹.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i in range(len(lines)):
    line = lines[i]
    if "['" in line and '\\"]?[a-zA-Z0-9_-]{16,}' in line:
        lines[i] = line.replace("['", "[\\'").replace('\\"]?[a-zA-Z0-9_-]{16,}', '\\"]?[a-zA-Z0-9_-]{16,}')
        print(f'Fixed line {i+1}')

with open('灴螃蟹.py', 'w', encoding='utf-8') as f:
    f.writelines(lines)
print('Done')
