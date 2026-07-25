with open('灴螃蟹.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i in range(len(lines)):
    line = lines[i]
    # We need to change [\' to [\\\' so that in the outer single-quoted string,
    # \\\' produces \' in the generated script.
    if '[\\\'\\\"]?' in line:
        lines[i] = line.replace('[\\\'\\\"]?', '[\\\\\'\\\"]?')
        print(f'Fixed line {i+1}')

with open('灴螃蟹.py', 'w', encoding='utf-8') as f:
    f.writelines(lines)
print('Done')
