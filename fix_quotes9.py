with open('灴螃蟹.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i in range(len(lines)):
    line = lines[i]
    # Find lines containing the api_key pattern in generated scripts
    if '"api_key": "api[_' in line or '"secret_key": "secret[_' in line or '"access_key": "access[_' in line:
        # Replace \\' with \\\' (in source, \\' is two backslashes + quote, we want three backslashes + quote)
        # In the actual text: [\\'\\"] should become [\\\\'\\\"]
        # Actually in the line text, it's literally: [\\'\\"]
        # We want it to be: [\\\\'\\\"]
        # Which is [\'\"] when parsed
        if "[\\\\'\\\"]?" in line:
            lines[i] = line.replace("[\\\\'\\\"]?", "[\\\\\\\\'\\\"]?")
            print(f'Fixed line {i+1}')

with open('灴螃蟹.py', 'w', encoding='utf-8') as f:
    f.writelines(lines)
print('Done')
