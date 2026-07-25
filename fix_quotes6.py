with open('灴螃蟹.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i in range(len(lines)):
    line = lines[i]
    # Fix js_secret_probe patterns in generated script (block 1)
    if '"api_key": r"api[_' in line and 'key\\s*[:=]' in line:
        lines[i] = line.replace(
            'r"api[_\\-]?key\\s*[:=]\\s*[\\\'\\\"]?[a-zA-Z0-9_-]{16,}"',
            '"api[_\\\\-]?key\\\\s*[:=]\\\\s*[\'\\\\\"]?[a-zA-Z0-9_-]{16,}"'
        )
        print(f'Fixed line {i+1}: api_key')
    if '"secret_key": r"secret[_' in line:
        lines[i] = line.replace(
            'r"secret[_\\-]?key\\s*[:=]\\s*[\\\'\\\"]?[a-zA-Z0-9_-]{16,}"',
            '"secret[_\\\\-]?key\\\\s*[:=]\\\\s*[\'\\\\\"]?[a-zA-Z0-9_-]{16,}"'
        )
        print(f'Fixed line {i+1}: secret_key')
    if '"access_key": r"access[_' in line:
        lines[i] = line.replace(
            'r"access[_\\-]?key\\s*[:=]\\s*[\\\'\\\"]?[a-zA-Z0-9_-]{16,}"',
            '"access[_\\\\-]?key\\\\s*[:=]\\\\s*[\'\\\\\"]?[a-zA-Z0-9_-]{16,}"'
        )
        print(f'Fixed line {i+1}: access_key')

with open('灴螃蟹.py', 'w', encoding='utf-8') as f:
    f.writelines(lines)
print('Done')
