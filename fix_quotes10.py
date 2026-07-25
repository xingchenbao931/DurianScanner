with open('灴螃蟹.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

keywords = [
    '"api_key": "api[_',
    '"aws_key": "AKIA',
    '"firebase": "AIza',
    '"private_key": "-----BEGIN',
    '"secret_key": "secret[_',
    '"access_key": "access[_',
    '"stripe_live": "sk_live_',
]

for i in range(len(lines)):
    line = lines[i].rstrip('\n')
    matched = any(kw in line for kw in keywords)
    if matched and line.startswith("'") and line.endswith("',"):
        inner = line[1:-2]
        lines[i] = "'''" + inner + "''',\n"
        print(f'Fixed line {i+1} with triple quotes')

with open('灴螃蟹.py', 'w', encoding='utf-8') as f:
    f.writelines(lines)
print('Done')
