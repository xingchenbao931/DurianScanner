with open('灴螃蟹.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

fixed = 0
for i, line in enumerate(lines):
    # Fix the specific pattern where r"..." contains unescaped " inside
    if 'r"api[_' in line or 'r"secret[_' in line or 'r"access[_' in line:
        # Need to escape the double quote inside the regex class
        # The pattern currently is: ["']?  -> should be [\'\"]? in the generated string
        # Since outer is ' string, inner \" becomes ", and \\' becomes '
        line = line.replace('["\']?', '[\\\'\\"] ?').replace("['\"]?", '[\\\'\\"] ?')
        # Remove accidental space
        line = line.replace('[\\\'\\"] ?', '[\\\'\\"] ?')
        lines[i] = line
        fixed += 1
        print(f'Fixed line {i+1}')

with open('灴螃蟹.py', 'w', encoding='utf-8') as f:
    f.writelines(lines)

print(f'Fixed {fixed} lines')
