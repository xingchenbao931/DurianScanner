import re

with open('灴螃蟹.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

fixed = 0
for i, line in enumerate(lines):
    stripped = line.strip()
    # Match lines that contain r'...', in generated script content
    if stripped.startswith("'") and "r'" in stripped:
        # Only fix lines inside generated scripts that have quote conflicts
        if 'api_key' in stripped or 'aws_key' in stripped or 'firebase' in stripped or 'stripe_live' in stripped or 'private_key' in stripped or 'secret_key' in stripped or 'access_key' in stripped:
            # Replace r'...', with r"...",
            new_line = line.replace("r'", 'r"').replace("',", '",')
            lines[i] = new_line
            fixed += 1
            print(f'Fixed line {i+1}')

with open('灴螃蟹.py', 'w', encoding='utf-8') as f:
    f.writelines(lines)

print(f'Fixed {fixed} lines')
