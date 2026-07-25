with open('灴螃蟹.py','r',encoding='utf-8') as f:
    lines=f.readlines()
line = lines[1633]
print('repr:', repr(line))
print('contains api_key:', 'api_key' in line)
print('has backslash-quote:', '\\"' in line)
print('has bracket-backslash-quote:', '[\\\'\\"]' in line)
# Find the exact substring
idx = line.find('[\\')
if idx != -1:
    print('found at', idx)
    print('substring:', repr(line[idx:idx+10]))
