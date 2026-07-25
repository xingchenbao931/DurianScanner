with open('灴螃蟹.py', 'rb') as f:
    content = f.read()

idx = content.find(b'"api_key": "api[_')
if idx != -1:
    snippet = content[idx:idx+120]
    # Find all [ positions
    pos = 0
    while True:
        pos = snippet.find(b'[', pos)
        if pos == -1:
            break
        print(f'Found [ at offset {pos}, bytes: {snippet[pos:pos+10]}')
        pos += 1
