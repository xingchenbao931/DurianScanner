with open('灴螃蟹.py', 'rb') as f:
    content = f.read()

idx = content.find(b'"api_key": "api[_')
if idx != -1:
    snippet = content[idx:idx+120]
    # Find the bracket sequence at offset 37
    bracket_seq = snippet[37:44]
    print('Bracket seq bytes:', bracket_seq)
    print('Bracket seq hex:', bracket_seq.hex())
    print('Bracket seq len:', len(bracket_seq))
    
    # Also show each byte
    for b in bracket_seq:
        print(hex(b), chr(b) if 32 <= b < 127 else '?')
