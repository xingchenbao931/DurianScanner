with open('灴螃蟹.py', 'rb') as f:
    content = f.read()

# Find the problematic line
idx = content.find(b'"api_key": "api[_')
if idx != -1:
    start = max(0, idx - 30)
    end = idx + 120
    snippet = content[start:end]
    print('Snippet bytes:', snippet)
    print('Snippet text:', snippet.decode('utf-8', errors='replace'))
    
    # Find the exact bracket sequence
    bidx = snippet.find(b'[')
    if bidx != -1:
        bracket_seq = snippet[bidx:bidx+8]
        print('Bracket seq bytes:', bracket_seq)
        print('Bracket seq hex:', bracket_seq.hex())
