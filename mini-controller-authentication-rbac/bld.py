
import os

def wf(path, lines):
    """Write lines to file, creating dirs as needed."""
    full = os.path.join(os.getcwd(), path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, 'a' if os.path.exists(full) else 'w', newline='
') as f:
        for l in lines:
            f.write(l + '
')
    return len(lines)

def wf_reset(path, lines):
    """Overwrite file with lines."""
    full = os.path.join(os.getcwd(), path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, 'w', newline='
') as f:
        for l in lines:
            f.write(l + '
')
    return len(lines)

print('Helper ready')
