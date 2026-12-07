import os
import re

PRIMITIVES = {
    'X': 'void', 'D': 'char', 'C': 'signed char', 'E': 'unsigned char',
    'F': 'short', 'G': 'unsigned short', 'H': 'int', 'I': 'unsigned int',
    'J': 'long', 'K': 'unsigned long', 'M': 'float', 'N': 'double', 'O': 'long double',
    '_N': 'bool', '_J': '__int64', '_K': 'unsigned __int64', '_W': 'wchar_t',
}

def parse_name(s, i, memo_names):
    """Parse a name (possibly templated, possibly backreference) at s[i:]. Returns (name, new_i)."""
    if s[i].isdigit():
        idx = int(s[i])
        return memo_names[idx], i + 1
    if s[i] == '?':
        # could be template ?$ or operator ?? or anonymous ?A0x... or ?i@
        if s.startswith('?$', i):
            # template: ?$TemplateName@args@@
            tname, j = parse_name(s, i + 2, memo_names)
            # template args until '@'
            args = []
            # templates have their own backref tables? MSVC template args use local backrefs starting fresh
            local_memo = []
            while j < len(s) and s[j] != '@':
                # type backref digit? in template args digits refer to types too? Usually 0-9 refer to memoized types in template
                arg, j = parse_targ(s, j, local_memo)
                args.append(arg)
            return f"{tname}<{', '.join(args)}>", j + 1
        if s.startswith('?A0x', i) or s.startswith('?', i + 1) or s.startswith('?i@', i):
            # anonymous namespace ?A0x1234@@ or integral template param ?$S0@
            m = re.match(r'\?[A-Za-z0-9_]+@', s[i:])
            if m:
                name = m.group(0)[:-1]
                return name, i + len(m.group(0))
        if s.startswith('??', i):
            m = re.match(r'\?\?[0-9A-Za-z_?$]+@', s[i:])
            if m:
                return m.group(0)[:-1], i + len(m.group(0))
    # regular identifier: read until '@'
    end = s.find('@', i)
    if end == -1:
        return s[i:], len(s)
    name = s[i:end]
    return name, end + 1

def parse_nonzero_int(s, i):
    # non-terminal int encoding: A=0..P=15 followed by '@' for positive, '?' for negative
    if 'A' <= s[i] <= 'P':
        val = 0
        while 'A' <= s[i] <= 'P':
            val = (val << 4) + (ord(s[i]) - ord('A'))
            i += 1
        if i < len(s) and s[i] == '@':
            return val, i + 1
    return s[i], i

def parse_targ(s, i, local_memo):
    if s[i] == '?':
        # template non-type argument: ?$ hex or ?0/ etc -> ? followed by encoded int (A-P...@) or $0...@ 
        if s[i+1] == '$':
            val, j = parse_nonzero_int(s, i + 2)
            return str(val), j
        else:
            val, j = parse_nonzero_int(s, i + 1)
            return str(val), j
    if s[i].isdigit() and local_memo:
        return local_memo[int(s[i])], i + 1
    # type prefixes: W4 = enum, V = class, U = struct, P = ptr, etc
    mods = ''
    while s[i] in 'ABCDE':
        i += 1  # cv/ptr64 mods
    if s[i] == 'P':
        inner, j = parse_targ(s, i + 1, local_memo)
        t = inner + '*'
    elif s[i] == 'Q' or s[i] == 'R':
        inner, j = parse_targ(s, i + 1, local_memo)
        t = inner + '&'
    elif s[i] == 'W':
        # W4 = enum
        kind = 'enum'
        j = i + 1
        if s[j] in '34':
            j += 1
        nm, j = parse_scoped(s, j)
        t = f"{kind} {nm}"
    elif s[i] in ('V', 'U', 'T'):
        kind = {'V': 'class', 'U': 'struct', 'T': 'union'}[s[i]]
        nm, j = parse_scoped(s, i + 1)
        t = nm  # omit class/struct prefix for readability
    elif s.startswith('_J', i):
        t, j = '__int64', i + 2
    elif s.startswith('_K', i):
        t, j = 'unsigned __int64', i + 2
    elif s[i] in PRIMITIVES:
        t, j = PRIMITIVES[s[i]], i + 1
    else:
        # fallback
        m = re.match(r'[^@]+@', s[i:])
        if m:
            t, j = m.group(0)[:-1], i + len(m.group(0))
        else:
            t, j = s[i:], len(s)
    if len(local_memo) < 10 and not t.endswith('*'):
        local_memo.append(t)
    return mods + t, j

def parse_scoped(s, i):
    parts = []
    memo = []
    while i < len(s) and s[i] != '@':
        if s[i].isdigit():
            nm = memo[int(s[i])]
            i += 1
        else:
            nm, i = parse_name(s, i, memo)
            if not nm.startswith('?$') and '<' not in nm and len(memo) < 10:
                memo.append(nm)
        parts.append(nm)
    if i < len(s) and s[i] == '@':
        i += 1
    return '::'.join(reversed(parts)), i

def undecorate_rtti(mangled):
    # .?AV..., .?AU...
    if not mangled.startswith('.?A'):
        return mangled
    nm, _ = parse_scoped(mangled, 4)
    return nm
