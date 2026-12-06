import sys
import os
import struct, re, json, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
CACHE_DIR = os.environ.get('BNB_RE_CACHE', os.path.join(REPO_ROOT, '.re_cache'))
os.makedirs(CACHE_DIR, exist_ok=True)
sys.path.insert(0, HERE)
from msvc_demangle import undecorate_rtti

data = open(os.path.join(REPO_ROOT, 'CA.exe'),'rb').read()
image_base = 0x400000
secs = [
    ('.text', 0x401000, 0x3A0B94, 0x1000, 0x3A1000),
    ('.rdata', 0x7A2000, 0x16F4D4, 0x3A2000, 0x170000),
    ('.data', 0x912000, 0xB9CB8, 0x512000, 0x18000),
]
def off_to_va(off):
    for name, sva, vsize, roff, rsize in secs:
        if roff <= off < roff + rsize:
            return sva + (off - roff)
    return None

def va_to_off(va):
    if va is None: return None
    rva = va - image_base
    for name, sva, vsize, roff, rsize in secs:
        if sva <= rva < sva + rsize:
            return roff + (rva - sva)
    return None

td_map = {}
for m in re.finditer(rb'\.\?A[UV][\w?$@_0-9]+\x00', data):
    off = m.start()
    va = off_to_va(off - 8)
    if va:
        td_map[va] = m.group(0)[:-1].decode('ascii', errors='replace')

col_map = {}
rdata_start, rdata_raw, rdata_size = 0x7A2000, 0x3A2000, 0x170000
for off in range(rdata_raw, rdata_raw + rdata_size - 20, 4):
    sig, offset, cdoff, ptd, pcd = struct.unpack_from('<IIIII', data, off)
    if sig in (0, 1) and ptd in td_map:
        pcd_off = va_to_off(pcd)
        if pcd_off is not None:
            col_va = off_to_va(off)
            col_map[col_va] = (td_map[ptd], offset, pcd)

vftables = []
for off in range(rdata_raw + 4, rdata_raw + rdata_size - 4, 4):
    prev = struct.unpack_from('<I', data, off - 4)[0]
    if prev in col_map:
        vt_va = off_to_va(off)
        slots = []
        cur = off
        while cur + 4 <= rdata_raw + rdata_size:
            ptr = struct.unpack_from('<I', data, cur)[0]
            if 0x401000 <= ptr < 0x7A2000:
                slots.append(ptr)
                cur += 4
            else:
                break
        if slots:
            name, offset, pcd = col_map[prev]
            bases = []
            bcd_off = va_to_off(pcd)
            b_sig, b_attr, nbc, pbca = struct.unpack_from('<IIII', data, bcd_off)
            bca_off = va_to_off(pbca)
            if 0 < nbc < 64 and bca_off is not None:
                for bi in range(nbc):
                    pbcd = struct.unpack_from('<I', data, bca_off + bi*4)[0]
                    bcd2_off = va_to_off(pbcd)
                    if bcd2_off is not None:
                        btd = struct.unpack_from('<I', data, bcd2_off)[0]
                        mdisp, pdisp, vdisp = struct.unpack_from('<iii', data, bcd2_off + 4)
                        if btd in td_map:
                            bases.append({'name': td_map[btd], 'demangled': undecorate_rtti(td_map[btd]), 'mdisp': mdisp, 'pdisp': pdisp, 'vdisp': vdisp})
            vftables.append({
                'va': vt_va, 'rtti': name, 'demangled': undecorate_rtti(name),
                'offset': offset, 'num_slots': len(slots), 'slots': slots, 'bases': bases
            })

print("Total vftables with RTTI:", len(vftables))
with open(os.path.join(CACHE_DIR, 'vftables.json'), 'w') as f:
    json.dump(vftables, f, indent=1)

name_to_bases = {}
for vt in vftables:
    name_to_bases.setdefault(vt['rtti'], set())
    for b in vt['bases']:
        name_to_bases[vt['rtti']].add(b['name'])

def is_derived(cls, target, seen=None):
    if cls == target: return True
    if seen is None: seen = set()
    if cls in seen: return False
    seen.add(cls)
    return any(is_derived(b, target, seen) for b in name_to_bases.get(cls, []))

stages = [vt for vt in vftables if is_derived(vt['rtti'], '.?AVCStage@@')]
print("CStage-derived vftables:", len(stages))
for vt in sorted(stages, key=lambda x: (x['demangled'], x['offset'])):
    s184 = f"0x{vt['slots'][46]:08X}" if len(vt['slots']) > 46 else "N/A"
    bases_str = ', '.join(f"{b['demangled']}@{b['mdisp']}" for b in vt['bases'] if b['mdisp'] == vt['offset'] or len(vt['bases'])<=2)
    print(f"  {vt['demangled']:45s} vt=0x{vt['va']:08X} off={vt['offset']:4d} slots={vt['num_slots']:3d} +184={s184}")

print("\nPacket-related vftables:")
for vt in vftables:
    if 'Packet' in vt['demangled'] or vt['demangled'].startswith('P'):
        print(f"  {vt['demangled']:70s} vt=0x{vt['va']:08X} off={vt['offset']:4d} slots={[hex(s) for s in vt['slots']]}")
