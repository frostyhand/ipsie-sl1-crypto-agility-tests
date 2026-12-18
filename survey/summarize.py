import json, sys, glob
def summ(r):
    if "error" in r: return f"{r['library']}: ERROR {r['error'][:300]}"
    A=r["A_short_max_age"]; D=r["D_unknown_kid"]; E=r["E_burst"]
    def bc(x): return x if isinstance(x,str) else f"refetch by {x['first_refetch_at_or_before']}"
    return (f"{r['library']} {r.get('version')} fake={r.get('fake_clock')}\n"
            f"   A max-age=2: accepted={A['accepted']} fetches={A['fetches']} refetched_after_3s={A['refetched_after_3s']} {A['errors'] or ''}\n"
            f"   B max-age=7d: {bc(r['B_long_max_age'])}\n   C no header: {bc(r['C_no_header'])}\n"
            f"   D new kid after {D['waited']}: accepted={D['new_key_accepted']} fetches={D['fetches_for_new_key']} {D['error'] or ''}\n"
            f"   E burst 20 unknown kids: fetches={E['fetches']} accepted={E['accepted']}\n"
            f"   F withdrawn key after 24h: {r.get('F_withdrawn_key_after_24h')}")
for p in sys.argv[1:] or sorted(glob.glob('results/*.json')):
    for r in json.load(open(p)): print(summ(r))
