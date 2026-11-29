"""Merge new data into the encrypted bundle.

Used by tools/fetch.py (nightly, on GitHub Actions) and by hand:
  DEPOT_PASS=... python3 tools/update.py [--candles new.json] [--quotes quotes.json] [--patch patch.json]

--candles  JSON list of rows {symbol, date, close}. New dates are appended to bundle["series"][symbol],
           existing dates are overwritten, then each series is sorted by date.
--quotes   JSON list of rows {symbol, price, previousClose, marketTime}.
--patch    JSON object whose top-level keys replace the same keys in the bundle (news, insights, views,
           ideas, facts, analysts, changes, earnings, holdings). Dicts are merged one level deep.
"""
import argparse, datetime, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crypt import encrypt, decrypt, passphrase, ROOT

DATA = os.path.join(ROOT, 'data.enc')


def day(s):
    s = str(s)
    # Yahoo FX rows stamped 23:00 UTC belong to the next European day.
    if len(s) > 13 and s[11:13] == '23':
        return (datetime.date.fromisoformat(s[:10]) + datetime.timedelta(days=1)).isoformat()
    return s[:10]


def merge_candles(b, rows):
    n = 0
    for r in rows:
        if r.get('close') is None or not r.get('symbol') or not r.get('date'):
            continue
        s = b['series'].setdefault(r['symbol'], [])
        d = day(r['date'])
        for row in s:
            if row[0] == d:
                row[1] = round(float(r['close']), 6)
                break
        else:
            s.append([d, round(float(r['close']), 6)])
            n += 1
    for s in b['series'].values():
        s.sort(key=lambda x: x[0])
    return n


def merge_quotes(b, rows):
    n = 0
    for q in rows:
        if q.get('price') is None:
            continue
        b['quotes'][q['symbol']] = {'p': q['price'], 'pc': q.get('previousClose'), 't': q.get('marketTime')}
        n += 1
    return n


NEWS_KEEP = 14


def add_news(b, adds):
    """adds = {holding_id: [news items]}; an item is {d, k, s, u, ev{fa,en,de}, mn{fa,en,de}}.
    New items go in front; an old item with the same link or the same English event text is replaced."""
    for hid, items in adds.items():
        old = b['news'].get(hid, [])
        urls = {i.get('u') for i in items if i.get('u')}
        evs = {i.get('ev', {}).get('en') for i in items if i.get('ev', {}).get('en')}
        rest = [o for o in old if o.get('u') not in urls and o.get('ev', {}).get('en') not in evs]
        merged = sorted(items + rest, key=lambda x: x.get('d', ''), reverse=True)
        b['news'][hid] = merged[:NEWS_KEEP]


def merge_patch(b, p):
    for k, v in p.items():
        if k == 'news_add' and isinstance(v, dict):
            add_news(b, v)
        elif isinstance(v, dict) and isinstance(b.get(k), dict):
            b[k].update(v)
        else:
            b[k] = v
    return list(p)


def stamp(b):
    b['updated'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--candles')
    ap.add_argument('--quotes')
    ap.add_argument('--patch')
    a = ap.parse_args()
    pw = passphrase()
    b = decrypt(json.load(open(DATA)), pw)
    out = {}
    if a.candles:
        out['new_candles'] = merge_candles(b, json.load(open(a.candles)))
    if a.quotes:
        out['quotes'] = merge_quotes(b, json.load(open(a.quotes)))
    if a.patch:
        out['patched'] = merge_patch(b, json.load(open(a.patch)))
    stamp(b)
    json.dump(encrypt(b, pw), open(DATA, 'w'))
    print('updated', out)


if __name__ == '__main__':
    main()
