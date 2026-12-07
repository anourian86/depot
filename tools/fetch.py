"""Nightly data refresh for the encrypted bundle. Runs on GitHub Actions, no personal computer needed.

The holdings are read from the decrypted bundle, so no ticker or amount appears in this repository.
GitHub Actions logs of public repositories are public: this script prints only counts, never names or values.

Sources
  prices     Yahoo Finance (via yfinance); Stooq as a second source and fallback
  EUR/USD    European Central Bank reference rate (fallback: Yahoo)
  analysts   Yahoo Finance recommendation trends, price targets, earnings history, key figures
             (only when ANALYSTS=true, i.e. the Saturday run)
  inbox      encrypted content updates in inbox/ (see tools/inbox.py)

Env: DEPOT_PASS (required), ANALYSTS=true|false
"""
import contextlib, csv, datetime, io, json, logging, math, os, sys, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crypt import encrypt, decrypt, passphrase, ROOT
from update import merge_candles, merge_quotes, merge_patch, stamp, DATA
import inbox

UA = {'User-Agent': 'Mozilla/5.0 (depot data refresh)'}
logging.getLogger('yfinance').disabled = True
logging.getLogger('yfinance').setLevel(logging.CRITICAL + 1)


@contextlib.contextmanager
def quiet():
    """Swallow anything a library prints: it could name a holding in the public log."""
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        yield


def http(url, timeout=30):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout).read().decode('utf-8')


def ok(x):
    return x is not None and isinstance(x, (int, float)) and math.isfinite(x)


def ecb_eurusd(n=15):
    url = 'https://data-api.ecb.europa.eu/service/data/EXR/D.USD.EUR.SP00.A?lastNObservations=%d&format=csvdata' % n
    rows = list(csv.DictReader(io.StringIO(http(url))))
    return [{'symbol': 'EURUSD=X', 'date': r['TIME_PERIOD'], 'close': float(r['OBS_VALUE'])} for r in rows if r.get('OBS_VALUE')]


def stooq_symbol(sym):
    s = sym.lower()
    return s if '.' in s else s + '.us'


def stooq_closes(sym, n=15):
    text = http('https://stooq.com/q/d/l/?s=%s&i=d' % stooq_symbol(sym))
    rows = list(csv.DictReader(io.StringIO(text)))[-n:]
    return [{'symbol': sym, 'date': r['Date'], 'close': float(r['Close'])} for r in rows if r.get('Close') not in (None, '', 'N/D')]


def yahoo_closes(yf, sym, period='15d'):
    with quiet():
        df = yf.Ticker(sym).history(period=period, interval='1d', auto_adjust=False)
    out = []
    for idx, row in df.iterrows():
        c = float(row['Close'])
        if ok(c):
            out.append({'symbol': sym, 'date': idx.strftime('%Y-%m-%d'), 'close': c})
    return out


def yahoo_live(yf, sym):
    """Latest trade price and the trading day it belongs to (Europe/Berlin), or None."""
    try:
        with quiet():
            df = yf.Ticker(sym).history(period='2d', interval='15m', auto_adjust=False)
            fi = yf.Ticker(sym).fast_info
            prev = float(fi['previousClose'])
        if df is None or not len(df):
            return None
        idx = df.index[-1]
        try:
            idx = idx.tz_convert('Europe/Berlin')
        except Exception:
            pass
        price = float(df['Close'].iloc[-1])
        if not (ok(price) and ok(prev)):
            return None
        return {'price': price, 'prev': prev, 'day': idx.strftime('%Y-%m-%d')}
    except Exception:
        return None


def num(x):
    if x is None:
        return None
    if isinstance(x, (int, float)):
        return float(x)
    t = str(x).strip().replace('\u00a0', '').replace(' ', '')
    if ',' in t:
        t = t.replace('.', '').replace(',', '.')
    try:
        return float(t)
    except ValueError:
        return None


def tradegate(isin):
    """Bid / ask / last on Tradegate, the exchange many neobrokers use. None if unavailable."""
    for host in ('https://www.tradegatebsx.com', 'https://www.tradegate.de'):
        try:
            d = json.loads(http('%s/refresh.php?isin=%s' % (host, isin), timeout=15))
            bid, ask, last = num(d.get('bid')), num(d.get('ask')), num(d.get('last'))
            delta, close = num(d.get('delta')), num(d.get('close'))
            if ok(bid) and bid > 0:
                return {'bid': bid, 'ask': ask, 'last': last, 'delta': delta, 'close': close}
        except Exception:
            continue
    return None


def berlin_today():
    try:
        from zoneinfo import ZoneInfo
        return datetime.datetime.now(ZoneInfo('Europe/Berlin')).strftime('%Y-%m-%d')
    except Exception:
        return datetime.date.today().isoformat()


def tradegate_quote(H, pc_hint=None):
    """Euro value per share as a broker trading on Tradegate shows it: the bid price."""
    if not H.get('isin'):
        return None
    tg = tradegate(H['isin'])
    if not tg:
        return None
    pc = tg.get('close') if ok(tg.get('close')) else pc_hint
    if not ok(pc) and ok(tg.get('delta')) and ok(tg.get('last')):
        pc = tg['last'] / (1 + tg['delta'] / 100)
    return {'p': round(tg['bid'], 6), 'pc': round(pc, 6) if ok(pc) else None, 'd': berlin_today(), 'src': 'tg', 'ask': tg.get('ask'), 'last': tg.get('last')}


def analysts_update(yf, b, H):
    with quiet():
        return _analysts_update(yf, b, H)


def _analysts_update(yf, b, H):
    """Refresh analyst counts, targets, earnings history and key figures for one stock. Returns True if anything changed."""
    t = yf.Ticker(H['chart'])
    a = b['analysts'].setdefault(H['h'], {})
    f = b['facts'].setdefault(H['h'], {})
    changed = False
    try:
        rec = t.recommendations
        if rec is not None and len(rec):
            rows = {str(r['period']): r for _, r in rec.iterrows()}
            now, ago = rows.get('0m'), rows.get('-3m')
            if now is not None:
                a.update({'sb': int(now['strongBuy']), 'b': int(now['buy']), 'h': int(now['hold']), 's': int(now['sell']), 'ss': int(now['strongSell'])})
                changed = True
            if ago is not None:
                a.update({'sb3': int(ago['strongBuy']), 'b3': int(ago['buy']), 'h3': int(ago['hold']), 's3': int(ago['sell']), 'ss3': int(ago['strongSell'])})
    except Exception:
        pass
    try:
        pt = t.analyst_price_targets or {}
        for k, key in (('mean', 'tm'), ('median', 'tmed'), ('low', 'tl'), ('high', 'th')):
            if ok(pt.get(k)):
                a[key] = round(float(pt[k]), 2)
                changed = True
    except Exception:
        pass
    try:
        eh = t.earnings_history
        if eh is not None and len(eh):
            rows = []
            for idx, r in eh.tail(4).iterrows():
                est, act = r.get('epsEstimate'), r.get('epsActual')
                if ok(est) and ok(act):
                    sp = r.get('surprisePercent')
                    rows.append([idx.strftime('%Y-%m-%d'), round(float(est), 4), round(float(act), 4), round(float(sp) * 100, 2) if ok(sp) else round((act / est - 1) * 100, 2)])
            if rows:
                b['earnings'][H['h']] = rows
                changed = True
    except Exception:
        pass
    try:
        info = t.info or {}
        m = {'trailingPE': 'trailing_pe', 'forwardPE': 'forward_pe', 'beta': 'beta', 'marketCap': 'market_cap', 'totalRevenue': 'revenue_ttm',
             'freeCashflow': 'free_cash_flow', 'totalCash': 'total_cash', 'totalDebt': 'total_debt'}
        for k, key in m.items():
            if ok(info.get(k)):
                f[key] = round(float(info[k]), 2)
        for k, key in {'revenueGrowth': 'revenue_growth', 'operatingMargins': 'operating_margin', 'profitMargins': 'profit_margin'}.items():
            if ok(info.get(k)):
                f[key] = round(float(info[k]) * 100, 2)
        n = info.get('numberOfAnalystOpinions')
        if ok(n):
            a['nt'] = int(n)
        changed = True
    except Exception:
        pass
    try:
        cal = t.calendar or {}
        ed = cal.get('Earnings Date') if isinstance(cal, dict) else None
        if ed:
            f['next_earnings'] = str(ed[0])[:10]
    except Exception:
        pass
    try:
        ud = t.upgrades_downgrades
        if ud is not None and len(ud):
            rows = []
            for idx, r in ud.head(6).iterrows():
                tg, pr = r.get('currentPriceTarget'), r.get('priorPriceTarget')
                rows.append([idx.strftime('%Y-%m-%d'), str(r.get('Firm', '')), str(r.get('ToGrade', '')), float(tg) if ok(tg) and tg > 0 else None, float(pr) if ok(pr) and pr > 0 else None])
            b['changes'][H['h']] = rows
    except Exception:
        pass
    key = os.environ.get('FINNHUB_KEY')
    if key:
        try:
            rows = json.loads(http('https://finnhub.io/api/v1/stock/recommendation?symbol=%s&token=%s' % (H['chart'], key)))
            if rows:
                r = rows[0]
                a['fh'] = {'sb': r.get('strongBuy', 0), 'b': r.get('buy', 0), 'h': r.get('hold', 0), 's': r.get('sell', 0), 'ss': r.get('strongSell', 0), 'period': r.get('period')}
                changed = True
        except Exception:
            pass
    if changed:
        a['asof'] = datetime.date.today().isoformat()
    return changed


QUOTES = os.path.join(ROOT, 'quotes.enc')


def quotes_only():
    """Every 30 minutes in market hours: latest prices for all symbols into the small quotes.enc."""
    pw = passphrase()
    b = decrypt(json.load(open(DATA)), pw)
    import yfinance as yf
    syms = []
    for H in b['holdings']:
        syms += [H['chart'], H.get('eur') or H['chart']]
    syms += [W['sym'] for W in b.get('watch', [])] + ['EURUSD=X']
    q, n, tg_n = {}, 0, 0
    for sym in dict.fromkeys(syms):
        live = yahoo_live(yf, sym)
        if live:
            q[sym] = {'p': round(live['price'], 6), 'pc': round(live['prev'], 6), 'd': live['day']}
            n += 1
    for H in b['holdings']:
        sym = H.get('eur') or H['chart']
        tq = tradegate_quote(H, (q.get(sym) or {}).get('pc'))
        if tq:
            if sym == H['chart']:
                tq['d'] = (q.get(sym) or {}).get('d', tq['d'])
            q[sym] = tq
            tg_n += 1
    if not n:
        print(json.dumps({'live': 0}))
        return
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    json.dump(encrypt({'t': now, 'q': q}, pw), open(QUOTES, 'w'))
    print(json.dumps({'live': n, 'of': len(dict.fromkeys(syms)), 'tradegate': tg_n}))


def main():
    if os.environ.get('MODE') == 'quotes':
        return quotes_only()
    pw = passphrase()
    b = decrypt(json.load(open(DATA)), pw)
    inbox.ensure_key(b)
    status = {'last_run': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    try:
        import yfinance as yf
    except Exception:
        yf = None
    # 1. daily closes for the chart series
    candles, ok_n, fail_n, checked, mismatch = [], 0, 0, 0, 0
    for H in b['holdings']:
        sym = H['chart']
        ya, st = [], []
        if yf:
            try:
                ya = yahoo_closes(yf, sym)
            except Exception:
                ya = []
        try:
            st = stooq_closes(sym)
        except Exception:
            st = []
        if ya and st:
            sd = {r['date']: r['close'] for r in st}
            common = [r for r in ya if r['date'] in sd]
            if common:
                checked += 1
                last = common[-1]
                if abs(last['close'] / sd[last['date']] - 1) > 0.01:
                    mismatch += 1
        rows = ya or st
        if rows:
            candles += rows
            ok_n += 1
        else:
            fail_n += 1
    status['prices'] = {'ok': ok_n, 'failed': fail_n, 'checked_with_second_source': checked, 'differ_over_1pct': mismatch}
    # ideas list: full history the first time, then the last days
    w_ok = w_fail = 0
    for W in b.get('watch', []):
        sym = W['sym']
        have = len(b['series'].get(sym, []))
        rows = []
        if yf:
            try:
                rows = yahoo_closes(yf, sym, '2y' if have < 200 else '15d')
            except Exception:
                rows = []
        if not rows:
            try:
                rows = stooq_closes(sym, 600 if have < 200 else 15)
            except Exception:
                rows = []
        if rows:
            candles += rows
            w_ok += 1
        else:
            w_fail += 1
    status['ideas'] = {'ok': w_ok, 'failed': w_fail}
    # 2. EUR/USD
    fx = []
    try:
        fx = ecb_eurusd()
        status['fx'] = 'ecb'
    except Exception:
        if yf:
            try:
                fx = yahoo_closes(yf, 'EURUSD=X')
                status['fx'] = 'yahoo'
            except Exception:
                status['fx'] = 'failed'
    status['new_rows'] = merge_candles(b, candles + fx)
    # 3. euro quotes (the prices your bank shows); fallback: chart price converted with the latest EUR/USD
    quotes, q_ok = [], 0
    fxs = b['series'].get('EURUSD=X') or []
    for H in b['holdings']:
        sym = H.get('eur') or H['chart']
        rows = []
        if yf:
            try:
                rows = yahoo_closes(yf, sym, '7d')
            except Exception:
                rows = []
        if not rows:
            try:
                rows = stooq_closes(sym, 7)
            except Exception:
                rows = []
        live = yahoo_live(yf, sym) if yf else None
        if live and rows and live['day'] > rows[-1]['date']:
            # the daily bar for today is not published yet: use the live price and yesterday's close
            quotes.append({'symbol': sym, 'price': live['price'], 'previousClose': live['prev'], 'marketTime': live['day'] + 'T17:30:00Z'})
            q_ok += 1
        elif len(rows) >= 2:
            quotes.append({'symbol': sym, 'price': rows[-1]['close'], 'previousClose': rows[-2]['close'], 'marketTime': rows[-1]['date'] + 'T17:30:00Z'})
            q_ok += 1
        elif H.get('ccy') == 'USD' and len(fxs) >= 2 and len(b['series'].get(H['chart'], [])) >= 2:
            s = b['series'][H['chart']]
            quotes.append({'symbol': sym, 'price': s[-1][1] / fxs[-1][1], 'previousClose': s[-2][1] / fxs[-2][1], 'marketTime': s[-1][0] + 'T21:00:00Z'})
    tg_n = 0
    for H in b['holdings']:
        sym = H.get('eur') or H['chart']
        prev = next((x for x in quotes if x['symbol'] == sym), None)
        tq = tradegate_quote(H, prev['previousClose'] if prev else None)
        if tq:
            quotes = [x for x in quotes if x['symbol'] != sym] + [{'symbol': sym, 'price': tq['p'], 'previousClose': tq['pc'], 'marketTime': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}]
            tg_n += 1
    merge_quotes(b, quotes)
    status['euro_quotes'] = {'direct': q_ok, 'total': len(quotes), 'tradegate': tg_n}
    # 4. analyst data, Saturdays
    if os.environ.get('ANALYSTS', '').lower() == 'true' and yf:
        n = 0
        for H in b['holdings']:
            if H.get('type') == 'stock':
                try:
                    n += 1 if analysts_update(yf, b, H) else 0
                except Exception:
                    pass
        status['analysts_updated'] = n
    # 5. content updates from the inbox
    patches, files = inbox.open_all(b)
    merged = 0
    for p in patches:
        if isinstance(p, dict):
            merge_patch(b, p)
            merged += 1
    for f in files:
        os.remove(f)
    status['inbox'] = {'merged': merged, 'unreadable': len(files) - merged}
    if ok_n or merged or status.get('analysts_updated'):
        stamp(b)
    status['result'] = 'ok' if ok_n and not fail_n else ('partial' if ok_n else 'no new prices')
    json.dump(encrypt(b, pw), open(DATA, 'w'))
    json.dump(status, open(os.path.join(ROOT, 'status.json'), 'w'), indent=1)
    print(json.dumps(status))


if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except BaseException as e:
        # only the error type: a message or traceback could name a holding
        print('failed:', type(e).__name__)
        sys.exit(1)
