"""Fetch recent security items from CISA and NVD into news.json."""
import json, os, re, urllib.request, email.utils, xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

OUT = os.path.join(os.path.dirname(__file__), '..', 'news.json')
UA = {'User-Agent': 'portfolio-news-updater'}

def get(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()

def kev():
    d = json.loads(get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'))
    v = sorted(d['vulnerabilities'], key=lambda x: (x['dateAdded'], x['cveID']), reverse=True)[:12]
    return [{'id': x['cveID'], 'title': x['product'] if x['product'].startswith(x['vendorProject']) else f"{x['vendorProject']} {x['product']}", 'name': x['vulnerabilityName'],
             'date': x['dateAdded'], 'ransomware': x.get('knownRansomwareCampaignUse') == 'Known'} for x in v]

def nvd():
    now = datetime.now(timezone.utc)
    start = (now - timedelta(days=7)).strftime('%Y-%m-%dT%H:%M:%S.000')
    end = now.strftime('%Y-%m-%dT%H:%M:%S.000')
    url = ('https://services.nvd.nist.gov/rest/json/cves/2.0?cvssV3Severity=CRITICAL'
           f'&pubStartDate={start}&pubEndDate={end}&resultsPerPage=200')
    items = []
    for w in json.loads(get(url)).get('vulnerabilities', []):
        c = w['cve']
        desc = next((x['value'] for x in c.get('descriptions', []) if x['lang'] == 'en'), '')
        score = None
        for k in ('cvssMetricV31', 'cvssMetricV30'):
            for m in c.get('metrics', {}).get(k, []):
                score = m['cvssData']['baseScore']; break
            if score: break
        items.append({'id': c['id'], 'date': c['published'][:10], 'score': score, 'desc': desc[:220]})
    items.sort(key=lambda x: (x['date'], x['score'] or 0), reverse=True)
    return items[:12]

def advisories():
    root = ET.fromstring(get('https://www.cisa.gov/cybersecurity-advisories/all.xml'))
    out = []
    for it in root.iter('item'):
        link = (it.findtext('link') or '').strip()
        m = re.search(r'/(\d{4})/(\d{2})/(\d{2})/', link)
        d = '-'.join(m.groups()) if m else ''
        if not d:
            try: d = email.utils.parsedate_to_datetime(it.findtext('pubDate') or '').strftime('%Y-%m-%d')
            except Exception: d = ''
        out.append({'title': (it.findtext('title') or '').strip(), 'link': (it.findtext('link') or '').strip(), 'date': d})
    return out[:12]

def main():
    try:
        with open(OUT) as f: data = json.load(f)
    except Exception:
        data = {}
    for key, fn in (('kev', kev), ('nvd', nvd), ('advisories', advisories)):
        try:
            data[key] = fn()
            print(key, len(data[key]))
        except Exception as e:
            print('failed', key, e)  # keep the previous items for this source
    data['updated'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    with open(OUT, 'w') as f: json.dump(data, f, indent=1)

if __name__ == '__main__':
    main()
