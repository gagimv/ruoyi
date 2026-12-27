#!/usr/bin/env python3
"""HexBrain 全量数据导出/导入辅助脚本（仅用 Python 标准库）。

用途：
1. 从原版 HexBrain 的 SQLite 数据库（data/hexbrain.db）导出为 ruoyi HexBrain 导入接口兼容的 JSON bundle：
     python scripts/hexbrain_import.py export --sqlite data/hexbrain.db --out hexbrain_bundle.json \
         [--subdomains-dir data/subdomains] [--max-subs-programs 100]
2. 直接 POST 到已部署 ruoyi 平台的 `/business/hexbrain/import` 接口（自动分块发送避免单包过大）：
     python scripts/hexbrain_import.py push --bundle hexbrain_bundle.json \
         --base https://<host>/api --token <JWT或rypat_API_Token>
   也支持 `--username admin --password <密码>` 自动登录获取 JWT（不要在脚本内硬编码密码，建议通过环境变量传入）：
     export HB_ADMIN_PASSWORD='...'
     python scripts/hexbrain_import.py push --bundle hexbrain_bundle.json --base http://127.0.0.1:8080/api --username admin

bundle JSON 字段（与 ruoyi_store::hexbrain::import_bundle 对齐）：
  reports:      [{id,title,program,program_name,severity,weakness,cve_ids,bounty,votes,reporter,substate,asset_type,asset,disclosed_at,submitted_at,summary,body,logo_url}]
  techniques:   [{source,topic,class_id,path,text,url}]
  cves:         [{id,name,severity,description,impact,remediation,vendor,product,cpe,cvss,cwe,tags,verified,protocol,refs,template_path,template,check_summary,kev,kev_added,kev_ransomware,kev_action,epss,epss_pct}]
  programAssets:[{handle,name,total,roots,branches,source,sourceUpdated,hosts:"..."}]
"""
import argparse
import gzip
import json
import os
import sqlite3
import sys
import urllib.request


def parse_json_or(v, dflt):
    if not v:
        return dflt
    try:
        r = json.loads(v)
        return r if isinstance(r, (list, dict)) else dflt
    except Exception:
        return dflt


def load_hosts_from_gz(subdomains_dir, handle):
    p = os.path.join(subdomains_dir, handle + '.txt.gz')
    if not os.path.isfile(p):
        return ''
    try:
        with gzip.open(p, 'rt', encoding='utf-8') as f:
            return f.read()
    except Exception:
        return ''


def export_bundle(args):
    con = sqlite3.connect(args.sqlite)
    con.row_factory = sqlite3.Row
    cur = con.cursor()

    reports = []
    for r in cur.execute('SELECT * FROM reports'):
        d = dict(r)
        d['cve_ids'] = parse_json_or(d.get('cve_ids'), [])
        reports.append(d)
    if args.skip_reports:
        reports = []

    techniques = []
    for r in cur.execute('SELECT source, topic, class_id, path, text, url FROM techniques'):
        techniques.append(dict(r))

    cves = []
    for r in cur.execute('SELECT * FROM cves'):
        d = dict(r)
        # cve_info 补充 fixed/headline/published（如有）
        cves.append(d)
    try:
        info_map = {}
        for r in cur.execute('SELECT id, title, fixed, published FROM cve_info'):
            info_map[r['id']] = r
        for c in cves:
            inf = info_map.get(c['id'])
            if inf:
                c['headline'] = inf['title'] or ''
                c['fixed'] = inf['fixed'] or ''
                c['published'] = inf['published'] or ''
    except Exception:
        pass

    program_assets = []
    if args.subdomains_dir and not args.skip_subdomains:
        for r in cur.execute('SELECT * FROM program_assets ORDER BY total DESC LIMIT ?', (args.max_subs_programs,)):
            d = dict(r)
            hosts = load_hosts_from_gz(args.subdomains_dir, d['handle'])
            if not hosts:
                continue
            branches = d.get('branches')
            try:
                bj = json.loads(branches) if isinstance(branches, str) else branches
            except Exception:
                bj = []
            d['branches'] = bj
            d['roots'] = parse_json_or(d.get('roots'), [])
            d['sourceUpdated'] = d.get('source_updated') or ''
            d['hosts'] = hosts
            program_assets.append(d)

    bundle = {
        'reports': reports,
        'techniques': techniques,
        'cves': cves,
        'programAssets': program_assets,
    }
    raw = json.dumps(bundle, ensure_ascii=False).encode('utf-8')
    with open(args.out, 'wb') as f:
        f.write(raw)
    print(f'Exported to {args.out}: {len(raw)/1e6:.2f} MB; '
          f'reports={len(reports)}, techniques={len(techniques)}, cves={len(cves)}, programAssets={len(program_assets)}')


def http_json(url, method='GET', body=None, token=None):
    data = json.dumps(body).encode('utf-8') if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header('Content-Type', 'application/json')
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    with urllib.request.urlopen(req, timeout=180) as resp:
        return json.loads(resp.read().decode('utf-8'))


def push_bundle(args):
    base = args.base.rstrip('/')
    token = args.token
    if not token and args.username:
        pwd = args.password or os.environ.get('HB_ADMIN_PASSWORD', '')
        lr = http_json(base + '/login', 'POST', {'username': args.username, 'password': pwd})
        token = lr.get('token')
        if not token:
            print('Login failed:', lr, file=sys.stderr)
            sys.exit(2)

    with open(args.bundle, 'r', encoding='utf-8') as f:
        bundle = json.load(f)

    reps = bundle.get('reports') or []
    tech = bundle.get('techniques') or []
    cves = bundle.get('cves') or []
    assets = bundle.get('programAssets') or []

    total_reports = 0
    for i in range(0, len(reps), 400):
        chunk = reps[i:i + 400]
        r = http_json(base + '/business/hexbrain/import', 'POST', {'bundle': {'reports': chunk}}, token)
        if r.get('code') != 200:
            print('Import failed on chunk', i, r, file=sys.stderr)
            sys.exit(3)
        total_reports += len(chunk)
        print(f'pushed reports {total_reports}/{len(reps)}', flush=True)

    if tech:
        # 技术库一次性或按 800 分段追加（首段清空非 PATT 自定义来源可选）
        for i in range(0, len(tech), 800):
            chunk = tech[i:i + 800]
            r = http_json(base + '/business/hexbrain/import', 'POST', {'bundle': {'techniques': chunk}}, token)
            if r.get('code') != 200:
                print('Techniques import failed:', r, file=sys.stderr)
                sys.exit(3)
        print(f'pushed techniques {len(tech)}')

    if cves:
        for i in range(0, len(cves), 500):
            chunk = cves[i:i + 500]
            r = http_json(base + '/business/hexbrain/import', 'POST', {'bundle': {'cves': chunk}}, token)
            if r.get('code') != 200:
                print('CVE import failed:', r, file=sys.stderr)
                sys.exit(3)
        print(f'pushed cves {len(cves)}')

    if assets:
        for a in assets:
            r = http_json(base + '/business/hexbrain/import', 'POST', {'bundle': {'programAssets': [a]}}, token)
            if r.get('code') != 200:
                print('Asset import failed:', a.get('handle'), r, file=sys.stderr)
        print(f'pushed programAssets {len(assets)}')
    print('All bundles pushed successfully.')


def main():
    ap = argparse.ArgumentParser(description='HexBrain data export/import helper for ruoyi')
    sub = ap.add_subparsers(dest='cmd', required=True)

    ep = sub.add_parser('export', help='Export from original HexBrain SQLite')
    ep.add_argument('--sqlite', required=True, help='Path to original data/hexbrain.db')
    ep.add_argument('--out', required=True, help='Output JSON bundle path')
    ep.add_argument('--subdomains-dir', default='', help='Directory containing <handle>.txt.gz from HexBrain')
    ep.add_argument('--max-subs-programs', type=int, default=80)
    ep.add_argument('--skip-reports', action='store_true')
    ep.add_argument('--skip-subdomains', action='store_true')

    pp = sub.add_parser('push', help='Push JSON bundle to ruoyi HTTP import API')
    pp.add_argument('--bundle', required=True)
    pp.add_argument('--base', default='http://127.0.0.1:8080/api')
    pp.add_argument('--token', default='')
    pp.add_argument('--username', default='')
    pp.add_argument('--password', default='')

    args = ap.parse_args()
    if args.cmd == 'export':
        export_bundle(args)
    else:
        push_bundle(args)


if __name__ == '__main__':
    main()
