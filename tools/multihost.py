"""US-049: render a host-local Compose profile; inspect public network observations."""
from __future__ import annotations
import argparse
import copy
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ROLES = ('a', 'b', 'c', 'd')


def validate(data):
    if set(data) != {'chain_id', 'genesis_sha256', 'validators', 'hosts'}:
        raise ValueError('inventory fields invalid')
    if data['chain_id'] != 20261 or not re.fullmatch('[0-9a-f]{64}', data['genesis_sha256']):
        raise ValueError('chain/genesis invalid')
    if set(data['hosts']) != set(ROLES) or len(data['validators']) != 4:
        raise ValueError('four hosts/validators required')
    for address in data['validators']:
        if not re.fullmatch('0x[0-9a-f]{40}', address):
            raise ValueError('validator address invalid')
    if len(set(data['validators'])) != 4:
        raise ValueError('duplicate validator')
    for host in data['hosts'].values():
        if set(host) != {'address', 'enode_public_key', 'ui_name', 'exchange_name'}:
            raise ValueError('public host fields invalid')
        ip = ipaddress.ip_address(host['address'])
        if ip.version != 4 or ip.is_loopback or ip.is_unspecified:
            raise ValueError('routable IPv4 address required')
        if not re.fullmatch('[0-9a-f]{128}', host['enode_public_key']):
            raise ValueError('public enode key invalid')
        for field in ('ui_name', 'exchange_name'):
            if not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*', host[field]) or host[field].endswith('.localhost'):
                raise ValueError('DNS name invalid for multi-host')
    if data['hosts']['a']['address'] == data['hosts']['b']['address']:
        raise ValueError('A and B require distinct hosts')
    if len({h['enode_public_key'] for h in data['hosts'].values()}) != 4:
        raise ValueError('duplicate enode identity')
    names = [h[k] for h in data['hosts'].values() for k in ('ui_name', 'exchange_name')]
    if len(set(names)) != 8:
        raise ValueError('duplicate DNS name')
    return data


def render(data, host, private_root, genesis, output):
    import hashlib
    validate(data)
    if hashlib.sha256(genesis.read_bytes()).hexdigest() != data['genesis_sha256']:
        raise ValueError('genesis fingerprint mismatch')
    genesis_data = json.loads(genesis.read_text())
    if genesis_data['config']['chainId'] != data['chain_id']:
        raise ValueError('genesis chain ID mismatch')
    # Only Compose interpolation is evaluated; local env files are never read/exported.
    env = {**os.environ, 'RECIPE_TLS_DIR': str(private_root / 'tls')}
    raw = subprocess.check_output(['docker', 'compose', '-f', 'compose.yaml', '-f', 'compose.recipe.yaml',
        'config', '--no-env-resolution', '--format', 'json'], cwd=ROOT, env=env)
    source = json.loads(raw)
    own = f'org-{host}'
    selected = {name: copy.deepcopy(s) for name, s in source['services'].items()
                if name.endswith(own) or (host == 'd' and name == 'admin-tls-init')}
    if host != 'c':
        selected['gateway'] = copy.deepcopy(source['services']['gateway'])
        edge = selected['gateway']
        edge['networks'] = {n: {} for n in ('frontend', f'api-{host}', f'exchange-{host}')}
        edge['networks'][f'exchange-{host}'] = {'aliases': [data['hosts'][host]['exchange_name']]}
        edge['ports'] = [{'target': 8445, 'published': '8445', 'host_ip': data['hosts'][host]['address'], 'protocol': 'tcp'}]
        for volume in edge['volumes']:
            if str(volume.get('target')) == '/etc/nginx/nginx.conf':
                volume['source'] = str(output.resolve() / 'nginx.conf')
        nginx = (ROOT / 'infra/recipe/nginx.conf').read_text(encoding='utf-8')
        for other in ROLES:
            if other != host:
                nginx = re.sub(rf'^\s*(?:org|exchange)-{other}\.localhost org-{other};\n', '', nginx, flags=re.M)
        nginx = re.sub(r'server_name org-a.localhost org-b.localhost org-d.localhost localhost;',
                       f"server_name {data['hosts'][host]['ui_name']} localhost;", nginx)
        nginx = nginx.replace('server_name exchange-a.localhost exchange-b.localhost;',
                              f"server_name {data['hosts'][host]['exchange_name']};")
        nginx = nginx.replace(f'org-{host}.localhost', data['hosts'][host]['ui_name'])
        nginx = nginx.replace(f'exchange-{host}.localhost', data['hosts'][host]['exchange_name'])
    for service in selected.values():
        service.pop('container_name', None)
        if 'env_file' in service:
            service['env_file'] = [{'path': str(ROOT / 'config' / f'{own}.env.example')},
                                   {'path': str(private_root / f'{own}.env'), 'required': True}]
        for volume in service.get('volumes', []):
            if volume['type'] == 'bind':
                src = Path(volume['source'])
                try:
                    rel = src.relative_to(ROOT / '.secrets')
                    volume['source'] = str(private_root / rel)
                except ValueError:
                    pass
    enodes = [f"enode://{h['enode_public_key']}@{h['address']}:30303" for h in data['hosts'].values()]
    selected[f'node-{host}'] = {
        'image': 'hyperledger/besu:26.10.2', 'restart': 'unless-stopped',
        'command': ['--genesis-file=/config/genesis.json', '--data-path=/data', '--node-private-key-file=/keys/key',
                    f"--p2p-host={data['hosts'][host]['address']}", '--p2p-port=30303',
                    '--bootnodes=' + ','.join(enodes), '--min-gas-price=0',
                    '--permissions-nodes-config-file-enabled=true', '--permissions-nodes-config-file=/config/permissions.toml',
                    '--rpc-http-enabled=true', '--rpc-http-host=0.0.0.0', '--rpc-http-api=ETH,NET,QBFT,WEB3',
                    f'--host-allowlist=localhost,127.0.0.1,node-{host}'],
        'ports': [f"{data['hosts'][host]['address']}:30303:30303/tcp", f"{data['hosts'][host]['address']}:30303:30303/udp",
                  '127.0.0.1:8545:8545'],
        'networks': [f'rpc-{host}', 'p2p'],
        'volumes': [f'{output.resolve() / "genesis.json"}:/config/genesis.json:ro',
                    f'{output.resolve() / "permissions.toml"}:/config/permissions.toml:ro',
                    f'{private_root / "validator"}:/keys:ro', f'node-{host}-data:/data']}
    networks = {n for s in selected.values() for n in s.get('networks', [])}
    netcfg = {n: copy.deepcopy(source.get('networks', {}).get(n, {})) for n in networks}
    netcfg[f'exchange-{host}'] = {'internal': False} if host != 'c' else {}
    netcfg[f'rpc-{host}'] = {**netcfg.get(f'rpc-{host}', {}), 'internal': True}
    used = {v['source'] for s in selected.values() for v in s.get('volumes', []) if isinstance(v, dict) and v['type'] == 'volume'}
    volumes = {n: source['volumes'].get(n, {}) for n in used}
    volumes[f'node-{host}-data'] = {}
    profile = {'name': f'ztc-multihost-{host}', 'services': selected, 'networks': netcfg, 'volumes': volumes}
    # No private bytes copied: only explicitly public genesis and generated configuration.
    output.mkdir(parents=True, exist_ok=False)
    (output / 'compose.json').write_text(json.dumps(profile, indent=2), encoding='utf-8')
    (output / 'genesis.json').write_bytes(genesis.read_bytes())
    (output / 'permissions.toml').write_text('nodes-allowlist=' + json.dumps(enodes) + '\n')
    if host != 'c':
        (output / 'nginx.conf').write_text(nginx, encoding='utf-8')


def observe(data, rpc_url):
    validate(data)
    def rpc(method, params):
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode()
        with urllib.request.urlopen(urllib.request.Request(rpc_url, data=body, headers={'Content-Type': 'application/json'}), timeout=5) as response:
            value = json.load(response)
        if 'error' in value:
            raise ValueError('RPC rejected: ' + method)
        return value['result']
    observed = {'chain_id': int(rpc('eth_chainId', []), 16), 'peers': int(rpc('net_peerCount', []), 16),
                'validators': sorted(x.lower() for x in rpc('qbft_getValidatorsByBlockNumber', ['latest'])),
                'genesis_block_hash': rpc('eth_getBlockByNumber', ['0x0', False])['hash']}
    observed['passed'] = observed['chain_id'] == data['chain_id'] and observed['peers'] == 3 and observed['validators'] == sorted(data['validators'])
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['validate', 'render', 'observe'])
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--host', choices=ROLES)
    parser.add_argument('--private-root', type=Path)
    parser.add_argument('--genesis', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--rpc-url', default='http://127.0.0.1:8545')
    args = parser.parse_args()
    try:
        data = validate(json.loads(args.inventory.read_text(encoding='utf-8')))
        if args.action == 'render':
            if not all([args.host, args.private_root, args.genesis, args.output]):
                parser.error('render requires host/private-root/genesis/output')
            render(data, args.host, args.private_root, args.genesis, args.output)
        elif args.action == 'observe':
            result = observe(data, args.rpc_url)
            print(json.dumps(result, indent=2))
            return 0 if result['passed'] else 1
        else:
            print('Inventory valid (configuration only; no live verification)')
        return 0
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError):
        print('Verification failed: inventory, genesis, route or RPC unavailable/inconsistent. See deployment guide.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
