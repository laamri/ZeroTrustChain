import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import io

from tools.multihost import validate, render, observe


def inventory():
    genesis = b'{"config":{"chainId":20261}}'
    return {'chain_id': 20261, 'genesis_sha256': hashlib.sha256(genesis).hexdigest(),
            'validators': ['0x' + c * 40 for c in '1234'],
            'hosts': {c: {'address': f'192.0.2.{i+10}', 'enode_public_key': c * 128,
                          'ui_name': f'org-{c}.lab.example', 'exchange_name': f'exchange-{c}.lab.example'}
                      for i, c in enumerate('abcd')}}, genesis


class InventoryTests(unittest.TestCase):
    def test_network_observation_accepts_only_matching_chain_peers_and_validators(self):
        data, _ = inventory()
        for failure in (None, 'chain', 'peers', 'validators', 'rpc'):
            def respond(request, **kwargs):
                method=json.loads(request.data)['method']
                values={'eth_chainId':'0x4f25', 'net_peerCount':'0x3',
                        'qbft_getValidatorsByBlockNumber':data['validators'],
                        'eth_getBlockByNumber':{'hash':'0x'+'12'*32}}
                if failure=='chain': values['eth_chainId']='0x1'
                if failure=='peers': values['net_peerCount']='0x2'
                if failure=='validators': values['qbft_getValidatorsByBlockNumber']=[]
                body={'error':{'code':-1}} if failure=='rpc' else {'result':values[method]}
                return io.BytesIO(json.dumps(body).encode())
            with self.subTest(failure=failure), patch('urllib.request.urlopen',side_effect=respond):
                if failure=='rpc':
                    with self.assertRaises(ValueError): observe(data,'http://127.0.0.1:8545')
                else:
                    self.assertEqual(observe(data,'http://127.0.0.1:8545')['passed'],failure is None)

    def test_rejects_shared_ab_host(self):
        data, _ = inventory()
        data['hosts']['b']['address'] = data['hosts']['a']['address']
        with self.assertRaises(ValueError): validate(data)

    def test_rejects_missing_address_private_fields_duplicate_identity(self):
        for mutation in ('address', 'secret', 'identity', 'localhost'):
            data, _ = inventory()
            if mutation == 'address': del data['hosts']['b']['address']
            if mutation == 'secret': data['hosts']['b']['private_key'] = 'forbidden'
            if mutation == 'identity': data['hosts']['b']['enode_public_key'] = data['hosts']['a']['enode_public_key']
            if mutation == 'localhost': data['hosts']['b']['ui_name'] = 'org-b.localhost'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError): validate(data)

    def test_genesis_mismatch_writes_nothing(self):
        data, _ = inventory()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source = root / 'genesis.json'; source.write_text('{}')
            with self.assertRaises(ValueError): render(data, 'a', root/'private', source, root/'output')
            self.assertFalse((root/'output').exists())

    def test_each_profile_only_mounts_own_organization(self):
        data, genesis = inventory()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source = root/'genesis.json'; source.write_bytes(genesis)
            for host in 'abcd':
                with self.subTest(host=host):
                    target=root/host
                    render(data, host, root/'private'/host, source, target)
                    config=json.loads((target/'compose.json').read_text())
                    names=set(config['services'])
                    self.assertIn(f'node-{host}', names)
                    self.assertTrue(config['networks']['rpc-'+host]['internal'])
                    for other in 'abcd':
                        if other == host: continue
                        self.assertFalse(any(n.endswith('org-'+other) or n == 'node-'+other for n in names))
                    for service in config['services'].values():
                        for env in service.get('env_file', []):
                            self.assertIn(f'org-{host}.env', env['path'])
                        for volume in service.get('volumes', []):
                            if isinstance(volume,dict):
                                self.assertFalse(any('org-'+other in volume['source'] for other in 'abd' if other != host))
                    self.assertFalse(any('key' in f.name for f in target.iterdir()))
                    if host != 'c':
                        nginx=(target/'nginx.conf').read_text()
                        self.assertIn(data['hosts'][host]['exchange_name'],nginx)
                        self.assertNotIn('org-b.localhost',nginx)
                        self.assertFalse(config['networks']['exchange-'+host]['internal'])
                    import subprocess
                    subprocess.run(['docker','compose','-f',str(target/'compose.json'),'config',
                                    '--no-env-resolution','--quiet'],check=True,capture_output=True)


if __name__ == '__main__': unittest.main()
