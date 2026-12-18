"""US-053: stop/rejoin one validator in a new, isolated local QBFT project.

Never targets the existing ztc-besu project. Private generated keys remain under
.secrets/resilience/<random-run>. Only this run's Compose resources are removed.
"""
import argparse
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import secrets
import socket
import subprocess
import time
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[1]


def run_recipe(report):
    identifier='ztc-fault-'+secrets.token_hex(5)
    folder=(ROOT/'.secrets/resilience'/identifier).resolve()
    if not folder.is_relative_to(ROOT.resolve()) or folder.exists():
        raise ValueError('Unsafe/non-new recipe directory')
    folder.mkdir(parents=True,mode=0o700)
    spec=importlib.util.spec_from_file_location('isolated_besu',ROOT/'infra/besu/scripts/besu_network.py')
    network=importlib.util.module_from_spec(spec);spec.loader.exec_module(network)
    ports=[]
    for _ in range(4):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0));ports.append(sock.getsockname()[1])
    if len(set(ports))!=4: raise ValueError('Ephemeral port collision; retry with a new run')
    # Pick an isolated subnet; Docker refuses overlap instead of modifying another network.
    subnet=f'172.29.{secrets.randbelow(200)+20}'
    text=(ROOT/'infra/besu/docker-compose.yml').read_text(encoding='utf-8')
    text=text.replace('ztc-besu',identifier).replace('172.30.40',subnet)
    for i,node in enumerate(network.NODES):
        letter=node[-1].upper()
        text=text.replace(f'${{NODE_{letter}_RPC_PORT:-{8545+i}}}',str(ports[i]))
    network.COMPOSE_FILE=folder/'compose.yml';network.COMPOSE_FILE.write_text(text,encoding='utf-8')
    network.GENERATED=folder/'generated';network.NETWORK_ENV=network.GENERATED/'network.env'
    network.NETWORK_JSON=network.GENERATED/'network.json'
    network.NODE_IPS={n:f'{subnet}.{11+i}' for i,n in enumerate(network.NODES)}
    network.RPC_PORTS=dict(zip(network.NODES,ports))
    network.DOCKER_NETWORK=identifier+'-net'
    result={'story':'US-053','revision':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
            'topology':'Four real Besu 26.10.2 QBFT containers on ONE Docker host; no administrative independence',
            'multi_host':False,'passed':False,'observations':[],'cleanup':'pending'}
    begin=time.monotonic()
    def record(action,**values):
        result['observations'].append({'action':action,'elapsed_s':round(time.monotonic()-begin,3),
            'at':datetime.now(timezone.utc).isoformat(),**values})
        print(action,flush=True)
    try:
        network.cmd_generate(SimpleNamespace(force=False))
        network.compose('up','-d')
        baseline=network.check_network(require_tx=False)
        result['baseline']=baseline
        record('four validators connected; same genesis and progressing blocks')
        network.compose('stop','node-d')
        start=int(network.rpc(network.node_url('node-a'),'eth_blockNumber'),16)
        deadline=time.monotonic()+45
        end=start
        while time.monotonic()<deadline and end<=start:
            time.sleep(2)
            end=int(network.rpc(network.node_url('node-a'),'eth_blockNumber'),16)
        if end<=start: raise RuntimeError('No block progress with one validator stopped')
        record('one validator stopped; remaining three progress',block_before=start,block_after=end)
        validators=network.rpc(network.node_url('node-a'),'qbft_getValidatorsByBlockNumber',['latest'])
        if sorted(x.lower() for x in validators)!=baseline['validators']:
            raise RuntimeError('Validator set changed unexpectedly')
        network.compose('start','node-d')
        recovered=network.check_network(require_tx=False)
        record('four validators rejoined; common recent block verified')
        result['recovered']=recovered;result['passed']=True
    except BaseException as error:
        result['failure_type']=type(error).__name__
        record('recipe failed; no guarantee claimed')
    finally:
        # Compose file and random project name are this invocation's own artifacts.
        if network.NETWORK_ENV.exists():
            cleanup=subprocess.run(['docker','compose','-f',str(network.COMPOSE_FILE),
                                    '--env-file',str(network.NETWORK_ENV),'-p',identifier,'down','--volumes'],
                                   capture_output=True)
            result['cleanup']='removed own containers/networks/volumes' if cleanup.returncode==0 else 'incomplete; inspect isolated project'
        report.parent.mkdir(parents=True,exist_ok=True)
        report.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    return 0 if result['passed'] and result['cleanup'].startswith('removed') else 1


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True)
    raise SystemExit(run_recipe(parser.parse_args().report))
