"""US-057: replay the composed A/B/C demonstration and linked correction/assessment recipes.

No operator credentials required. MISP/registry of the first scenario are explicitly mocked.
The linked scenarios have distinct synthetic fixtures, not one continuous real lab exchange.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir',type=Path,required=True)
    args=parser.parse_args()
    output=args.output_dir.resolve()
    output.mkdir(parents=True,exist_ok=False)
    env={**os.environ,'PYTHONPATH':os.pathsep.join(str(ROOT/p) for p in
          ('.','libs/ztc_auth','libs/ztc_chain','tools/contracts','services/sharing'))}
    # The legacy scenario has an atexit cleanup; collecting unreachable SQLite
    # cycles before interpreter shutdown is necessary until SCRUM-77 is integrated.
    composed="import gc,runpy,sys; sys.argv=['run_first_share.py','--report',sys.argv[1]]; runpy.run_path('tests/e2e/first_share/run_first_share.py',run_name='__main__'); gc.collect()"
    commands=[('A publishes / B verifies and imports / C refused',
               [sys.executable,'-c',composed,str(output/'first-share.json')]),
              ('Tampered content, corrections, reception restart, partner assessments',
               [sys.executable,'-m','pytest','services/sharing/tests/test_receptions.py',
                'services/sharing/tests/test_reception_resume.py','services/sharing/tests/test_recovery.py',
                'services/sharing/tests/test_corrections.py','services/sharing/tests/test_assessments.py',
                'services/sharing/tests/test_assessment_view.py','-q','--tb=no'])]
    report={'story':'US-057','revision':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
            'scope':'Composed services and separate synthetic scenarios; no distributed TLS/MISP demo claimed',
            'steps':[],'five_member_approval':'pending','independent_replay':'pending'}
    for label,command in commands:
        started=time.monotonic()
        result=subprocess.run(command,cwd=ROOT,env=env,capture_output=True,text=True,encoding='utf-8',errors='replace')
        # Export counts and status only; never dump failing request bodies or credentials.
        counts=re.findall(r'\b\d+ (?:passed|failed|skipped|errors?)\b',result.stdout)
        report['steps'].append({'label':label,'returncode':result.returncode,'elapsed_s':round(time.monotonic()-started,3),'counts':counts})
        print(label+': '+('OK' if result.returncode==0 else 'FAILED'),flush=True)
    report['passed']=all(s['returncode']==0 for s in report['steps'])
    recipe=ROOT/'tests/e2e/first_share/run_first_share.py'
    report['first_share_source_sha256']=hashlib.sha256(recipe.read_bytes()).hexdigest()
    (output/'demo.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return 0 if report['passed'] else 1


if __name__=='__main__':raise SystemExit(main())
