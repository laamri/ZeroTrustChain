import json
from pathlib import Path
import tempfile
import unittest
import httpx
from tools.benchmark_lab import Lab, summarize


class BenchmarkTests(unittest.TestCase):
    def test_statistics_count_failures_and_use_nearest_rank(self):
        rows=[{'mode':'misp','success':True,'total_ms':x} for x in range(1,21)]
        rows.append({'mode':'misp','success':False,'total_ms':999})
        summary=summarize(rows)['misp']
        self.assertEqual(summary['failures'],1)
        self.assertEqual(summary['metrics']['total_ms'],{'median':10.5,'p95':19})
        self.assertIsNone(summarize(rows)['registry']['metrics']['total_ms'])

    def test_both_journeys_and_refused_misp_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            key=Path(tmp)/'api-key';key.write_text('synthetic-api-key')
            config={role:{'url':f'https://{role}.test','misp_url':f'https://misp-{role}.test',
                          'misp_key_file':str(key),'org_id':'0x'+'bb'*32} for role in ('a','b')}
            reject=False
            paths=[]
            def handler(request):
                paths.append(request.url.path)
                body=json.loads(request.content) if request.content else None
                path=request.url.path
                if path=='/events/add':
                    if request.url.host=='misp-b.test':self.assertEqual(body['Event']['distribution'],'0')
                    data={'errors':'refused'} if reject else body
                elif path=='/api/v1/sharing/drafts':data={'draft_id':'synthetic'}
                elif path.endswith('/publish'):data={'state':'available','publication_id':'0x'+'12'*32,'version':1}
                elif path.endswith('/receptions'):data={'state':'verified','import_id':'synthetic','verification':{'match':True}}
                elif path.endswith('/import'):data={'state':'imported'}
                else:return httpx.Response(404,json={'code':'NOT_FOUND'})
                return httpx.Response(200,json=data)
            with httpx.Client(transport=httpx.MockTransport(handler)) as client:
                lab=Lab(config,client)
                baseline=lab.event(0,'misp');registered=lab.event(0,'registry')
                self.assertTrue(baseline['success']);self.assertTrue(registered['success'])
                self.assertIn('confirm_ms',registered);self.assertNotIn('confirm_ms',baseline)
                self.assertEqual(paths.count('/events/add'),3)
                reject=True
                self.assertFalse(lab.event(1,'misp')['success'])
                encoded=json.dumps([baseline,registered])
                self.assertNotIn('synthetic-api-key',encoded)
                self.assertNotIn('https://',encoded)


if __name__=='__main__':unittest.main()
