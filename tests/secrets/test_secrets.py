import json, os, stat, tempfile, unittest
from pathlib import Path
from tools.secrets.cli import initialize, check, export_public
class ProvisioningTests(unittest.TestCase):
 def setUp(self): self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)/"vault"
 def tearDown(self): self.tmp.cleanup()
 def test_private_permissions(self):
  initialize(self.root,"A"); self.assertTrue((self.root/"A/private/encryption_private.pem").exists())
  if os.name=="posix":
   self.assertEqual(stat.S_IMODE((self.root/"A/private").stat().st_mode),0o700)
   self.assertEqual(stat.S_IMODE((self.root/"A/private/encryption_private.pem").stat().st_mode),0o600)
 def test_no_overwrite(self):
  first=initialize(self.root,"A"); p=self.root/"A/private/transaction_private.hex"; before=p.read_bytes()
  with self.assertRaises(FileExistsError): initialize(self.root,"A")
  self.assertEqual(p.read_bytes(),before); self.assertEqual(json.loads((self.root/"A/manifest.json").read_text())["org_id"],first["org_id"])
 def test_independent_organization_keys(self):
  a,b=initialize(self.root,"A"),initialize(self.root,"B")
  self.assertNotEqual(a["org_id"],b["org_id"])
  self.assertNotEqual(a["keys"]["encryption"]["fingerprint_sha256"],b["keys"]["encryption"]["fingerprint_sha256"])
  self.assertNotEqual(a["keys"]["request_signing"]["fingerprint_sha256"],b["keys"]["request_signing"]["fingerprint_sha256"])
  self.assertNotEqual(a["generated_publisher_account"],b["generated_publisher_account"])
 def test_public_export_excludes_private_data_and_is_pending(self):
  initialize(self.root,"A"); item=export_public(self.root,["A"],"https://sharing.example.org")["organizations"][0]
  self.assertIsNone(item["publisher_account"]); self.assertEqual(item["status"],"pending")
  rendered=json.dumps(item); self.assertIn("public_key_pem",rendered); self.assertNotIn("PRIVATE KEY-----",rendered)
  self.assertNotIn("generated_publisher_account",rendered); self.assertNotIn("private.hex",rendered)
 def test_https_required(self):
  initialize(self.root,"A")
  with self.assertRaises(ValueError): export_public(self.root,["A"],"http://sharing.example.org")
 def test_missing_or_placeholder_secret_fails(self):
  initialize(self.root,"A"); p=self.root/"A/private/transaction_private.hex"; p.write_text("CHANGE_ME\n")
  self.assertTrue(any("factice" in x for x in check(self.root,["A"])))
  p.unlink(); self.assertTrue(any("absent" in x for x in check(self.root,["A"])))
 def test_uninitialized_organization_fails(self): self.assertTrue(check(self.root,["D"]))
if __name__=="__main__": unittest.main()
