from __future__ import annotations
import json,subprocess,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from json_structure_digest import JSONInputError,compare,fingerprint
class DigestTests(unittest.TestCase):
 def setUp(self): self.tmp=tempfile.TemporaryDirectory(prefix="json digest "); self.root=Path(self.tmp.name); self.a=self.root/"a.json"; self.b=self.root/"b.json"
 def tearDown(self): self.tmp.cleanup()
 def write(self,path,text): path.write_text(text,encoding="utf-8")
 def test_ignores_whitespace_and_object_key_order(self):
  self.write(self.a,'{"b":2,"a":{"y":true,"x":"ok"}}'); self.write(self.b,'{ "a" : {"x":"ok", "y": true}, "b":2 }')
  self.assertEqual(fingerprint(self.a)["sha256"],fingerprint(self.b)["sha256"]); self.assertTrue(compare([str(self.a),str(self.b)])["all_equal"])
 def test_array_order_is_preserved(self):
  self.write(self.a,'[1,2]'); self.write(self.b,'[2,1]'); self.assertNotEqual(fingerprint(self.a)["sha256"],fingerprint(self.b)["sha256"])
 def test_duplicate_keys_rejected(self):
  self.write(self.a,'{"a":1,"a":2}')
  with self.assertRaisesRegex(JSONInputError,"duplicate"): fingerprint(self.a)
 def test_nested_duplicate_keys_rejected(self):
  self.write(self.a,'{"outer":{"x":1,"x":2}}')
  with self.assertRaises(JSONInputError): fingerprint(self.a)
 def test_nonstandard_nan_rejected(self):
  self.write(self.a,'{"value":NaN}')
  with self.assertRaisesRegex(JSONInputError,"non-standard"): fingerprint(self.a)
 def test_invalid_json_error_does_not_leak_snippet(self):
  secret="private-value"; self.write(self.a,'{"key":"'+secret+'", bad}')
  with self.assertRaises(JSONInputError) as caught: fingerprint(self.a)
  self.assertNotIn(secret,str(caught.exception))
 def test_invalid_utf8_rejected(self):
  self.a.write_bytes(b'{"x":"\xff"}')
  with self.assertRaisesRegex(JSONInputError,"UTF-8"): fingerprint(self.a)
 def test_utf8_bom_accepted(self):
  self.a.write_bytes(b"\xef\xbb\xbf{\"x\":1}"); self.write(self.b,'{"x": 1}'); self.assertEqual(fingerprint(self.a)["sha256"],fingerprint(self.b)["sha256"])
 def test_report_contains_no_json_values(self):
  secret="SECRET_JSON_CONTENT"; self.write(self.a,'{"value":"'+secret+'"}'); out=json.dumps(fingerprint(self.a)); self.assertNotIn(secret,out)
 def test_read_only(self):
  self.write(self.a,'{"x":1}'); before=self.a.read_bytes(); fingerprint(self.a); self.assertEqual(self.a.read_bytes(),before)
 def test_compare_reports_mismatch_and_errors(self):
  self.write(self.a,'1'); self.write(self.b,'2'); self.assertFalse(compare([str(self.a),str(self.b)])["all_equal"])
  self.assertFalse(compare([str(self.a),str(self.root/"missing")])["ok"])
 def test_cli_compare(self):
  self.write(self.a,'{"a":1,"b":2}'); self.write(self.b,'{"b":2,"a":1}')
  script=str(Path(__file__).resolve().parents[1]/"json_structure_digest.py")
  p=subprocess.run([sys.executable,script,str(self.a),str(self.b),"--format","json"],capture_output=True,text=True,encoding="utf-8")
  self.assertEqual(p.returncode,0,p.stderr); self.assertTrue(json.loads(p.stdout)["all_equal"]); self.assertNotIn('"a": 1',p.stdout)
 def test_cli_missing_file(self):
  script=str(Path(__file__).resolve().parents[1]/"json_structure_digest.py")
  p=subprocess.run([sys.executable,script,str(self.root/"missing")],capture_output=True,text=True,encoding="utf-8",errors="replace"); self.assertEqual(p.returncode,2)
