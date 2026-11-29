# SPDX-License-Identifier: MIT
import hashlib,io,json,tarfile,tempfile,unittest
from pathlib import Path
import ai_payload
class AiPayloadTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.media=self.root/'media';self.media.mkdir();self.rows=[]
  for name in sorted(ai_payload.REQUIRED):
   p=self.root/(name+'.pkg.tar.zst');p.write_bytes(name.encode());self.rows.append({'package_name':name,'package':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()})
  self.report=self.root/'build.json';self.write()
 def tearDown(self):self.tmp.cleanup()
 def write(self):self.report.write_text(json.dumps({'schema':1,'status':'PASS-ai-packages-built','models_included':False,'packages':self.rows}))
 def test_stage_all_validated(self):
  r=ai_payload.stage(self.report,self.media);self.assertEqual(len(r['packages']),3);self.assertTrue((self.media/'ai-inference-service.pkg.tar.zst').exists())
 def test_tampering_has_no_partial_output(self):
  self.rows[-1]['sha256']='0'*64;self.write()
  with self.assertRaises(ValueError):ai_payload.stage(self.report,self.media)
  self.assertEqual(list(self.media.iterdir()),[])
 def test_unknown_or_incomplete(self):
  self.rows.pop();self.write()
  with self.assertRaises(ValueError):ai_payload.stage(self.report,self.media)
 def test_bundled_models_are_rejected(self):
  p=self.root/'enzimos-ai-models.pkg.tar.zst';p.write_bytes(b'weights')
  self.rows.append({'package_name':'enzimos-ai-models','package':str(p),'sha256':hashlib.sha256(b'weights').hexdigest()});self.write()
  with self.assertRaises(ValueError):ai_payload.stage(self.report,self.media)
  data=json.loads(self.report.read_text());data['models_included']=True;self.report.write_text(json.dumps(data))
  with self.assertRaises(ValueError):ai_payload.stage(self.report,self.media)
  self.assertEqual(list(self.media.iterdir()),[])
 def test_streaming_archive_carries_runtime_without_weights(self):
  for name in ('enzimos-dictation','enzimos-streaming-speech'):
   package=self.root/(name+'.pkg.tar.zst')
   self.rows.append({'package_name':name,'package':str(package),'sha256':''})
  Path(self.rows[-2]['package']).write_bytes(b'dictation')
  self.rows[-2]['sha256']=hashlib.sha256(b'dictation').hexdigest()
  package=Path(self.rows[-1]['package'])
  def stage(has_weights):
   with tarfile.open(package,'w') as archive:
    names=['launch', 'enzimos-streaming-speech']
    if has_weights:
     names.append('encoder.onnx')
    for name in names:
     info=tarfile.TarInfo('usr/lib/enzimos-inference/streaming-speech/'+name)
     info.size=1
     archive.addfile(info, io.BytesIO(b'x'))
   self.rows[-1]['sha256']=hashlib.sha256(package.read_bytes()).hexdigest()
   self.write()
   return ai_payload.stage(self.report,self.media)
  with self.assertRaisesRegex(ValueError,'only the runtime'):stage(True)
  self.assertEqual(list(self.media.iterdir()),[])
  self.assertEqual(len(stage(False)['packages']),5)
