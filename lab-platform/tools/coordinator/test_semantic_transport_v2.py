from pathlib import Path as P
import sys,json,hashlib,zlib,base64,unittest,io
ROOT=P('.').resolve();COORD=ROOT/'tools/coordinator';sys.path.insert(0,str(COORD))
import semantic_wire_v2 as w,semantic_stream_v2 as r,bounded_semantic_compact as old,bounded_metadata as owner
def build(lines,key,**kw):
 output=[];x=w.Writer(key,output.append,old,**kw)
 for line in lines:x.feed(line)
 x.finish();return output
def decode(frames,key,**kw):return b''.join(w.unpack(frames,key,old,**kw))
def prep(which):
 d=next(P('work/session').glob('R14-*/'+which+'*/result.json'));receipt=json.loads(d.read_bytes());assert receipt['native_observation_qualified'] and not receipt['mathematical_acceptance']
 dr=d.parent;qr=(dr/'query.json').read_bytes();q=json.loads(qr);s=receipt['semantic_inspection'];raw=P(s['stdout']['path']).read_bytes();assert hashlib.sha256(raw).hexdigest()==s['stdout']['sha256'] and len(raw)==s['stdout']['bytes']
 return q,hashlib.sha256(qr).hexdigest().encode(),raw,s
class Checks(unittest.TestCase):
 @classmethod
 def setUpClass(c):
  c.q,c.key,c.raw,c.orig=prep('observe-narrow-conventions-wave02');c.rows=c.raw.splitlines(keepends=True);c.good=build(c.rows,c.key);c.tail=c.good[-1].split(b' ')
 def bad(self,lines,**kw):
  with self.assertRaises((w.Rejected,ValueError)):decode(lines,self.key,**kw)
 def test_01_actual_good_bytes(self):self.assertEqual(decode(self.good,self.key),self.raw)
 def test_02_actual_original_validators(self):
  k=dict(expected_exports=self.q['exports'],expected_scope=self.q['scope_modules'],limits=self.q['limits'])
  a=old.parse_output(self.raw.decode(),**k);b=r.parse_v2_stream(self.good,query_sha=self.key,**k)
  self.assertEqual(a,b);self.assertEqual(old.streaming_digest(b['declarations']),self.orig['semantic_declarations_sha256'])
 def test_03_old_77193_missing_footer(self):
  p=P('.coord/build_exit/B-20261209T140230Z-88011396.stdout');z=p.read_bytes();self.assertEqual(hashlib.sha256(z).hexdigest(),'f2df6fc65bff48b9fccfecd757562ae236c3bfec21794c3fefe46ffd0ba0cc12')
  with self.assertRaisesRegex(w.Rejected,'NO_AUTHENTIC_FOOTER'):build(z.splitlines(keepends=True)[:-1],self.key)
 def test_04_end_required(self):self.bad(self.good[:-1])
 def test_05_extra_trailing_frame(self):self.bad(self.good+[self.good[1]])
 def test_06_incorrect_query(self):self.bad([self.good[0].replace(self.key,b'0'*64)]+self.good[1:])
 def test_07_reordered_sequence(self):self.bad(self.good[:1]+[self.good[1].replace(b'FRAME 0 ',b'FRAME 1 ')]+self.good[2:])
 def test_08_frame_corrupt(self):
  s=self.good[1];p=s.index(b' ',s.index(b' ')+1)+1;self.bad([self.good[0],s[:p]+b'!'+s[p+1:]]+self.good[2:])
 def test_09_hash_tamper(self):
  a=list(self.tail);a[7]=b'0'*64;self.bad(self.good[:-1]+[b' '.join(a)])
 def test_10_raw_exact_boundary(self):
  self.assertEqual(decode(self.good,self.key,decoded=len(self.raw)),self.raw)
  self.bad(self.good,decoded=len(self.raw)-1)
 def test_11_normalized_exact_boundary(self):
  n=int(self.tail[5]);self.assertEqual(decode(self.good,self.key,normalized=n),self.raw);self.bad(self.good,normalized=n-1)
 def test_12_raw_zero(self):self.bad(self.good,decoded=0)
 def test_13_normalized_zero(self):self.bad(self.good,normalized=0)
 def test_14_wire_exact_boundary(self):
  n=len(b''.join(self.good));self.assertEqual(decode(self.good,self.key,wire=n),self.raw);self.bad(self.good,wire=n-1)
 def test_15_no_cap_escalation(self):self.bad(self.good,decoded=w.RAW+1)
 def test_16_no_empty_or_duplicate_footer(self):
  for rows in [[],self.rows[:-1],self.rows+[self.rows[-1]]]:
   with self.assertRaises(w.Rejected):build(rows,self.key)
 def test_17_old_rejection_text_not_row(self):
  with self.assertRaises(w.Rejected):build(self.rows[:-1]+[b'error: FPG_BOUNDED_LIMIT:BATCH_BYTES\n'],self.key)
 def test_18_bad_get_past_newline(self):
  self.bad(self.good+[b'\n'])
 def test_19_codec_eof_and_trailing_even_with_rehashed_frame(self):
  self.assertEqual(len(self.good),3);z=base64.b64decode(self.good[1].split(b' ')[2]);zf=lambda u:b'FPG_SW2_FRAME 0 '+base64.b64encode(u)+b'\n'
  for cand in [z[:-1],z+b'x',z+zlib.compress(b''),bytes([z[0]^4])+z[1:]]:
   a=list(self.tail);a[6]=str(len(cand)).encode();a[9]=hashlib.sha256(cand).hexdigest().encode()+b'\n';self.bad([self.good[0],zf(cand),b' '.join(a)])
 def test_20_unknown_semantic_token(self):
  with self.assertRaises(w.Rejected):build(self.rows[:1]+[b'FPG_FAKE {}\n']+self.rows[1:],self.key)
 def test_21_producer_rejects_no_original_header(self):
  with self.assertRaises(w.Rejected):build(self.rows[1:],self.key)
 def test_22_semantic_tamper_survives_transport_but_fails_original(self):
  vals=list(self.rows);i=next(i for i,l in enumerate(vals) if l.startswith(b'FPG_SEMANTIC_FOOTER_V1 '));prefix,j=vals[i].split(b' ',1);x=json.loads(j);x['complete']=False;vals[i]=prefix+b' '+json.dumps(x,separators=(',',':')).encode()+b'\n'
  made=build(vals,self.key)
  with self.assertRaises(Exception):r.parse_v2_stream(made,query_sha=self.key,expected_exports=self.q['exports'],expected_scope=self.q['scope_modules'],limits=self.q['limits'])
if __name__=='__main__':unittest.main(verbosity=2)
