"""Experimental opt-in lossless semantic transport, staged only. No Main/Lean authority.
Preserves the exact LF UTF-8 V1 records; both raw and normalized tapes are bounded.
Canonical deflate stream and ordered frames; the independent original semantic reader remains mandatory.
"""
from __future__ import annotations
import base64, binascii, hashlib, re, struct, zlib
from typing import Iterable
V='P02_SEMANTIC_DEFLATE_TRANSPORT_V2'
WIRE=8<<20
RAW=32<<20
TAPE=64<<20
REC=4<<20
BLOCK=48<<10
ROWS=100000
LZ=b'FPG_SEMANTIC_DECL_LZ_V1 '
HDR=b'FPG_SEMANTIC_HEADER_V1 '
FTR=b'FPG_SEMANTIC_FOOTER_V1 '
TAGS={s.encode() for s in ('FPG_SEMANTIC_HEADER_V1','FPG_SEMANTIC_MODULE_V1','FPG_SEMANTIC_ATOM_V1','FPG_SEMANTIC_ORIGIN_V1','FPG_SEMANTIC_SYMBOL_V1','FPG_SEMANTIC_DECL_V1','FPG_SEMANTIC_DECL_LZ_V1','FPG_SEMANTIC_FOOTER_V1')}
H=re.compile(rb'[0-9a-f]{64}')
U=re.compile(rb'(?:0|[1-9][0-9]{0,8})')
LZROW=re.compile(rb'FPG_SEMANTIC_DECL_LZ_V1 \[([1-9][0-9]{0,7}),"([A-Za-z0-9+/]+={0,2})"\]\n')
class Rejected(ValueError): pass
def check(v,msg):
 if not v:raise Rejected(msg)
def num(x,cap):
 check(U.fullmatch(x) is not None,'INTEGER_SHAPE')
 n=int(x);check(n<=cap,'INTEGER_BUDGET');return n
def hd(x):return hashlib.sha256(x).hexdigest().encode()
def bind(x):
 check(type(x) is bytes and H.fullmatch(x) is not None,'NEED_TRUSTED_QUERY_HASH');return x
def dec64(s):
 try:y=base64.b64decode(s,validate=True)
 except (ValueError,binascii.Error) as ex:raise Rejected('BASE64') from ex
 check(base64.b64encode(y)==s,'BASE64_NONCANONICAL');return y
def checkrow(b,n,footer):
 check(type(b) is bytes and 1<=len(b)<=REC and b.endswith(b'\n') and b.count(b'\n')==1 and b'\r' not in b,'RAW_RECORD_FRAMING')
 tag,sep,body=b[:-1].partition(b' ');check(tag in TAGS and sep and body,'UNKNOWN_SEMANTIC_ROW')
 check((tag==HDR[:-1])==(n==0) and not footer,'HEADER_OR_FOOTER_ORDER')
 return tag==FTR[:-1]
def norm(b,old):
 if b.startswith(LZ):
  m=LZROW.fullmatch(b);check(m is not None,'OLD_CANONICAL_LZ_FORMAT')
  n=num(m[1],REC);c=dec64(m[2]);raw=old._lz_unpack(c,n,REC)
  check(old._lz_pack(raw)==c,'NONCANONICAL_OLD_LZ')
  return b'D'+struct.pack('>I',n)+raw
 return b'L'+struct.pack('>I',len(b))+b

class Writer:
 """Call feed once per original native record, before the V1 aggregate cutoff. May only finish after a true semantic footer."""
 def __init__(self,identity,write,old,wire=WIRE,decoded=RAW,normalized=TAPE):
  check(0<wire<=WIRE and 0<=decoded<=RAW and 0<=normalized<=TAPE,"CONFIG_BOUNDS")
  self.key=bind(identity);self.wire=wire;self.cap=decoded;self.tcap=normalized;self.write=write;self.old=old
  self.e=zlib.compressobj(level=9,wbits=zlib.MAX_WBITS);self.n=self.r=self.t=self.w=self.k=self.z=0;self.footer=self.done=False
  self.rb=hashlib.sha256();self.tb=hashlib.sha256();self.zb=hashlib.sha256();self.pending=bytearray()
  self._line(b'FPG_SW2_BEGIN '+self.key+b' DEFLATE_ZLIB_V1\n')
 def _line(self,x):
  check(self.w+len(x)<=self.wire,'WIRE_BUDGET');self.write(x);self.w+=len(x)
 def _frames(self,x,end=False):
  self.pending.extend(x)
  while len(self.pending)>=BLOCK or (end and self.pending):
   b=bytes(self.pending[:BLOCK]);del self.pending[:len(b)]
   self._line(b'FPG_SW2_FRAME '+str(self.k).encode()+b' '+base64.b64encode(b)+b'\n')
   self.k+=1;self.z+=len(b);self.zb.update(b)
 def feed(self,b):
  check(not self.done and self.n<ROWS and self.r+len(b)<=self.cap,'RAW_BATCH_BUDGET')
  self.footer=checkrow(b,self.n,self.footer);v=norm(b,self.old)
  check(self.t+len(v)<=self.tcap,'NORMALIZED_BUDGET');self.n+=1;self.r+=len(b);self.t+=len(v);self.rb.update(b);self.tb.update(v);self._frames(self.e.compress(v))
 def finish(self):
  check(not self.done and self.footer and self.n>1,'NO_AUTHENTIC_FOOTER');self.done=True
  self._frames(self.e.flush(zlib.Z_FINISH),True)
  vals=[self.key,str(self.k).encode(),str(self.n).encode(),str(self.r).encode(),str(self.t).encode(),str(self.z).encode(),self.rb.hexdigest().encode(),self.tb.hexdigest().encode(),self.zb.hexdigest().encode()]
  self._line(b'FPG_SW2_END '+b' '.join(vals)+b'\n')

def unpack(lines:Iterable[bytes],identity:bytes,old,wire=WIRE,decoded=RAW,normalized=TAPE):
 """Yields exact records only provisionally; caller must exhaust and validate masks/custody and original semantic footer before credit. Bounds are independent; no max_length=0."""
 check(0<wire<=WIRE and 0<=decoded<=RAW and 0<=normalized<=TAPE,"CONFIG_BOUNDS");bind(identity);it=iter(lines);header=next(it,None)
 check(header==b'FPG_SW2_BEGIN '+identity+b' DEFLATE_ZLIB_V1\n','HEADER_BINDING')
 wb=len(header);check(wb<=wire,'WIRE_BUDGET');k=n=raw=tape=zc=0;footer=False;ended=False;short=False
 z=zlib.decompressobj(wbits=zlib.MAX_WBITS);rb=hashlib.sha256();tb=hashlib.sha256();zb=hashlib.sha256()
 p=bytearray()
 def data(x):
  nonlocal n,raw,tape,footer
  check(tape+len(x)<=normalized,'NORMALIZED_BUDGET');tape+=len(x);tb.update(x);p.extend(x);off=0;ans=[]
  while len(p)-off>=5:
   t=bytes(p[off:off+1]);sz=struct.unpack_from('>I',p,off+1)[0];check(t in (b'L',b'D') and 0<sz<=REC,'NORMALIZED_RECORD')
   if len(p)-off-5<sz:break
   row=bytes(p[off+5:off+5+sz]);off+=5+sz
   if t==b'D':
    c=old._lz_pack(row);row=LZ+b'['+str(sz).encode()+b',"'+base64.b64encode(c)+b'"]\n'
   else:check(not row.startswith(LZ),'NONCANONICAL_TAPE_LITERAL_LZ')
   check(n<ROWS and raw+len(row)<=decoded,'RAW_BATCH_BUDGET');footer=checkrow(row,n,footer);n+=1;raw+=len(row);rb.update(row);ans.append(row)
  if off:del p[:off]
  check(len(p)<=REC+4,'INCOMPLETE_RECORD_BUDGET');return ans
 for l in it:
  check(type(l) is bytes and 0<len(l)<=4*BLOCK//3+1000 and l.endswith(b'\n') and l.count(b'\n')==1 and b'\r' not in l,'WIRE_LINE_FRAMING')
  wb+=len(l);check(wb<=wire and not ended,'WIRE_BUDGET_OR_TRAILING')
  parts=l[:-1].split(b' ')
  if parts[0]==b'FPG_SW2_END':
   check(len(parts)==10 and parts[1]==identity and k>0,'END_BINDING')
   a=[num(parts[i],max(normalized,decoded,wire,ROWS)) for i in range(2,7)]
   check(a==[k,n,raw,tape,zc] and parts[7:10]==[rb.hexdigest().encode(),tb.hexdigest().encode(),zb.hexdigest().encode()],'END_COUNTS_OR_DIGEST')
   check(z.eof and not z.unconsumed_tail and not z.unused_data and not p and footer,'MISSING_CODEC_EOF_OR_SEMANTIC_FOOTER')
   ended=True;continue
  check(len(parts)==3 and parts[0]==b'FPG_SW2_FRAME' and num(parts[1],wire)==k and not z.eof and not short,'FRAME_SEQUENCE_OR_TRAILING')
  c=dec64(parts[2]);check(0<len(c)<=BLOCK,'FRAME_SIZE');short=len(c)<BLOCK;k+=1;zc+=len(c);zb.update(c)
  buf=c
  while buf:
   room=normalized-tape;check(room>=0,'NORMALIZED_BUDGET')
   lim=min(64<<10,room+1)
   try:x=z.decompress(buf,lim)
   except zlib.error as ex:raise Rejected('INVALID_DEFLATE') from ex
   check(len(x)<=room and not z.unused_data,'DEFLATE_OVERRUN_OR_TRAILING')
   new=z.unconsumed_tail;check(not new or len(new)<len(buf) or x,'DEFLATE_NO_PROGRESS');buf=new
   yield from data(x)
 check(ended,'NO_END_RECORD')
