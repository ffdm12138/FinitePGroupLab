"""Explicit versioned source wrapper. Old canonical renderer and logical record generation remain unmodified."""
from pathlib import Path
import hashlib,re
HARD={'schema':'P02_SEMANTIC_DEFLATE_TRANSPORT_V2','wire_max':8388608,'decoded_v1_max':33554432,'normalized_max':67108864,'block_bytes':49152,'semantic_row_max':4194304,'records_max':100000}
def once(src,old,new):
 if src.count(old)!=1:raise ValueError('ORIGINAL_LEAN_ANCHOR_COUNT:'+old[:78])
 return src.replace(old,new)
FINAL='''
def sendLossless (line : String) (used : Nat) : MetaM Nat := do
  let size := line.utf8ByteSize + 1
  if used + size > 8388608 then throwError "FPG_SW2_PHYSICAL_WIRE_BUDGET"
  IO.println line
  return used+size

def finishLossless (s : WireState) (q : String) : MetaM Unit := do
  if s.oldLines.isEmpty || s.oldLines.size != s.tapeLines.size then throwError "FPG_SW2_EMPTY_OUTPUT"
  let mut raw := ByteArray.emptyWithCapacity s.used
  for r in s.oldLines do raw:=raw++r
  let mut tape := ByteArray.emptyWithCapacity s.tapeSize
  for r in s.tapeLines do tape:=tape++r
  if raw.size != s.used || tape.size != s.tapeSize || raw.size>33554432 || tape.size>67108864 then throwError "FPG_SW2_INTERNAL_LENGTH"
  let z:=FPG.SemanticWire2.deflate tape
  if z.size==0 || z.size>8388608 then throwError "FPG_SW2_PHYSICAL_WIRE_BUDGET"
  let mut sent:=0
  sent ← sendLossless ("FPG_SW2_BEGIN "++q++" DEFLATE_ZLIB_V1") sent
  let mut k:=0
  let mut i:=0
  while i<z.size do
    let next:=min z.size (i+49152)
    let framed ← lzBase64 (z.extract i next)
    sent ← sendLossless ("FPG_SW2_FRAME "++toString k++" "++framed) sent
    k:=k+1;i:=next
  let close := String.intercalate " " ["FPG_SW2_END",q,toString k,toString s.oldLines.size,toString raw.size,toString tape.size,toString z.size,
    FPG.SemanticWire2.sha256 raw,FPG.SemanticWire2.sha256 tape,FPG.SemanticWire2.sha256 z]
  discard <| sendLossless close sent
'''
def render_from_v1(v1,query_hash,fragment):
 if not re.fullmatch('[0-9a-f]{64}',query_hash):raise ValueError('V2_CANONICAL_QUERY_HASH')
 s=once(v1,'namespace FPG.BoundedSemanticCompact\n',fragment.rstrip()+'\n\nnamespace FPG.BoundedSemanticCompact\n')
 s=once(s,'structure WireState where\n  used : Nat := 0','structure WireState where\n  used : Nat := 0\n  tapeSize : Nat := 0\n  oldLines : Array ByteArray := #[]\n  tapeLines : Array ByteArray := #[]')
 a='''  if state.used + size > maxBatch then throwError "FPG_BOUNDED_LIMIT:BATCH_BYTES"
  IO.println line
  set { state with used := state.used + size }'''
 b='''  if maxBatch != 8388608 || state.used + size > 33554432 || state.oldLines.size >= 100000 then
    throwError "FPG_SW2_DECODED_BUDGET"
  let oldB := (line ++ "\\n").toUTF8
  let packed := line.startsWith "FPG_SEMANTIC_DECL_LZ_V1 "
  let body := if packed then raw.toUTF8 else oldB
  let tag : UInt8 := if packed then 68 else 76
  let pkt := FPG.SemanticWire2.addU32BE ((ByteArray.emptyWithCapacity (5+body.size)).push tag) (UInt32.ofNat body.size) ++ body
  if body.size > maxRecord || state.tapeSize + pkt.size > 67108864 then throwError "FPG_SW2_NORMALIZED_BUDGET"
  set { state with used := state.used + size, tapeSize := state.tapeSize + pkt.size, oldLines := state.oldLines.push oldB, tapeLines := state.tapeLines.push pkt }'''
 s=once(s,a,b)
 s=once(s,'end FPG.BoundedSemanticCompact\n',FINAL+'\nend FPG.BoundedSemanticCompact\n')
 s=once(s,"  discard <| output.run' {}","  let (_, ws) ← output.run {}\n  FPG.BoundedSemanticCompact.finishLossless ws \""+query_hash+"\"")
 return s
