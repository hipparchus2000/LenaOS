#!/usr/bin/env python3
"""Subset Noto faces (OFL, no Liberation) embedded zlib+base64.
Latin Regular/Bold/Italic/BoldItalic, Serif R/B/I, Mono, CJK UI+kana+Hangul KS2350,
Arabic, Hebrew, Thai, Georgian, Armenian, Indic scripts, emoji symbols (DejaVu).
Full CJK/Hangul/colour emoji via /fonts pack or ~/Fonts."""
import base64, pathlib, zlib
from fontTools import subset
ROOT=pathlib.Path(__file__).resolve().parent.parent
DROP="--drop-tables+=GSUB,GPOS,GDEF,kern,hdmx,VDMX,LTSH,gasp,prep,fpgm"
def make(src,unicodes,font_number=0):
 out="/tmp/lenaos-subset.ttf"
 subset.main([src,f"--output-file={out}","--hinting=no","--layout-features=","--name-IDs=","--notdef-outline",DROP,f"--font-number={font_number}","--unicodes="+unicodes])
 raw=pathlib.Path(out).read_bytes(); return raw,base64.b64encode(zlib.compress(raw,9)).decode()
latin=("U+0020-007E,U+00A0-024F,U+0250-02AF,U+02B0-02FF,U+0300-036F,U+0370-03FF,U+0400-052F,U+1E00-1FFF,U+2010-2027,U+2030-205F,U+2070-209F,U+20A0-20BF,U+2100-214F,U+2190-21FF,U+2200-22FF,U+2300-23FF,U+25A0-25FF,U+2605-2606,U+2610-2612,U+263A,U+2660-2667,U+2713-2717,U+2DE0-2DFF,U+A640-A69F,U+FB00-FB06,U+FE00-FE0F,U+FFFD")
style="U+0020-007E,U+00A0-017F,U+0300-036F,U+0370-03FF,U+0400-04FF,U+2010-2027,U+20A0-20BF,U+2190-21FF,U+FFFD"
used=set()
for root in ["system","kernel/src/common/platform"]:
 for p in (ROOT/root).rglob("*"):
  if p.is_file() and p.suffix in (".txt",".html",".rs",".js",".json",".md"):
   for ch in p.read_text(errors="ignore"):
    if ord(ch)>=0x2E80: used.add(ch)
hangul=set()
for b1 in range(0xB0,0xC9):
 for b2 in range(0xA1,0xFF):
  try:
   c=bytes([b1,b2]).decode("euc_kr")
   if "\uac00"<=c<="\ud7a3": hangul.add(c)
  except Exception: pass
cjk="U+3000-303F,U+3040-30FF,U+31F0-31FF,U+1100-11FF,U+3130-318F,U+FF00-FF65,U+FFE0-FFE6,"+",".join(f"U+{ord(c):04X}" for c in sorted(used|hangul))
N="/usr/share/fonts/truetype/noto/"
faces=[
 ("LATIN_B64",N+"NotoSans-Regular.ttf",latin,0),
 ("LATIN_BOLD_B64",N+"NotoSans-Bold.ttf",style,0),
 ("LATIN_ITALIC_B64",N+"NotoSans-Italic.ttf",style,0),
 ("LATIN_BOLDITALIC_B64",N+"NotoSans-BoldItalic.ttf",style,0),
 ("SERIF_B64",N+"NotoSerif-Regular.ttf",style,0),
 ("SERIF_BOLD_B64",N+"NotoSerif-Bold.ttf",style,0),
 ("SERIF_ITALIC_B64",N+"NotoSerif-Italic.ttf",style,0),
 ("MONO_B64",N+"NotoSansMono-Regular.ttf",style,0),
 ("CJK_B64","/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",cjk,0),
 ("ARABIC_B64",N+"NotoSansArabic-Regular.ttf","U+0020,U+00A0,U+0600-06FF,U+0750-077F,U+08A0-08FF,U+FB50-FDFF,U+FDF2,U+FE70-FEFF",0),
 ("HEBREW_B64",N+"NotoSansHebrew-Regular.ttf","U+0020,U+00A0,U+0590-05FF,U+FB1D-FB4F",0),
 ("THAI_B64",N+"NotoSansThai-Regular.ttf","U+0020,U+00A0,U+0E00-0E7F,U+200C-200D,U+25CC",0),
 ("GEORGIAN_B64",N+"NotoSansGeorgian-Regular.ttf","U+0020,U+00A0,U+10A0-10FF,U+2D00-2D2F,U+1C90-1CBF",0),
 ("ARMENIAN_B64",N+"NotoSansArmenian-Regular.ttf","U+0020,U+00A0,U+0530-058F,U+FB13-FB17",0),
 ("DEVANAGARI_B64",N+"NotoSansDevanagari-Regular.ttf","U+0020,U+00A0,U+0900-097F,U+A8E0-A8FF,U+200C-200D,U+25CC",0),
 ("BENGALI_B64",N+"NotoSansBengali-Regular.ttf","U+0020,U+00A0,U+0980-09FF,U+200C-200D,U+25CC",0),
 ("TAMIL_B64",N+"NotoSansTamil-Regular.ttf","U+0020,U+00A0,U+0B80-0BFF,U+200C-200D,U+25CC",0),
 ("TELUGU_B64",N+"NotoSansTelugu-Regular.ttf","U+0020,U+00A0,U+0C00-0C7F,U+200C-200D,U+25CC",0),
 ("KANNADA_B64",N+"NotoSansKannada-Regular.ttf","U+0020,U+00A0,U+0C80-0CFF,U+200C-200D,U+25CC",0),
 ("MALAYALAM_B64",N+"NotoSansMalayalam-Regular.ttf","U+0020,U+00A0,U+0D00-0D7F,U+200C-200D,U+25CC",0),
 ("GUJARATI_B64",N+"NotoSansGujarati-Regular.ttf","U+0020,U+00A0,U+0A80-0AFF,U+200C-200D,U+25CC",0),
 ("GURMUKHI_B64",N+"NotoSansGurmukhi-Regular.ttf","U+0020,U+00A0,U+0A00-0A7F,U+200C-200D,U+25CC",0),
 ("ORIYA_B64",N+"NotoSansOriya-Regular.ttf","U+0020,U+00A0,U+0B00-0B7F,U+200C-200D,U+25CC",0),
 ("SINHALA_B64",N+"NotoSansSinhala-Regular.ttf","U+0020,U+00A0,U+0D80-0DFF,U+200C-200D,U+25CC",0),
 ("EMOJI_B64","/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf","U+0020,U+2600-27BF,U+2B00-2BFF,U+1F000-1FAFF,U+FE0F",0),
]
def wrap(name,b64):
 lines=[b64[i:i+100] for i in range(0,len(b64),100)]
 return f"pub static {name}: &str = concat!(\n"+"\n".join(f'    "{l}",' for l in lines)+"\n);\n"
parts=[]; total=0
for name,src,uni,fn in faces:
 raw,b64=make(src,uni,fn); total+=len(raw); parts.append(wrap(name,b64)); print(name,len(raw))
out="//! GENERATED scripts/gen_vector_font.py Noto OFL + DejaVu emoji symbols. No Liberation.\n"+f"//! total {total} raw bytes, {len(used)} UI CJK, {len(hangul)} Hangul KS.\n\n"+"\n".join(parts)
dest=ROOT/"kernel/src/common/drivers/vesa/font_data.rs"; dest.write_text(out); print("total",total,dest.stat().st_size)
