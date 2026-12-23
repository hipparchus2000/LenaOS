//! Host regression tests for the Rattle round 32 ttf
//! bug merge-backs (kernel/src/common/drivers/vesa/
//! ttf.rs, GUID 5e967284-b37a-51a5-842b-be69b3e3b871).
//! Bugs reproduced pre-fix with overflow-checks on
//! (differential check pins + the NaN-px width
//! subtraction panic), fixed both sides:
//!   - sfnt magic / required tables / table offsets /
//!     unitsPerEm / num_glyphs / num_h / loca format
//!     not validated (JUNK magic parsed; missing
//!     maxp/hhea read header bytes; units 0 gave an
//!     infinite advance);
//!   - cmap gid at/past num_glyphs reported coverage
//!     and a clamped advance; cmap-12 gid addition
//!     could overflow u32;
//!   - composite scale transforms skipped, not
//!     applied; point-matching arguments treated as
//!     a zero offset;
//!   - px unvalidated: NaN px gave a 1x1 bitmap at
//!     (i32::MAX, i32::MAX) and overflowed the width
//!     subtraction, negative px mirrored;
//!   - outline points/contours/composite components/
//!     raster edges uncapped (crafted-font allocation
//!     blow-up); CFF DICT offsets unvalidated (a
//!     1e999 real operand cast to usize::MAX and
//!     overflowed the offset addition);
//!   - load_font_pack_from_disk stopped at the first
//!     file found even when rejected (not reachable
//!     here: boot-disk stub returns None; the Rattle
//!     differential pins the same code shape).
//! Real-font check stays in tests/fonts_rtl_host_test.rs
//! (Noto CJK TTC / Arabic / Hebrew / DejaVu / URW OTF
//! all parse and render after the validation).
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round32_ttf_host_test.rs \
//!     -o /tmp/r32_ttf && /tmp/r32_ttf
//!
//! Boundary method (Jeff): limit-1/limit/limit+1
//! (px 8191/8192/8193, gid at num_glyphs, num_h),
//! seeded-random mutated fonts + cp/px, storage-type
//! extremes (u32::MAX cp/gid), halfway (px 4096).

extern crate alloc;
extern crate self as spin;
pub use spin_stub::Mutex;
pub use std::println;

mod spin_stub {
    pub struct Mutex<T>(std::sync::Mutex<T>);
    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Self {
            Mutex(std::sync::Mutex::new(v))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}
mod browser {
    pub mod image {
        pub fn unzlib(_d: &[u8], _cap: usize) -> Result<Vec<u8>, ()> {
            Err(())
        }
    }
}
mod fs {
    pub mod boot_disk {
        pub fn read_file(_p: &str) -> Option<Vec<u8>> {
            None
        }
        pub fn list_dir(_p: &str) -> Option<Vec<String>> {
            None
        }
        pub fn create_dir(_p: &str) -> Result<(), ()> {
            Err(())
        }
        pub fn is_dir(_p: &str) -> bool {
            false
        }
        pub struct Reader;
        impl Reader {
            pub fn size(&self) -> u64 {
                0
            }
        }
        pub fn open_reader_quiet(_p: &str) -> Option<Reader> {
            None
        }
    }
}
pub mod font_data {
    pub static LATIN_B64: &str = "";
    pub static CJK_B64: &str = "";
    pub static ARABIC_B64: &str = "";
    pub static HEBREW_B64: &str = "";
}
#[path = "../kernel/src/common/drivers/vesa/ttf.rs"]
pub mod ttf;
use ttf::*;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {
        if $cond { unsafe { PASS += 1 } } else {
            unsafe { FAIL += 1 }
            println!("FAIL {}", $name);
        }
    };
}

// Hand-built font builders.
fn p16(v:&mut Vec<u8>,x:u16){v.extend(x.to_be_bytes());}
fn p32(v:&mut Vec<u8>,x:u32){v.extend(x.to_be_bytes());}
fn s16(v:&mut Vec<u8>,x:i16){v.extend(x.to_be_bytes());}
fn table_font(tables:Vec<(&[u8;4],Vec<u8>)>)->Vec<u8>{
    let n=tables.len(); let mut out=Vec::new(); p32(&mut out,0x00010000); p16(&mut out,n as u16);
    out.extend([0u8;6]); let mut off=12+n*16;
    for (tag,data) in &tables { out.extend(*tag); p32(&mut out,0); p32(&mut out,off as u32); p32(&mut out,data.len() as u32); off+=data.len(); }
    for (_,data) in &tables { out.extend(data); } out
}
fn head(units:u16,loca_fmt:i16)->Vec<u8>{let mut v=vec![0u8;54]; v[18..20].copy_from_slice(&units.to_be_bytes()); v[50..52].copy_from_slice(&loca_fmt.to_be_bytes()); v}
fn hhea(num_h:u16)->Vec<u8>{let mut v=vec![0u8;36]; v[34..36].copy_from_slice(&num_h.to_be_bytes()); v}
fn maxp(n:u16)->Vec<u8>{let mut v=vec![0u8;6]; v[4..6].copy_from_slice(&n.to_be_bytes()); v}
fn hmtx(advs:&[u16])->Vec<u8>{let mut v=Vec::new(); for a in advs{p16(&mut v,*a); s16(&mut v,0);} v}
fn cmap_wrap(subs:Vec<Vec<u8>>)->Vec<u8>{
    let mut v=Vec::new(); p16(&mut v,0); p16(&mut v,subs.len() as u16);
    let mut off=4+subs.len()*8;
    for s in &subs{p16(&mut v,3);p16(&mut v,1);p32(&mut v,off as u32);off+=s.len();}
    for s in &subs{v.extend(s);} v
}
fn cmap4(segs:&[(u16,u16,i16,Option<Vec<u16>> )])->Vec<u8>{
    let n=segs.len(); let mut v=Vec::new(); p16(&mut v,4); p16(&mut v,0); p16(&mut v,0);
    p16(&mut v,(n*2) as u16); v.extend([0u8;6]);
    for s in segs{p16(&mut v,s.1);} p16(&mut v,0);
    for s in segs{p16(&mut v,s.0);}
    for s in segs{s16(&mut v,s.2);}
    let range_pos=v.len(); let glyph_pos=range_pos+n*2; let mut gpos=glyph_pos;
    for (i,s) in segs.iter().enumerate(){
        match &s.3{None=>p16(&mut v,0),Some(g)=>{p16(&mut v,(gpos-(range_pos+i*2)) as u16); gpos+=g.len()*2;}}
    }
    for s in segs{if let Some(g)=&s.3{for x in g{p16(&mut v,*x);}}}
    v
}
fn cmap12(groups:&[(u32,u32,u32)])->Vec<u8>{
    let mut v=Vec::new(); p16(&mut v,12); p16(&mut v,0); p32(&mut v,0); p32(&mut v,0); p32(&mut v,groups.len() as u32);
    for g in groups{p32(&mut v,g.0);p32(&mut v,g.1);p32(&mut v,g.2);} v
}
fn simple(contours:Vec<Vec<(i32,i32,bool)>>)->Vec<u8>{
    let mut v=Vec::new(); s16(&mut v,contours.len() as i16); v.extend([0u8;8]);
    let mut end=0usize; for c in &contours{end+=c.len(); p16(&mut v,(end-1) as u16);}
    p16(&mut v,0);
    let mut pts:Vec<(i32,i32,bool)>=Vec::new(); for c in &contours{pts.extend(c);}
    for p in &pts{v.push(if p.2{1}else{0});}
    let mut x=0; for p in &pts{s16(&mut v,(p.0-x) as i16); x=p.0;}
    let mut y=0; for p in &pts{s16(&mut v,(p.1-y) as i16); y=p.1;}
    v
}
fn rect(x0:i32,y0:i32,x1:i32,y1:i32)->Vec<u8>{simple(vec![vec![(x0,y0,true),(x1,y0,true),(x1,y1,true),(x0,y1,true)]])}
// components: (gid, flags_without_more, arg_bytes, scale_bytes)
fn composite(comps:&[(u16,u16,Vec<u8>,Vec<u8>)])->Vec<u8>{
    let mut v=Vec::new(); s16(&mut v,-1); v.extend([0u8;8]);
    for (i,c) in comps.iter().enumerate(){
        let mut f=c.1; if i+1<comps.len(){f|=0x0020;}
        p16(&mut v,f); p16(&mut v,c.0); v.extend(&c.2); v.extend(&c.3);
    } v
}
fn comp_xy(gid:u16,dx:i16,dy:i16)->(u16,u16,Vec<u8>,Vec<u8>){
    let mut a=Vec::new(); s16(&mut a,dx); s16(&mut a,dy); (gid,0x0001|0x0002,a,vec![])
}
fn glyf_font(glyphs:Vec<Vec<u8>>,advs:&[u16],cmap:Vec<u8>,units:u16,loca_fmt:i16)->Vec<u8>{
    glyf_font_ex(glyphs,advs,cmap,units,loca_fmt,None,None)
}
fn glyf_font_ex(glyphs:Vec<Vec<u8>>,advs:&[u16],cmap:Vec<u8>,units:u16,loca_fmt:i16,num_h:Option<u16>,num_glyphs:Option<u16>)->Vec<u8>{
    let mut glyf=Vec::new(); let mut offs=Vec::new();
    for g in &glyphs{offs.push(glyf.len()); glyf.extend(g); if glyf.len()%2==1{glyf.push(0);}}
    offs.push(glyf.len());
    // Pad loca to num_glyphs+1 entries (round 32 parse
    // validates loca size against num_glyphs).
    let ng=num_glyphs.unwrap_or(glyphs.len() as u16) as usize;
    while offs.len()<ng+1{offs.push(glyf.len());}
    let mut loca=Vec::new();
    for o in &offs{if loca_fmt==0{p16(&mut loca,(o/2) as u16);}else{p32(&mut loca,*o as u32);}}
    table_font(vec![(b"head",head(units,loca_fmt)),(b"hhea",hhea(num_h.unwrap_or(advs.len() as u16))),
        (b"maxp",maxp(num_glyphs.unwrap_or(glyphs.len() as u16))),(b"cmap",cmap),
        (b"glyf",glyf),(b"loca",loca),(b"hmtx",hmtx(advs))])
}
fn std_glyf()->Vec<u8>{
    // gid0 notdef rect, gid1 'A' rect 0,0-500,700,
    // gid2 'B' triangle, gid3 space (empty)
    glyf_font(vec![rect(0,0,400,600),rect(0,0,500,700),
        simple(vec![vec![(0,0,true),(500,0,true),(0,700,true)]]),vec![]],
        &[600,600,550,300],cmap_wrap(vec![cmap4(&[(0x20,0x20,-29,None),(0x41,0x42,-64,None),(0xFFFF,0xFFFF,1,None)])]),1000,0)
}
// CFF
fn cff_index(items:&[Vec<u8>])->Vec<u8>{
    if items.is_empty(){return vec![0,0];}
    let mut v=Vec::new(); p16(&mut v,items.len() as u16); v.push(2);
    let mut off=1usize; p16(&mut v,off as u16);
    for it in items{off+=it.len(); p16(&mut v,off as u16);}
    for it in items{v.extend(it);} v
}
fn dict_op(v:&mut Vec<u8>,operands:&[i32],op:&[u8]){for x in operands{v.push(29); v.extend(x.to_be_bytes());} v.extend(op);}
fn cs_nums(v:&mut Vec<u8>,nums:&[i32]){for x in nums{v.push(28); s16(v,*x as i16);}}
fn cs_rect(x:i32,y:i32,w:i32,h:i32)->Vec<u8>{let mut v=Vec::new(); cs_nums(&mut v,&[x,y]); v.push(21); cs_nums(&mut v,&[w,0,0,h,-w,0]); v.push(5); v.push(14); v}
// privates: Vec<local_subrs>; fdselect None=plain (1 private), Some(bytes)=CID
fn cff_table(charstrings:Vec<Vec<u8>>,gsubr:Vec<Vec<u8>>,privates:Vec<Vec<Vec<u8>>>,fdselect:Option<Vec<u8>>)->Vec<u8>{
    cff_table_major(1,charstrings,gsubr,privates,fdselect)
}
fn cff_table_major(major:u8,charstrings:Vec<Vec<u8>>,gsubr:Vec<Vec<u8>>,privates:Vec<Vec<Vec<u8>>>,fdselect:Option<Vec<u8>>)->Vec<u8>{
    let cid=fdselect.is_some();
    // private dicts
    let priv_dicts:Vec<Vec<u8>>=privates.iter().map(|subs|{
        if subs.is_empty(){vec![]}else{let mut d=Vec::new(); dict_op(&mut d,&[6],&[19]); d}
    }).collect();
    let priv_blobs:Vec<Vec<u8>>=privates.iter().zip(&priv_dicts).map(|(subs,d)|{
        let mut b=d.clone(); if !subs.is_empty(){b.extend(cff_index(subs));} b
    }).collect();
    // sizes
    let top_len=if cid{(5+1)+(5+2)+(5+2)}else{(5+1)+(10+1)};
    let top_index_len=cff_index(&[vec![0u8;top_len]]).len();
    let gsubr_len=cff_index(&gsubr).len();
    let cs_len=cff_index(&charstrings).len();
    let fdarray_len=if cid{cff_index(&privates.iter().map(|_|vec![0u8;11]).collect::<Vec<_>>()).len()}else{0};
    let mut pos=4+2+top_index_len+2+gsubr_len;
    let cs_off=pos; pos+=cs_len;
    let mut priv_offs=Vec::new();
    for b in &priv_blobs{priv_offs.push(pos); pos+=b.len();}
    let fdarray_off=pos; pos+=fdarray_len;
    let fdselect_off=pos; // pos+=fds_len;
    let mut top=Vec::new();
    dict_op(&mut top,&[cs_off as i32],&[17]);
    if cid{dict_op(&mut top,&[fdarray_off as i32],&[12,36]); dict_op(&mut top,&[fdselect_off as i32],&[12,37]);}
    else{dict_op(&mut top,&[priv_dicts[0].len() as i32,priv_offs[0] as i32],&[18]);}
    assert_eq!(top.len(),top_len);
    let mut out=vec![major,0,4,4];
    out.extend(cff_index(&[]));
    out.extend(cff_index(&[top]));
    out.extend(cff_index(&[]));
    out.extend(cff_index(&gsubr));
    assert_eq!(out.len(),cs_off);
    out.extend(cff_index(&charstrings));
    for b in &priv_blobs{out.extend(b);}
    if cid{
        let fds:Vec<Vec<u8>>=privates.iter().enumerate().map(|(i,_)|{
            let mut d=Vec::new(); dict_op(&mut d,&[priv_dicts[i].len() as i32,priv_offs[i] as i32],&[18]); d
        }).collect();
        out.extend(cff_index(&fds));
        out.extend(fdselect.unwrap());
    }
    out
}
fn cff_font(cff:Vec<u8>,advs:&[u16],cmap:Vec<u8>,num_glyphs:u16)->Vec<u8>{
    table_font(vec![(b"head",head(1000,0)),(b"hhea",hhea(advs.len() as u16)),(b"maxp",maxp(num_glyphs)),
        (b"cmap",cmap),(b"hmtx",hmtx(advs)),(b"CFF ",cff)])
}
fn std_cff()->Vec<u8>{
    cff_font(cff_table(vec![cs_rect(0,0,400,600),cs_rect(0,0,500,700),vec![14]],vec![],vec![vec![]],None),
        &[600,600,300],cmap_wrap(vec![cmap4(&[(0x20,0x20,-30,None),(0x41,0x41,-64,None),(0xFFFF,0xFFFF,1,None)])]),3)
}

fn cmap_a() -> Vec<u8> {
    cmap_wrap(vec![cmap4(&[(0x41, 0x41, -64, None),
        (0xFFFF, 0xFFFF, 1, None)])])
}
fn cff1(cs: Vec<u8>) -> Vec<u8> {
    cff_font(cff_table(vec![vec![14], cs], vec![], vec![vec![]], None),
        &[600, 600], cmap_a(), 2)
}
fn summ(b: &Option<GlyphBitmap>) -> (u32, u32, i32, i32, u32, usize) {
    match b {
        None => (0, 0, 0, 0, 0, 0),
        Some(g) => (g.w, g.h, g.left, g.top,
            g.alpha.iter().map(|x| *x as u32).sum(), g.alpha.len()),
    }
}
fn rect_sum() -> (u32, u32, i32, i32, u32, usize) { (5, 7, 0, -7, 8925, 35) }


fn main() {
    let f = std_glyf();
    let fc = Face::parse(&f).unwrap();
    let mut junk = f.clone();
    junk[0..4].copy_from_slice(b"JUNK");
    let units0 = glyf_font(vec![vec![], rect(0, 0, 500, 700)],
        &[600, 600], cmap_a(), 0, 0);
    let gid99 = glyf_font_ex(vec![vec![], rect(0, 0, 500, 700)],
        &[600, 700], cmap_wrap(vec![cmap12(&[(0x41, 0x41, 99)])]),
        1000, 0, Some(1), Some(2));
    let gid_ovf = glyf_font_ex(vec![vec![], rect(0, 0, 500, 700)],
        &[600, 600],
        cmap_wrap(vec![cmap12(&[(0x41, 0x43, u32::MAX - 1)])]),
        1000, 0, Some(2), Some(2));
    check!("magic/units/gid validation",
        Face::parse(&junk).is_none()
        && Face::parse(&units0).is_none()
        && Face::parse(&gid99).unwrap().glyph_id(0x41) == 0
        && !Face::parse(&gid99).unwrap().has_glyph(0x41)
        && Face::parse(&gid_ovf).unwrap().glyph_id(0x43) == 0
        && glyph_count(&f) == 4 && !is_cff(&f));
    check!("px validation boundaries",
        fc.advance_px(0x41, 8191.0).is_some()
        && fc.advance_px(0x41, 8192.0).is_some()
        && fc.advance_px(0x41, 8193.0).is_none()
        && fc.advance_px(0x41, 4096.0) == Some(2457.6)
        && fc.advance_px(0x41, -10.0).is_none()
        && fc.advance_px(0x41, f32::NAN).is_none()
        && fc.rasterise(0x41, f32::NAN).is_none()
        && fc.rasterise(0x41, f32::INFINITY).is_none()
        && fc.rasterise(0x41, -10.0).is_none()
        && summ(&fc.rasterise(0x41, 10.0)) == rect_sum());
    // Composite scale applied + point matching.
    let xy = |dx: i16, dy: i16| { let mut a = Vec::new();
        s16(&mut a, dx); s16(&mut a, dy); a };
    let comps = glyf_font(vec![vec![], rect(0, 0, 500, 700),
        composite(&[(1, 0x0001 | 0x0002 | 0x0008, xy(100, 0),
            vec![0x20, 0x00])]),
        composite(&[(1, 0x0001 | 0x0002, xy(0, 0), vec![]),
            (1, 0x0001, xy(2, 0), vec![])])],
        &[600; 4],
        cmap_wrap(vec![cmap4(&[(0x41, 0x42, -63, None),
            (0xFFFF, 0xFFFF, 1, None)])]), 1000, 0);
    let fo = Face::parse(&comps).unwrap();
    check!("composite scale + point match",
        summ(&fo.rasterise(0x41, 10.0)) == (3, 4, 1, -4, 2228, 12)
        && summ(&fo.rasterise(0x42, 10.0)) == (10, 14, 0, -14, 17850, 140));
    // CFF still renders; pack install/status.
    let cf = std_cff();
    check!("cff + pack",
        is_cff(&cf) && glyph_count(&cf) == 3
        && summ(&Face::parse(&cf).unwrap().rasterise(0x41, 10.0))
            == rect_sum()
        && install_font_pack(vec![1, 2, 3]).is_err()
        && install_font_pack(std_glyf()) == Ok(4)
        && font_pack_status() == Some((4, false))
        && embedded_has(0x41)
        && embedded_advance(0x41, 10.0) == Some(6.0)
        && summ(&embedded_rasterise(0x41, 10.0)) == rect_sum()
        && load_font_pack_from_disk().is_none());
    // Seeded random mutated fonts: no panics, bounded.
    let mut seed = 0x1234_5678u32;
    let mut rnd = move || {
        seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; seed
    };
    let mut random_ok = true;
    for _ in 0..500 {
        let mut font = if rnd() % 2 == 0 { std_glyf() } else { std_cff() };
        for _ in 0..(rnd() % 8) {
            let at = (rnd() as usize) % font.len().max(1);
            if at < font.len() { font[at] = rnd() as u8; }
        }
        let cp = [0, 0x41, 0x10FFFF, u32::MAX,
            rnd() % 0x110000][(rnd() % 5) as usize];
        let px = [0.0, 10.0, 8192.0, 8193.0, f32::NAN,
            (rnd() % 20000) as f32 / 100.0][(rnd() % 6) as usize];
        let r = std::panic::catch_unwind(|| {
            if let Some(face) = Face::parse(&font) {
                if let Some(b) = face.rasterise(cp, px) {
                    return b.w <= 512 && b.h <= 512
                        && b.alpha.len() == (b.w * b.h) as usize
                        && b.advance.is_finite();
                }
            }
            true
        });
        if !matches!(r, Ok(true)) { random_ok = false; break; }
    }
    check!("seeded random mutated fonts", random_ok);
    unsafe {
        println!("{}/{} passed", PASS, PASS + FAIL);
        if FAIL > 0 { std::process::exit(1); }
    }
}
