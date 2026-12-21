// LENAOS-LINK: 4fbe157b-02ce-5c3d-be40-5a9f4de38597 component=vp8 area=vp8
//! VP8 decoding (RFC 6386), in-tree, no external crates:
//! key frames (lossy WebP, Stage 76) and inter frames
//! (WebM video). Boolean entropy decoder, segmentation /
//! loop-filter / quantiser header, per-macroblock intra
//! prediction modes (16x16 and 4x4 B_PRED), inter prediction
//! against the last / golden / altref reference frames
//! (nearest / near / zero / new / split motion vectors,
//! sign bias, sixtap or bilinear sub-pixel interpolation by
//! bitstream version), DCT coefficient tokens in 1/2/4/8
//! token partitions, dequantisation, inverse WHT (Y2) +
//! inverse DCT, normal/simple loop filter, and YUV 4:2:0 to
//! RGB with libwebp-style fancy chroma upsampling.
//! `decode_vp8` decodes a single key frame (WebP); the
//! stateful `Vp8Decoder` decodes a whole stream, holding
//! the reference frames and the persistent probability /
//! segmentation / loop-filter-delta state between frames.
//! The ALPH chunk (raw or VP8L-compressed alpha) is applied
//! by the caller in image.rs via `decode_alpha`.
//!
//! Probability tables are the RFC 6386 constants: coefficient
//! update probabilities (13.4), default coefficient
//! probabilities (13.5) and key-frame sub-block mode
//! probabilities (11.5), indexed [block type][band][context]
//! [token node] / [above mode][left mode][tree node]. Block
//! types: 0 = luma with Y2, 1 = Y2, 2 = chroma, 3 = luma
//! B_PRED (the order the tables are laid out in).
//!
//! Caps match image.rs: each dimension <= 4096, <= 1M pixels.

use alloc::vec;
use alloc::vec::Vec;

use super::image::{check_dims, decode_vp8l_sized, Image};

// ---- RFC 6386 section 13.4: coeff_update_probs ----
#[rustfmt::skip]
static COEFF_UPDATE_PROBS: [[[u8; 11]; 3]; 32] = [
    // type 0
    [[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[176,246,255,255,255,255,255,255,255,255,255],[223,241,252,255,255,255,255,255,255,255,255],[249,253,253,255,255,255,255,255,255,255,255]],
    [[255,244,252,255,255,255,255,255,255,255,255],[234,254,254,255,255,255,255,255,255,255,255],[253,255,255,255,255,255,255,255,255,255,255]],
    [[255,246,254,255,255,255,255,255,255,255,255],[239,253,254,255,255,255,255,255,255,255,255],[254,255,254,255,255,255,255,255,255,255,255]],
    [[255,248,254,255,255,255,255,255,255,255,255],[251,255,254,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[255,253,254,255,255,255,255,255,255,255,255],[251,254,254,255,255,255,255,255,255,255,255],[254,255,254,255,255,255,255,255,255,255,255]],
    [[255,254,253,255,254,255,255,255,255,255,255],[250,255,254,255,254,255,255,255,255,255,255],[254,255,255,255,255,255,255,255,255,255,255]],
    [[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    // type 1
    [[217,255,255,255,255,255,255,255,255,255,255],[225,252,241,253,255,255,254,255,255,255,255],[234,250,241,250,253,255,253,254,255,255,255]],
    [[255,254,255,255,255,255,255,255,255,255,255],[223,254,254,255,255,255,255,255,255,255,255],[238,253,254,254,255,255,255,255,255,255,255]],
    [[255,248,254,255,255,255,255,255,255,255,255],[249,254,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[255,253,255,255,255,255,255,255,255,255,255],[247,254,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[255,253,254,255,255,255,255,255,255,255,255],[252,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[255,254,254,255,255,255,255,255,255,255,255],[253,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[255,254,253,255,255,255,255,255,255,255,255],[250,255,255,255,255,255,255,255,255,255,255],[254,255,255,255,255,255,255,255,255,255,255]],
    [[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    // type 2
    [[186,251,250,255,255,255,255,255,255,255,255],[234,251,244,254,255,255,255,255,255,255,255],[251,251,243,253,254,255,254,255,255,255,255]],
    [[255,253,254,255,255,255,255,255,255,255,255],[236,253,254,255,255,255,255,255,255,255,255],[251,253,253,254,254,255,255,255,255,255,255]],
    [[255,254,254,255,255,255,255,255,255,255,255],[254,254,254,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[255,254,255,255,255,255,255,255,255,255,255],[254,254,255,255,255,255,255,255,255,255,255],[254,255,255,255,255,255,255,255,255,255,255]],
    [[255,255,255,255,255,255,255,255,255,255,255],[254,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    // type 3
    [[248,255,255,255,255,255,255,255,255,255,255],[250,254,252,254,255,255,255,255,255,255,255],[248,254,249,253,255,255,255,255,255,255,255]],
    [[255,253,253,255,255,255,255,255,255,255,255],[246,253,253,255,255,255,255,255,255,255,255],[252,254,251,254,254,255,255,255,255,255,255]],
    [[255,254,252,255,255,255,255,255,255,255,255],[248,254,253,255,255,255,255,255,255,255,255],[253,255,254,254,255,255,255,255,255,255,255]],
    [[255,251,254,255,255,255,255,255,255,255,255],[245,251,254,255,255,255,255,255,255,255,255],[253,253,254,255,255,255,255,255,255,255,255]],
    [[255,251,253,255,255,255,255,255,255,255,255],[252,253,254,255,255,255,255,255,255,255,255],[255,254,255,255,255,255,255,255,255,255,255]],
    [[255,252,255,255,255,255,255,255,255,255,255],[249,255,254,255,255,255,255,255,255,255,255],[255,255,254,255,255,255,255,255,255,255,255]],
    [[255,255,253,255,255,255,255,255,255,255,255],[250,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
    [[255,255,255,255,255,255,255,255,255,255,255],[254,255,255,255,255,255,255,255,255,255,255],[255,255,255,255,255,255,255,255,255,255,255]],
];

// ---- RFC 6386 section 13.5: default coeff_probs ----
#[rustfmt::skip]
static DEFAULT_COEFF_PROBS: [[[u8; 11]; 3]; 32] = [
    // type 0
    [[128,128,128,128,128,128,128,128,128,128,128],[128,128,128,128,128,128,128,128,128,128,128],[128,128,128,128,128,128,128,128,128,128,128]],
    [[253,136,254,255,228,219,128,128,128,128,128],[189,129,242,255,227,213,255,219,128,128,128],[106,126,227,252,214,209,255,255,128,128,128]],
    [[1,98,248,255,236,226,255,255,128,128,128],[181,133,238,254,221,234,255,154,128,128,128],[78,134,202,247,198,180,255,219,128,128,128]],
    [[1,185,249,255,243,255,128,128,128,128,128],[184,150,247,255,236,224,128,128,128,128,128],[77,110,216,255,236,230,128,128,128,128,128]],
    [[1,101,251,255,241,255,128,128,128,128,128],[170,139,241,252,236,209,255,255,128,128,128],[37,116,196,243,228,255,255,255,128,128,128]],
    [[1,204,254,255,245,255,128,128,128,128,128],[207,160,250,255,238,128,128,128,128,128,128],[102,103,231,255,211,171,128,128,128,128,128]],
    [[1,152,252,255,240,255,128,128,128,128,128],[177,135,243,255,234,225,128,128,128,128,128],[80,129,211,255,194,224,128,128,128,128,128]],
    [[1,1,255,128,128,128,128,128,128,128,128],[246,1,255,128,128,128,128,128,128,128,128],[255,128,128,128,128,128,128,128,128,128,128]],
    // type 1 (Y2)
    [[198,35,237,223,193,187,162,160,145,155,62],[131,45,198,221,172,176,220,157,252,221,1],[68,47,146,208,149,167,221,162,255,223,128]],
    [[1,149,241,255,221,224,255,255,128,128,128],[184,141,234,253,222,220,255,199,128,128,128],[81,99,181,242,176,190,249,202,255,255,128]],
    [[1,129,232,253,214,197,242,196,255,255,128],[99,121,210,250,201,198,255,202,128,128,128],[23,91,163,242,170,187,247,210,255,255,128]],
    [[1,200,246,255,234,255,128,128,128,128,128],[109,178,241,255,231,245,255,255,128,128,128],[44,130,201,253,205,192,255,255,128,128,128]],
    [[1,132,239,251,219,209,255,165,128,128,128],[94,136,225,251,218,190,255,255,128,128,128],[22,100,174,245,186,161,255,199,128,128,128]],
    [[1,182,249,255,232,235,128,128,128,128,128],[124,143,241,255,227,234,128,128,128,128,128],[35,77,181,251,193,211,255,205,128,128,128]],
    [[1,157,247,255,236,231,255,255,128,128,128],[121,141,235,255,225,227,255,255,128,128,128],[45,99,188,251,195,217,255,224,128,128,128]],
    [[1,1,251,255,213,255,128,128,128,128,128],[203,1,248,255,255,128,128,128,128,128,128],[137,1,177,255,224,255,128,128,128,128,128]],
    // type 2 (chroma)
    [[253,9,248,251,207,208,255,192,128,128,128],[175,13,224,243,193,185,249,198,255,255,128],[73,17,171,221,161,179,236,167,255,234,128]],
    [[1,95,247,253,212,183,255,255,128,128,128],[239,90,244,250,211,209,255,255,128,128,128],[155,77,195,248,188,195,255,255,128,128,128]],
    [[1,24,239,251,218,219,255,205,128,128,128],[201,51,219,255,196,186,128,128,128,128,128],[69,46,190,239,201,218,255,228,128,128,128]],
    [[1,191,251,255,255,128,128,128,128,128,128],[223,165,249,255,213,255,128,128,128,128,128],[141,124,248,255,255,128,128,128,128,128,128]],
    [[1,16,248,255,255,128,128,128,128,128,128],[190,36,230,255,236,255,128,128,128,128,128],[149,1,255,128,128,128,128,128,128,128,128]],
    [[1,226,255,128,128,128,128,128,128,128,128],[247,192,255,128,128,128,128,128,128,128,128],[240,128,255,128,128,128,128,128,128,128,128]],
    [[1,134,252,255,255,128,128,128,128,128,128],[213,62,250,255,255,128,128,128,128,128,128],[55,93,255,128,128,128,128,128,128,128,128]],
    [[128,128,128,128,128,128,128,128,128,128,128],[128,128,128,128,128,128,128,128,128,128,128],[128,128,128,128,128,128,128,128,128,128,128]],
    // type 3 (luma B_PRED)
    [[202,24,213,235,186,191,220,160,240,175,255],[126,38,182,232,169,184,228,174,255,187,128],[61,46,138,219,151,178,240,170,255,216,128]],
    [[1,112,230,250,199,191,247,159,255,255,128],[166,109,228,252,211,215,255,174,128,128,128],[39,77,162,232,172,180,245,178,255,255,128]],
    [[1,52,220,246,198,199,249,220,255,255,128],[124,74,191,243,183,193,250,221,255,255,128],[24,71,130,219,154,170,243,182,255,255,128]],
    [[1,182,225,249,219,240,255,224,128,128,128],[149,150,226,252,216,205,255,171,128,128,128],[28,108,170,242,183,194,254,223,255,255,128]],
    [[1,81,230,252,204,203,255,192,128,128,128],[123,102,209,247,188,196,255,233,128,128,128],[20,95,153,243,164,173,255,203,128,128,128]],
    [[1,222,248,255,216,213,128,128,128,128,128],[168,175,246,252,235,205,255,255,128,128,128],[47,116,215,255,211,212,255,255,128,128,128]],
    [[1,121,236,253,212,214,255,255,128,128,128],[141,84,213,252,201,202,255,219,128,128,128],[42,80,160,240,162,185,255,205,128,128,128]],
    [[1,1,255,128,128,128,128,128,128,128,128],[244,1,255,128,128,128,128,128,128,128,128],[238,1,255,128,128,128,128,128,128,128,128]],
];

// ---- RFC 6386 section 11.5: kf_bmode_prob [above][left][node] ----
#[rustfmt::skip]
static KF_BMODE_PROB: [[[u8; 9]; 10]; 10] = [
    [[231,120,48,89,115,113,120,152,112],[152,179,64,126,170,118,46,70,95],[175,69,143,80,85,82,72,155,103],[56,58,10,171,218,189,17,13,152],[144,71,10,38,171,213,144,34,26],[114,26,17,163,44,195,21,10,173],[121,24,80,195,26,62,44,64,85],[170,46,55,19,136,160,33,206,71],[63,20,8,114,114,208,12,9,226],[81,40,11,96,182,84,29,16,36]],
    [[134,183,89,137,98,101,106,165,148],[72,187,100,130,157,111,32,75,80],[66,102,167,99,74,62,40,234,128],[41,53,9,178,241,141,26,8,107],[104,79,12,27,217,255,87,17,7],[74,43,26,146,73,166,49,23,157],[65,38,105,160,51,52,31,115,128],[87,68,71,44,114,51,15,186,23],[47,41,14,110,182,183,21,17,194],[66,45,25,102,197,189,23,18,22]],
    [[88,88,147,150,42,46,45,196,205],[43,97,183,117,85,38,35,179,61],[39,53,200,87,26,21,43,232,171],[56,34,51,104,114,102,29,93,77],[107,54,32,26,51,1,81,43,31],[39,28,85,171,58,165,90,98,64],[34,22,116,206,23,34,43,166,73],[68,25,106,22,64,171,36,225,114],[34,19,21,102,132,188,16,76,124],[62,18,78,95,85,57,50,48,51]],
    [[193,101,35,159,215,111,89,46,111],[60,148,31,172,219,228,21,18,111],[112,113,77,85,179,255,38,120,114],[40,42,1,196,245,209,10,25,109],[100,80,8,43,154,1,51,26,71],[88,43,29,140,166,213,37,43,154],[61,63,30,155,67,45,68,1,209],[142,78,78,16,255,128,34,197,171],[41,40,5,102,211,183,4,1,221],[51,50,17,168,209,192,23,25,82]],
    [[125,98,42,88,104,85,117,175,82],[95,84,53,89,128,100,113,101,45],[75,79,123,47,51,128,81,171,1],[57,17,5,71,102,57,53,41,49],[115,21,2,10,102,255,166,23,6],[38,33,13,121,57,73,26,1,85],[41,10,67,138,77,110,90,47,114],[101,29,16,10,85,128,101,196,26],[57,18,10,102,102,213,34,20,43],[117,20,15,36,163,128,68,1,26]],
    [[138,31,36,171,27,166,38,44,229],[67,87,58,169,82,115,26,59,179],[63,59,90,180,59,166,93,73,154],[40,40,21,116,143,209,34,39,175],[57,46,22,24,128,1,54,17,37],[47,15,16,183,34,223,49,45,183],[46,17,33,183,6,98,15,32,183],[65,32,73,115,28,128,23,128,205],[40,3,9,115,51,192,18,6,223],[87,37,9,115,59,77,64,21,47]],
    [[104,55,44,218,9,54,53,130,226],[64,90,70,205,40,41,23,26,57],[54,57,112,184,5,41,38,166,213],[30,34,26,133,152,116,10,32,134],[75,32,12,51,192,255,160,43,51],[39,19,53,221,26,114,32,73,255],[31,9,65,234,2,15,1,118,73],[88,31,35,67,102,85,55,186,85],[56,21,23,111,59,205,45,37,192],[55,38,70,124,73,102,1,34,98]],
    [[102,61,71,37,34,53,31,243,192],[69,60,71,38,73,119,28,222,37],[68,45,128,34,1,47,11,245,171],[62,17,19,70,146,85,55,62,70],[75,15,9,9,64,255,184,119,16],[37,43,37,154,100,163,85,160,1],[63,9,92,136,28,64,32,201,85],[86,6,28,5,64,255,25,248,1],[56,8,17,132,137,255,55,116,128],[58,15,20,82,135,57,26,121,40]],
    [[164,50,31,137,154,133,25,35,218],[51,103,44,131,131,123,31,6,158],[86,40,64,135,148,224,45,183,128],[22,26,17,131,240,154,14,1,209],[83,12,13,54,192,255,68,47,28],[45,16,21,91,64,222,7,1,197],[56,21,39,155,60,138,23,102,213],[85,26,85,85,128,128,32,146,171],[18,11,7,63,144,171,4,4,246],[35,27,10,146,174,171,12,26,128]],
    [[190,80,35,99,180,80,126,54,45],[85,126,47,87,176,51,41,20,32],[101,75,128,139,118,146,116,128,85],[56,41,15,176,236,85,37,9,62],[146,36,19,30,171,255,97,27,20],[71,30,17,119,118,255,17,18,138],[101,38,60,138,55,70,43,26,142],[138,45,61,62,219,1,81,188,64],[32,41,20,117,151,142,20,21,163],[112,19,12,61,195,128,48,4,24]],
];

#[rustfmt::skip]
static DC_TABLE: [i32; 128] = [
    4,5,6,7,8,9,10,10,11,12,13,14,15,16,17,17,18,19,20,20,21,21,22,22,23,23,
    24,25,25,26,27,28,29,30,31,32,33,34,35,36,37,37,38,39,40,41,42,43,44,45,46,46,
    47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,
    73,74,75,76,76,77,78,79,80,81,82,83,84,85,86,87,88,89,91,93,95,96,98,100,101,102,
    104,106,108,110,112,114,116,118,122,124,126,128,130,132,134,136,138,140,143,145,148,151,154,157,
];
#[rustfmt::skip]
static AC_TABLE: [i32; 128] = [
    4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,
    30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,
    56,57,58,60,62,64,66,68,70,72,74,76,78,80,82,84,86,88,90,92,94,96,98,100,102,104,
    106,108,110,112,114,116,119,122,125,128,131,134,137,140,143,146,149,152,155,158,161,164,167,170,173,177,
    181,185,189,193,197,201,205,209,213,217,221,225,229,234,239,245,249,254,259,264,269,274,279,284,
];

static ZIGZAG: [usize; 16] = [0, 1, 4, 8, 5, 2, 3, 6, 9, 12, 13, 10, 7, 11, 14, 15];
static BANDS: [usize; 16] = [0, 1, 2, 3, 6, 4, 5, 6, 6, 6, 6, 6, 6, 6, 6, 7];
// Token tree: leaves are -token (0=EOB, 1=ZERO, 2..5=ONE..FOUR,
// 6..11=CAT1..CAT6).
static TOKEN_TREE: [i32; 22] = [
    0, 2, -1, 4, -2, 6, 8, 12, -3, 10, -4, -5, 14, 16, -6, -7, 18, 20, -8, -9, -10, -11,
];
static CAT_BASE: [i32; 6] = [5, 7, 11, 19, 35, 67];
static CAT_PROBS: [&[u8]; 6] = [
    &[159],
    &[165, 145],
    &[173, 148, 140],
    &[176, 155, 140, 135],
    &[180, 157, 141, 134, 130],
    &[254, 254, 243, 230, 196, 177, 153, 140, 133, 130, 129],
];

// Luma/chroma prediction modes.
const DC_PRED: u8 = 0;
const V_PRED: u8 = 1;
const H_PRED: u8 = 2;
const TM_PRED: u8 = 3;
const B_PRED: u8 = 4;

// Reference frames (RFC 6386 section 16): 0 = intra (no
// reference), then last / golden / altref.
const REF_INTRA: u8 = 0;
const REF_LAST: u8 = 1;
const REF_GOLDEN: u8 = 2;
const REF_ALTREF: u8 = 3;

// Inter macroblock modes (section 16.2), in mv_ref tree
// leaf order for our tree walker (leaf = -mode).
const MV_ZERO: u8 = 0;
const MV_NEAREST: u8 = 1;
const MV_NEAR: u8 = 2;
const MV_NEW: u8 = 3;
const MV_SPLIT: u8 = 4;
const MV_NONE: u8 = 255; // intra macroblock

// Section 16.3: mv_ref tree probabilities by census count
// (zero / nearest / near / split), counts 0..=5.
static MODE_CONTEXTS: [[u8; 4]; 6] = [
    [7, 1, 1, 143],
    [14, 18, 14, 107],
    [135, 64, 57, 68],
    [60, 56, 128, 65],
    [159, 134, 128, 34],
    [234, 188, 128, 28],
];
// Section 16.4: split partition / subblock mode probs.
static MV_PARTITION_PROBS: [u8; 3] = [110, 111, 150];
static SUB_MV_REF_PROBS: [[u8; 3]; 5] = [
    [147, 136, 18],
    [106, 145, 1],
    [179, 121, 1],
    [223, 1, 34],
    [208, 1, 1],
];
// Section 16.1: intra mode probs in inter frames (defaults;
// ymode / uv_mode are updatable and persistent), and the
// fixed B_PRED subblock mode probs for inter frames.
static DEFAULT_YMODE_PROBS: [u8; 4] = [112, 86, 140, 37];
static DEFAULT_UV_MODE_PROBS: [u8; 3] = [162, 101, 204];
static INTER_BMODE_PROBS: [u8; 9] = [120, 90, 79, 133, 87, 85, 80, 111, 151];

// Section 17.2: motion-vector probability defaults and
// update probabilities, [row, column][19].
static DEFAULT_MV_PROBS: [[u8; 19]; 2] = [
    [162, 128, 225, 146, 172, 147, 214, 39, 156, 128, 129, 132, 75, 145, 178, 206, 239, 254, 254],
    [164, 128, 204, 170, 119, 235, 140, 230, 228, 128, 130, 130, 74, 148, 180, 203, 236, 254, 254],
];
static MV_UPDATE_PROBS: [[u8; 19]; 2] = [
    [237, 246, 253, 253, 254, 254, 254, 254, 254, 254, 254, 254, 254, 254, 250, 250, 252, 254, 254],
    [231, 243, 245, 253, 254, 254, 254, 254, 254, 254, 254, 254, 254, 254, 251, 251, 254, 254, 254],
];

// Section 18.3: sub-pixel interpolation filters, indexed by
// fractional displacement in eighths. Version 0 uses the
// sixtap (bicubic) set, versions 1-2 the bilinear set,
// version 3 has no sub-pixel filter (full-pel vectors).
#[rustfmt::skip]
static SIXTAP_FILTERS: [[i32; 6]; 8] = [
    [0, 0, 128, 0, 0, 0],
    [0, -6, 123, 12, -1, 0],
    [2, -11, 108, 36, -8, 1],
    [0, -9, 93, 50, -6, 0],
    [3, -16, 77, 77, -16, 3],
    [0, -6, 50, 93, -9, 0],
    [1, -8, 36, 108, -11, 2],
    [0, -1, 12, 123, -6, 0],
];
#[rustfmt::skip]
static BILINEAR_FILTERS: [[i32; 6]; 8] = [
    [0, 0, 128, 0, 0, 0],
    [0, 0, 112, 16, 0, 0],
    [0, 0, 96, 32, 0, 0],
    [0, 0, 80, 48, 0, 0],
    [0, 0, 64, 64, 0, 0],
    [0, 0, 48, 80, 0, 0],
    [0, 0, 32, 96, 0, 0],
    [0, 0, 16, 112, 0, 0],
];

/// Boolean arithmetic decoder (RFC 6386 section 7). Running
/// out of bytes reads zeros, as in libwebp.
struct BoolDec<'a> {
    data: &'a [u8],
    pos: usize, // next byte to load
    value: u32,
    range: u32,
    bit_count: u32,
}

impl<'a> BoolDec<'a> {
    fn new(data: &'a [u8]) -> Self {
        let b0 = data.first().copied().unwrap_or(0) as u32;
        let b1 = data.get(1).copied().unwrap_or(0) as u32;
        Self { data, pos: 2, value: (b0 << 8) | b1, range: 255, bit_count: 0 }
    }

    fn bool(&mut self, prob: u8) -> u32 {
        let split = 1u32.saturating_add((self.range.saturating_sub(1).saturating_mul(prob as u32)) >> 8);
        let bit = if self.value >= split.wrapping_shl(8) {
            self.range = self.range.saturating_sub(split);
            self.value = self.value.saturating_sub(split.wrapping_shl(8));
            1
        } else {
            self.range = split;
            0
        };
        while self.range < 128 {
            self.value = self.value.wrapping_shl(1);
            self.range = self.range.wrapping_shl(1);
            self.bit_count = self.bit_count.saturating_add(1);
            if self.bit_count == 8 {
                self.bit_count = 0;
                self.value |= self.data.get(self.pos).copied().unwrap_or(0) as u32;
                self.pos = self.pos.saturating_add(1);
            }
        }
        bit
    }

    /// L(n): n bits, MSB first, each at probability 128.
    fn literal(&mut self, n: u32) -> u32 {
        let mut v = 0u32;
        for _ in 0..n.min(32) {
            v = v.wrapping_shl(1) | (self.bool(128) & 1);
        }
        v
    }

    /// Signed value: L(n) magnitude then a sign bit.
    fn signed(&mut self, n: u32) -> i32 {
        let v = (self.literal(n) & 0xFFFF) as i32;
        if self.literal(1) != 0 { v.saturating_neg() } else { v }
    }

    /// Walk a probability tree; leaves are <= 0, value = -leaf.
    fn tree(&mut self, tree: &[i32], probs: &[u8]) -> i32 {
        let mut i = 0i32;
        for _ in 0..64 {
            let bit = self.bool(probs.get(((i / 2).max(0) & 0xFFFF) as usize).copied().unwrap_or(128));
            i = tree.get((i.saturating_add((bit & 1) as i32).max(0) & 0xFFFF) as usize).copied().unwrap_or(0);
            if i <= 0 {
                return i.saturating_neg();
            }
        }
        0
    }
}

/// Motion vector in eighths of a luma pixel (the stored
/// form: coded quarter-pel values doubled, section 18.1).
type Mv = (i32, i32); // (row, col)

#[derive(Clone, Copy)]
struct MbInfo {
    segment: u8,
    skip: bool,
    /// Intra luma mode (DC..B_PRED); B_PRED value is also
    /// used as a placeholder for inter macroblocks.
    y_mode: u8,
    b_modes: [u8; 16],
    uv_mode: u8,
    /// REF_INTRA / REF_LAST / REF_GOLDEN / REF_ALTREF.
    ref_frame: u8,
    /// MV_ZERO..MV_SPLIT for inter, MV_NONE for intra.
    inter_mode: u8,
    /// Macroblock motion vector (for SPLITMV, the last
    /// subblock's vector, as the census of later macroblocks
    /// expects).
    mv: Mv,
    /// Per-subblock motion vectors (all equal unless split).
    sub_mvs: [Mv; 16],
}

impl MbInfo {
    fn intra() -> Self {
        MbInfo {
            segment: 0,
            skip: false,
            y_mode: DC_PRED,
            b_modes: [0; 16],
            uv_mode: DC_PRED,
            ref_frame: REF_INTRA,
            inter_mode: MV_NONE,
            mv: (0, 0),
            sub_mvs: [(0, 0); 16],
        }
    }
    /// The 1-macroblock border above / left of the frame:
    /// zero motion vector, but counted as intra in the
    /// section 16.3 census (so it contributes no weight).
    fn border() -> Self {
        Self::intra()
    }
    /// Whether this macroblock has a Y2 block (all modes
    /// except B_PRED and SPLITMV).
    fn has_y2(&self) -> bool {
        if self.ref_frame == REF_INTRA {
            self.y_mode != B_PRED
        } else {
            self.inter_mode != MV_SPLIT
        }
    }
}

/// Effective 4x4 sub-block modes of a macroblock (for the
/// neighbour context of B_PRED mode decoding).
fn eff_b_modes(mb: &MbInfo) -> [u8; 16] {
    if mb.y_mode == B_PRED {
        mb.b_modes
    } else {
        let m = match mb.y_mode {
            V_PRED => 2,  // B_VE_PRED
            H_PRED => 3,  // B_HE_PRED
            TM_PRED => 1, // B_TM_PRED
            _ => 0,       // B_DC_PRED
        };
        [m; 16]
    }
}

/// Probability state carried between frames (reset to the
/// defaults on a key frame; a frame's updates are discarded
/// afterwards when refresh_entropy_probs is 0).
#[derive(Clone)]
struct EntropyState {
    coeff_probs: [[[u8; 11]; 3]; 32],
    mv_probs: [[u8; 19]; 2],
    ymode_probs: [u8; 4],
    uv_mode_probs: [u8; 3],
}

impl EntropyState {
    fn defaults() -> Self {
        EntropyState {
            coeff_probs: DEFAULT_COEFF_PROBS,
            mv_probs: DEFAULT_MV_PROBS,
            ymode_probs: DEFAULT_YMODE_PROBS,
            uv_mode_probs: DEFAULT_UV_MODE_PROBS,
        }
    }
}

/// Segmentation / loop-filter-delta state carried between
/// frames (values persist until explicitly updated, even
/// across frames where the feature is disabled).
#[derive(Clone)]
struct PersistentState {
    seg_feature_abs: bool,
    seg_quant: [i32; 4],
    seg_lf: [i32; 4],
    ref_delta: [i32; 4],
    mode_delta: [i32; 4],
    segment_map: Vec<u8>,
}

impl PersistentState {
    fn new() -> Self {
        PersistentState {
            seg_feature_abs: false,
            seg_quant: [0; 4],
            seg_lf: [0; 4],
            // Section 9.4 defaults, used until a frame
            // updates them.
            ref_delta: [2, 0, -2, -2],
            mode_delta: [4, -2, 2, 4],
            segment_map: Vec::new(),
        }
    }
}

struct FrameHeader {
    keyframe: bool,
    version: u32,
    show_frame: bool,
    filter_type: u32, // 0 normal, 1 simple
    filter_level: i32,
    sharpness: i32,
    seg_enabled: bool,
    seg_feature_abs: bool,
    seg_quant: [i32; 4],
    seg_lf: [i32; 4],
    lf_adj_enable: bool,
    ref_delta: [i32; 4],
    mode_delta: [i32; 4],
    log2_partitions: u32,
    y_ac_qi: i32,
    quant_deltas: [i32; 5], // y_dc, y2_dc, y2_ac, uv_dc, uv_ac
    // Reference-buffer management (inter frames; a key
    // frame refreshes all three).
    refresh_last: bool,
    refresh_golden: bool,
    refresh_altref: bool,
    copy_to_golden: u32, // 0 none, 1 last, 2 altref
    copy_to_altref: u32, // 0 none, 1 last, 2 golden
    sign_bias: [bool; 4], // by ref_frame; intra/last false
    refresh_entropy_probs: bool,
    entropy: EntropyState,
    mb_no_skip: bool,
    prob_skip_false: u8,
    prob_intra: u8,
    prob_last: u8,
    prob_gf: u8,
    update_map: bool,
    seg_probs: [u8; 3],
}

/// Dequantisation factors for one segment:
/// [y_dc, y_ac, y2_dc, y2_ac, uv_dc, uv_ac].
fn dequant_factors(h: &FrameHeader, segment: u8) -> [i32; 6] {
    // With segmentation disabled the frame base quantiser
    // applies. In absolute mode the segment value replaces
    // it (an unflagged feature was reset to 0 when the
    // feature data was updated); in delta mode it offsets it.
    let seg_q = h.seg_quant.get((segment & 3) as usize).copied().unwrap_or(0);
    let q = if !h.seg_enabled {
        h.y_ac_qi
    } else if h.seg_feature_abs {
        seg_q
    } else {
        h.y_ac_qi.saturating_add(seg_q)
    }
    .clamp(0, 127);
    let idx = |d: i32| (q.saturating_add(d).clamp(0, 127) & 127) as usize;
    let d = &h.quant_deltas;
    let dc = |i: usize| DC_TABLE.get(i & 127).copied().unwrap_or(0);
    let ac = |i: usize| AC_TABLE.get(i & 127).copied().unwrap_or(0);
    [
        dc(idx(d.get(0).copied().unwrap_or(0))),
        ac((q & 127) as usize),
        dc(idx(d.get(1).copied().unwrap_or(0))).saturating_mul(2),
        (ac(idx(d.get(2).copied().unwrap_or(0))).saturating_mul(155) / 100).max(8),
        dc(idx(d.get(3).copied().unwrap_or(0))).min(132),
        ac(idx(d.get(4).copied().unwrap_or(0))),
    ]
}

fn mb_filter_level(h: &FrameHeader, mb: &MbInfo) -> i32 {
    let seg_lf = h.seg_lf.get((mb.segment & 3) as usize).copied().unwrap_or(0);
    let mut level = if !h.seg_enabled {
        h.filter_level
    } else if h.seg_feature_abs {
        seg_lf
    } else {
        h.filter_level.saturating_add(seg_lf)
    };
    if h.lf_adj_enable {
        level = level.saturating_add(h.ref_delta.get((mb.ref_frame & 3) as usize).copied().unwrap_or(0));
        // Mode deltas: [B_PRED, ZEROMV, other inter, SPLITMV];
        // 16x16 intra modes have no adjustment.
        let mode_idx = if mb.ref_frame == REF_INTRA {
            if mb.y_mode == B_PRED { Some(0) } else { None }
        } else {
            Some(match mb.inter_mode {
                MV_ZERO => 1,
                MV_SPLIT => 3,
                _ => 2,
            })
        };
        if let Some(i) = mode_idx {
            level = level.saturating_add(h.mode_delta.get(i & 3).copied().unwrap_or(0));
        }
    }
    level.clamp(0, 63)
}

/// Decode one 4x4 coefficient block. Returns whether the
/// block has any non-zero coefficient (the context flag
/// for neighbouring blocks).
fn decode_block(
    dec: &mut BoolDec,
    probs: &[[[u8; 11]; 3]; 32],
    btype: usize,
    first: usize,
    ctx0: usize,
    dc_dq: i32,
    ac_dq: i32,
    out: &mut [i32; 16],
) -> bool {
    let mut ctx = ctx0;
    let mut prev_zero = false;
    let mut has = false;
    for n in first..16 {
        let p = probs.get(btype.saturating_mul(8).saturating_add(BANDS.get(n).copied().unwrap_or(0)) & 31)
            .and_then(|b| b.get(ctx & 3)).copied().unwrap_or([128u8; 11]);
        // After a ZERO token the EOB branch is skipped: start
        // the tree walk at the second node.
        let mut i: i32 = if prev_zero { 2 } else { 0 };
        let mut token = 0i32;
        for _ in 0..64 {
            let bit = dec.bool(p.get(((i / 2).max(0) & 15) as usize).copied().unwrap_or(128));
            i = TOKEN_TREE.get((i.saturating_add((bit & 1) as i32).max(0) & 31) as usize).copied().unwrap_or(0);
            if i <= 0 {
                token = i.saturating_neg();
                break;
            }
        }
        if token == 0 {
            break; // EOB
        }
        let mag = match token {
            1 => 0,
            2..=5 => token.saturating_sub(1),
            _ => {
                let cat = (token.saturating_sub(6).max(0) & 7) as usize;
                let eps = CAT_PROBS.get(cat).copied().unwrap_or(&[]);
                let mut v = CAT_BASE.get(cat).copied().unwrap_or(0);
                for (k, &ep) in eps.iter().enumerate() {
                    // Extra bits are MSB first.
                    v = v.saturating_add(((dec.bool(ep) & 1) as i32).wrapping_shl((eps.len().saturating_sub(1).saturating_sub(k) & 31) as u32));
                }
                v
            }
        };
        if mag != 0 {
            has = true;
        }
        let val = if mag != 0 && dec.literal(1) != 0 { mag.saturating_neg() } else { mag };
        let dq = if n == 0 { dc_dq } else { ac_dq };
        // Products are held in 16 bits and wrap, as in libwebp.
        let at = ZIGZAG.get(n).copied().unwrap_or(0) & 15;
        let wrapped = val.wrapping_mul(dq) & 0xFFFF;
        // r36 attempt 4: i16 wrap by arithmetic (the
        // `as i16` reinterpretation goal is false
        // above 32767).
        let wrapped = if wrapped >= 32768 { wrapped - 65536 } else { wrapped };
        if let Some(slot) = out.get_mut(at) { *slot = wrapped; }
        ctx = if mag == 0 {
            0
        } else if mag == 1 {
            1
        } else {
            2
        };
        prev_zero = mag == 0;
    }
    has
}

fn mul1(x: i32) -> i32 {
    // r36: wrapping (crafted coefficients overflowed x*20091;
    // release already wrapped, so output is unchanged)
    (x.wrapping_mul(20091) >> 16).wrapping_add(x)
}
fn mul2(x: i32) -> i32 {
    x.wrapping_mul(35468) >> 16 // r36 wrapping, as mul1
}

/// Inverse Walsh-Hadamard transform of the Y2 block; the 16
/// results are the DC coefficients of the luma blocks.
fn inverse_wht(input: &[i32; 16]) -> [i32; 16] {
    let g = |a: &[i32; 16], i: usize| a.get(i & 15).copied().unwrap_or(0);
    let mut t = [0i32; 16];
    for i in 0..4usize {
        let a0 = g(input, i).wrapping_add(g(input, 12usize.saturating_add(i))); // r36
        let a1 = g(input, 4usize.saturating_add(i)).wrapping_add(g(input, 8usize.saturating_add(i)));
        let a2 = g(input, 4usize.saturating_add(i)).wrapping_sub(g(input, 8usize.saturating_add(i)));
        let a3 = g(input, i).wrapping_sub(g(input, 12usize.saturating_add(i)));
        if let Some(s) = t.get_mut(i) { *s = a0.wrapping_add(a1); }
        if let Some(s) = t.get_mut(8usize.saturating_add(i)) { *s = a0.wrapping_sub(a1); }
        if let Some(s) = t.get_mut(4usize.saturating_add(i)) { *s = a3.wrapping_add(a2); }
        if let Some(s) = t.get_mut(12usize.saturating_add(i)) { *s = a3.wrapping_sub(a2); }
    }
    let mut out = [0i32; 16];
    for i in 0..4usize {
        let base = 4usize.saturating_mul(i);
        let dc = g(&t, base).wrapping_add(3);
        let a0 = dc.wrapping_add(g(&t, base.saturating_add(3)));
        let a1 = g(&t, base.saturating_add(1)).wrapping_add(g(&t, base.saturating_add(2)));
        let a2 = g(&t, base.saturating_add(1)).wrapping_sub(g(&t, base.saturating_add(2)));
        let a3 = dc.wrapping_sub(g(&t, base.saturating_add(3)));
        if let Some(s) = out.get_mut(base) { *s = a0.wrapping_add(a1) >> 3; }
        if let Some(s) = out.get_mut(base.saturating_add(1)) { *s = a3.wrapping_add(a2) >> 3; }
        if let Some(s) = out.get_mut(base.saturating_add(2)) { *s = a0.wrapping_sub(a1) >> 3; }
        if let Some(s) = out.get_mut(base.saturating_add(3)) { *s = a3.wrapping_sub(a2) >> 3; }
    }
    out
}

/// Inverse DCT of one 4x4 block, added to the prediction
/// already in the plane at (x0, y0), clamped to 0..255.
fn add_residual(plane: &mut [u8], stride: usize, x0: usize, y0: usize, input: &[i32; 16]) {
    if input.iter().all(|&c| c == 0) {
        return;
    }
    let g = |a: &[i32; 16], i: usize| a.get(i & 15).copied().unwrap_or(0);
    let mut t = [0i32; 16];
    for i in 0..4usize {
        let a = g(input, i).wrapping_add(g(input, 8usize.saturating_add(i))); // r36
        let b = g(input, i).wrapping_sub(g(input, 8usize.saturating_add(i)));
        let c = mul2(g(input, 4usize.saturating_add(i))).wrapping_sub(mul1(g(input, 12usize.saturating_add(i))));
        let d = mul1(g(input, 4usize.saturating_add(i))).wrapping_add(mul2(g(input, 12usize.saturating_add(i))));
        let base = 4usize.saturating_mul(i);
        if let Some(s) = t.get_mut(base) { *s = a.wrapping_add(d); }
        if let Some(s) = t.get_mut(base.saturating_add(1)) { *s = b.wrapping_add(c); }
        if let Some(s) = t.get_mut(base.saturating_add(2)) { *s = b.wrapping_sub(c); }
        if let Some(s) = t.get_mut(base.saturating_add(3)) { *s = a.wrapping_sub(d); }
    }
    for i in 0..4usize {
        let dc = g(&t, i).wrapping_add(4);
        let a = dc.wrapping_add(g(&t, 8usize.saturating_add(i)));
        let b = dc.wrapping_sub(g(&t, 8usize.saturating_add(i)));
        let c = mul2(g(&t, 4usize.saturating_add(i))).wrapping_sub(mul1(g(&t, 12usize.saturating_add(i))));
        let d = mul1(g(&t, 4usize.saturating_add(i))).wrapping_add(mul2(g(&t, 12usize.saturating_add(i))));
        let row = [a.wrapping_add(d) >> 3, b.wrapping_add(c) >> 3, b.wrapping_sub(c) >> 3, a.wrapping_sub(d) >> 3];
        for x in 0..4usize {
            let r = row.get(x).copied().unwrap_or(0);
            let idx = y0.saturating_add(i).saturating_mul(stride).saturating_add(x0).saturating_add(x);
            let v = ((plane.get(idx).copied().unwrap_or(0) as i32).saturating_add(r).clamp(0, 255) & 0xFF) as u8;
            if let Some(slot) = plane.get_mut(idx) { *slot = v; }
        }
    }
}

/// Reconstructed pixel with border rules: 127 above the
/// picture, 129 left of it (127 at the top-left corner);
/// x beyond the right edge repeats the last pixel (the
/// top-right prediction samples of the rightmost macroblock).
fn get_px(plane: &[u8], stride: usize, x: i32, y: i32) -> i32 {
    if y < 0 {
        127
    } else if x < 0 {
        129
    } else {
        plane.get((y.max(0) as usize).saturating_mul(stride).saturating_add((x.max(0) as usize).min(stride.saturating_sub(1)))).copied().unwrap_or(0) as i32
    }
}

/// 16x16 luma / 8x8 chroma intra prediction into the plane.
fn predict_mb(
    plane: &mut [u8],
    stride: usize,
    mb_x: usize,
    mb_y: usize,
    size: usize,
    mode: u8,
) {
    let size = size.min(16);
    let (x0, y0) = (mb_x.saturating_mul(size), mb_y.saturating_mul(size));
    let xi = (x0 & 0xFFFF) as i32;
    let yi = (y0 & 0xFFFF) as i32;
    match mode {
        DC_PRED => {
            let v = if mb_y == 0 && mb_x == 0 {
                128
            } else if mb_y == 0 {
                let mut sum = 0i32;
                for i in 0..size {
                    sum = sum.saturating_add(get_px(plane, stride, xi.saturating_sub(1), yi.saturating_add((i & 15) as i32)));
                }
                sum.saturating_add(((size / 2) & 15) as i32) / size.clamp(1, 16) as i32
            } else if mb_x == 0 {
                let mut sum = 0i32;
                for i in 0..size {
                    sum = sum.saturating_add(get_px(plane, stride, xi.saturating_add((i & 15) as i32), yi.saturating_sub(1)));
                }
                sum.saturating_add(((size / 2) & 15) as i32) / size.clamp(1, 16) as i32
            } else {
                let mut above = 0i32;
                let mut left = 0i32;
                for i in 0..size {
                    above = above.saturating_add(get_px(plane, stride, xi.saturating_add((i & 15) as i32), yi.saturating_sub(1)));
                    left = left.saturating_add(get_px(plane, stride, xi.saturating_sub(1), yi.saturating_add((i & 15) as i32)));
                }
                above.saturating_add(left).saturating_add((size & 31) as i32) / (2i32.saturating_mul(size.clamp(1, 16) as i32))
            };
            for y in 0..size {
                for x in 0..size {
                    let at = y0.saturating_add(y).saturating_mul(stride).saturating_add(x0).saturating_add(x);
                    if let Some(slot) = plane.get_mut(at) { *slot = (v & 0xFF) as u8; }
                }
            }
        }
        V_PRED => {
            for x in 0..size {
                let v = (get_px(plane, stride, xi.saturating_add((x & 15) as i32), yi.saturating_sub(1)) & 0xFF) as u8;
                for y in 0..size {
                    let at = y0.saturating_add(y).saturating_mul(stride).saturating_add(x0).saturating_add(x);
                    if let Some(slot) = plane.get_mut(at) { *slot = v; }
                }
            }
        }
        H_PRED => {
            for y in 0..size {
                let v = (get_px(plane, stride, xi.saturating_sub(1), yi.saturating_add((y & 15) as i32)) & 0xFF) as u8;
                for x in 0..size {
                    let at = y0.saturating_add(y).saturating_mul(stride).saturating_add(x0).saturating_add(x);
                    if let Some(slot) = plane.get_mut(at) { *slot = v; }
                }
            }
        }
        _ => {
            // TM_PRED
            let x_above_left = get_px(plane, stride, xi.saturating_sub(1), yi.saturating_sub(1));
            let mut above: Vec<i32> = Vec::new();
            for i in 0..size {
                above.push(get_px(plane, stride, xi.saturating_add((i & 15) as i32), yi.saturating_sub(1)));
            }
            for y in 0..size {
                let left = get_px(plane, stride, xi.saturating_sub(1), yi.saturating_add((y & 15) as i32));
                for x in 0..size {
                    let at = y0.saturating_add(y).saturating_mul(stride).saturating_add(x0).saturating_add(x);
                    let v = (left.saturating_add(above.get(x).copied().unwrap_or(0)).saturating_sub(x_above_left).clamp(0, 255) & 0xFF) as u8;
                    if let Some(slot) = plane.get_mut(at) { *slot = v; }
                }
            }
        }
    }
}

fn avg2(a: i32, b: i32) -> i32 {
    a.saturating_add(b).saturating_add(1) >> 1 // r36
}
fn avg3(a: i32, b: i32, c: i32) -> i32 {
    a.saturating_add(b.saturating_mul(2)).saturating_add(c).saturating_add(2) >> 2 // r36
}

/// 4x4 B_PRED prediction. `above` is A..H (8 samples),
/// `left` is I..L, `x` the above-left sample.
fn predict_b(mode: u8, above: &[i32; 8], left: &[i32; 4], x: i32) -> [u8; 16] {
    let ga = |n: usize| above.get(n & 7).copied().unwrap_or(0);
    let gl = |n: usize| left.get(n & 3).copied().unwrap_or(0);
    let (a, b, c, d, e, f, g, h) = (ga(0), ga(1), ga(2), ga(3), ga(4), ga(5), ga(6), ga(7));
    let (i, j, k, l) = (gl(0), gl(1), gl(2), gl(3));
    let mut p = [0i32; 16];
    match mode {
        0 => p = [a.saturating_add(b).saturating_add(c).saturating_add(d).saturating_add(i).saturating_add(j).saturating_add(k).saturating_add(l).saturating_add(4) >> 3; 16], // B_DC
        1 => {
            // B_TM
            for yy in 0..4usize {
                for xx in 0..4usize {
                    let v = gl(yy).saturating_add(ga(xx)).saturating_sub(x).clamp(0, 255);
                    if let Some(slot) = p.get_mut(yy.saturating_mul(4).saturating_add(xx)) { *slot = v; }
                }
            }
        }
        2 => {
            // B_VE
            let row = [avg3(x, a, b), avg3(a, b, c), avg3(b, c, d), avg3(c, d, e)];
            for yy in 0..4usize {
                if let Some(slice) = p.get_mut(yy.saturating_mul(4)..yy.saturating_mul(4).saturating_add(4)) { slice.copy_from_slice(&row); }
            }
        }
        3 => {
            // B_HE
            let col = [avg3(x, i, j), avg3(i, j, k), avg3(j, k, l), avg3(k, l, l)];
            for yy in 0..4usize {
                if let Some(slice) = p.get_mut(yy.saturating_mul(4)..yy.saturating_mul(4).saturating_add(4)) { slice.copy_from_slice(&[col.get(yy).copied().unwrap_or(0); 4]); }
            }
        }
        4 => {
            // B_LD: anti-diagonals x+y
            let diag = [
                avg3(a, b, c),
                avg3(b, c, d),
                avg3(c, d, e),
                avg3(d, e, f),
                avg3(e, f, g),
                avg3(f, g, h),
                avg3(g, h, h),
            ];
            for yy in 0..4usize {
                for xx in 0..4usize {
                    let v = diag.get(xx.saturating_add(yy)).copied().unwrap_or(0);
                    if let Some(slot) = p.get_mut(yy.saturating_mul(4).saturating_add(xx)) { *slot = v; }
                }
            }
        }
        5 => {
            // B_RD: diagonals x-y
            let diag = [
                avg3(j, k, l),
                avg3(i, j, k),
                avg3(x, i, j),
                avg3(a, x, i),
                avg3(b, a, x),
                avg3(c, b, a),
                avg3(d, c, b),
            ];
            for yy in 0..4usize {
                for xx in 0..4usize {
                    let v = diag.get((xx.saturating_add(3).saturating_sub(yy)) & 7).copied().unwrap_or(0);
                    if let Some(slot) = p.get_mut(yy.saturating_mul(4).saturating_add(xx)) { *slot = v; }
                }
            }
        }
        6 => {
            // B_VR
            p = [
                avg2(x, a), avg2(a, b), avg2(b, c), avg2(c, d),
                avg3(i, x, a), avg3(x, a, b), avg3(a, b, c), avg3(b, c, d),
                avg3(j, i, x), avg2(x, a), avg2(a, b), avg2(b, c),
                avg3(k, j, i), avg3(i, x, a), avg3(x, a, b), avg3(a, b, c),
            ];
        }
        7 => {
            // B_VL
            p = [
                avg2(a, b), avg2(b, c), avg2(c, d), avg2(d, e),
                avg3(a, b, c), avg3(b, c, d), avg3(c, d, e), avg3(d, e, f),
                avg2(b, c), avg2(c, d), avg2(d, e), avg3(e, f, g),
                avg3(b, c, d), avg3(c, d, e), avg3(d, e, f), avg3(f, g, h),
            ];
        }
        8 => {
            // B_HD
            p = [
                avg2(i, x), avg3(i, x, a), avg3(x, a, b), avg3(a, b, c),
                avg2(j, i), avg3(j, i, x), avg2(i, x), avg3(i, x, a),
                avg2(k, j), avg3(k, j, i), avg2(j, i), avg3(j, i, x),
                avg2(l, k), avg3(l, k, j), avg2(k, j), avg3(k, j, i),
            ];
        }
        _ => {
            // B_HU
            p = [
                avg2(i, j), avg3(i, j, k), avg2(j, k), avg3(j, k, l),
                avg2(j, k), avg3(j, k, l), avg2(k, l), avg3(k, l, l),
                avg2(k, l), avg3(k, l, l), l, l,
                l, l, l, l,
            ];
        }
    }
    let mut out = [0u8; 16];
    for n in 0..16usize {
        if let Some(slot) = out.get_mut(n) { *slot = (p.get(n).copied().unwrap_or(0).clamp(0, 255) & 0xFF) as u8; }
    }
    out
}

// ================= Loop filter =================

fn clamp128(v: i32) -> i32 {
    v.clamp(-128, 127)
}

/// One edge position: samples p3 p2 p1 p0 | q0 q1 q2 q3
/// (indices into the plane). Returns updated samples.
#[allow(clippy::too_many_arguments)]
fn filter_edge(
    s: [i32; 8],
    limit: i32,
    interior: i32,
    hev_threshold: i32,
    mb_edge: bool,
    simple: bool,
) -> [i32; 8] {
    let gs = |n: usize| s.get(n & 7).copied().unwrap_or(0);
    let (p3, p2, p1, p0, q0, q1, q2, q3) = (gs(0), gs(1), gs(2), gs(3), gs(4), gs(5), gs(6), gs(7));
    if 4i32.saturating_mul(p0.saturating_sub(q0).saturating_abs()).saturating_add(p1.saturating_sub(q1).saturating_abs()) > 2i32.saturating_mul(limit).saturating_add(1) {
        return s;
    }
    let mut out = s;
    let simple_adj = |out: &mut [i32; 8]| {
        let a = 3i32.saturating_mul(q0.saturating_sub(p0)).saturating_add(clamp128(p1.saturating_sub(q1)));
        let a1 = clamp128(a.saturating_add(4)) >> 3;
        let a2 = clamp128(a.saturating_add(3)) >> 3;
        if let Some(slot) = out.get_mut(3) { *slot = p0.saturating_add(a2).clamp(0, 255); }
        if let Some(slot) = out.get_mut(4) { *slot = q0.saturating_sub(a1).clamp(0, 255); }
    };
    if simple {
        simple_adj(&mut out);
        return out;
    }
    // Normal filter: all neighbour differences on each side
    // must be within the interior limit.
    if p3.saturating_sub(p2).saturating_abs() > interior
        || p2.saturating_sub(p1).saturating_abs() > interior
        || p1.saturating_sub(p0).saturating_abs() > interior
        || q0.saturating_sub(q1).saturating_abs() > interior
        || q1.saturating_sub(q2).saturating_abs() > interior
        || q2.saturating_sub(q3).saturating_abs() > interior
    {
        return s;
    }
    let hev = p1.saturating_sub(p0).saturating_abs() > hev_threshold || q1.saturating_sub(q0).saturating_abs() > hev_threshold;
    if hev {
        simple_adj(&mut out);
    } else if mb_edge {
        let a = clamp128(3i32.saturating_mul(q0.saturating_sub(p0)).saturating_add(clamp128(p1.saturating_sub(q1))));
        let a1 = 27i32.saturating_mul(a).saturating_add(63) >> 7;
        let a2 = 18i32.saturating_mul(a).saturating_add(63) >> 7;
        let a3 = 9i32.saturating_mul(a).saturating_add(63) >> 7;
        if let Some(slot) = out.get_mut(1) { *slot = p2.saturating_add(a3).clamp(0, 255); }
        if let Some(slot) = out.get_mut(2) { *slot = p1.saturating_add(a2).clamp(0, 255); }
        if let Some(slot) = out.get_mut(3) { *slot = p0.saturating_add(a1).clamp(0, 255); }
        if let Some(slot) = out.get_mut(4) { *slot = q0.saturating_sub(a1).clamp(0, 255); }
        if let Some(slot) = out.get_mut(5) { *slot = q1.saturating_sub(a2).clamp(0, 255); }
        if let Some(slot) = out.get_mut(6) { *slot = q2.saturating_sub(a3).clamp(0, 255); }
    } else {
        let a = 3i32.saturating_mul(q0.saturating_sub(p0));
        let a1 = clamp128(a.saturating_add(4)) >> 3;
        let a2 = clamp128(a.saturating_add(3)) >> 3;
        let a3 = a1.saturating_add(1) >> 1;
        if let Some(slot) = out.get_mut(2) { *slot = p1.saturating_add(a3).clamp(0, 255); }
        if let Some(slot) = out.get_mut(3) { *slot = p0.saturating_add(a2).clamp(0, 255); }
        if let Some(slot) = out.get_mut(4) { *slot = q0.saturating_sub(a1).clamp(0, 255); }
        if let Some(slot) = out.get_mut(5) { *slot = q1.saturating_sub(a3).clamp(0, 255); }
    }
    out
}

/// Filter a vertical edge at column `x`, rows y0..y0+len.
#[allow(clippy::too_many_arguments)]
fn filter_vertical(
    plane: &mut [u8],
    stride: usize,
    x: usize,
    y0: usize,
    len: usize,
    limit: i32,
    interior: i32,
    hev: i32,
    mb_edge: bool,
    simple: bool,
) {
    for y in y0..y0.saturating_add(len) {
        let base = y.saturating_mul(stride).saturating_add(x);
        let g = |off: usize| plane.get(base.saturating_add(off).saturating_sub(4)).copied().unwrap_or(0) as i32;
        let s = [g(0), g(1), g(2), g(3), g(4), g(5), g(6), g(7)];
        let o = filter_edge(s, limit, interior, hev, mb_edge, simple);
        for k in 0..8usize {
            let v = (o.get(k).copied().unwrap_or(0) & 0xFF) as u8;
            if let Some(slot) = plane.get_mut(base.saturating_sub(4).saturating_add(k)) { *slot = v; }
        }
    }
}

/// Filter a horizontal edge at row `y`, columns x0..x0+len.
#[allow(clippy::too_many_arguments)]
fn filter_horizontal(
    plane: &mut [u8],
    stride: usize,
    y: usize,
    x0: usize,
    len: usize,
    limit: i32,
    interior: i32,
    hev: i32,
    mb_edge: bool,
    simple: bool,
) {
    for x in x0..x0.saturating_add(len) {
        let base = y.saturating_mul(stride).saturating_add(x);
        let g = |k: usize| plane.get(base.saturating_add(k.saturating_mul(stride)).saturating_sub(4usize.saturating_mul(stride))).copied().unwrap_or(0) as i32;
        let s = [g(0), g(1), g(2), g(3), g(4), g(5), g(6), g(7)];
        let o = filter_edge(s, limit, interior, hev, mb_edge, simple);
        for k in 0..8usize {
            let v = (o.get(k).copied().unwrap_or(0) & 0xFF) as u8;
            // r36: was (k-4) as usize * stride (overflow)
            if let Some(slot) = plane.get_mut(base.saturating_add(k.saturating_mul(stride)).saturating_sub(4usize.saturating_mul(stride))) { *slot = v; }
        }
    }
}

fn loop_filter(
    h: &FrameHeader,
    mbs: &[MbInfo],
    mb_has_coeffs: &[bool],
    mb_w: usize,
    mb_h: usize,
    y_plane: &mut [u8],
    u_plane: &mut [u8],
    v_plane: &mut [u8],
) {
    let simple = h.filter_type == 1;
    let (y_stride, c_stride) = (mb_w.saturating_mul(16), mb_w.saturating_mul(8));
    for mb_y in 0..mb_h {
        for mb_x in 0..mb_w {
            let mb_owned = mbs.get(mb_y.saturating_mul(mb_w).saturating_add(mb_x)).copied().unwrap_or(MbInfo::intra());
            let mb = &mb_owned;
            let level = mb_filter_level(h, mb);
            if level == 0 {
                continue;
            }
            let mut interior = level;
            if h.sharpness > 0 {
                interior >>= if h.sharpness > 4 { 2 } else { 1 };
                interior = interior.min(9i32.saturating_sub(h.sharpness));
            }
            interior = interior.max(1);
            let limit_mb = level.saturating_add(2).saturating_mul(2).saturating_add(interior);
            let limit_inner = level.saturating_mul(2).saturating_add(interior);
            // High-edge-variance threshold (section 15.4;
            // inter frames use one step higher at level >= 20).
            let hev = if h.keyframe {
                if level >= 40 { 2 } else if level >= 15 { 1 } else { 0 }
            } else if level >= 40 {
                3
            } else if level >= 20 {
                2
            } else if level >= 15 {
                1
            } else {
                0
            };
            // Inner edges are skipped for a macroblock that is
            // neither B_PRED nor SPLITMV and has no coded
            // coefficients (skip flag or all-zero blocks).
            let do_inner = (mb.ref_frame == REF_INTRA && mb.y_mode == B_PRED)
                || mb.inter_mode == MV_SPLIT
                || mb_has_coeffs.get(mb_y.saturating_mul(mb_w).saturating_add(mb_x)).copied().unwrap_or(false);
            let (x0, y0) = (mb_x.saturating_mul(16), mb_y.saturating_mul(16));
            let (cx0, cy0) = (mb_x.saturating_mul(8), mb_y.saturating_mul(8));
            // Left edge, then inner vertical edges.
            if mb_x > 0 {
                filter_vertical(y_plane, y_stride, x0, y0, 16, limit_mb, interior, hev, true, simple);
                if !simple {
                    filter_vertical(u_plane, c_stride, cx0, cy0, 8, limit_mb, interior, hev, true, false);
                    filter_vertical(v_plane, c_stride, cx0, cy0, 8, limit_mb, interior, hev, true, false);
                }
            }
            if do_inner {
                for e in [4usize, 8, 12] {
                    filter_vertical(y_plane, y_stride, x0.saturating_add(e), y0, 16, limit_inner, interior, hev, false, simple);
                }
                if !simple {
                    filter_vertical(u_plane, c_stride, cx0.saturating_add(4), cy0, 8, limit_inner, interior, hev, false, false);
                    filter_vertical(v_plane, c_stride, cx0.saturating_add(4), cy0, 8, limit_inner, interior, hev, false, false);
                }
            }
            // Top edge, then inner horizontal edges.
            if mb_y > 0 {
                filter_horizontal(y_plane, y_stride, y0, x0, 16, limit_mb, interior, hev, true, simple);
                if !simple {
                    filter_horizontal(u_plane, c_stride, cy0, cx0, 8, limit_mb, interior, hev, true, false);
                    filter_horizontal(v_plane, c_stride, cy0, cx0, 8, limit_mb, interior, hev, true, false);
                }
            }
            if do_inner {
                for e in [4usize, 8, 12] {
                    filter_horizontal(y_plane, y_stride, y0.saturating_add(e), x0, 16, limit_inner, interior, hev, false, simple);
                }
                if !simple {
                    filter_horizontal(u_plane, c_stride, cy0.saturating_add(4), cx0, 8, limit_inner, interior, hev, false, false);
                    filter_horizontal(v_plane, c_stride, cy0.saturating_add(4), cx0, 8, limit_inner, interior, hev, false, false);
                }
            }
        }
    }
}

// ================= Inter prediction =================

/// Clamp a motion vector (eighths) so the macroblock it
/// points at stays within a 16-pixel margin around the
/// frame (section 16.3, LEFT_TOP/RIGHT_BOTTOM_MARGIN).
fn clamp_mv(mv: Mv, mb_x: usize, mb_y: usize, mb_w: usize, mb_h: usize) -> Mv {
    let min_col = ((mb_x & 0xFFFF) as i32).saturating_mul(16).saturating_add(16).wrapping_shl(3).saturating_neg();
    let max_col = ((mb_w.saturating_sub(mb_x) & 0xFFFF) as i32).saturating_mul(16).wrapping_shl(3);
    let min_row = ((mb_y & 0xFFFF) as i32).saturating_mul(16).saturating_add(16).wrapping_shl(3).saturating_neg();
    let max_row = ((mb_h.saturating_sub(mb_y) & 0xFFFF) as i32).saturating_mul(16).wrapping_shl(3);
    // min <= 0 <= max by construction, so max/min = clamp
    (mv.0.max(min_row).min(max_row), mv.1.max(min_col).min(max_col))
}

/// Decode one motion-vector component (section 17.1):
/// quarter-pel units, short tree-coded or long bit-coded.
fn read_mv_component(dec: &mut BoolDec, probs: &[u8; 19]) -> i32 {
    let mut a: i32;
    let gp = |n: usize| probs.get(n & 31).copied().unwrap_or(128);
    if dec.bool(gp(0)) != 0 {
        // Long form: bits 0,1,2 then 9 down to 4, then bit 3
        // (implicitly 1 when no higher bit is set).
        a = 0;
        for i in 0..3usize {
            a = a.saturating_add(((dec.bool(gp(9usize.saturating_add(i))) & 1) as i32).wrapping_shl((i & 31) as u32));
        }
        for i in (4..=9usize).rev() {
            a = a.saturating_add(((dec.bool(gp(9usize.saturating_add(i))) & 1) as i32).wrapping_shl((i & 31) as u32));
        }
        if a & 0xFF0 == 0 || dec.bool(gp(12)) != 0 {
            a = a.saturating_add(8);
        }
    } else {
        a = dec.tree(
            &[2, 8, 4, 6, 0, -1, -2, -3, 10, 12, -4, -5, -6, -7],
            probs.get(2..9).unwrap_or(&[]),
        );
    }
    if a != 0 && dec.bool(gp(1)) != 0 {
        a.saturating_neg()
    } else {
        a
    }
}

/// Decode a differential motion vector (row, then column),
/// returned in stored eighths (quarter-pel value doubled).
fn read_mv(dec: &mut BoolDec, mv_probs: &[[u8; 19]; 2]) -> Mv {
    let row = read_mv_component(dec, mv_probs.get(0).unwrap_or(&[128u8; 19]));
    let col = read_mv_component(dec, mv_probs.get(1).unwrap_or(&[128u8; 19]));
    (row.saturating_mul(2), col.saturating_mul(2))
}

/// Neighbour macroblock for the census / split contexts:
/// the 1-macroblock border outside the top / left edges.
fn neighbour(mbs: &[MbInfo], mb_w: usize, x: i32, y: i32) -> MbInfo {
    if x < 0 || y < 0 {
        MbInfo::border()
    } else {
        mbs.get((y.max(0) as usize).saturating_mul(mb_w).saturating_add(x.max(0) as usize)).copied().unwrap_or(MbInfo::border())
    }
}

/// Section 16.3 census of the above / left / above-left
/// macroblocks: returns (nearest, near, best, counts) with
/// the vectors clamped to the frame margin. Neighbour
/// vectors are sign-flipped when their reference frame's
/// sign bias differs from the current macroblock's.
fn find_near_mvs(
    mbs: &[MbInfo],
    mb_x: usize,
    mb_y: usize,
    mb_w: usize,
    mb_h: usize,
    ref_frame: u8,
    sign_bias: &[bool; 4],
) -> (Mv, Mv, Mv, [usize; 4]) {
    let (x, y) = ((mb_x & 0xFFFF) as i32, (mb_y & 0xFFFF) as i32);
    let above = neighbour(mbs, mb_w, x, y.saturating_sub(1));
    let left = neighbour(mbs, mb_w, x.saturating_sub(1), y);
    let above_left = neighbour(mbs, mb_w, x.saturating_sub(1), y.saturating_sub(1));
    let bias = |nb: &MbInfo| -> Mv {
        if sign_bias.get((nb.ref_frame & 3) as usize).copied().unwrap_or(false) != sign_bias.get((ref_frame & 3) as usize).copied().unwrap_or(false) {
            (nb.mv.0.saturating_neg(), nb.mv.1.saturating_neg())
        } else {
            nb.mv
        }
    };
    // near_mvs[0] is the zero slot (later reused for best),
    // [1] nearest, [2] near, [3] a third distinct vector.
    let mut near_mvs: [Mv; 4] = [(0, 0); 4];
    let mut cnt = [0usize; 4];
    let mut mv_i = 0usize; // last distinct vector slot
    let mut cnt_i = 0usize; // its count slot
    let add_cnt = |cnt: &mut [usize; 4], at: usize, by: usize| {
        if let Some(slot) = cnt.get_mut(at & 3) { *slot = slot.saturating_add(by); }
    };
    // Above (weight 2).
    if above.ref_frame != REF_INTRA {
        if above.mv != (0, 0) {
            mv_i = mv_i.saturating_add(1);
            if let Some(slot) = near_mvs.get_mut(mv_i & 3) { *slot = bias(&above); }
            cnt_i = cnt_i.saturating_add(1);
        }
        add_cnt(&mut cnt, cnt_i, 2);
    }
    // Left (weight 2).
    if left.ref_frame != REF_INTRA {
        if left.mv != (0, 0) {
            let this = bias(&left);
            if this != near_mvs.get(mv_i & 3).copied().unwrap_or((0, 0)) {
                mv_i = mv_i.saturating_add(1);
                if let Some(slot) = near_mvs.get_mut(mv_i & 3) { *slot = this; }
                cnt_i = cnt_i.saturating_add(1);
            }
            add_cnt(&mut cnt, cnt_i, 2);
        } else {
            add_cnt(&mut cnt, 0, 2);
        }
    }
    // Above-left (weight 1).
    if above_left.ref_frame != REF_INTRA {
        if above_left.mv != (0, 0) {
            let this = bias(&above_left);
            if this != near_mvs.get(mv_i & 3).copied().unwrap_or((0, 0)) {
                mv_i = mv_i.saturating_add(1);
                if let Some(slot) = near_mvs.get_mut(mv_i & 3) { *slot = this; }
                cnt_i = cnt_i.saturating_add(1);
            }
            add_cnt(&mut cnt, cnt_i, 1);
        } else {
            add_cnt(&mut cnt, 0, 1);
        }
    }
    // Three distinct vectors: merge the third into nearest
    // if it equals it (its count slot is then reused for
    // the split census below).
    if cnt.get(3).copied().unwrap_or(0) != 0 && near_mvs.get(mv_i & 3).copied().unwrap_or((0, 0)) == near_mvs.get(1).copied().unwrap_or((0, 0)) {
        add_cnt(&mut cnt, 1, 1);
    }
    if let Some(slot) = cnt.get_mut(3) {
        *slot = ((above.inter_mode == MV_SPLIT) as usize)
            .saturating_add((left.inter_mode == MV_SPLIT) as usize)
            .saturating_mul(2)
            .saturating_add((above_left.inter_mode == MV_SPLIT) as usize);
    }
    // Swap near and nearest if near scored higher.
    if cnt.get(2).copied().unwrap_or(0) > cnt.get(1).copied().unwrap_or(0) {
        cnt.swap(1, 2);
        near_mvs.swap(1, 2);
    }
    // Best is nearest when it at least ties zero.
    if cnt.get(1).copied().unwrap_or(0) >= cnt.get(0).copied().unwrap_or(0) {
        let best = near_mvs.get(1).copied().unwrap_or((0, 0));
        if let Some(slot) = near_mvs.get_mut(0) { *slot = best; }
    }
    let clamp = |mv: Mv| clamp_mv(mv, mb_x, mb_y, mb_w, mb_h);
    (clamp(near_mvs.get(1).copied().unwrap_or((0, 0))), clamp(near_mvs.get(2).copied().unwrap_or((0, 0))), clamp(near_mvs.get(0).copied().unwrap_or((0, 0))), cnt)
}

/// Subblock motion vector of a neighbour macroblock, for
/// SPLITMV left/above contexts. Outside the frame and in
/// intra macroblocks the vector is zero.
fn neighbour_sub_mv(mbs: &[MbInfo], mb_w: usize, mb_x: i32, mb_y: i32, sub: usize) -> Mv {
    if mb_x < 0 || mb_y < 0 {
        (0, 0)
    } else {
        mbs.get((mb_y.max(0) as usize).saturating_mul(mb_w).saturating_add(mb_x.max(0) as usize))
            .and_then(|mb| mb.sub_mvs.get(sub & 15)).copied().unwrap_or((0, 0))
    }
}

/// One reconstructed reference frame: Y/U/V planes padded
/// to whole macroblocks (excess pixels are maintained, as
/// section 9.1 requires, for later prediction).
#[derive(Clone)]
struct RefFrame {
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
}

/// Sample a reference plane with edge replication outside
/// the (macroblock-padded) plane.
fn ref_px(plane: &[u8], stride: usize, height: usize, x: i32, y: i32) -> i32 {
    let cx = x.clamp(0, ((stride & 0xFFFF) as i32).saturating_sub(1)).max(0) as usize;
    let cy = y.clamp(0, ((height & 0xFFFF) as i32).saturating_sub(1)).max(0) as usize;
    plane.get(cy.saturating_mul(stride).saturating_add(cx)).copied().unwrap_or(0) as i32
}

/// Motion-compensate one 4x4 block: copy / interpolate from
/// the reference plane at (x0, y0) displaced by `mv`
/// (eighths), writing the prediction into `dst`.
/// `version` selects the filter set (0 sixtap, 1-2
/// bilinear, 3 full-pel only).
#[allow(clippy::too_many_arguments)]
fn predict_inter_block(
    dst: &mut [u8],
    dst_stride: usize,
    x0: usize,
    y0: usize,
    ref_plane: &[u8],
    ref_stride: usize,
    ref_height: usize,
    mv: Mv,
    version: u32,
) {
    let (mut mv_row, mut mv_col) = mv;
    if version >= 3 {
        // No reconstruction filter: fractional parts are
        // truncated (the encoder guarantees full-pel luma
        // vectors; derived chroma vectors are truncated).
        mv_row &= !7;
        mv_col &= !7;
    }
    let src_x = ((x0 & 0xFFFF) as i32).saturating_add(mv_col >> 3);
    let src_y = ((y0 & 0xFFFF) as i32).saturating_add(mv_row >> 3);
    let x_frac = (mv_col & 7) as usize;
    let y_frac = (mv_row & 7) as usize;
    if x_frac == 0 && y_frac == 0 {
        for yy in 0..4usize {
            for xx in 0..4usize {
                let at = y0.saturating_add(yy).saturating_mul(dst_stride).saturating_add(x0).saturating_add(xx);
                let v = (ref_px(ref_plane, ref_stride, ref_height, src_x.saturating_add((xx & 3) as i32), src_y.saturating_add((yy & 3) as i32)) & 0xFF) as u8;
                if let Some(slot) = dst.get_mut(at) { *slot = v; }
            }
        }
        return;
    }
    let filters = if version == 0 { &SIXTAP_FILTERS } else { &BILINEAR_FILTERS };
    // Horizontal pass: 9 rows (2 above, 4 block, 3 below)
    // of 4 samples, each a 6-tap convolution clamped to
    // 0..255, then the vertical pass over those rows.
    let hfil = filters.get(x_frac & 7).copied().unwrap_or([0i32; 6]);
    let mut temp = [[0i32; 4]; 9];
    for r in 0..9usize {
        let sy = src_y.saturating_add((r & 15) as i32).saturating_sub(2);
        for c in 0..4usize {
            let sx = src_x.saturating_add((c & 3) as i32);
            let mut acc = 0i32;
            for k in 0..6usize {
                let tap = hfil.get(k).copied().unwrap_or(0);
                acc = acc.saturating_add(tap.saturating_mul(
                    ref_px(ref_plane, ref_stride, ref_height, sx.saturating_add((k & 7) as i32).saturating_sub(2), sy)));
            }
            if let Some(slot) = temp.get_mut(r).and_then(|row| row.get_mut(c)) {
                *slot = (acc.saturating_add(64) >> 7).clamp(0, 255);
            }
        }
    }
    let vfil = filters.get(y_frac & 7).copied().unwrap_or([0i32; 6]);
    for yy in 0..4usize {
        for xx in 0..4usize {
            let mut acc = 0i32;
            for k in 0..6usize {
                let tap = vfil.get(k).copied().unwrap_or(0);
                let sample = temp.get(yy.saturating_add(k)).and_then(|row| row.get(xx)).copied().unwrap_or(0);
                acc = acc.saturating_add(tap.saturating_mul(sample));
            }
            let at = y0.saturating_add(yy).saturating_mul(dst_stride).saturating_add(x0).saturating_add(xx);
            let v = (((acc.saturating_add(64) >> 7).clamp(0, 255)) & 0xFF) as u8;
            if let Some(slot) = dst.get_mut(at) { *slot = v; }
        }
    }
}

/// Chroma motion vector for one 4x4 chroma block: the
/// section 18.1 average of the four corresponding luma
/// subblock vectors (eighths of a chroma pixel).
fn chroma_mv(sub_mvs: &[Mv; 16], block: usize) -> Mv {
    let base = [0usize, 2, 8, 10].get(block & 3).copied().unwrap_or(0);
    let avg = |c: [i32; 4]| {
        let s = c.get(0).copied().unwrap_or(0).saturating_add(c.get(1).copied().unwrap_or(0))
            .saturating_add(c.get(2).copied().unwrap_or(0)).saturating_add(c.get(3).copied().unwrap_or(0));
        if s >= 0 { s.saturating_add(4) >> 3 } else { (s.saturating_neg().saturating_add(4) >> 3).saturating_neg() }
    };
    let gm = |off: usize| sub_mvs.get(base.saturating_add(off) & 15).copied().unwrap_or((0, 0));
    let rows = [gm(0).0, gm(1).0, gm(4).0, gm(5).0];
    let cols = [gm(0).1, gm(1).1, gm(4).1, gm(5).1];
    (avg(rows), avg(cols))
}

// ================= Frame decode =================

/// Parse the boolean-coded frame header (section 19.2).
/// `entropy` is the working probability state (defaults on
/// a key frame, carried state otherwise); `persistent` is
/// updated in place with any segmentation / loop-filter
/// delta changes. The caller commits or discards the
/// entropy updates per refresh_entropy_probs.
fn parse_header(
    dec: &mut BoolDec,
    keyframe: bool,
    version: u32,
    show_frame: bool,
    mut entropy: EntropyState,
    persistent: &mut PersistentState,
) -> FrameHeader {
    if keyframe {
        let _color_space = dec.literal(1);
        let _clamping = dec.literal(1);
    }
    let seg_enabled = dec.literal(1) != 0;
    let mut update_map = false;
    let mut seg_probs = [255u8; 3];
    if seg_enabled {
        update_map = dec.literal(1) != 0;
        if dec.literal(1) != 0 {
            // update_segment_feature_data: unflagged features
            // reset to 0.
            persistent.seg_feature_abs = dec.literal(1) != 0;
            persistent.seg_quant = [0; 4];
            for s in persistent.seg_quant.iter_mut() {
                if dec.literal(1) != 0 {
                    *s = dec.signed(7);
                }
            }
            persistent.seg_lf = [0; 4];
            for s in persistent.seg_lf.iter_mut() {
                if dec.literal(1) != 0 {
                    *s = dec.signed(6);
                }
            }
        }
        if update_map {
            for p in seg_probs.iter_mut() {
                if dec.literal(1) != 0 {
                    *p = (dec.literal(8) & 0xFF) as u8;
                }
            }
        }
    }
    let filter_type = dec.literal(1);
    let filter_level = (dec.literal(6) & 63) as i32;
    let sharpness = (dec.literal(3) & 7) as i32;
    let mut lf_adj_enable = false;
    if dec.literal(1) != 0 {
        lf_adj_enable = true;
        if dec.literal(1) != 0 {
            // Flagged deltas replace, unflagged persist.
            for d in persistent.ref_delta.iter_mut() {
                if dec.literal(1) != 0 {
                    *d = dec.signed(6);
                }
            }
            for d in persistent.mode_delta.iter_mut() {
                if dec.literal(1) != 0 {
                    *d = dec.signed(6);
                }
            }
        }
    }
    let log2_partitions = dec.literal(2);
    let y_ac_qi = (dec.literal(7) & 127) as i32;
    let mut quant_deltas = [0i32; 5];
    for d in quant_deltas.iter_mut() {
        if dec.literal(1) != 0 {
            *d = dec.signed(4);
        }
    }
    // Reference-buffer management (section 9.7/9.8). A key
    // frame refreshes last, golden and altref.
    let (mut refresh_last, mut refresh_golden, mut refresh_altref) = (true, true, true);
    let (mut copy_to_golden, mut copy_to_altref) = (0u32, 0u32);
    let mut sign_bias = [false; 4];
    let refresh_entropy_probs;
    if keyframe {
        refresh_entropy_probs = dec.literal(1) != 0;
    } else {
        refresh_golden = dec.literal(1) != 0;
        refresh_altref = dec.literal(1) != 0;
        if !refresh_golden {
            copy_to_golden = dec.literal(2);
        }
        if !refresh_altref {
            copy_to_altref = dec.literal(2);
        }
        if let Some(slot) = sign_bias.get_mut(REF_GOLDEN as usize) { *slot = dec.literal(1) != 0; }
        if let Some(slot) = sign_bias.get_mut(REF_ALTREF as usize) { *slot = dec.literal(1) != 0; }
        refresh_entropy_probs = dec.literal(1) != 0;
        refresh_last = dec.literal(1) != 0;
    }
    // Coefficient probability updates (section 13.4).
    for i in 0..32usize {
        for j in 0..3usize {
            for k in 0..11usize {
                let prob = COEFF_UPDATE_PROBS.get(i).and_then(|a| a.get(j)).and_then(|b| b.get(k)).copied().unwrap_or(255);
                if dec.bool(prob) != 0 {
                    if let Some(slot) = entropy.coeff_probs.get_mut(i).and_then(|a| a.get_mut(j)).and_then(|b| b.get_mut(k)) {
                        *slot = (dec.literal(8) & 0xFF) as u8;
                    }
                }
            }
        }
    }
    let mb_no_skip = dec.literal(1) != 0;
    let prob_skip_false = if mb_no_skip { (dec.literal(8) & 0xFF) as u8 } else { 0 };
    let (mut prob_intra, mut prob_last, mut prob_gf) = (0u8, 0u8, 0u8);
    if !keyframe {
        prob_intra = (dec.literal(8) & 0xFF) as u8;
        prob_last = (dec.literal(8) & 0xFF) as u8;
        prob_gf = (dec.literal(8) & 0xFF) as u8;
        if dec.literal(1) != 0 {
            for p in entropy.ymode_probs.iter_mut() {
                *p = (dec.literal(8) & 0xFF) as u8;
            }
        }
        if dec.literal(1) != 0 {
            for p in entropy.uv_mode_probs.iter_mut() {
                *p = (dec.literal(8) & 0xFF) as u8;
            }
        }
        // Motion-vector probability updates (section 17.2):
        // a 7-bit value, stored doubled (0 becomes 1).
        for comp in 0..2usize {
            for i in 0..19usize {
                let prob = MV_UPDATE_PROBS.get(comp).and_then(|a| a.get(i)).copied().unwrap_or(255);
                if dec.bool(prob) != 0 {
                    let x = (dec.literal(7) & 127) as u8;
                    if let Some(slot) = entropy.mv_probs.get_mut(comp).and_then(|a| a.get_mut(i)) {
                        *slot = if x == 0 { 1 } else { x.wrapping_shl(1) };
                    }
                }
            }
        }
    }
    FrameHeader {
        keyframe,
        version,
        show_frame,
        filter_type,
        filter_level,
        sharpness,
        seg_enabled,
        seg_feature_abs: persistent.seg_feature_abs,
        seg_quant: persistent.seg_quant,
        seg_lf: persistent.seg_lf,
        lf_adj_enable,
        ref_delta: persistent.ref_delta,
        mode_delta: persistent.mode_delta,
        log2_partitions,
        y_ac_qi,
        quant_deltas,
        refresh_last,
        refresh_golden,
        refresh_altref,
        copy_to_golden,
        copy_to_altref,
        sign_bias,
        refresh_entropy_probs,
        entropy,
        mb_no_skip,
        prob_skip_false,
        prob_intra,
        prob_last,
        prob_gf,
        update_map,
        seg_probs,
    }
}

/// One decoded frame from a `Vp8Decoder`.
pub struct DecodedFrame {
    pub image: Image,
    /// False for invisible (altref) frames, which update
    /// reference buffers but are not displayed.
    pub show_frame: bool,
    pub keyframe: bool,
}

/// Stateful VP8 stream decoder: holds the last / golden /
/// altref reference frames and the persistent probability,
/// segmentation and loop-filter-delta state. Feed frames in
/// decode order, starting from a key frame.
pub struct Vp8Decoder {
    width: u32,
    height: u32,
    /// [last, golden, altref]
    refs: [Option<RefFrame>; 3],
    entropy: EntropyState,
    persistent: PersistentState,
}

impl Default for Vp8Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Vp8Decoder {
    pub fn new() -> Self {
        Vp8Decoder {
            width: 0,
            height: 0,
            refs: [None, None, None],
            entropy: EntropyState::defaults(),
            persistent: PersistentState::new(),
        }
    }

    /// Decode one VP8 frame (key or inter). On error the
    /// reference frames are left unchanged; the stream
    /// should be restarted from a key frame.
    pub fn decode(&mut self, data: &[u8]) -> Result<DecodedFrame, &'static str> {
        if data.len() < 3 {
            return Err("vp8: truncated frame");
        }
        let gb = |i: usize| data.get(i).copied().unwrap_or(0) as u32;
        let tag = gb(0) | (gb(1).wrapping_shl(8)) | (gb(2).wrapping_shl(16));
        let keyframe = tag & 1 == 0;
        let version = (tag >> 1) & 7;
        let show_frame = (tag >> 4) & 1 != 0;
        let first_part_size = (tag >> 5) as usize;
        let first_start: usize;
        if keyframe {
            if data.len() < 10 {
                return Err("vp8: truncated frame");
            }
            if data.get(3..6).unwrap_or(&[]) != b"\x9d\x01\x2a" {
                return Err("vp8: bad start code");
            }
            let width = (gb(6) | (gb(7).wrapping_shl(8))) & 0x3FFF;
            let height = (gb(8) | (gb(9).wrapping_shl(8))) & 0x3FFF;
            check_dims(width, height)?;
            self.width = width;
            self.height = height;
            first_start = 10;
        } else {
            if self.width == 0 || self.refs.get(0).map(|r| r.is_none()).unwrap_or(true) {
                return Err("vp8: inter frame before key frame");
            }
            first_start = 3;
        }
        let (width, height) = (self.width, self.height);
        let (mb_w, mb_h) = (((width & 0xFFFF) as usize).saturating_add(15) / 16, ((height & 0xFFFF) as usize).saturating_add(15) / 16);

        // Entropy state: reset on a key frame; a frame's
        // updates are discarded afterwards when
        // refresh_entropy_probs is 0.
        let saved_entropy = if keyframe {
            EntropyState::defaults()
        } else {
            self.entropy.clone()
        };
        // Segmentation / loop-filter-delta state resets on
        // a key frame (segment map back to segment 0).
        let mut persistent = if keyframe {
            PersistentState::new()
        } else {
            self.persistent.clone()
        };
        if persistent.segment_map.len() != mb_w.saturating_mul(mb_h) {
            persistent.segment_map = vec![0; mb_w.saturating_mul(mb_h)];
        }

        let first_end = first_start.saturating_add(first_part_size).min(data.len());
        let mut dec = BoolDec::new(data.get(first_start..first_end).unwrap_or(&[]));
        let header = parse_header(
            &mut dec,
            keyframe,
            version,
            show_frame,
            saved_entropy.clone(),
            &mut persistent,
        );

        // Token partitions follow the first partition,
        // preceded by (n-1) 24-bit sizes.
        let n_parts = (1usize).wrapping_shl(header.log2_partitions & 3); // r36 literal(2) field, masked
        let mut pos = first_end;
        let mut part_sizes: Vec<usize> = Vec::new();
        for _ in 0..n_parts.saturating_sub(1) {
            if pos.saturating_add(3) > data.len() {
                return Err("vp8: truncated partition sizes");
            }
            part_sizes.push(
                (data.get(pos).copied().unwrap_or(0) as usize)
                    | ((data.get(pos.saturating_add(1)).copied().unwrap_or(0) as usize).wrapping_shl(8))
                    | ((data.get(pos.saturating_add(2)).copied().unwrap_or(0) as usize).wrapping_shl(16)),
            );
            pos = pos.saturating_add(3);
        }
        let mut token_decs: Vec<BoolDec> = Vec::new();
        for i in 0..n_parts {
            let end = if i.saturating_add(1) < n_parts {
                pos.saturating_add(part_sizes.get(i).copied().unwrap_or(0)).min(data.len())
            } else {
                data.len()
            };
            token_decs.push(BoolDec::new(data.get(pos.min(end)..end).unwrap_or(&[])));
            pos = end;
        }

        // Macroblock prediction records from the first
        // partition.
        let mut mbs: Vec<MbInfo> = Vec::with_capacity(mb_w.saturating_mul(mb_h));
        let mut above_eff: Vec<[u8; 16]> = vec![[0; 16]; mb_w];
        let mut new_segment_map = persistent.segment_map.clone();
        for mb_y in 0..mb_h {
            let mut left_eff = [0u8; 16];
            for mb_x in 0..mb_w {
                let seg_at = mb_y.saturating_mul(mb_w).saturating_add(mb_x);
                let segment = if header.seg_enabled && header.update_map {
                    let s = (dec.tree(&[2, 4, 0, -1, -2, -3], &header.seg_probs) & 3) as u8;
                    if let Some(slot) = new_segment_map.get_mut(seg_at) { *slot = s; }
                    s
                } else if header.seg_enabled {
                    persistent.segment_map.get(seg_at).copied().unwrap_or(0)
                } else {
                    0
                };
                let skip = header.mb_no_skip && dec.bool(header.prob_skip_false) != 0;
                let mut mb = MbInfo::intra();
                mb.segment = segment;
                mb.skip = skip;
                let intra = keyframe || dec.bool(header.prob_intra) == 0;
                if intra {
                    if keyframe {
                        mb.y_mode =
                            (dec.tree(&[-4, 2, 4, 6, 0, -1, -2, -3], &[145, 156, 163, 128]) & 15) as u8;
                    } else {
                        mb.y_mode =
                            (dec.tree(&[0, 2, 4, 6, -1, -2, -3, -4], &header.entropy.ymode_probs) & 15)
                                as u8;
                    }
                    if mb.y_mode == B_PRED {
                        for by in 0..4usize {
                            for bx in 0..4usize {
                                let mode = if keyframe {
                                    let above = if by > 0 {
                                        mb.b_modes.get(by.saturating_sub(1).saturating_mul(4).saturating_add(bx)).copied().unwrap_or(0)
                                    } else {
                                        above_eff.get(mb_x).and_then(|a| a.get(12usize.saturating_add(bx))).copied().unwrap_or(0)
                                    };
                                    let left = if bx > 0 {
                                        mb.b_modes.get(by.saturating_mul(4).saturating_add(bx).saturating_sub(1)).copied().unwrap_or(0)
                                    } else {
                                        left_eff.get(by.saturating_mul(4).saturating_add(3)).copied().unwrap_or(0)
                                    };
                                    let probs = KF_BMODE_PROB.get((above & 15) as usize)
                                        .and_then(|a| a.get((left & 15) as usize)).copied().unwrap_or([128u8; 9]);
                                    (dec.tree(
                                        &[
                                            0, 2, -1, 4, -2, 6, 8, 12, -3, 10, -5, -6, -4, 14,
                                            -7, 16, -8, -9,
                                        ],
                                        &probs,
                                    ) & 15) as u8
                                } else {
                                    (dec.tree(
                                        &[
                                            0, 2, -1, 4, -2, 6, 8, 12, -3, 10, -5, -6, -4, 14,
                                            -7, 16, -8, -9,
                                        ],
                                        &INTER_BMODE_PROBS,
                                    ) & 15) as u8
                                };
                                if let Some(slot) = mb.b_modes.get_mut(by.saturating_mul(4).saturating_add(bx)) { *slot = mode; }
                            }
                        }
                    }
                    mb.uv_mode = if keyframe {
                        (dec.tree(&[0, 2, -1, 4, -2, -3], &[142, 114, 183]) & 15) as u8
                    } else {
                        (dec.tree(&[0, 2, -1, 4, -2, -3], &header.entropy.uv_mode_probs) & 15) as u8
                    };
                } else {
                    // Inter macroblock: reference frame, then
                    // the motion-vector mode (section 16.2).
                    mb.y_mode = B_PRED; // placeholder; not intra
                    mb.ref_frame = if dec.bool(header.prob_last) == 0 {
                        REF_LAST
                    } else if dec.bool(header.prob_gf) == 0 {
                        REF_GOLDEN
                    } else {
                        REF_ALTREF
                    };
                    let (nearest, near, best, cnt) = find_near_mvs(
                        &mbs,
                        mb_x,
                        mb_y,
                        mb_w,
                        mb_h,
                        mb.ref_frame,
                        &header.sign_bias,
                    );
                    let mc = |a: usize, b: usize| MODE_CONTEXTS.get(cnt.get(a).copied().unwrap_or(0) & 15)
                        .and_then(|row| row.get(b)).copied().unwrap_or(128);
                    let probs = [mc(0, 0), mc(1, 1), mc(2, 2), mc(3, 3)];
                    mb.inter_mode =
                        (dec.tree(&[0, 2, -1, 4, -2, 6, -3, -4], &probs) & 15) as u8;
                    match mb.inter_mode {
                        MV_ZERO => mb.mv = (0, 0),
                        MV_NEAREST => mb.mv = nearest,
                        MV_NEAR => mb.mv = near,
                        MV_NEW => {
                            let diff = read_mv(&mut dec, &header.entropy.mv_probs);
                            mb.mv = clamp_mv(
                                (best.0.saturating_add(diff.0), best.1.saturating_add(diff.1)),
                                mb_x,
                                mb_y,
                                mb_w,
                                mb_h,
                            );
                        }
                        _ => {
                            // SPLITMV: partition, then a mode
                            // per subset (section 16.4).
                            // Partition leaves: 0 top/bottom,
                            // 1 left/right, 2 quarters, 3 4x4.
                            let part = dec.tree(
                                &[-3, 2, -2, 4, 0, -1],
                                &MV_PARTITION_PROBS,
                            );
                            let subsets: &[&[usize]] = match part {
                                0 => &[
                                    &[0, 1, 2, 3, 4, 5, 6, 7],
                                    &[8, 9, 10, 11, 12, 13, 14, 15],
                                ],
                                1 => &[
                                    &[0, 1, 4, 5, 8, 9, 12, 13],
                                    &[2, 3, 6, 7, 10, 11, 14, 15],
                                ],
                                2 => &[
                                    &[0, 1, 4, 5],
                                    &[2, 3, 6, 7],
                                    &[8, 9, 12, 13],
                                    &[10, 11, 14, 15],
                                ],
                                _ => &[
                                    &[0], &[1], &[2], &[3], &[4], &[5], &[6], &[7], &[8],
                                    &[9], &[10], &[11], &[12], &[13], &[14], &[15],
                                ],
                            };
                            for subset in subsets {
                                let origin = subset.get(0).copied().unwrap_or(0) & 15;
                                let (ox, oy) = (((origin % 4) & 3) as i32, ((origin / 4) & 3) as i32);
                                // Left / above subblock vectors,
                                // crossing into neighbour
                                // macroblocks at the edges.
                                let left_mv = if ox > 0 {
                                    mb.sub_mvs.get(origin.saturating_sub(1)).copied().unwrap_or((0, 0))
                                } else {
                                    neighbour_sub_mv(
                                        &mbs,
                                        mb_w,
                                        ((mb_x & 0xFFFF) as i32).saturating_sub(1),
                                        (mb_y & 0xFFFF) as i32,
                                        ((oy.saturating_mul(4).saturating_add(3)) & 15) as usize,
                                    )
                                };
                                let above_mv = if oy > 0 {
                                    mb.sub_mvs.get(origin.saturating_sub(4)).copied().unwrap_or((0, 0))
                                } else {
                                    neighbour_sub_mv(
                                        &mbs,
                                        mb_w,
                                        (mb_x & 0xFFFF) as i32,
                                        ((mb_y & 0xFFFF) as i32).saturating_sub(1),
                                        ((12i32.saturating_add(ox)) & 15) as usize,
                                    )
                                };
                                let lez = left_mv == (0, 0);
                                let aez = above_mv == (0, 0);
                                let lea = left_mv == above_mv;
                                let ctx = if lea && lez {
                                    4
                                } else if lea {
                                    3
                                } else if aez {
                                    2
                                } else if lez {
                                    1
                                } else {
                                    0
                                };
                                // Leaves: 0 left, 1 above,
                                // 2 zero, 3 new.
                                let sub_probs = SUB_MV_REF_PROBS.get(ctx & 7).copied().unwrap_or([128u8; 3]);
                                let sub_mode = dec.tree(
                                    &[0, 2, -1, 4, -2, -3],
                                    &sub_probs,
                                );
                                let mv = match sub_mode {
                                    0 => left_mv,
                                    1 => above_mv,
                                    2 => (0, 0),
                                    _ => {
                                        let diff =
                                            read_mv(&mut dec, &header.entropy.mv_probs);
                                        (best.0.saturating_add(diff.0), best.1.saturating_add(diff.1))
                                    }
                                };
                                for &sub in subset.iter() {
                                    if let Some(slot) = mb.sub_mvs.get_mut(sub & 15) { *slot = mv; }
                                }
                            }
                            mb.mv = mb.sub_mvs.get(15).copied().unwrap_or((0, 0));
                        }
                    }
                    if mb.inter_mode != MV_SPLIT {
                        mb.sub_mvs = [mb.mv; 16];
                    }
                }
                left_eff = eff_b_modes(&mb);
                if let Some(slot) = above_eff.get_mut(mb_x) { *slot = left_eff; }
                mbs.push(mb);
            }
        }

        // Coefficient decode + reconstruction, macroblock by
        // macroblock in raster order.
        let (y_stride, c_stride) = (mb_w.saturating_mul(16), mb_w.saturating_mul(8));
        let mut y_plane = vec![0u8; y_stride.saturating_mul(mb_h).saturating_mul(16)];
        let mut u_plane = vec![0u8; c_stride.saturating_mul(mb_h).saturating_mul(8)];
        let mut v_plane = vec![0u8; c_stride.saturating_mul(mb_h).saturating_mul(8)];
        // Above context flags (has-coefficient) per column.
        let mut y_top = vec![0u8; mb_w.saturating_mul(4)];
        let mut u_top = vec![0u8; mb_w.saturating_mul(2)];
        let mut v_top = vec![0u8; mb_w.saturating_mul(2)];
        let mut y2_top = vec![0u8; mb_w];

        let mut mb_has_coeffs = vec![false; mb_w.saturating_mul(mb_h)];
        for mb_y in 0..mb_h {
            let (mut y_left, mut u_left, mut v_left, mut y2_left) =
                ([0u8; 4], [0u8; 2], [0u8; 2], 0u8);
            for mb_x in 0..mb_w {
                let mb_owned = mbs.get(mb_y.saturating_mul(mb_w).saturating_add(mb_x)).copied().unwrap_or(MbInfo::intra());
            let mb = &mb_owned;
                let dq = dequant_factors(&header, mb.segment);
                let mut y_coeffs = [[0i32; 16]; 16];
                let mut u_coeffs = [[0i32; 16]; 4];
                let mut v_coeffs = [[0i32; 16]; 4];
                if mb.skip {
                    for bx in 0..4usize {
                        if let Some(slot) = y_top.get_mut(mb_x.saturating_mul(4).saturating_add(bx)) { *slot = 0; }
                    }
                    y_left = [0; 4];
                    for bx in 0..2usize {
                        if let Some(slot) = u_top.get_mut(mb_x.saturating_mul(2).saturating_add(bx)) { *slot = 0; }
                        if let Some(slot) = v_top.get_mut(mb_x.saturating_mul(2).saturating_add(bx)) { *slot = 0; }
                    }
                    u_left = [0; 2];
                    v_left = [0; 2];
                    if mb.has_y2() {
                        if let Some(slot) = y2_top.get_mut(mb_x) { *slot = 0; }
                        y2_left = 0;
                    }
                } else {
                    let dec = match token_decs.get_mut(mb_y % n_parts.max(1)) { Some(d) => d, None => return Err("vp8: token partition missing") };
                    let probs = &header.entropy.coeff_probs;
                    if mb.has_y2() {
                        let mut y2 = [0i32; 16];
                        let ctx = (y2_top.get(mb_x).copied().unwrap_or(0).saturating_add(y2_left) & 3) as usize;
                        let has = decode_block(dec, probs, 1, 0, ctx, dq.get(2).copied().unwrap_or(0), dq.get(3).copied().unwrap_or(0), &mut y2);
                        if let Some(slot) = mb_has_coeffs.get_mut(mb_y.saturating_mul(mb_w).saturating_add(mb_x)) { *slot |= has; }
                        if let Some(slot) = y2_top.get_mut(mb_x) { *slot = has as u8; }
                        y2_left = has as u8;
                        let dcs = inverse_wht(&y2);
                        for i in 0..16usize {
                            let dc = dcs.get(i).copied().unwrap_or(0);
                            if let Some(slot) = y_coeffs.get_mut(i).and_then(|b| b.get_mut(0)) { *slot = dc; }
                        }
                    }
                    let (btype, first) = if mb.has_y2() { (0, 1) } else { (3, 0) };
                    let mut y_has = [0u8; 16];
                    for by in 0..4usize {
                        for bx in 0..4usize {
                            let above = if by == 0 {
                                y_top.get(mb_x.saturating_mul(4).saturating_add(bx)).copied().unwrap_or(0)
                            } else {
                                y_has.get(by.saturating_sub(1).saturating_mul(4).saturating_add(bx)).copied().unwrap_or(0)
                            };
                            let left =
                                if bx == 0 { y_left.get(by).copied().unwrap_or(0) } else { y_has.get(by.saturating_mul(4).saturating_add(bx).saturating_sub(1)).copied().unwrap_or(0) };
                            let mut block = y_coeffs.get(by.saturating_mul(4).saturating_add(bx)).copied().unwrap_or([0i32; 16]);
                            let has = decode_block(
                                dec,
                                probs,
                                btype,
                                first,
                                (above.saturating_add(left) & 3) as usize,
                                dq.get(0).copied().unwrap_or(0),
                                dq.get(1).copied().unwrap_or(0),
                                &mut block,
                            );
                            if let Some(slot) = y_coeffs.get_mut(by.saturating_mul(4).saturating_add(bx)) { *slot = block; }
                            if let Some(slot) = y_has.get_mut(by.saturating_mul(4).saturating_add(bx)) { *slot = has as u8; }
                            if let Some(slot) = mb_has_coeffs.get_mut(mb_y.saturating_mul(mb_w).saturating_add(mb_x)) { *slot |= has; }
                        }
                    }
                    for bx in 0..4usize {
                        let v = y_has.get(12usize.saturating_add(bx)).copied().unwrap_or(0);
                        if let Some(slot) = y_top.get_mut(mb_x.saturating_mul(4).saturating_add(bx)) { *slot = v; }
                    }
                    for by in 0..4usize {
                        let v = y_has.get(by.saturating_mul(4).saturating_add(3)).copied().unwrap_or(0);
                        if let Some(slot) = y_left.get_mut(by) { *slot = v; }
                    }
                    for (coeffs, top, left_flags) in [
                        (&mut u_coeffs, &mut u_top, &mut u_left),
                        (&mut v_coeffs, &mut v_top, &mut v_left),
                    ] {
                        let mut has = [0u8; 4];
                        for by in 0..2usize {
                            for bx in 0..2usize {
                                let above = if by == 0 {
                                    top.get(mb_x.saturating_mul(2).saturating_add(bx)).copied().unwrap_or(0)
                                } else {
                                    has.get(by.saturating_sub(1).saturating_mul(2).saturating_add(bx)).copied().unwrap_or(0)
                                };
                                let left = if bx == 0 {
                                    left_flags.get(by).copied().unwrap_or(0)
                                } else {
                                    has.get(by.saturating_mul(2).saturating_add(bx).saturating_sub(1)).copied().unwrap_or(0)
                                };
                                let mut block = coeffs.get(by.saturating_mul(2).saturating_add(bx)).copied().unwrap_or([0i32; 16]);
                                let h = decode_block(
                                    dec,
                                    probs,
                                    2,
                                    0,
                                    (above.saturating_add(left) & 3) as usize,
                                    dq.get(4).copied().unwrap_or(0),
                                    dq.get(5).copied().unwrap_or(0),
                                    &mut block,
                                );
                                if let Some(slot) = coeffs.get_mut(by.saturating_mul(2).saturating_add(bx)) { *slot = block; }
                                if let Some(slot) = has.get_mut(by.saturating_mul(2).saturating_add(bx)) { *slot = h as u8; }
                                if let Some(slot) = mb_has_coeffs.get_mut(mb_y.saturating_mul(mb_w).saturating_add(mb_x)) { *slot |= h; }
                            }
                        }
                        if let Some(slot) = top.get_mut(mb_x.saturating_mul(2)) { *slot = has.get(2).copied().unwrap_or(0); }
                        if let Some(slot) = top.get_mut(mb_x.saturating_mul(2).saturating_add(1)) { *slot = has.get(3).copied().unwrap_or(0); }
                        if let Some(slot) = left_flags.get_mut(0) { *slot = has.get(1).copied().unwrap_or(0); }
                        if let Some(slot) = left_flags.get_mut(1) { *slot = has.get(3).copied().unwrap_or(0); }
                    }
                }

                // Prediction + residual.
                let (x0, y0) = (mb_x.saturating_mul(16), mb_y.saturating_mul(16));
                if mb.ref_frame != REF_INTRA {
                    let ref_idx = ((mb.ref_frame.saturating_sub(1)) & 3) as usize;
                    let reference = match self.refs.get(ref_idx) {
                        Some(Some(r)) => r.clone(),
                        _ => return Err("vp8: reference frame not available"),
                    };
                    for by in 0..4usize {
                        for bx in 0..4usize {
                            let (sx, sy) = (x0.saturating_add(bx.saturating_mul(4)), y0.saturating_add(by.saturating_mul(4)));
                            predict_inter_block(
                                &mut y_plane,
                                y_stride,
                                sx,
                                sy,
                                &reference.y,
                                y_stride,
                                mb_h.saturating_mul(16),
                                mb.sub_mvs.get(by.saturating_mul(4).saturating_add(bx)).copied().unwrap_or((0, 0)),
                                header.version,
                            );
                            add_residual(
                                &mut y_plane,
                                y_stride,
                                sx,
                                sy,
                                &y_coeffs.get(by.saturating_mul(4).saturating_add(bx)).copied().unwrap_or([0i32; 16]),
                            );
                        }
                    }
                    for (plane, ref_plane, coeffs) in [
                        (&mut u_plane, &reference.u, &u_coeffs),
                        (&mut v_plane, &reference.v, &v_coeffs),
                    ] {
                        for by in 0..2usize {
                            for bx in 0..2usize {
                                let block = by.saturating_mul(2).saturating_add(bx);
                                let (sx, sy) = (mb_x.saturating_mul(8).saturating_add(bx.saturating_mul(4)), mb_y.saturating_mul(8).saturating_add(by.saturating_mul(4)));
                                predict_inter_block(
                                    plane,
                                    c_stride,
                                    sx,
                                    sy,
                                    ref_plane,
                                    c_stride,
                                    mb_h.saturating_mul(8),
                                    chroma_mv(&mb.sub_mvs, block),
                                    header.version,
                                );
                                add_residual(plane, c_stride, sx, sy, &coeffs.get(block).copied().unwrap_or([0i32; 16]));
                            }
                        }
                    }
                } else if mb.y_mode == B_PRED {
                    for by in 0..4usize {
                        for bx in 0..4usize {
                            let (sx, sy) = (x0.saturating_add(bx.saturating_mul(4)), y0.saturating_add(by.saturating_mul(4)));
                            let mut above = [0i32; 8];
                            for k in 0..8usize {
                                let v = if bx == 3 && by > 0 && k >= 4 {
                                    // Top-right samples of the
                                    // right column come from the
                                    // row above the macroblock.
                                    get_px(
                                        &y_plane,
                                        y_stride,
                                        ((x0.saturating_add(16).saturating_add(k.saturating_sub(4))) & 0xFFFF) as i32,
                                        ((y0 & 0xFFFF) as i32).saturating_sub(1),
                                    )
                                } else {
                                    get_px(
                                        &y_plane,
                                        y_stride,
                                        ((sx.saturating_add(k)) & 0xFFFF) as i32,
                                        ((sy & 0xFFFF) as i32).saturating_sub(1),
                                    )
                                };
                                if let Some(slot) = above.get_mut(k) { *slot = v; }
                            }
                            let mut left = [0i32; 4];
                            for k in 0..4usize {
                                let v = get_px(
                                    &y_plane,
                                    y_stride,
                                    ((sx & 0xFFFF) as i32).saturating_sub(1),
                                    ((sy.saturating_add(k)) & 0xFFFF) as i32,
                                );
                                if let Some(slot) = left.get_mut(k) { *slot = v; }
                            }
                            let x =
                                get_px(&y_plane, y_stride, ((sx & 0xFFFF) as i32).saturating_sub(1), ((sy & 0xFFFF) as i32).saturating_sub(1));
                            let pred = predict_b(mb.b_modes.get(by.saturating_mul(4).saturating_add(bx)).copied().unwrap_or(0), &above, &left, x);
                            for yy in 0..4usize {
                                for xx in 0..4usize {
                                    let at = sy.saturating_add(yy).saturating_mul(y_stride).saturating_add(sx).saturating_add(xx);
                                    let v = pred.get(yy.saturating_mul(4).saturating_add(xx)).copied().unwrap_or(0);
                                    if let Some(slot) = y_plane.get_mut(at) { *slot = v; }
                                }
                            }
                            add_residual(
                                &mut y_plane,
                                y_stride,
                                sx,
                                sy,
                                &y_coeffs.get(by.saturating_mul(4).saturating_add(bx)).copied().unwrap_or([0i32; 16]),
                            );
                        }
                    }
                    for (plane, coeffs) in [(&mut u_plane, &u_coeffs), (&mut v_plane, &v_coeffs)]
                    {
                        predict_mb(plane, c_stride, mb_x, mb_y, 8, mb.uv_mode);
                        for by in 0..2usize {
                            for bx in 0..2usize {
                                add_residual(
                                    plane,
                                    c_stride,
                                    mb_x.saturating_mul(8).saturating_add(bx.saturating_mul(4)),
                                    mb_y.saturating_mul(8).saturating_add(by.saturating_mul(4)),
                                    &coeffs.get(by.saturating_mul(2).saturating_add(bx)).copied().unwrap_or([0i32; 16]),
                                );
                            }
                        }
                    }
                } else {
                    predict_mb(&mut y_plane, y_stride, mb_x, mb_y, 16, mb.y_mode);
                    for by in 0..4usize {
                        for bx in 0..4usize {
                            add_residual(
                                &mut y_plane,
                                y_stride,
                                x0.saturating_add(bx.saturating_mul(4)),
                                y0.saturating_add(by.saturating_mul(4)),
                                &y_coeffs.get(by.saturating_mul(4).saturating_add(bx)).copied().unwrap_or([0i32; 16]),
                            );
                        }
                    }
                    for (plane, coeffs) in [(&mut u_plane, &u_coeffs), (&mut v_plane, &v_coeffs)]
                    {
                        predict_mb(plane, c_stride, mb_x, mb_y, 8, mb.uv_mode);
                        for by in 0..2usize {
                            for bx in 0..2usize {
                                add_residual(
                                    plane,
                                    c_stride,
                                    mb_x.saturating_mul(8).saturating_add(bx.saturating_mul(4)),
                                    mb_y.saturating_mul(8).saturating_add(by.saturating_mul(4)),
                                    &coeffs.get(by.saturating_mul(2).saturating_add(bx)).copied().unwrap_or([0i32; 16]),
                                );
                            }
                        }
                    }
                }
            }
        }

        loop_filter(
            &header,
            &mbs,
            &mb_has_coeffs,
            mb_w,
            mb_h,
            &mut y_plane,
            &mut u_plane,
            &mut v_plane,
        );

        let image = yuv_to_rgb(&y_plane, y_stride, &u_plane, &v_plane, c_stride, width, height);
        let current = RefFrame { y: y_plane, u: u_plane, v: v_plane };

        // Reference-buffer updates (sections 9.7/9.8).
        // Copies are taken from the pre-frame buffers.
        let old_last = self.refs.get(0).cloned().unwrap_or(None);
        let old_golden = self.refs.get(1).cloned().unwrap_or(None);
        let old_altref = self.refs.get(2).cloned().unwrap_or(None);
        if header.refresh_golden {
            if let Some(slot) = self.refs.get_mut(1) { *slot = Some(current.clone()); }
        } else if header.copy_to_golden == 1 {
            if let Some(slot) = self.refs.get_mut(1) { *slot = old_last.clone(); }
        } else if header.copy_to_golden == 2 {
            if let Some(slot) = self.refs.get_mut(1) { *slot = old_altref.clone(); }
        }
        if header.refresh_altref {
            if let Some(slot) = self.refs.get_mut(2) { *slot = Some(current.clone()); }
        } else if header.copy_to_altref == 1 {
            if let Some(slot) = self.refs.get_mut(2) { *slot = old_last.clone(); }
        } else if header.copy_to_altref == 2 {
            if let Some(slot) = self.refs.get_mut(2) { *slot = old_golden.clone(); }
        }
        if header.refresh_last {
            if let Some(slot) = self.refs.get_mut(0) { *slot = Some(current); }
        }

        // Commit persistent state; entropy updates only when
        // refresh_entropy_probs says so.
        if header.seg_enabled && header.update_map {
            persistent.segment_map = new_segment_map;
        }
        self.persistent = persistent;
        self.entropy = if header.refresh_entropy_probs {
            header.entropy.clone()
        } else {
            saved_entropy
        };

        Ok(DecodedFrame { image, show_frame: header.show_frame, keyframe })
    }
}

/// Decode a VP8 key frame (the contents of a `VP8 ` chunk)
/// to an opaque Image; alpha from ALPH is applied by the
/// caller.
pub fn decode_vp8(data: &[u8]) -> Result<Image, &'static str> {
    if data.len() < 3 || data.get(0).copied().unwrap_or(1) & 1 != 0 {
        return Err("vp8: not a key frame");
    }
    Ok(Vp8Decoder::new().decode(data)?.image)
}

/// YUV 4:2:0 to RGB, BT.601 studio range, libwebp fixed
/// point with fancy (triangle) chroma upsampling.
fn yuv_to_rgb(
    y_plane: &[u8],
    y_stride: usize,
    u_plane: &[u8],
    v_plane: &[u8],
    c_stride: usize,
    width: u32,
    height: u32,
) -> Image {
    let (w, h) = ((width & 0xFFFF) as usize, (height & 0xFFFF) as usize);
    // Chroma dimensions of the picture (the planes are padded
    // to whole macroblocks; fancy upsampling clamps neighbour
    // coordinates to the picture, not the padding).
    let (c_w, c_h) = (w.saturating_add(1) / 2, h.saturating_add(1) / 2);
    // Fancy upsampling: (9a + 3b + 3c + d + 8) >> 4, where a is
    // the nearest chroma sample, b its horizontal neighbour
    // towards the pixel, c the vertical neighbour and d the
    // diagonal; neighbours clamp at the edges. This is the
    // exact libwebp triangle filter (verified byte-exact
    // against PIL/libwebp on the Stage 76 fixtures).
    let sample = |plane: &[u8], x: usize, y: usize| -> i32 {
        let (cx, cy) = (x / 2, y / 2);
        let bx = if x % 2 == 0 { cx.saturating_sub(1) } else { cx.saturating_add(1).min(c_w.saturating_sub(1)) };
        let by = if y % 2 == 0 { cy.saturating_sub(1) } else { cy.saturating_add(1).min(c_h.saturating_sub(1)) };
        let gp = |px: usize, py: usize| plane.get(py.saturating_mul(c_stride).saturating_add(px)).copied().unwrap_or(0) as i32;
        let (a, b, c, d) = (gp(cx, cy), gp(bx, cy), gp(cx, by), gp(bx, by));
        (9i32.saturating_mul(a).saturating_add(3i32.saturating_mul(b)).saturating_add(3i32.saturating_mul(c)).saturating_add(d).saturating_add(8)) >> 4
    };
    let mut pixels = vec![0u32; w.saturating_mul(h)]; // r36 capped by check_dims
    for y in 0..h {
        for x in 0..w {
            let yy = y_plane.get(y.saturating_mul(y_stride).saturating_add(x)).copied().unwrap_or(0) as i32;
            let cb = sample(u_plane, x, y);
            let cr = sample(v_plane, x, y);
            let mulhi = |v: i32, c: i32| v.saturating_mul(c) >> 8;
            let clip = |v: i32| (((v >> 6).clamp(0, 255)) & 0xFF) as u32;
            let r = clip(mulhi(yy, 19077).saturating_add(mulhi(cr, 26149)).saturating_sub(14234));
            let g = clip(mulhi(yy, 19077).saturating_sub(mulhi(cb, 6419)).saturating_sub(mulhi(cr, 13320)).saturating_add(8708));
            let b = clip(mulhi(yy, 19077).saturating_add(mulhi(cb, 33050)).saturating_sub(17685));
            if let Some(slot) = pixels.get_mut(y.saturating_mul(w).saturating_add(x)) {
                *slot = 0xFF00_0000 | r.wrapping_shl(16) | g.wrapping_shl(8) | b;
            }
        }
    }
    Image { width, height, pixels, intrinsic_width: None, intrinsic_height: None, intrinsic_ratio: None, svg_meet: false }
}

/// Decode an ALPH chunk to width*height alpha bytes.
/// Header byte: compression (bits 0-1: 0 raw, 1 VP8L),
/// filter (bits 2-3: 0 none, 1 horizontal, 2 vertical,
/// 3 gradient), preprocessing (bits 4-5, encoder-side only).
pub fn decode_alpha(chunk: &[u8], width: u32, height: u32) -> Result<Vec<u8>, &'static str> {
    check_dims(width, height)?; // r36: w*h below was unchecked for direct callers
    if chunk.is_empty() {
        return Err("webp: empty ALPH chunk");
    }
    let head = chunk.get(0).copied().unwrap_or(0);
    let (compression, filter) = (head & 3, (head >> 2) & 3);
    let (w, h) = ((width & 0xFFFF) as usize, (height & 0xFFFF) as usize);
    let mut alpha = match compression {
        0 => {
            if chunk.len().saturating_sub(1) < w.saturating_mul(h) {
                return Err("webp: truncated raw alpha");
            }
            chunk.get(1..1usize.saturating_add(w.saturating_mul(h))).unwrap_or(&[]).to_vec()
        }
        1 => {
            let img = decode_vp8l_sized(chunk.get(1..).unwrap_or(&[]), width, height)?;
            if img.width != width || img.height != height {
                return Err("webp: ALPH dimensions mismatch");
            }
            // Alpha is stored in the green channel.
            img.pixels.iter().map(|p| (((p >> 8) & 0xFF) & 0xFF) as u8).collect()
        }
        _ => return Err("webp: unknown ALPH compression"),
    };
    // Unfilter (predictors use already-reconstructed values;
    // arithmetic wraps modulo 256).
    match filter {
        0 => {}
        1 => {
            // Horizontal: predictor is the left neighbour, or
            // the pixel above at the start of a row.
            for y in 0..h {
                if y > 0 {
                    let pred = alpha.get(y.saturating_sub(1).saturating_mul(w)).copied().unwrap_or(0);
                    if let Some(slot) = alpha.get_mut(y.saturating_mul(w)) { *slot = slot.wrapping_add(pred); }
                }
                for x in 1..w {
                    let pred = alpha.get(y.saturating_mul(w).saturating_add(x).saturating_sub(1)).copied().unwrap_or(0);
                    if let Some(slot) = alpha.get_mut(y.saturating_mul(w).saturating_add(x)) { *slot = slot.wrapping_add(pred); }
                }
            }
        }
        2 => {
            // Vertical: predictor is the pixel above, or the
            // left neighbour on the first row.
            for x in 1..w {
                let pred = alpha.get(x.saturating_sub(1)).copied().unwrap_or(0);
                if let Some(slot) = alpha.get_mut(x) { *slot = slot.wrapping_add(pred); }
            }
            for y in 1..h {
                for x in 0..w {
                    let pred = alpha.get(y.saturating_sub(1).saturating_mul(w).saturating_add(x)).copied().unwrap_or(0);
                    if let Some(slot) = alpha.get_mut(y.saturating_mul(w).saturating_add(x)) { *slot = slot.wrapping_add(pred); }
                }
            }
        }
        _ => {
            for y in 0..h {
                for x in 0..w {
                    let ga = |px: usize, py: usize| alpha.get(py.saturating_mul(w).saturating_add(px)).copied().unwrap_or(0) as i32;
                    let pred = if x == 0 && y == 0 {
                        0
                    } else if y == 0 {
                        ga(x.saturating_sub(1), y)
                    } else if x == 0 {
                        ga(x, y.saturating_sub(1))
                    } else {
                        let left = ga(x.saturating_sub(1), y);
                        let top = ga(x, y.saturating_sub(1));
                        let top_left = ga(x.saturating_sub(1), y.saturating_sub(1));
                        (left.saturating_add(top).saturating_sub(top_left)).clamp(0, 255)
                    };
                    if let Some(slot) = alpha.get_mut(y.saturating_mul(w).saturating_add(x)) {
                        *slot = slot.wrapping_add((pred & 0xFF) as u8);
                    }
                }
            }
        }
    }
    Ok(alpha)
}
