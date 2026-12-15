//! Poseidon2 over BN254 with state size 3, as Bedrock's `compress` runs it.
//!
//! The same permutation as `jf-poseidon2`'s with `Poseidon2ParamsBn3` (rounds, constants and
//! mixing), on field elements held as 8 little-endian `u32` words in ordinary (non-Montgomery)
//! form. In the guest, multiplication is RISC Zero's accelerated `modmul_256` (124 cycles against
//! `ark-ff`'s 1,491); addition stays in software, which is cheaper than the accelerated one. On the
//! host, multiplication goes through `ark-ff`, so the host tests exercise everything else.
//!
//! Constants generated from `jf-poseidon2` (jellyfish rev 8d80230358e900f8d63765a937f63f4978ca1daa,
//! `constants/bn254.rs`). The tests compare them, and `compress`, with `jf-poseidon2` and Bedrock.

/// BN254's scalar field modulus r.
pub const MODULUS: Element = Element([
    0xf000_0001,
    0x43e1_f593,
    0x79b9_7091,
    0x2833_e848,
    0x8181_585d,
    0xb850_45b6,
    0xe131_a029,
    0x3064_4e72,
]);

const ZERO: Element = Element([0; 8]);

/// The external rounds' constants, 8 rounds of 3.
static RC3_EXT: [[Element; 3]; 8] = [
    [
        Element([
            0x9705_2816,
            0x59a0_9a1a,
            0x8bb4_c37a,
            0x7f8f_cde4,
            0x3f78_04ef,
            0x8bdd_d3a9,
            0x5517_b7fd,
            0x1d06_6a25,
        ]),
        Element([
            0xd32c_1610,
            0xb723_8547,
            0x1367_b68e,
            0xb7c6_fef3,
            0xebcc_6120,
            0xac3f_089c,
            0x5f6f_2dc6,
            0x29da_efb5,
        ]),
        Element([
            0xb0b4_e1d1,
            0x9e8b_7ad7,
            0x08ec_5c4f,
            0x2572_d76f,
            0xd959_d701,
            0x1ecb_d88a,
            0x4a78_ee00,
            0x1f2c_b162,
        ]),
    ],
    [
        Element([
            0xd84f_31e5,
            0xdb06_72de,
            0x53bb_c6e1,
            0xb11f_092a,
            0x3d14_aa27,
            0xbd77_c0ed,
            0xf157_35f2,
            0x0aad_2e79,
        ]),
        Element([
            0x95b4_3f28,
            0x091c_cf15,
            0xf1de_ce66,
            0x3702_8a98,
            0x4094_375f,
            0xd6f6_61dd,
            0x8617_738c,
            0x2252_624f,
        ]),
        Element([
            0x9018_d735,
            0xd49f_4f2c,
            0x524b_2b87,
            0x91c2_0626,
            0x291d_a1ff,
            0x5a65_a84a,
            0x928b_3848,
            0x1a24_913a,
        ]),
    ],
    [
        Element([
            0x508f_c47a,
            0x4fd6_dae1,
            0xdff4_97b1,
            0x0a41_515d,
            0x5f11_ebb1,
            0x7bfc_427b,
            0x1759_b74d,
            0x22fc_468f,
        ]),
        Element([
            0x617f_6e4d,
            0xefd6_5515,
            0x0b41_21d5,
            0xe619_56ff,
            0xc9ca_107a,
            0x9cd0_26e9,
            0x7f1f_89ed,
            0x1059_ca78,
        ]),
        Element([
            0xe8b9_81ce,
            0xa45c_bbfa,
            0x0bf6_f155,
            0x2123_011f,
            0xd877_de98,
            0xf61f_3536,
            0x3584_61d8,
            0x02be_9473,
        ]),
    ],
    [
        Element([
            0x1a50_84a4,
            0xa1ff_3a44,
            0xac5b_8736,
            0xaba9_b669,
            0xc82e_d623,
            0x2778_a749,
            0x3296_2d46,
            0x0ec9_6c8e,
        ]),
        Element([
            0x814d_f57e,
            0x48fb_2e4d,
            0xb8c9_9f96,
            0x5a47_a7cd,
            0x3c45_fa3f,
            0x5442_d955,
            0x0736_7740,
            0x292f_906e,
        ]),
        Element([
            0xffe5_657e,
            0x0c63_f0b2,
            0xa394_ea46,
            0xcc61_1160,
            0x0f5e_39a5,
            0x26c1_1b9a,
            0x4157_b867,
            0x2749_8244,
        ]),
    ],
    [
        Element([
            0xf874_7ad0,
            0x78d0_4aa6,
            0xd8e4_f101,
            0x5da1_8ea9,
            0x91bd_a32e,
            0x626e_d934,
            0x7fbc_9ab1,
            0x1acd_63c6,
        ]),
        Element([
            0x2a28_b5a5,
            0xca8c_86cd,
            0xe232_3ec3,
            0x1bf9_3375,
            0xe58e_f690,
            0xc4e3_144b,
            0x70e8_ab66,
            0x19f8_a5d6,
        ]),
        Element([
            0x7b9b_6893,
            0xe1cf_bb5f,
            0x51f6_c92a,
            0x0681_93ea,
            0xdf10_a011,
            0x6efa_40d2,
            0x519a_d7a8,
            0x1c0d_c443,
        ]),
    ],
    [
        Element([
            0x2498_7d3d,
            0x180e_4c32,
            0xb4f6_a2c4,
            0xfbea_b33c,
            0xe421_dc19,
            0x50fe_7190,
            0xa406_8dbe,
            0x14b3_9e7a,
        ]),
        Element([
            0x28b0_795e,
            0xafb1_e35e,
            0x9f01_f021,
            0xb820_fc51,
            0xa6c5_61b7,
            0x8f28_c63e,
            0xbd82_6ec5,
            0x1d44_9b71,
        ]),
        Element([
            0xa9e9_87fc,
            0x7652_4dc0,
            0x89d1_2522,
            0x89de_1416,
            0x60fe_9d8e,
            0x60fa_97fe,
            0x9baa_ddbb,
            0x1ea2_c9a8,
        ]),
    ],
    [
        Element([
            0xdb3c_7ff1,
            0x134d_5cef,
            0xa0e9_c058,
            0x591f_9a46,
            0x3d6a_2bd7,
            0xb57e_9c1c,
            0x4353_5a8c,
            0x0478_d66d,
        ]),
        Element([
            0x7b00_bebe,
            0x1cde_5e4a,
            0x86c4_00b2,
            0x662e_26ad,
            0x717f_9cd2,
            0xf608_f3b2,
            0x1eec_e6a6,
            0x1927_2db7,
        ]),
        Element([
            0xaf13_4166,
            0x039b_e846,
            0x6a87_ef75,
            0xb2dd_1bd6,
            0xf092_08ab,
            0xc749_c746,
            0x335c_ab33,
            0x1422_6537,
        ]),
    ],
    [
        Element([
            0x61f9_a9ce,
            0xf912_f449,
            0xa1c2_e823,
            0xb21c_21e4,
            0xd976_a088,
            0x9dfe_38c0,
            0x5956_294f,
            0x01fd_6af1,
        ]),
        Element([
            0x4e5f_2a57,
            0x5ad8_518d,
            0xd229_ba5a,
            0xaee2_e62e,
            0x8b2c_ab1a,
            0x7bca_190b,
            0xd626_ec30,
            0x18e5_abed,
        ]),
        Element([
            0x1c84_fda6,
            0x0e2d_54dc,
            0xa409_926d,
            0x97c0_21a3,
            0xd3b3_5e32,
            0xabbd_ffa6,
            0xba05_90f5,
            0x0fc1_bbce,
        ]),
    ],
];

/// The internal rounds' constants, 56 rounds of 1.
static RC3_INT: [Element; 56] = [
    Element([
        0x3597_d4b5,
        0x4995_73f2,
        0x4730_8731,
        0xcedd_192f,
        0xbff0_15b8,
        0xb63e_1855,
        0x54b1_e764,
        0x1a1d_063e,
    ]),
    Element([
        0x5b25_7c37,
        0xb91b_002c,
        0xc1aa_3793,
        0x0823_5dcc,
        0x6259_0637,
        0x839d_1095,
        0x3fdf_8e68,
        0x26ab_c66f,
    ]),
    Element([
        0xff4d_7be8,
        0x0b3c_2b12,
        0xabca_92a7,
        0x0754_427a,
        0xed5a_ed37,
        0x81a5_78cf,
        0xd887_3853,
        0x0c7c_64a9,
    ]),
    Element([
        0x1354_b495,
        0xedd3_8383,
        0x0dc3_86b0,
        0xba2e_bac3,
        0xd08b_2d1e,
        0x9e17_f0b6,
        0x69e9_fab7,
        0x1cf5_9987,
    ]),
    Element([
        0xe66b_0109,
        0x7aba_0b97,
        0xa966_9bc1,
        0x1982_8764,
        0x61e9_e08b,
        0x564c_a604,
        0x66be_31b7,
        0x0f5e_3a85,
    ]),
    Element([
        0x531c_976e,
        0x42bf_3d7a,
        0x180b_7d4b,
        0xf359_a53a,
        0xb079_4a01,
        0x95e6_0e4d,
        0x19ea_90d8,
        0x18df_6a9d,
    ]),
    Element([
        0xfa31_23dc,
        0x4e32_4055,
        0x3b9d_25ef,
        0xd0ea_1d3a,
        0x3c6e_601a,
        0x6e4b_782c,
        0x5c05_38ac,
        0x04f7_bf2c,
    ]),
    Element([
        0x8b89_ebe6,
        0xe55d_5462,
        0x4aa2_328c,
        0xe770_c058,
        0x2374_8531,
        0x3c40_0585,
        0x2255_206e,
        0x29c7_6ce2,
    ]),
    Element([
        0xdbc5_ff15,
        0x00e0_e945,
        0xc610_8dbe,
        0x65b1_b8e9,
        0xb434_7f5d,
        0xc053_659a,
        0x45b7_8e85,
        0x198d_425a,
    ]),
    Element([
        0x0c3f_df74,
        0x49d3_a9a9,
        0x78b3_c49d,
        0xa7ff_7f68,
        0xc598_a1da,
        0x6af3_cc79,
        0x6296_cd5e,
        0x25ee_27ab,
    ]),
    Element([
        0xa96d_1381,
        0xc0f8_8687,
        0x0c55_b1b2,
        0x0584_5d7d,
        0xc0b6_eb15,
        0x2456_1001,
        0xaf41_a1e0,
        0x138e_a8e0,
    ]),
    Element([
        0x01d9_5687,
        0x4013_370a,
        0x9811_f2ca,
        0x4285_1b5b,
        0xa2ee_fd0e,
        0xf6e7_c2cb,
        0x3fab_671e,
        0x3061_97fb,
    ]),
    Element([
        0x00e8_f620,
        0x8641_9eaf,
        0xe5b4_2504,
        0x21db_7565,
        0x894d_4f1a,
        0x2b66_f0b4,
        0xdc32_a443,
        0x1a0c_7d52,
    ]),
    Element([
        0xa2c5_4a9f,
        0xaa52_997d,
        0x5163_cd6c,
        0xebfb_e5f5,
        0x5c8b_dfcc,
        0x3ff8_6a8e,
        0xde80_915f,
        0x2b46_b418,
    ]),
    Element([
        0xb582_9f64,
        0xfb46_e312,
        0xdb48_e05b,
        0x613a_1af5,
        0xb967_3af9,
        0x01f8_b777,
        0x0085_8737,
        0x12d3_e0dc,
    ]),
    Element([
        0xb19b_3a1f,
        0xba33_8a5c,
        0x230f_648d,
        0xfb2b_f768,
        0xd21d_089f,
        0x70f5_002e,
        0x74dc_3a88,
        0x2633_90cf,
    ]),
    Element([
        0x2b00_3dcd,
        0x7d54_3db5,
        0x40f9_6f1d,
        0xf8ab_b5af,
        0xca60_7ad0,
        0x0ac8_84b4,
        0x5fe6_68a6,
        0x0a14_f33a,
    ]),
    Element([
        0x9bc6_83b9,
        0xd847_df82,
        0x0117_1a1d,
        0x27be_3a4f,
        0x9d68_b2da,
        0x1a5e_8650,
        0x8651_3eab,
        0x28ea_d9c5,
    ]),
    Element([
        0xe1a7_416c,
        0xea16_cda6,
        0xabe7_1cff,
        0x888f_0ea1,
        0x1bdb_2ac9,
        0x0972_031f,
        0x28c3_c643,
        0x1c6a_b1c3,
    ]),
    Element([
        0xc5b4_2c94,
        0x3234_6015,
        0x08cb_98a9,
        0x4f6d_ecd6,
        0x9f7f_8de0,
        0x2b25_0023,
        0xc0b8_1979,
        0x1fc7_e71b,
    ]),
    Element([
        0x3a0d_daa8,
        0xe6dd_85b9,
        0xc952_650e,
        0xc0c1_e197,
        0x6029_8f17,
        0xe380_e0d8,
        0x3a42_b2ec,
        0x03e1_07eb,
    ]),
    Element([
        0x941d_78cd,
        0x4545_05f6,
        0x7c08_697f,
        0x4645_2ca5,
        0xf88b_772c,
        0x69c0_d52b,
        0x1f38_1a46,
        0x2d35_4a25,
    ]),
    Element([
        0x826f_794b,
        0xd14b_4606,
        0x1606_eda3,
        0x5225_51d6,
        0xbc56_6d1c,
        0xf687_ef14,
        0xb05d_94ba,
        0x094a_f88a,
    ]),
    Element([
        0x9d13_96f7,
        0xd52b_2d24,
        0x2e31_95a9,
        0xe1ab_5b6f,
        0xf02f_8ca5,
        0x19bc_aeab,
        0x3bf3_d2dc,
        0x1970_5b78,
    ]),
    Element([
        0x2271_200e,
        0x60ce_f685,
        0x7d74_0a3e,
        0x8723_b16b,
        0xe54f_c5b2,
        0x1fcc_33fe,
        0x3a8b_ce3f,
        0x09bf_4acc,
    ]),
    Element([
        0x3f3b_5e4e,
        0x543a_073f,
        0x301f_7058,
        0x3413_732f,
        0x8fab_6284,
        0x50f8_3c0c,
        0x0db6_013c,
        0x1803_f820,
    ]),
    Element([
        0x2faf_3e5c,
        0xd41f_7fef,
        0x4454_c0ad,
        0xbf6f_b02d,
        0x0b8d_1f38,
        0x3059_5b16,
        0x0462_44de,
        0x0f80_afb5,
    ]),
    Element([
        0x1952_9d78,
        0x7dc3_f982,
        0x3f4a_6fea,
        0xabcf_cf64,
        0xc1cf_c964,
        0xd77f_0088,
        0x504f_15c3,
        0x126e_e1f8,
    ]),
    Element([
        0xd7d0_a591,
        0xef86_f991,
        0x3175_ddf8,
        0x0ffb_4ee6,
        0x1955_2ca1,
        0x69bf_b3d9,
        0x0cfc_c60f,
        0x23c2_03d1,
    ]),
    Element([
        0x7744_fb94,
        0x7c5a_339f,
        0xeec2_cf74,
        0x3dec_1ee4,
        0x5fa3_a630,
        0xec0d_0970,
        0x8b14_3709,
        0x2a2a_e15d,
    ]),
    Element([
        0x8197_0b2b,
        0xb6b5_d890,
        0x6cb4_61bb,
        0xc3d3_b300,
        0xab63_43ec,
        0x47e5_c381,
        0x586e_d6ef,
        0x07b6_0dee,
    ]),
    Element([
        0x3c93_11bd,
        0x132c_fe58,
        0xbaa7_d152,
        0x8a98_a320,
        0x94c1_ae3d,
        0x885d_95c4,
        0x9be3_edfd,
        0x2731_6b55,
    ]),
    Element([
        0xc034_2e76,
        0x2f5f_9af0,
        0xa743_ed66,
        0xef83_4cc2,
        0xd3f8_4311,
        0xd893_7cb2,
        0x157c_32b8,
        0x1d5c_49ba,
    ]),
    Element([
        0x4096_8488,
        0x7c24_bd59,
        0x9799_38f6,
        0x09c0_1bf6,
        0xb850_b5ec,
        0x3327_74e0,
        0x7816_3b2f,
        0x2f8b_124e,
    ]),
    Element([
        0x0113_b3d5,
        0x665f_7526,
        0x54e5_1d84,
        0x1d4c_ba65,
        0x9a9c_e21b,
        0xdc5b_7aa0,
        0x4574_16b6,
        0x1e68_43a5,
    ]),
    Element([
        0x2164_1d4b,
        0x1f5b_c79f,
        0xc6a1_89ab,
        0xa68d_af9a,
        0x929c_8ad9,
        0x5fca_25c9,
        0x35f6_50c5,
        0x11cd_f00a,
    ]),
    Element([
        0x7eb5_60bc,
        0xe82b_5b9b,
        0xc773_55b7,
        0x608b_2815,
        0x8158_d6d4,
        0x2ef3_6e58,
        0xd3bb_c5e4,
        0x2163_2de3,
    ]),
    Element([
        0x1c18_498a,
        0x49d7_b5c5,
        0xf2a3_29e4,
        0x255a_e48e,
        0xfbd2_45e0,
        0x97b2_7025,
        0x8452_efbd,
        0x0de6_2575,
    ]),
    Element([
        0xa083_8098,
        0x9b09_546b,
        0x6f0f_b6b0,
        0xdd9e_1e1c,
        0xd976_cc01,
        0xe2fe_bfd4,
        0x53e7_5213,
        0x2ad2_53c0,
    ]),
    Element([
        0x8d60_b077,
        0xd357_02e3,
        0x13c8_13b7,
        0x3dd4_9cdd,
        0xc39b_3be9,
        0x6ec7_681e,
        0xd638_72dc,
        0x1d6b_169e,
    ]),
    Element([
        0x6cfe_f7fe,
        0xc3a5_4e70,
        0xa24d_5568,
        0x0be3_ea70,
        0x41b6_7fed,
        0xb912_7c49,
        0xa143_664b,
        0x1660_b740,
    ]),
    Element([
        0x376c_cbfe,
        0x96a2_9f10,
        0x12cf_8790,
        0xceac_dddb,
        0xdeef_76e0,
        0x114f_4ca2,
        0x1de8_1f34,
        0x0065_a92d,
    ]),
    Element([
        0x5871_040d,
        0xcf30_d50a,
        0xcbc4_869b,
        0x353e_be2c,
        0xda7d_672c,
        0x7367_f823,
        0x2025_3598,
        0x1f11_f065,
    ]),
    Element([
        0x7df0_693e,
        0x1108_52d1,
        0x9b67_59ba,
        0x3bd1_d1a3,
        0x14a2_c3dd,
        0xb437_ce7b,
        0x5dd5_a5d1,
        0x2659_6f5c,
    ]),
    Element([
        0xaf91_860f,
        0x6743_db15,
        0x3a5f_1e70,
        0x8539_c416,
        0xfcf8_b6d3,
        0x7bf3_056e,
        0x27e4_5a2f,
        0x16f4_9bc7,
    ]),
    Element([
        0x8dd3_9e5f,
        0xe1a4_e743,
        0xea8b_3dc5,
        0x568f_eaf7,
        0xfb33_1bf4,
        0x9954_175e,
        0x45b3_e311,
        0x1abe_1deb,
    ]),
    Element([
        0xa15f_ba59,
        0x020d_34ae,
        0xaec5_f102,
        0x9f5d_b92a,
        0xca54_8b77,
        0xd899_3a74,
        0xb669_84d1,
        0x0e42_6cca,
    ]),
    Element([
        0x03f6_a6c6,
        0xa841_9243,
        0x902d_534f,
        0x0071_684b,
        0x4205_3f1f,
        0x4933_bd19,
        0xe2e8_957f,
        0x0e7c_30c2,
    ]),
    Element([
        0x1d3f_c69d,
        0x4c76_e1f3,
        0xe352_8ead,
        0x6166_ded6,
        0xc7ed_ff1d,
        0x1622_708f,
        0xca92_cf0a,
        0x0812_a017,
    ]),
    Element([
        0xcf01_0d54,
        0x2e27_6b47,
        0x6edd_7a9c,
        0x68af_e502,
        0xdb96_0400,
        0xbba9_49d1,
        0xdf2b_c1b5,
        0x21a5_ade3,
    ]),
    Element([
        0x3f87_49ce,
        0x72b1_a523,
        0xf50e_5afe,
        0xbd10_1945,
        0xa058_c6c6,
        0xad71_1bf1,
        0x6381_6c84,
        0x01f3_0354,
    ]),
    Element([
        0x0f0c_1c8b,
        0x4dca_a82b,
        0x8dbd_0fdf,
        0x8bf2_f939,
        0xc2d0_6a5e,
        0x028c_2aaf,
        0xf038_c0e2,
        0x0b11_5572,
    ]),
    Element([
        0x6ef5_9e2f,
        0x3460_613b,
        0x42bc_910a,
        0x27fc_24db,
        0x43f5_0d2e,
        0xf0ef_2555,
        0x99b6_2fd4,
        0x1c38_ec0b,
    ]),
    Element([
        0xd880_c53e,
        0xb1d0_b254,
        0x06a2_97d4,
        0x2f5d_3146,
        0xf4ac_737b,
        0x425c_3ff1,
        0x6662_72e8,
        0x1c89_c6d9,
    ]),
    Element([
        0x1bb8_8f8f,
        0x8b71_e231,
        0x097a_5eb3,
        0x21ad_4880,
        0xae4c_042a,
        0xf6d4_4008,
        0x3580_356b,
        0x0332_6e64,
    ]),
    Element([
        0x9910_a4c9,
        0x5bdd_e229,
        0x34b5_dceb,
        0x50f2_7a64,
        0x0e51_e3ad,
        0x67ce_e9ea,
        0x054f_b73f,
        0x2680_76b0,
    ]),
];

/// An element of BN254's scalar field: 8 little-endian `u32` words, below the modulus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Element([u32; 8]);

impl Element {
    /// The element whose 32 little-endian bytes are `bytes`, if it is below the modulus.
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let (chunks, _) = bytes.as_chunks::<4>();
        let element = Self(std::array::from_fn(|i| u32::from_le_bytes(chunks[i])));
        element.below_modulus().then_some(element)
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(self.0) {
            *chunk = word.to_le_bytes();
        }
        bytes
    }

    fn below_modulus(self) -> bool {
        for (word, modulus) in self.0.iter().zip(MODULUS.0).rev() {
            if *word != modulus {
                return *word < modulus;
            }
        }
        false
    }

    /// `self + other`, reduced: the 256-bit sum, and the sum minus the modulus, keeping the second
    /// unless it borrowed. Both inputs are below the modulus (under 2^254), so the sum fits in 256
    /// bits and one subtraction reduces it.
    #[must_use]
    #[expect(
        clippy::needless_range_loop,
        reason = "indexed loops over the fixed 8 words keep the guest's addition straight-line"
    )]
    fn add(self, other: Self) -> Self {
        let mut sum = [0; 8];
        let mut carry = false;
        for i in 0..8 {
            let (partial, first) = self.0[i].overflowing_add(other.0[i]);
            let (total, second) = partial.overflowing_add(u32::from(carry));
            sum[i] = total;
            carry = first | second;
        }
        let mut reduced = [0; 8];
        let mut borrow = false;
        for i in 0..8 {
            let (partial, first) = sum[i].overflowing_sub(MODULUS.0[i]);
            let (total, second) = partial.overflowing_sub(u32::from(borrow));
            reduced[i] = total;
            borrow = first | second;
        }
        Self(if borrow { sum } else { reduced })
    }

    #[must_use]
    fn mul(self, other: Self) -> Self {
        multiply(self, other)
    }

    /// `self^5`: two squarings and a multiplication.
    fn pow5(self) -> Self {
        let square = self.mul(self);
        square.mul(square).mul(self)
    }
}

#[cfg(all(target_os = "zkvm", target_arch = "riscv32"))]
fn multiply(a: Element, b: Element) -> Element {
    let mut product = [0; 8];
    risc0_bigint2::field::modmul_256(&a.0, &b.0, &MODULUS.0, &mut product);
    Element(product)
}

#[cfg(not(all(target_os = "zkvm", target_arch = "riscv32")))]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "field multiplication is modular"
)]
fn multiply(a: Element, b: Element) -> Element {
    use ark_ff::{BigInt, PrimeField as _};

    let field = |element: Element| {
        let bytes = element.to_le_bytes();
        let (limbs, _) = bytes.as_chunks::<8>();
        let limbs = std::array::from_fn(|i| u64::from_le_bytes(limbs[i]));
        ark_bn254::Fr::from_bigint(BigInt::new(limbs)).expect("an element is below the modulus")
    };
    let mut bytes = [0; 32];
    let limbs = (field(a) * field(b)).into_bigint().0;
    for (chunk, limb) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(limbs) {
        *chunk = limb.to_le_bytes();
    }
    Element::from_le_bytes(&bytes).expect("a product is below the modulus")
}

/// The external rounds' linear layer for state size 3: each element plus the sum of all three.
fn external_mix(state: &mut [Element; 3]) {
    let sum = state[0].add(state[1]).add(state[2]);
    for element in state.iter_mut() {
        *element = element.add(sum);
    }
}

/// The internal rounds' linear layer for state size 3: diagonal `[1, 1, 2]` plus the sum.
fn internal_mix(state: &mut [Element; 3]) {
    let sum = state[0].add(state[1]).add(state[2]);
    state[0] = state[0].add(sum);
    state[1] = state[1].add(sum);
    state[2] = state[2].add(state[2]).add(sum);
}

fn external_round(state: &mut [Element; 3], constants: &[Element; 3]) {
    for (element, constant) in state.iter_mut().zip(constants) {
        *element = element.add(*constant).pow5();
    }
    external_mix(state);
}

fn internal_round(state: &mut [Element; 3], constant: Element) {
    state[0] = state[0].add(constant).pow5();
    internal_mix(state);
}

/// `jf-poseidon2`'s `permute_mut` for `Poseidon2ParamsBn3`.
fn permute(state: &mut [Element; 3]) {
    external_mix(state);
    let (first, last) = RC3_EXT.split_at(4);
    for constants in first {
        external_round(state, constants);
    }
    for constant in RC3_INT {
        internal_round(state, constant);
    }
    for constants in last {
        external_round(state, constants);
    }
}

/// Bedrock's `Poseidon2Bn254Hasher::compress`: the state `[a, b, 0]`, permuted, its first element.
#[must_use]
pub fn compress(a: Element, b: Element) -> Element {
    let mut state = [a, b, ZERO];
    permute(&mut state);
    state[0]
}

#[cfg(test)]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "field arithmetic is modular"
)]
mod tests {
    use ark_bn254::Fr;
    use ark_ff::{AdditiveGroup as _, BigInt, Field as _, PrimeField as _};
    use jf_poseidon2::{Poseidon2Params as _, constants::bn254::Poseidon2ParamsBn3};
    use logos_blockchain_poseidon2::{Digest as _, Poseidon2Bn254Hasher};

    use super::*;

    fn from_field(element: Fr) -> Element {
        let mut bytes = [0; 32];
        for (chunk, limb) in bytes
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(element.into_bigint().0)
        {
            *chunk = limb.to_le_bytes();
        }
        Element::from_le_bytes(&bytes).unwrap()
    }

    fn to_field(element: Element) -> Fr {
        let bytes = element.to_le_bytes();
        let (limbs, _) = bytes.as_chunks::<8>();
        Fr::from_bigint(BigInt::new(std::array::from_fn(|i| {
            u64::from_le_bytes(limbs[i])
        })))
        .unwrap()
    }

    /// Pairs spread across the field, each from the last, so every word varies.
    fn cases() -> Vec<(Fr, Fr)> {
        let mut cases = vec![
            (Fr::ZERO, Fr::ZERO),
            (Fr::ONE, Fr::ZERO),
            (Fr::ZERO, Fr::ONE),
            (-Fr::ONE, -Fr::ONE),
        ];
        let base = Fr::from(0x9e37_79b9_7f4a_7c15_u64).square().square();
        let mut x = base;
        for _ in 0..32 {
            let y = x.square() + base;
            cases.push((x, y));
            x = y * base;
        }
        cases
    }

    #[test]
    fn the_constants_are_jf_poseidon2s() {
        let external: Vec<[Element; 3]> = Poseidon2ParamsBn3::external_rc()
            .iter()
            .map(|round| round.map(from_field))
            .collect();
        assert_eq!(external.as_slice(), RC3_EXT.as_slice());
        let internal: Vec<Element> = Poseidon2ParamsBn3::internal_rc()
            .iter()
            .copied()
            .map(from_field)
            .collect();
        assert_eq!(internal.as_slice(), RC3_INT.as_slice());
        assert_eq!(
            (
                Poseidon2ParamsBn3::D,
                Poseidon2ParamsBn3::EXT_ROUNDS,
                Poseidon2ParamsBn3::INT_ROUNDS
            ),
            (5, 8, 56)
        );
        // The internal layer hard-codes the diagonal [1, 1, 2] for state size 3, as jf-poseidon2's
        // does; its table says the same.
        assert_eq!(
            Poseidon2ParamsBn3::internal_mat_diag_m_1(),
            &[Fr::ONE, Fr::ONE, Fr::from(2_u64)]
        );
    }

    #[test]
    fn compress_is_bedrocks() {
        for (a, b) in cases() {
            assert_eq!(
                to_field(compress(from_field(a), from_field(b))),
                Poseidon2Bn254Hasher::compress(&[a, b]),
                "{a}, {b}"
            );
        }
    }

    #[test]
    fn arithmetic_matches_the_field() {
        for (a, b) in cases() {
            let (x, y) = (from_field(a), from_field(b));
            assert_eq!(to_field(x.add(y)), a + b, "{a} + {b}");
            assert_eq!(to_field(x.mul(y)), a * b, "{a} * {b}");
            assert_eq!(to_field(x.pow5()), a.pow([5]), "{a}^5");
        }
    }

    #[test]
    fn encoding_rejects_the_modulus_and_above() {
        assert_eq!(Element::from_le_bytes(&MODULUS.to_le_bytes()), None);
        assert_eq!(Element::from_le_bytes(&[0xff; 32]), None);
        let below = from_field(-Fr::ONE);
        assert_eq!(Element::from_le_bytes(&below.to_le_bytes()), Some(below));
    }
}
