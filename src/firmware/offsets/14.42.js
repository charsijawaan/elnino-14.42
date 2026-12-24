// PS5 firmware 14.42 offsets, measured and verified on retail PS5 Pro 14.42.
// Relative to the module base derived from the CSSFontFace client vtable.

//#region 14.42
const OFFSETS = {
  firmware: '14.42',
  calibrated: true,

  wk_client_ap: 0x726dbd0,
  wk_fake_client_vtable: 0x726d948,
  wk_function_ap: 0x7162570,
  wk_function_slot2: 0x47f7d70,

  wk_client_font_property_changed: 0x4021750,
  wk_pivot: 0x6ad821e,
  wk_capture: 0x6ad81fb,
  wk_ret: 0x4021750,
  wk_pop_rax_ret: 0x405c71e,
  wk_pop_rdi_ret: 0x40488b2,
  wk_pop_rsi_ret: 0x403ee7a,
  wk_pop_rdx_ret: 0x42b420c,
  wk_pop_rcx_ret: 0x40a0537,
  wk_pop_r8_ret: 0x40ace1c,
  wk_pop_r9_ret: 0x40a0536,
  wk_store_rax_ret: 0x40585af,
  wk_pop_rsp_ret: 0x40c1488,
};
//#endregion
