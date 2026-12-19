// Guest fault handler and boot breakpoint (split from main.cpp).
#include "fault.h"

#include <intrin.h>

#include "runtime/coverage.h"
#include "runtime/guest_memory.h"
#include "runtime/kernel_hle.h"
#include "runtime/log.h"
#include "runtime/mission_capture.h"
#include "runtime/mmio.h"
#include "runtime/port_io.h"
#include "runtime/teb.h"

namespace fault {

namespace {

bool g_stop_at_main = false;

LONG CALLBACK VehHandler(EXCEPTION_POINTERS* info) {
  auto* record = info->ExceptionRecord;
  auto* context = info->ContextRecord;
  const uint32_t code = static_cast<uint32_t>(record->ExceptionCode);
  const uint32_t address = static_cast<uint32_t>(
      reinterpret_cast<uintptr_t>(record->ExceptionAddress));

  // Benign host exceptions that must not be reported as guest faults:
  // 0x40010006/0x4001000A OutputDebugString(A/W), 0x406D1388 thread name.
  if (code == 0x40010006u || code == 0x4001000Au || code == 0x406D1388u) {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  if (code == EXCEPTION_BREAKPOINT && address == kMainXapiStartup && g_stop_at_main) {
    teb::HostScope host;
    rt::log_line("[boot] MAIN_REACHED mainXapiStartup @ %08X (thread %lu)", address,
                 GetCurrentThreadId());
    rt::log_line("[boot] eip=%08X esp=%08X ebp=%08X", context->Eip, context->Esp,
                 context->Ebp);
    cov::dump();
    hle::print_summary();
    rt::log_line("[boot] RESULT stop-at-main: OK");
    hle::shutdown();
    rt::log_shutdown();
    TerminateProcess(GetCurrentProcess(), 0);
    return EXCEPTION_CONTINUE_SEARCH;
  }

  teb::HostScope host;
  // Coverage traps (runtime/coverage.cpp) are self-removing; anything else falls
  // through to the fault report below.
  if (cov::active() && cov::handle(info) == EXCEPTION_CONTINUE_EXECUTION) {
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  // Mission-descriptor capture traps (runtime/mission_capture.cpp).
  if (missioncap::active() && missioncap::handle(info) != 0) {
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  // EV-0034: title code runs at IOPL=3 on Xbox, so the XDK libraries execute
  // real port I/O; a Win32 process faults it (0xC0000096) and the VEH emulates it.
  if (code == STATUS_PRIVILEGED_INSTRUCTION &&
      portio::handle_privileged(context)) {
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  if (code == EXCEPTION_ACCESS_VIOLATION && record->NumberParameters >= 2) {
    const uint32_t fault_va = static_cast<uint32_t>(record->ExceptionInformation[1]);
    if (mmio::in_range(fault_va)) {
      // EV-0027: the MMIO aperture cannot be mapped in a 32-bit process.
      if (mmio::handle_fault(context, fault_va,
                             record->ExceptionInformation[0] == 1)) {
        return EXCEPTION_CONTINUE_EXECUTION;
      }
    }
    // EV-0156: guest threads run on host stacks that commit on demand. The
    // mission's render path reads a few bytes past a stack-resident buffer
    // (SetVSConstant/upload memcpy, fault at the commit boundary
    // 0x0B740000); on Xbox the stack pages are already committed so the same
    // over-read is harmless. Commit reserved pages lazily instead of dying.
    if (record->ExceptionInformation[0] != 2) {  // not an execute fault
      MEMORY_BASIC_INFORMATION mbi{};
      if (VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(fault_va)),
                       &mbi, sizeof(mbi)) != 0 &&
          mbi.State == MEM_RESERVE) {
        void* const page = reinterpret_cast<void*>(
            static_cast<uintptr_t>(fault_va) & ~static_cast<uintptr_t>(0xFFF));
        if (VirtualAlloc(page, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE) != nullptr) {
          static uint32_t committed = 0;
          if (committed++ < 16) {
            rt::log_line("[fault] committed reserved page %08X on demand #%u", fault_va,
                         committed);
          }
          return EXCEPTION_CONTINUE_EXECUTION;
        }
      }
    }
    rt::log_line("[fault] ACCESS_VIOLATION %s at %08X (eip=%08X esp=%08X ebp=%08X tid=%lu)",
                 record->ExceptionInformation[0] == 0 ? "read"
                 : record->ExceptionInformation[0] == 1 ? "write"
                                                         : "execute",
                 fault_va, context->Eip,
                 context->Esp, context->Ebp, GetCurrentThreadId());
  } else {
    rt::log_line("[fault] exception 0x%08X at %08X (eip=%08X esp=%08X ebp=%08X tid=%lu)",
                 code, address, context->Eip, context->Esp, context->Ebp,
                 GetCurrentThreadId());
  }
  {
    HMODULE fault_mod = nullptr;
    char fault_mod_name[MAX_PATH] = {};
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(context->Eip), &fault_mod) &&
        fault_mod != nullptr) {
      GetModuleFileNameA(fault_mod, fault_mod_name, sizeof(fault_mod_name));
      const char* base = strrchr(fault_mod_name, '\\');
      rt::log_line("[fault]   eip module=%s base=%p off=%08X", base ? base + 1 : fault_mod_name,
                   fault_mod, context->Eip - reinterpret_cast<uint32_t>(fault_mod));
    }
    // Walk the EBP frame chain resolving each return address to its module.
    // Guest threads run HLE/host code on the identity-mapped guest stack, so
    // frames mix guest VAs (unresolved) and host code (exe/DLLs).
    uint32_t frame = context->Ebp;
    for (int i = 0; i < 40 && frame >= 0x10000u && frame < 0x7FFE0000u; ++i) {
      const uint32_t* const fp =
          reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(frame));
      const uint32_t ret = fp[1];
      const uint32_t next = fp[0];
      HMODULE m = nullptr;
      if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                 GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             reinterpret_cast<LPCSTR>(ret), &m) &&
          m != nullptr) {
        char mn[MAX_PATH] = {};
        GetModuleFileNameA(m, mn, sizeof(mn));
        const char* mb = strrchr(mn, '\\');
        rt::log_line("[fault]   frame %d ebp=%08X ret=%08X %s+%X", i, frame, ret,
                     mb ? mb + 1 : mn, ret - reinterpret_cast<uint32_t>(m));
      } else if (ret >= 0x00011000u && ret < 0x003A0000u) {
        rt::log_line("[fault]   frame %d ebp=%08X ret=%08X GUEST", i, frame, ret);
      }
      if (next <= frame) {
        break;  // frame chain must ascend
      }
      frame = next;
    }
  }
  rt::log_line("[fault]   eax=%08X ebx=%08X ecx=%08X edx=%08X esi=%08X edi=%08X "
               "ds=%04X fl=%08X",
               context->Eax, context->Ebx, context->Ecx, context->Edx, context->Esi,
               context->Edi, context->SegDs, context->EFlags);
  // Scan the guest stack above esp for code pointers (.text/D3D/D3DX/XGRPH). The
  // fault context has no guaranteed frame chain, and the pages above esp are the
  // already-committed older frames, so the raw scan is safe.
  {
    const uint32_t esp = context->Esp;
    if (esp >= 0x00010000u && esp < 0x7FFE0000u) {
      const uint32_t* const sp =
          reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(esp));
      rt::log_line("[fault]   stack scan @%08X:", esp);
      for (int i = 0; i < 0x400; ++i) {
        const uint32_t va = esp + static_cast<uint32_t>(i) * 4u;
        if (va >= 0x7FFE0000u) {
          break;
        }
        const uint32_t v = sp[i];
        if (v >= 0x00011000u && v < 0x003A0000u) {
          rt::log_line("[fault]     +%03X ret=%08X", i * 4, v);
        }
      }
      // EV-0149: on a guest write fault, walk the stack for pointers into the
      // guest arena and dump any D3D texture (magic 0x1040001) / surface
      // (magic 0x1050001) objects they reference. VirtualQuery gates each
      // dereference so decommitted arena pages cannot re-fault inside the
      // handler. This captures the cube-texture descriptor (tex+0xC/+0x10)
      // and surface base (surf+4) behind the wild D3DX copy write.
      if (record->ExceptionInformation[0] == 1) {
        MEMORY_BASIC_INFORMATION mbi{};
        int dumped = 0;
        uint32_t surf_pbits[8];
        int surf_count = 0;
        uint32_t wild_pbits = 0;
        for (int i = 0; i < 0x800 && dumped < 64; ++i) {
          const uint32_t va = esp + static_cast<uint32_t>(i) * 4u;
          if (va >= 0x7FFE0000u) {
            break;
          }
          const uint32_t cand = sp[i];
          if (cand < guest::kArenaBase + 0x1000u ||
              cand >= guest::kArenaBase + guest::kArenaSize) {
            continue;
          }
          if (VirtualQuery(reinterpret_cast<LPCVOID>(
                  static_cast<uintptr_t>(cand)), &mbi, sizeof(mbi)) == 0 ||
              mbi.State != MEM_COMMIT ||
              (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
            continue;
          }
          const uint32_t magic = *reinterpret_cast<const uint32_t*>(
              static_cast<uintptr_t>(cand));
          if (magic != 0x1040001u && magic != 0x1050001u) {
            continue;
          }
          const uint32_t* obj = reinterpret_cast<const uint32_t*>(
              static_cast<uintptr_t>(cand));
          rt::log_line("[fault]   obj @%08X magic=%08X (stack +%03X): "
                       "+4=%08X +8=%08X +C=%08X +10=%08X +14=%08X +18=%08X +1C=%08X",
                       cand, magic, i * 4, obj[1], obj[2], obj[3], obj[4],
                       obj[5], obj[6], obj[7]);
          if (magic == 0x1050001u && surf_count < 8) {
            surf_pbits[surf_count++] = obj[1] | 0x80000000u;
            // EV-0151: surface +0x14 is the parent cube texture. Its +0xC/+0x10
            // descriptors drive the face/mip offset in FUN_00370250 that can
            // produce the wild pBits; dump them.
            const uint32_t parent = obj[5];
            if (parent >= guest::kArenaBase + 0x1000u &&
                parent < guest::kArenaBase + guest::kArenaSize &&
                VirtualQuery(reinterpret_cast<LPCVOID>(
                    static_cast<uintptr_t>(parent)), &mbi, sizeof(mbi)) != 0 &&
                mbi.State == MEM_COMMIT &&
                (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0) {
              const uint32_t* pt = reinterpret_cast<const uint32_t*>(
                  static_cast<uintptr_t>(parent));
              rt::log_line("[fault]   cubetex @%08X +4=%08X +8=%08X +C=%08X "
                           "+10=%08X +14=%08X",
                           parent, pt[1], pt[2], pt[3], pt[4], pt[5]);
            }
          }
          ++dumped;
        }
        // EV-0150: hunt the big D3DX copy descriptor (~0x1060 B) whose +0x18
        // equals a surface pBits. FUN_003790B9 reads geometry from it; a
        // garbage pitch/offset there yields the wild write. Scan the stack
        // region that VirtualQuery reports as committed.
        if (surf_count > 0) {
          // EV-0150: the D3DX copy descriptor is a ~0x10a8-byte heap object whose
          // first dword is a vtable (0x003ec9d0 for the DXT path, base
          // 0x003ec970). Scan committed arena regions for that signature and
          // dump the geometry FUN_003790B9 reads: +0x18 pBits, +0x1048 pitch,
          // +0x104C depth-stride, +0x1050 width, +0x1054 height, +0x1058 depth,
          // +0x105C row-bytes, +0x1060 bpp.
          uint32_t abase = guest::kArenaBase + 0x1000u;
          const uint32_t aend = guest::kArenaBase + guest::kArenaSize;
          int ahits = 0;
          while (abase < aend && ahits < 16) {
            MEMORY_BASIC_INFORMATION ambi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(
                    static_cast<uintptr_t>(abase)), &ambi, sizeof(ambi)) == 0) {
              break;
            }
            const uint32_t rbase = static_cast<uint32_t>(
                reinterpret_cast<uintptr_t>(ambi.BaseAddress));
            const uint32_t rend = rbase + static_cast<uint32_t>(ambi.RegionSize);
            if (ambi.State == MEM_COMMIT &&
                (ambi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE)) != 0 &&
                (ambi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0) {
              const uint32_t* ap = reinterpret_cast<const uint32_t*>(
                  static_cast<uintptr_t>(rbase));
              const uint32_t an = (rend - rbase) / 4u;
              for (uint32_t i = 0; i < an && ahits < 16; ++i) {
                const uint32_t v = ap[i];
                if (v != 0x003ec9d0u && v != 0x003ec970u) {
                  continue;
                }
                const uint32_t* d = ap + i;
                rt::log_line("[fault]   copydesc@arena %08X vt=%08X fmt=%08X "
                             "pBits=%08X pitch=%08X dstride=%08X w=%08X h=%08X "
                             "depth=%08X rowB=%08X bpp=%08X "
                             "rect=%08X %08X %08X %08X %08X %08X",
                             rbase + i * 4u, v, d[1], d[6], d[0x412], d[0x413],
                             d[0x414], d[0x415], d[0x416], d[0x417], d[0x418],
                             d[0x40c], d[0x40d], d[0x40e], d[0x40f], d[0x410],
                             d[0x411]);
                if ((d[6] & 0xF0000000u) == 0xF0000000u) {
                  wild_pbits = d[6];
                }
                ++ahits;
              }
            }
            abase = rend > abase ? rend : abase + 0x1000u;
          }
          // EV-0151: surface_info layout (FUN_0037DD72): [0]=pBits, [2]=pitch,
          // [10..15]=rect. Find the stack slot holding the wild pBits with
          // pitch==0x100 at +8 and dump the full struct incl. the rect that
          // FUN_0037DD72 turned into the wild pointer.
          if (wild_pbits != 0) {
            int sinfo_hits = 0;
            for (int i = 0; i < 0x4000 && sinfo_hits < 24; ++i) {
              const uint32_t va = esp + static_cast<uint32_t>(i) * 4u;
              if (va >= 0x7FFE0000u) {
                break;
              }
              if (sp[i] != wild_pbits || i + 16 >= 0x4000 || sp[i + 2] != 0x100u) {
                continue;
              }
              rt::log_line("[fault]   sinfo @stk+%05X pBits=%08X "
                           "f1=%08X pitch=%08X dstr=%08X f4=%08X f5=%08X f6=%08X "
                           "f7=%08X f8=%08X f9=%08X rect=%08X %08X %08X %08X %08X %08X",
                           i * 4u, sp[i], sp[i + 1], sp[i + 2], sp[i + 3], sp[i + 4],
                           sp[i + 5], sp[i + 6], sp[i + 7], sp[i + 8], sp[i + 9],
                           sp[i + 10], sp[i + 11], sp[i + 12], sp[i + 13], sp[i + 14],
                           sp[i + 15]);
              ++sinfo_hits;
            }
          }
        }
      }
    }
  }
  cov::dump();
  hle::print_summary();
  rt::log_line("[boot] RESULT fault: process stopped");
  hle::shutdown();
  rt::log_shutdown();
  // Guest threads keep running, so CRT teardown would race them; the result is
  // already on disk.
  TerminateProcess(GetCurrentProcess(), 2);
  return EXCEPTION_CONTINUE_SEARCH;
}

}  // namespace

void set_stop_at_main(bool enable) {
  g_stop_at_main = enable;
}

ULONG install() {
  return static_cast<ULONG>(reinterpret_cast<uintptr_t>(
      AddVectoredExceptionHandler(1, VehHandler)));
}

}  // namespace fault
