#include "runtime/kernel_hle_internal.h"

namespace hle {


// ---------------------------------------------------------------------------
// HLE: timing, IRQL, critical sections, TLS-adjacent CRT helpers
// ---------------------------------------------------------------------------

void __stdcall K_KeQuerySystemTime(uint32_t out_time) {
  teb::HostScope host_scope;
  LogCall("KeQuerySystemTime", out_time);
  if (out_time == 0) {
    return;
  }
  FILETIME ft;
  GetSystemTimeAsFileTime(&ft);
  uint64_t value = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
  guest::ref<uint64_t>(out_time) = value;
}



uint32_t __stdcall K_RtlInitializeCriticalSection(uint32_t cs) {
  teb::HostScope host_scope;
  LogCall("RtlInitializeCriticalSection", cs);
  GetCriticalSection(cs);
  return 0;
}



uint32_t __stdcall K_RtlEnterCriticalSection(uint32_t cs) {
  teb::HostScope host_scope;
  LogCall("RtlEnterCriticalSection", cs);
  EnterCriticalSection(GetCriticalSection(cs));
  return 0;
}



uint32_t __stdcall K_RtlLeaveCriticalSection(uint32_t cs) {
  teb::HostScope host_scope;
  LogCall("RtlLeaveCriticalSection", cs);
  LeaveCriticalSection(GetCriticalSection(cs));
  return 0;
}

// EV-0025: the guest's inline lock helpers call the KfRaiseIrql/KfLowerIrql thunks
// with the new IRQL in CL and no stack argument, then read the previous IRQL from
// AL (0x3B61B0: `mov cl,2; call [0x3C8128]; mov [esi],al`; 0x3B61D2: `mov cl,[esi];
// call [0x3C8050]`). They are therefore __fastcall-shaped handlers: ECX is the
// argument and the thunk returns with a plain `ret`. Declaring them __stdcall
// (ret 4) popped four bytes off the guest stack on every lock operation and
// corrupted the callers' saved EBP.


// EV-0025: the guest's inline lock helpers call the KfRaiseIrql/KfLowerIrql thunks
// with the new IRQL in CL and no stack argument, then read the previous IRQL from
// AL (0x3B61B0: `mov cl,2; call [0x3C8128]; mov [esi],al`; 0x3B61D2: `mov cl,[esi];
// call [0x3C8050]`). They are therefore __fastcall-shaped handlers: ECX is the
// argument and the thunk returns with a plain `ret`. Declaring them __stdcall
// (ret 4) popped four bytes off the guest stack on every lock operation and
// corrupted the callers' saved EBP.
uint32_t __fastcall K_KfRaiseIrql(uint32_t new_irql) {
  teb::HostScope host_scope;
  const uint32_t old = teb::current_irql();
  teb::set_irql(static_cast<uint8_t>(new_irql));
  ++g_stats.calls;
  return old;
}



void __fastcall K_KfLowerIrql(uint32_t new_irql) {
  teb::HostScope host_scope;
  teb::set_irql(static_cast<uint8_t>(new_irql));
  ++g_stats.calls;
}



uint32_t __stdcall K_KeRaiseIrqlToDpcLevel() {
  teb::HostScope host_scope;
  const uint32_t old = teb::current_irql();
  teb::set_irql(2);
  ++g_stats.calls;
  return old;
}

// EV-0146: the save flow tells "this save does not exist yet" from a hard I/O
// failure only by the Win32 code that XAPI stores through this function.
// FUN_00185E75 opens "<slot>\SaveMeta.xbx" read-only and returns GetLastError();
// FUN_00173DDD maps exactly 3 (ERROR_PATH_NOT_FOUND) to its "not found" result 9,
// while every other code becomes 1 and FUN_00176D25 turns that into status -1,
// which the front-end treats as a retryable error (endless "Do you want to
// save?"). The old five-entry stub answered ERROR_INVALID_PARAMETER for
// everything else, so a missing U:\<hash> folder surfaced as 87.


// EV-0146: the save flow tells "this save does not exist yet" from a hard I/O
// failure only by the Win32 code that XAPI stores through this function.
// FUN_00185E75 opens "<slot>\SaveMeta.xbx" read-only and returns GetLastError();
// FUN_00173DDD maps exactly 3 (ERROR_PATH_NOT_FOUND) to its "not found" result 9,
// while every other code becomes 1 and FUN_00176D25 turns that into status -1,
// which the front-end treats as a retryable error (endless "Do you want to
// save?"). The old five-entry stub answered ERROR_INVALID_PARAMETER for
// everything else, so a missing U:\<hash> folder surfaced as 87.
uint32_t __stdcall K_RtlNtStatusToDosError(uint32_t status) {
  teb::HostScope host_scope;
  LogCall("RtlNtStatusToDosError", status);
  switch (status) {
    case 0x00000000u: return 0;     // STATUS_SUCCESS
    case 0x00000080u: return 735;   // STATUS_ABANDONED_WAIT_0
    case 0x00000102u: return 1460;  // STATUS_TIMEOUT
    case 0x80000006u: return 18;    // STATUS_NO_MORE_FILES
    case 0xC0000001u: return 31;    // STATUS_UNSUCCESSFUL -> ERROR_GEN_FAILURE
    case 0xC0000002u: return 1;     // STATUS_NOT_IMPLEMENTED
    case 0xC0000004u: return 24;    // STATUS_INFO_LENGTH_MISMATCH
    case 0xC0000008u: return 6;     // STATUS_INVALID_HANDLE
    case 0xC000000Du: return 87;    // STATUS_INVALID_PARAMETER
    case 0xC000000Fu: return 2;     // STATUS_NO_SUCH_FILE
    case 0xC0000010u: return 1;     // STATUS_INVALID_DEVICE_REQUEST
    case 0xC0000011u: return 38;    // STATUS_END_OF_FILE
    case 0xC0000017u: return 8;     // STATUS_NO_MEMORY
    case 0xC0000022u: return 5;     // STATUS_ACCESS_DENIED
    case 0xC0000023u: return 122;   // STATUS_BUFFER_TOO_SMALL
    case 0xC0000033u: return 123;   // STATUS_OBJECT_NAME_INVALID
    case 0xC0000034u: return 2;     // STATUS_OBJECT_NAME_NOT_FOUND
    case 0xC0000035u: return 183;   // STATUS_OBJECT_NAME_COLLISION
    case 0xC000003Au: return 3;     // STATUS_OBJECT_PATH_NOT_FOUND
    case 0xC000003Bu: return 161;   // STATUS_OBJECT_PATH_SYNTAX_BAD
    case 0xC0000043u: return 32;    // STATUS_SHARING_VIOLATION
    case 0xC000007Fu: return 112;   // STATUS_DISK_FULL
    case 0xC000009Au: return 1450;  // STATUS_INSUFFICIENT_RESOURCES
    case 0xC000009Du: return 1167;  // STATUS_DEVICE_NOT_CONNECTED
    case 0xC00000BBu: return 50;    // STATUS_NOT_SUPPORTED
    case 0xC0000103u: return 267;   // STATUS_NOT_A_DIRECTORY -> ERROR_DIRECTORY
    default: return 317;            // ERROR_MR_MID_NOT_FOUND
  }
}

// RtlInitAnsiString / RtlEqualString / RtlCompareMemoryUlong


uint32_t __stdcall K_RtlInitAnsiString(uint32_t dst, uint32_t src) {
  teb::HostScope host_scope;
  LogCall("RtlInitAnsiString", dst, src);
  if (dst == 0) {
    return 0;
  }
  uint32_t length = 0;
  if (src != 0) {
    const char* p = guest::ptr<const char>(src);
    while (p[length] != '\0' && length < 0xFFFF) {
      ++length;
    }
  }
  auto* out = guest::ptr<AnsiString>(dst);
  out->length = static_cast<uint16_t>(length);
  out->maximum_length = static_cast<uint16_t>(length + 1);
  out->buffer = src;
  return 0;
}



uint32_t __stdcall K_RtlEqualString(uint32_t a, uint32_t b, uint32_t case_insensitive) {
  teb::HostScope host_scope;
  LogCall("RtlEqualString", a, b, case_insensitive);
  if (a == 0 || b == 0) {
    return 0;
  }
  const auto* sa = guest::ptr<AnsiString>(a);
  const auto* sb = guest::ptr<AnsiString>(b);
  if (sa->length != sb->length) {
    return 0;
  }
  const char* pa = guest::ptr<const char>(sa->buffer);
  const char* pb = guest::ptr<const char>(sb->buffer);
  for (uint16_t i = 0; i < sa->length; ++i) {
    char ca = pa[i];
    char cb = pb[i];
    if (case_insensitive != 0) {
      if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
      if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
    }
    if (ca != cb) {
      return 0;
    }
  }
  return 1;
}

// ---------------------------------------------------------------------------
// HLE: file subsystem (Nt*File / Io*) and VFS (EV-0020)
//
// Xbox NT uses 12-byte OBJECT_ATTRIBUTES {RootDirectory, PSTRING ObjectName,
// ULONG Attributes} and ANSI_STRING paths; NtCreateFile/OpenFile call sites in
// XapiInitProcess (0x111DE, 0x112C5) confirm the layout and the 9/6 argument
// counts. Only the synchrounous subset of NT semantics used by the engine is
// implemented; everything is wired to vfs::resolve (game/ is read-only).
// ---------------------------------------------------------------------------



uint32_t __stdcall K_RtlTimeToTimeFields(uint32_t time_ptr, uint32_t fields_ptr) {
  teb::HostScope host_scope;
  LogCall("RtlTimeToTimeFields", time_ptr, fields_ptr);
  if (time_ptr == 0 || fields_ptr == 0) {
    return 0;
  }
  const uint64_t nt = guest::ref<uint64_t>(time_ptr);
  FILETIME ft;
  ft.dwLowDateTime = static_cast<DWORD>(nt);
  ft.dwHighDateTime = static_cast<DWORD>(nt >> 32);
  SYSTEMTIME st{};
  if (FileTimeToSystemTime(&ft, &st) == 0) {
    return 0;
  }
  auto* out = guest::ptr<TimeFields>(fields_ptr);
  out->year = st.wYear;
  out->month = st.wMonth;
  out->day = st.wDay;
  out->hour = st.wHour;
  out->minute = st.wMinute;
  out->second = st.wSecond;
  out->millisecond = st.wMilliseconds;
  out->weekday = st.wDayOfWeek;
  return 0;
}



uint32_t __stdcall K_RtlTimeFieldsToTime(uint32_t fields_ptr, uint32_t time_ptr) {
  teb::HostScope host_scope;
  LogCall("RtlTimeFieldsToTime", fields_ptr, time_ptr);
  if (time_ptr == 0 || fields_ptr == 0) {
    return 0;
  }
  const auto* in = guest::ptr<TimeFields>(fields_ptr);
  SYSTEMTIME st{};
  st.wYear = in->year;
  st.wMonth = in->month;
  st.wDay = in->day;
  st.wHour = in->hour;
  st.wMinute = in->minute;
  st.wSecond = in->second;
  st.wMilliseconds = in->millisecond;
  FILETIME ft{};
  if (SystemTimeToFileTime(&st, &ft) == 0) {
    return 0;
  }
  guest::ref<uint64_t>(time_ptr) =
      (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
  return 1;
}

// ---------------------------------------------------------------------------
// HLE: SHA-1 / HMAC (XcSHA*, XcHMAC)
// ---------------------------------------------------------------------------


}  // namespace hle
