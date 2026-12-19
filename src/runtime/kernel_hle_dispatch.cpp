#include "runtime/kernel_hle_internal.h"

namespace hle {


Fn ResolveFunction(uint32_t ordinal) {
  switch (ordinal) {
    case 0x08: return reinterpret_cast<Fn>(&K_DbgPrint);
    case 0x0F: return reinterpret_cast<Fn>(&K_ExAllocatePoolWithTag);
    case 0x11: return reinterpret_cast<Fn>(&K_ExFreePool);
    case 0x17: return reinterpret_cast<Fn>(&K_ExQueryPoolBlockSize);
    case 0x18: return reinterpret_cast<Fn>(&K_ExQueryNonVolatileSetting);
    case 0x2F: return reinterpret_cast<Fn>(&K_HalRegisterShutdownNotification);
    case 0x31: return reinterpret_cast<Fn>(&K_HalReturnToFirmware);
    case 0x43: return reinterpret_cast<Fn>(&K_IoCreateSymbolicLink);
    case 0x45: return reinterpret_cast<Fn>(&K_IoDeleteSymbolicLink);
    case 0x5F: return reinterpret_cast<Fn>(&K_KeBugCheck);
    case 0x61: return reinterpret_cast<Fn>(&K_KeCancelTimer);
    case 0x62: return reinterpret_cast<Fn>(&K_KeConnectInterrupt);
    case 0x63: return reinterpret_cast<Fn>(&K_KeDelayExecutionThread);
    case 0x64: return reinterpret_cast<Fn>(&K_KeDisconnectInterrupt);
    case 0x6B: return reinterpret_cast<Fn>(&K_KeInitializeDpc);
    case 0x71: return reinterpret_cast<Fn>(&K_KeInitializeTimerEx);
    case 0x77: return reinterpret_cast<Fn>(&K_KeInsertQueueDpc);
    case 0x7C: return reinterpret_cast<Fn>(&K_KeQueryBasePriorityThread);
    case 0x80: return reinterpret_cast<Fn>(&K_KeQuerySystemTime);
    case 0x81: return reinterpret_cast<Fn>(&K_KeRaiseIrqlToDpcLevel);
    case 0x89: return reinterpret_cast<Fn>(&K_KeRemoveQueueDpc);
    case 0x8B: return reinterpret_cast<Fn>(&K_KeRestoreFloatingPointState);
    case 0x8E: return reinterpret_cast<Fn>(&K_KeSaveFloatingPointState);
    case 0x8F: return reinterpret_cast<Fn>(&K_KeSetBasePriorityThread);
    case 0x91: return reinterpret_cast<Fn>(&K_KeSetEvent);
    case 0x95: return reinterpret_cast<Fn>(&K_KeSetTimer);
    case 0x97: return reinterpret_cast<Fn>(&K_KeStallExecutionProcessor);
    case 0x9F: return reinterpret_cast<Fn>(&K_KeWaitForSingleObject);
    case 0xA0: return reinterpret_cast<Fn>(&K_KfRaiseIrql);
    case 0xA1: return reinterpret_cast<Fn>(&K_KfLowerIrql);
    case 0xA5: return reinterpret_cast<Fn>(&K_MmAllocateContiguousMemory);
    case 0xA6: return reinterpret_cast<Fn>(&K_MmAllocateContiguousMemoryEx);
    case 0xA8: return reinterpret_cast<Fn>(&K_MmClaimGpuInstanceMemory);
    case 0xAB: return reinterpret_cast<Fn>(&K_MmFreeContiguousMemory);
    case 0xAD: return reinterpret_cast<Fn>(&K_MmGetPhysicalAddress);
    case 0xB2: return reinterpret_cast<Fn>(&K_MmPersistContiguousMemory);
    case 0xB3: return reinterpret_cast<Fn>(&K_MmQueryAddressProtect);
    case 0xB4: return reinterpret_cast<Fn>(&K_MmQueryAllocationSize);
    case 0xB6: return reinterpret_cast<Fn>(&K_MmSetAddressProtect);
    case 0xB8: return reinterpret_cast<Fn>(&K_NtAllocateVirtualMemory);
    case 0xBA: return reinterpret_cast<Fn>(&K_NtClearEvent);
    case 0xBB: return reinterpret_cast<Fn>(&K_NtClose);
    case 0xBD: return reinterpret_cast<Fn>(&K_NtCreateEvent);
    case 0xC0: return reinterpret_cast<Fn>(&K_NtCreateMutant);
    case 0xC1: return reinterpret_cast<Fn>(&K_NtCreateSemaphore);
    case 0xC7: return reinterpret_cast<Fn>(&K_NtFreeVirtualMemory);
    case 0xCD: return reinterpret_cast<Fn>(&K_NtPulseEvent);
    case 0xD9: return reinterpret_cast<Fn>(&K_NtQueryVirtualMemory);
    case 0xDD: return reinterpret_cast<Fn>(&K_NtReleaseMutant);
    case 0xDE: return reinterpret_cast<Fn>(&K_NtReleaseSemaphore);
    case 0xE0: return reinterpret_cast<Fn>(&K_NtResumeThread);
    case 0xE1: return reinterpret_cast<Fn>(&K_NtSetEvent);
    case 0xE9: return reinterpret_cast<Fn>(&K_NtWaitForSingleObject);
    case 0xEA: return reinterpret_cast<Fn>(&K_NtWaitForSingleObjectEx);
    case 0xEB: return reinterpret_cast<Fn>(&K_NtWaitForMultipleObjectsEx);
    case 0xFA: return reinterpret_cast<Fn>(&K_ObfDereferenceObject);
    case 0xFF: return reinterpret_cast<Fn>(&K_PsCreateSystemThreadEx);
    case 0x102: return reinterpret_cast<Fn>(&K_PsTerminateSystemThread);
    case 0x10D: return reinterpret_cast<Fn>(&K_RtlCompareMemoryUlong);
    case 0x115: return reinterpret_cast<Fn>(&K_RtlEnterCriticalSection);
    case 0x117: return reinterpret_cast<Fn>(&K_RtlEqualString);
    case 0x121: return reinterpret_cast<Fn>(&K_RtlInitAnsiString);
    case 0x123: return reinterpret_cast<Fn>(&K_RtlInitializeCriticalSection);
    case 0x126: return reinterpret_cast<Fn>(&K_RtlLeaveCriticalSection);
    case 0x12D: return reinterpret_cast<Fn>(&K_RtlNtStatusToDosError);
    case 0x130: return reinterpret_cast<Fn>(&K_RtlTimeFieldsToTime);
    case 0x131: return reinterpret_cast<Fn>(&K_RtlTimeToTimeFields);
    case 0x147: return reinterpret_cast<Fn>(&K_XeLoadSection);
    case 0x148: return reinterpret_cast<Fn>(&K_XeUnloadSection);
    case 0x14F: return reinterpret_cast<Fn>(&K_XcSHAInit);
    case 0x150: return reinterpret_cast<Fn>(&K_XcSHAUpdate);
    case 0x151: return reinterpret_cast<Fn>(&K_XcSHAFinal);
    case 0x154: return reinterpret_cast<Fn>(&K_XcHMAC);
    case 0x166: return reinterpret_cast<Fn>(&K_HalIsResetOrShutdownPending);
    case 0x167: return reinterpret_cast<Fn>(&K_IoMarkIrpMustComplete);
    case 0x168: return reinterpret_cast<Fn>(&K_HalInitiateShutdown);
    // M3: file subsystem, device/IRP, HAL, APU and exception services.
    case 0x01: return reinterpret_cast<Fn>(&K_AvGetSavedDataAddress);
    case 0x02: return reinterpret_cast<Fn>(&K_AvSendTVEncoderOption);
    case 0x03: return reinterpret_cast<Fn>(&K_AvSetDisplayMode);
    case 0x04: return reinterpret_cast<Fn>(&K_AvSetSavedDataAddress);
    case 0x2C: return reinterpret_cast<Fn>(&K_HalGetInterruptVector);
    case 0x2E: return reinterpret_cast<Fn>(&K_HalReadWritePCISpace);
    case 0x41: return reinterpret_cast<Fn>(&K_IoCreateDevice);
    case 0x4A: return reinterpret_cast<Fn>(&K_IoInvalidDeviceRequest);
    case 0x4C: return reinterpret_cast<Fn>(&K_IoQueryVolumeInformation);
    case 0x51: return reinterpret_cast<Fn>(&K_IoStartNextPacket);
    case 0x53: return reinterpret_cast<Fn>(&K_IoStartPacket);
    case 0x57: return reinterpret_cast<Fn>(&K_IofCompleteRequest);
    case 0x5B: return reinterpret_cast<Fn>(&K_IoDismountVolumeByName);
    case 0x6D: return reinterpret_cast<Fn>(&K_KeInitializeInterrupt);
    case 0x99: return reinterpret_cast<Fn>(&K_KeSynchronizeExecution);
    case 0xAF: return reinterpret_cast<Fn>(&K_MmLockUnlockBufferPages);
    case 0xB0: return reinterpret_cast<Fn>(&K_MmLockUnlockPhysicalPage);
    case 0xB5: return reinterpret_cast<Fn>(&K_MmQueryStatistics);
    case 0xBE: return reinterpret_cast<Fn>(&K_NtCreateFile);
    case 0xC2: return reinterpret_cast<Fn>(&K_NtCreateTimer);
    case 0xC4: return reinterpret_cast<Fn>(&K_NtDeviceIoControlFile);
    case 0xC6: return reinterpret_cast<Fn>(&K_NtFlushBuffersFile);
    case 0xC8: return reinterpret_cast<Fn>(&K_NtFsControlFile);
    case 0xCA: return reinterpret_cast<Fn>(&K_NtOpenFile);
    case 0xCB: return reinterpret_cast<Fn>(&K_NtOpenSymbolicLinkObject);
    case 0xCF: return reinterpret_cast<Fn>(&K_NtQueryDirectoryFile);
    case 0xD2: return reinterpret_cast<Fn>(&K_NtQueryFullAttributesFile);
    case 0xD3: return reinterpret_cast<Fn>(&K_NtQueryInformationFile);
    case 0xD7: return reinterpret_cast<Fn>(&K_NtQuerySymbolicLinkObject);
    case 0xDA: return reinterpret_cast<Fn>(&K_NtQueryVolumeInformationFile);
    case 0xDB: return reinterpret_cast<Fn>(&K_NtReadFile);
    case 0xE2: return reinterpret_cast<Fn>(&K_NtSetInformationFile);
    case 0xE5: return reinterpret_cast<Fn>(&K_NtSetTimerEx);
    case 0xEC: return reinterpret_cast<Fn>(&K_NtWriteFile);
    case 0xF6: return reinterpret_cast<Fn>(&K_ObReferenceObjectByHandle);
    case 0x12E: return reinterpret_cast<Fn>(&K_RtlRaiseException);
    case 0x138: return reinterpret_cast<Fn>(&K_RtlUnwind);
    case 0x164: return reinterpret_cast<Fn>(&K_HalBootSMCVideoMode);
    default: return nullptr;
  }
}

// ---------------------------------------------------------------------------
// Unknown import stub: `push ordinal; call report; push status; call exit`.
// The report function reads the guest return address and stack args directly.
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// Unknown import stub: `push ordinal; call report; push status; call exit`.
// The report function reads the guest return address and stack args directly.
// ---------------------------------------------------------------------------

extern "C" void __stdcall HleUnknownReport(uint32_t ordinal);

extern "C" void __stdcall HleFatalExit(uint32_t code);



void EmitRel32(uint8_t* at, uint32_t target) {
  const uint32_t next = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(at) + 4);
  const int32_t rel = static_cast<int32_t>(target - next);
  std::memcpy(at, &rel, 4);
}



uint32_t MakeUnknownStub(uint32_t ordinal) {
  const uint32_t va = guest::alloc(32, 16);
  if (va == 0) {
    Fatal("out of guest memory for import stub", 0xE0000002u);
  }
  uint8_t* p = guest::ptr<uint8_t>(va);
  p[0] = 0x68;  // push imm32
  std::memcpy(p + 1, &ordinal, 4);
  p[5] = 0xE8;  // call rel32
  EmitRel32(p + 6, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&HleUnknownReport)));
  p[10] = 0x68;  // push imm32
  const uint32_t status = 0xC0000002u;
  std::memcpy(p + 11, &status, 4);
  p[15] = 0xE8;  // call rel32
  EmitRel32(p + 16, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&HleFatalExit)));
  p[20] = 0xCC;
  return va;
}

// ---------------------------------------------------------------------------
// Temporary movie-stream probe (enabled with BF2MC_PROBE_MOVIE=1).
//
// 0x188BBB(stream) is the get-next-packet helper the movie pump 0x2F4E23 polls
// while the attract reel starts. Hooking it shows [stream+8] (bytes queued),
// [stream+0x48] (active flag) and the STRM header signature when playback stops.
// The prologue is 55 8B EC 51 51; the hook is cdecl so the trampoline can re-run
// it and return into 0x188BC0.
// ---------------------------------------------------------------------------


}  // namespace hle
