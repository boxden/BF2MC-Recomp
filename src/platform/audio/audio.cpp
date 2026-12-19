// EV-0047: WASAPI sink for the DirectSound HLE.
//
// Format policy: ask the engine for 48 kHz / 5.1 / float and let
// AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM adapt it to whatever the endpoint runs. If
// the engine refuses (AUTOCONVERTPCM needs Windows 7+, shared mode), fall back
// to the endpoint mix format and hand its rate/channels to the mixer.
#include "platform/audio/audio.h"

#include <windows.h>
#include <audioclient.h>
#include <ksmedia.h>
#include <mmdeviceapi.h>
#include <objbase.h>

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "runtime/log.h"

namespace audio {
namespace {

RenderFn g_render = nullptr;
HANDLE g_thread = nullptr;
HANDLE g_quit = nullptr;
HANDLE g_event = nullptr;
HANDLE g_init_done = nullptr;

std::atomic<bool> g_ready{false};
std::atomic<uint32_t> g_rate{0};
std::atomic<uint32_t> g_channels{0};
std::atomic<uint64_t> g_frames{0};
std::atomic<uint32_t> g_underruns{0};
std::atomic<double> g_rms{0.0};
std::atomic<bool> g_muted{false};
HWND g_window = nullptr;
char g_device[128] = "default";

bool IsFloat(const WAVEFORMATEXTENSIBLE& fmt) {
  return IsEqualGUID(fmt.SubFormat, KSDATAFORMAT_SUBTYPE_IEEE_FLOAT);
}

// Fallback path: the engine runs 16/32-bit PCM or a different float layout.
// Renders into a scratch float buffer, then converts into the endpoint buffer.
struct Converter {
  std::vector<float> scratch;
  bool pcm16 = false;
  bool pcm32 = false;
};

void WriteFrames(Converter& cv, BYTE* dst, uint32_t frames, uint32_t channels, uint32_t rate,
                 bool is_float, uint32_t bits, uint32_t block_align) {
  if (is_float) {
    g_render(reinterpret_cast<float*>(dst), frames, channels, rate);
    // Diagnostic: BF2MC_AUDIO_DUMP=<path> writes the raw float mix for analysis.
    static FILE* dump = nullptr;
    static bool dump_init = false;
    if (!dump_init) {
      dump_init = true;
      const char* path = std::getenv("BF2MC_AUDIO_DUMP");
      if (path != nullptr) {
        dump = std::fopen(path, "wb");
      }
    }
    if (dump != nullptr) {
      std::fwrite(dst, sizeof(float), static_cast<size_t>(frames) * channels, dump);
    }
    return;
  }
  cv.scratch.resize(static_cast<size_t>(frames) * channels);
  g_render(cv.scratch.data(), frames, channels, rate);
  const size_t count = cv.scratch.size();
  if (bits == 16) {
    auto* out = reinterpret_cast<int16_t*>(dst);
    for (size_t i = 0; i < count; ++i) {
      float s = cv.scratch[i];
      if (s > 1.0f) s = 1.0f;
      if (s < -1.0f) s = -1.0f;
      out[i] = static_cast<int16_t>(s * 32767.0f);
    }
  } else if (bits == 32) {
    auto* out = reinterpret_cast<int32_t*>(dst);
    for (size_t i = 0; i < count; ++i) {
      out[i] = static_cast<int32_t>(cv.scratch[i] * 2147483520.0f);
    }
  } else {
    std::memset(dst, 0, static_cast<size_t>(frames) * block_align);
  }
}

void Measure(const float* samples, uint32_t count) {
  if (count == 0) {
    return;
  }
  double sum = 0.0;
  for (uint32_t i = 0; i < count; ++i) {
    const double s = samples[i];
    sum += s * s;
  }
  g_rms.store(std::sqrt(sum / count));
}

DWORD WINAPI SinkThread(void*) {
  HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  const bool uninit = SUCCEEDED(hr);

  IMMDeviceEnumerator* enumerator = nullptr;
  IMMDevice* device = nullptr;
  IAudioClient* client = nullptr;
  IAudioRenderClient* render = nullptr;
  WAVEFORMATEX* mix = nullptr;
  bool is_float = true;
  uint32_t rate = kRate;
  uint32_t channels = kChannels;
  uint32_t bits = 32;
  uint32_t block_align = channels * 4;
  Converter converter;

  hr = CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
                        __uuidof(IMMDeviceEnumerator),
                        reinterpret_cast<void**>(&enumerator));
  if (SUCCEEDED(hr)) {
    hr = enumerator->GetDefaultAudioEndpoint(eRender, eConsole, &device);
  }
  if (SUCCEEDED(hr)) {
    hr = device->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr,
                          reinterpret_cast<void**>(&client));
  }

  WAVEFORMATEXTENSIBLE want{};
  if (SUCCEEDED(hr)) {
    want.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
    want.Format.nChannels = static_cast<WORD>(kChannels);
    want.Format.nSamplesPerSec = kRate;
    want.Format.wBitsPerSample = 32;
    want.Format.nBlockAlign = static_cast<WORD>(kChannels * 4);
    want.Format.nAvgBytesPerSec = kRate * kChannels * 4;
    want.Format.cbSize = sizeof(WAVEFORMATEXTENSIBLE) - sizeof(WAVEFORMATEX);
    want.Samples.wValidBitsPerSample = 32;
    want.dwChannelMask = 0x3F;  // FL|FR|FC|LFE|BL|BR
    want.SubFormat = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT;
    hr = client->Initialize(
        AUDCLNT_SHAREMODE_SHARED,
        AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM |
            AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
        kQuantumMs * 10000, 0, &want.Format, nullptr);
    if (FAILED(hr)) {
      rt::log_line("[audio] 48k/5.1 autoconvert rejected hr=%08lX; using the endpoint mix format",
                   hr);
      hr = client->GetMixFormat(&mix);
      if (SUCCEEDED(hr)) {
        hr = client->Initialize(AUDCLNT_SHAREMODE_SHARED,
                                AUDCLNT_STREAMFLAGS_EVENTCALLBACK, kQuantumMs * 10000, 0, mix,
                                nullptr);
      }
    }
  }

  UINT32 buffer_frames = 0;
  if (SUCCEEDED(hr) && mix == nullptr) {
    // AUTOCONVERTPCM path: the engine consumes exactly what was requested.
    rate = kRate;
    channels = kChannels;
    bits = 32;
    is_float = true;
  } else if (SUCCEEDED(hr)) {
    rate = mix->nSamplesPerSec;
    channels = mix->nChannels;
    bits = mix->wBitsPerSample;
    block_align = mix->nBlockAlign;
    is_float = mix->wFormatTag == WAVE_FORMAT_IEEE_FLOAT;
    if (mix->wFormatTag == WAVE_FORMAT_EXTENSIBLE) {
      const auto* ext = reinterpret_cast<const WAVEFORMATEXTENSIBLE*>(mix);
      is_float = IsFloat(*ext);
      bits = ext->Samples.wValidBitsPerSample != 0 ? ext->Samples.wValidBitsPerSample
                                                   : mix->wBitsPerSample;
    }
    rt::log_line("[audio] endpoint mix: %u Hz %u ch %u-bit %s", rate, channels, bits,
                 is_float ? "float" : "pcm");
  }

  g_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
  if (SUCCEEDED(hr) && g_event == nullptr) {
    hr = E_FAIL;
  }
  if (SUCCEEDED(hr)) {
    hr = client->SetEventHandle(g_event);
  }
  if (SUCCEEDED(hr)) {
    hr = client->GetBufferSize(&buffer_frames);
  }
  if (SUCCEEDED(hr)) {
    hr = client->GetService(__uuidof(IAudioRenderClient), reinterpret_cast<void**>(&render));
  }
  if (SUCCEEDED(hr)) {
    // Prime the buffer so Start() does not begin with an underrun.
    BYTE* dst = nullptr;
    UINT32 padding = 0;
    client->GetCurrentPadding(&padding);
    const UINT32 fill = buffer_frames - padding;
    if (fill != 0 && SUCCEEDED(render->GetBuffer(fill, &dst))) {
      std::memset(dst, 0, static_cast<size_t>(fill) * block_align);
      render->ReleaseBuffer(fill, 0);
    }
    hr = client->Start();
  }

  if (SUCCEEDED(hr)) {
    g_rate.store(rate);
    g_channels.store(channels);
    g_ready.store(true);
    rt::log_line("[audio] sink ready: %u Hz, %u ch, %u-bit, buffer=%u frames, quantum=%u ms",
                 rate, channels, bits, buffer_frames, kQuantumMs);
  } else {
    rt::log_line("[audio] no output device (hr=%08lX); guest audio runs silent", hr);
  }
  SetEvent(g_init_done);

  if (SUCCEEDED(hr)) {
    uint32_t since_log = 0;
    uint32_t rms_lines = 0;
    for (;;) {
      HANDLE handles[2] = {g_event, g_quit};
      const DWORD wait = WaitForMultipleObjects(2, handles, FALSE, 500);
      if (wait == WAIT_OBJECT_0 + 1) {
        break;
      }
      if (wait == WAIT_TIMEOUT) {
        g_underruns.fetch_add(1);
        continue;
      }
      UINT32 padding = 0;
      if (FAILED(client->GetCurrentPadding(&padding))) {
        break;
      }
      const UINT32 avail = buffer_frames - padding;
      if (avail == 0) {
        continue;
      }
      BYTE* dst = nullptr;
      if (FAILED(render->GetBuffer(avail, &dst))) {
        break;
      }
      bool muted = g_muted.load();
      if (!muted && g_window != nullptr && GetForegroundWindow() != g_window) {
        muted = true;
      }
      // g_render must run even when muted: dsound::render advances the guest
      // DirectSound play cursors, and the game's deferred work queue (mission
      // scheduler teardown included) is pumped off those positions. Skipping
      // the render call starves DAT_00451DC8 and hangs level loads whenever
      // the window is unfocused. Mute by zeroing the output instead.
      if (g_render != nullptr) {
        WriteFrames(converter, dst, avail, channels, rate, is_float, bits, block_align);
      } else {
        std::memset(dst, 0, static_cast<size_t>(avail) * block_align);
      }
      if (muted) {
        std::memset(dst, 0, static_cast<size_t>(avail) * block_align);
      }
      if (is_float) {
        Measure(reinterpret_cast<const float*>(dst), avail * channels);
      } else {
        Measure(converter.scratch.data(), static_cast<uint32_t>(converter.scratch.size()));
      }
      render->ReleaseBuffer(avail, 0);
      g_frames.fetch_add(avail);
      // Evidence that the mixer produces signal (M5 acceptance): one line every
      // two seconds of rendered audio, first ten only.
      since_log += avail;
      if (since_log >= rate * 2 && rms_lines < 40) {
        since_log = 0;
        ++rms_lines;
        rt::log_line("[audio] rms=%.6f frames=%llu underruns=%u muted=%u fg=%p win=%p",
                     g_rms.load(), static_cast<unsigned long long>(g_frames.load()),
                     g_underruns.load(), muted ? 1u : 0u,
                     static_cast<void*>(GetForegroundWindow()),
                     static_cast<void*>(g_window));
      }
    }
    client->Stop();
  }

  if (render != nullptr) {
    render->Release();
  }
  if (client != nullptr) {
    client->Release();
  }
  if (mix != nullptr) {
    CoTaskMemFree(mix);
  }
  if (device != nullptr) {
    device->Release();
  }
  if (enumerator != nullptr) {
    enumerator->Release();
  }
  if (uninit) {
    CoUninitialize();
  }
  g_ready.store(false);
  return 0;
}

}  // namespace

bool start(RenderFn render) {
  if (g_thread != nullptr) {
    return g_ready.load();
  }
  g_render = render;
  g_quit = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  g_init_done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (g_quit == nullptr || g_init_done == nullptr) {
    rt::log_line("[audio] event creation failed err=%lu", GetLastError());
    return false;
  }
  g_thread = CreateThread(nullptr, 0, SinkThread, nullptr, 0, nullptr);
  if (g_thread == nullptr) {
    rt::log_line("[audio] thread creation failed err=%lu", GetLastError());
    return false;
  }
  WaitForSingleObject(g_init_done, 5000);
  return g_ready.load();
}

void shutdown() {
  if (g_quit != nullptr) {
    SetEvent(g_quit);
  }
  if (g_thread != nullptr) {
    WaitForSingleObject(g_thread, 2000);
  }
}

bool ready() {
  return g_ready.load();
}

void set_muted(bool muted) {
  g_muted.store(muted);
}

void set_window_handle(HWND hwnd) {
  g_window = hwnd;
}

const char* device_name() {
  return g_device;
}

uint32_t rate() {
  return g_rate.load();
}

uint32_t channels() {
  return g_channels.load();
}

uint64_t frames_rendered() {
  return g_frames.load();
}

uint32_t underruns() {
  return g_underruns.load();
}

double rms_last() {
  return g_rms.load();
}

}  // namespace audio
