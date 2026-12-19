#include "platform/gfx/gfx_d3d9_internal.h"

namespace gfxd3d9 {


LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
  switch (msg) {
    case WM_CLOSE:
      g_close_requested = true;
      return 0;
    case WM_ACTIVATE: {
      const bool active = LOWORD(wp) != WA_INACTIVE;
      audio::set_muted(!active);
      if (!active) {
        input::on_focus_lost();
      }
      return 0;
    }
    case WM_KEYDOWN:
    case WM_KEYUP:
    case WM_SYSKEYDOWN:
    case WM_SYSKEYUP:
      input::on_key(static_cast<uint32_t>(wp), msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN);
      return 0;
    case WM_DESTROY:
      PostQuitMessage(0);
      return 0;
    default:
      return DefWindowProcW(hwnd, msg, wp, lp);
  }
}



HWND CreateWindowForDevice() {
  WNDCLASSEXW wc{};
  wc.cbSize = sizeof(wc);
  wc.style = CS_HREDRAW | CS_VREDRAW;
  wc.lpfnWndProc = WndProc;
  wc.hInstance = GetModuleHandleW(nullptr);
  wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  wc.lpszClassName = L"BFMCD3D9";
  if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
    return nullptr;
  }
  RECT rc{0, 0, static_cast<LONG>(g_width), static_cast<LONG>(g_height)};
  AdjustWindowRect(&rc, WS_OVERLAPPEDWINDOW, FALSE);
  // EV-0225: created hidden; init() shows it once the device exists so the
  // early (main-thread) creation does not flash an empty window during boot.
  return CreateWindowExW(0, L"BFMCD3D9", L"BFMC D3D9", WS_OVERLAPPEDWINDOW,
                         CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left,
                         rc.bottom - rc.top, nullptr, nullptr, wc.hInstance, nullptr);
}



void PumpMessages() {
  MSG msg;
  while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
    if (msg.message == WM_QUIT) {
      g_close_requested = true;
    }
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }
}

// RHW vertex produced from the shared gfx::Vertex. Position is window space;
// z is normalized depth (0 near, 1 far) matching the Vulkan backend's clamp.

}  // namespace gfxd3d9
