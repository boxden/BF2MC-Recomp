// Shutdown stats logging (split from main.cpp).
#include "stats_log.h"

#include "platform/audio/audio.h"
#include "platform/gfx/gfxbe.h"
#include "platform/input/input.h"
#include "runtime/hle/d3d8.h"
#include "runtime/hle/dsound.h"
#include "runtime/hle/xinput.h"
#include "runtime/log.h"
#include "runtime/ui_dispatch.h"

void LogGraphicsStats() {
  const d3d8::Stats& d3d = d3d8::stats();
  rt::log_line("[d3d] stats create_device=%u clear=%u swap=%u begin=%u end=%u vblank=%u",
               d3d.create_device_calls, d3d.clear_calls, d3d.swap_calls, d3d.begin_calls,
               d3d.end_calls, d3d.vblank_callbacks);
  rt::log_line("[d3d] draw stats set_state=%u set_texture=%u set_stream=%u set_indices=%u "
               "vs=%u ps=%u draw=%u indexed=%u scissors=%u unique_tex=%u unique_vs=%u "
               "unique_ps=%u create_vs=%u create_ps=%u",
               d3d.set_state_calls, d3d.set_texture_calls, d3d.set_stream_calls,
               d3d.set_indices_calls, d3d.set_vertex_shader_calls, d3d.set_pixel_shader_calls,
               d3d.draw_calls, d3d.indexed_draw_calls, d3d.scissors_calls, d3d.unique_textures,
               d3d.unique_vertex_shaders, d3d.unique_pixel_shaders, d3d.create_vertex_shader_calls,
               d3d.create_pixel_shader_calls);
  rt::log_line("[gfx] stats frames=%llu clears=%llu adapter=\"%s\"",
               static_cast<unsigned long long>(gfxbe::frame_count()),
               static_cast<unsigned long long>(gfxbe::clear_count()), gfxbe::adapter_name());
}

void LogAudioStats() {
  const dsound::Stats& ds = dsound::stats();
  rt::log_line("[dsnd] stats create=%u create_buffer=%u sound_buffer=%u buffers=%u "
               "adpcm=%u pcm=%u uploads=%u bytes=%llu plays=%u stops=%u pauses=%u "
               "position=%u status=%u mixbins=%u active=%u",
               ds.create_calls, ds.create_buffer_calls, ds.sound_buffer_calls,
               ds.buffers_created, ds.adpcm_buffers, ds.pcm_buffers, ds.upload_calls,
               static_cast<unsigned long long>(ds.upload_bytes), ds.play_calls, ds.stop_calls,
               ds.pause_calls, ds.position_calls, ds.status_calls, ds.mixbin_calls,
               ds.active_buffers);
  rt::log_line("[audio] stats ready=%u rate=%u ch=%u frames=%llu underruns=%u rms=%.6f",
               audio::ready() ? 1u : 0u, audio::rate(), audio::channels(),
               static_cast<unsigned long long>(audio::frames_rendered()), audio::underruns(),
               audio::rms_last());
}

void LogInputStats() {
  const input::Stats& in = input::stats();
  rt::log_line("[input] stats polls=%u host_states=%u button_changes=%u "
               "host_pad=%u keyboard=%u mouse=%u moves=%u clicks=%u wheel=%u",
               in.polls, in.host_states, in.button_changes,
               in.host_pad_seen ? 1u : 0u, in.keyboard_seen ? 1u : 0u,
               in.mouse_seen ? 1u : 0u, in.mouse_moves, in.mouse_clicks, in.wheel_steps);
  const xinput::Stats& xin = xinput::stats();
  rt::log_line("[pad] stats devices=%u changes=%u open=%u close=%u caps=%u state=%u "
               "set=%u invalid=%u disconnected=%u",
               xin.get_devices_calls, xin.device_changes_calls, xin.open_calls,
               xin.close_calls, xin.capabilities_calls, xin.get_state_calls,
               xin.set_state_calls, xin.invalid_handles, xin.disconnected_reads);
  const ui::Stats& ui_stats = ui::stats();
  if (ui_stats.ticks != 0) {
    rt::log_line("[ui] stats ticks=%u applied=%u node_changes=%u held=%u",
                 ui_stats.ticks, ui_stats.applied, ui_stats.node_changes, ui_stats.held);
  }
}
