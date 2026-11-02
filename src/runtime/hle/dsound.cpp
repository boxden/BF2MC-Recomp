#include "runtime/hle/dsound.h"

#include <intrin.h>
#include <windows.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "platform/audio/audio.h"
#include "runtime/guest_memory.h"
#include "runtime/log.h"
#include "runtime/teb.h"

namespace dsound {
namespace {

constexpr uint32_t kDsoundLow = 0x003B6180u;
constexpr uint32_t kDsoundHigh = 0x003BF5BCu;

constexpr uint32_t kDeviceIfaceOffset = 8;
constexpr uint32_t kBufferIfaceOffset = 0x1C;

constexpr uint32_t kAdpcmBlockBytes = 36;
constexpr uint32_t kAdpcmSamplesPerBlock = 65;
constexpr uint32_t kWaveFormatPcm = 1;
constexpr uint32_t kWaveFormatXboxAdpcm = 0x69;

constexpr double kLinearScale = 1.0 / 32768.0;

Stats g_stats;
bool g_installed = false;

std::mutex g_mutex;
uint32_t g_next_buffer_id = 1;
uint32_t g_device_iface = 0;

bool g_sink_started = false;
bool g_sink_ok = false;

struct Buffer {
	uint32_t id = 0;
	uint32_t iface = 0;

	uint32_t tag = 0;
	uint32_t channels = 0;
	uint32_t rate = 0;
	uint32_t block_align = 0;
	uint32_t bits = 0;
	uint32_t avg_bytes = 0;
	uint32_t src_bytes = 0;

	uint32_t src_va = 0;
	std::vector<int16_t> pcm;
	uint64_t frames = 0;

	double pos = 0.0;
	double loop_start = 0.0;
	double loop_end = 0.0;
	uint32_t frequency = 0;

	bool playing = false;
	bool paused = false;
	bool looping = false;
	uint64_t last_tick = 0;

	struct Bin {
		uint32_t id;
		int32_t db;
	};
	Bin bins[16] = {};
	uint32_t bin_count = 0;
};

std::unordered_map<uint32_t, std::unique_ptr<Buffer>> g_buffers;

uint16_t U16(uint32_t va) {
	return guest::ref<uint16_t>(va);
}

uint32_t U32(uint32_t va) {
	return guest::ref<uint32_t>(va);
}

uint64_t NowMs() {
	return GetTickCount64();
}

double DbToGain(int32_t db) {
	if (db > 0) {
		return 1.0;
	}
	if (db <= -10000) {
		return 0.0;
	}
	return std::pow(10.0, static_cast<double>(db) / 2000.0);
}

double BytesToFrames(const Buffer& b, uint32_t bytes) {
	if (b.tag == kWaveFormatXboxAdpcm && b.block_align == kAdpcmBlockBytes) {
		return static_cast<double>(bytes) / kAdpcmBlockBytes * kAdpcmSamplesPerBlock;
	}
	if (b.block_align != 0) {
		return static_cast<double>(bytes) / b.block_align;
	}
	return static_cast<double>(bytes) / 2.0;
}

uint32_t FramesToBytes(const Buffer& b, double frames) {
	double bytes;
	if (b.tag == kWaveFormatXboxAdpcm && b.block_align == kAdpcmBlockBytes) {
		bytes = frames / kAdpcmSamplesPerBlock * kAdpcmBlockBytes;
	} else if (b.block_align != 0) {
		bytes = frames * b.block_align;
	} else {
		bytes = frames * 2.0;
	}
	if (bytes < 0.0) {
		bytes = 0.0;
	}
	if (bytes > b.src_bytes) {
		bytes = b.src_bytes;
	}
	return static_cast<uint32_t>(bytes);
}

Buffer* FindLocked(uint32_t iface) {
	const auto it = g_buffers.find(iface);
	return it == g_buffers.end() ? nullptr : it->second.get();
}

void ClampPosition(Buffer& b) {
	const double end = b.looping ? b.loop_end : static_cast<double>(b.frames);
	if (end <= 0.0) {
		b.playing = false;
		b.pos = 0.0;
		return;
	}
	if (b.pos < end) {
		return;
	}
	if (!b.looping) {
		b.playing = false;
		b.pos = end;
		return;
	}
	const double span = end - b.loop_start;
	if (span <= 0.0) {
		b.pos = 0.0;
		return;
	}
	b.pos = b.loop_start + std::fmod(b.pos - end, span);
}

void AdvanceFallbackLocked(uint64_t now) {
	if (g_sink_ok) {
		return;
	}
	for (auto& entry : g_buffers) {
		Buffer& b = *entry.second;
		const uint64_t last = b.last_tick;
		b.last_tick = now;
		if (!b.playing || b.paused || b.frames == 0) {
			continue;
		}
		const double freq = b.frequency != 0 ? b.frequency : b.rate;
		const double dt = static_cast<double>(now - last) / 1000.0;
		b.pos += dt * (freq != 0 ? freq : 48000.0);
		ClampPosition(b);
	}
}

void EnsureSink() {
	if (g_sink_started) {
		return;
	}
	g_sink_started = true;
	g_sink_ok = audio::start(&dsound::render);
}

void BuildGains(const Buffer& b, uint32_t out_ch, double gains[6][8]) {
	for (uint32_t c = 0; c < 6; ++c) {
		for (uint32_t o = 0; o < 8; ++o) {
			gains[c][o] = 0.0;
		}
	}
	const uint32_t src_ch = std::min<uint32_t>(b.channels, 6);
	if (b.bin_count == 0) {
		if (src_ch == 1) {
			for (uint32_t o = 0; o < out_ch; ++o) {
				gains[0][o] = 0.7;
			}
		} else {
			for (uint32_t c = 0; c < src_ch && c < out_ch; ++c) {
				gains[c][c] = 1.0;
			}
		}
		return;
	}
	for (uint32_t i = 0; i < b.bin_count; ++i) {
		const uint32_t id = b.bins[i].id;
		const double gain = DbToGain(b.bins[i].db);
		if (src_ch == 1) {
			if (id < out_ch) {
				gains[0][id] = gain;
			}
			continue;
		}
		if (id < src_ch && id < out_ch) {
			gains[id][id] = gain;
		}
	}

	for (uint32_t c = 0; c < src_ch && c < out_ch; ++c) {
		bool listed = false;
		for (uint32_t i = 0; i < b.bin_count; ++i) {
			if (b.bins[i].id == c) {
				listed = true;
				break;
			}
		}
		if (!listed && src_ch > 1) {
			gains[c][c] = 1.0;
		}
	}
}

void DecodeAdpcm(const uint8_t* src, size_t blocks, int16_t* out) {
	static const int step_table[89] = {
		7,    8,     9,     10,    11,    12,    13,    14,    16,    17,    19,    21,    23,    25,   28,
		31,   34,    37,    41,    45,    50,    55,    60,    66,    73,    80,    88,    97,    107,  118,
		130,  143,   157,   173,   190,   209,   230,   253,   279,   307,   337,   371,   408,   449,  494,
		544,  598,   658,   724,   796,   876,   963,   1060,  1166,  1282,  1411,  1552,  1707,  1878, 2066,
		2272, 2499,  2749,  3024,  3327,  3660,  4026,  4428,  4871,  5358,  5894,  6484,  7132,  7845, 8630,
		9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767};
	static const int index_table[16] = {-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8};
	size_t o = 0;
	for (size_t blk = 0; blk < blocks; ++blk) {
		const uint8_t* p = src + blk * kAdpcmBlockBytes;
		int sample = static_cast<int16_t>(static_cast<uint16_t>(p[0] | (p[1] << 8)));
		int index = p[2] & 0x7F;
		if (index > 88) {
			index = 88;
		}
		out[o++] = static_cast<int16_t>(sample);
		for (uint32_t i = 0; i < 32; ++i) {
			const uint8_t byte = p[4 + i];
			for (int nibble = 0; nibble < 2; ++nibble) {
				const int code = nibble == 0 ? (byte & 0x0F) : (byte >> 4);
				const int step = step_table[index];
				int delta = step >> 3;
				if (code & 1) {
					delta += step >> 2;
				}
				if (code & 2) {
					delta += step >> 1;
				}
				if (code & 4) {
					delta += step;
				}
				sample += (code & 8) ? -delta : delta;
				if (sample > 32767) {
					sample = 32767;
				} else if (sample < -32768) {
					sample = -32768;
				}
				index += index_table[code];
				if (index < 0) {
					index = 0;
				} else if (index > 88) {
					index = 88;
				}
				out[o++] = static_cast<int16_t>(sample);
			}
		}
	}
}

void Upload(Buffer& b, uint32_t data_va, uint32_t bytes) {
	++g_stats.upload_calls;
	g_stats.upload_bytes += bytes;
	if (data_va == 0 || bytes == 0 || bytes > (16u << 20)) {
		b.pcm.clear();
		b.src_va = 0;
		b.frames = 0;
		b.src_bytes = 0;
		return;
	}
	b.src_bytes = bytes;
	if (b.tag == kWaveFormatXboxAdpcm && b.channels == 1 && b.block_align == kAdpcmBlockBytes) {
		const uint8_t* src = guest::ptr<const uint8_t>(data_va);
		const size_t blocks = bytes / kAdpcmBlockBytes;
		b.src_va = 0;
		b.pcm.resize(blocks * kAdpcmSamplesPerBlock);
		if (blocks != 0) {
			DecodeAdpcm(src, blocks, b.pcm.data());
		}
		b.frames = b.pcm.size();
	} else if (b.tag == kWaveFormatPcm && b.bits == 16 && b.channels != 0 &&
			   b.block_align == b.channels * 2) {
		b.pcm.clear();
		b.src_va = data_va;
		b.frames = bytes / b.block_align;
	} else {
		b.pcm.clear();
		b.src_va = 0;
		b.frames = 0;
	}
	if (b.loop_end <= 0.0 || b.loop_end > static_cast<double>(b.frames)) {
		b.loop_end = static_cast<double>(b.frames);
	}
	if (b.loop_start >= b.loop_end) {
		b.loop_start = 0.0;
	}
	if (b.pos > b.loop_end) {
		b.pos = b.looping ? b.loop_start : b.loop_end;
	}
}

int16_t SampleAt(const Buffer& b, uint64_t frame, uint32_t channel) {
	const size_t index = static_cast<size_t>(frame) * b.channels + channel;
	if (b.src_va != 0) {
		return guest::ptr<const int16_t>(b.src_va)[index];
	}
	return b.pcm[index];
}

void LogBuffer(const char* what, const Buffer& b) {
	rt::log_line("[dsnd] %s %08X fmt{tag=%u ch=%u rate=%u align=%u bits=%u} frames=%llu bytes=%u", what,
				 b.iface, b.tag, b.channels, b.rate, b.block_align, b.bits,
				 static_cast<unsigned long long>(b.frames), b.src_bytes);
}

uint32_t CreateBuffer(uint32_t desc_va, uint32_t out_va) {
	uint32_t tag = kWaveFormatPcm;
	uint32_t channels = 1;
	uint32_t rate = 48000;
	uint32_t avg = 0;
	uint32_t align = 2;
	uint32_t bits = 16;
	uint32_t flags = 0;
	uint32_t bytes = 0;
	if (desc_va != 0) {
		flags = U32(desc_va + 4);
		bytes = U32(desc_va + 8);
		const uint32_t wfx = U32(desc_va + 0x0C);
		if (wfx != 0) {
			tag = U16(wfx + 0x00);
			channels = U16(wfx + 0x02);
			rate = U32(wfx + 0x04);
			avg = U32(wfx + 0x08);
			align = U16(wfx + 0x0C);
			bits = U16(wfx + 0x0E);
		}
	}
	if (channels == 0 || channels > 6) {
		channels = 1;
	}
	if (rate < 8000 || rate > 192000) {
		rate = 48000;
	}
	if (align == 0 || align > 4096) {
		align = channels * 2;
	}

	const uint32_t obj = guest::alloc(0x40, 16);
	if (obj == 0) {
		rt::log_line("[dsnd] guest arena exhausted (buffer object)");
		return 0x8007000Eu;
	}
	auto buffer = std::make_unique<Buffer>();
	buffer->id = g_next_buffer_id++;
	buffer->iface = obj + kBufferIfaceOffset;
	buffer->tag = tag;
	buffer->channels = channels;
	buffer->rate = rate;
	buffer->avg_bytes = avg;
	buffer->block_align = align;
	buffer->bits = bits;
	buffer->last_tick = NowMs();
	if (bytes != 0) {
		buffer->src_bytes = bytes;
	}
	const uint32_t iface = buffer->iface;
	{
		std::lock_guard<std::mutex> lock(g_mutex);
		g_buffers.emplace(iface, std::move(buffer));
		++g_stats.buffers_created;
		if (tag == kWaveFormatXboxAdpcm) {
			++g_stats.adpcm_buffers;
		} else {
			++g_stats.pcm_buffers;
		}
		g_stats.active_buffers = static_cast<uint32_t>(g_buffers.size());
	}
	if (out_va != 0) {
		guest::ref<uint32_t>(out_va) = iface;
	}
	if (g_stats.buffers_created <= 12) {
		rt::log_line(
			"[dsnd] create buffer #%u iface=%08X desc{%08X flags=%08X bytes=%u} "
			"fmt{tag=%u ch=%u rate=%u align=%u bits=%u}",
			g_stats.buffers_created, iface, desc_va, flags, bytes, tag, channels, rate, align, bits);
	}
	return 0;
}

uint32_t __stdcall HookDirectSoundCreate(uint32_t guid, uint32_t out_device, uint32_t outer) {
	teb::HostScope host_scope;
	++g_stats.create_calls;
	const uint32_t obj = guest::alloc(0x40, 16);
	if (obj == 0) {
		return 0x8007000Eu;
	}
	g_device_iface = obj + kDeviceIfaceOffset;
	if (out_device != 0) {
		guest::ref<uint32_t>(out_device) = g_device_iface;
	}
	rt::log_line("[dsnd] DirectSoundCreate guid=%08X outer=%08X -> device=%08X hr=0", guid, outer,
				 g_device_iface);
	return 0;
}

uint32_t __stdcall HookDirectSoundCreateBuffer(uint32_t desc, uint32_t out_buffer) {
	teb::HostScope host_scope;
	++g_stats.create_buffer_calls;
	return CreateBuffer(desc, out_buffer);
}

uint32_t __stdcall HookCreateSoundBuffer(uint32_t self, uint32_t desc, uint32_t out_buffer, uint32_t outer) {
	teb::HostScope host_scope;
	++g_stats.sound_buffer_calls;
	(void)self;
	(void)outer;
	return CreateBuffer(desc, out_buffer);
}

uint32_t __stdcall HookDeviceRelease(uint32_t self) {
	teb::HostScope host_scope;
	++g_stats.release_calls;
	if (g_stats.release_calls <= 4) {
		rt::log_line("[dsnd] IDirectSound_Release %08X", self);
	}
	return 0;
}

uint32_t __stdcall HookBufferRelease(uint32_t self) {
	teb::HostScope host_scope;
	++g_stats.release_calls;
	{
		std::lock_guard<std::mutex> lock(g_mutex);
		const auto it = g_buffers.find(self);
		if (it != g_buffers.end()) {
			g_buffers.erase(it);
			g_stats.active_buffers = static_cast<uint32_t>(g_buffers.size());
		}
	}
	return 0;
}

uint32_t __stdcall HookDownloadEffectsImage(uint32_t self, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
	teb::HostScope host_scope;
	(void)a;
	(void)b;
	(void)c;
	(void)d;
	if (g_stats.create_calls <= 2) {
		rt::log_line("[dsnd] DownloadEffectsImage(%08X, %08X, %08X, %08X)", self, a, b, c);
	}
	return 0;
}

uint32_t __stdcall HookSetEffectData(uint32_t self, uint32_t a, uint32_t b, uint32_t c, uint32_t d,
									 uint32_t e) {
	teb::HostScope host_scope;
	(void)self;
	(void)a;
	(void)b;
	(void)c;
	(void)d;
	(void)e;
	return 0;
}

uint32_t __stdcall HookSetMixBinHeadroom(uint32_t self, uint32_t bin, uint32_t headroom) {
	teb::HostScope host_scope;
	(void)self;
	if (g_stats.create_calls == 1 && bin < 8) {
		rt::log_line("[dsnd] SetMixBinHeadroom bin=%u headroom=%d", bin, static_cast<int>(headroom));
	}
	return 0;
}

uint32_t __stdcall HookSetI3DL2Listener(uint32_t self, uint32_t a, uint32_t b) {
	teb::HostScope host_scope;
	(void)self;
	(void)a;
	(void)b;
	return 0;
}

uint32_t __stdcall HookBufferSetBufferData(uint32_t self, uint32_t data, uint32_t bytes) {
	teb::HostScope host_scope;
	std::lock_guard<std::mutex> lock(g_mutex);
	Buffer* b = FindLocked(self);
	if (b == nullptr) {
		return 0x80070057u;
	}
	Upload(*b, data, bytes);
	if (g_stats.upload_calls <= 6) {
		LogBuffer("SetBufferData", *b);
	}
	return 0;
}

uint32_t __stdcall HookBufferPlay(uint32_t self, uint32_t reserved, uint32_t priority, uint32_t flags) {
	teb::HostScope host_scope;
	(void)reserved;
	(void)priority;
	EnsureSink();
	std::lock_guard<std::mutex> lock(g_mutex);
	Buffer* b = FindLocked(self);
	if (b == nullptr) {
		return 0x80070057u;
	}
	++g_stats.play_calls;
	b->looping = (flags & 1u) != 0;
	b->paused = false;
	b->last_tick = NowMs();
	if (b->frames == 0) {
		b->playing = false;
	} else {
		b->playing = true;
		if (b->pos >= static_cast<double>(b->frames)) {
			b->pos = 0.0;
		}
	}
	if (g_stats.play_calls <= 8) {
		rt::log_line("[dsnd] Play #%u %08X flags=%X frames=%llu pos=%.1f", g_stats.play_calls, self, flags,
					 static_cast<unsigned long long>(b->frames), b->pos);
	}
	return 0;
}

uint32_t __stdcall HookBufferStopEx(uint32_t self, uint32_t a, uint32_t b_flags, uint32_t flags) {
	teb::HostScope host_scope;
	(void)a;
	(void)b_flags;
	(void)flags;
	std::lock_guard<std::mutex> lock(g_mutex);
	Buffer* b = FindLocked(self);
	if (b == nullptr) {
		return 0;
	}
	++g_stats.stop_calls;
	b->playing = false;
	b->paused = false;
	b->pos = 0.0;
	return 0;
}

uint32_t __stdcall HookBufferPause(uint32_t self, uint32_t pause) {
	teb::HostScope host_scope;
	std::lock_guard<std::mutex> lock(g_mutex);
	Buffer* b = FindLocked(self);
	if (b == nullptr) {
		return 0;
	}
	++g_stats.pause_calls;
	b->paused = pause != 0;
	b->last_tick = NowMs();
	return 0;
}

uint32_t __stdcall HookBufferSetLoopRegion(uint32_t self, uint32_t start, uint32_t end) {
	teb::HostScope host_scope;
	std::lock_guard<std::mutex> lock(g_mutex);
	Buffer* b = FindLocked(self);
	if (b == nullptr) {
		return 0;
	}
	b->loop_start = BytesToFrames(*b, start);
	b->loop_end = BytesToFrames(*b, end);
	if (b->loop_end <= b->loop_start) {
		b->loop_start = 0.0;
		b->loop_end = static_cast<double>(b->frames);
	}
	return 0;
}

uint32_t __stdcall HookBufferGetStatus(uint32_t self, uint32_t out_status) {
	teb::HostScope host_scope;
	uint32_t status = 0;
	{
		std::lock_guard<std::mutex> lock(g_mutex);
		AdvanceFallbackLocked(NowMs());
		Buffer* b = FindLocked(self);
		++g_stats.status_calls;
		if (b != nullptr) {
			if (b->playing && !b->paused && b->frames != 0) {
				status |= 1u;
			}
			if (b->looping && b->playing) {
				status |= 4u;
			}
		}
	}
	if (out_status != 0) {
		guest::ref<uint32_t>(out_status) = status;
	}
	return 0;
}

uint32_t __stdcall HookBufferGetCurrentPosition(uint32_t self, uint32_t play_out, uint32_t write_out) {
	teb::HostScope host_scope;
	uint32_t play_bytes = 0;
	uint32_t write_bytes = 0;
	{
		std::lock_guard<std::mutex> lock(g_mutex);
		AdvanceFallbackLocked(NowMs());
		Buffer* b = FindLocked(self);
		++g_stats.position_calls;
		if (b != nullptr) {
			play_bytes = FramesToBytes(*b, b->pos);

			const double frames = b->frames != 0 ? static_cast<double>(b->frames) : 0.0;
			if (frames > 0.0) {
				const double rate = b->rate != 0 ? static_cast<double>(b->rate) : 48000.0;
				double write_pos = b->pos + 0.015 * rate;
				if (write_pos >= frames) {
					write_pos = std::fmod(write_pos, frames);
				}
				write_bytes = FramesToBytes(*b, write_pos);
			} else {
				write_bytes = play_bytes;
			}
		}
	}
	if (play_out != 0) {
		guest::ref<uint32_t>(play_out) = play_bytes;
	}
	if (write_out != 0) {
		guest::ref<uint32_t>(write_out) = write_bytes;
	}
	return 0;
}

uint32_t __stdcall HookBufferSetCurrentPosition(uint32_t self, uint32_t position) {
	teb::HostScope host_scope;
	std::lock_guard<std::mutex> lock(g_mutex);
	Buffer* b = FindLocked(self);
	if (b == nullptr) {
		return 0;
	}
	b->pos = BytesToFrames(*b, position);
	if (b->pos >= static_cast<double>(b->frames)) {
		b->pos = 0.0;
	}
	b->last_tick = NowMs();
	return 0;
}

uint32_t __stdcall HookBufferSetFrequency(uint32_t self, uint32_t frequency) {
	teb::HostScope host_scope;
	std::lock_guard<std::mutex> lock(g_mutex);
	Buffer* b = FindLocked(self);
	if (b == nullptr) {
		return 0;
	}
	if (frequency != 0 && (frequency < 1000 || frequency > 192000)) {
		frequency = 0;
	}
	b->frequency = frequency;
	return 0;
}

uint32_t __stdcall HookBufferSetMixBins(uint32_t self, uint32_t bins_va) {
	teb::HostScope host_scope;
	std::lock_guard<std::mutex> lock(g_mutex);
	Buffer* b = FindLocked(self);
	if (b == nullptr) {
		return 0;
	}
	++g_stats.mixbin_calls;
	b->bin_count = 0;
	if (bins_va != 0) {
		const uint32_t count = std::min<uint32_t>(U32(bins_va), 16);
		const uint32_t pairs = U32(bins_va + 4);
		if (pairs != 0) {
			for (uint32_t i = 0; i < count; ++i) {
				b->bins[i].id = U32(pairs + i * 8);
				b->bins[i].db = static_cast<int32_t>(U32(pairs + i * 8 + 4));
			}
		}
		b->bin_count = pairs != 0 ? count : 0;
	}
	if (g_stats.mixbin_calls <= 6) {
		rt::log_line("[dsnd] SetMixBins %08X count=%u first{%u,%d}", self, b->bin_count,
					 b->bin_count != 0 ? b->bins[0].id : 0, b->bin_count != 0 ? b->bins[0].db : 0);
	}
	return 0;
}

uint32_t __stdcall HookBufferSetMixBinVolumes8(uint32_t self, uint32_t volumes_va) {
	teb::HostScope host_scope;
	std::lock_guard<std::mutex> lock(g_mutex);
	Buffer* b = FindLocked(self);
	if (b == nullptr) {
		return 0;
	}
	if (volumes_va != 0) {
		const uint32_t count = std::min<uint32_t>(U32(volumes_va), 16);
		const uint32_t pairs = U32(volumes_va + 4);
		if (pairs != 0) {
			for (uint32_t i = 0; i < count; ++i) {
				const uint32_t bin = U32(pairs + i * 8);
				const int32_t db = static_cast<int32_t>(U32(pairs + i * 8 + 4));
				bool applied = false;
				for (uint32_t k = 0; k < b->bin_count; ++k) {
					if (b->bins[k].id == bin) {
						b->bins[k].db = db;
						applied = true;
					}
				}
				if (!applied && b->bin_count < 16) {
					b->bins[b->bin_count].id = bin;
					b->bins[b->bin_count].db = db;
					++b->bin_count;
				}
			}
		}
	}
	return 0;
}

uint32_t __stdcall HookBufferSetEG(uint32_t self, uint32_t params) {
	teb::HostScope host_scope;
	(void)self;
	(void)params;
	return 0;
}

uint32_t __stdcall HookBufferSetFilter(uint32_t self, uint32_t params) {
	teb::HostScope host_scope;
	(void)self;
	(void)params;
	return 0;
}

struct Patch {
	uint32_t va;
	const char* name;
	uint8_t expect[8];
	void* handler;
};

const Patch kPatches[] = {
	{0x003B640Bu,
	 "IDirectSound_Release",
	 {0x8B, 0x44, 0x24, 0x04, 0x8D, 0x48, 0xF8, 0xF7},
	 reinterpret_cast<void*>(&HookDeviceRelease)},
	{0x003B6421u,
	 "IDirectSoundBuffer_Release",
	 {0x8B, 0x44, 0x24, 0x04, 0x8D, 0x48, 0xE4, 0xF7},
	 reinterpret_cast<void*>(&HookBufferRelease)},
	{0x003B702Fu,
	 "IDirectSound_DownloadEffectsImage",
	 {0x55, 0x8B, 0xEC, 0xFF, 0x75, 0x18, 0x8B, 0x45},
	 reinterpret_cast<void*>(&HookDownloadEffectsImage)},
	{0x003B7056u,
	 "IDirectSound_SetEffectData",
	 {0x55, 0x8B, 0xEC, 0xFF, 0x75, 0x1C, 0x8B, 0x45},
	 reinterpret_cast<void*>(&HookSetEffectData)},
	{0x003B7080u,
	 "IDirectSound_SetMixBinHeadroom",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x0C},
	 reinterpret_cast<void*>(&HookSetMixBinHeadroom)},
	{0x003B70A0u,
	 "IDirectSoundBuffer_SetEG",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookBufferSetEG)},
	{0x003B70BCu,
	 "IDirectSoundBuffer_SetFilter",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookBufferSetFilter)},
	{0x003B70D8u,
	 "IDirectSoundBuffer_SetMixBinVolumes_8",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookBufferSetMixBinVolumes8)},
	{0x003B70F4u,
	 "IDirectSoundBuffer_Play",
	 {0xFF, 0x74, 0x24, 0x10, 0x8B, 0x44, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookBufferPlay)},
	{0x003B7130u,
	 "IDirectSoundBuffer_StopEx",
	 {0xFF, 0x74, 0x24, 0x10, 0x8B, 0x44, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookBufferStopEx)},
	{0x003B7154u,
	 "IDirectSoundBuffer_Pause",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookBufferPause)},
	{0x003B7170u,
	 "IDirectSoundBuffer_SetLoopRegion",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x0C},
	 reinterpret_cast<void*>(&HookBufferSetLoopRegion)},
	{0x003B7190u,
	 "IDirectSoundBuffer_GetStatus",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookBufferGetStatus)},
	{0x003B71ACu,
	 "IDirectSoundBuffer_GetCurrentPosition",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x0C},
	 reinterpret_cast<void*>(&HookBufferGetCurrentPosition)},
	{0x003B71CCu,
	 "IDirectSoundBuffer_SetCurrentPosition",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookBufferSetCurrentPosition)},
	{0x003B75B1u,
	 "IDirectSoundBuffer_SetFrequency",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookBufferSetFrequency)},
	{0x003B75CDu,
	 "IDirectSoundBuffer_SetMixBins",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookBufferSetMixBins)},
	{0x003B7AFFu,
	 "IDirectSoundBuffer_SetBufferData",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x0C},
	 reinterpret_cast<void*>(&HookBufferSetBufferData)},
	{0x003B8095u,
	 "IDirectSound_CreateSoundBuffer",
	 {0xFF, 0x74, 0x24, 0x10, 0x8B, 0x44, 0x24, 0x08},
	 reinterpret_cast<void*>(&HookCreateSoundBuffer)},
	{0x003B80B9u,
	 "IDirectSound_SetI3DL2Listener",
	 {0x8B, 0x44, 0x24, 0x04, 0xFF, 0x74, 0x24, 0x0C},
	 reinterpret_cast<void*>(&HookSetI3DL2Listener)},
	{0x003B827Fu,
	 "DirectSoundCreate",
	 {0x55, 0x8B, 0xEC, 0x51, 0x56, 0x57, 0xE8, 0x34},
	 reinterpret_cast<void*>(&HookDirectSoundCreate)},
	{0x003B82C6u,
	 "DirectSoundCreateBuffer",
	 {0x55, 0x8B, 0xEC, 0x51, 0x83, 0x65, 0xFC, 0x00},
	 reinterpret_cast<void*>(&HookDirectSoundCreateBuffer)},
};

bool WriteJump(uint32_t va, const uint8_t* expect, void* handler, const char* name) {
	auto* bytes = guest::ptr<uint8_t>(va);
	if (va < kDsoundLow || va >= kDsoundHigh) {
		rt::log_line("[dsnd] hook %s @ %08X is outside the DSOUND section (not patched)", name, va);
		return false;
	}
	if (std::memcmp(bytes, expect, 8) != 0) {
		rt::log_line(
			"[dsnd] prologue mismatch at %08X: %02X %02X %02X %02X %02X %02X %02X %02X "
			"(not patched)",
			va, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]);
		return false;
	}
	void* const page = reinterpret_cast<void*>(static_cast<uintptr_t>(va & ~0xFFFu));
	DWORD old = 0;
	if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &old)) {
		rt::log_line("[dsnd] VirtualProtect(%08X) failed err=%lu", va, GetLastError());
		return false;
	}
	bytes[0] = 0xE9;
	const int32_t displacement =
		static_cast<int32_t>(reinterpret_cast<uintptr_t>(handler) - (static_cast<uintptr_t>(va) + 5));
	std::memcpy(bytes + 1, &displacement, sizeof(displacement));
	DWORD ignored = 0;
	VirtualProtect(page, 0x1000, old, &ignored);
	FlushInstructionCache(GetCurrentProcess(), bytes, 5);
	rt::log_line("[dsnd] hook %s @ %08X -> host %p", name, va, handler);
	return true;
}

}

void render(float* out, uint32_t frames, uint32_t out_channels, uint32_t out_rate) {
	if (frames == 0 || out_channels == 0) {
		return;
	}
	if (out_channels > 8) {
		out_channels = 8;
	}
	std::fill(out, out + static_cast<size_t>(frames) * out_channels, 0.0f);
	std::lock_guard<std::mutex> lock(g_mutex);
	for (auto& entry : g_buffers) {
		Buffer& b = *entry.second;
		if (!b.playing || b.paused || b.frames == 0 || (b.src_va == 0 && b.pcm.empty())) {
			continue;
		}
		const uint32_t src_ch = std::min<uint32_t>(b.channels, 6);
		if (src_ch == 0) {
			continue;
		}
		double gains[6][8];
		BuildGains(b, out_channels, gains);

		const double src_rate = b.rate != 0 ? b.rate : 48000.0;
		const double freq = b.frequency != 0 ? b.frequency : src_rate;
		const double step = freq / static_cast<double>(out_rate);
		const double loop_end = b.looping ? b.loop_end : static_cast<double>(b.frames);
		if (loop_end <= 0.0) {
			b.playing = false;
			continue;
		}

		double pos = b.pos;
		for (uint32_t f = 0; f < frames; ++f) {
			if (pos >= loop_end) {
				if (!b.looping) {
					b.playing = false;
					pos = loop_end;
					break;
				}
				const double span = loop_end - b.loop_start;
				pos = span > 0.0 ? b.loop_start + std::fmod(pos - loop_end, span) : 0.0;
			}
			const uint64_t i0 = static_cast<uint64_t>(pos);
			const double frac = pos - static_cast<double>(i0);
			uint64_t i1 = i0 + 1;
			if (i1 >= b.frames) {
				i1 = b.looping ? static_cast<uint64_t>(b.loop_start) : b.frames - 1;
			}
			for (uint32_t c = 0; c < src_ch; ++c) {
				const double sample =
					(static_cast<double>(SampleAt(b, i0, c)) +
					 (static_cast<double>(SampleAt(b, i1, c)) - static_cast<double>(SampleAt(b, i0, c))) *
						 frac) *
					kLinearScale;
				if (sample == 0.0) {
					continue;
				}
				for (uint32_t o = 0; o < out_channels; ++o) {
					const double g = gains[c][o];
					if (g != 0.0) {
						out[static_cast<size_t>(f) * out_channels + o] += static_cast<float>(sample * g);
					}
				}
			}
			pos += step;
		}
		b.pos = pos;
		if (!b.playing) {
			b.pos = loop_end;
		}
	}
	const size_t total = static_cast<size_t>(frames) * out_channels;
	for (size_t i = 0; i < total; ++i) {
		if (out[i] > 1.0f) {
			out[i] = 1.0f;
		} else if (out[i] < -1.0f) {
			out[i] = -1.0f;
		}
	}
}

bool install() {
	if (g_installed) {
		return true;
	}
	uint32_t patched = 0;
	for (const Patch& patch : kPatches) {
		if (WriteJump(patch.va, patch.expect, patch.handler, patch.name)) {
			++patched;
		}
	}
	g_installed = patched == sizeof(kPatches) / sizeof(kPatches[0]);
	rt::log_line("[dsnd] M5 hooks installed: %u/%u (DirectSound HLE, WASAPI sink on first Play)", patched,
				 static_cast<uint32_t>(sizeof(kPatches) / sizeof(kPatches[0])));
	return g_installed;
}

Stats& stats() {
	return g_stats;
}

}
