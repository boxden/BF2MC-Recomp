#include "platform/gfx/gfx.h"

#include <SDL3/SDL.h>

#include <windows.h>

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "platform/gfx/shaders/blit_spv.h"
#include "platform/gfx/vulkan_min.h"
#include "platform/input/input.h"
#include "runtime/log.h"

namespace gfx {
namespace {

constexpr char kWindowTitle[] = "Battlefield 2: Modern Combat (Vulkan)";
constexpr uint32_t kQueueFamilyIgnored = 0xFFFFFFFFu;
constexpr uint32_t kMaxSwapImages = 8;
constexpr uint32_t kMaxPhysicalDevices = 8;
constexpr uint32_t kMaxQueueFamilies = 16;
constexpr uint32_t kMaxSurfaceFormats = 32;
constexpr uint32_t kMaxPresentModes = 8;

struct Api {
	HMODULE module = nullptr;
	vk::PfnGetInstanceProcAddr get_instance_proc = nullptr;
	vk::PfnGetDeviceProcAddr get_device_proc = nullptr;

	vk::PfnCreateInstance create_instance = nullptr;
	vk::PfnDestroyInstance destroy_instance = nullptr;
	vk::PfnEnumeratePhysicalDevices enumerate_physical_devices = nullptr;
	vk::PfnGetPhysicalDeviceProperties get_physical_device_properties = nullptr;
	vk::PfnGetPhysicalDeviceQueueFamilyProperties queue_family_properties = nullptr;
	vk::PfnGetPhysicalDeviceSurfaceSupportKHR surface_support = nullptr;
	vk::PfnGetPhysicalDeviceSurfaceCapabilitiesKHR surface_capabilities = nullptr;
	vk::PfnGetPhysicalDeviceSurfaceFormatsKHR surface_formats = nullptr;
	vk::PfnGetPhysicalDeviceSurfacePresentModesKHR surface_present_modes = nullptr;
	vk::PfnCreateDevice create_device = nullptr;
	vk::PfnDestroyDevice destroy_device = nullptr;
	vk::PfnGetDeviceQueue get_device_queue = nullptr;
	vk::PfnDeviceWaitIdle device_wait_idle = nullptr;
	vk::PfnQueueWaitIdle queue_wait_idle = nullptr;
	vk::PfnCreateWin32SurfaceKHR create_win32_surface = nullptr;
	vk::PfnDestroySurfaceKHR destroy_surface = nullptr;
	vk::PfnCreateSwapchainKHR create_swapchain = nullptr;
	vk::PfnDestroySwapchainKHR destroy_swapchain = nullptr;
	vk::PfnGetSwapchainImagesKHR get_swapchain_images = nullptr;
	vk::PfnAcquireNextImageKHR acquire_next_image = nullptr;
	vk::PfnQueuePresentKHR queue_present = nullptr;
	vk::PfnQueueSubmit queue_submit = nullptr;
	vk::PfnCreateSemaphore create_semaphore = nullptr;
	vk::PfnDestroySemaphore destroy_semaphore = nullptr;
	vk::PfnCreateCommandPool create_command_pool = nullptr;
	vk::PfnDestroyCommandPool destroy_command_pool = nullptr;
	vk::PfnAllocateCommandBuffers allocate_command_buffers = nullptr;
	vk::PfnFreeCommandBuffers free_command_buffers = nullptr;
	vk::PfnBeginCommandBuffer begin_command_buffer = nullptr;
	vk::PfnEndCommandBuffer end_command_buffer = nullptr;
	vk::PfnCmdPipelineBarrier cmd_pipeline_barrier = nullptr;
	vk::PfnCmdClearColorImage cmd_clear_color_image = nullptr;

	vk::PfnGetPhysicalDeviceMemoryProperties get_memory_properties = nullptr;
	vk::PfnCreateBuffer create_buffer = nullptr;
	vk::PfnDestroyBuffer destroy_buffer = nullptr;
	vk::PfnGetBufferMemoryRequirements get_buffer_memory_requirements = nullptr;
	vk::PfnAllocateMemory allocate_memory = nullptr;
	vk::PfnFreeMemory free_memory = nullptr;
	vk::PfnBindBufferMemory bind_buffer_memory = nullptr;
	vk::PfnMapMemory map_memory = nullptr;
	vk::PfnUnmapMemory unmap_memory = nullptr;
	vk::PfnCreateImage create_image = nullptr;
	vk::PfnDestroyImage destroy_image = nullptr;
	vk::PfnGetImageMemoryRequirements get_image_memory_requirements = nullptr;
	vk::PfnBindImageMemory bind_image_memory = nullptr;
	vk::PfnCreateImageView create_image_view = nullptr;
	vk::PfnDestroyImageView destroy_image_view = nullptr;
	vk::PfnCreateSampler create_sampler = nullptr;
	vk::PfnDestroySampler destroy_sampler = nullptr;
	vk::PfnCreateShaderModule create_shader_module = nullptr;
	vk::PfnDestroyShaderModule destroy_shader_module = nullptr;
	vk::PfnCreateDescriptorSetLayout create_descriptor_set_layout = nullptr;
	vk::PfnCreateDescriptorPool create_descriptor_pool = nullptr;
	vk::PfnAllocateDescriptorSets allocate_descriptor_sets = nullptr;
	vk::PfnUpdateDescriptorSets update_descriptor_sets = nullptr;
	vk::PfnCreatePipelineLayout create_pipeline_layout = nullptr;
	vk::PfnCreateGraphicsPipelines create_graphics_pipelines = nullptr;
	vk::PfnCmdBindPipeline cmd_bind_pipeline = nullptr;
	vk::PfnCmdBindDescriptorSets cmd_bind_descriptor_sets = nullptr;
	vk::PfnCmdBindVertexBuffers cmd_bind_vertex_buffers = nullptr;
	vk::PfnCmdDraw cmd_draw = nullptr;
	vk::PfnCmdPushConstants cmd_push_constants = nullptr;
	vk::PfnCmdSetViewport cmd_set_viewport = nullptr;
	vk::PfnCmdSetScissor cmd_set_scissor = nullptr;
	vk::PfnCmdCopyBufferToImage cmd_copy_buffer_to_image = nullptr;
	vk::PfnCmdCopyImageToBuffer cmd_copy_image_to_buffer = nullptr;
	vk::PfnCmdCopyImage cmd_copy_image = nullptr;
	vk::PfnCmdBeginRendering cmd_begin_rendering = nullptr;
	vk::PfnCmdEndRendering cmd_end_rendering = nullptr;
	vk::PfnCreateQueryPool create_query_pool = nullptr;
	vk::PfnDestroyQueryPool destroy_query_pool = nullptr;
	vk::PfnCmdResetQueryPool cmd_reset_query_pool = nullptr;
	vk::PfnCmdWriteTimestamp cmd_write_timestamp = nullptr;
	vk::PfnGetQueryPoolResults get_query_pool_results = nullptr;
};

struct RenderDocApi {
	bool available = false;
	void* module = nullptr;
	void(__cdecl* set_capture_path)(const char*) = nullptr;
	void(__cdecl* set_active_window)(void*, void*) = nullptr;
	void(__cdecl* start_capture)(void*, void*) = nullptr;
	uint32_t(__cdecl* end_capture)(void*, void*) = nullptr;
	uint32_t(__cdecl* is_capturing)(void*, void*) = nullptr;
};
RenderDocApi g_renderdoc;
bool g_renderdoc_requested = false;
uint32_t g_capture_frame = 0;

bool LoadRenderDoc() {
	if (g_renderdoc.available) {
		return true;
	}
	HMODULE module = LoadLibraryW(L"renderdoc.dll");
	if (module == nullptr) {
		rt::log_line("[gfx] renderdoc.dll not found; in-application capture disabled");
		return false;
	}
	using GetApiFn = int(__cdecl*)(int, void**);
	const auto get_api = reinterpret_cast<GetApiFn>(GetProcAddress(module, "RENDERDOC_GetAPI"));
	if (get_api == nullptr) {
		rt::log_line("[gfx] renderdoc.dll has no RENDERDOC_GetAPI");
		return false;
	}
	struct ApiPrefix {
		void* get_api_version;
		void* set_capture_option_u32;
		void* set_capture_option_f32;
		void* get_capture_option_u32;
		void* get_capture_option_f32;
		void* set_focus_toggle_keys;
		void* set_capture_keys;
		void* get_overlay_bits;
		void* mask_overlay_bits;
		void* remove_hooks;
		void* unload_crash_handler;
		void(__cdecl* set_capture_path)(const char*);
		void* get_capture_path;
		void* get_num_captures;
		void* get_capture;
		void* trigger_capture;
		void* is_target_control_connected;
		void* launch_replay_ui;
		void(__cdecl* set_active_window)(void*, void*);
		void(__cdecl* start_capture)(void*, void*);
		uint32_t(__cdecl* is_capturing)(void*, void*);
		uint32_t(__cdecl* end_capture)(void*, void*);
		void* trigger_multi_frame_capture;
	} api{};
	if (get_api(10400, reinterpret_cast<void**>(&api)) != 0 || api.start_capture == nullptr ||
		api.end_capture == nullptr) {
		rt::log_line("[gfx] RenderDoc API 1.4.0 unavailable");
		return false;
	}
	g_renderdoc.module = module;
	g_renderdoc.set_capture_path = api.set_capture_path;
	g_renderdoc.set_active_window = api.set_active_window;
	g_renderdoc.start_capture = api.start_capture;
	g_renderdoc.is_capturing = api.is_capturing;
	g_renderdoc.end_capture = api.end_capture;
	g_renderdoc.available = true;
	if (api.set_capture_path != nullptr) {
		api.set_capture_path("assets/logs/bf2mc");
	}
	return true;
}

struct Texture {
	vk::Image image = 0;
	vk::DeviceMemory memory = 0;
	vk::ImageView view = 0;
	vk::DescriptorSet set = 0;
	uint32_t width = 0;
	uint32_t height = 0;

	bool owns_image = true;
};

struct OffscreenTarget {
	vk::Image image = 0;
	vk::DeviceMemory memory = 0;
	vk::ImageView view = 0;
	vk::DescriptorSet set = 0;
	uint32_t width = 0;
	uint32_t height = 0;
	bool has_clear = false;
	uint32_t clear_argb = 0;
	bool used_this_frame = false;
	bool ever_used = false;
	bool front = false;
};

struct QueuedDraw {
	uint32_t textures[4]{};
	uint32_t first_vertex = 0;
	uint32_t vertex_count = 0;
	uint32_t target = 0;
	uint32_t target_width = 0;
	uint32_t target_height = 0;
	gfx::PipelineState state{};
	gfx::CombinerState combiner{};
};

struct PushConstants {
	float alpha_ref;
	uint32_t alpha_func;
	uint32_t alpha_test;
	uint32_t debug_uv;
	gfx::CombinerState combiner;
};
static_assert(sizeof(PushConstants) <= 256, "push constant block exceeds the Vulkan minimum");

struct State {
	bool ready = false;
	bool failed = false;
	bool vsync = true;
	SDL_Window* window = nullptr;
	HWND hwnd = nullptr;
	std::atomic<bool> window_ready{false};
	std::atomic<bool> window_failed{false};
	std::atomic<bool> close_requested{false};
	std::atomic<uint32_t> pending_width{0};
	std::atomic<uint32_t> pending_height{0};
	std::mutex mutex;

	vk::Instance instance = nullptr;
	vk::PhysicalDevice physical = nullptr;
	vk::Device device = nullptr;
	vk::Queue queue = nullptr;
	uint32_t queue_family = 0;
	vk::SurfaceKHR surface = 0;
	vk::SwapchainKHR swapchain = 0;
	uint32_t format = 0;
	vk::Extent2D extent{};
	std::vector<vk::Image> images;
	std::vector<vk::ImageView> image_views;
	std::vector<vk::CommandBuffer> commands;
	vk::Image depth_image = 0;
	vk::DeviceMemory depth_memory = 0;
	vk::ImageView depth_view = 0;
	bool has_depth_clear = false;
	float depth_clear_value = 1.0f;
	vk::CommandPool command_pool = 0;
	vk::Semaphore image_available = 0;
	vk::Semaphore render_finished = 0;

	vk::DescriptorSetLayout descriptor_layout = 0;
	vk::DescriptorPool descriptor_pool = 0;
	vk::PipelineLayout pipeline_layout = 0;
	vk::Pipeline pipeline_opaque = 0;
	vk::Pipeline pipeline_blend = 0;
	std::unordered_map<uint64_t, vk::Pipeline> pipelines;
	uint32_t pipelines_created = 0;
	vk::Sampler sampler = 0;
	vk::Buffer vertex_buffer = 0;
	vk::DeviceMemory vertex_memory = 0;
	gfx::Vertex* vertex_mapped = nullptr;
	size_t vertex_capacity = 0;
	vk::Buffer staging = 0;
	vk::DeviceMemory staging_memory = 0;
	void* staging_mapped = nullptr;
	size_t staging_capacity = 0;
	vk::DescriptorSet white_set = 0;
	std::unordered_map<uint32_t, Texture> textures;
	std::unordered_map<uint32_t, OffscreenTarget> targets;
	std::unordered_map<uint32_t, uint32_t> pending_target_clears;
	uint32_t front_key = 0;
	bool front_copied = false;
	std::vector<gfx::Vertex> pending_vertices;
	std::vector<QueuedDraw> pending_draws;
	uint64_t draws = 0;
	uint64_t draws_skipped = 0;

	vk::QueryPool query_pool = 0;
	float timestamp_period = 1.0f;
	double gpu_ms_accum = 0.0;
	uint32_t gpu_frames = 0;
	bool capture_active = false;
	uint32_t logged_textures = 0;
	uint32_t logged_aliases = 0;

	bool has_clear = false;
	uint32_t clear_argb = 0;
	bool logged_no_clear = false;

	uint64_t frames = 0;
	uint64_t clears = 0;
	uint64_t scene_begins = 0;
	uint64_t scene_ends = 0;

	LARGE_INTEGER qpc_freq{};
	LARGE_INTEGER last_present{};
	double interval_ms_accum = 0.0;
	double work_ms_accum = 0.0;
	uint32_t stats_frames = 0;

	HANDLE frame_timer = nullptr;
	LARGE_INTEGER next_frame{};
	LARGE_INTEGER frame_step{};
	uint32_t pace_waits = 0;
	uint32_t pace_late = 0;
	uint32_t pace_wakes = 0;
	double pace_wake_ms = 0.0;

	char adapter[256] = "none";
};

Api g_api;
State g_state;

double NowMs() {
	LARGE_INTEGER counter{};
	QueryPerformanceCounter(&counter);
	if (g_state.qpc_freq.QuadPart == 0) {
		return 0.0;
	}
	return static_cast<double>(counter.QuadPart) * 1000.0 / static_cast<double>(g_state.qpc_freq.QuadPart);
}

template <class T>
bool LoadInstanceFn(T& target, const char* name) {
	target = reinterpret_cast<T>(g_api.get_instance_proc(g_state.instance, name));
	if (target == nullptr) {
		rt::log_line("[gfx] missing instance entry point %s", name);
		return false;
	}
	return true;
}

template <class T>
bool LoadDeviceFn(T& target, const char* name) {
	target = reinterpret_cast<T>(g_api.get_device_proc(g_state.device, name));
	if (target == nullptr) {
		rt::log_line("[gfx] missing device entry point %s", name);
		return false;
	}
	return true;
}

HWND WindowHandle() {
	return g_state.hwnd;
}

uint32_t KeycodeToVk(SDL_Keycode key) {
	if (key >= SDLK_A && key <= SDLK_Z) {
		return static_cast<uint32_t>(key) - ('a' - 'A');
	}
	switch (key) {
		case SDLK_UP:
			return VK_UP;
		case SDLK_DOWN:
			return VK_DOWN;
		case SDLK_LEFT:
			return VK_LEFT;
		case SDLK_RIGHT:
			return VK_RIGHT;
		case SDLK_RETURN:
		case SDLK_KP_ENTER:
			return VK_RETURN;
		case SDLK_SPACE:
			return VK_SPACE;
		case SDLK_ESCAPE:
			return VK_ESCAPE;
		case SDLK_TAB:
			return VK_TAB;
		case SDLK_BACKSPACE:
			return VK_BACK;
		case SDLK_LSHIFT:
			return VK_LSHIFT;
		case SDLK_RSHIFT:
			return VK_RSHIFT;
		default:
			return 0;
	}
}

void RequestClose() {
	if (!g_state.close_requested.exchange(true)) {
		rt::log_line("[gfx] window close requested");
	}
}

void HandleEvent(const SDL_Event& event) {
	switch (event.type) {
		case SDL_EVENT_QUIT:
		case SDL_EVENT_WINDOW_CLOSE_REQUESTED:
			RequestClose();
			break;
		case SDL_EVENT_WINDOW_RESIZED:
		case SDL_EVENT_WINDOW_PIXEL_SIZE_CHANGED: {
			int width = 0;
			int height = 0;
			SDL_GetWindowSizeInPixels(g_state.window, &width, &height);
			if (width > 0 && height > 0) {
				g_state.pending_width.store(static_cast<uint32_t>(width));
				g_state.pending_height.store(static_cast<uint32_t>(height));
			}
			break;
		}
		case SDL_EVENT_MOUSE_MOTION: {
			int width = 0;
			int height = 0;
			SDL_GetWindowSize(g_state.window, &width, &height);
			input::on_mouse_move(static_cast<int32_t>(event.motion.x), static_cast<int32_t>(event.motion.y),
								 static_cast<uint32_t>(width), static_cast<uint32_t>(height));
			break;
		}
		case SDL_EVENT_MOUSE_BUTTON_DOWN:
		case SDL_EVENT_MOUSE_BUTTON_UP: {
			uint32_t button = 0;
			if (event.button.button == SDL_BUTTON_LEFT) {
				button = 0;
			} else if (event.button.button == SDL_BUTTON_RIGHT) {
				button = 1;
			} else if (event.button.button == SDL_BUTTON_MIDDLE) {
				button = 2;
			} else {
				break;
			}
			const bool down = event.type == SDL_EVENT_MOUSE_BUTTON_DOWN;
			if (down) {
				SDL_CaptureMouse(true);
			}
			input::on_mouse_button(button, down);
			if (!down) {
				const SDL_MouseButtonFlags held = SDL_GetMouseState(nullptr, nullptr);
				if ((held & (SDL_BUTTON_LMASK | SDL_BUTTON_RMASK | SDL_BUTTON_MMASK)) == 0) {
					SDL_CaptureMouse(false);
				}
			}
			break;
		}
		case SDL_EVENT_MOUSE_WHEEL: {
			float delta = event.wheel.y;
			if (event.wheel.direction == SDL_MOUSEWHEEL_FLIPPED) {
				delta = -delta;
			}
			input::on_mouse_wheel(static_cast<int32_t>(delta * 120.0f));
			break;
		}
		case SDL_EVENT_KEY_DOWN: {
			const uint32_t vk = KeycodeToVk(event.key.key);
			if (vk != 0) {
				input::on_key(vk, true);
			}
			if (event.key.key == SDLK_ESCAPE) {
				RequestClose();
			}
			break;
		}
		case SDL_EVENT_KEY_UP: {
			const uint32_t vk = KeycodeToVk(event.key.key);
			if (vk != 0) {
				input::on_key(vk, false);
			}
			break;
		}
		case SDL_EVENT_WINDOW_FOCUS_LOST:
			input::on_focus_lost();
			break;
		case SDL_EVENT_WINDOW_MOUSE_LEAVE:
			input::on_mouse_leave();
			break;
		default:
			break;
	}
}

DWORD WINAPI WindowThreadProc(void*) {
	if (!SDL_Init(SDL_INIT_VIDEO)) {
		rt::log_line("[gfx] SDL_Init failed: %s", SDL_GetError());
		g_state.window_failed.store(true);
		g_state.window_ready.store(true);
		return 1;
	}
	const uint32_t width = g_state.pending_width.load();
	const uint32_t height = g_state.pending_height.load();
	g_state.window = SDL_CreateWindow(kWindowTitle, static_cast<int>(width), static_cast<int>(height),
									  SDL_WINDOW_VULKAN | SDL_WINDOW_RESIZABLE);
	if (g_state.window == nullptr) {
		rt::log_line("[gfx] SDL_CreateWindow failed: %s", SDL_GetError());
		g_state.window_failed.store(true);
		g_state.window_ready.store(true);
		return 1;
	}
	g_state.hwnd = static_cast<HWND>(SDL_GetPointerProperty(SDL_GetWindowProperties(g_state.window),
															SDL_PROP_WINDOW_WIN32_HWND_POINTER, nullptr));
	int pixel_width = 0;
	int pixel_height = 0;
	SDL_GetWindowSizeInPixels(g_state.window, &pixel_width, &pixel_height);
	if (pixel_width > 0 && pixel_height > 0) {
		g_state.pending_width.store(static_cast<uint32_t>(pixel_width));
		g_state.pending_height.store(static_cast<uint32_t>(pixel_height));
	}
	SDL_ShowWindow(g_state.window);
	g_state.window_ready.store(true);
	while (!g_state.close_requested.load()) {
		SDL_Event event;
		if (SDL_WaitEventTimeout(&event, 10)) {
			do {
				HandleEvent(event);
			} while (SDL_PollEvent(&event));
		}
	}
	SDL_HideWindow(g_state.window);
	return 0;
}

bool CreateWindowForSize(uint32_t width, uint32_t height) {
	g_state.pending_width.store(width);
	g_state.pending_height.store(height);
	HANDLE thread = CreateThread(nullptr, 0, WindowThreadProc, nullptr, 0, nullptr);
	if (thread == nullptr) {
		rt::log_line("[gfx] window thread creation failed err=%lu", GetLastError());
		return false;
	}
	for (int i = 0; i < 5000 && !g_state.window_ready.load(); ++i) {
		Sleep(1);
	}
	if (!g_state.window_ready.load() || g_state.window_failed.load()) {
		return false;
	}
	return true;
}

bool CreateInstance() {
	vk::ApplicationInfo app{};
	app.sType = vk::kApplicationInfoType;
	app.pApplicationName = "bf2mc_recomp";
	app.applicationVersion = 1;
	app.pEngineName = "bf2mc_recomp";
	app.engineVersion = 1;
	app.apiVersion = vk::kApiVersion13;

	const char* extensions[] = {"VK_KHR_surface", "VK_KHR_win32_surface"};
	vk::InstanceCreateInfo info{};
	info.sType = vk::kInstanceCreateInfoType;
	info.pApplicationInfo = &app;
	info.enabledExtensionCount = 2;
	info.ppEnabledExtensionNames = extensions;

	const vk::Result result = g_api.create_instance(&info, nullptr, &g_state.instance);
	if (result != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateInstance(Vulkan 1.3 + win32 surface) failed result=%d",
					 static_cast<int>(result));
		return false;
	}
	return LoadInstanceFn(g_api.destroy_instance, "vkDestroyInstance") &&
		LoadInstanceFn(g_api.enumerate_physical_devices, "vkEnumeratePhysicalDevices") &&
		LoadInstanceFn(g_api.get_physical_device_properties, "vkGetPhysicalDeviceProperties") &&
		LoadInstanceFn(g_api.queue_family_properties, "vkGetPhysicalDeviceQueueFamilyProperties") &&
		LoadInstanceFn(g_api.surface_support, "vkGetPhysicalDeviceSurfaceSupportKHR") &&
		LoadInstanceFn(g_api.surface_capabilities, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR") &&
		LoadInstanceFn(g_api.surface_formats, "vkGetPhysicalDeviceSurfaceFormatsKHR") &&
		LoadInstanceFn(g_api.surface_present_modes, "vkGetPhysicalDeviceSurfacePresentModesKHR") &&
		LoadInstanceFn(g_api.create_device, "vkCreateDevice") &&
		LoadInstanceFn(g_api.destroy_device, "vkDestroyDevice") &&
		LoadInstanceFn(g_api.get_device_queue, "vkGetDeviceQueue") &&
		LoadInstanceFn(g_api.device_wait_idle, "vkDeviceWaitIdle") &&
		LoadInstanceFn(g_api.queue_wait_idle, "vkQueueWaitIdle") &&
		LoadInstanceFn(g_api.create_win32_surface, "vkCreateWin32SurfaceKHR") &&
		LoadInstanceFn(g_api.destroy_surface, "vkDestroySurfaceKHR") &&
		LoadInstanceFn(g_api.create_swapchain, "vkCreateSwapchainKHR") &&
		LoadInstanceFn(g_api.destroy_swapchain, "vkDestroySwapchainKHR") &&
		LoadInstanceFn(g_api.get_swapchain_images, "vkGetSwapchainImagesKHR") &&
		LoadInstanceFn(g_api.acquire_next_image, "vkAcquireNextImageKHR") &&
		LoadInstanceFn(g_api.queue_present, "vkQueuePresentKHR");
}

bool CreateSurface() {
	vk::Win32SurfaceCreateInfoKHR info{};
	info.sType = vk::kWin32SurfaceCreateInfoKhrType;
	info.hinstance = GetModuleHandleW(nullptr);
	info.hwnd = WindowHandle();
	const vk::Result result = g_api.create_win32_surface(g_state.instance, &info, nullptr, &g_state.surface);
	if (result != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateWin32SurfaceKHR failed result=%d", static_cast<int>(result));
		return false;
	}
	return true;
}

bool PickPhysicalDevice() {
	uint32_t count = 0;
	if (g_api.enumerate_physical_devices(g_state.instance, &count, nullptr) != vk::kSuccess || count == 0) {
		rt::log_line("[gfx] no Vulkan physical devices");
		return false;
	}
	if (count > kMaxPhysicalDevices) {
		count = kMaxPhysicalDevices;
	}
	vk::PhysicalDevice devices[kMaxPhysicalDevices]{};
	if (g_api.enumerate_physical_devices(g_state.instance, &count, devices) != vk::kSuccess) {
		rt::log_line("[gfx] vkEnumeratePhysicalDevices failed");
		return false;
	}

	for (uint32_t i = 0; i < count; ++i) {
		vk::PhysicalDeviceProperties props{};
		g_api.get_physical_device_properties(devices[i], &props);

		uint32_t family_count = 0;
		g_api.queue_family_properties(devices[i], &family_count, nullptr);
		if (family_count == 0) {
			continue;
		}
		if (family_count > kMaxQueueFamilies) {
			family_count = kMaxQueueFamilies;
		}
		vk::QueueFamilyProperties families[kMaxQueueFamilies]{};
		g_api.queue_family_properties(devices[i], &family_count, families);

		for (uint32_t f = 0; f < family_count; ++f) {
			if ((families[f].queueFlags & vk::kQueueGraphicsBit) == 0) {
				continue;
			}
			vk::Bool32 supported = 0;
			if (g_api.surface_support(devices[i], f, g_state.surface, &supported) != vk::kSuccess ||
				supported == 0) {
				continue;
			}
			g_state.physical = devices[i];
			g_state.queue_family = f;
			std::snprintf(g_state.adapter, sizeof(g_state.adapter), "%s", props.deviceName);
			rt::log_line("[gfx] adapter \"%s\" api=%u.%u.%u queue_family=%u push_constants=%u",
						 g_state.adapter, (props.apiVersion >> 22) & 0x7Fu, (props.apiVersion >> 12) & 0x3FFu,
						 props.apiVersion & 0xFFFu, f, props.limits.maxPushConstantsSize);
			return true;
		}
	}
	rt::log_line("[gfx] no physical device with a presentable graphics queue");
	return false;
}

bool CreateDevice() {
	const float priority = 1.0f;
	vk::DeviceQueueCreateInfo queue_info{};
	queue_info.sType = vk::kDeviceQueueCreateInfoType;
	queue_info.queueFamilyIndex = g_state.queue_family;
	queue_info.queueCount = 1;
	queue_info.pQueuePriorities = &priority;

	const char* extensions[] = {"VK_KHR_swapchain"};
	vk::PhysicalDeviceVulkan13Features features{};
	features.sType = vk::kPhysicalDeviceVulkan13FeaturesType;
	features.dynamicRendering = vk::kTrue;

	vk::DeviceCreateInfo info{};
	info.sType = vk::kDeviceCreateInfoType;
	info.pNext = &features;
	info.queueCreateInfoCount = 1;
	info.pQueueCreateInfos = &queue_info;
	info.enabledExtensionCount = 1;
	info.ppEnabledExtensionNames = extensions;

	const vk::Result result = g_api.create_device(g_state.physical, &info, nullptr, &g_state.device);
	if (result != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateDevice(swapchain+dynamicRendering) failed result=%d",
					 static_cast<int>(result));
		return false;
	}
	g_api.get_device_queue(g_state.device, g_state.queue_family, 0, &g_state.queue);
	if (g_state.queue == nullptr) {
		rt::log_line("[gfx] vkGetDeviceQueue returned null");
		return false;
	}
	g_api.get_device_proc = reinterpret_cast<vk::PfnGetDeviceProcAddr>(
		g_api.get_instance_proc(g_state.instance, "vkGetDeviceProcAddr"));
	if (g_api.get_device_proc == nullptr) {
		rt::log_line("[gfx] missing vkGetDeviceProcAddr");
		return false;
	}

	g_api.get_memory_properties = reinterpret_cast<vk::PfnGetPhysicalDeviceMemoryProperties>(
		g_api.get_instance_proc(g_state.instance, "vkGetPhysicalDeviceMemoryProperties"));
	if (g_api.get_memory_properties == nullptr) {
		rt::log_line("[gfx] missing vkGetPhysicalDeviceMemoryProperties");
		return false;
	}
	return LoadDeviceFn(g_api.queue_submit, "vkQueueSubmit") &&
		LoadDeviceFn(g_api.queue_present, "vkQueuePresentKHR") &&
		LoadDeviceFn(g_api.acquire_next_image, "vkAcquireNextImageKHR") &&
		LoadDeviceFn(g_api.create_semaphore, "vkCreateSemaphore") &&
		LoadDeviceFn(g_api.destroy_semaphore, "vkDestroySemaphore") &&
		LoadDeviceFn(g_api.create_command_pool, "vkCreateCommandPool") &&
		LoadDeviceFn(g_api.destroy_command_pool, "vkDestroyCommandPool") &&
		LoadDeviceFn(g_api.allocate_command_buffers, "vkAllocateCommandBuffers") &&
		LoadDeviceFn(g_api.free_command_buffers, "vkFreeCommandBuffers") &&
		LoadDeviceFn(g_api.begin_command_buffer, "vkBeginCommandBuffer") &&
		LoadDeviceFn(g_api.end_command_buffer, "vkEndCommandBuffer") &&
		LoadDeviceFn(g_api.cmd_pipeline_barrier, "vkCmdPipelineBarrier") &&
		LoadDeviceFn(g_api.cmd_clear_color_image, "vkCmdClearColorImage") &&
		LoadDeviceFn(g_api.create_swapchain, "vkCreateSwapchainKHR") &&
		LoadDeviceFn(g_api.destroy_swapchain, "vkDestroySwapchainKHR") &&
		LoadDeviceFn(g_api.get_swapchain_images, "vkGetSwapchainImagesKHR") &&
		LoadDeviceFn(g_api.create_buffer, "vkCreateBuffer") &&
		LoadDeviceFn(g_api.destroy_buffer, "vkDestroyBuffer") &&
		LoadDeviceFn(g_api.get_buffer_memory_requirements, "vkGetBufferMemoryRequirements") &&
		LoadDeviceFn(g_api.allocate_memory, "vkAllocateMemory") &&
		LoadDeviceFn(g_api.free_memory, "vkFreeMemory") &&
		LoadDeviceFn(g_api.bind_buffer_memory, "vkBindBufferMemory") &&
		LoadDeviceFn(g_api.map_memory, "vkMapMemory") && LoadDeviceFn(g_api.unmap_memory, "vkUnmapMemory") &&
		LoadDeviceFn(g_api.create_image, "vkCreateImage") &&
		LoadDeviceFn(g_api.destroy_image, "vkDestroyImage") &&
		LoadDeviceFn(g_api.get_image_memory_requirements, "vkGetImageMemoryRequirements") &&
		LoadDeviceFn(g_api.bind_image_memory, "vkBindImageMemory") &&
		LoadDeviceFn(g_api.create_image_view, "vkCreateImageView") &&
		LoadDeviceFn(g_api.destroy_image_view, "vkDestroyImageView") &&
		LoadDeviceFn(g_api.create_sampler, "vkCreateSampler") &&
		LoadDeviceFn(g_api.destroy_sampler, "vkDestroySampler") &&
		LoadDeviceFn(g_api.create_shader_module, "vkCreateShaderModule") &&
		LoadDeviceFn(g_api.destroy_shader_module, "vkDestroyShaderModule") &&
		LoadDeviceFn(g_api.create_descriptor_set_layout, "vkCreateDescriptorSetLayout") &&
		LoadDeviceFn(g_api.create_descriptor_pool, "vkCreateDescriptorPool") &&
		LoadDeviceFn(g_api.allocate_descriptor_sets, "vkAllocateDescriptorSets") &&
		LoadDeviceFn(g_api.update_descriptor_sets, "vkUpdateDescriptorSets") &&
		LoadDeviceFn(g_api.create_pipeline_layout, "vkCreatePipelineLayout") &&
		LoadDeviceFn(g_api.create_graphics_pipelines, "vkCreateGraphicsPipelines") &&
		LoadDeviceFn(g_api.cmd_bind_pipeline, "vkCmdBindPipeline") &&
		LoadDeviceFn(g_api.cmd_bind_descriptor_sets, "vkCmdBindDescriptorSets") &&
		LoadDeviceFn(g_api.cmd_bind_vertex_buffers, "vkCmdBindVertexBuffers") &&
		LoadDeviceFn(g_api.cmd_draw, "vkCmdDraw") &&
		LoadDeviceFn(g_api.cmd_push_constants, "vkCmdPushConstants") &&
		LoadDeviceFn(g_api.cmd_set_viewport, "vkCmdSetViewport") &&
		LoadDeviceFn(g_api.cmd_set_scissor, "vkCmdSetScissor") &&
		LoadDeviceFn(g_api.cmd_copy_buffer_to_image, "vkCmdCopyBufferToImage") &&
		LoadDeviceFn(g_api.cmd_copy_image_to_buffer, "vkCmdCopyImageToBuffer") &&
		LoadDeviceFn(g_api.cmd_copy_image, "vkCmdCopyImage") &&
		LoadDeviceFn(g_api.cmd_begin_rendering, "vkCmdBeginRendering") &&
		LoadDeviceFn(g_api.cmd_end_rendering, "vkCmdEndRendering") &&
		LoadDeviceFn(g_api.create_query_pool, "vkCreateQueryPool") &&
		LoadDeviceFn(g_api.destroy_query_pool, "vkDestroyQueryPool") &&
		LoadDeviceFn(g_api.cmd_reset_query_pool, "vkCmdResetQueryPool") &&
		LoadDeviceFn(g_api.cmd_write_timestamp, "vkCmdWriteTimestamp") &&
		LoadDeviceFn(g_api.get_query_pool_results, "vkGetQueryPoolResults");
}

uint32_t ChooseFormat(const vk::SurfaceFormatKHR* formats, uint32_t count) {
	for (uint32_t i = 0; i < count; ++i) {
		if (formats[i].format == vk::kFormatB8G8R8A8Unorm &&
			formats[i].colorSpace == vk::kColorspaceSrgbNonlinear) {
			return formats[i].format;
		}
	}
	for (uint32_t i = 0; i < count; ++i) {
		if (formats[i].format == vk::kFormatR8G8B8A8Unorm &&
			formats[i].colorSpace == vk::kColorspaceSrgbNonlinear) {
			return formats[i].format;
		}
	}
	return count != 0 ? formats[0].format : vk::kFormatB8G8R8A8Unorm;
}

uint32_t ChoosePresentMode(const uint32_t* modes, uint32_t count) {
	if (!g_state.vsync) {
		for (uint32_t i = 0; i < count; ++i) {
			if (modes[i] == vk::kPresentModeMailbox) {
				return modes[i];
			}
		}
		for (uint32_t i = 0; i < count; ++i) {
			if (modes[i] == vk::kPresentModeImmediate) {
				return modes[i];
			}
		}
	}
	return vk::kPresentModeFifo;
}

uint32_t FindMemoryType(uint32_t bits, vk::Flags required);
bool RecreateFrontTarget();
struct OffscreenTarget;
void DestroyTarget(OffscreenTarget* target);

bool CreateDepthAttachment() {
	vk::ImageCreateInfo info{};
	info.sType = vk::kImageCreateInfoType;
	info.imageType = vk::kImageType2D;
	info.format = vk::kFormatD32Sfloat;
	info.extent = {g_state.extent.width, g_state.extent.height, 1};
	info.mipLevels = 1;
	info.arrayLayers = 1;
	info.samples = vk::kSampleCount1;
	info.tiling = vk::kImageTilingOptimal;
	info.usage = vk::kImageUsageDepthStencilAttachmentBit;
	info.sharingMode = vk::kSharingModeExclusive;
	if (g_api.create_image(g_state.device, &info, nullptr, &g_state.depth_image) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateImage(depth %ux%u) failed", g_state.extent.width, g_state.extent.height);
		return false;
	}
	vk::MemoryRequirements requirements{};
	g_api.get_image_memory_requirements(g_state.device, g_state.depth_image, &requirements);
	const uint32_t type = FindMemoryType(requirements.memoryTypeBits, vk::kMemoryPropertyDeviceLocalBit);
	if (type == 0xFFFFFFFFu) {
		rt::log_line("[gfx] no device-local memory for depth image");
		return false;
	}
	vk::MemoryAllocateInfo alloc{};
	alloc.sType = vk::kMemoryAllocateInfoType;
	alloc.allocationSize = requirements.size;
	alloc.memoryTypeIndex = type;
	if (g_api.allocate_memory(g_state.device, &alloc, nullptr, &g_state.depth_memory) != vk::kSuccess) {
		rt::log_line("[gfx] vkAllocateMemory(depth) failed");
		return false;
	}
	if (g_api.bind_image_memory(g_state.device, g_state.depth_image, g_state.depth_memory, 0) !=
		vk::kSuccess) {
		rt::log_line("[gfx] vkBindImageMemory(depth) failed");
		return false;
	}
	vk::ImageViewCreateInfo view{};
	view.sType = vk::kImageViewCreateInfoType;
	view.image = g_state.depth_image;
	view.viewType = vk::kImageViewType2D;
	view.format = vk::kFormatD32Sfloat;
	view.components = {0, 0, 0, 0};
	view.subresourceRange = {vk::kImageAspectDepthBit, 0, 1, 0, 1};
	if (g_api.create_image_view(g_state.device, &view, nullptr, &g_state.depth_view) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateImageView(depth) failed");
		return false;
	}
	return true;
}

bool CreateSwapchain() {
	vk::SurfaceCapabilitiesKHR caps{};
	vk::Result result = g_api.surface_capabilities(g_state.physical, g_state.surface, &caps);
	if (result != vk::kSuccess) {
		rt::log_line("[gfx] vkGetPhysicalDeviceSurfaceCapabilitiesKHR failed result=%d",
					 static_cast<int>(result));
		return false;
	}

	uint32_t format_count = kMaxSurfaceFormats;
	vk::SurfaceFormatKHR formats[kMaxSurfaceFormats]{};
	result = g_api.surface_formats(g_state.physical, g_state.surface, &format_count, formats);
	if (result != vk::kSuccess || format_count == 0) {
		rt::log_line("[gfx] no surface formats result=%d", static_cast<int>(result));
		return false;
	}
	if (format_count > kMaxSurfaceFormats) {
		format_count = kMaxSurfaceFormats;
	}
	g_state.format = ChooseFormat(formats, format_count);

	uint32_t mode_count = kMaxPresentModes;
	uint32_t modes[kMaxPresentModes]{};
	result = g_api.surface_present_modes(g_state.physical, g_state.surface, &mode_count, modes);
	if (result != vk::kSuccess) {
		mode_count = 0;
	}
	if (mode_count > kMaxPresentModes) {
		mode_count = kMaxPresentModes;
	}
	const uint32_t present_mode = ChoosePresentMode(modes, mode_count);

	uint32_t width = g_state.pending_width.load();
	uint32_t height = g_state.pending_height.load();
	if (width == 0 || height == 0) {
		width = g_state.extent.width != 0 ? g_state.extent.width : 640;
		height = g_state.extent.height != 0 ? g_state.extent.height : 480;
	}
	vk::Extent2D extent{width, height};
	if (caps.currentExtent.width != 0xFFFFFFFFu) {
		extent = caps.currentExtent;
	} else {
		if (extent.width < caps.minImageExtent.width)
			extent.width = caps.minImageExtent.width;
		if (extent.width > caps.maxImageExtent.width)
			extent.width = caps.maxImageExtent.width;
		if (extent.height < caps.minImageExtent.height)
			extent.height = caps.minImageExtent.height;
		if (extent.height > caps.maxImageExtent.height)
			extent.height = caps.maxImageExtent.height;
	}

	uint32_t image_count = caps.minImageCount + 1;
	if (caps.maxImageCount != 0 && image_count > caps.maxImageCount) {
		image_count = caps.maxImageCount;
	}

	uint32_t composite = vk::kCompositeAlphaOpaqueBit;
	if ((caps.supportedCompositeAlpha & composite) == 0) {
		composite = caps.supportedCompositeAlpha & 0xFFu;
	}
	uint32_t transform = vk::kSurfaceTransformIdentityBit;
	if ((caps.supportedTransforms & transform) == 0) {
		transform = caps.currentTransform;
	}

	vk::SwapchainCreateInfoKHR info{};
	info.sType = vk::kSwapchainCreateInfoKhrType;
	info.surface = g_state.surface;
	info.minImageCount = image_count;
	info.imageFormat = g_state.format;
	info.imageColorSpace = vk::kColorspaceSrgbNonlinear;
	info.imageExtent = extent;
	info.imageArrayLayers = 1;
	info.imageUsage =
		vk::kImageUsageColorAttachmentBit | vk::kImageUsageTransferDstBit | vk::kImageUsageTransferSrcBit;
	info.imageSharingMode = vk::kSharingModeExclusive;
	info.preTransform = transform;
	info.compositeAlpha = composite;
	info.presentMode = present_mode;
	info.clipped = vk::kTrue;
	info.oldSwapchain = 0;

	result = g_api.create_swapchain(g_state.device, &info, nullptr, &g_state.swapchain);
	if (result != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateSwapchainKHR %ux%u format=%u mode=%u failed result=%d", extent.width,
					 extent.height, g_state.format, present_mode, static_cast<int>(result));
		return false;
	}
	g_state.extent = extent;

	uint32_t count = 0;
	g_api.get_swapchain_images(g_state.device, g_state.swapchain, &count, nullptr);
	if (count == 0 || count > kMaxSwapImages) {
		if (count > kMaxSwapImages)
			count = kMaxSwapImages;
	}
	g_state.images.assign(count, 0);
	g_api.get_swapchain_images(g_state.device, g_state.swapchain, &count, g_state.images.data());
	g_state.images.resize(count);

	g_state.image_views.assign(g_state.images.size(), 0);
	for (size_t i = 0; i < g_state.images.size(); ++i) {
		vk::ImageViewCreateInfo view{};
		view.sType = vk::kImageViewCreateInfoType;
		view.image = g_state.images[i];
		view.viewType = vk::kImageViewType2D;
		view.format = g_state.format;
		view.components = {0, 0, 0, 0};
		view.subresourceRange = {vk::kImageAspectColorBit, 0, 1, 0, 1};
		if (g_api.create_image_view(g_state.device, &view, nullptr, &g_state.image_views[i]) !=
			vk::kSuccess) {
			rt::log_line("[gfx] vkCreateImageView(swapchain %u) failed", static_cast<unsigned>(i));
			return false;
		}
	}

	if (!CreateDepthAttachment()) {
		return false;
	}
	if (!RecreateFrontTarget()) {
		return false;
	}

	if (g_state.command_pool == 0) {
		vk::CommandPoolCreateInfo pool_info{};
		pool_info.sType = vk::kCommandPoolCreateInfoType;
		pool_info.flags = vk::kCommandPoolResetCommandBufferBit;
		pool_info.queueFamilyIndex = g_state.queue_family;
		result = g_api.create_command_pool(g_state.device, &pool_info, nullptr, &g_state.command_pool);
		if (result != vk::kSuccess) {
			rt::log_line("[gfx] vkCreateCommandPool failed result=%d", static_cast<int>(result));
			return false;
		}
	}
	g_state.commands.assign(g_state.images.size(), nullptr);
	vk::CommandBufferAllocateInfo alloc{};
	alloc.sType = vk::kCommandBufferAllocateInfoType;
	alloc.commandPool = g_state.command_pool;
	alloc.level = vk::kCommandBufferLevelPrimary;
	alloc.commandBufferCount = static_cast<uint32_t>(g_state.commands.size());
	result = g_api.allocate_command_buffers(g_state.device, &alloc, g_state.commands.data());
	if (result != vk::kSuccess) {
		rt::log_line("[gfx] vkAllocateCommandBuffers failed result=%d", static_cast<int>(result));
		return false;
	}

	rt::log_line("[gfx] swapchain %ux%u format=%u images=%u mode=%s", extent.width, extent.height,
				 g_state.format, static_cast<unsigned>(g_state.images.size()),
				 present_mode == vk::kPresentModeFifo          ? "fifo"
					 : present_mode == vk::kPresentModeMailbox ? "mailbox"
															   : "immediate");
	return true;
}

void DestroySwapchain() {
	if (g_state.device == nullptr) {
		return;
	}
	if (!g_state.commands.empty()) {
		g_api.free_command_buffers(g_state.device, g_state.command_pool,
								   static_cast<uint32_t>(g_state.commands.size()), g_state.commands.data());
		g_state.commands.clear();
	}
	if (g_state.swapchain != 0) {
		g_api.destroy_swapchain(g_state.device, g_state.swapchain, nullptr);
		g_state.swapchain = 0;
	}
	for (vk::ImageView view : g_state.image_views) {
		if (view != 0) {
			g_api.destroy_image_view(g_state.device, view, nullptr);
		}
	}
	if (g_state.depth_view != 0) {
		g_api.destroy_image_view(g_state.device, g_state.depth_view, nullptr);
		g_state.depth_view = 0;
	}
	if (g_state.depth_image != 0) {
		g_api.destroy_image(g_state.device, g_state.depth_image, nullptr);
		g_state.depth_image = 0;
	}
	if (g_state.depth_memory != 0) {
		g_api.free_memory(g_state.device, g_state.depth_memory, nullptr);
		g_state.depth_memory = 0;
	}
	for (auto it = g_state.targets.begin(); it != g_state.targets.end();) {
		if (it->second.front) {
			for (auto t = g_state.textures.begin(); t != g_state.textures.end();) {
				if (!t->second.owns_image && t->second.image == it->second.image) {
					t = g_state.textures.erase(t);
				} else {
					++t;
				}
			}
			DestroyTarget(&it->second);
			it = g_state.targets.erase(it);
		} else {
			++it;
		}
	}
	g_state.image_views.clear();
	g_state.images.clear();
}

bool RecreateSwapchain() {
	g_api.device_wait_idle(g_state.device);
	DestroySwapchain();
	return CreateSwapchain();
}

bool WantsResize() {
	const uint32_t width = g_state.pending_width.load();
	const uint32_t height = g_state.pending_height.load();
	return width != 0 && height != 0 && (width != g_state.extent.width || height != g_state.extent.height);
}

bool CreateSyncObjects() {
	vk::SemaphoreCreateInfo info{};
	info.sType = vk::kSemaphoreCreateInfoType;
	if (g_api.create_semaphore(g_state.device, &info, nullptr, &g_state.image_available) != vk::kSuccess ||
		g_api.create_semaphore(g_state.device, &info, nullptr, &g_state.render_finished) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateSemaphore failed");
		return false;
	}
	return true;
}

vk::ClearColorValue ToClearColor(uint32_t argb) {
	const float r = static_cast<float>((argb >> 16) & 0xFFu) / 255.0f;
	const float g = static_cast<float>((argb >> 8) & 0xFFu) / 255.0f;
	const float b = static_cast<float>(argb & 0xFFu) / 255.0f;
	const float a = static_cast<float>((argb >> 24) & 0xFFu) / 255.0f;
	vk::ClearColorValue color{};
	if (g_state.format == vk::kFormatB8G8R8A8Unorm) {
		color.float32[0] = b;
		color.float32[1] = g;
		color.float32[2] = r;
		color.float32[3] = a;
	} else {
		color.float32[0] = r;
		color.float32[1] = g;
		color.float32[2] = b;
		color.float32[3] = a;
	}
	return color;
}

constexpr uint32_t kGuestWidth = 640;
constexpr uint32_t kGuestHeight = 480;

uint32_t FindMemoryType(uint32_t bits, vk::Flags required) {
	vk::PhysicalDeviceMemoryProperties props{};
	g_api.get_memory_properties(g_state.physical, &props);
	for (uint32_t i = 0; i < props.memoryTypeCount; ++i) {
		if ((bits & (1u << i)) != 0 && (props.memoryTypes[i].propertyFlags & required) == required) {
			return i;
		}
	}
	return 0xFFFFFFFFu;
}

bool CreateBufferObject(vk::DeviceSize size, vk::Flags usage, vk::Flags properties, vk::Buffer* buffer,
						vk::DeviceMemory* memory, void** mapped) {
	vk::BufferCreateInfo info{};
	info.sType = vk::kBufferCreateInfoType;
	info.size = size;
	info.usage = usage;
	info.sharingMode = vk::kSharingModeExclusive;
	if (g_api.create_buffer(g_state.device, &info, nullptr, buffer) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateBuffer(%llu) failed", static_cast<unsigned long long>(size));
		return false;
	}
	vk::MemoryRequirements req{};
	g_api.get_buffer_memory_requirements(g_state.device, *buffer, &req);
	const uint32_t type = FindMemoryType(req.memoryTypeBits, properties);
	if (type == 0xFFFFFFFFu) {
		rt::log_line("[gfx] no memory type for buffer usage=%u", usage);
		return false;
	}
	vk::MemoryAllocateInfo alloc{};
	alloc.sType = vk::kMemoryAllocateInfoType;
	alloc.allocationSize = req.size;
	alloc.memoryTypeIndex = type;
	if (g_api.allocate_memory(g_state.device, &alloc, nullptr, memory) != vk::kSuccess ||
		g_api.bind_buffer_memory(g_state.device, *buffer, *memory, 0) != vk::kSuccess) {
		rt::log_line("[gfx] buffer memory allocation failed");
		return false;
	}
	if (mapped != nullptr) {
		if (g_api.map_memory(g_state.device, *memory, 0, req.size, 0, mapped) != vk::kSuccess) {
			rt::log_line("[gfx] vkMapMemory failed");
			return false;
		}
	}
	return true;
}

bool EnsureVertexBuffer(size_t vertices) {
	if (vertices <= g_state.vertex_capacity) {
		return true;
	}
	size_t capacity = g_state.vertex_capacity != 0 ? g_state.vertex_capacity : 4096;
	while (capacity < vertices) {
		capacity *= 2;
	}
	if (g_state.vertex_buffer != 0) {
		g_api.unmap_memory(g_state.device, g_state.vertex_memory);
		g_api.destroy_buffer(g_state.device, g_state.vertex_buffer, nullptr);
		g_api.free_memory(g_state.device, g_state.vertex_memory, nullptr);
		g_state.vertex_buffer = 0;
		g_state.vertex_memory = 0;
		g_state.vertex_mapped = nullptr;
	}
	void* mapped = nullptr;
	if (!CreateBufferObject(capacity * sizeof(gfx::Vertex), vk::kBufferUsageVertexBufferBit,
							vk::kMemoryPropertyHostVisibleBit | vk::kMemoryPropertyHostCoherentBit,
							&g_state.vertex_buffer, &g_state.vertex_memory, &mapped)) {
		g_state.vertex_capacity = 0;
		return false;
	}
	g_state.vertex_mapped = static_cast<gfx::Vertex*>(mapped);
	g_state.vertex_capacity = capacity;
	return true;
}

vk::CommandBuffer BeginImmediate() {
	vk::CommandBufferAllocateInfo alloc{};
	alloc.sType = vk::kCommandBufferAllocateInfoType;
	alloc.commandPool = g_state.command_pool;
	alloc.level = vk::kCommandBufferLevelPrimary;
	alloc.commandBufferCount = 1;
	vk::CommandBuffer command = nullptr;
	if (g_api.allocate_command_buffers(g_state.device, &alloc, &command) != vk::kSuccess) {
		return nullptr;
	}
	vk::CommandBufferBeginInfo begin{};
	begin.sType = vk::kCommandBufferBeginInfoType;
	begin.flags = vk::kCommandBufferUsageOneTimeSubmitBit;
	g_api.begin_command_buffer(command, &begin);
	return command;
}

void EndImmediate(vk::CommandBuffer command) {
	g_api.end_command_buffer(command);
	const vk::Flags stage = vk::kPipelineStageTransferBit;
	vk::SubmitInfo submit{};
	submit.sType = vk::kSubmitInfoType;
	submit.commandBufferCount = 1;
	submit.pCommandBuffers = &command;
	submit.waitSemaphoreCount = 0;
	submit.pWaitDstStageMask = &stage;
	if (g_api.queue_submit(g_state.queue, 1, &submit, 0) != vk::kSuccess) {
		rt::log_line("[gfx] immediate submit failed");
	}
	g_api.queue_wait_idle(g_state.queue);
	g_api.free_command_buffers(g_state.device, g_state.command_pool, 1, &command);
}

void ImageBarrier(vk::CommandBuffer command, vk::Image image, uint32_t old_layout, uint32_t new_layout,
				  vk::Flags src_access, vk::Flags dst_access, vk::Flags src_stage, vk::Flags dst_stage,
				  vk::Flags aspect = vk::kImageAspectColorBit) {
	vk::ImageMemoryBarrier barrier{};
	barrier.sType = vk::kImageMemoryBarrierType;
	barrier.srcAccessMask = src_access;
	barrier.dstAccessMask = dst_access;
	barrier.oldLayout = old_layout;
	barrier.newLayout = new_layout;
	barrier.srcQueueFamilyIndex = kQueueFamilyIgnored;
	barrier.dstQueueFamilyIndex = kQueueFamilyIgnored;
	barrier.image = image;
	barrier.subresourceRange = {aspect, 0, 1, 0, 1};
	g_api.cmd_pipeline_barrier(command, src_stage, dst_stage, 0, 0, nullptr, 0, nullptr, 1, &barrier);
}

bool CreateSamplerAndLayout() {
	vk::SamplerCreateInfo sampler{};
	sampler.sType = vk::kSamplerCreateInfoType;
	sampler.magFilter = vk::kFilterLinear;
	sampler.minFilter = vk::kFilterLinear;
	sampler.mipmapMode = vk::kSamplerMipmapModeNearest;
	sampler.addressModeU = vk::kSamplerAddressModeClampToEdge;
	sampler.addressModeV = vk::kSamplerAddressModeClampToEdge;
	sampler.addressModeW = vk::kSamplerAddressModeClampToEdge;
	sampler.maxLod = 0.0f;
	sampler.borderColor = vk::kBorderColorFloatTransparentBlack;
	if (g_api.create_sampler(g_state.device, &sampler, nullptr, &g_state.sampler) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateSampler failed");
		return false;
	}

	vk::DescriptorSetLayoutBinding binding{};
	binding.binding = 0;
	binding.descriptorType = vk::kDescriptorTypeCombinedImageSampler;
	binding.descriptorCount = 1;
	binding.stageFlags = vk::kShaderStageFragmentBit;
	vk::DescriptorSetLayoutCreateInfo layout{};
	layout.sType = vk::kDescriptorSetLayoutCreateInfoType;
	layout.bindingCount = 1;
	layout.pBindings = &binding;
	if (g_api.create_descriptor_set_layout(g_state.device, &layout, nullptr, &g_state.descriptor_layout) !=
		vk::kSuccess) {
		rt::log_line("[gfx] vkCreateDescriptorSetLayout failed");
		return false;
	}

	vk::DescriptorPoolSize pool_size{vk::kDescriptorTypeCombinedImageSampler, 256};
	vk::DescriptorPoolCreateInfo pool{};
	pool.sType = vk::kDescriptorPoolCreateInfoType;
	pool.maxSets = 256;
	pool.poolSizeCount = 1;
	pool.pPoolSizes = &pool_size;
	if (g_api.create_descriptor_pool(g_state.device, &pool, nullptr, &g_state.descriptor_pool) !=
		vk::kSuccess) {
		rt::log_line("[gfx] vkCreateDescriptorPool failed");
		return false;
	}
	return true;
}

uint32_t ToBlendFactor(uint32_t nv2a) {
	switch (nv2a) {
		case 0x0000:
			return vk::kBlendFactorZero;
		case 0x0001:
			return vk::kBlendFactorOne;
		case 0x0300:
			return vk::kBlendFactorSrcColor;
		case 0x0301:
			return vk::kBlendFactorOneMinusSrcColor;
		case 0x0302:
			return vk::kBlendFactorSrcAlpha;
		case 0x0303:
			return vk::kBlendFactorOneMinusSrcAlpha;
		case 0x0304:
			return vk::kBlendFactorDstAlpha;
		case 0x0305:
			return vk::kBlendFactorOneMinusDstAlpha;
		case 0x0306:
			return vk::kBlendFactorDstColor;
		case 0x0307:
			return vk::kBlendFactorOneMinusDstColor;
		case 0x0308:
			return vk::kBlendFactorSrcAlphaSaturate;
		default:
			return vk::kBlendFactorOne;
	}
}

uint32_t ToBlendOp(uint32_t equation) {
	switch (equation) {
		case 0x8007:
			return vk::kBlendOpMin;
		case 0x8008:
			return vk::kBlendOpMax;
		case 0x800A:
			return vk::kBlendOpSubtract;
		case 0x800B:
			return vk::kBlendOpReverseSubtract;
		default:
			return vk::kBlendOpAdd;
	}
}

uint32_t ToColorMask(uint32_t mask) {
	uint32_t out = 0;
	if (mask & 0x000000FFu)
		out |= 1;
	if (mask & 0x0000FF00u)
		out |= 2;
	if (mask & 0x00FF0000u)
		out |= 4;
	if (mask & 0xFF000000u)
		out |= 8;
	return out;
}

uint32_t ToCompareOp(uint32_t gl) {
	switch (gl) {
		case 0x200:
			return 0;
		case 0x201:
			return 1;
		case 0x202:
			return 2;
		case 0x203:
			return 3;
		case 0x204:
			return 4;
		case 0x205:
			return 5;
		case 0x206:
			return 6;
		default:
			return 7;
	}
}

uint64_t PipelineKey(const gfx::PipelineState& state) {
	uint64_t key = 0;
	key |= state.blend ? 1ull : 0ull;
	key |= static_cast<uint64_t>(state.src_factor & 0x1F) << 1;
	key |= static_cast<uint64_t>(state.dst_factor & 0x1F) << 6;
	key |= static_cast<uint64_t>(ToBlendOp(state.equation) & 7) << 11;
	key |= state.alpha_test ? 1ull << 14 : 0ull;
	key |= static_cast<uint64_t>(state.alpha_func & 7) << 15;
	key |= state.cull ? 1ull << 18 : 0ull;
	key |= static_cast<uint64_t>(state.cull_face & 3) << 19;
	key |= static_cast<uint64_t>(state.front_face & 1) << 21;
	key |= static_cast<uint64_t>(ToColorMask(state.color_mask) & 0xF) << 22;
	key |= state.depth_test ? 1ull << 26 : 0ull;
	key |= state.depth_write ? 1ull << 27 : 0ull;
	key |= static_cast<uint64_t>(ToCompareOp(state.depth_func) & 7) << 28;
	return key;
}

bool CreatePipeline(const gfx::PipelineState& state, vk::Pipeline* out) {
	vk::ShaderModuleCreateInfo vs_info{};
	vs_info.sType = vk::kShaderModuleCreateInfoType;
	vs_info.codeSize = gfx::spv::kBlitVertSize;
	vs_info.pCode = gfx::spv::kBlitVert;
	vk::ShaderModule vert = 0;
	vk::ShaderModule frag = 0;
	if (g_api.create_shader_module(g_state.device, &vs_info, nullptr, &vert) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateShaderModule(vert) failed");
		return false;
	}
	vk::ShaderModuleCreateInfo fs_info{};
	fs_info.sType = vk::kShaderModuleCreateInfoType;
	fs_info.codeSize = gfx::spv::kBlitFragSize;
	fs_info.pCode = gfx::spv::kBlitFrag;
	if (g_api.create_shader_module(g_state.device, &fs_info, nullptr, &frag) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateShaderModule(frag) failed");
		g_api.destroy_shader_module(g_state.device, vert, nullptr);
		return false;
	}

	vk::PipelineShaderStageCreateInfo stages[2]{};
	stages[0].sType = vk::kPipelineShaderStageCreateInfoType;
	stages[0].stage = vk::kShaderStageVertexBit;
	stages[0].module = vert;
	stages[0].pName = "main";
	stages[1].sType = vk::kPipelineShaderStageCreateInfoType;
	stages[1].stage = vk::kShaderStageFragmentBit;
	stages[1].module = frag;
	stages[1].pName = "main";

	vk::VertexInputBindingDescription binding{0, sizeof(gfx::Vertex), 0};
	vk::VertexInputAttributeDescription attributes[8]{};
	attributes[0] = {0, 0, 109, 0};
	attributes[1] = {1, 0, 109, 16};
	attributes[2] = {2, 0, 109, 32};
	attributes[3] = {3, 0, 109, 48};
	attributes[4] = {4, 0, 109, 64};
	attributes[5] = {5, 0, 109, 80};
	attributes[6] = {6, 0, 109, 96};
	attributes[7] = {7, 0, 100, 112};

	vk::PipelineVertexInputStateCreateInfo vertex_input{};
	vertex_input.sType = vk::kPipelineVertexInputStateCreateInfoType;
	vertex_input.vertexBindingDescriptionCount = 1;
	vertex_input.pVertexBindingDescriptions = &binding;
	vertex_input.vertexAttributeDescriptionCount = 8;
	vertex_input.pVertexAttributeDescriptions = attributes;

	vk::PipelineInputAssemblyStateCreateInfo assembly{};
	assembly.sType = vk::kPipelineInputAssemblyStateCreateInfoType;
	assembly.topology = vk::kPrimitiveTopologyTriangleList;

	vk::PipelineViewportStateCreateInfo viewport{};
	viewport.sType = vk::kPipelineViewportStateCreateInfoType;
	viewport.viewportCount = 1;
	viewport.scissorCount = 1;

	vk::PipelineRasterizationStateCreateInfo raster{};
	raster.sType = vk::kPipelineRasterizationStateCreateInfoType;
	raster.polygonMode = vk::kPolygonModeFill;
	raster.cullMode = !state.cull
		? vk::kCullModeNone
		: ((state.cull_face & 0x0F) == 0x04 ? vk::kCullModeFront : vk::kCullModeBack);
	raster.frontFace = (state.front_face & 1) != 0 ? vk::kFrontFaceCounterClockwise : vk::kFrontFaceClockwise;
	raster.lineWidth = 1.0f;

	vk::PipelineMultisampleStateCreateInfo multisample{};
	multisample.sType = vk::kPipelineMultisampleStateCreateInfoType;
	multisample.rasterizationSamples = vk::kSampleCount1;

	vk::PipelineDepthStencilStateCreateInfo depth{};
	depth.sType = vk::kPipelineDepthStencilStateCreateInfoType;
	depth.depthTestEnable = state.depth_test ? vk::kTrue : 0;
	depth.depthWriteEnable = (state.depth_test && state.depth_write) ? vk::kTrue : 0;
	depth.depthCompareOp = ToCompareOp(state.depth_func);
	depth.minDepthBounds = 0.0f;
	depth.maxDepthBounds = 1.0f;

	vk::PipelineColorBlendAttachmentState attachment{};
	attachment.blendEnable = state.blend ? vk::kTrue : 0;
	attachment.srcColorBlendFactor = ToBlendFactor(state.src_factor);
	attachment.dstColorBlendFactor = ToBlendFactor(state.dst_factor);
	attachment.colorBlendOp = ToBlendOp(state.equation);
	attachment.srcAlphaBlendFactor = ToBlendFactor(state.src_factor);
	attachment.dstAlphaBlendFactor = ToBlendFactor(state.dst_factor);
	attachment.alphaBlendOp = ToBlendOp(state.equation);
	attachment.colorWriteMask = ToColorMask(state.color_mask);

	vk::PipelineColorBlendStateCreateInfo color_blend{};
	color_blend.sType = vk::kPipelineColorBlendStateCreateInfoType;
	color_blend.attachmentCount = 1;
	color_blend.pAttachments = &attachment;

	const uint32_t dynamic_states[2] = {vk::kDynamicViewport, vk::kDynamicScissor};
	vk::PipelineDynamicStateCreateInfo dynamic{};
	dynamic.sType = vk::kPipelineDynamicStateCreateInfoType;
	dynamic.dynamicStateCount = 2;
	dynamic.pDynamicStates = dynamic_states;

	vk::PipelineRenderingCreateInfo rendering{};
	rendering.sType = vk::kPipelineRenderingCreateInfoType;
	rendering.colorAttachmentCount = 1;
	rendering.pColorAttachmentFormats = &g_state.format;
	rendering.depthAttachmentFormat = vk::kFormatD32Sfloat;

	vk::GraphicsPipelineCreateInfo info{};
	info.sType = vk::kGraphicsPipelineCreateInfoType;
	info.pNext = &rendering;
	info.stageCount = 2;
	info.pStages = stages;
	info.pVertexInputState = &vertex_input;
	info.pInputAssemblyState = &assembly;
	info.pViewportState = &viewport;
	info.pRasterizationState = &raster;
	info.pMultisampleState = &multisample;
	info.pDepthStencilState = &depth;
	info.pColorBlendState = &color_blend;
	info.pDynamicState = &dynamic;
	info.layout = g_state.pipeline_layout;

	const vk::Result result = g_api.create_graphics_pipelines(g_state.device, 0, 1, &info, nullptr, out);
	g_api.destroy_shader_module(g_state.device, vert, nullptr);
	g_api.destroy_shader_module(g_state.device, frag, nullptr);
	if (result != vk::kSuccess) {
		rt::log_line(
			"[gfx] vkCreateGraphicsPipelines failed result=%d blend=%u src=%u dst=%u eq=%04X "
			"cull=%u/%X",
			static_cast<int>(result), state.blend ? 1u : 0u, state.src_factor, state.dst_factor,
			state.equation, state.cull ? 1u : 0u, state.cull_face);
		return false;
	}
	return true;
}

vk::Pipeline PipelineFor(const gfx::PipelineState& state) {
	const uint64_t key = PipelineKey(state);
	const auto it = g_state.pipelines.find(key);
	if (it != g_state.pipelines.end()) {
		return it->second;
	}
	vk::Pipeline pipeline = 0;
	if (!CreatePipeline(state, &pipeline)) {
		return state.blend ? g_state.pipeline_blend : g_state.pipeline_opaque;
	}
	g_state.pipelines.emplace(key, pipeline);
	if (g_state.pipelines_created < 24) {
		++g_state.pipelines_created;
		rt::log_line(
			"[gfx] pipeline #%u blend=%u src=%u dst=%u eq=%04X alpha=%u/%u cull=%u/%X "
			"mask=%X depth=%u w=%u func=%03X",
			g_state.pipelines_created, state.blend ? 1u : 0u, state.src_factor, state.dst_factor,
			state.equation, state.alpha_test ? 1u : 0u, state.alpha_func, state.cull ? 1u : 0u,
			state.cull_face, state.color_mask, state.depth_test ? 1u : 0u, state.depth_write ? 1u : 0u,
			state.depth_func);
	}
	return pipeline;
}

bool CreateDrawingResources() {
	if (!CreateSamplerAndLayout()) {
		return false;
	}
	vk::PhysicalDeviceProperties props{};
	g_api.get_physical_device_properties(g_state.physical, &props);
	if (props.limits.maxPushConstantsSize < sizeof(PushConstants)) {
		rt::log_line("[gfx] maxPushConstantsSize %u < %u (pixel-shader combiner state)",
					 props.limits.maxPushConstantsSize, static_cast<uint32_t>(sizeof(PushConstants)));
		return false;
	}
	vk::PushConstantRange push_range{};
	push_range.stageFlags = vk::kShaderStageFragmentBit;
	push_range.offset = 0;
	push_range.size = sizeof(PushConstants);
	vk::DescriptorSetLayout set_layouts[4] = {g_state.descriptor_layout, g_state.descriptor_layout,
											  g_state.descriptor_layout, g_state.descriptor_layout};
	vk::PipelineLayoutCreateInfo layout{};
	layout.sType = vk::kPipelineLayoutCreateInfoType;
	layout.setLayoutCount = 4;
	layout.pSetLayouts = set_layouts;
	layout.pushConstantRangeCount = 1;
	layout.pPushConstantRanges = &push_range;
	if (g_api.create_pipeline_layout(g_state.device, &layout, nullptr, &g_state.pipeline_layout) !=
		vk::kSuccess) {
		rt::log_line("[gfx] vkCreatePipelineLayout failed");
		return false;
	}
	gfx::PipelineState opaque{};
	gfx::PipelineState blend{};
	blend.blend = true;
	blend.src_factor = 4;
	blend.dst_factor = 5;
	if (!CreatePipeline(opaque, &g_state.pipeline_opaque) ||
		!CreatePipeline(blend, &g_state.pipeline_blend)) {
		return false;
	}
	return true;
}

bool CreateTextureImage(Texture* texture, uint32_t width, uint32_t height, const uint8_t* rgba, size_t size) {
	vk::ImageCreateInfo info{};
	info.sType = vk::kImageCreateInfoType;
	info.imageType = vk::kImageType2D;
	info.format = vk::kFormatR8G8B8A8Unorm;
	info.extent = {width, height, 1};
	info.mipLevels = 1;
	info.arrayLayers = 1;
	info.samples = vk::kSampleCount1;
	info.tiling = vk::kImageTilingOptimal;
	info.usage = vk::kImageUsageSampledBit | vk::kImageUsageTransferDstBit;
	info.sharingMode = vk::kSharingModeExclusive;
	info.initialLayout = vk::kImageLayoutUndefined;
	if (g_api.create_image(g_state.device, &info, nullptr, &texture->image) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateImage %ux%u failed", width, height);
		return false;
	}
	vk::MemoryRequirements req{};
	g_api.get_image_memory_requirements(g_state.device, texture->image, &req);
	const uint32_t type = FindMemoryType(req.memoryTypeBits, vk::kMemoryPropertyDeviceLocalBit);
	vk::MemoryAllocateInfo alloc{};
	alloc.sType = vk::kMemoryAllocateInfoType;
	alloc.allocationSize = req.size;
	alloc.memoryTypeIndex = type;
	if (g_api.allocate_memory(g_state.device, &alloc, nullptr, &texture->memory) != vk::kSuccess ||
		g_api.bind_image_memory(g_state.device, texture->image, texture->memory, 0) != vk::kSuccess) {
		rt::log_line("[gfx] texture image memory allocation failed");
		return false;
	}
	vk::ImageViewCreateInfo view{};
	view.sType = vk::kImageViewCreateInfoType;
	view.image = texture->image;
	view.viewType = vk::kImageViewType2D;
	view.format = vk::kFormatR8G8B8A8Unorm;
	view.components = {0, 0, 0, 0};
	view.subresourceRange = {vk::kImageAspectColorBit, 0, 1, 0, 1};
	if (g_api.create_image_view(g_state.device, &view, nullptr, &texture->view) != vk::kSuccess) {
		rt::log_line("[gfx] texture image view failed");
		return false;
	}

	vk::Buffer staging_buffer = 0;
	vk::DeviceMemory staging_memory = 0;
	void* staging_mapped = nullptr;
	if (!CreateBufferObject(size, vk::kBufferUsageTransferSrcBit,
							vk::kMemoryPropertyHostVisibleBit | vk::kMemoryPropertyHostCoherentBit,
							&staging_buffer, &staging_memory, &staging_mapped)) {
		return false;
	}
	std::memcpy(staging_mapped, rgba, size);
	g_api.unmap_memory(g_state.device, staging_memory);

	vk::CommandBuffer command = BeginImmediate();
	if (command == nullptr) {
		return false;
	}
	ImageBarrier(command, texture->image, vk::kImageLayoutUndefined, vk::kImageLayoutTransferDstOptimal, 0,
				 vk::kAccessTransferWriteBit, vk::kPipelineStageTopOfPipeBit, vk::kPipelineStageTransferBit);
	vk::BufferImageCopy region{};
	region.bufferOffset = 0;
	region.imageSubresource = {vk::kImageAspectColorBit, 0, 0, 1};
	region.imageExtent = {width, height, 1};
	g_api.cmd_copy_buffer_to_image(command, staging_buffer, texture->image,
								   vk::kImageLayoutTransferDstOptimal, 1, &region);
	ImageBarrier(command, texture->image, vk::kImageLayoutTransferDstOptimal,
				 vk::kImageLayoutShaderReadOnlyOptimal, vk::kAccessTransferWriteBit, vk::kAccessShaderReadBit,
				 vk::kPipelineStageTransferBit, vk::kPipelineStageFragmentShaderBit);
	EndImmediate(command);
	g_api.destroy_buffer(g_state.device, staging_buffer, nullptr);
	g_api.free_memory(g_state.device, staging_memory, nullptr);
	return true;
}

bool UploadTexturePixels(Texture* texture, uint32_t width, uint32_t height, const uint8_t* rgba,
						 size_t size) {
	vk::Buffer staging_buffer = 0;
	vk::DeviceMemory staging_memory = 0;
	void* staging_mapped = nullptr;
	if (!CreateBufferObject(size, vk::kBufferUsageTransferSrcBit,
							vk::kMemoryPropertyHostVisibleBit | vk::kMemoryPropertyHostCoherentBit,
							&staging_buffer, &staging_memory, &staging_mapped)) {
		return false;
	}
	std::memcpy(staging_mapped, rgba, size);
	g_api.unmap_memory(g_state.device, staging_memory);
	vk::CommandBuffer command = BeginImmediate();
	if (command == nullptr) {
		return false;
	}
	ImageBarrier(command, texture->image, vk::kImageLayoutShaderReadOnlyOptimal,
				 vk::kImageLayoutTransferDstOptimal, vk::kAccessShaderReadBit, vk::kAccessTransferWriteBit,
				 vk::kPipelineStageFragmentShaderBit, vk::kPipelineStageTransferBit);
	vk::BufferImageCopy region{};
	region.bufferOffset = 0;
	region.imageSubresource = {vk::kImageAspectColorBit, 0, 0, 1};
	region.imageExtent = {width, height, 1};
	g_api.cmd_copy_buffer_to_image(command, staging_buffer, texture->image,
								   vk::kImageLayoutTransferDstOptimal, 1, &region);
	ImageBarrier(command, texture->image, vk::kImageLayoutTransferDstOptimal,
				 vk::kImageLayoutShaderReadOnlyOptimal, vk::kAccessTransferWriteBit, vk::kAccessShaderReadBit,
				 vk::kPipelineStageTransferBit, vk::kPipelineStageFragmentShaderBit);
	EndImmediate(command);

	g_api.destroy_buffer(g_state.device, staging_buffer, nullptr);
	g_api.free_memory(g_state.device, staging_memory, nullptr);
	return true;
}

void DestroyTexture(Texture* texture) {
	if (texture->owns_image) {
		if (texture->view != 0) {
			g_api.destroy_image_view(g_state.device, texture->view, nullptr);
		}
		if (texture->image != 0) {
			g_api.destroy_image(g_state.device, texture->image, nullptr);
		}
		if (texture->memory != 0) {
			g_api.free_memory(g_state.device, texture->memory, nullptr);
		}
	}
	*texture = Texture{};
}

bool CreateTextureDescriptor(Texture* texture) {
	vk::DescriptorSetAllocateInfo alloc{};
	alloc.sType = vk::kDescriptorSetAllocateInfoType;
	alloc.descriptorPool = g_state.descriptor_pool;
	alloc.descriptorSetCount = 1;
	alloc.pSetLayouts = &g_state.descriptor_layout;
	if (g_api.allocate_descriptor_sets(g_state.device, &alloc, &texture->set) != vk::kSuccess) {
		rt::log_line("[gfx] vkAllocateDescriptorSets failed");
		return false;
	}
	vk::DescriptorImageInfo image{};
	image.sampler = g_state.sampler;
	image.imageView = texture->view;
	image.imageLayout = vk::kImageLayoutShaderReadOnlyOptimal;
	vk::WriteDescriptorSet write{};
	write.sType = vk::kWriteDescriptorSetType;
	write.dstSet = texture->set;
	write.dstBinding = 0;
	write.descriptorCount = 1;
	write.descriptorType = vk::kDescriptorTypeCombinedImageSampler;
	write.pImageInfo = &image;
	g_api.update_descriptor_sets(g_state.device, 1, &write, 0, nullptr);
	return true;
}

void DestroyTarget(OffscreenTarget* target) {
	if (target->view != 0) {
		g_api.destroy_image_view(g_state.device, target->view, nullptr);
	}
	if (target->image != 0) {
		g_api.destroy_image(g_state.device, target->image, nullptr);
	}
	if (target->memory != 0) {
		g_api.free_memory(g_state.device, target->memory, nullptr);
	}
	*target = OffscreenTarget{};
}

bool CreateTargetDescriptor(OffscreenTarget* target) {
	vk::DescriptorSetAllocateInfo alloc{};
	alloc.sType = vk::kDescriptorSetAllocateInfoType;
	alloc.descriptorPool = g_state.descriptor_pool;
	alloc.descriptorSetCount = 1;
	alloc.pSetLayouts = &g_state.descriptor_layout;
	if (g_api.allocate_descriptor_sets(g_state.device, &alloc, &target->set) != vk::kSuccess) {
		rt::log_line("[gfx] target descriptor allocation failed");
		return false;
	}
	vk::DescriptorImageInfo image{};
	image.sampler = g_state.sampler;
	image.imageView = target->view;
	image.imageLayout = vk::kImageLayoutShaderReadOnlyOptimal;
	vk::WriteDescriptorSet write{};
	write.sType = vk::kWriteDescriptorSetType;
	write.dstSet = target->set;
	write.dstBinding = 0;
	write.descriptorCount = 1;
	write.descriptorType = vk::kDescriptorTypeCombinedImageSampler;
	write.pImageInfo = &image;
	g_api.update_descriptor_sets(g_state.device, 1, &write, 0, nullptr);
	return true;
}

bool CreateTargetImage(OffscreenTarget* target, uint32_t width, uint32_t height) {
	vk::ImageCreateInfo info{};
	info.sType = vk::kImageCreateInfoType;
	info.imageType = vk::kImageType2D;
	info.format = vk::kFormatR8G8B8A8Unorm;
	info.extent = {width, height, 1};
	info.mipLevels = 1;
	info.arrayLayers = 1;
	info.samples = vk::kSampleCount1;
	info.tiling = vk::kImageTilingOptimal;
	info.usage = vk::kImageUsageColorAttachmentBit | vk::kImageUsageSampledBit;
	info.sharingMode = vk::kSharingModeExclusive;
	if (g_api.create_image(g_state.device, &info, nullptr, &target->image) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateImage(target %ux%u) failed", width, height);
		return false;
	}
	vk::MemoryRequirements requirements{};
	g_api.get_image_memory_requirements(g_state.device, target->image, &requirements);
	const uint32_t type = FindMemoryType(requirements.memoryTypeBits, vk::kMemoryPropertyDeviceLocalBit);
	if (type == 0xFFFFFFFFu) {
		rt::log_line("[gfx] no device-local memory for target %ux%u", width, height);
		return false;
	}
	vk::MemoryAllocateInfo alloc{};
	alloc.sType = vk::kMemoryAllocateInfoType;
	alloc.allocationSize = requirements.size;
	alloc.memoryTypeIndex = type;
	if (g_api.allocate_memory(g_state.device, &alloc, nullptr, &target->memory) != vk::kSuccess) {
		rt::log_line("[gfx] vkAllocateMemory(target) failed");
		return false;
	}
	if (g_api.bind_image_memory(g_state.device, target->image, target->memory, 0) != vk::kSuccess) {
		rt::log_line("[gfx] vkBindImageMemory(target) failed");
		return false;
	}
	vk::ImageViewCreateInfo view{};
	view.sType = vk::kImageViewCreateInfoType;
	view.image = target->image;
	view.viewType = vk::kImageViewType2D;
	view.format = vk::kFormatR8G8B8A8Unorm;
	view.components = {0, 0, 0, 0};
	view.subresourceRange = {vk::kImageAspectColorBit, 0, 1, 0, 1};
	if (g_api.create_image_view(g_state.device, &view, nullptr, &target->view) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateImageView(target) failed");
		return false;
	}
	target->width = width;
	target->height = height;
	return CreateTargetDescriptor(target);
}

bool RecreateFrontTarget() {
	if (g_state.front_key == 0 || g_state.device == nullptr) {
		return true;
	}
	const auto existing = g_state.targets.find(g_state.front_key);
	if (existing != g_state.targets.end()) {
		for (auto t = g_state.textures.begin(); t != g_state.textures.end();) {
			if (!t->second.owns_image && t->second.image == existing->second.image) {
				t = g_state.textures.erase(t);
			} else {
				++t;
			}
		}
		DestroyTarget(&existing->second);
		g_state.targets.erase(existing);
	}
	OffscreenTarget target{};
	vk::ImageCreateInfo info{};
	info.sType = vk::kImageCreateInfoType;
	info.imageType = vk::kImageType2D;
	info.format = g_state.format;
	info.extent = {g_state.extent.width, g_state.extent.height, 1};
	info.mipLevels = 1;
	info.arrayLayers = 1;
	info.samples = vk::kSampleCount1;
	info.tiling = vk::kImageTilingOptimal;
	info.usage = vk::kImageUsageTransferDstBit | vk::kImageUsageSampledBit;
	info.sharingMode = vk::kSharingModeExclusive;
	if (g_api.create_image(g_state.device, &info, nullptr, &target.image) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateImage(front) failed");
		return false;
	}
	vk::MemoryRequirements requirements{};
	g_api.get_image_memory_requirements(g_state.device, target.image, &requirements);
	const uint32_t type = FindMemoryType(requirements.memoryTypeBits, vk::kMemoryPropertyDeviceLocalBit);
	if (type == 0xFFFFFFFFu) {
		rt::log_line("[gfx] no device-local memory for front buffer");
		return false;
	}
	vk::MemoryAllocateInfo alloc{};
	alloc.sType = vk::kMemoryAllocateInfoType;
	alloc.allocationSize = requirements.size;
	alloc.memoryTypeIndex = type;
	if (g_api.allocate_memory(g_state.device, &alloc, nullptr, &target.memory) != vk::kSuccess ||
		g_api.bind_image_memory(g_state.device, target.image, target.memory, 0) != vk::kSuccess) {
		rt::log_line("[gfx] front buffer allocation failed");
		return false;
	}
	vk::ImageViewCreateInfo view{};
	view.sType = vk::kImageViewCreateInfoType;
	view.image = target.image;
	view.viewType = vk::kImageViewType2D;
	view.format = g_state.format;
	view.components = {0, 0, 0, 0};
	view.subresourceRange = {vk::kImageAspectColorBit, 0, 1, 0, 1};
	if (g_api.create_image_view(g_state.device, &view, nullptr, &target.view) != vk::kSuccess ||
		!CreateTargetDescriptor(&target)) {
		rt::log_line("[gfx] front buffer view failed");
		return false;
	}
	target.width = g_state.extent.width;
	target.height = g_state.extent.height;
	target.ever_used = true;
	target.front = true;
	g_state.front_copied = false;
	rt::log_line("[gfx] front buffer %08X %ux%u ready", g_state.front_key, target.width, target.height);
	g_state.targets[g_state.front_key] = target;
	return true;
}

bool CreateWhiteTexture() {
	const uint8_t white[4] = {255, 255, 255, 255};
	Texture texture{};
	texture.width = 1;
	texture.height = 1;
	if (!CreateTextureImage(&texture, 1, 1, white, sizeof(white)) || !CreateTextureDescriptor(&texture)) {
		return false;
	}
	g_state.white_set = texture.set;
	return true;
}

void RecordDrawsRange(vk::CommandBuffer command, size_t begin, size_t end, const vk::Extent2D& extent) {
	if (begin >= end) {
		return;
	}
	vk::Viewport viewport{0.0f, 0.0f, static_cast<float>(extent.width), static_cast<float>(extent.height),
						  0.0f, 1.0f};
	g_api.cmd_set_viewport(command, 0, 1, &viewport);
	vk::Rect2D scissor{{0, 0}, extent};
	g_api.cmd_set_scissor(command, 0, 1, &scissor);

	vk::Pipeline current = 0;
	for (size_t index = begin; index < end; ++index) {
		const QueuedDraw& draw = g_state.pending_draws[index];
		const vk::Pipeline pipeline = PipelineFor(draw.state);
		if (pipeline != current) {
			g_api.cmd_bind_pipeline(command, vk::kPipelineBindPointGraphics, pipeline);
			current = pipeline;
		}
		static const bool debug_uv = std::getenv("BF2MC_DEBUG_UV") != nullptr;
		PushConstants push{};
		push.alpha_ref = draw.state.alpha_ref;
		push.alpha_func = draw.state.alpha_func;
		push.alpha_test = draw.state.alpha_test ? 1u : 0u;
		push.debug_uv = debug_uv ? 1u : 0u;
		push.combiner = draw.combiner;
		g_api.cmd_push_constants(command, g_state.pipeline_layout, vk::kShaderStageFragmentBit, 0,
								 sizeof(push), &push);
		vk::DescriptorSet sets[4];
		for (uint32_t stage = 0; stage < 4; ++stage) {
			sets[stage] = g_state.white_set;
			if (draw.textures[stage] != 0) {
				const auto it = g_state.textures.find(draw.textures[stage]);
				if (it != g_state.textures.end()) {
					sets[stage] = it->second.set;
				}
			}
		}
		g_api.cmd_bind_descriptor_sets(command, vk::kPipelineBindPointGraphics, g_state.pipeline_layout, 0, 4,
									   sets, 0, nullptr);
		g_api.cmd_draw(command, draw.vertex_count, 1, draw.first_vertex, 0);
		++g_state.draws;
	}
}

float ReadTimestampPeriod() {
	vk::PhysicalDeviceProperties props{};
	g_api.get_physical_device_properties(g_state.physical, &props);
	const float period = props.limits.timestampPeriod;
	return (period > 0.0f && period < 1.0e9f) ? period : 1.0f;
}

bool CreateGpuTimer() {
	if (g_api.create_query_pool == nullptr) {
		return false;
	}
	vk::QueryPoolCreateInfo info{};
	info.sType = vk::kQueryPoolCreateInfoType;
	info.queryType = vk::kQueryTypeTimestamp;
	info.queryCount = 2;
	if (g_api.create_query_pool(g_state.device, &info, nullptr, &g_state.query_pool) != vk::kSuccess) {
		rt::log_line("[gfx] vkCreateQueryPool failed; GPU timings disabled");
		g_state.query_pool = 0;
		return false;
	}
	g_state.timestamp_period = ReadTimestampPeriod();
	rt::log_line("[gfx] gpu timestamps: timestampPeriod=%g ns", g_state.timestamp_period);
	return true;
}

void LogFrameStats(double work_ms) {
	g_state.stats_frames += 1;

	if (g_state.stats_frames < 120) {
		return;
	}
	const double avg_work = g_state.work_ms_accum / g_state.stats_frames;
	const double avg_interval = g_state.interval_ms_accum / g_state.stats_frames;
	const double avg_gpu = g_state.gpu_frames != 0 ? g_state.gpu_ms_accum / g_state.gpu_frames : 0.0;
	rt::log_line(
		"[gfx] frame %llu %.1f fps (%.2f Hz) avg_interval=%.2f ms work=%.2f ms "
		"gpu=%.2f ms extent=%ux%u draws=%llu clears=%llu clear=%08X pace wait=%u late=%u "
		"gap=%.2fms",
		static_cast<unsigned long long>(g_state.frames), avg_interval > 0.0 ? 1000.0 / avg_interval : 0.0,
		avg_interval > 0.0 ? 1000.0 / avg_interval : 0.0, avg_interval, avg_work, avg_gpu,
		g_state.extent.width, g_state.extent.height, static_cast<unsigned long long>(g_state.draws),
		static_cast<unsigned long long>(g_state.clears), g_state.clear_argb, g_state.pace_waits,
		g_state.pace_late, g_state.pace_wakes != 0 ? g_state.pace_wake_ms / g_state.pace_wakes : 0.0);
	g_state.pace_waits = 0;
	g_state.pace_late = 0;
	g_state.pace_wakes = 0;
	g_state.pace_wake_ms = 0.0;
	g_state.gpu_frames = 0;
	g_state.gpu_ms_accum = 0.0;
	g_state.stats_frames = 0;
	g_state.interval_ms_accum = 0.0;
	g_state.work_ms_accum = 0.0;
}

}

bool init(uint32_t width, uint32_t height, bool vsync) {
	if (g_state.ready) {
		return true;
	}
	if (g_state.failed) {
		return false;
	}
	if (width == 0 || height == 0) {
		width = 640;
		height = 480;
	}
	g_state.vsync = vsync;
	QueryPerformanceFrequency(&g_state.qpc_freq);

	g_api.module = LoadLibraryW(L"vulkan-1.dll");
	if (g_api.module == nullptr) {
		rt::log_line("[gfx] vulkan-1.dll not loadable err=%lu", GetLastError());
		g_state.failed = true;
		return false;
	}
	g_api.get_instance_proc =
		reinterpret_cast<vk::PfnGetInstanceProcAddr>(GetProcAddress(g_api.module, "vkGetInstanceProcAddr"));
	if (g_api.get_instance_proc == nullptr) {
		rt::log_line("[gfx] vulkan-1.dll has no vkGetInstanceProcAddr");
		g_state.failed = true;
		return false;
	}
	g_api.create_instance =
		reinterpret_cast<vk::PfnCreateInstance>(g_api.get_instance_proc(nullptr, "vkCreateInstance"));
	if (g_api.create_instance == nullptr) {
		rt::log_line("[gfx] vkCreateInstance unavailable");
		g_state.failed = true;
		return false;
	}

	if (!CreateWindowForSize(width, height)) {
		g_state.failed = true;
		return false;
	}
	if (!CreateInstance()) {
		rt::log_line("[gfx] instance bring-up failed");
		g_state.failed = true;
		return false;
	}
	if (!CreateSurface() || !PickPhysicalDevice() || !CreateDevice()) {
		rt::log_line("[gfx] device bring-up failed");
		g_state.failed = true;
		return false;
	}
	if (!CreateSwapchain() || !CreateSyncObjects()) {
		rt::log_line("[gfx] swapchain bring-up failed");
		g_state.failed = true;
		return false;
	}
	if (!CreateDrawingResources() || !CreateWhiteTexture()) {
		rt::log_line("[gfx] drawing pipeline bring-up failed");
		g_state.failed = true;
		return false;
	}
	CreateGpuTimer();
	if (g_renderdoc_requested) {
		LoadRenderDoc();
	}

	g_state.ready = true;
	rt::log_line("[gfx] ready: window \"%s\" %ux%u adapter \"%s\" vsync=%u", kWindowTitle, width, height,
				 g_state.adapter, vsync ? 1u : 0u);
	return true;
}

bool ready() {
	return g_state.ready;
}

void clear(uint32_t argb) {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	g_state.clear_argb = argb;
	g_state.has_clear = true;
	++g_state.clears;
}

void clear_depth(float z) {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	g_state.depth_clear_value = z;
	g_state.has_depth_clear = true;
}

bool ensure_target(uint32_t target_key, uint32_t width, uint32_t height) {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	if (!g_state.ready || g_state.device == nullptr || target_key == 0 || width == 0 || height == 0) {
		return false;
	}
	auto it = g_state.targets.find(target_key);
	if (it != g_state.targets.end()) {
		if (it->second.front) {
			return false;
		}
		if (it->second.width == width && it->second.height == height) {
			return true;
		}

		for (auto t = g_state.textures.begin(); t != g_state.textures.end();) {
			if (!t->second.owns_image && t->second.image == it->second.image) {
				t = g_state.textures.erase(t);
			} else {
				++t;
			}
		}
		DestroyTarget(&it->second);
	}
	OffscreenTarget target{};
	if (!CreateTargetImage(&target, width, height)) {
		DestroyTarget(&target);
		return false;
	}
	const auto pending = g_state.pending_target_clears.find(target_key);
	if (pending != g_state.pending_target_clears.end()) {
		target.has_clear = true;
		target.clear_argb = pending->second;
	}
	if (g_state.targets.size() < 24) {
		rt::log_line("[gfx] target %08X %ux%u created", target_key, width, height);
	}
	g_state.targets[target_key] = target;
	return true;
}

void clear_target(uint32_t target_key, uint32_t argb) {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	g_state.pending_target_clears[target_key] = argb;
	const auto it = g_state.targets.find(target_key);
	if (it != g_state.targets.end()) {
		it->second.has_clear = true;
		it->second.clear_argb = argb;
	}
}

bool set_front_buffer(uint32_t target_key) {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	if (!g_state.ready || target_key == 0 || g_state.swapchain == 0) {
		return false;
	}
	if (g_state.front_key == target_key) {
		return true;
	}
	g_state.front_key = target_key;
	return RecreateFrontTarget();
}

bool target_size(uint32_t target_key, uint32_t* width, uint32_t* height) {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	const auto it = g_state.targets.find(target_key);
	if (it == g_state.targets.end()) {
		return false;
	}
	if (width != nullptr) {
		*width = it->second.width;
	}
	if (height != nullptr) {
		*height = it->second.height;
	}
	return true;
}

bool alias_texture(uint32_t texture_key, uint32_t target_key) {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	if (!g_state.ready || texture_key == 0 || target_key == 0) {
		return false;
	}
	const auto target = g_state.targets.find(target_key);
	if (target == g_state.targets.end() || !target->second.ever_used) {
		return false;
	}
	auto it = g_state.textures.find(texture_key);
	if (it != g_state.textures.end() && it->second.view == target->second.view) {
		return true;
	}
	if (it != g_state.textures.end()) {
		DestroyTexture(&it->second);
	}
	Texture texture{};
	texture.image = target->second.image;
	texture.view = target->second.view;
	texture.width = target->second.width;
	texture.height = target->second.height;
	texture.owns_image = false;
	if (!CreateTextureDescriptor(&texture)) {
		return false;
	}
	g_state.textures[texture_key] = texture;
	if (g_state.logged_aliases < 8) {
		++g_state.logged_aliases;
		rt::log_line("[gfx] texture %08X aliased to target %08X %ux%u (#%u)", texture_key, target_key,
					 texture.width, texture.height, g_state.logged_aliases);
	}
	return true;
}

void begin_scene() {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	++g_state.scene_begins;
}

void end_scene() {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	++g_state.scene_ends;
}

bool has_texture(uint32_t key) {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	return g_state.textures.find(key) != g_state.textures.end();
}

bool texture(uint32_t key, uint32_t width, uint32_t height, const uint8_t* rgba, size_t size, bool replace) {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	if (!g_state.ready || g_state.device == nullptr) {
		return false;
	}
	if (width == 0 || height == 0 || rgba == nullptr || size < static_cast<size_t>(width) * height * 4) {
		return false;
	}
	const auto it = g_state.textures.find(key);
	if (it != g_state.textures.end()) {
		if (!replace) {
			return true;
		}
		Texture& existing = it->second;
		if (!existing.owns_image) {
			DestroyTexture(&existing);
			Texture created{};
			created.width = width;
			created.height = height;
			if (!CreateTextureImage(&created, width, height, rgba, static_cast<size_t>(width) * height * 4) ||
				!CreateTextureDescriptor(&created)) {
				rt::log_line("[gfx] texture %08X %ux%u upload failed", key, width, height);
				return false;
			}
			g_state.textures[key] = created;
			return true;
		}
		if (existing.width == width && existing.height == height) {
			return UploadTexturePixels(&existing, width, height, rgba,
									   static_cast<size_t>(width) * height * 4);
		}
		DestroyTexture(&existing);
		existing.width = width;
		existing.height = height;
		if (!CreateTextureImage(&existing, width, height, rgba, static_cast<size_t>(width) * height * 4) ||
			!CreateTextureDescriptor(&existing)) {
			rt::log_line("[gfx] texture %08X %ux%u re-upload failed", key, width, height);
			return false;
		}
		return true;
	}
	Texture created{};
	created.width = width;
	created.height = height;
	if (!CreateTextureImage(&created, width, height, rgba, static_cast<size_t>(width) * height * 4) ||
		!CreateTextureDescriptor(&created)) {
		rt::log_line("[gfx] texture %08X %ux%u upload failed", key, width, height);
		return false;
	}
	g_state.textures.emplace(key, created);
	if (g_state.logged_textures < 32) {
		++g_state.logged_textures;
		rt::log_line("[gfx] texture %08X %ux%u uploaded (#%u)", key, width, height, g_state.logged_textures);
	}
	return true;
}

void draw(const uint32_t texture_keys[4], const Vertex* vertices, uint32_t count, const PipelineState& state,
		  const CombinerState& combiner, uint32_t target_key, uint32_t target_width, uint32_t target_height) {
	if (vertices == nullptr || count < 3) {
		return;
	}
	std::lock_guard<std::mutex> lock(g_state.mutex);
	if (!g_state.ready) {
		return;
	}
	const float width =
		(target_key != 0 && target_width != 0) ? static_cast<float>(target_width) : kGuestWidth;
	const float height =
		(target_key != 0 && target_height != 0) ? static_cast<float>(target_height) : kGuestHeight;
	const uint32_t first = static_cast<uint32_t>(g_state.pending_vertices.size());
	g_state.pending_vertices.reserve(first + count);
	for (uint32_t i = 0; i < count; ++i) {
		Vertex v = vertices[i];
		const float inv_w = (v.w != 0.0f && v.w != 1.0f) ? 1.0f / v.w : 1.0f;
		v.x = v.x * inv_w * (2.0f / width) - 1.0f;
		v.y = v.y * inv_w * (2.0f / height) - 1.0f;
		v.z = v.z * inv_w;
		v.z = v.z < 0.0f ? 0.0f : (v.z > 1.0f ? 1.0f : v.z);
		v.w = 1.0f;
		g_state.pending_vertices.push_back(v);
	}
	QueuedDraw queued{};
	for (uint32_t stage = 0; stage < 4; ++stage) {
		queued.textures[stage] = texture_keys != nullptr ? texture_keys[stage] : 0;
	}
	queued.first_vertex = first;
	queued.vertex_count = count;
	queued.target = target_key;
	queued.target_width = target_width;
	queued.target_height = target_height;
	queued.state = state;
	queued.combiner = combiner;
	g_state.pending_draws.push_back(queued);
}

void WriteBmp(const char* path, uint32_t width, uint32_t height, const void* pixels) {
	FILE* file = std::fopen(path, "wb");
	if (file == nullptr) {
		return;
	}
	const uint32_t image_size = width * height * 4;
	uint8_t header[54]{};
	header[0] = 'B';
	header[1] = 'M';
	const uint32_t file_size = 54 + image_size;
	std::memcpy(header + 2, &file_size, 4);
	const uint32_t offset = 54;
	std::memcpy(header + 10, &offset, 4);
	const uint32_t dib = 40;
	std::memcpy(header + 14, &dib, 4);
	std::memcpy(header + 18, &width, 4);
	std::memcpy(header + 22, &height, 4);
	const uint16_t planes = 1;
	std::memcpy(header + 26, &planes, 2);
	const uint16_t bpp = 32;
	std::memcpy(header + 28, &bpp, 2);
	std::memcpy(header + 34, &image_size, 4);
	std::fwrite(header, 1, sizeof(header), file);
	const uint8_t* src = static_cast<const uint8_t*>(pixels);
	for (uint32_t y = 0; y < height; ++y) {
		std::fwrite(src + static_cast<size_t>(height - 1 - y) * width * 4, 1, width * 4, file);
	}
	std::fclose(file);
	rt::log_line("[gfx] image %ux%u dumped to %s", width, height, path);
}

void WriteFrameBmp(const char* dir, uint64_t frame, const vk::Extent2D& extent, const void* pixels) {
	char path[MAX_PATH];
	std::snprintf(path, sizeof(path), "%s\\frame_%llu.bmp", dir, static_cast<unsigned long long>(frame));
	WriteBmp(path, extent.width, extent.height, pixels);
}

void present() {
	std::lock_guard<std::mutex> lock(g_state.mutex);
	if (!g_state.ready) {
		return;
	}
	const double start_ms = NowMs();

	if (g_state.close_requested.load()) {
		return;
	}
	if (g_state.device == nullptr || g_state.swapchain == 0) {
		return;
	}
	g_api.queue_wait_idle(g_state.queue);
	if (g_state.query_pool != 0) {
		uint64_t stamps[2] = {0, 0};
		if (g_api.get_query_pool_results(g_state.device, g_state.query_pool, 0, 2, sizeof(stamps), stamps,
										 sizeof(uint64_t), 0) == vk::kSuccess &&
			stamps[1] > stamps[0]) {
			g_state.gpu_ms_accum +=
				static_cast<double>(stamps[1] - stamps[0]) * g_state.timestamp_period / 1.0e6;
			++g_state.gpu_frames;
		}
	}
	if (WantsResize()) {
		if (!RecreateSwapchain()) {
			rt::log_line("[gfx] swapchain recreation failed; rendering stopped");
			g_state.ready = false;
			return;
		}
	}

	uint32_t image_index = 0;
	vk::Result result = g_api.acquire_next_image(g_state.device, g_state.swapchain, ~0ull,
												 g_state.image_available, 0, &image_index);
	if (result == vk::kErrorOutOfDateKhr || result == vk::kSuboptimalKhr) {
		if (!RecreateSwapchain()) {
			g_state.ready = false;
		}
		return;
	}
	if (result != vk::kSuccess || image_index >= g_state.commands.size()) {
		rt::log_line("[gfx] vkAcquireNextImageKHR failed result=%d", static_cast<int>(result));
		return;
	}

	const uint32_t color = g_state.has_clear ? g_state.clear_argb : 0;
	if (!g_state.has_clear && !g_state.logged_no_clear) {
		rt::log_line("[gfx] present before any Clear; using black");
		g_state.logged_no_clear = true;
	}

	const vk::CommandBuffer command = g_state.commands[image_index];
	if (g_renderdoc.available && g_capture_frame != 0 && g_state.frames + 1 == g_capture_frame) {
		if (g_renderdoc.set_active_window != nullptr) {
			g_renderdoc.set_active_window(WindowHandle(), nullptr);
		}
		g_renderdoc.start_capture(WindowHandle(), nullptr);
		g_state.capture_active = true;
		rt::log_line("[gfx] RenderDoc capture started at frame %llu",
					 static_cast<unsigned long long>(g_state.frames + 1));
	}
	vk::CommandBufferBeginInfo begin{};
	begin.sType = vk::kCommandBufferBeginInfoType;
	begin.flags = vk::kCommandBufferUsageOneTimeSubmitBit;
	g_api.begin_command_buffer(command, &begin);
	if (g_state.query_pool != 0) {
		g_api.cmd_reset_query_pool(command, g_state.query_pool, 0, 2);
		g_api.cmd_write_timestamp(command, vk::kPipelineStageTopOfPipeBit, g_state.query_pool, 0);
	}

	bool vertex_buffer_ready = false;
	if (!g_state.pending_draws.empty() && EnsureVertexBuffer(g_state.pending_vertices.size())) {
		std::memcpy(g_state.vertex_mapped, g_state.pending_vertices.data(),
					g_state.pending_vertices.size() * sizeof(gfx::Vertex));
		vertex_buffer_ready = true;
		const vk::DeviceSize offset = 0;
		g_api.cmd_bind_vertex_buffers(command, 0, 1, &g_state.vertex_buffer, &offset);
	}

	bool swapchain_started = false;
	bool swapchain_cleared = false;
	size_t group_begin = 0;
	while (group_begin < g_state.pending_draws.size()) {
		const QueuedDraw& first_draw = g_state.pending_draws[group_begin];
		size_t group_end = group_begin + 1;
		while (group_end < g_state.pending_draws.size() &&
			   g_state.pending_draws[group_end].target == first_draw.target &&
			   g_state.pending_draws[group_end].target_width == first_draw.target_width &&
			   g_state.pending_draws[group_end].target_height == first_draw.target_height) {
			++group_end;
		}

		vk::ImageView color_view = 0;
		vk::Extent2D group_extent = g_state.extent;
		uint32_t load_op = vk::kAttachmentLoadOpClear;
		vk::ClearValue clear_value{};
		OffscreenTarget* offscreen = nullptr;

		if (first_draw.target == 0) {
			if (!swapchain_started) {
				ImageBarrier(command, g_state.images[image_index], vk::kImageLayoutUndefined,
							 vk::kImageLayoutColorAttachmentOptimal, 0, vk::kAccessColorAttachmentWriteBit,
							 vk::kPipelineStageTopOfPipeBit, vk::kPipelineStageColorAttachmentOutputBit);
				swapchain_started = true;
			}
			color_view = g_state.image_views[image_index];
			load_op = swapchain_cleared ? 0 : vk::kAttachmentLoadOpClear;
			clear_value.color = ToClearColor(color);
			swapchain_cleared = true;
		} else {
			const auto it = g_state.targets.find(first_draw.target);
			if (it == g_state.targets.end() ||
				(first_draw.target_width != 0 &&
				 (it->second.width != first_draw.target_width ||
				  it->second.height != first_draw.target_height))) {
				group_begin = group_end;
				continue;
			}
			offscreen = &it->second;
			group_extent = {offscreen->width, offscreen->height};
			const bool known = offscreen->ever_used;
			ImageBarrier(command, offscreen->image,
						 known ? vk::kImageLayoutShaderReadOnlyOptimal : vk::kImageLayoutUndefined,
						 vk::kImageLayoutColorAttachmentOptimal, known ? vk::kAccessShaderReadBit : 0,
						 vk::kAccessColorAttachmentWriteBit,
						 known ? vk::kPipelineStageFragmentShaderBit : vk::kPipelineStageTopOfPipeBit,
						 vk::kPipelineStageColorAttachmentOutputBit);
			color_view = offscreen->view;
			clear_value.color = ToClearColor(offscreen->has_clear ? offscreen->clear_argb : 0);
			load_op = (!known || offscreen->has_clear) ? vk::kAttachmentLoadOpClear : 0;
			offscreen->has_clear = false;
			offscreen->used_this_frame = true;
		}

		vk::RenderingAttachmentInfo attachment{};
		attachment.sType = vk::kRenderingAttachmentInfoType;
		attachment.imageView = color_view;
		attachment.imageLayout = vk::kImageLayoutColorAttachmentOptimal;
		attachment.loadOp = load_op;
		attachment.storeOp = vk::kAttachmentStoreOpStore;
		attachment.clearValue = clear_value;

		vk::RenderingAttachmentInfo depth_attachment{};
		depth_attachment.sType = vk::kRenderingAttachmentInfoType;
		depth_attachment.imageView = g_state.depth_view;
		depth_attachment.imageLayout = vk::kImageLayoutDepthAttachmentOptimal;
		depth_attachment.loadOp = vk::kAttachmentLoadOpClear;
		depth_attachment.storeOp = vk::kAttachmentStoreOpStore;
		depth_attachment.clearValue.depthStencil.depth = g_state.depth_clear_value;
		depth_attachment.clearValue.depthStencil.stencil = 0;
		if (g_state.depth_image != 0) {
			ImageBarrier(command, g_state.depth_image, vk::kImageLayoutUndefined,
						 vk::kImageLayoutDepthAttachmentOptimal, 0, vk::kAccessDepthStencilAttachmentWriteBit,
						 vk::kPipelineStageTopOfPipeBit, vk::kPipelineStageEarlyFragmentTestsBit,
						 vk::kImageAspectDepthBit);
		}

		vk::RenderingInfo rendering{};
		rendering.sType = vk::kRenderingInfoType;
		rendering.renderArea.extent = group_extent;
		rendering.layerCount = 1;
		rendering.colorAttachmentCount = 1;
		rendering.pColorAttachments = &attachment;
		if (g_state.depth_view != 0) {
			rendering.pDepthAttachment = &depth_attachment;
		}
		g_api.cmd_begin_rendering(command, &rendering);
		if (vertex_buffer_ready) {
			RecordDrawsRange(command, group_begin, group_end, group_extent);
		}
		g_api.cmd_end_rendering(command);

		if (offscreen != nullptr) {
			ImageBarrier(command, offscreen->image, vk::kImageLayoutColorAttachmentOptimal,
						 vk::kImageLayoutShaderReadOnlyOptimal, vk::kAccessColorAttachmentWriteBit,
						 vk::kAccessShaderReadBit, vk::kPipelineStageColorAttachmentOutputBit,
						 vk::kPipelineStageFragmentShaderBit);
			offscreen->ever_used = true;
		}
		group_begin = group_end;
	}
	const uint32_t swapchain_layout =
		swapchain_started ? vk::kImageLayoutColorAttachmentOptimal : vk::kImageLayoutUndefined;
	const vk::Flags swapchain_access = swapchain_started ? vk::kAccessColorAttachmentWriteBit : 0;
	const vk::Flags swapchain_stage =
		swapchain_started ? vk::kPipelineStageColorAttachmentOutputBit : vk::kPipelineStageTopOfPipeBit;

	uint32_t layout_after = swapchain_layout;
	vk::Flags access_after = swapchain_access;
	vk::Flags stage_after = swapchain_stage;
	OffscreenTarget* front = nullptr;
	if (g_state.front_key != 0) {
		const auto it = g_state.targets.find(g_state.front_key);
		if (it != g_state.targets.end() && it->second.front) {
			front = &it->second;
		}
	}
	if (front != nullptr) {
		ImageBarrier(command, g_state.images[image_index], swapchain_layout,
					 vk::kImageLayoutTransferSrcOptimal, swapchain_access, vk::kAccessTransferReadBit,
					 swapchain_stage, vk::kPipelineStageTransferBit);
		ImageBarrier(command, front->image,
					 front->ever_used && g_state.front_copied ? vk::kImageLayoutShaderReadOnlyOptimal
															  : vk::kImageLayoutUndefined,
					 vk::kImageLayoutTransferDstOptimal,
					 (front->ever_used && g_state.front_copied) ? vk::kAccessShaderReadBit : 0,
					 vk::kAccessTransferWriteBit,
					 (front->ever_used && g_state.front_copied) ? vk::kPipelineStageFragmentShaderBit
																: vk::kPipelineStageTopOfPipeBit,
					 vk::kPipelineStageTransferBit);
		vk::ImageCopy region{};
		region.srcSubresource = {vk::kImageAspectColorBit, 0, 0, 1};
		region.dstSubresource = {vk::kImageAspectColorBit, 0, 0, 1};
		region.extent = {front->width < g_state.extent.width ? front->width : g_state.extent.width,
						 front->height < g_state.extent.height ? front->height : g_state.extent.height, 1};
		g_api.cmd_copy_image(command, g_state.images[image_index], vk::kImageLayoutTransferSrcOptimal,
							 front->image, vk::kImageLayoutTransferDstOptimal, 1, &region);
		ImageBarrier(command, front->image, vk::kImageLayoutTransferDstOptimal,
					 vk::kImageLayoutShaderReadOnlyOptimal, vk::kAccessTransferWriteBit,
					 vk::kAccessShaderReadBit, vk::kPipelineStageTransferBit,
					 vk::kPipelineStageFragmentShaderBit);
		g_state.front_copied = true;
		layout_after = vk::kImageLayoutTransferSrcOptimal;
		access_after = vk::kAccessTransferReadBit;
		stage_after = vk::kPipelineStageTransferBit;
	}

	static const char* const dump_frame_env = std::getenv("BF2MC_DUMP_FRAME");
	static const char* const dump_dir_env = std::getenv("BF2MC_DUMP_DIR");
	static const uint32_t dump_frame_number =
		dump_frame_env != nullptr ? static_cast<uint32_t>(std::atoi(dump_frame_env)) : 0;
	static const char* const dump_at_env = std::getenv("BF2MC_DUMP_AT_MS");
	static const double dump_at_ms = dump_at_env != nullptr ? std::atof(dump_at_env) : 0.0;
	static const char* const dump_every_env = std::getenv("BF2MC_DUMP_EVERY_MS");
	static const double dump_every_ms = dump_every_env != nullptr ? std::atof(dump_every_env) : 0.0;
	static double dump_next_ms = 0.0;
	static double dump_first_ms = 0.0;
	static bool dump_time_hit = false;
	static bool dump_time_done = false;
	const double dump_now_ms = NowMs();
	if (dump_first_ms == 0.0) {
		dump_first_ms = dump_now_ms;
	}
	if (dump_every_ms > 0.0 && dump_now_ms - dump_first_ms >= dump_next_ms) {
		dump_next_ms += dump_every_ms;
		dump_time_hit = true;
	}
	if (dump_at_ms > 0.0 && !dump_time_done && dump_now_ms - dump_first_ms >= dump_at_ms) {
		dump_time_done = true;
		dump_time_hit = true;
	}
	const bool dump_now =
		(dump_frame_number != 0 && g_state.frames + 1 == dump_frame_number) || dump_time_hit;

	static const char* const dump_target_env = std::getenv("BF2MC_DUMP_TARGET");
	static const uint32_t dump_target_key =
		dump_target_env != nullptr ? static_cast<uint32_t>(std::strtoul(dump_target_env, nullptr, 16)) : 0;
	vk::Buffer target_buffer = 0;
	vk::DeviceMemory target_memory = 0;
	void* target_mapped = nullptr;
	vk::Extent2D target_extent{};
	if (dump_dir_env != nullptr && dump_target_key != 0 && dump_now) {
		const auto it = g_state.targets.find(dump_target_key);
		if (it != g_state.targets.end()) {
			target_extent = {it->second.width, it->second.height};
			const vk::DeviceSize size =
				static_cast<vk::DeviceSize>(target_extent.width) * target_extent.height * 4;
			if (CreateBufferObject(size, vk::kBufferUsageTransferDstBit,
								   vk::kMemoryPropertyHostVisibleBit | vk::kMemoryPropertyHostCoherentBit,
								   &target_buffer, &target_memory, &target_mapped)) {
				ImageBarrier(command, it->second.image, vk::kImageLayoutShaderReadOnlyOptimal,
							 vk::kImageLayoutTransferSrcOptimal, vk::kAccessShaderReadBit,
							 vk::kAccessTransferReadBit, vk::kPipelineStageFragmentShaderBit,
							 vk::kPipelineStageTransferBit);
				vk::BufferImageCopy region{};
				region.imageSubresource = {vk::kImageAspectColorBit, 0, 0, 1};
				region.imageExtent = {target_extent.width, target_extent.height, 1};
				g_api.cmd_copy_image_to_buffer(command, it->second.image, vk::kImageLayoutTransferSrcOptimal,
											   target_buffer, 1, &region);
				ImageBarrier(command, it->second.image, vk::kImageLayoutTransferSrcOptimal,
							 vk::kImageLayoutShaderReadOnlyOptimal, vk::kAccessTransferReadBit,
							 vk::kAccessShaderReadBit, vk::kPipelineStageTransferBit,
							 vk::kPipelineStageFragmentShaderBit);
			}
		}
	}
	vk::Buffer dump_buffer = 0;
	vk::DeviceMemory dump_memory = 0;
	void* dump_mapped = nullptr;
	if (dump_dir_env != nullptr && dump_now) {
		const vk::DeviceSize dump_size =
			static_cast<vk::DeviceSize>(g_state.extent.width) * g_state.extent.height * 4;
		if (CreateBufferObject(dump_size, vk::kBufferUsageTransferDstBit,
							   vk::kMemoryPropertyHostVisibleBit | vk::kMemoryPropertyHostCoherentBit,
							   &dump_buffer, &dump_memory, &dump_mapped)) {
			ImageBarrier(command, g_state.images[image_index], layout_after,
						 vk::kImageLayoutTransferSrcOptimal, access_after, vk::kAccessTransferReadBit,
						 stage_after, vk::kPipelineStageTransferBit);
			vk::BufferImageCopy region{};
			region.imageSubresource = {vk::kImageAspectColorBit, 0, 0, 1};
			region.imageExtent = {g_state.extent.width, g_state.extent.height, 1};
			g_api.cmd_copy_image_to_buffer(command, g_state.images[image_index],
										   vk::kImageLayoutTransferSrcOptimal, dump_buffer, 1, &region);
			ImageBarrier(command, g_state.images[image_index], vk::kImageLayoutTransferSrcOptimal,
						 vk::kImageLayoutPresentSrcKhr, vk::kAccessTransferReadBit, vk::kAccessMemoryReadBit,
						 vk::kPipelineStageTransferBit, vk::kPipelineStageBottomOfPipeBit);
		}
	} else {
		ImageBarrier(command, g_state.images[image_index], layout_after, vk::kImageLayoutPresentSrcKhr,
					 access_after, vk::kAccessMemoryReadBit, stage_after, vk::kPipelineStageBottomOfPipeBit);
	}
	if (g_state.query_pool != 0) {
		g_api.cmd_write_timestamp(command, vk::kPipelineStageBottomOfPipeBit, g_state.query_pool, 1);
	}
	g_api.end_command_buffer(command);

	const vk::Flags wait_stage = vk::kPipelineStageColorAttachmentOutputBit;
	vk::SubmitInfo submit{};
	submit.sType = vk::kSubmitInfoType;
	submit.waitSemaphoreCount = 1;
	submit.pWaitSemaphores = &g_state.image_available;
	submit.pWaitDstStageMask = &wait_stage;
	submit.commandBufferCount = 1;
	submit.pCommandBuffers = &command;
	submit.signalSemaphoreCount = 1;
	submit.pSignalSemaphores = &g_state.render_finished;
	result = g_api.queue_submit(g_state.queue, 1, &submit, 0);
	if (result != vk::kSuccess) {
		rt::log_line("[gfx] vkQueueSubmit failed result=%d", static_cast<int>(result));
		return;
	}

	vk::PresentInfoKHR present_info{};
	present_info.sType = vk::kPresentInfoKhrType;
	present_info.waitSemaphoreCount = 1;
	present_info.pWaitSemaphores = &g_state.render_finished;
	present_info.swapchainCount = 1;
	present_info.pSwapchains = &g_state.swapchain;
	present_info.pImageIndices = &image_index;
	result = g_api.queue_present(g_state.queue, &present_info);
	if (result == vk::kErrorOutOfDateKhr || result == vk::kSuboptimalKhr) {
		RecreateSwapchain();
	} else if (result != vk::kSuccess) {
		rt::log_line("[gfx] vkQueuePresentKHR failed result=%d", static_cast<int>(result));
	}
	if (g_state.capture_active) {
		g_api.queue_wait_idle(g_state.queue);
		const uint32_t written = g_renderdoc.end_capture(WindowHandle(), nullptr);
		g_state.capture_active = false;
		rt::log_line("[gfx] RenderDoc capture finished (%u capture(s))", written);
	}
	if (dump_mapped != nullptr) {
		g_api.queue_wait_idle(g_state.queue);
		dump_time_hit = false;
		WriteFrameBmp(dump_dir_env, g_state.frames + 1, g_state.extent, dump_mapped);
		g_api.destroy_buffer(g_state.device, dump_buffer, nullptr);
		g_api.free_memory(g_state.device, dump_memory, nullptr);
	}
	if (target_mapped != nullptr) {
		g_api.queue_wait_idle(g_state.queue);
		char path[MAX_PATH];
		std::snprintf(path, sizeof(path), "%s\\target_%08X.bmp", dump_dir_env, dump_target_key);
		WriteBmp(path, target_extent.width, target_extent.height, target_mapped);
		g_api.destroy_buffer(g_state.device, target_buffer, nullptr);
		g_api.free_memory(g_state.device, target_memory, nullptr);
	}

	g_state.pending_vertices.clear();
	g_state.pending_draws.clear();
	for (auto& entry : g_state.targets) {
		entry.second.used_this_frame = false;
	}

	const double end_ms = NowMs();
	g_state.frames += 1;
	g_state.work_ms_accum += end_ms - start_ms;

	if (g_state.vsync) {
		if (g_state.frame_timer == nullptr) {
			g_state.frame_timer = CreateWaitableTimerExW(
				nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
			if (g_state.frame_timer == nullptr) {
				rt::log_line("[gfx] 60 Hz timer unavailable err=%lu; presents follow the display",
							 GetLastError());
			} else {
				g_state.frame_step.QuadPart = g_state.qpc_freq.QuadPart / 60;
				QueryPerformanceCounter(&g_state.next_frame);
			}
		}
		if (g_state.frame_timer != nullptr) {
			LARGE_INTEGER now{};
			QueryPerformanceCounter(&now);
			g_state.next_frame.QuadPart += g_state.frame_step.QuadPart;
			LONGLONG wait = g_state.next_frame.QuadPart - now.QuadPart;
			const double wait_ms =
				static_cast<double>(wait) * 1000.0 / static_cast<double>(g_state.qpc_freq.QuadPart);
			if (wait_ms > 4.0) {
				++g_state.pace_waits;
			} else if (wait_ms < 0.0) {
				++g_state.pace_late;
			}
			if (wait > 0) {
				const LONGLONG guard = g_state.qpc_freq.QuadPart / 1600;
				if (wait > guard) {
					LARGE_INTEGER due{};
					due.QuadPart = -((wait - guard) * 10000000 / g_state.qpc_freq.QuadPart);
					if (due.QuadPart != 0) {
						SetWaitableTimer(g_state.frame_timer, &due, 0, nullptr, nullptr, FALSE);
						WaitForSingleObject(g_state.frame_timer, INFINITE);
					}
				}
				for (;;) {
					QueryPerformanceCounter(&now);
					if (now.QuadPart >= g_state.next_frame.QuadPart) {
						break;
					}
					YieldProcessor();
				}
				static LARGE_INTEGER last_wake{};
				if (last_wake.QuadPart != 0 && g_state.qpc_freq.QuadPart != 0) {
					g_state.pace_wake_ms += static_cast<double>(now.QuadPart - last_wake.QuadPart) * 1000.0 /
						static_cast<double>(g_state.qpc_freq.QuadPart);
					++g_state.pace_wakes;
				}
				last_wake = now;
			} else if (-wait > g_state.frame_step.QuadPart) {
				g_state.next_frame = now;
			}
		}
	}
	LARGE_INTEGER counter{};
	QueryPerformanceCounter(&counter);
	double interval = 0.0;
	if (g_state.last_present.QuadPart != 0 && g_state.qpc_freq.QuadPart != 0) {
		interval = static_cast<double>(counter.QuadPart - g_state.last_present.QuadPart) * 1000.0 /
			static_cast<double>(g_state.qpc_freq.QuadPart);
	}
	g_state.last_present = counter;
	if (interval > 0.0 && interval < 1000.0) {
		g_state.interval_ms_accum += interval;
	}
	if (interval >= 1000.0) {
		g_state.stats_frames = 0;
		g_state.interval_ms_accum = 0.0;
		g_state.work_ms_accum = 0.0;
	}
	LogFrameStats(end_ms - start_ms);
}

const char* adapter_name() {
	return g_state.adapter;
}

bool close_requested() {
	return g_state.close_requested.load();
}

uint64_t frame_count() {
	return g_state.frames;
}

uint64_t clear_count() {
	return g_state.clears;
}

uint64_t draw_count() {
	return g_state.draws;
}

void enable_renderdoc(bool enable) {
	g_renderdoc_requested = enable;
	if (enable && g_state.ready) {
		LoadRenderDoc();
	}
}

void capture_frame(uint32_t frame) {
	g_capture_frame = frame;
}

}
