#pragma once

#include <cstdint>

#define VKAPI_ATTR
#define VKAPI_CALL __stdcall
#define VKAPI_PTR __stdcall

namespace vk {

using Flags = uint32_t;
using Bool32 = uint32_t;
using DeviceSize = uint64_t;
using Result = int32_t;
using StructureType = int32_t;

struct Instance_T;
struct PhysicalDevice_T;
struct Device_T;
struct Queue_T;
struct CommandBuffer_T;
struct Instance_T;
using Instance = Instance_T*;
using PhysicalDevice = PhysicalDevice_T*;
using Device = Device_T*;
using Queue = Queue_T*;
using CommandBuffer = CommandBuffer_T*;
using SurfaceKHR = uint64_t;
using SwapchainKHR = uint64_t;
using Semaphore = uint64_t;
using Fence = uint64_t;
using CommandPool = uint64_t;
using Image = uint64_t;

constexpr Result kSuccess = 0;
constexpr Result kSuboptimalKhr = 1000001003;
constexpr Result kErrorOutOfDateKhr = -1000001004;

constexpr StructureType kApplicationInfoType = 0;
constexpr StructureType kInstanceCreateInfoType = 1;
constexpr StructureType kDeviceQueueCreateInfoType = 2;
constexpr StructureType kDeviceCreateInfoType = 3;
constexpr StructureType kSubmitInfoType = 4;
constexpr StructureType kFenceCreateInfoType = 8;
constexpr StructureType kSemaphoreCreateInfoType = 9;
constexpr StructureType kCommandPoolCreateInfoType = 39;
constexpr StructureType kCommandBufferAllocateInfoType = 40;
constexpr StructureType kCommandBufferBeginInfoType = 42;
constexpr StructureType kImageMemoryBarrierType = 45;
constexpr StructureType kSwapchainCreateInfoKhrType = 1000001000;
constexpr StructureType kPresentInfoKhrType = 1000001002;
constexpr StructureType kWin32SurfaceCreateInfoKhrType = 1000009000;

constexpr uint32_t kApiVersion13 = (1u << 22) | (3u << 12);

constexpr Flags kQueueGraphicsBit = 0x00000001u;
constexpr uint32_t kSharingModeExclusive = 0;

constexpr uint32_t kFormatR8G8B8A8Unorm = 37;
constexpr uint32_t kFormatB8G8R8A8Unorm = 44;
constexpr uint32_t kFormatD32Sfloat = 126;
constexpr uint32_t kColorspaceSrgbNonlinear = 0;

constexpr uint32_t kPresentModeImmediate = 0;
constexpr uint32_t kPresentModeMailbox = 1;
constexpr uint32_t kPresentModeFifo = 2;

constexpr Flags kCompositeAlphaOpaqueBit = 0x1u;
constexpr Flags kCompositeAlphaPreMultipliedBit = 0x2u;
constexpr Flags kCompositeAlphaPostMultipliedBit = 0x4u;
constexpr Flags kCompositeAlphaInheritBit = 0x8u;
constexpr Flags kSurfaceTransformIdentityBit = 0x1u;

constexpr Flags kImageUsageTransferSrcBit = 0x1u;
constexpr Flags kImageUsageTransferDstBit = 0x2u;
constexpr Flags kImageUsageColorAttachmentBit = 0x10u;
constexpr Flags kImageUsageDepthStencilAttachmentBit = 0x20u;

constexpr uint32_t kImageLayoutUndefined = 0;
constexpr uint32_t kImageLayoutDepthAttachmentOptimal = 3;
constexpr uint32_t kImageLayoutTransferDstOptimal = 7;
constexpr uint32_t kImageLayoutPresentSrcKhr = 1000001002u;

constexpr Flags kAccessTransferWriteBit = 0x1000u;
constexpr Flags kAccessTransferReadBit = 0x800u;
constexpr Flags kAccessMemoryReadBit = 0x8000u;

constexpr Flags kPipelineStageTopOfPipeBit = 0x1u;
constexpr Flags kPipelineStageEarlyFragmentTestsBit = 0x100u;
constexpr Flags kPipelineStageLateFragmentTestsBit = 0x200u;
constexpr Flags kPipelineStageTransferBit = 0x1000u;
constexpr Flags kPipelineStageBottomOfPipeBit = 0x2000u;

constexpr Flags kAccessDepthStencilAttachmentReadBit = 0x100u;
constexpr Flags kAccessDepthStencilAttachmentWriteBit = 0x200u;

constexpr Flags kCommandPoolResetCommandBufferBit = 0x2u;
constexpr uint32_t kCommandBufferLevelPrimary = 0;
constexpr Flags kCommandBufferUsageOneTimeSubmitBit = 0x1u;
constexpr Flags kFenceCreateSignaledBit = 0x1u;

constexpr Flags kImageAspectColorBit = 0x1u;
constexpr Flags kImageAspectDepthBit = 0x2u;

constexpr uint64_t kWaitAll = 0xFFFFFFFFFFFFFFFFull;
constexpr uint32_t kTrue = 1;

struct ApplicationInfo {
	StructureType sType;
	const void* pNext;
	const char* pApplicationName;
	uint32_t applicationVersion;
	const char* pEngineName;
	uint32_t engineVersion;
	uint32_t apiVersion;
};

struct InstanceCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	const ApplicationInfo* pApplicationInfo;
	uint32_t enabledLayerCount;
	const char* const* ppEnabledLayerNames;
	uint32_t enabledExtensionCount;
	const char* const* ppEnabledExtensionNames;
};

struct Extent2D {
	uint32_t width;
	uint32_t height;
};

struct Extent3D {
	uint32_t width;
	uint32_t height;
	uint32_t depth;
};

struct Offset2D {
	int32_t x;
	int32_t y;
};

struct Rect2D {
	Offset2D offset;
	Extent2D extent;
};

struct ImageSubresourceRange {
	Flags aspectMask;
	uint32_t baseMipLevel;
	uint32_t levelCount;
	uint32_t baseArrayLayer;
	uint32_t layerCount;
};

struct ClearColorValue {
	union {
		float float32[4];
		int32_t int32[4];
		uint32_t uint32[4];
	};
};

struct ClearDepthStencilValue {
	float depth;
	uint32_t stencil;
};

struct ImageMemoryBarrier {
	StructureType sType;
	const void* pNext;
	Flags srcAccessMask;
	Flags dstAccessMask;
	uint32_t oldLayout;
	uint32_t newLayout;
	uint32_t srcQueueFamilyIndex;
	uint32_t dstQueueFamilyIndex;
	Image image;
	ImageSubresourceRange subresourceRange;
};

struct QueueFamilyProperties {
	Flags queueFlags;
	uint32_t queueCount;
	uint32_t timestampValidBits;
	Extent3D minImageTransferGranularity;
};

struct DeviceQueueCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t queueFamilyIndex;
	uint32_t queueCount;
	const float* pQueuePriorities;
};

struct DeviceCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t queueCreateInfoCount;
	const DeviceQueueCreateInfo* pQueueCreateInfos;
	uint32_t enabledLayerCount;
	const char* const* ppEnabledLayerNames;
	uint32_t enabledExtensionCount;
	const char* const* ppEnabledExtensionNames;
	const void* pEnabledFeatures;
};

struct SurfaceCapabilitiesKHR {
	uint32_t minImageCount;
	uint32_t maxImageCount;
	Extent2D currentExtent;
	Extent2D minImageExtent;
	Extent2D maxImageExtent;
	uint32_t maxImageArrayLayers;
	Flags supportedTransforms;
	uint32_t currentTransform;
	Flags supportedCompositeAlpha;
	Flags supportedUsageFlags;
};

struct SurfaceFormatKHR {
	uint32_t format;
	uint32_t colorSpace;
};

struct SwapchainCreateInfoKHR {
	StructureType sType;
	const void* pNext;
	Flags flags;
	SurfaceKHR surface;
	uint32_t minImageCount;
	uint32_t imageFormat;
	uint32_t imageColorSpace;
	Extent2D imageExtent;
	uint32_t imageArrayLayers;
	Flags imageUsage;
	uint32_t imageSharingMode;
	uint32_t queueFamilyIndexCount;
	const uint32_t* pQueueFamilyIndices;
	uint32_t preTransform;
	uint32_t compositeAlpha;
	uint32_t presentMode;
	Bool32 clipped;
	SwapchainKHR oldSwapchain;
};

struct Win32SurfaceCreateInfoKHR {
	StructureType sType;
	const void* pNext;
	Flags flags;
	void* hinstance;
	void* hwnd;
};

struct SubmitInfo {
	StructureType sType;
	const void* pNext;
	uint32_t waitSemaphoreCount;
	const Semaphore* pWaitSemaphores;
	const Flags* pWaitDstStageMask;
	uint32_t commandBufferCount;
	const CommandBuffer* pCommandBuffers;
	uint32_t signalSemaphoreCount;
	const Semaphore* pSignalSemaphores;
};

struct PresentInfoKHR {
	StructureType sType;
	const void* pNext;
	uint32_t waitSemaphoreCount;
	const Semaphore* pWaitSemaphores;
	uint32_t swapchainCount;
	const SwapchainKHR* pSwapchains;
	const uint32_t* pImageIndices;
	Result* pResults;
};

struct CommandPoolCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t queueFamilyIndex;
};

struct CommandBufferAllocateInfo {
	StructureType sType;
	const void* pNext;
	CommandPool commandPool;
	uint32_t level;
	uint32_t commandBufferCount;
};

struct CommandBufferBeginInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	const void* pInheritanceInfo;
};

struct FenceCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
};

struct SemaphoreCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
};

struct PhysicalDeviceLimits {
	uint32_t maxImageDimension1D;
	uint32_t maxImageDimension2D;
	uint32_t maxImageDimension3D;
	uint32_t maxImageDimensionCube;
	uint32_t maxImageArrayLayers;
	uint32_t maxTexelBufferElements;
	uint32_t maxUniformBufferRange;
	uint32_t maxStorageBufferRange;
	uint32_t maxPushConstantsSize;
	uint32_t maxMemoryAllocationCount;
	uint32_t maxSamplerAllocationCount;
	DeviceSize bufferImageGranularity;
	DeviceSize sparseAddressSpaceSize;
	uint32_t maxBoundDescriptorSets;
	uint32_t maxPerStageDescriptorSamplers;
	uint32_t maxPerStageDescriptorUniformBuffers;
	uint32_t maxPerStageDescriptorStorageBuffers;
	uint32_t maxPerStageDescriptorSampledImages;
	uint32_t maxPerStageDescriptorStorageImages;
	uint32_t maxPerStageDescriptorInputAttachments;
	uint32_t maxPerStageResources;
	uint32_t maxDescriptorSetSamplers;
	uint32_t maxDescriptorSetUniformBuffers;
	uint32_t maxDescriptorSetUniformBuffersDynamic;
	uint32_t maxDescriptorSetStorageBuffers;
	uint32_t maxDescriptorSetStorageBuffersDynamic;
	uint32_t maxDescriptorSetSampledImages;
	uint32_t maxDescriptorSetStorageImages;
	uint32_t maxDescriptorSetInputAttachments;
	uint32_t maxVertexInputAttributes;
	uint32_t maxVertexInputBindings;
	uint32_t maxVertexInputAttributeOffset;
	uint32_t maxVertexInputBindingStride;
	uint32_t maxVertexOutputComponents;
	uint32_t maxTessellationGenerationLevel;
	uint32_t maxTessellationPatchSize;
	uint32_t maxTessellationControlPerVertexInputComponents;
	uint32_t maxTessellationControlPerVertexOutputComponents;
	uint32_t maxTessellationControlPerPatchOutputComponents;
	uint32_t maxTessellationControlTotalOutputComponents;
	uint32_t maxTessellationEvaluationInputComponents;
	uint32_t maxTessellationEvaluationOutputComponents;
	uint32_t maxGeometryShaderInvocations;
	uint32_t maxGeometryInputComponents;
	uint32_t maxGeometryOutputComponents;
	uint32_t maxGeometryOutputVertices;
	uint32_t maxGeometryTotalOutputComponents;
	uint32_t maxFragmentInputComponents;
	uint32_t maxFragmentOutputAttachments;
	uint32_t maxFragmentDualSrcAttachments;
	uint32_t maxFragmentCombinedOutputResources;
	uint32_t maxComputeSharedMemorySize;
	uint32_t maxComputeWorkGroupCount[3];
	uint32_t maxComputeWorkGroupInvocations;
	uint32_t maxComputeWorkGroupSize[3];
	uint32_t subPixelPrecisionBits;
	uint32_t subTexelPrecisionBits;
	uint32_t mipmapPrecisionBits;
	uint32_t maxDrawIndexedIndexValue;
	uint32_t maxDrawIndirectCount;
	float maxSamplerLodBias;
	float maxSamplerAnisotropy;
	uint32_t maxViewports;
	uint32_t maxViewportDimensions[2];
	float viewportBoundsRange[2];
	uint32_t viewportSubPixelBits;
	size_t minMemoryMapAlignment;
	DeviceSize minTexelBufferOffsetAlignment;
	DeviceSize minUniformBufferOffsetAlignment;
	DeviceSize minStorageBufferOffsetAlignment;
	int32_t minTexelOffset;
	uint32_t maxTexelOffset;
	int32_t minTexelGatherOffset;
	uint32_t maxTexelGatherOffset;
	float minInterpolationOffset;
	float maxInterpolationOffset;
	uint32_t subPixelInterpolationOffsetBits;
	uint32_t maxFramebufferWidth;
	uint32_t maxFramebufferHeight;
	uint32_t maxFramebufferLayers;
	Flags framebufferColorSampleCounts;
	Flags framebufferDepthSampleCounts;
	Flags framebufferStencilSampleCounts;
	Flags framebufferNoAttachmentsSampleCounts;
	uint32_t maxColorAttachments;
	Flags sampledImageColorSampleCounts;
	Flags sampledImageIntegerSampleCounts;
	Flags sampledImageDepthSampleCounts;
	Flags sampledImageStencilSampleCounts;
	Flags storageImageSampleCounts;
	uint32_t maxSampleMaskWords;
	Bool32 timestampComputeAndGraphics;
	float timestampPeriod;
	uint32_t maxClipDistances;
	uint32_t maxCullDistances;
	uint32_t maxCombinedClipAndCullDistances;
	uint32_t discreteQueuePriorities;
	float pointSizeRange[2];
	float lineWidthRange[2];
	float pointSizeGranularity;
	float lineWidthGranularity;
	Bool32 strictLines;
	Bool32 standardSampleLocations;
	DeviceSize optimalBufferCopyOffsetAlignment;
	DeviceSize optimalBufferCopyRowPitchAlignment;
	DeviceSize nonCoherentAtomSize;
};

struct PhysicalDeviceSparseProperties {
	Bool32 residencyStandard2DBlockShape;
	Bool32 residencyStandard2DMultisampleBlockShape;
	Bool32 residencyStandard3DBlockShape;
	Bool32 residencyAlignedMipSize;
	Bool32 residencyNonResidentStrict;
};

struct PhysicalDeviceProperties {
	uint32_t apiVersion;
	uint32_t driverVersion;
	uint32_t vendorID;
	uint32_t deviceID;
	uint32_t deviceType;
	char deviceName[256];
	uint8_t pipelineCacheUUID[16];
	PhysicalDeviceLimits limits;
	PhysicalDeviceSparseProperties sparseProperties;
};

using PfnVoidFunction = void(__stdcall*)();
using PfnGetInstanceProcAddr = PfnVoidFunction(__stdcall*)(Instance, const char*);
using PfnGetDeviceProcAddr = PfnVoidFunction(__stdcall*)(Device, const char*);

using PfnCreateInstance = Result(__stdcall*)(const InstanceCreateInfo*, const void*, Instance*);
using PfnDestroyInstance = void(__stdcall*)(Instance, const void*);
using PfnEnumeratePhysicalDevices = Result(__stdcall*)(Instance, uint32_t*, PhysicalDevice*);
using PfnGetPhysicalDeviceProperties = void(__stdcall*)(PhysicalDevice, PhysicalDeviceProperties*);
using PfnGetPhysicalDeviceQueueFamilyProperties = void(__stdcall*)(PhysicalDevice, uint32_t*,
																   QueueFamilyProperties*);
using PfnGetPhysicalDeviceSurfaceSupportKHR = Result(__stdcall*)(PhysicalDevice, uint32_t, SurfaceKHR,
																 Bool32*);
using PfnGetPhysicalDeviceSurfaceCapabilitiesKHR = Result(__stdcall*)(PhysicalDevice, SurfaceKHR,
																	  SurfaceCapabilitiesKHR*);
using PfnGetPhysicalDeviceSurfaceFormatsKHR = Result(__stdcall*)(PhysicalDevice, SurfaceKHR, uint32_t*,
																 SurfaceFormatKHR*);
using PfnGetPhysicalDeviceSurfacePresentModesKHR = Result(__stdcall*)(PhysicalDevice, SurfaceKHR, uint32_t*,
																	  uint32_t*);
using PfnCreateDevice = Result(__stdcall*)(PhysicalDevice, const DeviceCreateInfo*, const void*, Device*);
using PfnDestroyDevice = void(__stdcall*)(Device, const void*);
using PfnGetDeviceQueue = void(__stdcall*)(Device, uint32_t, uint32_t, Queue*);
using PfnDeviceWaitIdle = Result(__stdcall*)(Device);
using PfnQueueWaitIdle = Result(__stdcall*)(Queue);
using PfnCreateWin32SurfaceKHR = Result(__stdcall*)(Instance, const Win32SurfaceCreateInfoKHR*, const void*,
													SurfaceKHR*);
using PfnDestroySurfaceKHR = void(__stdcall*)(Instance, SurfaceKHR, const void*);
using PfnCreateSwapchainKHR = Result(__stdcall*)(Device, const SwapchainCreateInfoKHR*, const void*,
												 SwapchainKHR*);
using PfnDestroySwapchainKHR = void(__stdcall*)(Device, SwapchainKHR, const void*);
using PfnGetSwapchainImagesKHR = Result(__stdcall*)(Device, SwapchainKHR, uint32_t*, Image*);
using PfnAcquireNextImageKHR = Result(__stdcall*)(Device, SwapchainKHR, uint64_t, Semaphore, Fence,
												  uint32_t*);
using PfnQueuePresentKHR = Result(__stdcall*)(Queue, const PresentInfoKHR*);
using PfnQueueSubmit = Result(__stdcall*)(Queue, uint32_t, const SubmitInfo*, Fence);
using PfnCreateSemaphore = Result(__stdcall*)(Device, const SemaphoreCreateInfo*, const void*, Semaphore*);
using PfnDestroySemaphore = void(__stdcall*)(Device, Semaphore, const void*);
using PfnCreateFence = Result(__stdcall*)(Device, const FenceCreateInfo*, const void*, Fence*);
using PfnDestroyFence = void(__stdcall*)(Device, Fence, const void*);
using PfnWaitForFences = Result(__stdcall*)(Device, uint32_t, const Fence*, Bool32, uint64_t);
using PfnResetFences = Result(__stdcall*)(Device, uint32_t, const Fence*);
using PfnCreateCommandPool = Result(__stdcall*)(Device, const CommandPoolCreateInfo*, const void*,
												CommandPool*);
using PfnDestroyCommandPool = void(__stdcall*)(Device, CommandPool, const void*);
using PfnAllocateCommandBuffers = Result(__stdcall*)(Device, const CommandBufferAllocateInfo*,
													 CommandBuffer*);
using PfnFreeCommandBuffers = void(__stdcall*)(Device, CommandPool, uint32_t, const CommandBuffer*);
using PfnBeginCommandBuffer = Result(__stdcall*)(CommandBuffer, const CommandBufferBeginInfo*);
using PfnEndCommandBuffer = Result(__stdcall*)(CommandBuffer);
using PfnCmdPipelineBarrier = void(__stdcall*)(CommandBuffer, Flags, Flags, Flags, uint32_t, const void*,
											   uint32_t, const void*, uint32_t, const ImageMemoryBarrier*);
using PfnCmdClearColorImage = void(__stdcall*)(CommandBuffer, Image, uint32_t, const ClearColorValue*,
											   uint32_t, const ImageSubresourceRange*);

using Buffer = uint64_t;
using DeviceMemory = uint64_t;
using ImageView = uint64_t;
using Sampler = uint64_t;
using ShaderModule = uint64_t;
using PipelineLayout = uint64_t;
using Pipeline = uint64_t;
using DescriptorSetLayout = uint64_t;
using DescriptorPool = uint64_t;
using DescriptorSet = uint64_t;
using QueryPool = uint64_t;

constexpr StructureType kBufferCreateInfoType = 12;
constexpr StructureType kMemoryAllocateInfoType = 5;
constexpr StructureType kImageCreateInfoType = 14;
constexpr StructureType kImageViewCreateInfoType = 15;
constexpr StructureType kShaderModuleCreateInfoType = 16;
constexpr StructureType kPipelineShaderStageCreateInfoType = 18;
constexpr StructureType kPipelineVertexInputStateCreateInfoType = 19;
constexpr StructureType kPipelineInputAssemblyStateCreateInfoType = 20;
constexpr StructureType kPipelineViewportStateCreateInfoType = 21;
constexpr StructureType kPipelineRasterizationStateCreateInfoType = 22;
constexpr StructureType kPipelineMultisampleStateCreateInfoType = 23;
constexpr StructureType kPipelineDepthStencilStateCreateInfoType = 25;
constexpr StructureType kPipelineColorBlendStateCreateInfoType = 26;
constexpr StructureType kPipelineDynamicStateCreateInfoType = 27;
constexpr StructureType kGraphicsPipelineCreateInfoType = 28;
constexpr StructureType kPipelineLayoutCreateInfoType = 30;
constexpr StructureType kSamplerCreateInfoType = 31;
constexpr StructureType kDescriptorSetLayoutCreateInfoType = 32;
constexpr StructureType kDescriptorPoolCreateInfoType = 33;
constexpr StructureType kDescriptorSetAllocateInfoType = 34;
constexpr StructureType kWriteDescriptorSetType = 35;
constexpr StructureType kRenderingInfoType = 1000044000;
constexpr StructureType kRenderingAttachmentInfoType = 1000044001;
constexpr StructureType kPipelineRenderingCreateInfoType = 1000044002;
constexpr StructureType kPhysicalDeviceVulkan13FeaturesType = 53;
constexpr StructureType kQueryPoolCreateInfoType = 11;

constexpr uint32_t kImageType2D = 1;
constexpr uint32_t kImageViewType2D = 1;
constexpr uint32_t kSampleCount1 = 1;
constexpr uint32_t kFilterNearest = 0;
constexpr uint32_t kFilterLinear = 1;
constexpr uint32_t kSamplerMipmapModeNearest = 0;
constexpr uint32_t kSamplerAddressModeClampToEdge = 2;
constexpr uint32_t kBorderColorFloatTransparentBlack = 0;
constexpr uint32_t kImageTilingOptimal = 0;
constexpr uint32_t kImageLayoutGeneral = 1;
constexpr uint32_t kImageLayoutColorAttachmentOptimal = 2;
constexpr uint32_t kImageLayoutShaderReadOnlyOptimal = 5;
constexpr uint32_t kImageLayoutTransferSrcOptimal = 6;
constexpr Flags kImageUsageSampledBit = 0x4u;
constexpr Flags kMemoryPropertyDeviceLocalBit = 0x1u;
constexpr Flags kMemoryPropertyHostVisibleBit = 0x2u;
constexpr Flags kMemoryPropertyHostCoherentBit = 0x4u;
constexpr Flags kBufferUsageTransferSrcBit = 0x1u;
constexpr Flags kBufferUsageTransferDstBit = 0x2u;
constexpr Flags kBufferUsageVertexBufferBit = 0x80u;
constexpr uint32_t kPipelineBindPointGraphics = 0;
constexpr Flags kShaderStageVertexBit = 0x1u;
constexpr Flags kShaderStageFragmentBit = 0x10u;
constexpr uint32_t kPrimitiveTopologyTriangleList = 3;
constexpr uint32_t kPolygonModeFill = 0;
constexpr uint32_t kCullModeNone = 0;
constexpr uint32_t kCullModeFront = 1;
constexpr uint32_t kCullModeBack = 2;
constexpr uint32_t kFrontFaceCounterClockwise = 0;
constexpr uint32_t kFrontFaceClockwise = 1;
constexpr uint32_t kBlendFactorZero = 0;
constexpr uint32_t kBlendFactorOne = 1;
constexpr uint32_t kBlendFactorSrcColor = 2;
constexpr uint32_t kBlendFactorOneMinusSrcColor = 3;
constexpr uint32_t kBlendFactorDstColor = 4;
constexpr uint32_t kBlendFactorOneMinusDstColor = 5;
constexpr uint32_t kBlendFactorSrcAlpha = 6;
constexpr uint32_t kBlendFactorOneMinusSrcAlpha = 7;
constexpr uint32_t kBlendFactorDstAlpha = 8;
constexpr uint32_t kBlendFactorOneMinusDstAlpha = 9;
constexpr uint32_t kBlendFactorConstantColor = 10;
constexpr uint32_t kBlendFactorOneMinusConstantColor = 11;
constexpr uint32_t kBlendFactorConstantAlpha = 12;
constexpr uint32_t kBlendFactorOneMinusConstantAlpha = 13;
constexpr uint32_t kBlendFactorSrcAlphaSaturate = 14;
constexpr uint32_t kBlendOpAdd = 0;
constexpr uint32_t kBlendOpSubtract = 1;
constexpr uint32_t kBlendOpReverseSubtract = 2;
constexpr uint32_t kBlendOpMin = 3;
constexpr uint32_t kBlendOpMax = 4;
constexpr Flags kColorComponentRgba = 0xFu;
constexpr Flags kShaderStageAllGraphics = 0x1Fu;
constexpr uint32_t kDynamicViewport = 0;
constexpr uint32_t kDynamicScissor = 1;
constexpr uint32_t kDescriptorTypeCombinedImageSampler = 1;
constexpr uint32_t kAttachmentLoadOpClear = 1;
constexpr uint32_t kAttachmentStoreOpStore = 0;
constexpr Flags kPipelineStageColorAttachmentOutputBit = 0x400u;
constexpr Flags kPipelineStageFragmentShaderBit = 0x80u;
constexpr Flags kAccessColorAttachmentWriteBit = 0x400u;
constexpr Flags kAccessShaderReadBit = 0x20u;
constexpr uint32_t kQueryTypeTimestamp = 2;
constexpr Flags kQueryResult64Bit = 0x1u;
constexpr Flags kQueryResultWaitBit = 0x2u;

struct MemoryType {
	Flags propertyFlags;
	uint32_t heapIndex;
};

struct MemoryHeap {
	DeviceSize size;
	Flags flags;
};

struct PhysicalDeviceMemoryProperties {
	uint32_t memoryTypeCount;
	MemoryType memoryTypes[32];
	uint32_t memoryHeapCount;
	MemoryHeap memoryHeaps[16];
};

struct MemoryRequirements {
	DeviceSize size;
	DeviceSize alignment;
	uint32_t memoryTypeBits;
};

struct BufferCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	DeviceSize size;
	Flags usage;
	uint32_t sharingMode;
	uint32_t queueFamilyIndexCount;
	const uint32_t* pQueueFamilyIndices;
};

struct MemoryAllocateInfo {
	StructureType sType;
	const void* pNext;
	DeviceSize allocationSize;
	uint32_t memoryTypeIndex;
};

struct ComponentMapping {
	uint32_t r;
	uint32_t g;
	uint32_t b;
	uint32_t a;
};

struct ImageSubresourceLayers {
	Flags aspectMask;
	uint32_t mipLevel;
	uint32_t baseArrayLayer;
	uint32_t layerCount;
};

struct Offset3D {
	int32_t x;
	int32_t y;
	int32_t z;
};

struct ImageCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t imageType;
	uint32_t format;
	Extent3D extent;
	uint32_t mipLevels;
	uint32_t arrayLayers;
	uint32_t samples;
	uint32_t tiling;
	Flags usage;
	uint32_t sharingMode;
	uint32_t queueFamilyIndexCount;
	const uint32_t* pQueueFamilyIndices;
	uint32_t initialLayout;
};

struct ImageViewCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	Image image;
	uint32_t viewType;
	uint32_t format;
	ComponentMapping components;
	ImageSubresourceRange subresourceRange;
};

struct SamplerCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t magFilter;
	uint32_t minFilter;
	uint32_t mipmapMode;
	uint32_t addressModeU;
	uint32_t addressModeV;
	uint32_t addressModeW;
	float mipLodBias;
	Bool32 anisotropyEnable;
	float maxAnisotropy;
	Bool32 compareEnable;
	uint32_t compareOp;
	float minLod;
	float maxLod;
	uint32_t borderColor;
	Bool32 unnormalizedCoordinates;
};

struct ShaderModuleCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	size_t codeSize;
	const uint32_t* pCode;
};

struct PipelineShaderStageCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	Flags stage;
	ShaderModule module;
	const char* pName;
	const void* pSpecializationInfo;
};

struct VertexInputBindingDescription {
	uint32_t binding;
	uint32_t stride;
	uint32_t inputRate;
};

struct VertexInputAttributeDescription {
	uint32_t location;
	uint32_t binding;
	uint32_t format;
	uint32_t offset;
};

struct PipelineVertexInputStateCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t vertexBindingDescriptionCount;
	const VertexInputBindingDescription* pVertexBindingDescriptions;
	uint32_t vertexAttributeDescriptionCount;
	const VertexInputAttributeDescription* pVertexAttributeDescriptions;
};

struct PipelineInputAssemblyStateCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t topology;
	Bool32 primitiveRestartEnable;
};

struct Viewport {
	float x;
	float y;
	float width;
	float height;
	float minDepth;
	float maxDepth;
};

struct PipelineViewportStateCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t viewportCount;
	const Viewport* pViewports;
	uint32_t scissorCount;
	const Rect2D* pScissors;
};

struct PipelineRasterizationStateCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	Bool32 depthClampEnable;
	Bool32 rasterizerDiscardEnable;
	uint32_t polygonMode;
	uint32_t cullMode;
	uint32_t frontFace;
	Bool32 depthBiasEnable;
	float depthBiasConstantFactor;
	float depthBiasClamp;
	float depthBiasSlopeFactor;
	float lineWidth;
};

struct PipelineMultisampleStateCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t rasterizationSamples;
	Bool32 sampleShadingEnable;
	float minSampleShading;
	const void* pSampleMask;
	Bool32 alphaToCoverageEnable;
	Bool32 alphaToOneEnable;
};

struct PipelineColorBlendAttachmentState {
	Bool32 blendEnable;
	uint32_t srcColorBlendFactor;
	uint32_t dstColorBlendFactor;
	uint32_t colorBlendOp;
	uint32_t srcAlphaBlendFactor;
	uint32_t dstAlphaBlendFactor;
	uint32_t alphaBlendOp;
	Flags colorWriteMask;
};

struct PipelineColorBlendStateCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	Bool32 logicOpEnable;
	uint32_t logicOp;
	uint32_t attachmentCount;
	const PipelineColorBlendAttachmentState* pAttachments;
	float blendConstants[4];
};

struct StencilOpState {
	uint32_t failOp;
	uint32_t passOp;
	uint32_t depthFailOp;
	uint32_t compareOp;
	uint32_t compareMask;
	uint32_t writeMask;
	uint32_t reference;
};

struct PipelineDepthStencilStateCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	Bool32 depthTestEnable;
	Bool32 depthWriteEnable;
	uint32_t depthCompareOp;
	Bool32 depthBoundsTestEnable;
	Bool32 stencilTestEnable;
	StencilOpState front;
	StencilOpState back;
	float minDepthBounds;
	float maxDepthBounds;
};

struct PipelineDynamicStateCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t dynamicStateCount;
	const uint32_t* pDynamicStates;
};

struct PipelineRenderingCreateInfo {
	StructureType sType;
	const void* pNext;
	uint32_t viewMask;
	uint32_t colorAttachmentCount;
	const uint32_t* pColorAttachmentFormats;
	uint32_t depthAttachmentFormat;
	uint32_t stencilAttachmentFormat;
};

struct GraphicsPipelineCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t stageCount;
	const PipelineShaderStageCreateInfo* pStages;
	const PipelineVertexInputStateCreateInfo* pVertexInputState;
	const PipelineInputAssemblyStateCreateInfo* pInputAssemblyState;
	const void* pTessellationState;
	const PipelineViewportStateCreateInfo* pViewportState;
	const PipelineRasterizationStateCreateInfo* pRasterizationState;
	const PipelineMultisampleStateCreateInfo* pMultisampleState;
	const PipelineDepthStencilStateCreateInfo* pDepthStencilState;
	const PipelineColorBlendStateCreateInfo* pColorBlendState;
	const PipelineDynamicStateCreateInfo* pDynamicState;
	PipelineLayout layout;
	Pipeline renderPass;
	uint32_t subpass;
	Pipeline basePipelineHandle;
	int32_t basePipelineIndex;
};

struct DescriptorSetLayoutBinding {
	uint32_t binding;
	uint32_t descriptorType;
	uint32_t descriptorCount;
	Flags stageFlags;
	const void* pImmutableSamplers;
};

struct DescriptorSetLayoutCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t bindingCount;
	const DescriptorSetLayoutBinding* pBindings;
};

struct DescriptorPoolSize {
	uint32_t type;
	uint32_t descriptorCount;
};

struct DescriptorPoolCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t maxSets;
	uint32_t poolSizeCount;
	const DescriptorPoolSize* pPoolSizes;
};

struct DescriptorSetAllocateInfo {
	StructureType sType;
	const void* pNext;
	DescriptorPool descriptorPool;
	uint32_t descriptorSetCount;
	const DescriptorSetLayout* pSetLayouts;
};

struct DescriptorImageInfo {
	Sampler sampler;
	ImageView imageView;
	uint32_t imageLayout;
};

struct WriteDescriptorSet {
	StructureType sType;
	const void* pNext;
	DescriptorSet dstSet;
	uint32_t dstBinding;
	uint32_t dstArrayElement;
	uint32_t descriptorCount;
	uint32_t descriptorType;
	const DescriptorImageInfo* pImageInfo;
	const void* pBufferInfo;
	const void* pTexelBufferView;
};

struct QueryPoolCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t queryType;
	uint32_t queryCount;
	Flags pipelineStatistics;
};

struct PipelineLayoutCreateInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	uint32_t setLayoutCount;
	const DescriptorSetLayout* pSetLayouts;
	uint32_t pushConstantRangeCount;
	const void* pPushConstantRanges;
};

struct PushConstantRange {
	Flags stageFlags;
	uint32_t offset;
	uint32_t size;
};

struct BufferImageCopy {
	DeviceSize bufferOffset;
	uint32_t bufferRowLength;
	uint32_t bufferImageHeight;
	ImageSubresourceLayers imageSubresource;
	Offset3D imageOffset;
	Extent3D imageExtent;
};

struct ImageCopy {
	ImageSubresourceLayers srcSubresource;
	Offset3D srcOffset;
	ImageSubresourceLayers dstSubresource;
	Offset3D dstOffset;
	Extent3D extent;
};

struct ClearValue {
	union {
		ClearColorValue color;
		ClearDepthStencilValue depthStencil;
	};
};

struct RenderingAttachmentInfo {
	StructureType sType;
	const void* pNext;
	ImageView imageView;
	uint32_t imageLayout;
	uint32_t resolveMode;
	ImageView resolveImageView;
	uint32_t resolveImageLayout;
	uint32_t loadOp;
	uint32_t storeOp;
	ClearValue clearValue;
};

struct RenderingInfo {
	StructureType sType;
	const void* pNext;
	Flags flags;
	Rect2D renderArea;
	uint32_t layerCount;
	uint32_t viewMask;
	uint32_t colorAttachmentCount;
	const RenderingAttachmentInfo* pColorAttachments;
	const RenderingAttachmentInfo* pDepthAttachment;
	const RenderingAttachmentInfo* pStencilAttachment;
};

struct PhysicalDeviceVulkan13Features {
	StructureType sType;
	void* pNext;
	Bool32 robustImageAccess;
	Bool32 inlineUniformBlock;
	Bool32 descriptorBindingInlineUniformBlockUpdateAfterBind;
	Bool32 pipelineCreationCacheControl;
	Bool32 privateData;
	Bool32 shaderDemoteToHelperInvocation;
	Bool32 shaderTerminateInvocation;
	Bool32 subgroupSizeControl;
	Bool32 computeFullSubgroups;
	Bool32 synchronization2;
	Bool32 textureCompressionAstcHdr;
	Bool32 shaderZeroInitializeWorkgroupMemory;
	Bool32 dynamicRendering;
	Bool32 shaderIntegerDotProduct;
	Bool32 maintenance4;
};

using PfnGetPhysicalDeviceMemoryProperties = void(__stdcall*)(PhysicalDevice,
															  PhysicalDeviceMemoryProperties*);
using PfnCreateBuffer = Result(__stdcall*)(Device, const BufferCreateInfo*, const void*, Buffer*);
using PfnDestroyBuffer = void(__stdcall*)(Device, Buffer, const void*);
using PfnGetBufferMemoryRequirements = void(__stdcall*)(Device, Buffer, MemoryRequirements*);
using PfnAllocateMemory = Result(__stdcall*)(Device, const MemoryAllocateInfo*, const void*, DeviceMemory*);
using PfnFreeMemory = void(__stdcall*)(Device, DeviceMemory, const void*);
using PfnBindBufferMemory = Result(__stdcall*)(Device, Buffer, DeviceMemory, DeviceSize);
using PfnMapMemory = Result(__stdcall*)(Device, DeviceMemory, DeviceSize, DeviceSize, Flags, void**);
using PfnUnmapMemory = void(__stdcall*)(Device, DeviceMemory);
using PfnCreateImage = Result(__stdcall*)(Device, const ImageCreateInfo*, const void*, Image*);
using PfnDestroyImage = void(__stdcall*)(Device, Image, const void*);
using PfnGetImageMemoryRequirements = void(__stdcall*)(Device, Image, MemoryRequirements*);
using PfnBindImageMemory = Result(__stdcall*)(Device, Image, DeviceMemory, DeviceSize);
using PfnCreateImageView = Result(__stdcall*)(Device, const ImageViewCreateInfo*, const void*, ImageView*);
using PfnDestroyImageView = void(__stdcall*)(Device, ImageView, const void*);
using PfnCreateSampler = Result(__stdcall*)(Device, const SamplerCreateInfo*, const void*, Sampler*);
using PfnDestroySampler = void(__stdcall*)(Device, Sampler, const void*);
using PfnCreateShaderModule = Result(__stdcall*)(Device, const ShaderModuleCreateInfo*, const void*,
												 ShaderModule*);
using PfnDestroyShaderModule = void(__stdcall*)(Device, ShaderModule, const void*);
using PfnCreateDescriptorSetLayout = Result(__stdcall*)(Device, const DescriptorSetLayoutCreateInfo*,
														const void*, DescriptorSetLayout*);
using PfnDestroyDescriptorSetLayout = void(__stdcall*)(Device, DescriptorSetLayout, const void*);
using PfnCreateDescriptorPool = Result(__stdcall*)(Device, const DescriptorPoolCreateInfo*, const void*,
												   DescriptorPool*);
using PfnDestroyDescriptorPool = void(__stdcall*)(Device, DescriptorPool, const void*);
using PfnAllocateDescriptorSets = Result(__stdcall*)(Device, const DescriptorSetAllocateInfo*,
													 DescriptorSet*);
using PfnUpdateDescriptorSets = void(__stdcall*)(Device, uint32_t, const WriteDescriptorSet*, uint32_t,
												 const void*);
using PfnCreatePipelineLayout = Result(__stdcall*)(Device, const PipelineLayoutCreateInfo*, const void*,
												   PipelineLayout*);
using PfnDestroyPipelineLayout = void(__stdcall*)(Device, PipelineLayout, const void*);
using PfnCreateGraphicsPipelines = Result(__stdcall*)(Device, Pipeline, uint32_t,
													  const GraphicsPipelineCreateInfo*, const void*,
													  Pipeline*);
using PfnDestroyPipeline = void(__stdcall*)(Device, Pipeline, const void*);
using PfnCmdBindPipeline = void(__stdcall*)(CommandBuffer, uint32_t, Pipeline);
using PfnCmdBindDescriptorSets = void(__stdcall*)(CommandBuffer, uint32_t, PipelineLayout, uint32_t, uint32_t,
												  const DescriptorSet*, uint32_t, const uint32_t*);
using PfnCmdBindVertexBuffers = void(__stdcall*)(CommandBuffer, uint32_t, uint32_t, const Buffer*,
												 const DeviceSize*);
using PfnCmdDraw = void(__stdcall*)(CommandBuffer, uint32_t, uint32_t, uint32_t, uint32_t);
using PfnCmdPushConstants = void(__stdcall*)(CommandBuffer, PipelineLayout, Flags, uint32_t, uint32_t,
											 const void*);
using PfnCmdSetViewport = void(__stdcall*)(CommandBuffer, uint32_t, uint32_t, const Viewport*);
using PfnCmdSetScissor = void(__stdcall*)(CommandBuffer, uint32_t, uint32_t, const Rect2D*);
using PfnCmdCopyBufferToImage = void(__stdcall*)(CommandBuffer, Buffer, Image, uint32_t, uint32_t,
												 const BufferImageCopy*);
using PfnCmdCopyImageToBuffer = void(__stdcall*)(CommandBuffer, Image, uint32_t, Buffer, uint32_t,
												 const BufferImageCopy*);
using PfnCmdCopyImage = void(__stdcall*)(CommandBuffer, Image, uint32_t, Image, uint32_t, uint32_t,
										 const ImageCopy*);
using PfnCmdBeginRendering = void(__stdcall*)(CommandBuffer, const RenderingInfo*);
using PfnCmdEndRendering = void(__stdcall*)(CommandBuffer);
using PfnCreateQueryPool = Result(__stdcall*)(Device, const QueryPoolCreateInfo*, const void*, QueryPool*);
using PfnDestroyQueryPool = void(__stdcall*)(Device, QueryPool, const void*);
using PfnCmdResetQueryPool = void(__stdcall*)(CommandBuffer, QueryPool, uint32_t, uint32_t);
using PfnCmdWriteTimestamp = void(__stdcall*)(CommandBuffer, Flags, QueryPool, uint32_t);
using PfnGetQueryPoolResults = Result(__stdcall*)(Device, QueryPool, uint32_t, uint32_t, size_t, void*,
												  DeviceSize, Flags);

}
