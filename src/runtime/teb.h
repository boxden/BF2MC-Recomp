#pragma once

#include <cstdint>

namespace teb {

struct Context {
	uint32_t tls_base = 0;
	uint32_t tls_top = 0;
	uint32_t obj20 = 0;
	uint32_t teb28 = 0;
	uint8_t irql = 0;
	uint32_t saved[8] = {};
	bool installed = false;
};

Context* create(uint32_t tls_size);

void install(Context* ctx);

void restore(Context* ctx);

class HostScope {
public:
	HostScope();
	~HostScope();
	HostScope(const HostScope&) = delete;
	HostScope& operator=(const HostScope&) = delete;

private:
	Context* ctx_ = nullptr;
	bool active_ = false;
};

class GuestScope {
public:
	GuestScope();
	~GuestScope();
	GuestScope(const GuestScope&) = delete;
	GuestScope& operator=(const GuestScope&) = delete;

private:
	Context* ctx_ = nullptr;
	bool active_ = false;
};

uint8_t current_irql();
void set_irql(uint8_t value);

uint32_t current_teb_base();

}
