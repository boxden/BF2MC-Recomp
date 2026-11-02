namespace ui {

void set_enabled(bool enabled);
void request_goto(const char* node_name);
void tick();

unsigned int node_hash(const char* name);

struct Stats {
	unsigned int ticks = 0;
	unsigned int applied = 0;
	unsigned int node_changes = 0;
	unsigned int held = 0;
};

Stats& stats();

}
