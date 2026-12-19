// Host-driven native UI dispatch for the SP front-end (debug runs only).
// Replaces external window-message key emulation: the requested screen node is
// activated by calling the engine's own node-switch function on the guest
// thread, so the game performs the same work it does for a real menu choice.
//
// Evidence (source_code/02_ghidra/decomp/apt_sp.c, EV-0122):
//   * 0x000FCAB0 string hash h = 0x12D39BE; h = h*0x1F ^ c; return (h>>16)^(h<<16)
//   * 0x00444718 screenManager singleton (loaded into ecx before every goto, 0x001DD816)
//   * 0x0042FA20 current screen node; +4 active flag, +8 node id (hash)
//   * 0x0042FA18 node registry; 0x001DF5C0 (thiscall, ecx=registry, arg=node id, ret 4)
//     walks its child list and returns the node whose +8 id matches, else 0
//   * 0x001C8C80 goto-node: ecx = screenManager, arg = node id hash — 61 direct
//     call sites in the game, e.g. 0x001C1DDF "CampaignScreenNode",
//     0x001DD82E "PauseMenuLWScreenNode"; it starts with the same registry lookup,
//     so an id the lookup rejects would dereference null inside it
//   * 0x001C76C0 current-node test: currentNode->id == hash
namespace ui {

// Enables the dispatcher; without it tick() stays inert, so normal runs are
// unaffected. Set from --ui-goto/--ui-probe in src/main.cpp.
void set_enabled(bool enabled);

// Debug runs (--dump-on-node): dump the next few frames that present this node,
// so short-lived popups are captured without a wall-clock guess.
void set_dump_node(unsigned int node_id);

// Debug runs (--ui-dialog): raise one of the engine's own popups and fill it
// through ShowMessage (0x001C6850), the same pair the memory-card callback
// uses. The engine's addPopupAtTop (0x001C8A10) needs the node to be registered
// already, so the call is deferred until the front-end has one up.
void request_dialog(const char* node_name);

// Debug runs (--force-autosave): a save slot written by the engine carries the
// profile's autosave flag at [profile+0x35]; a hand-made SaveMeta does not, so
// CampaignScreenNode would take the "Autosave Disabled" branch (0x001C14A0).
// Set the same flag before the node switch to exercise the real save prompt.
void set_force_autosave(bool enable);

// Queue a node switch by the node name from border\Menus\fe_last.txt (EV-0049).
// The call is executed on the guest thread at the next controller poll.
void request_goto(const char* node_name);

// Called from the guest thread (XInputGetState hook). No-op when nothing is queued.
void tick();

// Engine hash of a node name; matches 0x000FCAB0 for ASCII names.
unsigned int node_hash(const char* name);

struct Stats {
  unsigned int ticks = 0;
  unsigned int applied = 0;
  unsigned int node_changes = 0;
  unsigned int held = 0;  // polls where the node was not registered yet
};

Stats& stats();

}  // namespace ui
