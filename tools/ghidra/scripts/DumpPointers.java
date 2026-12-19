// Dump dwords in a range as pointers, resolving each to a function/thunk name.
// Env BF2MC_PTR_RANGE: "start-end" hex, may be repeated comma-separated.
// Env BF2MC_PTR_BASE (optional): VA added to slot indexes printed (vtable base).
// @category BF2MC
// @runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;

public class DumpPointers extends GhidraScript {
    @Override
    public void run() throws Exception {
        String spec = System.getenv("BF2MC_PTR_RANGE");
        if (spec == null) {
            println("PTR_SKIP missing BF2MC_PTR_RANGE");
            return;
        }
        String baseEnv = System.getenv("BF2MC_PTR_BASE");
        long base = baseEnv == null ? -1 : Long.decode(baseEnv);
        Memory mem = currentProgram.getMemory();
        for (String part : spec.split(",")) {
            String[] se = part.trim().split("-");
            Address start = toAddr(Long.decode(se[0]));
            Address end = toAddr(Long.decode(se[1]));
            println("PTR " + start + ".." + end);
            for (long va = start.getOffset(); va + 3 <= end.getOffset(); va += 4) {
                Address a = toAddr(va);
                int v = mem.getInt(a);
                String name = "";
                long t = v & 0xFFFFFFFFL;
                if (t >= 0x10000 && t < 0x800000) {
                    Address ta = toAddr(t);
                    Function f = getFunctionAt(ta);
                    if (f == null) {
                        f = getFunctionContaining(ta);
                    }
                    name = f == null ? "??" : f.getName() + " @" + f.getEntryPoint();
                }
                String slot = base < 0 ? "" : String.format(" slot=+0x%X", va - base);
                println(String.format("  %s = %08X%s %s", a, v, slot, name));
            }
        }
        println("PTR_DONE");
    }
}
