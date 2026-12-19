// Decompile functions at given addresses and append to BF2MC_OUT.
// Env BF2MC_DECOMP_ADDRS: comma-separated hex addresses (function entry or inside a function).
// Addresses that Ghidra does not know as functions (vtable-only entries) get a function
// created at them. Each resolved function is emitted once per run.
// @category BF2MC
// @runtime Java

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.LinkedHashSet;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class DecompileAt extends GhidraScript {
    @Override
    public void run() throws Exception {
        String spec = System.getenv("BF2MC_DECOMP_ADDRS");
        String out = System.getenv("BF2MC_OUT");
        if (spec == null || out == null) {
            println("DECOMP_SKIP missing BF2MC_DECOMP_ADDRS/BF2MC_OUT");
            return;
        }
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        Set<Address> done = new LinkedHashSet<Address>();
        try (PrintWriter w = new PrintWriter(new FileWriter(out, true))) {
            for (String part : spec.split(",")) {
                Address a = toAddr(Long.decode(part.trim()));
                Function f = getFunctionAt(a);
                if (f == null) {
                    f = getFunctionContaining(a);
                }
                if (f == null) {
                    try {
                        f = createFunction(a, null);
                    } catch (Exception e) {
                        w.println("// cannot create function at " + a + ": " + e);
                        continue;
                    }
                    if (f == null) {
                        w.println("// no function at " + a);
                        continue;
                    }
                    println("DECOMP_CREATED " + f.getEntryPoint());
                }
                if (!done.add(f.getEntryPoint())) {
                    continue;
                }
                DecompileResults res = ifc.decompileFunction(f, 120, monitor);
                w.println("// ===== " + f.getName() + " @ " + f.getEntryPoint()
                          + " size=" + f.getBody().getNumAddresses() + " =====");
                if (res != null && res.decompileCompleted()) {
                    w.println(res.getDecompiledFunction().getC());
                } else {
                    w.println("// decompile failed: " + (res != null ? res.getErrorMessage() : "null"));
                }
                w.println();
            }
        } finally {
            ifc.dispose();
        }
        println("DECOMP_DONE " + out);
    }
}
