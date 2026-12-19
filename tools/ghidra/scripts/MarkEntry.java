// Mark the XBE entry point (from tools/scripts/xbe.py: raw ^ 0xA8FC57AB),
// create its function and register it as an external entry point.
// @category BF2MC
// @runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class MarkEntry extends GhidraScript {
    @Override
    public void run() throws Exception {
        long entry = 0x110F4L;
        String override = System.getenv("BF2MC_ENTRY");
        if (override != null && !override.isEmpty()) {
            entry = Long.decode(override);
        }
        Address ep = toAddr(entry);
        disassemble(ep);
        Function f = getFunctionAt(ep);
        if (f == null) {
            f = createFunction(ep, "XbeEntry_0x" + Long.toHexString(entry));
        }
        else if (f.getName().startsWith("FUN_")) {
            f.setName("XbeEntry_0x" + Long.toHexString(entry), ghidra.program.model.symbol.SourceType.IMPORTED);
        }
        currentProgram.getSymbolTable().addExternalEntryPoint(ep);
        println("ENTRY_MARKED 0x" + Long.toHexString(entry) + " function=" + (f != null ? f.getName() : "<none>"));
    }
}
