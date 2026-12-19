// Print references to given addresses, with containing function.
// Env BF2MC_XREF_ADDRS: comma-separated hex addresses.
// @category BF2MC
// @runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class XrefsTo extends GhidraScript {
    @Override
    public void run() throws Exception {
        String spec = System.getenv("BF2MC_XREF_ADDRS");
        if (spec == null) {
            println("XREF_SKIP missing BF2MC_XREF_ADDRS");
            return;
        }
        for (String part : spec.split(",")) {
            Address a = toAddr(Long.decode(part.trim()));
            println("XREF " + a);
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(a);
            int n = 0;
            while (it.hasNext()) {
                Reference r = it.next();
                Address from = r.getFromAddress();
                Function f = getFunctionContaining(from);
                println("  <- " + from + " " + r.getReferenceType()
                        + (f != null ? " in " + f.getName() + " @" + f.getEntryPoint() : ""));
                n++;
            }
            println("  count=" + n);
        }
    }
}
