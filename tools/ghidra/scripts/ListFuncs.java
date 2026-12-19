// List functions whose name matches a literal substring.
// Env BF2MC_FILTER (case-insensitive substring), optional BF2MC_LIMIT.
// @category BF2MC
// @runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class ListFuncs extends GhidraScript {
    @Override
    public void run() throws Exception {
        String filter = System.getenv("BF2MC_FILTER");
        if (filter == null) {
            println("LIST_SKIP missing BF2MC_FILTER");
            return;
        }
        String limitText = System.getenv("BF2MC_LIMIT");
        int limit = limitText != null ? Integer.parseInt(limitText) : 200;
        String needle = filter.toLowerCase();
        int count = 0;
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext() && count < limit) {
            Function f = it.next();
            if (f.getName().toLowerCase().contains(needle)) {
                println("FUNC " + f.getEntryPoint() + " size=" + f.getBody().getNumAddresses()
                        + " " + f.getName());
                count++;
            }
        }
        println("LIST_TOTAL " + count);
    }
}
