// Disassemble address ranges.
// Env BF2MC_DUMP: comma-separated "start-end" hex ranges.
// @category BF2MC
// @runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class DumpRange extends GhidraScript {
    @Override
    public void run() throws Exception {
        String spec = System.getenv("BF2MC_DUMP");
        if (spec == null) {
            println("DUMP_SKIP missing BF2MC_DUMP");
            return;
        }
        for (String part : spec.split(",")) {
            String[] se = part.trim().split("-");
            Address start = toAddr(Long.decode(se[0]));
            Address end = toAddr(Long.decode(se[1]));
            println("DUMP " + start + ".." + end);
            InstructionIterator it = currentProgram.getListing().getInstructions(start, true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                if (ins.getAddress().compareTo(end) > 0) break;
                println("  " + ins.getAddress() + "  " + ins.toString());
            }
        }
    }
}
