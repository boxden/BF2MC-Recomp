// Scan all instructions for a scalar operand (e.g. a struct displacement).
// Env BF2MC_SCALAR: decimal or 0x-hex value.
// Env BF2MC_SCALAR_WRITE_ONLY=1 (optional): only instructions that write memory.
// @category BF2MC
// @runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;

public class ScanScalar extends GhidraScript {
    @Override
    public void run() throws Exception {
        String spec = System.getenv("BF2MC_SCALAR");
        if (spec == null) {
            println("SCAN_SKIP missing BF2MC_SCALAR");
            return;
        }
        long want = Long.decode(spec);
        boolean writeOnly = "1".equals(System.getenv("BF2MC_SCALAR_WRITE_ONLY"));
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        int n = 0;
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction ins = it.next();
            boolean hit = false;
            for (int op = 0; op < ins.getNumOperands() && !hit; op++) {
                for (Object o : ins.getOpObjects(op)) {
                    if (o instanceof Scalar && ((Scalar) o).getUnsignedValue() == want) {
                        hit = true;
                    }
                }
            }
            if (!hit) {
                continue;
            }
            String text = ins.toString();
            if (writeOnly && !(text.startsWith("MOV ") || text.startsWith("OR ")
                    || text.startsWith("AND ") || text.startsWith("ADD ")
                    || text.startsWith("XOR "))) {
                continue;
            }
            Function f = getFunctionContaining(ins.getAddress());
            println(String.format("SCAN %s %s%s", ins.getAddress(), text,
                    f == null ? "" : "  in " + f.getName() + " @" + f.getEntryPoint()));
            n++;
        }
        println("SCAN_DONE hits=" + n);
    }
}
