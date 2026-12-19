// Scan MOV instructions writing [reg + offset], optionally only an immediate.
// Env BF2MC_FIELD = comma-separated hex offsets.
// Env BF2MC_IMM (optional) = immediate value the source operand must equal.
// @category BF2MC
// @runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;

public class ScanFieldWrites extends GhidraScript {
    private static boolean hasScalar(Instruction ins, int operand, long value) {
        for (Object obj : ins.getOpObjects(operand)) {
            if (obj instanceof Scalar && ((Scalar) obj).getUnsignedValue() == value) {
                return true;
            }
        }
        return false;
    }

    @Override
    public void run() throws Exception {
        String spec = System.getenv("BF2MC_FIELD");
        if (spec == null) {
            println("SCAN_SKIP missing BF2MC_FIELD");
            return;
        }
        long[] fields = new long[16];
        int fieldCount = 0;
        for (String part : spec.split(",")) {
            fields[fieldCount++] = Long.parseLong(part.trim().replace("0x", ""), 16);
        }
        String immSpec = System.getenv("BF2MC_IMM");
        long immFilter = immSpec == null ? -1 : Long.parseLong(immSpec.trim().replace("0x", ""), 16);
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext()) {
            Function f = functions.next();
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                if (!ins.getMnemonicString().startsWith("MOV")) {
                    continue;
                }
                if (ins.getNumOperands() < 2) {
                    continue;
                }
                String op0 = ins.getDefaultOperandRepresentation(0);
                if (!op0.contains("[")) {
                    continue;
                }
                boolean fieldHit = false;
                for (int i = 0; i < fieldCount; i++) {
                    if (hasScalar(ins, 0, fields[i])) {
                        fieldHit = true;
                        break;
                    }
                }
                if (!fieldHit) {
                    continue;
                }
                if (immFilter >= 0 && !hasScalar(ins, 1, immFilter)) {
                    continue;
                }
                Address a = ins.getAddress();
                println("WRITE " + f.getEntryPoint() + " " + f.getName() + " @" + a + " : " + ins);
            }
        }
        println("SCAN_DONE");
    }
}
