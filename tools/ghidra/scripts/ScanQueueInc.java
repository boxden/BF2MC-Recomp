// Find functions that increment a dword at [reg+disp] (queue count) and also
// reference [sameReg+disp2] (queue array). Env BF2MC_DISP_A/B (default 0x34/0x38).
// @category BF2MC
// @runtime Java

import java.util.LinkedHashMap;
import java.util.Map;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class ScanQueueInc extends GhidraScript {
    @Override
    public void run() throws Exception {
        String sa = "0x" + Long.toHexString(
                Long.decode(System.getenv().getOrDefault("BF2MC_DISP_A", "0x34")));
        String sb = "0x" + Long.toHexString(
                Long.decode(System.getenv().getOrDefault("BF2MC_DISP_B", "0x38")));
        String patA = "[" + sa;
        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        while (fit.hasNext()) {
            Function f = fit.next();
            Map<String, StringBuilder> inc = new LinkedHashMap<>();
            Map<String, Boolean> arr = new LinkedHashMap<>();
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                String s = ins.toString();
                if (s.matches("INC dword ptr \\[[A-Z0-9]+ \\+ " + sa + "\\]")
                        || s.matches("ADD dword ptr \\[[A-Z0-9]+ \\+ " + sa + "\\],0x1")) {
                    int b = s.indexOf('[') + 1;
                    String reg = s.substring(b, s.indexOf(' ', b));
                    inc.computeIfAbsent(reg, k -> new StringBuilder())
                            .append("    INC ").append(ins.getAddress()).append("  ").append(s)
                            .append('\n');
                }
                if (s.contains("+ " + sb + "]")) {
                    int b = s.indexOf('[') + 1;
                    if (b > 0 && b < s.length()) {
                        int sp = s.indexOf(' ', b);
                        if (sp > b) {
                            arr.put(s.substring(b, sp), true);
                        }
                    }
                }
            }
            for (String reg : inc.keySet()) {
                if (!arr.containsKey(reg)) continue;
                println("QI " + f.getName() + " @" + f.getEntryPoint() + " reg=" + reg);
                print(inc.get(reg).toString());
            }
        }
    }
}
