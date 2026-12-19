// Create functions at addresses that have no call reference (thread entries,
// indirect targets). Env BF2MC_ADDRS: comma-separated "<hex>[:name]".
// @category BF2MC
// @runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;

public class ForceFunction extends GhidraScript {
    @Override
    public void run() throws Exception {
        String spec = System.getenv("BF2MC_ADDRS");
        if (spec == null || spec.isEmpty()) {
            println("FORCE_SKIP no BF2MC_ADDRS");
            return;
        }
        for (String part : spec.split(",")) {
            String[] kv = part.trim().split(":");
            Address a = toAddr(Long.decode(kv[0].trim()));
            println("FORCE_CTX " + a + " block=" + getMemoryBlock(a)
                    + " exec=" + currentProgram.getMemory().getBlock(a).isExecute()
                    + " data=" + getDataAt(a)
                    + " sym=" + currentProgram.getSymbolTable().getPrimarySymbol(a));
            if ("1".equals(System.getenv("BF2MC_CLEAR")) && getDataAt(a) != null) {
                clearListing(a, a.add(15));
                println("FORCE_CLEARED " + a);
            }
            Disassembler dis = Disassembler.getDisassembler(currentProgram, monitor, null);
            AddressSetView set = dis.disassemble(a, null, true);
            Instruction ins = getInstructionAt(a);
            println("FORCE_DIS " + a + " bytes=" + set.getNumAddresses()
                    + " instr=" + (ins != null ? ins.toString() : "<none>"));
            Function f = getFunctionAt(a);
            if (f == null) {
                String name = kv.length > 1 ? kv[1] : ("FUN_forced_" + kv[0].trim());
                try {
                    f = createFunction(a, name);
                } catch (Exception e) {
                    println("FORCE_ERROR " + e.getMessage());
                }
            } else if (kv.length > 1 && f.getName().startsWith("FUN_")) {
                f.setName(kv[1], SourceType.IMPORTED);
            }
            long body = f != null ? f.getBody().getNumAddresses() : 0;
            println("FORCE " + a + " -> " + (f != null ? f.getName() : "<none>") + " body=" + body);
        }
    }
}
