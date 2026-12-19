// Dump raw listing for functions given in BF2MC_DISASM_ADDRS (comma-separated VAs).
// Optional BF2MC_OUT selects output file (default stdout).
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import java.io.PrintWriter;
import java.io.File;

public class DisasmAt extends GhidraScript {
    @Override
    public void run() throws Exception {
        String env = System.getenv("BF2MC_DISASM_ADDRS");
        if (env == null || env.isEmpty()) {
            println("DISASM_SKIP missing BF2MC_DISASM_ADDRS");
            return;
        }
        PrintWriter out = new PrintWriter(System.out);
        String outPath = System.getenv("BF2MC_OUT");
        if (outPath != null && !outPath.isEmpty()) {
            out = new PrintWriter(new File(outPath), "UTF-8");
        }
        Listing listing = currentProgram.getListing();
        for (String part : env.split(",")) {
            String s = part.trim();
            if (s.isEmpty()) continue;
            Address a = toAddr(s);
            Function f = getFunctionAt(a);
            if (f == null) f = getFunctionContaining(a);
            if (f == null) {
                String lenEnv = System.getenv("BF2MC_DISASM_LEN");
                if (lenEnv == null || lenEnv.isEmpty()) {
                    out.println("// no function at " + s);
                    continue;
                }
                int count = Integer.decode(lenEnv);
                out.println("// ===== linear @ " + a + " instructions=" + count + " =====");
                Instruction lin = listing.getInstructionAt(a);
                if (lin == null) {
                    disassemble(a);
                    lin = listing.getInstructionAt(a);
                }
                for (int k = 0; k < count && lin != null; k++) {
                    out.println(lin.getAddress() + "  " + lin.toString());
                    lin = lin.getNext();
                }
                out.println();
                continue;
            }
            out.println("// ===== " + f.getName() + " @ " + f.getEntryPoint() + " =====");
            Instruction ins = listing.getInstructionAt(f.getEntryPoint());
            Address end = f.getBody().getMaxAddress();
            while (ins != null && ins.getAddress().compareTo(end) <= 0) {
                out.println(ins.getAddress() + "  " + ins.toString());
                ins = ins.getNext();
            }
            out.println();
        }
        out.flush();
        if (outPath != null && !outPath.isEmpty()) {
            out.close();
            println("DISASM_DONE " + outPath);
        }
    }
}
