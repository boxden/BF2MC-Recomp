// Print basic facts about the loaded program (loader sanity check).
// @category BF2MC
// @runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.mem.MemoryBlock;
import java.io.PrintWriter;

public class XbeInfo extends GhidraScript {
    @Override
    public void run() throws Exception {
        String outPath = System.getenv("BF2MC_INFO_OUT");
        PrintWriter out = outPath != null ? new PrintWriter(outPath, "UTF-8") : new PrintWriter(System.out, true);

        emit(out, "PROGRAM " + currentProgram.getName());
        emit(out, "EXEC_FORMAT " + currentProgram.getExecutableFormat());
        emit(out, "LANGUAGE " + currentProgram.getLanguageID());
        emit(out, "IMAGE_BASE " + currentProgram.getImageBase());

        for (Address a : currentProgram.getSymbolTable().getExternalEntryPointIterator()) {
            emit(out, "ENTRY 0x" + a.toString());
        }
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            emit(out, String.format("BLOCK %s 0x%s-0x%s size=0x%x init=%s exec=%s write=%s",
                    block.getName(), block.getStart(), block.getEnd(), block.getSize(),
                    block.isInitialized(), block.isExecute(), block.isWrite()));
        }
        FunctionManager fm = currentProgram.getFunctionManager();
        emit(out, "FUNCTION_COUNT " + fm.getFunctionCount());
        int named = 0;
        for (Function f : fm.getFunctions(true)) {
            if (!f.getName().startsWith("FUN_") && !f.getName().startsWith("LAB_")) {
                named++;
            }
        }
        emit(out, "NAMED_FUNCTION_COUNT " + named);
        if (outPath != null) {
            out.close();
        }
    }

    private void emit(PrintWriter out, String s) {
        out.println(s);
    }
}
