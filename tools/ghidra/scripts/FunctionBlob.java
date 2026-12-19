// Dump one self-contained blob per guest function: decompiled C, linear
// disassembly, and the exact machine-code bytes with their SHA-256.
//
// The byte array is the ground truth of the recomp cycle (EV-0245): the C++
// reconstruction embeds the same bytes and asserts their CRC-32 at compile
// time, and tools/scripts/recomp.py compares them with game/Default.xbe.
//
// Env:
//   BF2MC_DECOMP_ADDRS  comma-separated hex addresses (entry or inside a function)
//   BF2MC_BLOB_DIR      output directory; per function it receives
//                       <ghidra_name>.c, <ghidra_name>.asm.txt, <ghidra_name>.meta.txt
// @category BF2MC
// @runtime Java

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.security.MessageDigest;
import java.util.LinkedHashSet;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class FunctionBlob extends GhidraScript {
    @Override
    public void run() throws Exception {
        String spec = System.getenv("BF2MC_DECOMP_ADDRS");
        String dir = System.getenv("BF2MC_BLOB_DIR");
        if (spec == null || dir == null) {
            println("BLOB_SKIP missing BF2MC_DECOMP_ADDRS/BF2MC_BLOB_DIR");
            return;
        }
        File out = new File(dir);
        if (!out.isDirectory() && !out.mkdirs()) {
            println("BLOB_FAIL cannot create " + dir);
            return;
        }

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        Set<Address> done = new LinkedHashSet<Address>();
        try {
            for (String part : spec.split(",")) {
                Address a = toAddr(Long.decode(part.trim()));
                Function f = getFunctionAt(a);
                if (f == null) {
                    f = getFunctionContaining(a);
                }
                if (f == null) {
                    try {
                        f = createFunction(a, null);
                    } catch (Exception e) {
                        println("BLOB_FAIL cannot create function at " + a + ": " + e);
                        continue;
                    }
                    if (f == null) {
                        println("BLOB_FAIL no function at " + a);
                        continue;
                    }
                    println("BLOB_CREATED " + f.getEntryPoint());
                }
                if (!done.add(f.getEntryPoint())) {
                    continue;
                }
                writeBlob(ifc, f, out);
            }
        } finally {
            ifc.dispose();
        }
        println("BLOB_DONE " + dir);
    }

    private void writeBlob(DecompInterface ifc, Function f, File dir) throws Exception {
        String name = f.getName();
        // Ghidra names a C++ constructor `??0exception@@QAE@XZ` or an operator `operator<<`,
        // and `?`, `@`, `<`, `>` are illegal in a Windows file name, so the blob could not be
        // written at all (FileNotFoundException from PrintWriter). The stem is sanitised and
        // the real name stays in `name=` and in the header of every blob file.
        String stem = stemOf(name);
        // The body may skip alignment padding between a forward jump and its
        // target (e.g. FUN_00107580: 7+3 padding bytes), so the byte record must
        // cover the whole address span, not just the instruction addresses.
        long bodyAddresses = f.getBody().getNumAddresses();
        long span = f.getBody().getMaxAddress().subtract(f.getBody().getMinAddress()) + 1;
        int size = (int) span;
        Address entry = f.getEntryPoint();

        byte[] bytes = new byte[size];
        int read = 0;
        Address at = entry;
        while (read < size) {
            int n = currentProgram.getMemory().getBytes(at, bytes, read, size - read);
            if (n <= 0) {
                println("BLOB_WARN " + name + " unreadable at " + at);
                break;
            }
            read += n;
            at = at.add(n);
        }
        if (read != size) {
            byte[] shorter = new byte[read];
            System.arraycopy(bytes, 0, shorter, 0, read);
            bytes = shorter;
            size = read;
        }

        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);

        StringBuilder meta = new StringBuilder();
        meta.append("name=").append(name).append('\n');
        meta.append("entry=0x").append(String.format("%08x", entry.getOffset())).append('\n');
        meta.append("size=").append(size).append('\n');
        meta.append("size_addresses=").append(bodyAddresses).append('\n');
        meta.append("contiguous=").append(bodyAddresses == size ? 1 : 0).append('\n');
        meta.append("sha256=").append(hex(digest)).append('\n');
        meta.append("bytes=");
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) {
                meta.append(' ');
            }
            meta.append(String.format("%02x", bytes[i] & 0xFF));
        }
        meta.append('\n');
        try (PrintWriter w = new PrintWriter(new FileWriter(new File(dir, stem + ".meta.txt")))) {
            w.print(meta);
        }

        StringBuilder asm = new StringBuilder();
        asm.append("; ").append(name).append(" @ 0x")
           .append(String.format("%08x", entry.getOffset())).append(" size=").append(size).append('\n');
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            asm.append(String.format("%08x  %-32s %s%n",
                    ins.getAddress().getOffset(), hex(ins.getBytes()), ins.toString()));
        }
        try (PrintWriter w = new PrintWriter(new FileWriter(new File(dir, stem + ".asm.txt")))) {
            w.print(asm);
        }

        DecompileResults res = ifc.decompileFunction(f, 120, monitor);
        try (PrintWriter w = new PrintWriter(new FileWriter(new File(dir, stem + ".c")))) {
            w.println("// ===== " + name + " @ " + entry + " size=" + size + " =====");
            if (res != null && res.decompileCompleted()) {
                w.println(res.getDecompiledFunction().getC());
            } else {
                w.println("// decompile failed: " + (res != null ? res.getErrorMessage() : "null"));
            }
        }
        println("BLOB_OK " + name + " va=0x" + String.format("%08x", entry.getOffset()) + " size=" + size);
    }

    /** A file-name-safe stem: every character outside [A-Za-z0-9_] becomes `_`. */
    private static String stemOf(String name) {
        StringBuilder sb = new StringBuilder(name.length());
        for (int i = 0; i < name.length() && sb.length() < 120; i++) {
            char c = name.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '_';
            sb.append(ok ? c : '_');
        }
        return sb.toString();
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte v : b) {
            sb.append(String.format("%02x", v & 0xFF));
        }
        return sb.toString();
    }
}
