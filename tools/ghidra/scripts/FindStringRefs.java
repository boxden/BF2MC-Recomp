// Find string references and their containing functions (M6 input recon).
// Usage: -postScript FindStringRefs.java <needle> [<needle> ...]
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class FindStringRefs extends GhidraScript {
  @Override
  public void run() throws Exception {
    String[] needles = getScriptArgs();
    Memory mem = currentProgram.getMemory();
    for (String needle : needles) {
      byte[] pat = needle.getBytes("US-ASCII");
      println("=== " + needle);
      for (MemoryBlock block : mem.getBlocks()) {
        if (!block.isInitialized() || !block.isLoaded()) continue;
        Address start = block.getStart();
        long size = block.getSize();
        byte[] buf = new byte[(int) Math.min(size, 0x800000)];
        int read = mem.getBytes(start, buf, 0, buf.length);
        for (int i = 0; i + pat.length <= read; i++) {
          boolean hit = true;
          for (int k = 0; k < pat.length; k++) {
            if (buf[i + k] != pat[k]) { hit = false; break; }
          }
          if (!hit) continue;
          Address va = start.add(i);
          println(String.format("  str @ %s (%s)", va, block.getName()));
          ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(va);
          int n = 0;
          while (it.hasNext() && n < 12) {
            Reference r = it.next();
            Address from = r.getFromAddress();
            Function f = getFunctionContaining(from);
            println(String.format("    ref from %s type=%s fn=%s %s", from, r.getReferenceType(),
                f == null ? "?" : f.getName(),
                f == null ? "" : f.getEntryPoint().toString()));
            n++;
          }
        }
      }
    }
  }
}
