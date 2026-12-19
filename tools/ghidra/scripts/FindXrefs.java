// List references to given addresses and function callers (M6 recon).
// Usage: -postScript FindXrefs.java 0x438aa4 0x1c11b0 ...
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class FindXrefs extends GhidraScript {
  @Override
  public void run() throws Exception {
    for (String arg : getScriptArgs()) {
      Address a = toAddr(Long.decode(arg));
      println("=== refs to " + a);
      ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(a);
      int n = 0;
      while (it.hasNext() && n < 40) {
        Reference r = it.next();
        Address from = r.getFromAddress();
        Function f = getFunctionContaining(from);
        println(String.format("  from %s type=%s fn=%s",
            from, r.getReferenceType(), f == null ? "?" : f.getName() + " @" + f.getEntryPoint()));
        n++;
      }
      if (n == 0) println("  (none)");
    }
  }
}
