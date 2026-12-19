// Export function inventory, direct call graph, and cross-section (library) call maps.
// Output directory: $BF2MC_OUT (default: current directory).
// @category BF2MC
// @runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import java.io.File;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class ExportMaps extends GhidraScript {

    private static class Edge {
        long site; long target; String caller; String callee; String callerSec; String calleeSec;
    }

    private Map<Long, Function> byEntry = new HashMap<>();
    // Per function entry:
    //   outCallSites  — call instructions in its own body, direct *and* indirect;
    //                   0 is exactly the definition of a leaf.
    //   inCallSites   — edges that target it (how often it is called).
    //   distinctCallers — which functions call it, once each.
    // The export used to print the first two swapped, so functions_*.csv labelled
    // "call_sites" the number of incoming calls and "caller_sites" the outgoing
    // ones: leaves looked like functions nobody calls.
    private Map<Long, Integer> outCallSites = new HashMap<>();
    private Map<Long, Integer> inCallSites = new HashMap<>();
    private Map<Long, Set<Long>> distinctCallers = new HashMap<>();
    private Map<Long, Set<Long>> adjacency = new HashMap<>();
    private List<Edge> edges = new ArrayList<>();
    private Map<Long, int[]> fnStats = new HashMap<>(); // [instrCount, indirectCalls, size]

    @Override
    public void run() throws Exception {
        String outDir = System.getenv("BF2MC_OUT");
        if (outDir == null || outDir.isEmpty()) {
            outDir = ".";
        }
        Files.createDirectories(Paths.get(outDir));
        String secTag = System.getenv("BF2MC_TAG");
        if (secTag == null || secTag.isEmpty()) {
            secTag = "sp";
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();

        for (Function f : fm.getFunctions(true)) {
            byEntry.put(f.getEntryPoint().getOffset(), f);
        }
        println("functions: " + byEntry.size());

        int done = 0;
        for (Function f : fm.getFunctions(true)) {
            done++;
            if (done % 2000 == 0) {
                println("scan " + done);
                monitor.setMessage("scan " + done);
            }
            long caller = f.getEntryPoint().getOffset();
            String callerName = f.getName();
            String callerSec = sectionName(f.getEntryPoint());
            int instrCount = 0;
            int indirect = 0;
            Set<Long> out = adjacency.computeIfAbsent(caller, k -> new HashSet<>());
            InstructionIterator it = listing.getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                instrCount++;
                boolean isCall = ins.getFlowType().isCall();
                if (!isCall) {
                    continue;
                }
                // Counted before target resolution, so an indirect call still makes
                // the function non-leaf.
                outCallSites.merge(caller, 1, Integer::sum);
                boolean haveTarget = false;
                for (Reference ref : ins.getReferencesFrom()) {
                    if (!ref.getReferenceType().isCall()) {
                        continue;
                    }
                    Address to = ref.getToAddress();
                    if (to == null || !currentProgram.getMemory().contains(to)) {
                        continue;
                    }
                    long target = to.getOffset();
                    Function tf = byEntry.get(target);
                    String calleeName = tf != null ? tf.getName() : symbolicName(to);
                    String calleeSec = sectionName(to);
                    Edge e = new Edge();
                    e.site = ins.getAddress().getOffset();
                    e.target = target;
                    e.caller = callerName;
                    e.callee = calleeName;
                    e.callerSec = callerSec;
                    e.calleeSec = calleeSec;
                    edges.add(e);
                    out.add(target);
                    inCallSites.merge(target, 1, Integer::sum);
                    distinctCallers.computeIfAbsent(target, k -> new HashSet<>()).add(caller);
                    haveTarget = true;
                }
                if (!haveTarget) {
                    indirect++;
                }
            }
            fnStats.put(caller, new int[]{instrCount, indirect, (int) f.getBody().getNumAddresses()});
        }

        println("edges: " + edges.size());

        // functions.csv: call_sites = call instructions in the body (0 => leaf),
        // caller_sites = number of distinct functions that call it.
        try (PrintWriter w = new PrintWriter(new File(outDir, "functions_" + secTag + ".csv"), "UTF-8")) {
            w.println("addr,name,size_bytes,instructions,indirect_call_sites,call_sites,caller_sites,section");
            List<Function> fs = new ArrayList<>();
            for (Function f : fm.getFunctions(true)) {
                fs.add(f);
            }
            fs.sort(Comparator.comparingLong(f -> f.getEntryPoint().getOffset()));
            for (Function f : fs) {
                long a = f.getEntryPoint().getOffset();
                int[] st = fnStats.getOrDefault(a, new int[]{0, 0, 0});
                w.println(String.format("0x%08x,%s,%d,%d,%d,%d,%d,%s",
                        a, csv(f.getName()),                         st[2], st[0], st[1],
                        outCallSites.getOrDefault(a, 0),
                        distinctCallers.getOrDefault(a, new HashSet<>()).size(),
                        sectionName(f.getEntryPoint())));
            }
        }

        // calls.csv
        try (PrintWriter w = new PrintWriter(new File(outDir, "calls_" + secTag + ".csv"), "UTF-8")) {
            w.println("caller_addr,caller,caller_section,site,callee_addr,callee,callee_section");
            for (Edge e : edges) {
                w.println(String.format("0x%08x,%s,%s,0x%08x,0x%08x,%s,%s",
                        findFunctionStart(e.site), csv(e.caller), e.callerSec,
                        e.site, e.target, csv(e.callee), e.calleeSec));
            }
        }

        // lib calls: callee outside .text
        try (PrintWriter w = new PrintWriter(new File(outDir, "libcalls_" + secTag + ".csv"), "UTF-8")) {
            w.println("callee_addr,callee,callee_section,call_sites,callers");
            Map<Long, int[]> agg = new LinkedHashMap<>();
            Map<Long, Set<Long>> callersOf = new HashMap<>();
            for (Edge e : edges) {
                if (".text".equals(e.calleeSec) || e.calleeSec.startsWith(".")) {
                    continue;
                }
                agg.computeIfAbsent(e.target, k -> new int[1])[0]++;
                callersOf.computeIfAbsent(e.target, k -> new HashSet<>()).add(findFunctionStart(e.site));
            }
            List<Map.Entry<Long, int[]>> list = new ArrayList<>(agg.entrySet());
            list.sort((a, b) -> Integer.compare(b.getValue()[0], a.getValue()[0]));
            for (Map.Entry<Long, int[]> en : list) {
                long t = en.getKey();
                Function tf = byEntry.get(t);
                w.println(String.format("0x%08x,%s,%s,%d,%d",
                        t, csv(tf != null ? tf.getName() : symbolicName(toAddr(t))),
                        sectionName(toAddr(t)), en.getValue()[0],
                        callersOf.getOrDefault(t, new HashSet<>()).size()));
            }
        }

        // top callees overall
        try (PrintWriter w = new PrintWriter(new File(outDir, "hot_callees_" + secTag + ".csv"), "UTF-8")) {
            w.println("callee_addr,callee,section,call_sites,callers");
            Map<Long, Set<Long>> callersOf = new HashMap<>();
            for (Edge e : edges) {
                callersOf.computeIfAbsent(e.target, k -> new HashSet<>()).add(findFunctionStart(e.site));
            }
            List<Long> keys = new ArrayList<>(inCallSites.keySet());
            keys.sort((a, b) -> Integer.compare(inCallSites.get(b), inCallSites.get(a)));
            int n = Math.min(200, keys.size());
            for (int i = 0; i < n; i++) {
                long t = keys.get(i);
                Function tf = byEntry.get(t);
                w.println(String.format("0x%08x,%s,%s,%d,%d",
                        t, csv(tf != null ? tf.getName() : symbolicName(toAddr(t))),
                        sectionName(toAddr(t)), inCallSites.get(t),
                        callersOf.getOrDefault(t, new HashSet<>()).size()));
            }
        }

        // section summary
        try (PrintWriter w = new PrintWriter(new File(outDir, "sections_" + secTag + ".txt"), "UTF-8")) {
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                int fcount = 0;
                for (Function f : fm.getFunctions(true)) {
                    if (b.contains(f.getEntryPoint())) {
                        fcount++;
                    }
                }
                w.println(String.format("%-12s 0x%08x-0x%08x size=0x%x exec=%s write=%s functions=%d",
                        b.getName(), b.getStart().getOffset(), b.getEnd().getOffset(),
                        b.getSize(), b.isExecute(), b.isWrite(), fcount));
            }
            w.println("TOTAL_FUNCTIONS " + byEntry.size());
            w.println("TOTAL_EDGES " + edges.size());
        }

        // simple thunk detection: 1-2 instructions ending in a direct call/jump
        try (PrintWriter w = new PrintWriter(new File(outDir, "thunks_" + secTag + ".csv"), "UTF-8")) {
            w.println("thunk_addr,thunk_name,target_addr,target_name,section");
            for (Function f : fm.getFunctions(true)) {
                int n = 0;
                Instruction last = null;
                InstructionIterator it = listing.getInstructions(f.getBody(), true);
                while (it.hasNext()) {
                    last = it.next();
                    n++;
                }
                if (n >= 1 && n <= 2 && last != null && (last.getFlowType().isJump() || last.getFlowType().isCall())) {
                    for (Address t : last.getFlows()) {
                        Function tf = byEntry.get(t.getOffset());
                        w.println(String.format("0x%08x,%s,0x%08x,%s,%s",
                                f.getEntryPoint().getOffset(), csv(f.getName()),
                                t.getOffset(), csv(tf != null ? tf.getName() : symbolicName(t)),
                                sectionName(f.getEntryPoint())));
                        break;
                    }
                }
            }
        }

        // entry chain (BFS depth 4)
        String entryEnv = System.getenv("BF2MC_ENTRY");
        long entry = entryEnv != null && !entryEnv.isEmpty() ? Long.decode(entryEnv) : 0x110F4L;
        try (PrintWriter w = new PrintWriter(new File(outDir, "entry_chain_" + secTag + ".txt"), "UTF-8")) {
            w.println("ENTRY 0x" + Long.toHexString(entry) + " " +
                    (byEntry.containsKey(entry) ? byEntry.get(entry).getName() : "<not a function>"));
            Set<Long> seen = new HashSet<>();
            ArrayDeque<long[]> q = new ArrayDeque<>(); // {addr, depth}
            q.add(new long[]{entry, 0});
            seen.add(entry);
            while (!q.isEmpty()) {
                long[] cur = q.poll();
                if (cur[1] >= 4) {
                    continue;
                }
                Set<Long> kids = adjacency.getOrDefault(cur[0], new HashSet<>());
                List<Long> sorted = new ArrayList<>(kids);
                sorted.sort(Long::compare);
                for (long k : sorted) {
                    Function f = byEntry.get(k);
                    StringBuilder ind = new StringBuilder();
                    for (int i = 0; i <= cur[1]; i++) ind.append("  ");
                    w.println(ind + "0x" + String.format("%08x", k) + " " +
                            (f != null ? f.getName() : symbolicName(toAddr(k))) + " [" + sectionName(toAddr(k)) + "]");
                    if (seen.add(k)) {
                        q.add(new long[]{k, cur[1] + 1});
                    }
                }
            }
        }

        println("export done to " + outDir);
    }

    private long findFunctionStart(long addr) {
        Function f = getFunctionContaining(toAddr(addr));
        return f != null ? f.getEntryPoint().getOffset() : addr;
    }

    private String sectionName(Address a) {
        MemoryBlock b = currentProgram.getMemory().getBlock(a);
        return b != null ? b.getName() : "?";
    }

    private String symbolicName(Address a) {
        Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(a);
        return s != null ? s.getName() : String.format("sub_%08x", a.getOffset());
    }

    private String csv(String s) {
        if (s == null) return "";
        if (s.indexOf(',') >= 0 || s.indexOf('"') >= 0) {
            return '"' + s.replace("\"", "\"\"") + '"';
        }
        return s;
    }
}
