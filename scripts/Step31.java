// Collect only ordinary application and zlib windows from the Step 30 Windows project.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.util.*;
import com.google.gson.*;

public class Step31 extends GhidraScript {
    private final JsonArray functions = new JsonArray();
    private final JsonArray windows = new JsonArray();
    private final DecompInterface decompiler = new DecompInterface();

    private AddressSet decode(long start, long last) {
        var text = currentProgram.getMemory().getBlock(".text");
        if (!text.contains(toAddr(start)) || !text.contains(toAddr(last))) {
            throw new IllegalArgumentException("Outside .text");
        }
        var span = new AddressSet(toAddr(start), toAddr(last));
        new DisassembleCommand(toAddr(start), span, true).applyTo(currentProgram, monitor);
        return span;
    }

    private JsonArray instructions(AddressSet span, boolean transfersOnly) {
        JsonArray rows = new JsonArray();
        for (var instruction : currentProgram.getListing().getInstructions(span, true)) {
            if (transfersOnly && !instruction.getFlowType().isCall()) continue;
            rows.add(instruction.getAddress() + " " + instruction);
        }
        return rows;
    }

    public void run() throws Exception {
        var output = Path.of(getScriptArgs()[0]);
        if (!currentProgram.getExecutableSHA256().equalsIgnoreCase(
            "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7")) {
            throw new IllegalArgumentException("Unexpected project image");
        }
        // Install only the documented ordinary-function entry points in the transient listing.
        long[][] ranges = {{0x44d0e0,0x44d1b5},{0x457d40,0x458137},{0x458170,0x4581f8},
                           {0x457c30,0x457d3f},{0x44da80,0x44da9a},{0x41d920,0x41d94c},{0x45b230,0x45b35f}};
        for (long[] r : ranges) {
            decode(r[0],r[1]);
            if (getFunctionAt(toAddr(r[0])) == null) createFunction(toAddr(r[0]),null);
        }
        // Isolated basic blocks: no attempts to follow indirect transfers.
        long[][] snippets = {{0x40d580,0x40d59b},{0x449670,0x449689},
            {0x47d39d,0x47d3a1},{0x40e6ec,0x40e76a},{0x40e76b,0x40e7db},
            {0x40e810,0x40e8a6},{0x449b40,0x449b45},{0x449940,0x449945},
            {0x40d5a0,0x40d5be},{0x44969a,0x44969d},{0x457e8b,0x457e8f},
            {0x457ecf,0x457ed3},{0x404634,0x40463a},{0x40464e,0x40465b}};
        for (long[] r : snippets) {
            var span = decode(r[0],r[1]);
            var row = new JsonObject();
            row.addProperty("start",toAddr(r[0]).toString());
            row.add("listing",instructions(span,false));
            windows.add(row);
        }
        decompiler.openProgram(currentProgram);
        try {
            for (long[] r : ranges) {
                var f = getFunctionAt(toAddr(r[0]));
                var row = new JsonObject();
                row.addProperty("entry",f.getEntryPoint().toString());
                row.addProperty("body",f.getBody().toString());
                var refs = new JsonArray();
                for (var ref : getReferencesTo(f.getEntryPoint()))
                    refs.add(ref.getFromAddress()+" "+ref.getReferenceType());
                row.add("incoming",refs);
                row.add("calls",instructions(new AddressSet(f.getBody()),true));
                var res = decompiler.decompileFunction(f,30,monitor);
                row.addProperty("decompiler_message",res.getErrorMessage());
                if (res.decompileCompleted()) {
                    row.addProperty("inferred_signature",res.getDecompiledFunction().getSignature());
                    row.addProperty("pseudocode",res.getDecompiledFunction().getC());
                }
                functions.add(row);
            }
        } finally { decompiler.dispose(); }
        var report = new JsonObject();
        report.add("functions",functions);
        report.add("windows",windows);
        Files.writeString(output,new GsonBuilder().setPrettyPrinting().create().toJson(report));
        println("Captured "+functions.size()+" ordinary functions and "+windows.size()+" code windows");
    }
}
