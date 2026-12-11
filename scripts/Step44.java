// Collect only the ordinary framed read, refill callback and XOR loop from the Step 30 Windows project.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.util.*;
import com.google.gson.*;

public class Step44 extends GhidraScript {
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
        long[][] ranges = {{0x446d50,0x446d71},{0x44d000,0x44d007},{0x44d360,0x44d3dd},
                           {0x40df90,0x40dfce},{0x44d0e0,0x44d1b5},{0x44d210,0x44d220},
                           {0x44e510,0x44e585},{0x44e5b0,0x44e62c},{0x44e4e0,0x44e50f}};
        for (long[] r : ranges) {
            decode(r[0],r[1]);
            if (getFunctionAt(toAddr(r[0])) == null) createFunction(toAddr(r[0]),null);
        }
        // Isolated basic blocks: no attempts to follow indirect transfers.
        long[][] snippets = {{0x47d290,0x47d2a6},{0x47d2b7,0x47d2c5},{0x47d2ce,0x47d2dc},
            {0x47d2e9,0x47d2f8},{0x47d309,0x47d328},{0x47d339,0x47d34b},
            {0x47d358,0x47d379},{0x47d37e,0x47d3a1},{0x47d3a6,0x47d3ac},
            {0x44d010,0x44d015},{0x447140,0x447145},{0x447240,0x44724b},
            {0x447253,0x4472d5},{0x446c90,0x446d17},{0x44d360,0x44d3dd},
            {0x40df90,0x40dfce},{0x44d110,0x44d16a},{0x443f69,0x443fa2},
            {0x4313d4,0x4313f8},{0x44d230,0x44d235},{0x41df70,0x41df8f}};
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

