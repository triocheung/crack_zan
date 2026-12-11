// Step 33: ordinary text-buffer ownership and 00421E90/00421EB0 classification.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.nio.file.*;
import com.google.gson.*;

public class Step33 extends GhidraScript {
    private final DecompInterface dec = new DecompInterface();

    private JsonObject functionRow(Function function) throws Exception {
        JsonObject row = new JsonObject();
        if (function == null) { row.addProperty("missing", true); return row; }
        row.addProperty("entry", function.getEntryPoint().toString());
        row.addProperty("body", function.getBody().toString());
        row.addProperty("signature", function.getSignature().getPrototypeString());
        row.addProperty("parameter_count", function.getParameterCount());
        row.addProperty("return_type", function.getReturnType() == null ? null : function.getReturnType().getName());
        JsonArray incoming = new JsonArray();
        for (Reference ref : getReferencesTo(function.getEntryPoint()))
            incoming.add(ref.getFromAddress()+" "+ref.getReferenceType());
        row.add("incoming_references", incoming);
        JsonArray callers = new JsonArray();
        for (Function f : function.getCallingFunctions(monitor)) callers.add(f.getEntryPoint().toString());
        row.add("calling_functions", callers);
        JsonArray callees = new JsonArray();
        for (Function f : function.getCalledFunctions(monitor)) callees.add(f.getEntryPoint().toString());
        row.add("called_functions", callees);
        JsonArray instructions = new JsonArray();
        for (var i : currentProgram.getListing().getInstructions(function.getBody(), true)) {
            String s = i.toString();
            if (i.getFlowType().isCall() || i.getFlowType().isJump()
                || s.toUpperCase().contains("MALLOC") || s.toUpperCase().contains("FREE")
                || s.contains("[EBX") || s.contains("[ESI") || s.contains("[EDI")
                || s.contains("[ECX") || s.contains("[EDX")) {
                instructions.add(i.getAddress()+" "+s);
            }
        }
        row.add("key_instructions", instructions);
        var result = dec.decompileFunction(function, 45, monitor);
        row.addProperty("decompiler_message", result.getErrorMessage());
        if (result.decompileCompleted()) {
            row.addProperty("inferred_signature", result.getDecompiledFunction().getSignature());
            row.addProperty("pseudocode", result.getDecompiledFunction().getC());
        }
        return row;
    }

    private JsonObject window(long start, long end) {
        var span = new AddressSet(toAddr(start), toAddr(end));
        new DisassembleCommand(toAddr(start), span, true).applyTo(currentProgram, monitor);
        JsonObject row = new JsonObject();
        row.addProperty("start", toAddr(start).toString());
        row.addProperty("end", toAddr(end).toString());
        JsonArray instructions = new JsonArray();
        for (var i : currentProgram.getListing().getInstructions(span,true))
            instructions.add(i.getAddress()+" "+i);
        row.add("listing", instructions);
        return row;
    }

    public void run() throws Exception {
        var output = Path.of(getScriptArgs()[0]);
        if (!currentProgram.getExecutableSHA256().equalsIgnoreCase(
            "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7"))
            throw new IllegalArgumentException("Unexpected project image");

        long[][] ranges = {
            {0x421e90,0x421ea3},{0x421eb0,0x421f80},{0x421f80,0x422020},
            {0x41c230,0x41c2d0},{0x41c2d0,0x41c2fa},{0x421df70,0x421df80},
            {0x44d0e0,0x44d1b7},{0x457d40,0x458137},{0x179f0,0x179f6},
            {0x419e50,0x419e56},{0x404400,0x404400}
        };
        for (var r : ranges) {
            new DisassembleCommand(toAddr(r[0]), new AddressSet(toAddr(r[0]),toAddr(r[1])),true)
                .applyTo(currentProgram, monitor);
        }
        dec.openProgram(currentProgram);
        JsonObject report = new JsonObject();
        report.addProperty("analysis_copy_sha256", currentProgram.getExecutableSHA256());
        JsonArray functions = new JsonArray();
        for (long address : new long[]{0x421e90,0x421eb0,0x41c230,0x41c2d0,
                                       0x421df70,0x4179f0,0x419e50,0x44d0e0,0x457d40}) {
            var start = toAddr(address);
            if (getFunctionAt(start)==null) createFunction(start,null);
            functions.add(functionRow(getFunctionAt(start)));
        }
        for (long address : new long[]{0x41a15c,0x41bf5e}) {
            var start = toAddr(address);
            new DisassembleCommand(start,new AddressSet(start,toAddr(address+0x100)),true)
                .applyTo(currentProgram, monitor);
            if (getFunctionAt(start)==null) createFunction(start,null);
            functions.add(functionRow(getFunctionAt(start)));
        }
        report.add("functions",functions);

        JsonArray windows = new JsonArray();
        for (long[] r : new long[][]{{0x421e90,0x421ee0},{0x421eb0,0x421ef0},
                                     {0x41c230,0x41c2d0},{0x404380,0x4046b0},
                                     {0x4179f0,0x4179f6},{0x419e50,0x419e56},
                                     {0x41a15c,0x41a260},{0x41bf5e,0x41c060},
                                     {0x44d0e0,0x44d1b7},{0x457d40,0x458137}})
            windows.add(window(r[0],r[1]));
        report.add("windows",windows);

        JsonArray pointers = new JsonArray();
        for (long address : new long[]{0xd88ff8,0xd8ed58,0xd8fb9c,0xd8509c,0xd90438,0x4046b4}) {
            JsonObject item = new JsonObject();
            item.addProperty("address",toAddr(address).toString());
            byte[] bytes = new byte[16];
            try {
                int count = currentProgram.getMemory().getBytes(toAddr(address),bytes);
                StringBuilder hex = new StringBuilder();
                for (int i=0;i<count;i++) hex.append(String.format("%02x",bytes[i]&0xff));
                item.addProperty("bytes",hex.toString());
            } catch(Exception e) { item.addProperty("read_error",e.toString()); }
            JsonArray refs = new JsonArray();
            for (Reference ref : getReferencesTo(toAddr(address)))
                refs.add(ref.getFromAddress()+" "+ref.getReferenceType());
            item.add("references",refs);
            pointers.add(item);
        }
        report.add("ordinary_pointers",pointers);

        JsonArray indirectOwners = new JsonArray();
        for (long address : new long[]{0x179f0,0x419e50,0x21e90}) {
            for (Reference ref : getReferencesTo(toAddr(address))) {
                JsonObject item = new JsonObject();
                item.addProperty("target",toAddr(address).toString());
                item.addProperty("from",ref.getFromAddress().toString());
                item.addProperty("type",ref.getReferenceType().toString());
                var owner = getFunctionContaining(ref.getFromAddress());
                item.addProperty("owner",owner==null?null:owner.getEntryPoint().toString());
                indirectOwners.add(item);
            }
        }
        report.add("ordinary_indirect_xrefs",indirectOwners);

        dec.dispose();
        Files.writeString(output,new GsonBuilder().setPrettyPrinting().create().toJson(report));
        println("Captured Step 33 text-buffer ownership evidence");
    }
}
