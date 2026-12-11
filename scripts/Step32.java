// Focused, static Step 32 markup-buffer provenance analysis.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.nio.file.*;
import java.util.*;
import com.google.gson.*;

public class Step32 extends GhidraScript {
    private final DecompInterface decompiler = new DecompInterface();

    private JsonObject functionRow(Function function) throws Exception {
        JsonObject row = new JsonObject();
        if (function == null) {
            row.addProperty("missing", true);
            return row;
        }
        row.addProperty("entry", function.getEntryPoint().toString());
        row.addProperty("body", function.getBody().toString());
        row.addProperty("signature", function.getSignature().getPrototypeString());
        row.addProperty("parameter_count", function.getParameterCount());
        row.addProperty("return_type", function.getReturnType() == null ? null : function.getReturnType().getName());
        JsonArray incoming = new JsonArray();
        for (Reference ref : getReferencesTo(function.getEntryPoint())) {
            incoming.add(ref.getFromAddress().toString() + " " + ref.getReferenceType());
        }
        row.add("incoming_references", incoming);
        JsonArray callers = new JsonArray();
        for (Function caller : function.getCallingFunctions(monitor)) {
            callers.add(caller.getEntryPoint().toString());
        }
        row.add("calling_functions", callers);
        JsonArray callees = new JsonArray();
        for (Function callee : function.getCalledFunctions(monitor)) {
            callees.add(callee.getEntryPoint().toString());
        }
        row.add("called_functions", callees);
        JsonArray dataRefs = new JsonArray();
        for (var instruction : currentProgram.getListing().getInstructions(function.getBody(), true)) {
            for (Reference ref : instruction.getReferencesFrom()) {
                var to = ref.getToAddress();
                if (currentProgram.getMemory().getBlock(to) != null) {
                    dataRefs.add(instruction.getAddress().toString() + " -> " + to.toString()
                        + " " + ref.getReferenceType());
                }
            }
        }
        row.add("references_from", dataRefs);
        var result = decompiler.decompileFunction(function, 45, monitor);
        row.addProperty("decompiler_message", result.getErrorMessage());
        if (result.decompileCompleted()) {
            row.addProperty("inferred_signature", result.getDecompiledFunction().getSignature());
            row.addProperty("pseudocode", result.getDecompiledFunction().getC());
            JsonArray highVars = new JsonArray();
            highVars.add(result.getDecompiledFunction().getSignature());
            row.add("high_level_parameters", highVars);
        }
        return row;
    }

    private JsonObject addressWindow(long start, long last) {
        var span = new AddressSet(toAddr(start), toAddr(last));
        new DisassembleCommand(toAddr(start), span, true).applyTo(currentProgram, monitor);
        JsonObject window = new JsonObject();
        window.addProperty("start", toAddr(start).toString());
        window.addProperty("end", toAddr(last).toString());
        JsonArray listing = new JsonArray();
        for (var instruction : currentProgram.getListing().getInstructions(span, true)) {
            listing.add(instruction.getAddress().toString() + " " + instruction);
        }
        window.add("listing", listing);
        return window;
    }

    private JsonObject relatedLiteral(long address) {
        JsonObject row = new JsonObject();
        var addr = toAddr(address);
        row.addProperty("address", addr.toString());
        JsonArray refs = new JsonArray();
        for (Reference ref : getReferencesTo(addr)) {
            refs.add(ref.getFromAddress().toString() + " " + ref.getReferenceType());
        }
        row.add("references", refs);
        var block = currentProgram.getMemory().getBlock(addr);
        if (block != null) {
            byte[] bytes = new byte[32];
            try {
                int count = currentProgram.getMemory().getBytes(addr, bytes);
                row.addProperty("bytes", toHex(Arrays.copyOf(bytes, count)));
            } catch (Exception ignored) {
            }
        }
        return row;
    }

    private static String toHex(byte[] bytes) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0xf];
        }
        return new String(out);
    }

    public void run() throws Exception {
        var output = Path.of(getScriptArgs()[0]);
        if (!currentProgram.getExecutableSHA256().equalsIgnoreCase(
            "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7")) {
            throw new IllegalArgumentException("Unexpected project image");
        }

        long[][] snippets = {
            {0x403f80,0x404000}, {0x404620,0x404660}, {0x404580,0x404620},
            {0x404600,0x404680}, {0x404680,0x404700}, {0x40451c,0x4045c0},
            {0x404700,0x404760}, {0x404380,0x404400}, {0x404400,0x404520},
            {0x404520,0x404580}, {0x4046a8,0x4046c8}, {0x404260,0x404300},
            {0x404300,0x404380}
        };
        JsonArray windows = new JsonArray();
        for (long[] range : snippets) windows.add(addressWindow(range[0], range[1]));

        var target34 = toAddr(0x404634);
        var target51 = toAddr(0x404651);
        var broad = new AddressSet(toAddr(0x403800), toAddr(0x405000));
        new DisassembleCommand(toAddr(0x403800), broad, true).applyTo(currentProgram, monitor);
        var containing34 = getFunctionContaining(target34);
        var containing51 = getFunctionContaining(target51);
        if (containing34 != null) containing34 = getFunctionContaining(target34);
        if (containing51 != null) containing51 = getFunctionContaining(target51);

        if (containing34 == null && containing51 != null) containing34 = containing51;

        decompiler.openProgram(currentProgram);
        JsonObject report = new JsonObject();
        report.addProperty("analysis_copy_sha256", currentProgram.getExecutableSHA256());
        var inst34 = getInstructionAt(target34);
        var inst51 = getInstructionAt(target51);
        report.addProperty("target_00404634_instruction", inst34 == null ? null : inst34.toString());
        report.addProperty("target_00404651_instruction", inst51 == null ? null : inst51.toString());
        report.addProperty("containing_function_entry",
            containing34 == null ? null : containing34.getEntryPoint().toString());
        report.addProperty("target_00404634_containing_function",
            containing34 == null ? null : containing34.getEntryPoint().toString());
        report.addProperty("target_00404651_containing_function",
            containing51 == null ? null : containing51.getEntryPoint().toString());
        report.add("containing_function",
            containing34 == null ? new JsonObject() : functionRow(containing34));
        report.add("windows", windows);

        JsonArray candidateFunctions = new JsonArray();
        for (long candidateAddress : new long[]{0x4034e6,0x40428c,0x4042a8}) {
            var candidateStart = toAddr(candidateAddress);
            var candidateSpan = new AddressSet(candidateStart, toAddr(0x4046b1));
            new DisassembleCommand(candidateStart, candidateSpan, true).applyTo(currentProgram, monitor);
            if (getFunctionAt(candidateStart) == null) createFunction(candidateStart, null);
            var candidate = getFunctionAt(candidateStart);
            if (candidate != null) {
                JsonObject row = functionRow(candidate);
                row.addProperty("contains_00404634",
                    candidate.getBody().contains(target34));
                row.addProperty("contains_00404651",
                    candidate.getBody().contains(target51));
                candidateFunctions.add(row);
            } else {
                JsonObject row = new JsonObject();
                row.addProperty("entry", candidateStart.toString());
                row.addProperty("missing", true);
                candidateFunctions.add(row);
            }
        }
        report.add("candidate_containing_functions", candidateFunctions);

        JsonArray ordinaryHelpers = new JsonArray();
        for (long helperAddress : new long[]{0x4179f0,0x419e50,0x421e90,0x41c2d0}) {
            var helperStart = toAddr(helperAddress);
            var helperSpan = new AddressSet(helperStart, toAddr(helperAddress + 0x200));
            new DisassembleCommand(helperStart, helperSpan, true).applyTo(currentProgram, monitor);
            if (getFunctionAt(helperStart) == null) createFunction(helperStart, null);
            var helper = getFunctionAt(helperStart);
            ordinaryHelpers.add(functionRow(helper));
        }
        report.add("ordinary_helper_functions", ordinaryHelpers);

        JsonArray literals = new JsonArray();
        for (long address : new long[]{0x4A1A0C,0x4A1B9C,0x4A1BA0,0x4A1BA4,
                                       0x4A3864,0x4A386C,0x4A3874}) {
            literals.add(relatedLiteral(address));
        }
        report.add("known_literals", literals);

        JsonArray targetReferences = new JsonArray();
        for (long address : new long[]{0x404600,0x404634,0x404651,0x404680,0x4046c0}) {
            JsonObject item = new JsonObject();
            item.addProperty("address", toAddr(address).toString());
            JsonArray refs = new JsonArray();
            for (Reference ref : getReferencesTo(toAddr(address))) {
                refs.add(ref.getFromAddress().toString() + " " + ref.getReferenceType());
            }
            item.add("references", refs);
            targetReferences.add(item);
        }
        report.add("target_and_switch_references", targetReferences);

        JsonObject helperRefs = new JsonObject();
        JsonArray call419e50 = new JsonArray();
        for (Reference ref : getReferencesTo(toAddr(0x419e50))) {
            call419e50.add(ref.getFromAddress().toString() + " " + ref.getReferenceType());
        }
        helperRefs.add("00419e50", call419e50);
        JsonArray loopRefs = new JsonArray();
        for (long address : new long[]{0x40444b,0x4044f,0x4045e,0x404600,0x404699,0x4046a6}) {
            JsonObject item = new JsonObject();
            item.addProperty("address", toAddr(address).toString());
            JsonArray refs = new JsonArray();
            for (Reference ref : getReferencesTo(toAddr(address))) refs.add(
                ref.getFromAddress().toString() + " " + ref.getReferenceType());
            item.add("references", refs);
            loopRefs.add(item);
        }
        helperRefs.add("loop_targets", loopRefs);
        report.add("helper_and_loop_references", helperRefs);

        JsonArray prologueCandidates = new JsonArray();
        var textBlock = currentProgram.getMemory().getBlock(".text");
        if (textBlock != null) {
            var earlySpan = new AddressSet(toAddr(0x402800), toAddr(0x404400));
            new DisassembleCommand(toAddr(0x402800), earlySpan, true).applyTo(currentProgram, monitor);
            var early = new AddressSet(toAddr(0x402800), toAddr(0x404400));
            for (var instruction : currentProgram.getListing().getInstructions(early, true)) {
                String textInstruction = instruction.toString();
                if (textInstruction.equals("PUSH EBP")
                    || textInstruction.startsWith("SUB ESP")
                    || textInstruction.equals("MOV EBP,ESP")) {
                    JsonObject candidate = new JsonObject();
                    candidate.addProperty("address", instruction.getAddress().toString());
                    candidate.addProperty("instruction", textInstruction);
                    prologueCandidates.add(candidate);
                }
            }
        }
        report.add("prologue_candidates_402800_404400", prologueCandidates);

        JsonArray textMatches = new JsonArray();
        var text = currentProgram.getMemory().getBlock(".text");
        if (text != null) {
            var textSpan = new AddressSet(text.getStart(), text.getEnd());
            for (var instruction : currentProgram.getListing().getInstructions(textSpan, true)) {
                String textInstruction = instruction.toString();
                if (textInstruction.contains("4a1a0c") || textInstruction.contains("419e50")
                    || textInstruction.contains("404634") || textInstruction.contains("404651")) {
                    JsonObject match = new JsonObject();
                    match.addProperty("address", instruction.getAddress().toString());
                    match.addProperty("instruction", textInstruction);
                    match.addProperty("containing_function",
                        getFunctionContaining(instruction.getAddress()) == null ? null
                        : getFunctionContaining(instruction.getAddress()).getEntryPoint().toString());
                    textMatches.add(match);
                }
            }
        }
        report.add("text_instruction_matches", textMatches);

        JsonArray nearbyFunctions = new JsonArray();
        var nearby = new AddressSet(toAddr(0x403800), toAddr(0x405000));
        var functionIterator = currentProgram.getFunctionManager().getFunctions(nearby, true);
        while (functionIterator.hasNext()) {
            var function = functionIterator.next();
            JsonObject item = new JsonObject();
            item.addProperty("entry", function.getEntryPoint().toString());
            item.addProperty("body", function.getBody().toString());
            nearbyFunctions.add(item);
        }
        report.add("nearby_existing_functions", nearbyFunctions);

        JsonArray internalTransfers = new JsonArray();
        if (containing34 != null) {
            for (var instruction : currentProgram.getListing().getInstructions(containing34.getBody(), true)) {
                if (instruction.getFlowType().isCall() || instruction.getFlowType().isJump()) {
                    var addresses = instruction.getFlows();
                    for (var to : addresses) {
                        if (to.getOffset() == 0x44d0e0 || to.getOffset() == 0x457d40
                            || to.getOffset() == 0x44da80 || to.getOffset() == 0x404634
                            || to.getOffset() == 0x404651) {
                            internalTransfers.add(instruction.getAddress().toString()
                                + " " + instruction + " -> " + to);
                        }
                    }
                }
            }
        }
        report.add("step32_to_inflate_transfers", internalTransfers);

        JsonArray directInflateReferences = new JsonArray();
        if (containing34 != null) {
            for (long address : new long[]{0x44d0e0,0x44da80,0x457d40}) {
                for (Reference ref : getReferencesTo(toAddr(address))) {
                    Function owner = getFunctionContaining(ref.getFromAddress());
                    if (owner != null && containing34.getBody().contains(ref.getFromAddress())) {
                        directInflateReferences.add(ref.getFromAddress().toString() + " "
                            + ref.getReferenceType() + " -> " + toAddr(address));
                    }
                }
            }
        }
        report.add("inflate_references_in_containing_function", directInflateReferences);

        JsonObject related = new JsonObject();
        JsonArray callerRows = new JsonArray();
        if (containing34 != null) {
            for (Function caller : containing34.getCallingFunctions(monitor)) {
                callerRows.add(functionRow(caller));
            }
        }
        related.add("callers", callerRows);
        JsonArray calleeRows = new JsonArray();
        if (containing34 != null) {
            for (Function callee : containing34.getCalledFunctions(monitor)) {
                calleeRows.add(functionRow(callee));
            }
        }
        related.add("callees", calleeRows);
        report.add("related_functions", related);

        decompiler.dispose();
        Files.writeString(output, new GsonBuilder().setPrettyPrinting().create().toJson(report));
        println("Captured focused Step 32 markup provenance in " + output);
    }
}
