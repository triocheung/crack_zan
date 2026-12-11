// Recover only ordinary .text control flow around the Step 36 sector candidates.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import java.nio.file.*;
import java.util.*;
import com.google.gson.*;

public class Step37 extends GhidraScript {
    private static final String EXPECTED_SHA256 =
        "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7";
    private static final long TEXT_START = 0x401000;
    private static final long TEXT_END = 0x495fff;
    private static final long REGION_START = 0x446000;
    private static final long REGION_END = 0x447600;
    private static final long TARGET_A = 0x446a49;
    private static final long TARGET_B = 0x446c90;
    private static final long TARGET_C = 0x446c60;
    private final DecompInterface dec = new DecompInterface();
    private byte[] textBytes;
    private Address textStart;

    private String bytes(Address address, int length) {
        byte[] value = new byte[length];
        try {
            int count = currentProgram.getMemory().getBytes(address, value);
            StringBuilder output = new StringBuilder();
            for (int i = 0; i < count; i++) output.append(String.format("%02x", value[i] & 0xff));
            return output.toString();
        } catch (Exception e) {
            return "READ_ERROR";
        }
    }

    private int index(long address) {
        return (int)(address - TEXT_START);
    }

    private JsonObject disassemblyRow(Instruction instruction) {
        JsonObject row = new JsonObject();
        row.addProperty("address", instruction.getAddress().toString());
        row.addProperty("instruction", instruction.toString());
        row.addProperty("bytes", bytes(instruction.getAddress(), instruction.getLength()));
        row.addProperty("flow_type", instruction.getFlowType().toString());
        Address fallThrough = instruction.getFallThrough();
        row.addProperty("fallthrough", fallThrough == null ? null : fallThrough.toString());
        JsonArray flows = new JsonArray();
        for (Address flow : instruction.getFlows()) flows.add(flow.toString());
        row.add("flow_targets", flows);
        Function owner = getFunctionContaining(instruction.getAddress());
        row.addProperty("existing_function_entry", owner == null
            ? null : owner.getEntryPoint().toString());
        return row;
    }

    private JsonArray instructions(Address start, Address end) {
        JsonArray rows = new JsonArray();
        InstructionIterator iterator = currentProgram.getListing()
            .getInstructions(new AddressSet(start, end), true);
        while (iterator.hasNext()) rows.add(disassemblyRow(iterator.next()));
        return rows;
    }

    private boolean prologueAt(int offset) {
        if (offset < 0 || offset + 5 > textBytes.length) return false;
        int b0 = textBytes[offset] & 0xff;
        int b1 = textBytes[offset + 1] & 0xff;
        int b2 = textBytes[offset + 2] & 0xff;
        int b3 = textBytes[offset + 3] & 0xff;
        int b4 = textBytes[offset + 4] & 0xff;
        return (b0 == 0x55 && b1 == 0x8b && b2 == 0xec)
            || (b0 == 0x8b && b1 == 0xff && b2 == 0x55 && b3 == 0x8b && b4 == 0xec)
            || (b0 == 0x53 && b1 == 0x56 && b2 == 0x57)
            || (b0 == 0x56 && b1 == 0x57)
            || (b0 == 0x56 && b1 == 0x8b && b2 == 0xf1);
    }

    private String prologueKind(int offset) {
        int b0 = textBytes[offset] & 0xff;
        int b1 = textBytes[offset + 1] & 0xff;
        int b2 = textBytes[offset + 2] & 0xff;
        if (b0 == 0x55 && b1 == 0x8b && b2 == 0xec) return "push-ebp/mov-ebp-esp";
        if (b0 == 0x8b && b1 == 0xff) return "hotpatch/push-ebp";
        if (b0 == 0x53 && b1 == 0x56 && b2 == 0x57) return "save-ebx-esi-edi";
        if (b0 == 0x56 && b1 == 0x57) return "save-esi-edi";
        if (b0 == 0x56 && b1 == 0x8b && b2 == 0xf1) return "save-esi/mov-esi-ecx";
        return "unmatched-entry-candidate";
    }

    private JsonArray prologuesNear(long target, int distance) {
        JsonArray rows = new JsonArray();
        int first = Math.max(0, index(target) - distance);
        int last = Math.min(textBytes.length - 5, index(target) + distance);
        for (int at = first; at <= last; at++) {
            if (!prologueAt(at)) continue;
            Address address = textStart.add(at);
            JsonObject row = new JsonObject();
            row.addProperty("address", address.toString());
            row.addProperty("bytes", bytes(address,
                (textBytes[at] & 0xff) == 0x8b ? 5 : 3));
            row.addProperty("signature", prologueKind(at));
            row.addProperty("distance_from_target", (long)address.getOffset() - target);
            Function owner = getFunctionContaining(address);
            row.addProperty("preexisting_function_entry", owner == null
                ? null : owner.getEntryPoint().toString());
            JsonArray incoming = new JsonArray();
            for (Reference reference : getReferencesTo(address))
                incoming.add(reference.getFromAddress() + " " + reference.getReferenceType());
            row.add("preexisting_references", incoming);
            rows.add(row);
        }
        return rows;
    }

    private JsonArray rawDirectTransfers(long targetStart, long targetEnd) {
        JsonArray rows = new JsonArray();
        for (int at = 0; at + 5 <= textBytes.length; at++) {
            int opcode = textBytes[at] & 0xff;
            if (opcode != 0xe8 && opcode != 0xe9) continue;
            int relative = (textBytes[at + 1] & 0xff)
                | ((textBytes[at + 2] & 0xff) << 8)
                | ((textBytes[at + 3] & 0xff) << 16)
                | ((textBytes[at + 4] & 0xff) << 24);
            long source = TEXT_START + at;
            long target = source + 5 + relative;
            if (target < targetStart || target > targetEnd) continue;
            Address sourceAddress = textStart.add(at);
            Address targetAddress = toAddr(target);
            Instruction instruction = getInstructionAt(sourceAddress);
            JsonObject row = new JsonObject();
            row.addProperty("source", sourceAddress.toString());
            row.addProperty("opcode", opcode == 0xe8 ? "CALL rel32 candidate" : "JMP rel32 candidate");
            row.addProperty("raw_bytes", bytes(sourceAddress, 5));
            row.addProperty("target", targetAddress.toString());
            row.addProperty("target_inside_sector_region", target >= REGION_START && target <= REGION_END);
            row.addProperty("existing_listing_instruction",
                instruction == null ? null : instruction.toString());
            row.addProperty("existing_function_entry", getFunctionContaining(sourceAddress) == null
                ? null : getFunctionContaining(sourceAddress).getEntryPoint().toString());
            row.addProperty("verified_instruction_boundary", instruction != null
                && instruction.getAddress().equals(sourceAddress)
                && instruction.getLength() == 5
                && (instruction.getFlowType().isCall() || instruction.getFlowType().isJump()));
            rows.add(row);
        }
        return rows;
    }

    private JsonObject functionRow(Function function) throws Exception {
        JsonObject row = new JsonObject();
        row.addProperty("entry", function.getEntryPoint().toString());
        row.addProperty("body", function.getBody().toString());
        row.addProperty("signature", function.getSignature().getPrototypeString());
        JsonArray instructions = new JsonArray();
        InstructionIterator iterator = currentProgram.getListing()
            .getInstructions(function.getBody(), true);
        while (iterator.hasNext()) instructions.add(disassemblyRow(iterator.next()));
        row.add("disassembly", instructions);
        JsonArray callers = new JsonArray();
        for (Function caller : function.getCallingFunctions(monitor))
            callers.add(caller.getEntryPoint().toString());
        row.add("preexisting_direct_callers", callers);
        JsonArray callees = new JsonArray();
        for (Function callee : function.getCalledFunctions(monitor))
            callees.add(callee.getEntryPoint().toString());
        row.add("preexisting_direct_callees", callees);
        var result = dec.decompileFunction(function, 45, monitor);
        row.addProperty("decompiler_message", result.getErrorMessage());
        if (result.decompileCompleted()) {
            row.addProperty("inferred_signature", result.getDecompiledFunction().getSignature());
            row.addProperty("pseudocode", result.getDecompiledFunction().getC());
        }
        return row;
    }

    private JsonObject inspectTarget(long va) {
        Address address = toAddr(va);
        JsonObject row = new JsonObject();
        row.addProperty("requested", String.format("%08X", va));
        row.addProperty("resolved", address.toString());
        row.addProperty("bytes", bytes(address, 32));
        JsonArray listing = new JsonArray();
        for (int back = 0; back <= 12; back++) {
            Address candidate = address.subtract(back);
            Instruction instruction = getInstructionAt(candidate);
            if (instruction != null)
                listing.add(candidate + " " + instruction + " bytes="
                    + bytes(candidate, instruction.getLength()));
        }
        InstructionIterator nearby = currentProgram.getListing()
            .getInstructions(new AddressSet(address.subtract(0x20), address.add(0x40)), true);
        JsonArray next = new JsonArray();
        while (nearby.hasNext()) next.add(disassemblyRow(nearby.next()));
        row.add("existing_listing_neighborhood", listing);
        row.add("bounded_instruction_listing", next);
        Function function = getFunctionContaining(address);
        row.addProperty("preexisting_containing_function",
            function == null ? null : function.getEntryPoint().toString());
        return row;
    }

    private JsonObject recoverCandidateEntry(long entry) throws Exception {
        Address start = toAddr(entry);
        AddressSet span = new AddressSet(start, toAddr(Math.min(REGION_END, entry + 0x280)));
        new DisassembleCommand(start, span, true).applyTo(currentProgram, monitor);
        Function function = getFunctionAt(start);
        boolean created = false;
        if (function == null) {
            function = createFunction(start, null);
            created = function != null;
        }
        JsonObject row = new JsonObject();
        row.addProperty("candidate_entry", start.toString());
        row.addProperty("candidate_signature", prologueKind(index(entry)));
        row.addProperty("candidate_prologue_bytes", bytes(start, 5));
        row.addProperty("function_created_transiently", created);
        if (function != null) {
            row.add("function", functionRow(function));
            AddressSetView body = function.getBody();
            InstructionIterator iterator = currentProgram.getListing()
                .getInstructions(body, true);
            JsonArray internalBranches = new JsonArray();
            while (iterator.hasNext()) {
                Instruction instruction = iterator.next();
                for (Address target : instruction.getFlows()) {
                    if (body.contains(target)) {
                        JsonObject edge = new JsonObject();
                        edge.addProperty("from", instruction.getAddress().toString());
                        edge.addProperty("instruction", instruction.toString());
                        edge.addProperty("bytes", bytes(instruction.getAddress(), instruction.getLength()));
                        edge.addProperty("to", target.toString());
                        internalBranches.add(edge);
                    }
                }
            }
            row.add("internal_control_flow_edges", internalBranches);
        }
        return row;
    }

    public void run() throws Exception {
        if (!currentProgram.getExecutableSHA256().equalsIgnoreCase(EXPECTED_SHA256))
            throw new IllegalArgumentException("Unexpected analysis-copy SHA-256");
        MemoryBlock text = currentProgram.getMemory().getBlock(".text");
        if (text == null || text.getStart().getOffset() != TEXT_START
            || text.getEnd().getOffset() != TEXT_END)
            throw new IllegalStateException("Unexpected ordinary .text mapping");
        textStart = text.getStart();
        textBytes = new byte[(int)text.getSize()];
        currentProgram.getMemory().getBytes(textStart, textBytes);

        for (long[] range : new long[][]{
                {TARGET_A, 0x446d80}, {TARGET_B, 0x446d80},
                {TARGET_C, 0x446d80},
                {0x447490, 0x447496}}) {
            Address start = toAddr(range[0]);
            new DisassembleCommand(start, new AddressSet(start, toAddr(range[1])), true)
                .applyTo(currentProgram, monitor);
        }

        JsonObject report = new JsonObject();
        report.addProperty("analysis_copy_sha256", currentProgram.getExecutableSHA256());
        report.addProperty("image_base", currentProgram.getImageBase().toString());
        report.addProperty("text_scope", text.getStart() + ".." + text.getEnd());
        report.addProperty("method", "read-only existing project; no auto-analysis; bounded disassembly in .text; no indirect dispatch followed");
        JsonArray targets = new JsonArray();
        targets.add(inspectTarget(TARGET_A));
        targets.add(inspectTarget(TARGET_B));
        targets.add(inspectTarget(TARGET_C));
        report.add("candidate_addresses", targets);

        JsonArray prologues = new JsonArray();
        prologues.add(new JsonObject());
        JsonObject nearA = new JsonObject();
        nearA.addProperty("target", "00446A49");
        nearA.add("within_0x1000", prologuesNear(TARGET_A, 0x1000));
        JsonObject nearB = new JsonObject();
        nearB.addProperty("target", "00446C90");
        nearB.add("within_0x1000", prologuesNear(TARGET_B, 0x1000));
        prologues = new JsonArray();
        prologues.add(nearA);
        prologues.add(nearB);
        report.add("entry_candidate_prologues", prologues);

        report.add("raw_rel32_transfers_to_candidate_neighborhood",
            rawDirectTransfers(0x445800, 0x447800));
        JsonArray directIncoming = new JsonArray();
        for (long target : new long[]{0x446a49, 0x446c60, 0x446c90, 0x447490}) {
            JsonObject refs = new JsonObject();
            refs.addProperty("target", toAddr(target).toString());
            JsonArray references = new JsonArray();
            for (Reference reference : getReferencesTo(toAddr(target)))
                references.add(reference.getFromAddress() + " " + reference.getReferenceType());
            refs.add("existing_listing_references", references);
            directIncoming.add(refs);
        }
        report.add("existing_listing_incoming_references", directIncoming);

        dec.openProgram(currentProgram);
        // The aligned sector branch has a computed start at 00446A49's surrounding flow.
        // Seed only nearby standard prologues that actually have a pre-existing direct caller.
        Set<Long> candidateEntries = new TreeSet<>();
        candidateEntries.add(TARGET_C);
        for (long target : new long[]{TARGET_A, TARGET_B}) {
            int first = Math.max(0, index(target) - 0x1000);
            int last = Math.min(textBytes.length - 5, index(target));
            for (int at = first; at <= last; at++) {
                if (!prologueAt(at)) continue;
                Address prologue = textStart.add(at);
                boolean referenced = getReferencesTo(prologue).length > 0;
                boolean nearestLocalA = target == TARGET_A
                    && prologue.getOffset() < TARGET_A
                    && TARGET_A - prologue.getOffset() <= 0x100;
                if (referenced || nearestLocalA) candidateEntries.add(prologue.getOffset());
            }
        }
        JsonArray recovered = new JsonArray();
        int inspected = 0;
        for (long entry : candidateEntries) {
            if (inspected++ >= 5) break;
            recovered.add(recoverCandidateEntry(entry));
        }
        report.addProperty("referenced_prologue_candidates_selected", candidateEntries.size());
        report.add("bounded_recovered_candidate_functions", recovered);

        // Decode from the observed candidate starts, not from preceding unrelated bytes.
        JsonArray arithmetic = new JsonArray();
        for (long[] range : new long[][]{
                {TARGET_A, 0x446d80}, {TARGET_B, 0x446d80},
                {TARGET_C, 0x446d80},
                {0x447490, 0x447496}}) {
            Address start = toAddr(range[0]);
            Address end = toAddr(range[1]);
            JsonObject window = new JsonObject();
            window.addProperty("start", start.toString());
            window.addProperty("end_inclusive", end.toString());
            window.add("instructions", instructions(start, end));
            arithmetic.add(window);
        }
        report.add("actual_disassembly_windows", arithmetic);

        JsonArray decompilations = new JsonArray();
        for (long target : new long[]{0x447490, 0x53b690}) {
            Function function = getFunctionAt(toAddr(target));
            if (function == null) continue;
            decompilations.add(functionRow(function));
        }
        report.add("decompiled_existing_helpers", decompilations);
        dec.dispose();

        Path output = Path.of(getScriptArgs()[0]);
        Files.writeString(output, new GsonBuilder().setPrettyPrinting().create().toJson(report));
        println("Completed bounded Step 37 sector-buffer control-flow collection");
    }
}
