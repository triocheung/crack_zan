// Bounded scan of the existing ordinary .text listing for cache/alignment clues.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import java.nio.file.*;
import java.util.*;
import com.google.gson.*;

public class Step36 extends GhidraScript {
    private static final String EXPECTED_SHA256 =
        "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7";
    private final DecompInterface dec = new DecompInterface();

    private static class Candidate {
        Function function;
        Set<String> features = new TreeSet<>();
        List<String> matches = new ArrayList<>();
        int score;
        int instructionCount;
    }

    private String bytes(Address address, int length) {
        byte[] data = new byte[length];
        try {
            int count = currentProgram.getMemory().getBytes(address, data);
            StringBuilder out = new StringBuilder();
            for (int i = 0; i < count; i++) out.append(String.format("%02x", data[i] & 0xff));
            return out.toString();
        } catch (Exception e) {
            return "READ_ERROR";
        }
    }

    private String addressOf(Address address) {
        return address == null ? null : address.toString();
    }

    private void addFeature(Candidate candidate, String feature, Instruction instruction) {
        candidate.features.add(feature);
        if (candidate.matches.size() < 80) {
            candidate.matches.add(instruction.getAddress() + " " + instruction
                + " bytes=" + bytes(instruction.getAddress(), instruction.getLength()));
        }
    }

    private JsonObject functionEvidence(Candidate candidate) throws Exception {
        Function function = candidate.function;
        JsonObject row = new JsonObject();
        row.addProperty("entry", function.getEntryPoint().toString());
        row.addProperty("body", function.getBody().toString());
        row.addProperty("signature", function.getSignature().getPrototypeString());
        row.addProperty("instruction_count", candidate.instructionCount);
        row.addProperty("score", candidate.score);
        JsonArray features = new JsonArray();
        for (String feature : candidate.features) features.add(feature);
        row.add("features", features);
        JsonArray matches = new JsonArray();
        for (String match : candidate.matches) matches.add(match);
        row.add("matching_instructions", matches);
        JsonArray disassembly = new JsonArray();
        InstructionIterator iterator = currentProgram.getListing()
            .getInstructions(function.getBody(), true);
        while (iterator.hasNext()) {
            Instruction instruction = iterator.next();
            disassembly.add(instruction.getAddress() + " " + instruction
                + " bytes=" + bytes(instruction.getAddress(), instruction.getLength()));
        }
        row.add("existing_body_disassembly", disassembly);

        JsonArray callers = new JsonArray();
        for (Function caller : function.getCallingFunctions(monitor))
            callers.add(caller.getEntryPoint().toString());
        row.add("direct_callers_in_existing_listing", callers);
        JsonArray callees = new JsonArray();
        for (Function callee : function.getCalledFunctions(monitor))
            callees.add(callee.getEntryPoint().toString());
        row.add("direct_callees_in_existing_listing", callees);

        var result = dec.decompileFunction(function, 45, monitor);
        row.addProperty("decompiler_message", result.getErrorMessage());
        if (result.decompileCompleted()) {
            row.addProperty("inferred_signature", result.getDecompiledFunction().getSignature());
            row.addProperty("pseudocode", result.getDecompiledFunction().getC());
        }
        return row;
    }

    private JsonArray rawEncodingHits(MemoryBlock text, byte[] pattern, String label,
                                      int opcodeOffset) throws Exception {
        JsonArray hits = new JsonArray();
        byte[] image = new byte[(int)text.getSize()];
        currentProgram.getMemory().getBytes(text.getStart(), image);
        for (int i = 0; i <= image.length - pattern.length; i++) {
            boolean match = true;
            for (int j = 0; j < pattern.length; j++) {
                if (pattern[j] != image[i + j]) {
                    match = false;
                    break;
                }
            }
            if (!match) continue;
            Address address = text.getStart().add(i + opcodeOffset);
            JsonObject row = new JsonObject();
            row.addProperty("pattern", label);
            row.addProperty("candidate_instruction_address", address.toString());
            row.addProperty("raw_bytes", bytes(address, pattern.length - opcodeOffset));
            Instruction existing = getInstructionAt(address);
            row.addProperty("existing_listing_instruction",
                existing == null ? null : existing.toString());
            Function owner = getFunctionContaining(address);
            row.addProperty("existing_function_entry",
                owner == null ? null : owner.getEntryPoint().toString());
            JsonArray nearbyPrologues = new JsonArray();
            int rangeStart = Math.max(0, i - 0x400);
            for (int p = rangeStart; p < i; p++) {
                boolean framePrologue = p + 3 <= i
                    && (image[p] & 0xff) == 0x55
                    && (image[p + 1] & 0xff) == 0x8b
                    && (image[p + 2] & 0xff) == 0xec;
                boolean hotpatchPrologue = p + 5 <= i
                    && (image[p] & 0xff) == 0x8b
                    && (image[p + 1] & 0xff) == 0xff
                    && (image[p + 2] & 0xff) == 0x55
                    && (image[p + 3] & 0xff) == 0x8b
                    && (image[p + 4] & 0xff) == 0xec;
                if (!framePrologue && !hotpatchPrologue) continue;
                Address prologue = text.getStart().add(p);
                JsonObject candidate = new JsonObject();
                candidate.addProperty("address", prologue.toString());
                candidate.addProperty("bytes", bytes(prologue, hotpatchPrologue ? 5 : 3));
                Function prologueOwner = getFunctionContaining(prologue);
                candidate.addProperty("existing_function_entry",
                    prologueOwner == null ? null : prologueOwner.getEntryPoint().toString());
                nearbyPrologues.add(candidate);
            }
            row.add("nearby_frame_prologue_signatures_within_0x400_bytes", nearbyPrologues);
            if (existing == null) {
                Address end = address.add(0x30);
                if (end.compareTo(text.getEnd()) > 0) end = text.getEnd();
                AddressSet span = new AddressSet(address, end);
                new DisassembleCommand(address, span, false).applyTo(currentProgram, monitor);
            }
            JsonArray localInstructions = new JsonArray();
            InstructionIterator local = currentProgram.getListing()
                .getInstructions(new AddressSet(address, address.add(0x30)), true);
            while (local.hasNext()) {
                Instruction instruction = local.next();
                if (instruction.getAddress().compareTo(address.add(0x30)) > 0) break;
                localInstructions.add(instruction.getAddress() + " " + instruction
                    + " bytes=" + bytes(instruction.getAddress(), instruction.getLength()));
            }
            row.add("bounded_forward_disassembly_from_candidate", localInstructions);
            hits.add(row);
        }
        return hits;
    }

    private JsonArray rawAndImmediateHits(MemoryBlock text, int immediate,
                                          String label) throws Exception {
        JsonArray hits = new JsonArray();
        byte[] image = new byte[(int)text.getSize()];
        currentProgram.getMemory().getBytes(text.getStart(), image);
        for (int i = 0; i + 6 <= image.length; i++) {
            boolean groupAnd = (image[i] & 0xff) == 0x81
                && ((image[i + 1] & 0x38) == 0x20);
            boolean accumulatorAnd = (image[i] & 0xff) == 0x25;
            if (!groupAnd && !accumulatorAnd) continue;
            int immediateOffset = groupAnd ? i + 2 : i + 1;
            if (immediateOffset + 4 > image.length) continue;
            int value = (image[immediateOffset] & 0xff)
                | ((image[immediateOffset + 1] & 0xff) << 8)
                | ((image[immediateOffset + 2] & 0xff) << 16)
                | ((image[immediateOffset + 3] & 0xff) << 24);
            if (value != immediate) continue;
            Address address = text.getStart().add(i);
            JsonObject row = new JsonObject();
            row.addProperty("pattern", label);
            row.addProperty("candidate_instruction_address", address.toString());
            row.addProperty("raw_bytes", bytes(address,
                (groupAnd ? 6 : 5)));
            Instruction existing = getInstructionAt(address);
            row.addProperty("existing_listing_instruction",
                existing == null ? null : existing.toString());
            Function owner = getFunctionContaining(address);
            row.addProperty("existing_function_entry",
                owner == null ? null : owner.getEntryPoint().toString());
            JsonArray nearbyPrologues = new JsonArray();
            int rangeStart = Math.max(0, i - 0x400);
            for (int p = rangeStart; p < i; p++) {
                boolean framePrologue = p + 3 <= i
                    && (image[p] & 0xff) == 0x55 && (image[p + 1] & 0xff) == 0x8b
                    && (image[p + 2] & 0xff) == 0xec;
                boolean hotpatchPrologue = p + 5 <= i
                    && (image[p] & 0xff) == 0x8b && (image[p + 1] & 0xff) == 0xff
                    && (image[p + 2] & 0xff) == 0x55 && (image[p + 3] & 0xff) == 0x8b
                    && (image[p + 4] & 0xff) == 0xec;
                if (!framePrologue && !hotpatchPrologue) continue;
                Address prologue = text.getStart().add(p);
                JsonObject item = new JsonObject();
                item.addProperty("address", prologue.toString());
                item.addProperty("bytes", bytes(prologue, hotpatchPrologue ? 5 : 3));
                nearbyPrologues.add(item);
            }
            row.add("nearby_frame_prologue_signatures_within_0x400_bytes", nearbyPrologues);
            if (existing == null) {
                Address end = address.add(0x30);
                if (end.compareTo(text.getEnd()) > 0) end = text.getEnd();
                new DisassembleCommand(address, new AddressSet(address, end), false)
                    .applyTo(currentProgram, monitor);
            }
            JsonArray localInstructions = new JsonArray();
            InstructionIterator local = currentProgram.getListing()
                .getInstructions(new AddressSet(address, address.add(0x30)), true);
            while (local.hasNext()) {
                Instruction instruction = local.next();
                if (instruction.getAddress().compareTo(address.add(0x30)) > 0) break;
                localInstructions.add(instruction.getAddress() + " " + instruction
                    + " bytes=" + bytes(instruction.getAddress(), instruction.getLength()));
            }
            row.add("bounded_forward_disassembly_from_candidate", localInstructions);
            hits.add(row);
        }
        return hits;
    }

    private JsonArray rawLiteralInstructionCandidates(MemoryBlock text, int value,
                                                      String label) throws Exception {
        JsonArray hits = new JsonArray();
        byte[] image = new byte[(int)text.getSize()];
        currentProgram.getMemory().getBytes(text.getStart(), image);
        for (int i = 0; i + 4 <= image.length; i++) {
            int raw = (image[i] & 0xff) | ((image[i + 1] & 0xff) << 8)
                | ((image[i + 2] & 0xff) << 16) | ((image[i + 3] & 0xff) << 24);
            if (raw != value || i == 0) continue;
            int opcode = image[i - 1] & 0xff;
            int instructionOffset = -1;
            if (opcode == 0x68 || (opcode >= 0xb8 && opcode <= 0xbf)
                || opcode == 0xa9 || opcode == 0x3d || opcode == 0x05
                || opcode == 0x0d || opcode == 0x25 || opcode == 0x2d
                || opcode == 0x35) {
                instructionOffset = i - 1;
            } else if (i >= 2 && opcode == 0x81) {
                instructionOffset = i - 2;
            } else if (i >= 2 && opcode == 0xc7
                       && ((image[i - 1] & 0x38) == 0)) {
                instructionOffset = i - 2;
            } else if (i >= 2 && opcode == 0x69) {
                instructionOffset = i - 2;
            }
            if (instructionOffset < 0) continue;
            Address address = text.getStart().add(instructionOffset);
            JsonObject row = new JsonObject();
            row.addProperty("constant", label);
            row.addProperty("candidate_instruction_address", address.toString());
            row.addProperty("raw_bytes", bytes(address, i + 4 - instructionOffset));
            Instruction instruction = getInstructionAt(address);
            row.addProperty("existing_listing_instruction",
                instruction == null ? null : instruction.toString());
            Function owner = getFunctionContaining(address);
            row.addProperty("existing_function_entry",
                owner == null ? null : owner.getEntryPoint().toString());
            if (value == 0x80000) {
                Address end = address.add(0x40);
                if (end.compareTo(text.getEnd()) > 0) end = text.getEnd();
                new DisassembleCommand(address, new AddressSet(address, end), false)
                    .applyTo(currentProgram, monitor);
                JsonArray localInstructions = new JsonArray();
                InstructionIterator local = currentProgram.getListing()
                    .getInstructions(new AddressSet(address, end), true);
                while (local.hasNext()) {
                    Instruction decoded = local.next();
                    localInstructions.add(decoded.getAddress() + " " + decoded
                        + " bytes=" + bytes(decoded.getAddress(), decoded.getLength()));
                }
                row.add("bounded_forward_disassembly_from_candidate", localInstructions);
            }
            hits.add(row);
        }
        return hits;
    }

    private JsonObject targetEvidence(long va) {
        Address address = toAddr(va);
        JsonObject row = new JsonObject();
        Instruction instruction = getInstructionAt(address);
        Function function = getFunctionContaining(address);
        row.addProperty("requested", String.format("%08X", va));
        row.addProperty("resolved", address.toString());
        row.addProperty("block", currentProgram.getMemory().getBlock(address) == null
            ? null : currentProgram.getMemory().getBlock(address).getName());
        row.addProperty("instruction", instruction == null ? null : instruction.toString());
        row.addProperty("bytes", instruction == null ? null
            : bytes(address, instruction.getLength()));
        row.addProperty("function_entry", function == null ? null
            : function.getEntryPoint().toString());
        row.addProperty("function_body", function == null ? null
            : function.getBody().toString());
        return row;
    }

    private JsonObject boundedWindow(long start, long end) throws Exception {
        Address first = toAddr(start);
        Address last = toAddr(end);
        if (!currentProgram.getMemory().getBlock(".text").contains(first)
            || !currentProgram.getMemory().getBlock(".text").contains(last))
            throw new IllegalArgumentException("Step 36 detail window escaped .text");
        AddressSet span = new AddressSet(first, last);
        new DisassembleCommand(first, span, false).applyTo(currentProgram, monitor);
        JsonObject row = new JsonObject();
        row.addProperty("start", first.toString());
        row.addProperty("end_inclusive", last.toString());
        JsonArray listing = new JsonArray();
        for (Instruction instruction : currentProgram.getListing().getInstructions(span, true)) {
            Function owner = getFunctionContaining(instruction.getAddress());
            listing.add(instruction.getAddress() + " " + instruction + " bytes="
                + bytes(instruction.getAddress(), instruction.getLength())
                + (owner == null ? "" : " function=" + owner.getEntryPoint()));
        }
        row.add("listing", listing);
        return row;
    }

    private JsonObject directCallTarget(long va) throws Exception {
        Address start = toAddr(va);
        Address end = start.add(0xff);
        if (!currentProgram.getMemory().getBlock(".text").contains(start)
            || !currentProgram.getMemory().getBlock(".text").contains(end))
            throw new IllegalArgumentException("Direct helper target escaped ordinary .text");
        new DisassembleCommand(start, new AddressSet(start, end), true)
            .applyTo(currentProgram, monitor);
        Function function = getFunctionAt(start);
        if (function == null) function = createFunction(start, null);
        if (function == null) {
            JsonObject missing = new JsonObject();
            missing.addProperty("entry", start.toString());
            missing.addProperty("function_created", false);
            return missing;
        }
        Candidate candidate = new Candidate();
        candidate.function = function;
        InstructionIterator iterator = currentProgram.getListing()
            .getInstructions(function.getBody(), true);
        while (iterator.hasNext()) {
            iterator.next();
            candidate.instructionCount++;
        }
        JsonObject row = functionEvidence(candidate);
        row.addProperty("function_created_from_direct_call_target", true);
        return row;
    }

    private int score(Candidate c) {
        int score = 0;
        for (String feature : c.features) {
            switch (feature) {
                case "mask_fffffe00": score += 8; break;
                case "displacement_1ff": score += 4; break;
                case "shift_by_9": score += 3; break;
                case "shift_by_2": score += 2; break;
                case "scale_by_4": score += 2; break;
                case "size_0x200": score += 1; break;
                case "size_0x800": score += 1; break;
                case "size_0x8000": score += 3; break;
                case "size_0x80000": score += 4; break;
                case "byte_order_ops": score += 1; break;
                case "reader_reference": score += 10; break;
                case "read_thunk_reference": score += 6; break;
            }
        }
        if (c.features.contains("mask_fffffe00")
            && c.features.contains("displacement_1ff")) score += 8;
        if (c.features.contains("scale_by_4")
            && (c.features.contains("size_0x8000")
                || c.features.contains("size_0x80000"))) score += 3;
        return score;
    }

    public void run() throws Exception {
        if (!currentProgram.getExecutableSHA256().equalsIgnoreCase(EXPECTED_SHA256))
            throw new IllegalArgumentException("Unexpected analysis-copy SHA-256");
        dec.openProgram(currentProgram);

        MemoryBlock text = currentProgram.getMemory().getBlock(".text");
        if (text == null) throw new IllegalStateException("Ordinary .text block not found");

        JsonObject report = new JsonObject();
        report.addProperty("analysis_copy_sha256", currentProgram.getExecutableSHA256());
        report.addProperty("image_base", currentProgram.getImageBase().toString());
        report.addProperty("language", currentProgram.getLanguageID().toString());
        report.addProperty("scan_scope", "existing instruction/function listing in ordinary .text only; no auto-analysis or binary execution");
        report.addProperty("text_start", text.getStart().toString());
        report.addProperty("text_end_inclusive", text.getEnd().toString());
        report.addProperty("text_initialized", text.isInitialized());
        report.addProperty("text_executable", text.isExecute());

        for (long va : new long[]{0x447490, 0x4767d7, 0x476599}) {
            Address target = toAddr(va);
            new DisassembleCommand(target, new AddressSet(target, target.add(0xff)), false)
                .applyTo(currentProgram, monitor);
        }
        JsonArray targets = new JsonArray();
        for (long va : new long[]{0x470f5e, 0x470fed, 0x470fef, 0x53b690,
                                  0x447490, 0x4767d7, 0x476599, 0x4dfde0, 0x11ce8f80})
            targets.add(targetEvidence(va));
        report.add("address_validation", targets);

        Map<String, Candidate> candidates = new HashMap<>();
        int scannedInstructions = 0;
        InstructionIterator iterator = currentProgram.getListing()
            .getInstructions(text.getStart(), true);
        while (iterator.hasNext()) {
            Instruction instruction = iterator.next();
            if (instruction.getAddress().compareTo(text.getEnd()) > 0) break;
            scannedInstructions++;
            Function function = getFunctionContaining(instruction.getAddress());
            if (function == null) continue;
            String entry = function.getEntryPoint().toString();
            Candidate candidate = candidates.computeIfAbsent(entry, key -> {
                Candidate value = new Candidate();
                value.function = function;
                return value;
            });
            candidate.instructionCount++;

            String mnemonic = instruction.getMnemonicString().toUpperCase(Locale.ROOT);
            String rendered = instruction.toString().toLowerCase(Locale.ROOT);
            for (int op = 0; op < instruction.getNumOperands(); op++) {
                for (Object object : instruction.getOpObjects(op)) {
                    if (!(object instanceof Scalar)) continue;
                    long raw = ((Scalar)object).getValue();
                    int value = (int)raw;
                    if (value == 0xfffffe00) addFeature(candidate, "mask_fffffe00", instruction);
                    if (value == 0x1ff) addFeature(candidate, "displacement_1ff", instruction);
                    if (value == 0x200) addFeature(candidate, "size_0x200", instruction);
                    if (value == 0x800) addFeature(candidate, "size_0x800", instruction);
                    if (value == 0x8000) addFeature(candidate, "size_0x8000", instruction);
                    if (value == 0x80000) addFeature(candidate, "size_0x80000", instruction);
                    if ((mnemonic.equals("SHL") || mnemonic.equals("SHR")
                        || mnemonic.equals("SAR") || mnemonic.equals("SAL"))
                        && value == 9) addFeature(candidate, "shift_by_9", instruction);
                    if ((mnemonic.equals("SHL") || mnemonic.equals("SHR")
                        || mnemonic.equals("SAR") || mnemonic.equals("SAL"))
                        && value == 2) addFeature(candidate, "shift_by_2", instruction);
                }
            }
            if (rendered.contains("*0x4") || rendered.contains("*4"))
                addFeature(candidate, "scale_by_4", instruction);
            if (mnemonic.contains("BSWAP") || mnemonic.equals("ROR")
                || mnemonic.equals("ROL")) addFeature(candidate, "byte_order_ops", instruction);

            if (mnemonic.startsWith("CALL")) {
                for (Reference reference : getReferencesFrom(instruction.getAddress())) {
                    long target = reference.getToAddress().getOffset();
                    if (target == 0x470f5e)
                        addFeature(candidate, "reader_reference", instruction);
                    if (target == 0x53b690)
                        addFeature(candidate, "read_thunk_reference", instruction);
                }
            }
        }
        report.addProperty("existing_instructions_scanned", scannedInstructions);
        report.addProperty("defined_functions_with_instructions", candidates.size());

        JsonObject rawScan = new JsonObject();
        rawScan.addProperty("scope", "raw byte signatures in .text only; matches are candidates, not verified instruction boundaries");
        JsonArray encoded = new JsonArray();
        encoded.addAll(rawAndImmediateHits(text, 0xfffffe00,
            "AND r/m32,0xfffffe00 immediate form"));
        encoded.addAll(rawAndImmediateHits(text, 0x1ff,
            "AND r/m32,0x1ff immediate form"));
        for (int group : new int[]{0x20, 0x28, 0x38}) {
            for (int modrm = 0; modrm < 0x100; modrm++) {
                if ((modrm & 0x38) != group) continue;
                encoded.addAll(rawEncodingHits(text,
                    new byte[]{(byte)0xc1, (byte)modrm, 0x09},
                    "shift-by-9 C1 /" + (group >> 3), 0));
                encoded.addAll(rawEncodingHits(text,
                    new byte[]{(byte)0xc1, (byte)modrm, 0x02},
                    "shift-by-2 C1 /" + (group >> 3), 0));
            }
        }
        rawScan.add("exact_x86_encoding_hits", encoded);
        rawScan.addProperty("hits_are_instruction_boundaries",
            "Only where the address also matches the existing Ghidra listing; raw matches elsewhere are unverified.");
        JsonObject sizeCandidates = new JsonObject();
        for (long value : new long[]{0x200, 0x800, 0x8000, 0x80000}) {
            String label = String.format("0x%x", value);
            sizeCandidates.add(label,
                rawLiteralInstructionCandidates(text, (int)value, label));
        }
        rawScan.add("constant_size_immediate_candidates", sizeCandidates);
        report.add("raw_pattern_scan", rawScan);

        JsonArray detailWindows = new JsonArray();
        for (long[] range : new long[][]{
                {0x413fd0, 0x414020}, {0x446a30, 0x446a90},
                {0x446c90, 0x446d20}, {0x456730, 0x456850},
                {0x456747, 0x4567a0},
                {0x492740, 0x4927a0}})
            detailWindows.add(boundedWindow(range[0], range[1]));
        report.add("evidence_supported_candidate_windows", detailWindows);

        JsonArray helperFunctions = new JsonArray();
        for (long target : new long[]{0x4767d7, 0x476599})
            helperFunctions.add(directCallTarget(target));
        report.add("direct_call_helper_functions", helperFunctions);

        List<Candidate> ranked = new ArrayList<>(candidates.values());
        for (Candidate candidate : ranked) candidate.score = score(candidate);
        ranked.removeIf(candidate -> candidate.score == 0);
        ranked.sort((a, b) -> {
            int comparison = Integer.compare(b.score, a.score);
            return comparison != 0 ? comparison
                : a.function.getEntryPoint().compareTo(b.function.getEntryPoint());
        });

        JsonArray rows = new JsonArray();
        int limit = Math.min(5, ranked.size());
        for (int i = 0; i < limit; i++) {
            JsonObject row = functionEvidence(ranked.get(i));
            row.addProperty("rank", i + 1);
            rows.add(row);
        }
        report.add("ranked_candidates", rows);
        report.addProperty("ranked_candidate_count", ranked.size());

        dec.dispose();
        Path output = Path.of(getScriptArgs()[0]);
        Files.writeString(output, new GsonBuilder().setPrettyPrinting().create().toJson(report));
        println("Completed bounded Step 36 ordinary .text feature scan");
    }
}
