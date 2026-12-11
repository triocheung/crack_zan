// Step 34: focused static analysis of 00422100 and its article-object provenance.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.nio.file.*;
import java.util.*;
import com.google.gson.*;

public class Step34 extends GhidraScript {
    private final DecompInterface dec = new DecompInterface();

    private String bytes(Address address, int length) {
        byte[] data = new byte[length];
        try {
            int count = currentProgram.getMemory().getBytes(address, data);
            StringBuilder out = new StringBuilder();
            for (int i=0;i<count;i++) out.append(String.format("%02x",data[i]&0xff));
            return out.toString();
        } catch(Exception e) {
            return "READ_ERROR";
        }
    }

    private JsonObject addressRecord(long va) {
        var address = toAddr(va);
        var block = currentProgram.getMemory().getBlock(address);
        var function = getFunctionContaining(address);
        var instruction = getInstructionAt(address);
        JsonObject row = new JsonObject();
        row.addProperty("requested_address",String.format("%08x",va));
        row.addProperty("resolved_address",address.toString());
        row.addProperty("mapped",block != null);
        row.addProperty("memory_block",block == null ? null : block.getName());
        row.addProperty("containing_function",function == null ? null : function.getEntryPoint().toString());
        row.addProperty("instruction_address",instruction == null ? null : instruction.getAddress().toString());
        row.addProperty("instruction",instruction == null ? null : instruction.toString());
        String instructionBytes = instruction == null ? null :
            bytes(instruction.getAddress(),Math.max(1,instruction.getLength()));
        row.addProperty("instruction_bytes",instructionBytes);
        return row;
    }

    private JsonObject functionRow(Function function) throws Exception {
        JsonObject row = new JsonObject();
        if (function == null) { row.addProperty("missing",true); return row; }
        row.addProperty("entry",function.getEntryPoint().toString());
        row.addProperty("body",function.getBody().toString());
        row.addProperty("signature",function.getSignature().getPrototypeString());
        row.addProperty("parameter_count",function.getParameterCount());
        row.addProperty("return_type",function.getReturnType()==null ? null : function.getReturnType().getName());
        JsonArray incoming = new JsonArray();
        for (Reference ref : getReferencesTo(function.getEntryPoint()))
            incoming.add(ref.getFromAddress()+" "+ref.getReferenceType());
        row.add("incoming_references",incoming);
        JsonArray callers = new JsonArray();
        for (Function caller : function.getCallingFunctions(monitor))
            callers.add(caller.getEntryPoint().toString());
        row.add("calling_functions",callers);
        JsonArray callees = new JsonArray();
        for (Function callee : function.getCalledFunctions(monitor))
            callees.add(callee.getEntryPoint().toString());
        row.add("called_functions",callees);
        JsonArray key = new JsonArray();
        for (var instruction : currentProgram.getListing().getInstructions(function.getBody(),true)) {
            String s = instruction.toString();
            if (instruction.getFlowType().isCall() || instruction.getFlowType().isJump()
                || s.matches("(?i).*\\b(MOV|LEA|CALL|PUSH|ADD|SUB|TEST|CMP)\\b.*")
                || s.contains("[")
            ) key.add(instruction.getAddress()+" "+s);
        }
        row.add("instructions",key);
        var result = dec.decompileFunction(function,60,monitor);
        row.addProperty("decompiler_message",result.getErrorMessage());
        if (result.decompileCompleted()) {
            row.addProperty("inferred_signature",result.getDecompiledFunction().getSignature());
            row.addProperty("pseudocode",result.getDecompiledFunction().getC());
        }
        return row;
    }

    private JsonObject window(long start,long end) {
        var span = new AddressSet(toAddr(start),toAddr(end));
        new DisassembleCommand(toAddr(start),span,true).applyTo(currentProgram,monitor);
        JsonObject row = new JsonObject();
        row.addProperty("start",toAddr(start).toString());
        row.addProperty("end",toAddr(end).toString());
        JsonArray listing = new JsonArray();
        for (var i : currentProgram.getListing().getInstructions(span,true))
            listing.add(i.getAddress()+" "+i+" bytes="+bytes(i.getAddress(),i.getLength()));
        row.add("listing",listing);
        return row;
    }

    public void run() throws Exception {
        var output = Path.of(getScriptArgs()[0]);
        if (!currentProgram.getExecutableSHA256().equalsIgnoreCase(
            "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7"))
            throw new IllegalArgumentException("Unexpected project image");

        dec.openProgram(currentProgram);
        JsonObject report = new JsonObject();
        report.addProperty("analysis_copy_sha256",currentProgram.getExecutableSHA256());
        report.addProperty("image_base",currentProgram.getImageBase().toString());
        report.addProperty("original_language",currentProgram.getLanguageID().toString());
        JsonArray blocks = new JsonArray();
        for (var block : currentProgram.getMemory().getBlocks()) {
            JsonObject b = new JsonObject();
            b.addProperty("name",block.getName());
            b.addProperty("start",block.getStart().toString());
            b.addProperty("end",block.getEnd().toString());
            b.addProperty("size",block.getSize());
            blocks.add(b);
        }
        report.add("memory_blocks",blocks);

        JsonArray addresses = new JsonArray();
        for (long va : new long[]{0x41a15c,0x422100,0x470f5e,0x44d0e0,0x457d40})
            addresses.add(addressRecord(va));
        report.add("address_validation",addresses);

        long[][] ranges = {
            {0x41a150,0x41a1a0},{0x41a15c,0x41a166},{0x422100,0x422180},{0x422180,0x422260},
            {0x421eb0,0x421f00},{0x4221e0,0x422220},
            {0x470f40,0x471200},{0x44d0e0,0x44d1b7},{0x457d40,0x458137},
            {0x4034e0,0x4046b0}
        };
        for (var r : ranges)
            new DisassembleCommand(toAddr(r[0]),new AddressSet(toAddr(r[0]),toAddr(r[1])),true)
                .applyTo(currentProgram,monitor);

        JsonArray windows = new JsonArray();
        for (var r : ranges) windows.add(window(r[0],r[1]));
        report.add("windows",windows);

        JsonArray functions = new JsonArray();
        for (long va : new long[]{0x41a15c,0x422100,0x421eb0,0x421eb6,0x470f5e,0x44d0e0,0x457d40}) {
            var start = toAddr(va);
            if (getFunctionAt(start)==null) createFunction(start,null);
            functions.add(functionRow(getFunctionAt(start)));
        }
        report.add("primary_functions",functions);

        JsonArray pointerTargets = new JsonArray();
        for (long pointerAddress : new long[]{0xd8bc84}) {
            JsonObject pointer = new JsonObject();
            pointer.addProperty("address",toAddr(pointerAddress).toString());
            pointer.addProperty("bytes",bytes(toAddr(pointerAddress),16));
            byte[] raw = new byte[16];
            try {
                int count = currentProgram.getMemory().getBytes(toAddr(pointerAddress),raw);
                JsonArray dwords = new JsonArray();
                for (int i=0;i+4<=count;i+=4) {
                    long value = (raw[i]&0xff) | ((raw[i+1]&0xff)<<8)
                        | ((raw[i+2]&0xff)<<16) | ((raw[i+3]&0xff)<<24);
                    dwords.add(String.format("%08x",value));
                }
                pointer.add("little_endian_dwords",dwords);
            } catch(Exception ignored) {}
            JsonArray refs = new JsonArray();
            for (Reference ref : getReferencesTo(toAddr(pointerAddress)))
                refs.add(ref.getFromAddress()+" "+ref.getReferenceType());
            pointer.add("references",refs);
            pointerTargets.add(pointer);
        }
        report.add("00422100_indirect_pointer",pointerTargets);

        JsonArray refs22100 = new JsonArray();
        for (Reference ref : getReferencesTo(toAddr(0x422100))) {
            JsonObject r = new JsonObject();
            r.addProperty("from",ref.getFromAddress().toString());
            r.addProperty("type",ref.getReferenceType().toString());
            var owner = getFunctionContaining(ref.getFromAddress());
            r.addProperty("owner",owner==null?null:owner.getEntryPoint().toString());
            r.addProperty("instruction",getInstructionContaining(ref.getFromAddress())==null ? null
                : getInstructionContaining(ref.getFromAddress()).toString());
            refs22100.add(r);
        }
        report.add("references_to_00422100",refs22100);

        JsonArray twoLevels = new JsonArray();
        for (Reference ref : getReferencesTo(toAddr(0x422100))) {
            var owner = getFunctionContaining(ref.getFromAddress());
            if (owner != null) twoLevels.add(functionRow(owner));
        }
        report.add("first_level_callers",twoLevels);

        JsonObject callSite = new JsonObject();
        callSite.addProperty("address","0041a162");
        var callInstruction = getInstructionAt(toAddr(0x41a162));
        callSite.addProperty("instruction",callInstruction==null ? null : callInstruction.toString());
        String callBytes = callInstruction==null ? null :
            bytes(callInstruction.getAddress(),callInstruction.getLength());
        callSite.addProperty("bytes",callBytes);
        var callOwner = getFunctionContaining(toAddr(0x41a162));
        callSite.addProperty("owner",callOwner==null?null:callOwner.getEntryPoint().toString());
        report.add("0041a15c_call_to_00422100",callSite);

        dec.dispose();
        Files.writeString(output,new GsonBuilder().setPrettyPrinting().create().toJson(report));
        println("Captured Step 34 article-object provenance in "+output);
    }
}
