// Step 35: focused static provenance of the verified DAT read buffer path.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.nio.file.*;
import com.google.gson.*;

public class Step35 extends GhidraScript {
    private final DecompInterface dec = new DecompInterface();

    private String bytes(Address address, int length) {
        byte[] data = new byte[length];
        try {
            int count = currentProgram.getMemory().getBytes(address,data);
            StringBuilder out = new StringBuilder();
            for(int i=0;i<count;i++) out.append(String.format("%02x",data[i]&0xff));
            return out.toString();
        } catch(Exception e) { return "READ_ERROR"; }
    }

    private JsonObject instruction(Address address) {
        JsonObject row = new JsonObject();
        var i = getInstructionAt(address);
        row.addProperty("address",address.toString());
        row.addProperty("instruction",i==null?null:i.toString());
        row.addProperty("bytes",i==null?null:bytes(address,i.getLength()));
        return row;
    }

    private JsonObject window(long start,long end) {
        var span = new AddressSet(toAddr(start),toAddr(end));
        new DisassembleCommand(toAddr(start),span,true).applyTo(currentProgram,monitor);
        JsonObject row = new JsonObject();
        row.addProperty("start",toAddr(start).toString());
        row.addProperty("end",toAddr(end).toString());
        JsonArray list = new JsonArray();
        for(var i : currentProgram.getListing().getInstructions(span,true))
            list.add(i.getAddress()+" "+i+" bytes="+bytes(i.getAddress(),i.getLength()));
        row.add("listing",list);
        return row;
    }

    private JsonObject functionRow(Function function) throws Exception {
        JsonObject row = new JsonObject();
        if(function==null){row.addProperty("missing",true);return row;}
        row.addProperty("entry",function.getEntryPoint().toString());
        row.addProperty("body",function.getBody().toString());
        row.addProperty("signature",function.getSignature().getPrototypeString());
        JsonArray incoming = new JsonArray();
        for(Reference ref:getReferencesTo(function.getEntryPoint()))
            incoming.add(ref.getFromAddress()+" "+ref.getReferenceType());
        row.add("incoming_references",incoming);
        JsonArray callers = new JsonArray();
        for(Function f:function.getCallingFunctions(monitor)) callers.add(f.getEntryPoint().toString());
        row.add("calling_functions",callers);
        JsonArray callees = new JsonArray();
        for(Function f:function.getCalledFunctions(monitor)) callees.add(f.getEntryPoint().toString());
        row.add("called_functions",callees);
        var result=dec.decompileFunction(function,60,monitor);
        row.addProperty("decompiler_message",result.getErrorMessage());
        if(result.decompileCompleted()){
            row.addProperty("inferred_signature",result.getDecompiledFunction().getSignature());
            row.addProperty("pseudocode",result.getDecompiledFunction().getC());
        }
        return row;
    }

    public void run() throws Exception {
        var output=Path.of(getScriptArgs()[0]);
        if(!currentProgram.getExecutableSHA256().equalsIgnoreCase(
            "e2b9738c04bf4effd68530d6e99fbd73aabdbb8a7e6d86025811070e324876a7"))
            throw new IllegalArgumentException("Unexpected project image");
        dec.openProgram(currentProgram);
        JsonObject report=new JsonObject();
        report.addProperty("analysis_copy_sha256",currentProgram.getExecutableSHA256());
        report.addProperty("image_base",currentProgram.getImageBase().toString());
        report.addProperty("language",currentProgram.getLanguageID().toString());

        JsonArray criticalAddresses=new JsonArray();
        for(long va:new long[]{0x470f5e,0x470fed,0x470fef,0x53b690,0x4dfde0,0xd90750})
            criticalAddresses.add(instruction(toAddr(va)));
        report.add("critical_addresses",criticalAddresses);

        JsonArray windows=new JsonArray();
        for(long[] r:new long[][]{{0x470f40,0x471200},{0x53b680,0x53b6b0},{0x4dfde0,0x4dfe20}})
            windows.add(window(r[0],r[1]));
        report.add("windows",windows);

        JsonArray functions=new JsonArray();
        for(long va:new long[]{0x470f5e,0x53b690}){
            var start=toAddr(va);
            new DisassembleCommand(start,new AddressSet(start,toAddr(va+0x200)),true).applyTo(currentProgram,monitor);
            if(getFunctionAt(start)==null) createFunction(start,null);
            functions.add(functionRow(getFunctionAt(start)));
        }
        report.add("functions",functions);

        JsonArray refs=new JsonArray();
        for(Reference ref:getReferencesTo(toAddr(0x470f5e))){
            JsonObject r=new JsonObject();
            r.addProperty("from",ref.getFromAddress().toString());
            r.addProperty("type",ref.getReferenceType().toString());
            var owner=getFunctionContaining(ref.getFromAddress());
            r.addProperty("owner",owner==null?null:owner.getEntryPoint().toString());
            r.addProperty("instruction",getInstructionContaining(ref.getFromAddress())==null?null:
                getInstructionContaining(ref.getFromAddress()).toString());
            refs.add(r);
        }
        report.add("references_to_00470f5e",refs);

        JsonArray refs53=new JsonArray();
        for(Reference ref:getReferencesTo(toAddr(0x53b690))){
            JsonObject r=new JsonObject();
            r.addProperty("from",ref.getFromAddress().toString());
            r.addProperty("type",ref.getReferenceType().toString());
            r.addProperty("instruction",getInstructionContaining(ref.getFromAddress())==null?null:
                getInstructionContaining(ref.getFromAddress()).toString());
            refs53.add(r);
        }
        report.add("references_to_0053b690",refs53);

        dec.dispose();
        Files.writeString(output,new GsonBuilder().setPrettyPrinting().create().toJson(report));
        println("Captured Step 35 read-buffer provenance");
    }
}
