// Inspect the captured frames, their immediate call neighborhoods and file API.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
public class Step30 extends GhidraScript {
 public void run() throws Exception {
  for(long literal : new long[]{0x4c221c,0x498d74,0x4a343c}){
   for(var ref : getReferencesTo(toAddr(literal))){
    var f=getFunctionContaining(ref.getFromAddress());
    println("LITERAL "+toAddr(literal)+" from="+ref.getFromAddress()+" function="+f);
    if(f!=null && currentProgram.getMemory().getBlock(f.getEntryPoint()).getName().equals(".text"))
     println("LITERAL_CALLERS "+f.getCallingFunctions(monitor));
   }
  }
  for(long va : new long[]{0x470fef,0x3b70074}){
   var a=toAddr(va); var f=getFunctionContaining(a);
   println("TARGET "+a+" block="+currentProgram.getMemory().getBlock(a)+" function="+f+" instruction="+getInstructionContaining(a));
   if(f==null || !currentProgram.getMemory().getBlock(a).getName().equals(".text")) continue;
   println("BODY "+f.getBody()+" callers="+f.getCallingFunctions(monitor)+" callees="+f.getCalledFunctions(monitor));
   var i=getInstructionBefore(a);
   println("PREVIOUS "+i.getAddress()+" "+i);
  }
 }
}
