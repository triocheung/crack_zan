// Disassemble only two independently located ordinary .text windows.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.AddressSet;
public class Step30Windows extends GhidraScript {
 public void run() throws Exception {
  for(long[] range : new long[][]{{0x470f5e,0x471300},{0x457d40,0x45813f},{0x44d0e0,0x44d1e0}}){
   var start=toAddr(range[0]);
   var allowed=new AddressSet(start,toAddr(range[1]));
   new DisassembleCommand(start,allowed,true).applyTo(currentProgram,monitor);
   createFunction(start,null);
  }
  // Independently visible ordinary switch case assigning the diagnostic string.
  new DisassembleCommand(toAddr(0x457dd4),new AddressSet(toAddr(0x457dd4),toAddr(0x457de0)),true).applyTo(currentProgram,monitor);
  println("INFLATE_CALL "+getInstructionAt(toAddr(0x44d149))+" caller="+getFunctionContaining(toAddr(0x44d149))+" target="+getFunctionAt(toAddr(0x457d40)));
  println("DIAGNOSTIC "+getInstructionAt(toAddr(0x457dd4)));
  runScript("Step30.java");
 }
}
