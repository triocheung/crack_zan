// Run analyzers on the ordinary code range in a separate temporary project.
import ghidra.app.script.GhidraScript;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.AddressSet;
public class Step30Ordinary extends GhidraScript {
 public void run() throws Exception {
  var block=currentProgram.getMemory().getBlock(".text");
  disassemble(toAddr(0x457d40));
  createFunction(toAddr(0x457d40), null);
  var manager=AutoAnalysisManager.getAnalysisManager(currentProgram);
  manager.reAnalyzeAll(new AddressSet(block.getStart(),block.getEnd()));
  manager.startAnalysis(monitor);
  runScript("Step30.java");
 }
}
