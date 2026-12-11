// Inspect the two captured addresses and a known entry point after auto-analysis.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class Step28Frames extends GhidraScript {
    public void run() throws Exception {
        for (long rva : new long[]{0x70fef, 0x3770074, 0x3b83d60}) {
            Address a = currentProgram.getImageBase().add(rva);
            var block = currentProgram.getMemory().getBlock(a);
            println("FRAME " + a + " block=" + block.getName() + " initialized=" +
                block.isInitialized() + " instruction=" + getInstructionContaining(a) +
                " function=" + getFunctionContaining(a) + " incoming=" + getReferencesTo(a).length);
        }
    }
}
