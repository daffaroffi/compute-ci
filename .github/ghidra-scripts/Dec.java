import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;

public class Dec extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        var sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        AddressSet set = new AddressSet(sp.getAddress(0x1005b1400L), sp.getAddress(0x1005b1a80L));
        set.addRange(sp.getAddress(0x1005b2800L), sp.getAddress(0x1005b9000L));
        new DisassembleCommand(set, null, true).applyTo(currentProgram, monitor);
        for (String a : getScriptArgs()) {
            long v = Long.decode(a);
            Address addr = sp.getAddress(v);
            Function f = getFunctionAt(addr);
            if (f == null) f = getFunctionContaining(addr);
            if (f == null) f = createFunction(addr, null);
            println("=== " + a + " -> " + (f == null ? "null" : (f.getName() + " @ " + f.getEntryPoint())));
            if (f == null) continue;
            DecompileResults res = di.decompileFunction(f, 120, monitor);
            if (res != null && res.getDecompiledFunction() != null) println(res.getDecompiledFunction().getC());
            else println("decompile failed " + (res == null ? "" : res.getErrorMessage()));
        }
        di.dispose();
    }
}
