// Dumps RESim functions, basic blocks, imports, and ARM BLR xrefs to JSON.
//@category RESim

import ghidra.app.script.GhidraScript;

public class DumpRESimArtifacts extends GhidraScript {
    @Override
    protected void run() throws Exception {
        if (!ArtifactDumper.dumpArtifacts(currentProgram)) {
            printerr("Failed to dump RESim artifacts.");
        }
    }
}
