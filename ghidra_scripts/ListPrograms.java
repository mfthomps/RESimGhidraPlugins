// Lists all Program binaries in the active Ghidra project once.
//@category Project

import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.program.database.ProgramContentHandler;

public class ListPrograms extends GhidraScript {

    private static boolean alreadyRan = false;

    @Override
    protected void run() throws Exception {
        if (alreadyRan) {
            return;
        }
        alreadyRan = true;

        Project project = state.getProject();
        if (project == null) {
            println("No active project found.");
            return;
        }

        DomainFolder rootFolder = project.getProjectData().getRootFolder();
        println("=== Binaries in Project: " + project.getName() + " ===");
        listPrograms(rootFolder);
    }

    private void listPrograms(DomainFolder folder) {
        for (DomainFile file : folder.getFiles()) {
            if (ProgramContentHandler.PROGRAM_CONTENT_TYPE.equals(file.getContentType())) {
                println(file.getPathname());
            }
        }
        for (DomainFolder subfolder : folder.getFolders()) {
            listPrograms(subfolder);
        }
    }
}
