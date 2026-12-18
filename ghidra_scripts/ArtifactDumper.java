
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.util.List;
import java.time.LocalDate;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.stream.JsonWriter;

import ghidra.app.nav.NavigationUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileBytesProvider;
import ghidra.app.util.bin.format.pe.NTHeader;
import ghidra.app.util.bin.format.pe.OptionalHeader;
import ghidra.app.util.bin.format.pe.PortableExecutable;
import ghidra.app.util.bin.format.pe.PortableExecutable.SectionLayout;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.DemanglerUtil;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.framework.store.LockException;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class ArtifactDumper {

    public static boolean dumpArtifacts(Program program) {
        if (program == null) {
            Msg.error(ArtifactDumper.class, "Program is null");
            return false;
        }

        String ida_analysis = System.getenv("IDA_ANALYSIS");
        if (ida_analysis == null) {
            Msg.error(ArtifactDumper.class, "IDA_ANALYSIS env variable not defined");
            return false;
        }

        String full = program.getExecutablePath();
        String resim_image = System.getenv("RESIM_IMAGE");
        if (resim_image == null || !full.startsWith(resim_image)) {
            Msg.error(ArtifactDumper.class, "Executable path (" + full + ") does not start with RESIM_IMAGE (" + resim_image + ")");
            return false;
        }

        String less_image = full.substring(resim_image.length());
        long orig_base = 0;
        try {
            orig_base = ElfLoader.getElfOriginalImageBase(program);
            Msg.info(ArtifactDumper.class, "orig image base from ElfLoader is " + Long.toHexString(orig_base));
        } catch (NullPointerException ex) {
            Msg.info(ArtifactDumper.class, "Not elf, try pe");
            orig_base = getCoffOriginalImageBase(program);
        }

        long current_base = program.getImageBase().getOffset();
        Msg.info(ArtifactDumper.class, "orig image base " + Long.toHexString(orig_base) + " current base " + Long.toHexString(current_base));
        if (current_base != orig_base) {
            rebase(program, orig_base);
            Msg.info(ArtifactDumper.class, "did rebase orig image base " + Long.toHexString(orig_base));
        }

        File analysis_file = new File(ida_analysis + File.separator + less_image);
        Msg.info(ArtifactDumper.class, "analysis_file " + analysis_file);
        File parent_file = analysis_file.getParentFile();
        if (parent_file != null) {
            parent_file.mkdirs();
        }

        dumpMeta(analysis_file + ".meta", program, orig_base);
        dumpFunctions(analysis_file + ".funs", program);
        dumpBlocks(analysis_file + ".blocks", program);
        dumpExternals(analysis_file + ".imports", program);
        dumpArmBlrXrefs(analysis_file + ".arm_blr", program);

        if (current_base != orig_base) {
            rebase(program, current_base);
        }
        return true;
    }
    private static Address addr(Program program, long offset) {
        AddressSpace statRam = program.getAddressFactory().getDefaultAddressSpace();
        Address retval = statRam.getAddress(0);
        String hexOffset = Long.toHexString(offset);
        try {
            retval = statRam.getAddress(hexOffset);
        } catch (Exception e) {
            Msg.debug(ArtifactDumper.class, "error getting address, return zero");
        }
        if (retval == null) {
            Msg.error(ArtifactDumper.class, "got null address for hexOffset " + hexOffset);
        }
        return retval;
    }

    public static Long getCoffOriginalImageBase(Program program) {
        long retval = -1L;
        Msg.info(ArtifactDumper.class, "in getCoffOriginalImageBase...");
        List<FileBytes> allFileBytes = program.getMemory().getAllFileBytes();
        if (allFileBytes.isEmpty()) {
            Msg.error(ArtifactDumper.class, "Unable to retrieve Program header: no FileBytes");
            return -1L;
        }
        FileBytes fileBytes = allFileBytes.get(0);
        ByteProvider bprovider = new FileBytesProvider(fileBytes);
        try {
            PortableExecutable pe = new PortableExecutable(bprovider, SectionLayout.FILE, true, true);
            NTHeader ntHeader = pe.getNTHeader();
            if (ntHeader == null) {
                Msg.error(ArtifactDumper.class, "Unable to retrieve NTHeader from PE");
                return -1L;
            }
            OptionalHeader optionalHeader = ntHeader.getOptionalHeader();
            retval = optionalHeader.getImageBase();
        } catch (RuntimeException | IOException ex) {
            Msg.error(ArtifactDumper.class, ex.getMessage());
        }
        return retval;
    }

    private static void rebase(Program program, long offset) {
        Msg.info(ArtifactDumper.class, "do rebase offset " + Long.toHexString(offset));
        Address base_addr = addr(program, offset);
        if (base_addr != null) {
            int t = program.startTransaction("rebase");
            try {
                program.setImageBase(base_addr, false);
            } catch (AddressOverflowException | LockException | IllegalStateException e1) {
                Msg.error(ArtifactDumper.class, "Rebase failed", e1);
            } finally {
                program.endTransaction(t, true);
            }
        }
    }

    private static boolean isArm(String arch) {
        return arch.equals("AARCH64") || arch.equals("ARM");
    }

    public static int getValue(String operand) {
        operand = operand.replaceAll("\\s+", "").toLowerCase();
        String[] parts = operand.split(",lsl");
        String baseStr = parts[0].replace("#", "");

        int value;
        if (baseStr.startsWith("0x")) {
            value = Integer.parseInt(baseStr.substring(2), 16);
        } else {
            value = Integer.parseInt(baseStr);
        }

        if (parts.length > 1) {
            String shiftStr = parts[1].replace("#", "");
            int shift = Integer.parseInt(shiftStr);
            value <<= shift;
        }
        return value;
    }

    private static String armWrapper(Program program, Function fun, FunctionManager fm) {
        String retval = null;
        AddressIterator iter = fun.getBody().getAddresses(false);
        int counter = 0;

        for (Address inst_addr : iter) {
            counter++;
            if (counter > 25) {
                break;
            }
            Instruction instruct = program.getListing().getInstructionAt(inst_addr);
            if (instruct == null) {
                continue;
            }
            String s = instruct.getMnemonicString().toLowerCase();
            if (s.equals("b") && instruct.getNumOperands() > 0) {
                Object[] opObjects = instruct.getOpObjects(0);
                for (Object op : opObjects) {
                    long value = 0;
                    try {
                        value = Long.parseLong(op.toString(), 16);
                    } catch (Exception ex) {
                        continue;
                    }
                    Address targetAddr = instruct.getMinAddress().getNewAddress(value);
                    Function func = fm.getFunctionAt(targetAddr);
                    if (func != null) {
                        retval = String.valueOf(targetAddr.getOffset());
                        break;
                    }
                }
            }
        }
        return retval;
    }

    private static int adjustStack(Program program, Function fun, String architecture) {
        int adjust = 0;
        AddressIterator iter = fun.getBody().getAddresses(false);
        int max_look = 10;
        int counter = 0;
        boolean got_ret = false;

        for (Address inst_addr : iter) {
            Instruction instruct = program.getListing().getInstructionAt(inst_addr);
            if (instruct == null) {
                continue;
            }
            String s = instruct.getMnemonicString().toLowerCase();

            if (!got_ret) {
                if (!s.equals("ret")) {
                    continue;
                } else {
                    got_ret = true;
                }
            }

            if (s.startsWith("add")) {
                String op0 = instruct.getDefaultOperandRepresentation(0).toLowerCase();
                if (op0.equals("sp")) {
                    if (isArm(architecture)) {
                        String op2_s = instruct.getDefaultOperandRepresentation(2).toLowerCase();
                        try {
                            adjust += getValue(op2_s);
                        } catch (Exception e) {
                            Msg.debug(ArtifactDumper.class, "failed to get value from op2_s " + op2_s);
                            break;
                        }
                    } else {
                        String op1_s = instruct.getDefaultOperandRepresentation(1).toLowerCase();
                        adjust += getValue(op1_s);
                    }
                }
            } else if (isArm(architecture) && s.startsWith("l")) {
                String addr_op = s.startsWith("ldp")
                        ? instruct.getDefaultOperandRepresentation(2).toLowerCase()
                        : instruct.getDefaultOperandRepresentation(1).toLowerCase();

                if (addr_op.contains("],")) {
                    int index = addr_op.indexOf("],") + 2;
                    String rest = addr_op.substring(index);
                    try {
                        adjust += getValue(rest);
                    } catch (Exception e) {
                        Msg.error(ArtifactDumper.class, "failed to getValue from " + rest);
                    }
                    break;
                }
            }

            counter++;
            if (counter > max_look) {
                break;
            }
        }
        return adjust;
    }
    public static void dumpExternals(String outpath, Program program) {
        File outputFile = new File(outpath);
        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        try (JsonWriter jsonWriter = new JsonWriter(new FileWriter(outputFile))) {
            JsonObject thefuns = new JsonObject();
            FunctionManager fm = program.getFunctionManager();
            String fun_addr = null;

            for (Function f : fm.getExternalFunctions()) {
                String sig = f.getSignature().getPrototypeString();
                String ret_type = f.getSignature().getReturnType().getDisplayName();
                String fname = f.getName();
                sig = sig.substring(ret_type.length()).trim();

                Address[] ex_link = NavigationUtils.getExternalLinkageAddresses(program, f.getEntryPoint());
                for (Address ax : ex_link) {
                    fun_addr = String.valueOf(ax.getOffset());
                    Msg.info(ArtifactDumper.class, "fun " + fname + " link addr " + ax);
                }

                DemangledObject demo = DemanglerUtil.demangle(program, sig);
                if (demo != null) {
                    sig = demo.getName();
                    Msg.info(ArtifactDumper.class, "demangled to " + sig);
                }
                if (fun_addr != null) {
                    thefuns.addProperty(fun_addr, sig);
                }
            }
            gson.toJson(thefuns, jsonWriter);
            Msg.info(ArtifactDumper.class, "Json of imports written to " + outpath);
        } catch (IOException e) {
            Msg.error(ArtifactDumper.class, "Failed writing externals", e);
        }
    }

    public static void dumpArmBlrXrefs(String outpath, Program program) {
        File outputFile = new File(outpath);
        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        try (JsonWriter jsonWriter = new JsonWriter(new FileWriter(outputFile))) {
            JsonObject arm_blr = new JsonObject();
            FunctionManager fm = program.getFunctionManager();

            for (Function f : fm.getExternalFunctions()) {
                String fname = f.getName();
                Address[] ex_link = NavigationUtils.getExternalLinkageAddresses(program, f.getEntryPoint());
                for (Address ax : ex_link) {
                    ReferenceIterator references = program.getReferenceManager().getReferencesTo(ax);
                    while (references.hasNext()) {
                        Reference reference = references.next();
                        Address from = reference.getFromAddress();
                        long next_pc = from.getOffset() + 4;
                        Instruction instruct = program.getListing().getInstructionAt(addr(program, next_pc));
                        if (instruct == null) {
                            continue;
                        }
                        String s = instruct.getMnemonicString().toLowerCase();
                        int counter = 0;
                        while (!(s.startsWith("blr") || s.startsWith("br"))) {
                            next_pc += 4;
                            counter++;
                            if (counter > 10) {
                                break;
                            }
                            instruct = program.getListing().getInstructionAt(addr(program, next_pc));
                            if (instruct != null) {
                                s = instruct.getMnemonicString().toLowerCase();
                            }
                        }
                        if (s.startsWith("blr") || s.startsWith("br")) {
                            arm_blr.addProperty(String.valueOf(next_pc), fname);
                        }
                    }
                }
            }
            gson.toJson(arm_blr, jsonWriter);
            Msg.info(ArtifactDumper.class, "Json of arm blr xrefs written to " + outpath);
        } catch (IOException e) {
            Msg.error(ArtifactDumper.class, "Failed writing arm blr xrefs", e);
        }
    }

    public static void dumpFunctions(String outpath, Program for_program) {
        String architecture = for_program.getLanguage().getProcessor().toString();
        Msg.info(ArtifactDumper.class, "architecture is " + architecture);

        File outputFile = new File(outpath);
        Gson gson = new GsonBuilder().setPrettyPrinting().create();

        try (JsonWriter jsonWriter = new JsonWriter(new FileWriter(outputFile))) {
            JsonObject thefuns = new JsonObject();
            FunctionManager fm = for_program.getFunctionManager();

            for (Function f : fm.getFunctions(true)) {
                AddressSetView av = f.getBody();
                AddressRangeIterator ari = av.getAddressRanges();
                JsonArray fun_ranges = new JsonArray();
                for (AddressRange address_range : ari) {
                    JsonObject jrange = new JsonObject();
                    jrange.addProperty("start", address_range.getMinAddress().getOffset());
                    jrange.addProperty("end", address_range.getMaxAddress().getOffset());
                    fun_ranges.add(jrange);
                }

                JsonObject function = new JsonObject();
                int adjust = adjustStack(for_program, f, architecture);

                function.addProperty("name", f.getName());
                function.add("ranges", fun_ranges);
                function.addProperty("adjust_sp", adjust);
                String fun_addr = String.valueOf(av.getMinAddress().getOffset());
                String wrapper_for = armWrapper(for_program, f, fm);
                if (wrapper_for != null) {
                    function.addProperty("wrapper_for", wrapper_for);
                    Msg.info(ArtifactDumper.class, "\tfunction " + fun_addr + " is a wrapper for " + wrapper_for);
                }
                thefuns.add(fun_addr, function);
            }
            gson.toJson(thefuns, jsonWriter);
            Msg.info(ArtifactDumper.class, "Json of functions written to " + outpath);
        } catch (IOException e) {
            Msg.error(ArtifactDumper.class, "Failed writing functions", e);
        }
    }

    public static void dumpBlocks(String outpath, Program program) {
        File outputFile = new File(outpath);
        Gson gson = new GsonBuilder().setPrettyPrinting().create();

        try (JsonWriter jsonWriter = new JsonWriter(new FileWriter(outputFile))) {
            jsonWriter.setIndent("  ");
            JsonObject theblocks = new JsonObject();
            BasicBlockModel bbm = new BasicBlockModel(program);
            FunctionManager fm = program.getFunctionManager();

            for (Function f : fm.getFunctionsNoStubs(true)) {
                AddressSetView av = f.getBody();
                JsonObject function = new JsonObject();
                function.addProperty("name", av.getMinAddress().getOffset());
                AddressRangeIterator ari = av.getAddressRanges();
                JsonArray funblocks = new JsonArray();

                for (AddressRange address_range : ari) {
                    AddressSetView set = new AddressSet(address_range.getMinAddress(), address_range.getMaxAddress());
                    CodeBlockIterator cbi;
                    try {
                        cbi = bbm.getCodeBlocksContaining(set, TaskMonitor.DUMMY);
                    } catch (CancelledException e) {
                        Msg.error(ArtifactDumper.class, "Cancelled getting code blocks", e);
                        return;
                    }
                    for (CodeBlock cb : cbi) {
                        JsonObject block = new JsonObject();
                        block.addProperty("start_ea", cb.getMinAddress().getOffset());
                        block.addProperty("end_ea", cb.getMaxAddress().getOffset());
                        JsonArray succs_json = new JsonArray();
                        try {
                            CodeBlockReferenceIterator succs = cb.getDestinations(TaskMonitor.DUMMY);
                            while (succs.hasNext()) {
                                CodeBlockReference s = succs.next();
                                succs_json.add(s.getDestinationAddress().getOffset());
                            }
                        } catch (CancelledException e) {
                            Msg.error(ArtifactDumper.class, "Cancelled getting destinations", e);
                        }
                        block.add("succs", succs_json);
                        funblocks.add(block);
                    }
                    if (funblocks.size() > 1) {
                        function.add("blocks", funblocks);
                        String fun_addr = String.valueOf(av.getMinAddress().getOffset());
                        theblocks.add(fun_addr, function);
                    }
                }
            }
            gson.toJson(theblocks, jsonWriter);
            Msg.debug(ArtifactDumper.class, "Json of basic blocks written to " + outpath);
        } catch (IOException e) {
            Msg.error(ArtifactDumper.class, "Failed writing blocks", e);
        }
    }
    public static void dumpMeta(String outpath, Program for_program, long original_start) {

        File outputFile = new File(outpath);
        Gson gson = new GsonBuilder().setPrettyPrinting().create();

        try (JsonWriter jsonWriter = new JsonWriter(new FileWriter(outputFile))) {
            JsonObject meta = new JsonObject();
            meta.addProperty("image_base", original_start);
            meta.addProperty("analysis_by", "Ghidra");
            String date = LocalDate.now().toString();
            meta.addProperty("date", date);
            gson.toJson(meta, jsonWriter);
            Msg.debug(ArtifactDumper.class, "Json of meta data written to " + outpath);
        } catch (IOException e) {
            Msg.error(ArtifactDumper.class, "Failed writing meta", e);
        }
    }
}

