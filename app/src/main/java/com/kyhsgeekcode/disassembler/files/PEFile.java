package com.kyhsgeekcode.disassembler.files;

import com.kyhsgeekcode.disassembler.ImportSymbol;
import com.kyhsgeekcode.disassembler.NotThisFormatException;
import com.kyhsgeekcode.disassembler.Symbol;

import org.boris.pecoff4j.DOSHeader;
import org.boris.pecoff4j.ExportDirectory;
import org.boris.pecoff4j.ImageData;
import org.boris.pecoff4j.ImportDirectory;
import org.boris.pecoff4j.ImportDirectoryEntry;
import org.boris.pecoff4j.OptionalHeader;
import org.boris.pecoff4j.PE;
import org.boris.pecoff4j.RVAConverter;
import org.boris.pecoff4j.io.PEParser;
import org.jetbrains.annotations.NotNull;

import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import kotlin.io.FilesKt;
import nl.lxtreme.binutils.elf.Elf;
import nl.lxtreme.binutils.elf.MachineType;
import timber.log.Timber;

public class PEFile extends AbstractFile {
    PE pe;
    ArrayList<TLS> tlss = new ArrayList<>();
    private final DeferredFileBackedBinaryContent binaryContent;
    private boolean contentLoaded;

    public PEFile(File file, byte[] filec) throws IOException, NotThisFormatException {
        this(file, filec, null);
    }

    public PEFile(File file, byte[] filec, BinaryContentLoader deferredContentLoader) throws IOException, NotThisFormatException {
        path = file.getPath();
        byte[] parsingBytes = filec;
        if (parsingBytes == null) {
            parsingBytes = deferredContentLoader != null
                    ? deferredContentLoader.load()
                    : FilesKt.readBytes(file);
        }
        binaryContent = new DeferredFileBackedBinaryContent(
                file,
                deferredContentLoader == null ? parsingBytes : null,
                deferredContentLoader
        );
        try {
            pe = PEParser.parse(file);
        } catch (NegativeArraySizeException e) {
            throw new NotThisFormatException(/*"PECOFFJ's Parser threw an exception."*/);
        } catch (EOFException e) {
            throw new RuntimeException("The PE parser threw EOFException. The file may be corrupted.");
        }
        if (pe == null || pe.getSignature() == null || !pe.getSignature().isValid()) {
            throw new NotThisFormatException();
        }
        DOSHeader dosh = pe.getDosHeader();
        ImageData imd = pe.getImageData();
        OptionalHeader oph = pe.getOptionalHeader();
        int machine = pe.getCoffHeader().getMachine();
        //byte[] bytes=imd.getArchitecture();
        //int machine=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getShort()&0xFFFF;
        setMachineType(getMachineTypeFromPE(machine));
        RVAConverter rvc = pe.getSectionTable().getRVAConverter();
        long imageBase = oph.getImageBase();
        setCodeSectionBase(rvc.convertVirtualAddressToRawDataPointer(oph.getBaseOfCode()));
        setCodeSectionLimit(getCodeSectionBase() + oph.getSizeOfCode());
        setCodeVirtAddr(imageBase + oph.getBaseOfCode());
        // Libraries can have no entry point.
        setEntryPoint(oph.getAddressOfEntryPoint() == 0 ? 0 : imageBase + oph.getAddressOfEntryPoint());

        getExportSymbols().clear();
        getImportSymbols().clear();
        parseImports(imd.getImportTable(), ByteBuffer.wrap(parsingBytes).order(ByteOrder.LITTLE_ENDIAN), rvc);
        parseExports(imd.getExportTable(), ByteBuffer.wrap(parsingBytes).order(ByteOrder.LITTLE_ENDIAN), rvc);
        //parse TLS
        try {
            byte[] tlsb = imd.getTlsTable();
            if (tlsb != null) {
                ByteBuffer tlsBuf = ByteBuffer.wrap(tlsb).order(ByteOrder.LITTLE_ENDIAN);
                /*Dword 6*/
                while (tlsBuf.remaining() > 0) {
                    int StartAddressOfRawData = tlsBuf.getInt();
                    int EndAddressOfRawData = tlsBuf.getInt();
                    int AddressOfIndex = tlsBuf.getInt();
                    int AddressOfCallBacks = tlsBuf.getInt();
                    int SizeOfZeroFill = tlsBuf.getInt();
                    int Characteristics = tlsBuf.getInt();
                    TLS tls = new TLS();
                    tls.StartAddressOfRawData = StartAddressOfRawData;
                    tls.EndAddressOfRawData = EndAddressOfRawData;
                    tls.AddressOfIndex = AddressOfIndex;
                    tls.AddressOfCallBacks = AddressOfCallBacks;
                    tls.SizeOfZeroFill = SizeOfZeroFill;
                    tls.Characteristics = Characteristics;
                    tlss.add(tls);
                }
            }
        } catch (BufferUnderflowException e) {
            Timber.d(e, "Error parsing PE File");
        }

    }

    private void parseImports(ImportDirectory directory, ByteBuffer file, RVAConverter rvc) {
        if (directory == null) {
            return;
        }
        boolean is64Bit = pe.getOptionalHeader().isPE32plus();
        int thunkSize = is64Bit ? 8 : 4;
        long ordinalFlag = is64Bit ? Long.MIN_VALUE : 0x80000000L;
        for (int i = 0; i < directory.size(); i++) {
            ImportDirectoryEntry dll = directory.getEntry(i);
            if (dll == null) {
                continue;
            }
            String dllName = readString(file, dll.getNameRVA(), rvc);
            int addressTable = dll.getImportAddressTableRVA();
            // Some linkers leave the lookup table out. The address table has the same contents.
            int lookupTable = dll.getImportLookupTableRVA() != 0 ? dll.getImportLookupTableRVA() : addressTable;
            int thunkOffset = rvc.convertVirtualAddressToRawDataPointer(lookupTable);
            for (int offset = 0; ; offset += thunkSize) {
                long thunk = is64Bit
                        ? file.getLong(thunkOffset + offset)
                        : file.getInt(thunkOffset + offset) & 0xFFFFFFFFL;
                if (thunk == 0) {
                    break;
                }
                ImportSymbol symbol = new ImportSymbol();
                symbol.owner = dllName;
                symbol.name = (thunk & ordinalFlag) != 0
                        ? ordinalName(thunk & 0xFFFF)
                        // A 2-byte hint comes before the name.
                        : readString(file, (int) thunk + 2, rvc);
                symbol.setDemangled(symbol.name);
                symbol.address = pe.getOptionalHeader().getImageBase() + addressTable + offset;
                getImportSymbols().add(symbol);
            }
        }
    }

    private void parseExports(ExportDirectory directory, ByteBuffer file, RVAConverter rvc) {
        if (directory == null) {
            return;
        }
        // The name and ordinal tables are parallel. The ordinals in it are indexes of the address table.
        Map<Integer, List<String>> namesByIndex = new HashMap<>();
        int nameTable = rvc.convertVirtualAddressToRawDataPointer((int) directory.getNamePointerRVA());
        int ordinalTable = rvc.convertVirtualAddressToRawDataPointer((int) directory.getOrdinalTableRVA());
        for (int i = 0; i < directory.getNumberOfNamePointers(); i++) {
            int index = file.getShort(ordinalTable + 2 * i) & 0xFFFF;
            if (!namesByIndex.containsKey(index)) {
                namesByIndex.put(index, new ArrayList<>());
            }
            namesByIndex.get(index).add(readString(file, file.getInt(nameTable + 4 * i), rvc));
        }
        int addressTable = rvc.convertVirtualAddressToRawDataPointer((int) directory.getExportAddressTableRVA());
        for (int index = 0; index < directory.getAddressTableEntries(); index++) {
            long rva = file.getInt(addressTable + 4 * index) & 0xFFFFFFFFL;
            if (rva == 0) {
                continue; // An unused ordinal
            }
            List<String> names = namesByIndex.get(index);
            if (names == null) {
                names = Collections.singletonList(ordinalName(directory.getOrdinalBase() + index));
            }
            for (String name : names) {
                Symbol symbol = new Symbol();
                symbol.name = name;
                symbol.demangled = name;
                symbol.st_value = pe.getOptionalHeader().getImageBase() + rva;
                symbol.type = Symbol.Type.STT_FUNC;
                symbol.bind = Symbol.Bind.STB_GLOBAL;
                getExportSymbols().add(symbol);
            }
        }
    }

    private static String readString(ByteBuffer file, int rva, RVAConverter rvc) {
        return Elf.getZString(file.array(), (long) rvc.convertVirtualAddressToRawDataPointer(rva));
    }

    private static String ordinalName(long ordinal) {
        return "Ordinal " + ordinal;
    }

    @Override
    public byte[] getBinaryContents() {
        if (!contentLoaded) {
            fileContents = binaryContent.contents();
            contentLoaded = true;
        }
        return fileContents;
    }

    @Override
    public long getBinaryLength() {
        return contentLoaded ? fileContents.length : binaryContent.length();
    }

    //https://docs.microsoft.com/ko-kr/windows/desktop/api/winnt/ns-winnt-_image_file_header
    private MachineType getMachineTypeFromPE(int machine) {
        int h = org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_I386;
        switch (machine) {
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_I386:
                return MachineType.i386;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_IA64:
                return MachineType.IA_64;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_AMD64:
                return MachineType.x86_64;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_AM33:
                return MachineType.ARC;//?
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_ARM:
                return MachineType.ARM;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_EBC:
                return MachineType.XTENSA;//?
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_M32R:
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_MIPS16:
                return MachineType.MIPS;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_MIPSFPU:
                return MachineType.MIPS;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_MIPSFPU16:
                return MachineType.MIPS;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_POWERPC:
                return MachineType.PPC;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_POWERPCFP:
                return MachineType.PPC;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_R4000:
                return MachineType.MIPS;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_SH3:
                return MachineType.MIPS;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_SH3DSP:
                return MachineType.MIPS;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_SH4:
                return MachineType.MIPS;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_SH5:
                return MachineType.MIPS;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_THUMB:
                return MachineType.ARM;
            case org.boris.pecoff4j.constant.MachineType.IMAGE_FILE_MACHINE_WCEMIPSV2:
                return MachineType.MIPS;
        }
        //I don't know
        return nl.lxtreme.binutils.elf.MachineType.i386;
    }

    @Override
    public String toString() {
        StringBuilder builder = new StringBuilder(super.toString());
        builder.append(ls).append(ls);
        builder.append("======Export Table=====");
        builder.append(ls);
        for (Symbol sym : getExportSymbols()) {
            builder.append(sym.toString());
            builder.append(ls);
        }
        builder.append(ls);
        builder.append("======Import Table=====");
        builder.append(ls);
        for (ImportSymbol importSymbol : getImportSymbols()) {
            builder.append(importSymbol.toString());
            builder.append(ls);
        }

        builder.append("======Thread Local Storage Table=====");
        builder.append(ls);
        for (TLS tls : tlss) {
            builder.append(tls.toString());
            builder.append(ls);
        }
        builder.append(pe.toString());
        return builder.toString();
    }

    class TLS {
        int StartAddressOfRawData;
        int EndAddressOfRawData;
        int AddressOfIndex;
        int AddressOfCallBacks;
        int SizeOfZeroFill;
        int Characteristics;

        @NotNull
        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder("TLS at ");
            sb.append(StartAddressOfRawData);
            sb.append("~");
            sb.append(EndAddressOfRawData);
            sb.append("(Index at ");
            sb.append(AddressOfIndex);
            sb.append("), callback at ");
            sb.append(AddressOfCallBacks);
            sb.append(", zerofillsize=");
            sb.append(SizeOfZeroFill);
            sb.append(", characteristics=");
            sb.append(Characteristics);
            return sb.toString();
        }

    }
}
