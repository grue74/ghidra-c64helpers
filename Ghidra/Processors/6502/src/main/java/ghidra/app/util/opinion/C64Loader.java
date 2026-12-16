/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.opinion;

import java.io.*;
import java.nio.file.Files;
import java.util.*;

import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.model.DomainObject;
import ghidra.framework.preferences.Preferences;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Loads a Commodore 64 program (.prg, with a 2-byte load address) or a raw binary (.bin, at a
 * load address you enter) for the 6510 and lays out the C64 memory map around it: RAM, the
 * BASIC and KERNAL ROMs (from ROM files you point to once), the IO area and the character ROM,
 * with symbols for each of them. See {@link C64MemoryMap} for where each region is placed.
 */
public class C64Loader extends AbstractProgramWrapperLoader {

	public static final String NAME = "Commodore 64 Program (PRG/BIN)";

	private static final String LANGUAGE_ID = "6510:LE:16:default";
	private static final String COMPILER_ID = "default";

	static final String OPTION_HEADER = "PRG Load Address Header";
	static final String OPTION_LOAD_ADDRESS = "Load Address";
	static final String OPTION_ENTRY = "Entry Point";
	static final String OPTION_BASIC_ROM = "BASIC ROM File";
	static final String OPTION_KERNAL_ROM = "KERNAL ROM File";
	static final String OPTION_CHARGEN_ROM = "CHARGEN ROM File";

	private static final String PREF_PREFIX = "C64Loader.";

	private static final String GROUP_PROGRAM = "Program";
	private static final String GROUP_ROMS = "C64 ROM Images";
	private static final String GROUP_SYMBOLS = "C64 Symbols";

	private static final int MEMORY_SIZE = 0x10000;

	private static final String STACK_BLOCK = "STACK";
	private static final int STACK_START = 0x0100;
	private static final int STACK_END = 0x01FF;

	/** Symbol files in data/c64, applied in this order. */
	private static final String[] SYMBOL_FILES = { "RAM.txt", "IO.txt", "BASIC.txt", "KERNAL.txt" };

	/** Groups of symbols that can be left out, each an address range of one symbol file. */
	enum SymbolGroup {
		ZERO_PAGE("Zero Page Symbols ($00-$FF)", "-zpSymbols", "RAM.txt", 0x0000, 0x00FF),
		SYSTEM("System Variable Symbols ($0100-$02FF)", "-systemSymbols", "RAM.txt", 0x0100,
				0x02FF),
		VECTORS("Vector Symbols ($0300-$03FF)", "-vectorSymbols", "RAM.txt", 0x0300, 0x03FF),
		OTHER_RAM("Other RAM Symbols ($0400-$FFFF)", "-ramSymbols", "RAM.txt", 0x0400, 0xFFFF),
		IO("IO Symbols ($D000-$DFFF)", "-ioSymbols", "IO.txt", 0x0000, 0xFFFF),
		BASIC("BASIC ROM Symbols ($A000-$BFFF)", "-basicSymbols", "BASIC.txt", 0x0000, 0xFFFF),
		KERNAL("KERNAL ROM Symbols ($E000-$FFFF)", "-kernalSymbols", "KERNAL.txt", 0x0000,
				0xFFFF);

		final String optionName;
		final String argument;
		final String file;
		final long first;
		final long last;

		SymbolGroup(String optionName, String argument, String file, long first, long last) {
			this.optionName = optionName;
			this.argument = argument;
			this.file = file;
			this.first = first;
			this.last = last;
		}

		boolean contains(long offset) {
			return offset >= first && offset <= last;
		}
	}

	@Override
	public String getName() {
		return NAME;
	}

	@Override
	public Collection<String> getAssociatedFileExtensions() {
		return List.of("prg", "bin");
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		String name = provider.getName() == null ? "" : provider.getName().toLowerCase();
		long length = provider.length();
		boolean prg = name.endsWith(".prg") && length > 2 && length <= MEMORY_SIZE + 2;
		boolean bin = name.endsWith(".bin") && length > 0 && length <= MEMORY_SIZE;
		if (!prg && !bin) {
			return List.of();
		}
		return List.of(
			new LoadSpec(this, 0, new LanguageCompilerSpecPair(LANGUAGE_ID, COMPILER_ID), true));
	}

	private static boolean isPrgName(ByteProvider provider) {
		String name = provider.getName();
		return name != null && name.toLowerCase().endsWith(".prg");
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		List<Option> list = new ArrayList<>();
		boolean prg = isPrgName(provider);
		Address loadAddress = null;
		Address entry = null;
		try {
			AddressSpace space = loadSpec.getLanguageCompilerSpec()
					.getLanguage()
					.getAddressFactory()
					.getDefaultAddressSpace();
			if (prg && provider.length() > 2) {
				byte[] header = provider.readBytes(0, 2);
				int start = (header[0] & 0xff) | ((header[1] & 0xff) << 8);
				loadAddress = space.getAddress(start);
				byte[] data = provider.readBytes(2, Math.min(provider.length() - 2, 256));
				int sys = findSysAddress(start, data);
				if (sys >= 0) {
					entry = space.getAddress(sys);
				}
			}
		}
		catch (IOException | AddressOutOfBoundsException e) {
			// leave the defaults empty; the user enters them
		}

		list.add(Option.newBoolean(OPTION_HEADER)
				.group(GROUP_PROGRAM)
				.value(prg)
				.commandLineArgument(createArg("-prgHeader"))
				.description("The file starts with a 2-byte load address (a .prg file).")
				.build());
		list.add(Option.newAddress(OPTION_LOAD_ADDRESS)
				.group(GROUP_PROGRAM)
				.value(loadAddress)
				.commandLineArgument(createArg("-loadAddress"))
				.description("Where the program is loaded. For a .prg file this comes from " +
					"its header; for a .bin file it must be entered.")
				.build());
		list.add(Option.newAddress(OPTION_ENTRY)
				.group(GROUP_PROGRAM)
				.value(entry)
				.commandLineArgument(createArg("-entry"))
				.description("Where the code starts. Empty: the SYS address of the BASIC " +
					"line if there is one, otherwise the load address.")
				.build());
		list.add(romOption(OPTION_BASIC_ROM, "-basicRom", "8K BASIC ROM image ($A000)"));
		list.add(romOption(OPTION_KERNAL_ROM, "-kernalRom", "8K KERNAL ROM image ($E000)"));
		list.add(romOption(OPTION_CHARGEN_ROM, "-chargenRom",
			"4K character ROM image ($D000, as an overlay)"));
		for (SymbolGroup group : SymbolGroup.values()) {
			list.add(Option.newBoolean(group.optionName)
					.group(GROUP_SYMBOLS)
					.value(!"false".equals(
						Preferences.getProperty(PREF_PREFIX + group.optionName, "true")))
					.commandLineArgument(createArg(group.argument))
					.description("Create the symbols from " + group.file + " in this range. " +
						"The choice is remembered for the next import.")
					.build());
		}
		list.addAll(super.getDefaultOptions(provider, loadSpec, domainObject, loadIntoProgram,
			mirrorFsLayout));
		return list;
	}

	private Option romOption(String name, String arg, String what) {
		return new C64RomFileOption(name, Preferences.getProperty(PREF_PREFIX + name, ""),
			createArg(arg), GROUP_ROMS,
			what + ". The path is remembered for the next import. " +
				"Empty: the block is created without bytes, but still gets its symbols.");
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		String superMessage = super.validateOptions(provider, loadSpec, options, program);
		if (superMessage != null) {
			return superMessage;
		}
		for (Option option : options) {
			String name = option.getName();
			Object value = option.getValue();
			switch (name) {
				case OPTION_HEADER:
					if (!(value instanceof Boolean)) {
						return name + " must be a boolean";
					}
					break;
				case OPTION_LOAD_ADDRESS:
				case OPTION_ENTRY:
					if (value != null && !(value instanceof Address)) {
						return name + " must be an address";
					}
					break;
				case OPTION_BASIC_ROM:
				case OPTION_KERNAL_ROM:
				case OPTION_CHARGEN_ROM:
					if (value != null && !(value instanceof String)) {
						return name + " must be a file path";
					}
					String path = value == null ? "" : ((String) value).strip();
					if (!path.isEmpty() && !new File(path).isFile()) {
						return name + ": file not found: " + path;
					}
					break;
				default:
					if (isSymbolGroupOption(name) && !(value instanceof Boolean)) {
						return name + " must be a boolean";
					}
					break;
			}
		}
		try {
			checkLayout(provider, options);
		}
		catch (IOException e) {
			return e.getMessage();
		}
		return null;
	}

	/**
	 * Checks that the program fits in the 64K address space.
	 * @return the load address
	 */
	private static int checkLayout(ByteProvider provider, List<Option> options) throws IOException {
		boolean header = OptionUtils.getOption(OPTION_HEADER, options, isPrgName(provider));
		Address loadAddress = OptionUtils.getOption(OPTION_LOAD_ADDRESS, options, (Address) null);
		long length = provider.length() - (header ? 2 : 0);
		if (length <= 0) {
			throw new LoadException("The file has no program bytes");
		}
		int start;
		if (loadAddress != null) {
			start = (int) loadAddress.getOffset();
		}
		else if (header) {
			byte[] bytes = provider.readBytes(0, 2);
			start = (bytes[0] & 0xff) | ((bytes[1] & 0xff) << 8);
		}
		else {
			throw new LoadException(
				"Enter the Load Address in the import options (Options... button)");
		}
		if (start + length > MEMORY_SIZE) {
			throw new LoadException(String.format(
				"The program ($%04X + %d bytes) does not fit below $10000", start, length));
		}
		return start;
	}

	@Override
	protected void createDefaultMemoryBlocks(Program program, ImporterSettings settings) {
		// The loader lays out the whole 64K itself; the pspec's ZERO_PAGE and STACK blocks
		// would only conflict with it.
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		ByteProvider provider = settings.provider();
		List<Option> options = settings.options();
		MessageLog log = settings.log();
		TaskMonitor monitor = settings.monitor();

		boolean header = OptionUtils.getOption(OPTION_HEADER, options, isPrgName(provider));
		int start = checkLayout(provider, options);
		int offset = header ? 2 : 0;
		byte[] data = provider.readBytes(offset, provider.length() - offset);
		int end = start + data.length - 1;

		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Memory memory = program.getMemory();
		try {
			// The program itself
			MemoryBlock prgBlock = memory.createInitializedBlock(blockName(settings),
				space.getAddress(start), new ByteArrayInputStream(data), data.length, monitor,
				false);
			setPermissions(prgBlock, true, true, true);

			// ROMs and IO: in the RAM space where the program leaves the range free,
			// otherwise as overlays
			byte[] basic = readRom(options, OPTION_BASIC_ROM, C64MemoryMap.BASIC.size, log);
			byte[] kernal = readRom(options, OPTION_KERNAL_ROM, C64MemoryMap.KERNAL.size, log);
			byte[] chargen =
				readRom(options, OPTION_CHARGEN_ROM, C64MemoryMap.CHARGEN.size, log);

			List<MemoryBlock> mainBlocks = new ArrayList<>();
			mainBlocks.add(prgBlock);
			createRegion(memory, space, C64MemoryMap.BASIC, basic, start, end, monitor,
				mainBlocks);
			createRegion(memory, space, C64MemoryMap.IO, null, start, end, monitor, mainBlocks);
			createRegion(memory, space, C64MemoryMap.KERNAL, kernal, start, end, monitor,
				mainBlocks);
			if (chargen != null) {
				MemoryBlock block = createBlock(memory, space, C64MemoryMap.CHARGEN, chargen,
					true, monitor);
				setPermissions(block, true, false, false);
			}

			// The 6502 stack page as a block named STACK (as in the 6510 pspec): the Debugger's
			// emulator puts its stack there. Without it the whole 64K is mapped, the emulator
			// finds no room for a stack, leaves SP at 0 and fails at the first JSR.
			if (end < STACK_START || start > STACK_END) {
				MemoryBlock stack = memory.createUninitializedBlock(STACK_BLOCK,
					space.getAddress(STACK_START), STACK_END - STACK_START + 1, false);
				setPermissions(stack, true, true, true);
				mainBlocks.add(stack);
			}

			// RAM everywhere else in the 64K
			fillRam(memory, space, mainBlocks);
		}
		catch (LockException | MemoryConflictException | AddressOverflowException e) {
			throw new LoadException("Could not create the C64 memory map: " + e.getMessage(), e);
		}

		program.getOptions(Program.PROGRAM_INFO).setBoolean(C64MemoryMap.PROGRAM_INFO_OPTION,
			true);

		for (String file : SYMBOL_FILES) {
			monitor.checkCancelled();
			List<SymbolGroup> groups = new ArrayList<>();
			for (SymbolGroup group : SymbolGroup.values()) {
				if (group.file.equals(file) &&
					OptionUtils.getOption(group.optionName, options, true)) {
					groups.add(group);
				}
			}
			if (!groups.isEmpty()) {
				C64MemoryMap.applySymbolFile(program, file,
					at -> groups.stream().anyMatch(g -> g.contains(at)), log);
			}
		}

		Address entry = entryPoint(options, space, start, data);
		if (entry != null && memory.contains(entry)) {
			program.getSymbolTable().addExternalEntryPoint(entry);
			AbstractProgramLoader.markAsFunction(program, "start", entry);
		}

		rememberOptions(options);
	}

	private static String blockName(ImporterSettings settings) {
		String name = settings.importNameOnly();
		return name == null || name.isBlank() ? "PRG" : name;
	}

	/**
	 * Creates a ROM or IO region: in the RAM space if the program does not overlap it,
	 * otherwise as an overlay.
	 */
	private static void createRegion(Memory memory, AddressSpace space, C64MemoryMap region,
			byte[] bytes, int prgStart, int prgEnd, TaskMonitor monitor,
			List<MemoryBlock> mainBlocks) throws LockException, MemoryConflictException,
			AddressOverflowException, CancelledException {
		boolean overlaps = prgStart <= region.end() && prgEnd >= region.start;
		MemoryBlock block = createBlock(memory, space, region, bytes, overlaps, monitor);
		if (region == C64MemoryMap.IO) {
			setPermissions(block, true, true, false);
			block.setVolatile(true);
		}
		else {
			setPermissions(block, true, false, true);
		}
		if (!overlaps) {
			mainBlocks.add(block);
		}
	}

	private static MemoryBlock createBlock(Memory memory, AddressSpace space,
			C64MemoryMap region, byte[] bytes, boolean overlay, TaskMonitor monitor)
			throws LockException, MemoryConflictException, AddressOverflowException,
			CancelledException {
		Address start = space.getAddress(region.start);
		if (bytes == null) {
			return memory.createUninitializedBlock(region.name(), start, region.size, overlay);
		}
		return memory.createInitializedBlock(region.name(), start,
			new ByteArrayInputStream(bytes), bytes.length, monitor, overlay);
	}

	private static void setPermissions(MemoryBlock block, boolean read, boolean write,
			boolean execute) {
		block.setRead(read);
		block.setWrite(write);
		block.setExecute(execute);
	}

	/** Fills every part of $0000-$FFFF not covered by the given blocks with uninitialized RAM. */
	private static void fillRam(Memory memory, AddressSpace space, List<MemoryBlock> blocks)
			throws LockException, MemoryConflictException, AddressOverflowException {
		List<MemoryBlock> sorted = new ArrayList<>(blocks);
		sorted.sort(Comparator.comparingLong(b -> b.getStart().getOffset()));
		long next = 0;
		for (MemoryBlock block : sorted) {
			long blockStart = block.getStart().getOffset();
			if (blockStart > next) {
				createRam(memory, space, next, blockStart - 1);
			}
			next = Math.max(next, block.getEnd().getOffset() + 1);
		}
		if (next < MEMORY_SIZE) {
			createRam(memory, space, next, MEMORY_SIZE - 1);
		}
	}

	private static void createRam(Memory memory, AddressSpace space, long from, long to)
			throws LockException, MemoryConflictException, AddressOverflowException {
		String name = String.format("RAM_%04X", from);
		MemoryBlock block =
			memory.createUninitializedBlock(name, space.getAddress(from), to - from + 1, false);
		setPermissions(block, true, true, true);
	}

	private static byte[] readRom(List<Option> options, String optionName, int size,
			MessageLog log) {
		String path = OptionUtils.getOption(optionName, options, "");
		if (path == null || path.isBlank()) {
			return null;
		}
		File file = new File(path.strip());
		try {
			byte[] bytes = Files.readAllBytes(file.toPath());
			if (bytes.length != size) {
				log.appendMsg(String.format("%s %s is %d bytes, expected %d; not loaded",
					optionName, file, bytes.length, size));
				return null;
			}
			return bytes;
		}
		catch (IOException e) {
			log.appendMsg(optionName + " " + file + " could not be read: " + e.getMessage());
			return null;
		}
	}

	private static boolean isSymbolGroupOption(String name) {
		for (SymbolGroup group : SymbolGroup.values()) {
			if (group.optionName.equals(name)) {
				return true;
			}
		}
		return false;
	}

	/** Saves the ROM paths and symbol choices as the defaults for the next import. */
	private static void rememberOptions(List<Option> options) {
		for (SymbolGroup group : SymbolGroup.values()) {
			boolean on = OptionUtils.getOption(group.optionName, options, true);
			Preferences.setProperty(PREF_PREFIX + group.optionName, Boolean.toString(on));
		}
		for (String name : List.of(OPTION_BASIC_ROM, OPTION_KERNAL_ROM, OPTION_CHARGEN_ROM)) {
			String path = OptionUtils.getOption(name, options, "");
			Preferences.setProperty(PREF_PREFIX + name, path == null ? "" : path.strip());
		}
		Preferences.store();
	}

	private static Address entryPoint(List<Option> options, AddressSpace space, int start,
			byte[] data) {
		Address entry = OptionUtils.getOption(OPTION_ENTRY, options, (Address) null);
		if (entry != null) {
			return space.getAddress(entry.getOffset());
		}
		int sys = findSysAddress(start, data);
		return space.getAddress(sys >= 0 ? sys : start);
	}

	/**
	 * Finds the address in a BASIC start line such as {@code 10 SYS2061}.
	 * @param start the load address of the bytes
	 * @param data the program bytes (without the load address header)
	 * @return the SYS address, or -1 if the program does not start with a SYS line
	 */
	static int findSysAddress(int start, byte[] data) {
		if (start != 0x0801 || data.length < 6) {
			return -1;
		}
		// next-line link (2), line number (2), then tokens up to a 0 byte
		for (int i = 4; i < data.length && data[i] != 0; i++) {
			if ((data[i] & 0xff) != 0x9e) { // SYS token
				continue;
			}
			int j = i + 1;
			while (j < data.length && (data[j] == ' ' || data[j] == '(')) {
				j++;
			}
			int value = 0;
			int digits = 0;
			while (j < data.length && data[j] >= '0' && data[j] <= '9' && digits < 5) {
				value = value * 10 + (data[j] - '0');
				j++;
				digits++;
			}
			return digits > 0 && value < MEMORY_SIZE ? value : -1;
		}
		return -1;
	}
}
