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
import java.nio.charset.StandardCharsets;
import java.util.function.LongPredicate;

import generic.jar.ResourceFile;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.Application;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

/**
 * The fixed parts of the Commodore 64 memory map that the {@link C64Loader} lays out and the
 * C64 reference analyzer uses: the BASIC and KERNAL ROMs, the IO area and the character ROM.
 * <p>
 * Each region is one memory block named after the region. When the loaded program has no bytes
 * in the region's range the block is placed in the default (RAM) space at its real address, so
 * the listing and the decompiler see it directly. When the program overlaps the range the
 * block becomes an overlay with the same name ({@code KERNAL::E000}). CHARGEN shares its range
 * with IO and is always an overlay.
 */
public enum C64MemoryMap {

	BASIC(0xA000, 0x2000),
	IO(0xD000, 0x1000),
	CHARGEN(0xD000, 0x1000),
	KERNAL(0xE000, 0x2000);

	/** Program information option set by the loader; the analyzer only runs when it is set. */
	public static final String PROGRAM_INFO_OPTION = "C64 Memory Map";

	/** Folder under the 6502 module's data directory that holds the symbol files. */
	public static final String SYMBOL_DIR = "c64";

	public final int start;
	public final int size;

	C64MemoryMap(int start, int size) {
		this.start = start;
		this.size = size;
	}

	public int end() {
		return start + size - 1;
	}

	public boolean contains(long offset) {
		return offset >= start && offset <= end();
	}

	/**
	 * {@return the block holding this region in the program, or null if there is none}
	 * @param program the program
	 */
	public MemoryBlock getBlock(Program program) {
		return program.getMemory().getBlock(name());
	}

	/**
	 * {@return the address space that holds this region in the program: an overlay space or the
	 * default space, or null if the program has no block for the region}
	 * @param program the program
	 */
	public AddressSpace getSpace(Program program) {
		MemoryBlock block = getBlock(program);
		return block == null ? null : block.getStart().getAddressSpace();
	}

	/**
	 * {@return true if the program has this region as an overlay block}
	 * @param program the program
	 */
	public boolean isOverlay(Program program) {
		MemoryBlock block = getBlock(program);
		return block != null && block.isOverlay();
	}

	/**
	 * {@return true if the program was laid out by the C64 loader}
	 * @param program the program
	 */
	public static boolean isC64Program(Program program) {
		Options info = program.getOptions(Program.PROGRAM_INFO);
		return info.getBoolean(PROGRAM_INFO_OPTION, false);
	}

	/**
	 * Applies a symbol file from the module's {@code data/c64} folder. Each line is
	 * {@code NAME ADDRESS [f|l]}; ADDRESS is hex, optionally prefixed with a region name
	 * ({@code KERNAL::FFD2}) to put the symbol in that region's block. {@code f} makes a
	 * function when the block holds bytes; otherwise a label is created. Lines starting with
	 * {@code #} are comments.
	 *
	 * @param program the program
	 * @param fileName the file name in {@code data/c64}
	 * @param wanted which addresses (the offset, without the region) to create symbols for
	 * @param log the import log
	 */
	public static void applySymbolFile(Program program, String fileName, LongPredicate wanted,
			MessageLog log) {
		ResourceFile file;
		try {
			file = Application.getModuleDataFile(SYMBOL_DIR + "/" + fileName);
		}
		catch (FileNotFoundException e) {
			log.appendMsg("C64 symbol file not found: " + fileName);
			return;
		}
		try (BufferedReader reader = new BufferedReader(
			new InputStreamReader(file.getInputStream(), StandardCharsets.UTF_8))) {
			String line;
			int lineNumber = 0;
			while ((line = reader.readLine()) != null) {
				lineNumber++;
				line = line.strip();
				if (line.isEmpty() || line.startsWith("#")) {
					continue;
				}
				String[] parts = line.split("\\s+");
				if (parts.length < 2) {
					log.appendMsg(fileName + ":" + lineNumber + ": expected NAME ADDRESS [f|l]");
					continue;
				}
				boolean function = parts.length > 2 && parts[2].equalsIgnoreCase("f");
				applySymbol(program, parts[0], parts[1], function, wanted,
					fileName + ":" + lineNumber, log);
			}
		}
		catch (IOException e) {
			log.appendMsg("Could not read C64 symbol file " + fileName + ": " + e.getMessage());
		}
	}

	private static void applySymbol(Program program, String name, String addressText,
			boolean function, LongPredicate wanted, String where, MessageLog log) {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		String offsetText = addressText;
		int separator = addressText.indexOf("::");
		if (separator >= 0) {
			String regionName = addressText.substring(0, separator);
			offsetText = addressText.substring(separator + 2);
			C64MemoryMap region;
			try {
				region = valueOf(regionName.toUpperCase());
			}
			catch (IllegalArgumentException e) {
				log.appendMsg(where + ": unknown region " + regionName);
				return;
			}
			space = region.getSpace(program);
			if (space == null) {
				return; // region not present in this program
			}
		}
		if (offsetText.startsWith("0x") || offsetText.startsWith("0X")) {
			offsetText = offsetText.substring(2);
		}
		Address address;
		try {
			long offset = Long.parseLong(offsetText, 16);
			if (!wanted.test(offset)) {
				return;
			}
			address = space.getAddress(offset);
		}
		catch (NumberFormatException e) {
			log.appendMsg(where + ": bad address " + addressText);
			return;
		}
		MemoryBlock block = program.getMemory().getBlock(address);
		if (block == null) {
			return; // nothing loaded there in this program
		}
		try {
			if (function && block.isInitialized() && block.isExecute() &&
				program.getFunctionManager().getFunctionAt(address) == null) {
				AbstractProgramLoader.markAsFunction(program, name, address);
				if (program.getFunctionManager().getFunctionAt(address) != null) {
					return;
				}
			}
			Symbol symbol =
				program.getSymbolTable().createLabel(address, name, SourceType.IMPORTED);
			symbol.setPrimary();
		}
		catch (Exception e) {
			log.appendMsg(where + ": could not create " + name + ": " + e.getMessage());
		}
	}
}
