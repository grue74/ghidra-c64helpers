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
package ghidra.app.plugin.core.c64emu;

import ghidra.app.util.opinion.C64MemoryMap;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;

/**
 * The three C64 ROMs the emulator banks in and out. A missing ROM (null) reads as the RAM
 * under it.
 *
 * @param basic BASIC, $A000-$BFFF, 8 KB
 * @param kernal KERNAL, $E000-$FFFF, 8 KB
 * @param chargen character ROM, $D000-$DFFF, 4 KB
 */
public record C64Roms(byte[] basic, byte[] kernal, byte[] chargen) {

	/** No ROMs */
	public static final C64Roms NONE = new C64Roms(null, null, null);

	/**
	 * @return true if no ROM was found
	 */
	public boolean isEmpty() {
		return basic == null && kernal == null && chargen == null;
	}

	/**
	 * Take the ROMs from the BASIC, KERNAL and CHARGEN blocks the C64 importer made (main
	 * blocks or overlays)
	 *
	 * @param program the program
	 * @return the ROMs found
	 */
	public static C64Roms fromProgram(Program program) {
		Memory memory = program.getMemory();
		return new C64Roms(read(memory, C64MemoryMap.BASIC), read(memory, C64MemoryMap.KERNAL),
			read(memory, C64MemoryMap.CHARGEN));
	}

	private static byte[] read(Memory memory, C64MemoryMap region) {
		MemoryBlock block = memory.getBlock(region.name());
		if (block == null || !block.isInitialized() || block.getSize() != region.size) {
			return null;
		}
		byte[] bytes = new byte[region.size];
		try {
			if (block.getBytes(block.getStart(), bytes) != bytes.length) {
				return null;
			}
		}
		catch (MemoryAccessException e) {
			return null;
		}
		return bytes;
	}
}
