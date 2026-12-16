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
package ghidra.app.plugin.core.analysis;

import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.C64MemoryMap;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Points references at the C64 ROM and IO overlays.
 * <p>
 * The {@link ghidra.app.util.opinion.C64Loader C64 loader} puts BASIC, KERNAL and IO in the
 * RAM space when the program leaves their range free, and nothing needs to be done for them.
 * When the program overlaps one of these ranges the region becomes an overlay, and references
 * to the range land in RAM. This analyzer moves them:
 * <ul>
 * <li>$D000-$DFFF: reads and writes go to the IO overlay. Jumps and calls only go there if the
 * program has no bytes at the target.</li>
 * <li>$A000-$BFFF and $E000-$FFFF: references go to the BASIC or KERNAL overlay when the
 * program has no bytes at the target; where the program has bytes they stay in RAM.</li>
 * </ul>
 * Calls and jumps become override references, so the decompiler follows them too. Bank
 * switching through $01 is not tracked.
 */
public class C64MemoryMapAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "C64 Memory Map References";
	private static final String DESCRIPTION =
		"Points references to $A000-$BFFF, $D000-$DFFF and $E000-$FFFF at the BASIC, IO and " +
			"KERNAL overlays made by the C64 loader, where the program overlaps those ranges.";

	private static final C64MemoryMap[] REGIONS =
		{ C64MemoryMap.BASIC, C64MemoryMap.IO, C64MemoryMap.KERNAL };

	public C64MemoryMapAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C64MemoryMap.isC64Program(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
			MessageLog log) throws CancelledException {
		boolean anyOverlay = false;
		for (C64MemoryMap region : REGIONS) {
			anyOverlay |= region.isOverlay(program);
		}
		if (!anyOverlay) {
			return true; // every region is in the RAM space: references are already right
		}

		ReferenceManager refManager = program.getReferenceManager();
		InstructionIterator instructions = program.getListing().getInstructions(set, true);
		monitor.initialize(set.getNumAddresses(), "C64 memory map references");
		while (instructions.hasNext()) {
			monitor.checkCancelled();
			Instruction instruction = instructions.next();
			monitor.incrementProgress(instruction.getLength());
			for (Reference ref : refManager.getReferencesFrom(instruction.getMinAddress())) {
				retarget(program, refManager, ref);
			}
		}
		return true;
	}

	private static void retarget(Program program, ReferenceManager refManager, Reference ref) {
		if (!ref.isMemoryReference()) {
			return;
		}
		Address to = ref.getToAddress();
		AddressSpace defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
		if (!to.getAddressSpace().equals(defaultSpace)) {
			return; // already in an overlay
		}
		long offset = to.getOffset();
		C64MemoryMap region = regionFor(offset);
		if (region == null || !region.isOverlay(program)) {
			return;
		}
		RefType type = ref.getReferenceType();
		boolean flow = type.isFlow();
		boolean programHasBytes = hasProgramBytes(program.getMemory(), to);
		if (programHasBytes && (region != C64MemoryMap.IO || flow)) {
			return; // the program's own code or data under the ROM, or code under IO
		}

		AddressSpace overlaySpace = region.getSpace(program);
		Address newTo = overlaySpace.getAddress(offset);
		RefType newType = type;
		if (type.isCall() && !type.isConditional() && !type.isComputed()) {
			newType = RefType.CALL_OVERRIDE_UNCONDITIONAL;
		}
		else if (type.isJump() && !type.isConditional() && !type.isComputed()) {
			newType = RefType.JUMP_OVERRIDE_UNCONDITIONAL;
		}
		Address from = ref.getFromAddress();
		int opIndex = ref.getOperandIndex();
		boolean primary = ref.isPrimary();
		refManager.delete(ref);
		Reference newRef =
			refManager.addMemoryReference(from, newTo, newType, SourceType.ANALYSIS, opIndex);
		if (primary) {
			refManager.setPrimary(newRef, true);
		}
	}

	private static C64MemoryMap regionFor(long offset) {
		for (C64MemoryMap region : REGIONS) {
			if (region.contains(offset)) {
				return region;
			}
		}
		return null;
	}

	private static boolean hasProgramBytes(Memory memory, Address address) {
		MemoryBlock block = memory.getBlock(address);
		return block != null && block.isInitialized();
	}
}
