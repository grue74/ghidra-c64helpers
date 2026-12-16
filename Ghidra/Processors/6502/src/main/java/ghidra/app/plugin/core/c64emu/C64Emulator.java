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

import ghidra.pcode.emu.*;
import ghidra.pcode.exec.*;
import ghidra.pcode.exec.PcodeArithmetic.Purpose;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;

/**
 * A p-code emulator for C64 programs: the 6510 with the C64's memory banking ($01), and the
 * VIC raster counter, CIA timers, raster and timer interrupts (IRQ) and CIA 2 interrupts (NMI).
 * See {@link C64StatePiece} and {@link C64Hardware}.
 */
public class C64Emulator extends PcodeEmulator {
	private static final int NMI_VECTOR = 0xFFFA;
	private static final int IRQ_VECTOR = 0xFFFE;

	// set after the super constructor; the shared state is created later, on first use
	private C64Roms roms;
	private C64Hardware hardware;

	/**
	 * @param language the 6510 (or 6502) language
	 * @param cb callbacks, e.g. the Debugger's trace integration
	 * @param roms the BASIC, KERNAL and character ROMs
	 */
	public C64Emulator(Language language, PcodeEmulationCallbacks<byte[]> cb, C64Roms roms) {
		super(language, cb);
		this.roms = roms;
	}

	/**
	 * @return the ROMs (never null)
	 */
	public C64Roms getRoms() {
		return roms == null ? C64Roms.NONE : roms;
	}

	/**
	 * @return the IO chip model, with the cycle count
	 */
	public C64Hardware getHardware() {
		if (hardware == null) {
			hardware = new C64Hardware();
		}
		return hardware;
	}

	@Override
	protected PcodeExecutorState<byte[]> createSharedState() {
		return new C64State(new C64StatePiece(language, cb.wrapFor(null), this));
	}

	@Override
	protected BytesPcodeThread createThread(String name) {
		return new C64Thread(name, this);
	}

	static class C64State extends BytesPcodeExecutorState {
		C64State(PcodeExecutorStatePiece<byte[], byte[]> piece) {
			super(piece);
		}

		@Override
		public C64State fork(PcodeStateCallbacks forkCb) {
			return new C64State(piece.fork(forkCb));
		}
	}

	/**
	 * A thread that counts cycles after each instruction and takes interrupts
	 */
	static class C64Thread extends BytesPcodeThread {
		private final C64Emulator c64;
		private final AddressSpace ram;
		private boolean started;

		C64Thread(String name, C64Emulator machine) {
			super(name, machine);
			this.c64 = machine;
			this.ram = machine.getLanguage().getDefaultSpace();
		}

		/**
		 * Keep the stack in page 1, as on the 6510 (whose stack pointer is 8 bits). The 6510
		 * language has a 16-bit SP, and the Debugger starts it above its STACK block ($0200)
		 * or at 0: the first instruction starts with SP = $01FF, as after the KERNAL's
		 * {@code LDX #$FF / TXS}. After that a stack that runs past either end of the page
		 * wraps around in it.
		 */
		@Override
		protected void preExecuteInstruction() {
			super.preExecuteInstruction();
			c64.getHardware().beginInstruction();
			long sp = register("SP");
			if (sp >> 8 != 1) {
				setRegister("SP", started ? 0x0100 | (sp & 0xFF) : 0x01FF);
			}
			started = true;
		}

		@Override
		protected void postExecuteInstruction() {
			super.postExecuteInstruction();
			Instruction instruction = getInstruction();
			if (instruction == null) {
				return;
			}
			int opcode;
			try {
				opcode = instruction.getByte(0) & 0xFF;
			}
			catch (MemoryAccessException e) {
				opcode = 0xEA;
			}
			C64Hardware hardware = c64.getHardware();
			hardware.advance(C64Hardware.cyclesOf(opcode));

			if (hardware.takeNmi()) {
				interrupt(NMI_VECTOR);
			}
			else if (hardware.isIrqActive() && register("I") == 0) {
				interrupt(IRQ_VECTOR);
			}
		}

		private Register reg(String name) {
			return getLanguage().getRegister(name);
		}

		private long register(String name) {
			byte[] value = getState().getVar(reg(name), Reason.EXECUTE_READ);
			return getArithmetic().toLong(value, Purpose.OTHER);
		}

		private void setRegister(String name, long value) {
			Register register = reg(name);
			getState().setVar(register,
				getArithmetic().fromConst(value, register.getMinimumByteSize()));
		}

		private void writeMemory(long address, long value) {
			c64.getSharedState()
					.setVar(ram, address & 0xFFFF, 1, false, new byte[] { (byte) value });
		}

		private int readMemory(long address) {
			return c64.getSharedState()
					.getVar(ram, address & 0xFFFF, 1, false, Reason.EXECUTE_READ)[0] & 0xFF;
		}

		/**
		 * The 6510 interrupt sequence: push PC and the status (B clear), set I, jump through
		 * the vector.
		 */
		private void interrupt(int vector) {
			long pc = getCounter().getOffset();
			long sp = register("SP");
			long status = register("N") << 7 | register("V") << 6 | 0x20 | register("D") << 3 |
				register("I") << 2 | register("Z") << 1 | register("C");
			writeMemory(0x0100 | (sp & 0xFF), pc >> 8);
			writeMemory(0x0100 | ((sp - 1) & 0xFF), pc);
			writeMemory(0x0100 | ((sp - 2) & 0xFF), status);
			setRegister("SP", 0x0100 | ((sp - 3) & 0xFF));
			setRegister("I", 1);
			int target = readMemory(vector) | readMemory(vector + 1) << 8;
			overrideCounter(ram.getAddress(target));
			c64.getHardware().advance(C64Hardware.INTERRUPT_CYCLES);
		}
	}
}
