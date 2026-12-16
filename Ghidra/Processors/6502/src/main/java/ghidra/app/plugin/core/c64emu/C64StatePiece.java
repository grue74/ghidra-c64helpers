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

import java.nio.ByteBuffer;

import ghidra.pcode.exec.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.mem.MemBufferMixin;
import ghidra.program.model.mem.Memory;

/**
 * The emulator's memory, banked as the C64's processor port ($00/$01) selects.
 *
 * <p>
 * What the emulator stores (and the Debugger shows, in the trace) is the RAM, except at
 * $D000-$DFFF, which holds the IO chips' registers and colour RAM. The rest is kept here:
 * <ul>
 * <li>Reads of $A000-$BFFF and $E000-$FFFF by the program return BASIC and KERNAL ROM when
 * they are banked in; writes always go to the RAM under them.</li>
 * <li>$D000-$DFFF is IO, character ROM or RAM. When IO is banked out, the program reads and
 * writes the RAM under IO, which this piece keeps in a 4 KB array; reads give the character
 * ROM when it is banked in.</li>
 * <li>IO reads go through {@link C64Hardware} for the registers that change by themselves
 * (raster line, CIA timers and interrupt flags, SID random).</li>
 * </ul>
 *
 * <p>
 * Reads by anything but the running program (the Debugger's views, {@link Reason#INSPECT})
 * see the stored bytes without banking and without side effects.
 */
public class C64StatePiece extends BytesPcodeExecutorStatePiece {
	private static final int BASIC_START = 0xA000;
	private static final int BASIC_END = 0xBFFF;
	private static final int IO_START = 0xD000;
	private static final int IO_END = 0xDFFF;
	private static final int KERNAL_START = 0xE000;
	private static final int IO_SIZE = 0x1000;

	private final C64Emulator emulator;
	private final AddressSpace ram;

	/** The processor port as the KERNAL sets it at reset: bits 0-5 outputs, all ROMs and IO */
	private static final int RESET_DIRECTION = 0x2F;
	private static final int RESET_PORT = 0x37;

	/** Effective bank bits 0-2 of the processor port, or -1 when $00/$01 changed */
	private int bank = -1;
	/** Whether the processor port has been checked for its power-on state */
	private boolean portChecked;
	/** RAM under the IO area; null until the program first touches $D000-$DFFF */
	private byte[] ramUnderIo;

	public C64StatePiece(Language language, PcodeStateCallbacks cb, C64Emulator emulator) {
		super(language, cb);
		this.emulator = emulator;
		this.ram = language.getDefaultSpace();
	}

	@Override
	public C64StatePiece fork(PcodeStateCallbacks forkCb) {
		C64StatePiece result = new C64StatePiece(language, forkCb, emulator);
		forkMap(result.spaceMap, this.spaceMap, s -> s.fork(result));
		result.ramUnderIo = ramUnderIo == null ? null : ramUnderIo.clone();
		return result;
	}

	private static boolean isProgramAccess(Reason reason) {
		return reason == Reason.EXECUTE_READ || reason == Reason.EXECUTE_DECODE;
	}

	@Override
	public byte[] getVar(AddressSpace space, long offset, int size, boolean quantize,
			Reason reason) {
		if (space == ram && offset <= 1 && !portChecked && isProgramAccess(reason)) {
			bank(); // the program reads the processor port before it was checked
		}
		if (space != ram || !isProgramAccess(reason) || (offset + size <= BASIC_START)) {
			return super.getVar(space, offset, size, quantize, reason);
		}
		byte[] value = new byte[size];
		for (int i = 0; i < size; i++) {
			value[i] = (byte) readByte((int) ((offset + i) & 0xFFFF), reason);
		}
		return value;
	}

	@Override
	public void setVar(AddressSpace space, long offset, int size, boolean quantize, byte[] val) {
		if (space == ram && offset <= 1 && !portChecked) {
			bank(); // the program writes the processor port before it was checked
		}
		if (space != ram || offset + size <= IO_START || offset > IO_END) {
			super.setVar(space, offset, size, quantize, val);
			return;
		}
		for (int i = 0; i < size; i++) {
			writeByte((int) ((offset + i) & 0xFFFF), val[i]);
		}
	}

	@Override
	protected void setVarInternal(AddressSpace space, long offset, int size, boolean quantize,
			byte[] val, PcodeStateCallbacks callbacks) {
		if (space == ram && offset <= 1) {
			bank = -1; // the processor port changed (by the program, the Debugger or a load)
		}
		super.setVarInternal(space, offset, size, quantize, val, callbacks);
	}

	/** A stored byte, no banking */
	private int stored(int address, Reason reason) {
		return super.getVar(ram, address, 1, false, reason)[0] & 0xFF;
	}

	private void store(int address, byte value) {
		super.setVar(ram, address, 1, false, new byte[] { value });
	}

	/**
	 * @return the bank bits (LORAM, HIRAM, CHAREN) the processor port selects: the bits $00
	 *         makes outputs come from $01, the inputs read 1 (pull-ups)
	 */
	private int bank() {
		if (bank < 0) {
			int direction = stored(0, Reason.INSPECT);
			int port = stored(1, Reason.INSPECT);
			if (!portChecked && direction == 0 && port == 0) {
				// Nothing has set the port yet: emulation started in a program, which on a C64
				// runs after the KERNAL's reset has set it. (Direction 0 would make every bank
				// line an input that reads 1, and writes to $01 would change nothing.)
				store(0, (byte) RESET_DIRECTION);
				store(1, (byte) RESET_PORT);
				direction = RESET_DIRECTION;
				port = RESET_PORT;
			}
			portChecked = true;
			bank = (port | ~direction) & 7;
		}
		return bank;
	}

	private boolean ioVisible() {
		int b = bank();
		return (b & 3) != 0 && (b & 4) != 0;
	}

	private byte[] ramUnderIo() {
		if (ramUnderIo == null) {
			// start with what the trace has there: the IO block, or a program loaded over it
			ramUnderIo = super.getVar(ram, IO_START, IO_SIZE, false, Reason.INSPECT);
		}
		return ramUnderIo;
	}

	private int readByte(int address, Reason reason) {
		C64Roms roms = emulator.getRoms();
		if (address >= BASIC_START && address <= BASIC_END) {
			if ((bank() & 3) == 3 && roms.basic() != null) {
				return roms.basic()[address - BASIC_START] & 0xFF;
			}
		}
		else if (address >= IO_START && address <= IO_END) {
			byte[] under = ramUnderIo();
			int b = bank();
			if ((b & 3) == 0) {
				return under[address - IO_START] & 0xFF;
			}
			if ((b & 4) != 0) {
				return emulator.getHardware()
						.read(address, stored(address, reason), reason == Reason.EXECUTE_READ);
			}
			if (roms.chargen() != null) {
				return roms.chargen()[address - IO_START] & 0xFF;
			}
			return under[address - IO_START] & 0xFF;
		}
		else if (address >= KERNAL_START) {
			if ((bank() & 2) != 0 && roms.kernal() != null) {
				return roms.kernal()[address - KERNAL_START] & 0xFF;
			}
		}
		return stored(address, reason);
	}

	private void writeByte(int address, byte value) {
		if (address < IO_START || address > IO_END) {
			store(address, value);
			return;
		}
		byte[] under = ramUnderIo();
		if (ioVisible()) {
			store(address, value);
			emulator.getHardware().write(address, value & 0xFF);
		}
		else {
			under[address - IO_START] = value;
		}
	}

	/**
	 * Instruction fetches go through the banking too, so code runs from the ROMs when they
	 * are banked in, and from the RAM under them when not
	 */
	@Override
	public MemBufferMixin getConcreteBuffer(Address address, PcodeArithmetic.Purpose purpose) {
		if (address.getAddressSpace() != ram || purpose != PcodeArithmetic.Purpose.DECODE ||
			address.getOffset() + 16 <= BASIC_START) {
			return (MemBufferMixin) super.getConcreteBuffer(address, purpose);
		}
		return new BankedBuffer(address);
	}

	private class BankedBuffer implements MemBufferMixin {
		private final Address address;

		BankedBuffer(Address address) {
			this.address = address;
		}

		@Override
		public Address getAddress() {
			return address;
		}

		@Override
		public Memory getMemory() {
			return null;
		}

		@Override
		public boolean isBigEndian() {
			return false;
		}

		@Override
		public int getBytes(ByteBuffer buffer, int addressOffset) {
			// byte by byte, stopping at the end of memory or at a byte nothing has written
			long start = address.getOffset() + addressOffset;
			int count = 0;
			while (buffer.hasRemaining() && start + count <= 0xFFFF) {
				try {
					buffer.put(getVar(ram, start + count, 1, false, Reason.EXECUTE_DECODE)[0]);
				}
				catch (AccessPcodeExecutionException e) {
					break;
				}
				count++;
			}
			return count;
		}
	}
}
