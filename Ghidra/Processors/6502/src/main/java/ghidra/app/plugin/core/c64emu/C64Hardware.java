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

/**
 * The parts of the C64's IO chips that programs read as changing values: the VIC-II raster
 * counter and raster interrupt, the two CIA 6526 timers with their interrupts, the CIA
 * time-of-day clock and the SID's voice 3 oscillator (a common random number source).
 *
 * <p>
 * Time is counted in CPU cycles (PAL: 63 cycles a line, 312 lines a frame), from the base
 * cycle count of each instruction. It is deliberately approximate: no page-crossing or
 * branch-taken cycles, no bad lines, no sprite DMA. Everything is a function of the cycle
 * count and the values written, so a run replays the same way every time, which the
 * Debugger needs when it re-emulates to step backwards.
 *
 * <p>
 * Registers that are not modelled read back the value last written, which the emulator keeps
 * in its memory at $D000-$DFFF (so the Debugger shows them, and colour RAM works).
 */
public class C64Hardware {
	/** PAL timing */
	public static final int CYCLES_PER_LINE = 63;
	public static final int LINES_PER_FRAME = 312;
	/** PAL CPU clock, for the time-of-day clock */
	public static final int CPU_HZ = 985248;

	/**
	 * Base cycles of each NMOS 6510 opcode, illegal opcodes included (JAM counted as 2). One
	 * string a row of 16 opcodes.
	 */
	private static final String[] CYCLE_ROWS = {
		"7628335532224466", // 0x
		"2528446624274477", // 1x
		"6628335542224466", // 2x
		"2528446624274477", // 3x
		"6628335532223466", // 4x
		"2528446624274477", // 5x
		"6628335542225466", // 6x
		"2528446624274477", // 7x
		"2626333322224444", // 8x
		"2626444425255555", // 9x
		"2626333322224444", // Ax
		"2525444424244444", // Bx
		"2628335522224466", // Cx
		"2528446624274477", // Dx
		"2628335522224466", // Ex
		"2528446624274477", // Fx
	};
	private static final int[] CYCLES = new int[256];
	static {
		for (int op = 0; op < 256; op++) {
			CYCLES[op] = CYCLE_ROWS[op >> 4].charAt(op & 15) - '0';
		}
	}

	/** Cycles an interrupt sequence (IRQ or NMI) takes */
	public static final int INTERRUPT_CYCLES = 7;

	private long cycles;

	// VIC-II raster interrupt
	private int rasterCompare;
	private int vicIrqLatch;
	private int vicIrqEnable;
	/**
	 * Interrupt bits the current instruction read from $D019. A read-modify-write instruction
	 * (INC, ASL, LSR ... $D019) first writes back the value it read, which acknowledges them;
	 * the emulator only sees the final write, so they are cleared then.
	 */
	private int vicIrqLatchRead;

	private final Cia cia1 = new Cia();
	private final Cia cia2 = new Cia();

	private boolean nmiLine;
	private boolean nmiPending;

	/**
	 * @param opcode an opcode byte
	 * @return its base cycle count
	 */
	public static int cyclesOf(int opcode) {
		return CYCLES[opcode & 0xFF];
	}

	/**
	 * @return CPU cycles since the emulation started
	 */
	public long getCycles() {
		return cycles;
	}

	/**
	 * @return the raster line the VIC is drawing now, 0-311
	 */
	public int getRasterLine() {
		return (int) ((cycles / CYCLES_PER_LINE) % LINES_PER_FRAME);
	}

	/**
	 * A new instruction starts
	 */
	public void beginInstruction() {
		vicIrqLatchRead = 0;
	}

	/**
	 * Let time pass: the raster moves on, the CIA timers count down
	 *
	 * @param n CPU cycles
	 */
	public void advance(int n) {
		long before = cycles;
		cycles += n;

		// a raster interrupt is latched when a new line starts and it is the compare line
		for (long line = before / CYCLES_PER_LINE + 1; line <= cycles / CYCLES_PER_LINE; line++) {
			if (line % LINES_PER_FRAME == rasterCompare) {
				vicIrqLatch |= 1;
			}
		}

		cia1.advance(n);
		cia2.advance(n);

		// CIA 2 drives the NMI line; an NMI happens on its falling edge (here: becoming active)
		boolean nmi = cia2.interrupting();
		if (nmi && !nmiLine) {
			nmiPending = true;
		}
		nmiLine = nmi;
	}

	/**
	 * @return true when the IRQ line is active (VIC raster interrupt or CIA 1)
	 */
	public boolean isIrqActive() {
		return (vicIrqLatch & vicIrqEnable & 0x0F) != 0 || cia1.interrupting();
	}

	/**
	 * Take a pending NMI
	 *
	 * @return true if an NMI was pending
	 */
	public boolean takeNmi() {
		boolean pending = nmiPending;
		nmiPending = false;
		return pending;
	}

	/**
	 * Read an IO register, $D000-$DFFF, as the CPU sees it
	 *
	 * @param address the address
	 * @param stored the value last written there
	 * @param sideEffects true for a read by the program (reading a CIA's interrupt register
	 *            acknowledges it); false for a look by the Debugger
	 * @return the value
	 */
	public int read(int address, int stored, boolean sideEffects) {
		if (address < 0xD400) {
			int value = readVic(address & 0x3F, stored);
			if (sideEffects && (address & 0x3F) == 0x19) {
				vicIrqLatchRead = value & 0x0F;
			}
			return value;
		}
		if (address < 0xD800) {
			return readSid(address & 0x1F, stored);
		}
		if (address >= 0xDC00 && address < 0xDD00) {
			return cia1.read(address & 0x0F, stored, sideEffects, cycles);
		}
		if (address >= 0xDD00 && address < 0xDE00) {
			return cia2.read(address & 0x0F, stored, sideEffects, cycles);
		}
		return stored; // colour RAM, expansion area
	}

	/**
	 * A program writes an IO register, $D000-$DFFF
	 *
	 * @param address the address
	 * @param value the byte written
	 */
	public void write(int address, int value) {
		if (address < 0xD400) {
			writeVic(address & 0x3F, value);
		}
		else if (address >= 0xDC00 && address < 0xDD00) {
			cia1.write(address & 0x0F, value);
		}
		else if (address >= 0xDD00 && address < 0xDE00) {
			cia2.write(address & 0x0F, value);
		}
	}

	private int readVic(int register, int stored) {
		int raster = getRasterLine();
		switch (register) {
			case 0x11: // control 1: bit 7 is bit 8 of the raster line
				return (stored & 0x7F) | ((raster >> 8) << 7);
			case 0x12: // raster line, bits 0-7
				return raster & 0xFF;
			case 0x19: // interrupt latch, bit 7 = any enabled interrupt active
				return 0x70 | vicIrqLatch | ((vicIrqLatch & vicIrqEnable) != 0 ? 0x80 : 0);
			case 0x1A: // interrupt enable
				return 0xF0 | vicIrqEnable;
			default:
				return stored;
		}
	}

	private void writeVic(int register, int value) {
		switch (register) {
			case 0x11: // bit 7: bit 8 of the raster compare line
				rasterCompare = (rasterCompare & 0xFF) | ((value & 0x80) << 1);
				break;
			case 0x12: // raster compare line, bits 0-7
				rasterCompare = (rasterCompare & 0x100) | value;
				break;
			case 0x19: // writing 1 bits acknowledges those interrupts
				vicIrqLatch &= ~(value | vicIrqLatchRead) & 0x0F;
				break;
			case 0x1A:
				vicIrqEnable = value & 0x0F;
				break;
			default:
				break;
		}
	}

	private int readSid(int register, int stored) {
		switch (register) {
			case 0x19: // paddles
			case 0x1A:
				return 0xFF;
			case 0x1B: // voice 3 oscillator: programs use it (with noise) as random numbers
				return (int) (mix(cycles) & 0xFF);
			case 0x1C: // voice 3 envelope
				return 0;
			default:
				return stored;
		}
	}

	/** SplitMix64: a well-mixed value from the cycle count, the same on every replay */
	private static long mix(long x) {
		long z = x + 0x9E3779B97F4A7C15L;
		z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
		z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
		return z ^ (z >>> 31);
	}

	/**
	 * One 6526 CIA: ports (inputs read high: no keys, no joystick), timers A and B,
	 * time-of-day clock (time since start), interrupt control
	 */
	static class Cia {
		private final int[] written = new int[16];
		private int timerA = 0xFFFF;
		private int latchA = 0xFFFF;
		private int timerB = 0xFFFF;
		private int latchB = 0xFFFF;
		private int controlA;
		private int controlB;
		private int flags;
		private int mask;

		boolean interrupting() {
			return (flags & mask & 0x1F) != 0;
		}

		int read(int register, int stored, boolean sideEffects, long cycles) {
			switch (register) {
				case 0x0: // port A: output bits as written, input bits read 1
					return (written[0] & written[2]) | (~written[2] & 0xFF);
				case 0x1: // port B (keyboard rows on CIA 1): no key pressed
					return (written[1] & written[3]) | (~written[3] & 0xFF);
				case 0x4:
					return timerA & 0xFF;
				case 0x5:
					return timerA >> 8;
				case 0x6:
					return timerB & 0xFF;
				case 0x7:
					return timerB >> 8;
				case 0x8:
				case 0x9:
				case 0xA:
				case 0xB:
					return timeOfDay(register, cycles);
				case 0xD: { // interrupt data; reading clears it
					int value = flags | (interrupting() ? 0x80 : 0);
					if (sideEffects) {
						flags = 0;
					}
					return value;
				}
				case 0xE:
					return controlA & 0xEF;
				case 0xF:
					return controlB & 0xEF;
				default:
					return stored;
			}
		}

		private static int timeOfDay(int register, long cycles) {
			long tenths = cycles / (CPU_HZ / 10);
			long seconds = tenths / 10;
			long minutes = seconds / 60;
			long hours = minutes / 60;
			switch (register) {
				case 0x8:
					return (int) (tenths % 10);
				case 0x9:
					return bcd((int) (seconds % 60));
				case 0xA:
					return bcd((int) (minutes % 60));
				default: // 1-12, bit 7 = PM
					int h = (int) (hours % 24);
					return (h >= 12 ? 0x80 : 0) | bcd(h % 12 == 0 ? 12 : h % 12);
			}
		}

		private static int bcd(int value) {
			return (value / 10) << 4 | (value % 10);
		}

		void write(int register, int value) {
			written[register] = value;
			switch (register) {
				case 0x4:
					latchA = (latchA & 0xFF00) | value;
					break;
				case 0x5: // writing the high byte of a stopped timer loads it
					latchA = (latchA & 0x00FF) | (value << 8);
					if ((controlA & 1) == 0) {
						timerA = latchA;
					}
					break;
				case 0x6:
					latchB = (latchB & 0xFF00) | value;
					break;
				case 0x7:
					latchB = (latchB & 0x00FF) | (value << 8);
					if ((controlB & 1) == 0) {
						timerB = latchB;
					}
					break;
				case 0xD: // bit 7 set: enable the given interrupts, clear: disable them
					if ((value & 0x80) != 0) {
						mask |= value & 0x1F;
					}
					else {
						mask &= ~value & 0x1F;
					}
					break;
				case 0xE: // bit 0 start, bit 3 one-shot, bit 4 load the latch now
					controlA = value;
					if ((value & 0x10) != 0) {
						timerA = latchA;
					}
					break;
				case 0xF: // as A; bits 5-6: 00 count cycles, 10 count timer A underflows
					controlB = value;
					if ((value & 0x10) != 0) {
						timerB = latchB;
					}
					break;
				default:
					break;
			}
		}

		void advance(int n) {
			int underflowsA = 0;
			if ((controlA & 0x21) == 0x01) { // started, counting cycles
				timerA -= n;
				while (timerA < 0) {
					underflowsA++;
					flags |= 0x01;
					if ((controlA & 0x08) != 0) { // one-shot: stop
						controlA &= ~0x01;
						timerA = latchA;
						break;
					}
					timerA += latchA + 1;
				}
			}
			if ((controlB & 0x01) != 0) {
				int mode = (controlB >> 5) & 3;
				int count = mode == 0 ? n : mode == 2 ? underflowsA : 0;
				if (count > 0) {
					timerB -= count;
					while (timerB < 0) {
						flags |= 0x02;
						if ((controlB & 0x08) != 0) {
							controlB &= ~0x01;
							timerB = latchB;
							break;
						}
						timerB += latchB + 1;
					}
				}
			}
		}
	}
}
