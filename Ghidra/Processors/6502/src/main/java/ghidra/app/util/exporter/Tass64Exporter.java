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
package ghidra.app.util.exporter;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.util.DomainObjectService;
import ghidra.app.util.Option;
import ghidra.app.util.opinion.C64MemoryMap;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.util.HelpLocation;
import ghidra.util.task.TaskMonitor;

/**
 * Exports 6502/6510 program memory as 64tass source that assembles back to the same bytes.
 * <p>
 * Instructions are written from the bytes with the NMOS 6510 opcode table (unintended opcodes
 * included, with {@code .cpu "6502i"}). Opcodes that 64tass would assemble to a different
 * encoding (the extra NOP and JAM forms, ANC $2B, SBC $EB) are written as {@code .byte}.
 * Absolute operands below $100 get {@code @w} so 64tass keeps the 3-byte form.
 * <p>
 * Ghidra symbols become labels: at the start of an exported instruction or data item they
 * are defined in place, everywhere else (ROM, IO, RAM outside the export, or inside an
 * item) as {@code NAME = $XXXX} at the top. Names are made valid for 64tass, which compares
 * symbols without case.
 * <p>
 * With no selection the initialized RAM-space memory is exported, without the C64 loader's
 * BASIC, KERNAL and CHARGEN ROM blocks.
 */
public class Tass64Exporter extends ProgramExporter {

	static final String OPTION_PREFIX = "Prefix for Invalid Names";
	static final String OPTION_COMMENTS = "Include Comments";

	private static final int BYTES_PER_LINE = 8;

	/** Mnemonic, addressing mode and "alt" (64tass picks another encoding) per opcode. */
	private static final String[] OPCODES = {
		"brk imp", "ora indx", "jam imp", "slo indx", "nop zp", "ora zp", "asl zp", "slo zp", "php imp", "ora imm", "asl acc", "anc imm", "nop abs", "ora abs", "asl abs", "slo abs",
		"bpl rel", "ora indy", "jam imp alt", "slo indy", "nop zpx", "ora zpx", "asl zpx", "slo zpx", "clc imp", "ora absy", "nop imp alt", "slo absy", "nop absx", "ora absx", "asl absx", "slo absx",
		"jsr abs", "and indx", "jam imp alt", "rla indx", "bit zp", "and zp", "rol zp", "rla zp", "plp imp", "and imm", "rol acc", "anc imm alt", "bit abs", "and abs", "rol abs", "rla abs",
		"bmi rel", "and indy", "jam imp alt", "rla indy", "nop zpx alt", "and zpx", "rol zpx", "rla zpx", "sec imp", "and absy", "nop imp alt", "rla absy", "nop absx alt", "and absx", "rol absx", "rla absx",
		"rti imp", "eor indx", "jam imp alt", "sre indx", "nop zp alt", "eor zp", "lsr zp", "sre zp", "pha imp", "eor imm", "lsr acc", "alr imm", "jmp abs", "eor abs", "lsr abs", "sre abs",
		"bvc rel", "eor indy", "jam imp alt", "sre indy", "nop zpx alt", "eor zpx", "lsr zpx", "sre zpx", "cli imp", "eor absy", "nop imp alt", "sre absy", "nop absx alt", "eor absx", "lsr absx", "sre absx",
		"rts imp", "adc indx", "jam imp alt", "rra indx", "nop zp alt", "adc zp", "ror zp", "rra zp", "pla imp", "adc imm", "ror acc", "arr imm", "jmp ind", "adc abs", "ror abs", "rra abs",
		"bvs rel", "adc indy", "jam imp alt", "rra indy", "nop zpx alt", "adc zpx", "ror zpx", "rra zpx", "sei imp", "adc absy", "nop imp alt", "rra absy", "nop absx alt", "adc absx", "ror absx", "rra absx",
		"nop imm", "sta indx", "nop imm alt", "sax indx", "sty zp", "sta zp", "stx zp", "sax zp", "dey imp", "nop imm alt", "txa imp", "ane imm", "sty abs", "sta abs", "stx abs", "sax abs",
		"bcc rel", "sta indy", "jam imp alt", "sha indy", "sty zpx", "sta zpx", "stx zpy", "sax zpy", "tya imp", "sta absy", "txs imp", "tas absy", "shy absx", "sta absx", "shx absy", "sha absy",
		"ldy imm", "lda indx", "ldx imm", "lax indx", "ldy zp", "lda zp", "ldx zp", "lax zp", "tay imp", "lda imm", "tax imp", "lax imm", "ldy abs", "lda abs", "ldx abs", "lax abs",
		"bcs rel", "lda indy", "jam imp alt", "lax indy", "ldy zpx", "lda zpx", "ldx zpy", "lax zpy", "clv imp", "lda absy", "tsx imp", "las absy", "ldy absx", "lda absx", "ldx absy", "lax absy",
		"cpy imm", "cmp indx", "nop imm alt", "dcp indx", "cpy zp", "cmp zp", "dec zp", "dcp zp", "iny imp", "cmp imm", "dex imp", "sbx imm", "cpy abs", "cmp abs", "dec abs", "dcp abs",
		"bne rel", "cmp indy", "jam imp alt", "dcp indy", "nop zpx alt", "cmp zpx", "dec zpx", "dcp zpx", "cld imp", "cmp absy", "nop imp alt", "dcp absy", "nop absx alt", "cmp absx", "dec absx", "dcp absx",
		"cpx imm", "sbc indx", "nop imm alt", "isc indx", "cpx zp", "sbc zp", "inc zp", "isc zp", "inx imp", "sbc imm", "nop imp", "sbc imm alt", "cpx abs", "sbc abs", "inc abs", "isc abs",
		"beq rel", "sbc indy", "jam imp alt", "isc indy", "nop zpx alt", "sbc zpx", "inc zpx", "isc zpx", "sed imp", "sbc absy", "nop imp alt", "isc absy", "nop absx alt", "sbc absx", "inc absx", "isc absx",
	};

	private static final Set<String> RESERVED = new HashSet<>(List.of("a", "x", "y", "s"));
	static {
		for (String entry : OPCODES) {
			RESERVED.add(entry.substring(0, entry.indexOf(' ')));
		}
	}

	private String prefix = "L";
	private boolean includeComments = true;

	private Program program;
	private AddressSetView exportSet;
	/** Lower-case name to the address it stands for, to keep names unique for 64tass. */
	private Map<String, Address> namesInUse;
	private Map<Address, String> addressNames;

	public Tass64Exporter() {
		super("64tass Assembly", "asm", new HelpLocation("ExporterPlugin", "64tass"));
	}

	@Override
	public boolean canExportDomainObject(DomainObject domainObject) {
		// NMOS only: the 65C02 gives some of these opcodes other meanings
		if (!(domainObject instanceof Program p)) {
			return false;
		}
		String processor = p.getLanguage().getProcessor().toString();
		return processor.equals("6502") || processor.equals("6510");
	}

	@Override
	public List<Option> getOptions(DomainObjectService domainObjectService) {
		return List.of(
			Option.newString(OPTION_PREFIX)
					.value(prefix)
					.description("Put before names that do not start with a letter, such " +
						"as 0277_Keyboard_Buffer, or that are a mnemonic or register name.")
					.build(),
			Option.newBoolean(OPTION_COMMENTS)
					.value(includeComments)
					.description("Write Ghidra's comments as ; comments.")
					.build());
	}

	@Override
	public void setOptions(List<Option> options) {
		for (Option option : options) {
			if (option.getName().equals(OPTION_PREFIX) && option.getValue() instanceof String s &&
				!s.isBlank() && Character.isLetter(s.charAt(0))) {
				prefix = s.strip();
			}
			else if (option.getName().equals(OPTION_COMMENTS) &&
				option.getValue() instanceof Boolean b) {
				includeComments = b;
			}
		}
	}

	@Override
	public boolean export(File file, DomainObject domainObj, AddressSetView addrSet,
			TaskMonitor monitor) throws IOException, ExporterException {
		if (!(domainObj instanceof Program p)) {
			log.appendMsg("Unsupported type: " + domainObj.getClass().getName());
			return false;
		}
		program = p;
		exportSet = exportAddresses(addrSet);
		if (exportSet.isEmpty()) {
			log.appendMsg("Nothing to export: no initialized memory in the RAM space");
			return false;
		}
		namesInUse = new HashMap<>();
		addressNames = new HashMap<>();

		// First pass: render every line, collecting the names that are used
		List<String> body = new ArrayList<>();
		Set<Address> definedInPlace = new HashSet<>();
		try {
			for (AddressRange range : exportSet.getAddressRanges()) {
				monitor.checkCancelled();
				body.add("");
				body.add(String.format("* = $%04x", range.getMinAddress().getOffset()));
				renderRange(range, body, definedInPlace, monitor);
			}
		}
		catch (MemoryAccessException e) {
			throw new ExporterException(e);
		}
		catch (ghidra.util.exception.CancelledException e) {
			return false;
		}

		try (PrintWriter out = new PrintWriter(new OutputStreamWriter(
			new FileOutputStream(file), StandardCharsets.UTF_8))) {
			out.println("; " + program.getName() + ", exported from Ghidra for 64tass");
			out.println("\t.cpu \"6502i\"");
			List<Map.Entry<Address, String>> equates = new ArrayList<>();
			for (Map.Entry<Address, String> e : addressNames.entrySet()) {
				if (!definedInPlace.contains(e.getKey())) {
					equates.add(e);
				}
			}
			equates.sort(Comparator.comparingLong((Map.Entry<Address, String> e) -> e.getKey()
					.getOffset()).thenComparing(Map.Entry::getValue));
			if (!equates.isEmpty()) {
				out.println();
			}
			for (Map.Entry<Address, String> e : equates) {
				out.println(String.format("%s = $%04x", e.getValue(), e.getKey().getOffset()));
			}
			for (String line : body) {
				out.println(line);
			}
		}
		return true;
	}

	private AddressSetView exportAddresses(AddressSetView requested) {
		Memory memory = program.getMemory();
		AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
		AddressSet set = new AddressSet();
		for (MemoryBlock block : memory.getBlocks()) {
			if (!block.isInitialized() || block.isOverlay() ||
				!block.getStart().getAddressSpace().equals(ram) || isRomBlock(block)) {
				continue;
			}
			set.add(block.getStart(), block.getEnd());
		}
		return requested == null ? set : set.intersect(requested);
	}

	private boolean isRomBlock(MemoryBlock block) {
		if (!C64MemoryMap.isC64Program(program)) {
			return false;
		}
		String name = block.getName();
		return name.equals(C64MemoryMap.BASIC.name()) ||
			name.equals(C64MemoryMap.KERNAL.name()) || name.equals(C64MemoryMap.CHARGEN.name());
	}

	private void renderRange(AddressRange range, List<String> out, Set<Address> definedInPlace,
			TaskMonitor monitor) throws MemoryAccessException,
			ghidra.util.exception.CancelledException {
		Listing listing = program.getListing();
		Memory memory = program.getMemory();
		Address addr = range.getMinAddress();
		Address end = range.getMaxAddress();
		List<Integer> pendingBytes = new ArrayList<>();
		Address pendingStart = null;
		while (addr != null && addr.compareTo(end) <= 0) {
			monitor.checkCancelled();
			CodeUnit cu = listing.getCodeUnitContaining(addr);
			int length = cu == null || !cu.getMinAddress().equals(addr) ? 1 : cu.getLength();
			if (cu != null && !cu.getMinAddress().equals(addr)) {
				cu = null; // inside an item that starts before the range: plain bytes
			}
			boolean fits = addr.getOffset() + length - 1 <= end.getOffset();
			String label = labelAt(addr);
			List<String> before = cu == null ? List.of() : commentsBefore(cu);
			String eol = cu == null ? null : comment(cu, CommentType.EOL);

			String statement = null;
			if (cu != null && fits) {
				if (cu instanceof Instruction instr) {
					statement = instruction(instr);
				}
				else if (cu instanceof Data data && data.isDefined()) {
					statement = pointer(data);
				}
			}

			boolean ownLine = statement != null || eol != null || (fits && length > 1);
			boolean breakGroup = label != null || !before.isEmpty() || ownLine ||
				pendingBytes.size() >= BYTES_PER_LINE;
			if (breakGroup && !pendingBytes.isEmpty()) {
				out.add(byteLine(pendingBytes, null));
				pendingBytes.clear();
			}
			out.addAll(before);
			if (label != null) {
				out.add(label);
				definedInPlace.add(addr);
			}
			if (statement != null) {
				out.add(eol == null ? statement : statement + "\t; " + eol);
			}
			else {
				byte[] bytes = new byte[fits ? length : 1];
				memory.getBytes(addr, bytes);
				if (eol != null || bytes.length > 1) {
					List<Integer> list = new ArrayList<>();
					for (byte b : bytes) {
						list.add(b & 0xff);
					}
					out.add(byteLine(list, eol));
				}
				else {
					if (pendingBytes.isEmpty()) {
						pendingStart = addr;
					}
					pendingBytes.add(bytes[0] & 0xff);
				}
				length = bytes.length;
			}
			// labels inside a multi-byte item are written as equates
			for (int i = 1; i < length; i++) {
				labelAt(addr.add(i));
			}
			if (addr.getOffset() + length - 1 >= end.getOffset()) {
				break;
			}
			addr = addr.add(length);
		}
		if (!pendingBytes.isEmpty()) {
			out.add(byteLine(pendingBytes, null));
		}
	}

	private static String byteLine(List<Integer> bytes, String eol) {
		StringBuilder sb = new StringBuilder("\t.byte ");
		for (int i = 0; i < bytes.size(); i++) {
			sb.append(i == 0 ? "" : ", ").append(String.format("$%02x", bytes.get(i)));
		}
		if (eol != null) {
			sb.append("\t; ").append(eol);
		}
		return sb.toString();
	}

	/** {@return the 64tass line for an instruction, from its bytes} */
	private String instruction(Instruction instr) throws MemoryAccessException {
		byte[] bytes = instr.getBytes();
		int opcode = bytes[0] & 0xff;
		String[] entry = OPCODES[opcode].split(" ");
		String mnemonic = entry[0];
		String mode = entry[1];
		boolean alt = entry.length > 2;
		if (bytes.length != size(mode)) {
			return null; // not what the table expects: leave it as bytes
		}
		String operand = operand(instr, mnemonic, mode, bytes);
		String text = mnemonic + (operand.isEmpty() ? "" : " " + operand);
		if (alt) {
			List<Integer> list = new ArrayList<>();
			for (byte b : bytes) {
				list.add(b & 0xff);
			}
			return byteLine(list, text);
		}
		return "\t" + text;
	}

	private String operand(Instruction instr, String mnemonic, String mode, byte[] bytes) {
		int value = bytes.length == 3 ? (bytes[1] & 0xff) | ((bytes[2] & 0xff) << 8)
				: bytes.length == 2 ? bytes[1] & 0xff : 0;
		switch (mode) {
			case "imp":
				return "";
			case "acc":
				return "a";
			case "imm":
				return String.format("#$%02x", value);
			case "rel": {
				long target = (instr.getAddress().getOffset() + 2 + (byte) value) & 0xffff;
				return target(instr, target, 4);
			}
			case "zp":
				return target(instr, value, 2);
			case "zpx":
				return target(instr, value, 2) + ",x";
			case "zpy":
				return target(instr, value, 2) + ",y";
			case "indx":
				return "(" + target(instr, value, 2) + ",x)";
			case "indy":
				return "(" + target(instr, value, 2) + "),y";
			case "ind":
				return "(" + target(instr, value, 4) + ")";
			case "abs":
			case "absx":
			case "absy": {
				String word = value < 0x100 && !mnemonic.equals("jmp") &&
					!mnemonic.equals("jsr") ? "@w " : "";
				String suffix = mode.equals("absx") ? ",x" : mode.equals("absy") ? ",y" : "";
				return word + target(instr, value, 4) + suffix;
			}
			default:
				return "";
		}
	}

	/** {@return the name for an operand address, or the address in hex} */
	private String target(Instruction instr, long value, int digits) {
		Address to = null;
		for (Reference ref : instr.getReferencesFrom()) {
			if (ref.isMemoryReference() && ref.getToAddress().getOffset() == value) {
				to = ref.getToAddress();
				if (ref.isPrimary()) {
					break;
				}
			}
		}
		if (to == null) {
			to = program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
		}
		String name = nameFor(to);
		return name != null ? name : String.format(digits == 2 ? "$%02x" : "$%04x", value);
	}

	/** {@return the label for a 2-byte pointer, or null if the data is not one} */
	private String pointer(Data data) {
		if (!(data.getDataType() instanceof ghidra.program.model.data.Pointer) ||
			data.getLength() != 2) {
			return null;
		}
		Object value = data.getValue();
		if (!(value instanceof Address to)) {
			return null;
		}
		Reference ref = data.getPrimaryReference(0);
		if (ref != null && ref.getToAddress().getOffset() == to.getOffset()) {
			to = ref.getToAddress();
		}
		String name = nameFor(to);
		return "\t.word " + (name != null ? name : String.format("$%04x", to.getOffset()));
	}

	/** {@return the label defined at addr, or null} */
	private String labelAt(Address addr) {
		if (addressNames.containsKey(addr)) {
			return addressNames.get(addr);
		}
		Symbol symbol = program.getSymbolTable().getPrimarySymbol(addr);
		return symbol == null ? null : nameFor(addr);
	}

	/**
	 * {@return the 64tass name for an address: its Ghidra symbol made valid, or a made-up
	 * name for an exported address without one, or null for other addresses}
	 */
	private String nameFor(Address addr) {
		String known = addressNames.get(addr);
		if (known != null) {
			return known;
		}
		Symbol symbol = program.getSymbolTable().getPrimarySymbol(addr);
		String base;
		if (symbol != null) {
			base = validName(symbol.getName());
		}
		else if (addr.getAddressSpace().equals(
			program.getAddressFactory().getDefaultAddressSpace()) && exportSet.contains(addr)) {
			base = String.format("%s%04x", prefix, addr.getOffset());
		}
		else {
			return null;
		}
		String name = base;
		for (int i = 2; namesInUse.containsKey(name.toLowerCase()); i++) {
			name = base + "_" + i;
		}
		namesInUse.put(name.toLowerCase(), addr);
		addressNames.put(addr, name);
		return name;
	}

	private String validName(String name) {
		StringBuilder sb = new StringBuilder();
		for (char c : name.toCharArray()) {
			sb.append(c < 128 && (Character.isLetterOrDigit(c) || c == '_') ? c : '_');
		}
		String result = sb.toString();
		if (result.isEmpty() || !Character.isLetter(result.charAt(0)) ||
			RESERVED.contains(result.toLowerCase())) {
			result = prefix + result;
		}
		return result;
	}

	private List<String> commentsBefore(CodeUnit cu) {
		List<String> lines = new ArrayList<>();
		for (CommentType type : List.of(CommentType.PLATE, CommentType.PRE)) {
			String text = includeComments ? cu.getComment(type) : null;
			if (text != null) {
				for (String line : text.split("\\R")) {
					lines.add("; " + line);
				}
			}
		}
		return lines;
	}

	private String comment(CodeUnit cu, CommentType type) {
		String text = includeComments ? cu.getComment(type) : null;
		return text == null ? null : text.replaceAll("\\R", " ");
	}

	private static int size(String mode) {
		switch (mode) {
			case "imp":
			case "acc":
				return 1;
			case "abs":
			case "absx":
			case "absy":
			case "ind":
				return 3;
			default:
				return 2;
		}
	}
}
