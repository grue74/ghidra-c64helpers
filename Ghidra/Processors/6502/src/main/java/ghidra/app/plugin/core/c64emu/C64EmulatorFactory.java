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

import java.util.HashSet;
import java.util.Set;

import ghidra.app.services.DebuggerStaticMappingService;
import ghidra.app.services.ProgramManager;
import ghidra.debug.api.emulation.EmulatorFactory;
import ghidra.debug.api.emulation.PcodeDebuggerAccess;
import ghidra.framework.plugintool.ServiceProvider;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeMachine;
import ghidra.pcode.exec.trace.TraceEmulationIntegration;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Program;
import ghidra.trace.model.Trace;

/**
 * Offers the {@link C64Emulator} in the Debugger's emulator choice. The ROMs come from the
 * program the trace was launched from (its BASIC, KERNAL and CHARGEN blocks).
 */
public class C64EmulatorFactory implements EmulatorFactory {
	public static final String TITLE = "C64 Emulator ($01 banking, raster, CIA timers, IRQ)";

	@Override
	public String getTitle() {
		return TITLE;
	}

	@Override
	public PcodeMachine<?> create(ServiceProvider serviceProvider, PcodeDebuggerAccess access,
			TraceEmulationIntegration.Writer writer) {
		Language language = access.getLanguage();
		String processor = language.getProcessor().toString();
		if (!processor.equals("6510") && !processor.equals("6502")) {
			return new PcodeEmulator(language, writer.callbacks());
		}
		return new C64Emulator(language, writer.callbacks(), findRoms(serviceProvider, access));
	}

	@Override
	@Deprecated(forRemoval = true)
	public PcodeMachine<?> create(PcodeDebuggerAccess access,
			TraceEmulationIntegration.Writer writer) {
		return create(null, access, writer);
	}

	private static C64Roms findRoms(ServiceProvider serviceProvider, PcodeDebuggerAccess access) {
		if (serviceProvider == null) {
			return C64Roms.NONE;
		}
		DebuggerStaticMappingService mappings =
			serviceProvider.getService(DebuggerStaticMappingService.class);
		if (mappings != null) {
			Trace trace = access.getPlatform().getTrace();
			AddressSpace space = trace.getBaseAddressFactory().getDefaultAddressSpace();
			Set<Exception> failures = new HashSet<>();
			for (Program program : mappings.openMappedProgramsInView(trace,
				new AddressSet(space.getMinAddress(), space.getMaxAddress()), access.getSnap(),
				failures)) {
				C64Roms roms = C64Roms.fromProgram(program);
				if (!roms.isEmpty()) {
					return roms;
				}
			}
		}
		ProgramManager programs = serviceProvider.getService(ProgramManager.class);
		if (programs != null) {
			for (Program program : programs.getAllOpenPrograms()) {
				C64Roms roms = C64Roms.fromProgram(program);
				if (!roms.isEmpty()) {
					return roms;
				}
			}
		}
		return C64Roms.NONE;
	}
}
