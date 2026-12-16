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
package ghidra.app.plugin.core.c64graphics;

import ghidra.MiscellaneousPluginPackage;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.services.GoToService;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.framework.options.SaveState;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import ghidra.util.task.SwingUpdateManager;

/**
 * Shows memory as Commodore 64 graphics (characters, sprites, bitmaps, text screens) in the
 * C64 Graphics window (Window menu).
 */
//@formatter:off
@PluginInfo(
	status = PluginStatus.RELEASED,
	packageName = MiscellaneousPluginPackage.NAME,
	category = PluginCategoryNames.CODE_VIEWER,
	shortDescription = "C64 graphics viewer",
	description = "Shows memory as Commodore 64 characters, sprites, bitmaps or a text " +
		"screen in the C64 Graphics window. The view follows the listing cursor, and " +
		"clicking a character or sprite goes to its address.",
	servicesRequired = { GoToService.class }
)
//@formatter:on
public class C64GraphicsPlugin extends ProgramPlugin implements DomainObjectListener {

	private final C64GraphicsProvider provider;
	private final SwingUpdateManager updater;

	public C64GraphicsPlugin(PluginTool tool) {
		super(tool);
		provider = new C64GraphicsProvider(this);
		updater = new SwingUpdateManager(250, 1000, provider::refresh);
	}

	@Override
	protected void programActivated(Program program) {
		program.addListener(this);
		provider.setProgram(program);
	}

	@Override
	protected void programDeactivated(Program program) {
		program.removeListener(this);
		provider.setProgram(null);
	}

	@Override
	protected void locationChanged(ProgramLocation location) {
		if (location != null) {
			provider.locationChanged(location.getAddress());
		}
	}

	@Override
	protected void selectionChanged(ProgramSelection selection) {
		provider.setSelection(selection);
	}

	@Override
	public void domainObjectChanged(DomainObjectChangedEvent ev) {
		updater.update();
	}

	@Override
	protected void dispose() {
		if (currentProgram != null) {
			currentProgram.removeListener(this);
		}
		updater.dispose();
		provider.dispose();
	}

	@Override
	public void writeConfigState(SaveState saveState) {
		provider.writeConfigState(saveState);
	}

	@Override
	public void readConfigState(SaveState saveState) {
		provider.readConfigState(saveState);
	}

	void showAddress(Address address) {
		GoToService goTo = tool.getService(GoToService.class);
		if (goTo != null) {
			goTo.goTo(address);
		}
	}
}
