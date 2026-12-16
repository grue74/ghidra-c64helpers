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

import java.awt.BorderLayout;
import java.awt.Component;
import java.io.File;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

import docking.widgets.filechooser.GhidraFileChooser;
import docking.widgets.filechooser.GhidraFileChooserMode;
import ghidra.app.util.AddressFactoryService;
import ghidra.app.util.importer.options.StringOption;

/**
 * A file path option for the C64 loader's ROM images: a wide text field and a button that
 * opens a file chooser.
 */
class C64RomFileOption extends StringOption {

	C64RomFileOption(String name, String value, String arg, String group, String description) {
		super(name, value, arg, group, null, false, description);
	}

	@Override
	public Component getCustomEditorComponent(AddressFactoryService addressFactoryService) {
		JTextField field = new JTextField(26);
		field.setName(getName());
		field.setToolTipText(getDescription());
		field.setText(getValue());
		field.getDocument().addDocumentListener(new DocumentListener() {
			@Override
			public void insertUpdate(DocumentEvent e) {
				setValue(field.getText());
			}

			@Override
			public void removeUpdate(DocumentEvent e) {
				setValue(field.getText());
			}

			@Override
			public void changedUpdate(DocumentEvent e) {
				setValue(field.getText());
			}
		});

		JButton browse = new JButton("...");
		browse.setToolTipText("Choose the ROM image file");
		browse.addActionListener(e -> {
			GhidraFileChooser chooser = new GhidraFileChooser(field);
			chooser.setTitle("Choose " + getName());
			chooser.setFileSelectionMode(GhidraFileChooserMode.FILES_ONLY);
			chooser.setApproveButtonText("Choose");
			String current = field.getText().strip();
			if (!current.isEmpty()) {
				chooser.setSelectedFile(new File(current));
			}
			File file = chooser.getSelectedFile();
			chooser.dispose();
			if (file != null) {
				field.setText(file.getAbsolutePath());
			}
		});

		JPanel panel = new JPanel(new BorderLayout(4, 0));
		panel.add(field, BorderLayout.CENTER);
		panel.add(browse, BorderLayout.EAST);
		return panel;
	}

	@Override
	public C64RomFileOption copy() {
		return new C64RomFileOption(getName(), getValue(), getArg(), getGroup(),
			getDescription());
	}
}
