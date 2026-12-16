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

import java.awt.*;
import java.awt.event.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.util.Arrays;

import javax.imageio.ImageIO;
import javax.swing.*;

import docking.WindowPosition;
import docking.widgets.filechooser.GhidraFileChooser;
import docking.widgets.filechooser.GhidraFileChooserMode;
import ghidra.app.plugin.core.c64graphics.C64Graphics.Mode;
import ghidra.app.plugin.core.c64graphics.C64Graphics.Settings;
import ghidra.framework.options.SaveState;
import ghidra.framework.plugintool.ComponentProviderAdapter;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.program.util.ProgramSelection;
import ghidra.util.Msg;

/**
 * The C64 Graphics window: shows memory from an address as characters, sprites, a bitmap or a
 * text screen, follows the listing cursor, and goes to the address of what you click.
 */
class C64GraphicsProvider extends ComponentProviderAdapter {

	private static final int KOALA_SCREEN = 0x1F40;
	private static final int KOALA_COLOUR = 0x2328;
	private static final int KOALA_BACKGROUND = 0x2710;

	private final C64GraphicsPlugin plugin;
	private final Settings settings = new Settings();
	/** Count and items per row, remembered separately for charset and sprites. */
	private final int[] modeCount = { 256, 64, 0, 0 };
	private final int[] modePerRow = { 16, 8, 0, 0 };

	private Program program;
	private Address start;
	private ProgramSelection selection;
	private BufferedImage image;
	private int zoom = 3;
	private boolean updating;

	private final JPanel mainPanel = new JPanel(new BorderLayout());
	private final JComboBox<Mode> modeBox = new JComboBox<>(Mode.values());
	private final JCheckBox multicolourBox = new JCheckBox("Multicolour");
	private final JCheckBox gridBox = new JCheckBox("Grid", true);
	private final JCheckBox followBox = new JCheckBox("Follow cursor", true);
	private final JTextField addressField = new JTextField(12);
	private final JComboBox<Integer> backgroundBox = colourBox();
	private final JComboBox<Integer> colourBox = colourBox();
	private final JComboBox<Integer> multicolour1Box = colourBox();
	private final JComboBox<Integer> multicolour2Box = colourBox();
	private final JSpinner zoomSpinner = new JSpinner(new SpinnerNumberModel(3, 1, 8, 1));
	private final JSpinner countSpinner = new JSpinner(new SpinnerNumberModel(256, 1, 1024, 1));
	private final JSpinner perRowSpinner = new JSpinner(new SpinnerNumberModel(16, 1, 64, 1));
	private final JTextField screenField = new JTextField(12);
	private final JTextField colourRamField = new JTextField(12);
	private final JTextField charsetField = new JTextField(14);
	private final JButton koalaButton = new JButton("Koala layout");
	private final JLabel colourLabel = new JLabel("Colour");
	private final JLabel countLabel = new JLabel("Count");
	private final JLabel perRowLabel = new JLabel("Per row");
	private final JLabel screenLabel = new JLabel("Screen RAM");
	private final JLabel colourRamLabel = new JLabel("Colour RAM");
	private final JLabel charsetLabel = new JLabel("Charset");
	private final JPanel addressRow = row();
	private final JLabel status = new JLabel(" ");
	private final Canvas canvas = new Canvas();

	C64GraphicsProvider(C64GraphicsPlugin plugin) {
		super(plugin.getTool(), "C64 Graphics", plugin.getName());
		this.plugin = plugin;
		setTitle("C64 Graphics");
		setDefaultWindowPosition(WindowPosition.RIGHT);
		buildPanel();
		applySettingsToControls();
		addToTool();
	}

	@Override
	public JComponent getComponent() {
		return mainPanel;
	}

	@Override
	public void componentShown() {
		refresh();
	}

	void dispose() {
		removeFromTool();
	}

	// ---------------------------------------------------------------- building the panel

	private void buildPanel() {
		JPanel top = new JPanel();
		top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));

		JPanel row1 = row();
		row1.add(new JLabel("Mode"));
		row1.add(modeBox);
		row1.add(multicolourBox);
		row1.add(gridBox);
		row1.add(new JLabel("Address"));
		row1.add(addressField);
		row1.add(followBox);
		row1.add(stepButton("\u25C0\u25C0", "Back one page", () -> -pageStep()));
		row1.add(stepButton("\u25C0", "Back one item (character, sprite, row)", () -> -itemStep()));
		row1.add(stepButton("-1", "Back one byte", () -> -1));
		row1.add(stepButton("+1", "Forward one byte", () -> 1));
		row1.add(stepButton("\u25B6", "Forward one item (character, sprite, row)", () -> itemStep()));
		row1.add(stepButton("\u25B6\u25B6", "Forward one page", () -> pageStep()));
		top.add(row1);

		JPanel row2 = row();
		row2.add(new JLabel("Background"));
		row2.add(backgroundBox);
		row2.add(colourLabel);
		row2.add(colourBox);
		row2.add(new JLabel("MC 1"));
		row2.add(multicolour1Box);
		row2.add(new JLabel("MC 2"));
		row2.add(multicolour2Box);
		row2.add(new JLabel("Zoom"));
		row2.add(zoomSpinner);
		row2.add(countLabel);
		row2.add(countSpinner);
		row2.add(perRowLabel);
		row2.add(perRowSpinner);
		JButton save = new JButton("Save PNG...");
		save.addActionListener(e -> savePng());
		row2.add(save);
		top.add(row2);

		addressRow.add(screenLabel);
		addressRow.add(screenField);
		addressRow.add(colourRamLabel);
		addressRow.add(colourRamField);
		addressRow.add(charsetLabel);
		addressRow.add(charsetField);
		addressRow.add(koalaButton);
		top.add(addressRow);

		tooltips();
		for (JSpinner spinner : new JSpinner[] { zoomSpinner, countSpinner, perRowSpinner }) {
			((JSpinner.DefaultEditor) spinner.getEditor()).getTextField().setColumns(3);
		}
		// wide enough for the longest of its texts, so changing mode does not clip it
		colourLabel.setText("Sprite colour");
		colourLabel.setPreferredSize(colourLabel.getPreferredSize());

		mainPanel.add(top, BorderLayout.NORTH);
		// the control rows wrap to the window width; recompute their height on resize
		mainPanel.addComponentListener(new ComponentAdapter() {
			@Override
			public void componentResized(ComponentEvent e) {
				top.revalidate();
			}
		});
		JScrollPane scroll = new JScrollPane(canvas);
		scroll.getVerticalScrollBar().setUnitIncrement(16);
		scroll.getHorizontalScrollBar().setUnitIncrement(16);
		mainPanel.add(scroll, BorderLayout.CENTER);
		status.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
		mainPanel.add(status, BorderLayout.SOUTH);

		modeBox.addActionListener(e -> modeChanged());
		ActionListener changed = e -> controlsChanged();
		multicolourBox.addActionListener(changed);
		gridBox.addActionListener(changed);
		backgroundBox.addActionListener(changed);
		colourBox.addActionListener(changed);
		multicolour1Box.addActionListener(changed);
		multicolour2Box.addActionListener(changed);
		zoomSpinner.addChangeListener(e -> controlsChanged());
		countSpinner.addChangeListener(e -> controlsChanged());
		perRowSpinner.addChangeListener(e -> controlsChanged());
		followBox.addActionListener(e -> {
			// nothing to redraw; the next cursor move uses it
		});
		onEnterOrLeave(addressField, this::addressEntered);
		onEnterOrLeave(screenField, this::refresh);
		onEnterOrLeave(colourRamField, this::refresh);
		onEnterOrLeave(charsetField, this::refresh);
		koalaButton.addActionListener(e -> koalaLayout());
	}

	private void tooltips() {
		modeBox.setToolTipText("<html>Charset: 8x8 characters, 8 bytes each<br>" +
			"Sprites: 24x21 sprites, 64 bytes apart<br>" +
			"Bitmap: 320x200 (8000 bytes), colours from Screen RAM and Colour RAM<br>" +
			"Screen: 40x25 text screen (1000 bytes) drawn with the Charset");
		multicolourBox.setToolTipText("<html>Two bits per wide pixel.<br>" +
			"Charset/screen: 00 Background, 01 MC 1 ($D022), 10 MC 2 ($D023), 11 Colour<br>" +
			"Sprites: 00 Background, 01 MC 1 ($D025), 10 Colour, 11 MC 2 ($D026)<br>" +
			"Bitmap: 00 Background, 01/10 Screen RAM high/low nybble, 11 Colour RAM");
		gridBox.setToolTipText("Draw a line between characters and sprites");
		addressField.setToolTipText(
			"<html>Start address in hex (C000, $C000, CHARGEN::D000). Enter to apply.");
		followBox.setToolTipText("<html>Move the view to the listing cursor when the cursor " +
			"leaves what is shown");
		backgroundBox.setToolTipText("Background colour ($D021); 0 pixels");
		colourBox.setToolTipText("<html>Charset/sprites: the character or sprite colour<br>" +
			"Bitmap/screen: used where there is no Screen RAM or Colour RAM data");
		multicolour1Box.setToolTipText("Multicolour 1: $D022 for characters, $D025 for sprites");
		multicolour2Box.setToolTipText("Multicolour 2: $D023 for characters, $D026 for sprites");
		countSpinner.setToolTipText("How many characters or sprites to show");
		perRowSpinner.setToolTipText("Characters or sprites per row");
		screenField.setToolTipText("<html>Bitmap: address of the 1000 screen RAM bytes " +
			"(colours of 1 pixels, or 01/10 in multicolour).<br>Empty: use the fixed colours.");
		colourRamField.setToolTipText("<html>Address of the 1000 colour RAM bytes " +
			"(bitmap: 11 pixels in multicolour; screen: each character's colour).<br>" +
			"Empty: use the Colour setting. $D800 has no bytes in Ghidra, so point this at a " +
			"copy in RAM.");
		charsetField.setToolTipText("<html>Screen: address of the 2K character set, " +
			"e.g. CHARGEN::D000 (ROM upper case), CHARGEN::D800 (lower case) or a charset in RAM");
		koalaButton.setToolTipText("<html>Koala Painter layout from the start address: " +
			"bitmap, screen RAM at +$1F40,<br>colour RAM at +$2328, background byte at +$2710");
	}

	private static JPanel row() {
		return new JPanel(new WrapLayout(4, 2));
	}

	private interface Step {
		long get();
	}

	private JButton stepButton(String text, String tip, Step step) {
		JButton button = new JButton(text);
		button.setToolTipText(tip);
		button.setMargin(new Insets(1, 4, 1, 4));
		button.addActionListener(e -> move(step.get()));
		return button;
	}

	private static void onEnterOrLeave(JTextField field, Runnable action) {
		field.addActionListener(e -> action.run());
		field.addFocusListener(new FocusAdapter() {
			@Override
			public void focusLost(FocusEvent e) {
				action.run();
			}
		});
	}

	private static JComboBox<Integer> colourBox() {
		Integer[] colours = new Integer[16];
		for (int i = 0; i < 16; i++) {
			colours[i] = i;
		}
		JComboBox<Integer> box = new JComboBox<>(colours);
		box.setRenderer(new DefaultListCellRenderer() {
			@Override
			public Component getListCellRendererComponent(JList<?> list, Object value, int index,
					boolean isSelected, boolean cellHasFocus) {
				super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
				int c = value instanceof Integer i ? i : 0;
				setText(c + " " + C64Graphics.COLOUR_NAMES[c]);
				setIcon(new Swatch(C64Graphics.PALETTE[c]));
				return this;
			}
		});
		return box;
	}

	private static class Swatch implements Icon {
		private final Color color;

		Swatch(int rgb) {
			color = new Color(rgb);
		}

		@Override
		public void paintIcon(Component c, Graphics g, int x, int y) {
			g.setColor(color);
			g.fillRect(x, y, 14, 12);
			g.setColor(Color.GRAY);
			g.drawRect(x, y, 14, 12);
		}

		@Override
		public int getIconWidth() {
			return 15;
		}

		@Override
		public int getIconHeight() {
			return 13;
		}
	}

	// ---------------------------------------------------------------- settings <-> controls

	private void applySettingsToControls() {
		updating = true;
		try {
			modeBox.setSelectedItem(settings.mode);
			multicolourBox.setSelected(settings.multicolour);
			gridBox.setSelected(settings.grid);
			backgroundBox.setSelectedItem(settings.background);
			colourBox.setSelectedItem(settings.colour);
			multicolour1Box.setSelectedItem(settings.multicolour1);
			multicolour2Box.setSelectedItem(settings.multicolour2);
			zoomSpinner.setValue(zoom);
			loadModeGrid();
			updateVisibility();
		}
		finally {
			updating = false;
		}
	}

	private void loadModeGrid() {
		int m = settings.mode.ordinal();
		if (!settings.mode.isFixedGrid()) {
			settings.count = modeCount[m];
			settings.perRow = modePerRow[m];
			countSpinner.setValue(settings.count);
			perRowSpinner.setValue(settings.perRow);
		}
	}

	private void controlsChanged() {
		if (updating) {
			return;
		}
		settings.multicolour = multicolourBox.isSelected();
		settings.grid = gridBox.isSelected();
		settings.background = (Integer) backgroundBox.getSelectedItem();
		settings.colour = (Integer) colourBox.getSelectedItem();
		settings.multicolour1 = (Integer) multicolour1Box.getSelectedItem();
		settings.multicolour2 = (Integer) multicolour2Box.getSelectedItem();
		zoom = (Integer) zoomSpinner.getValue();
		if (!settings.mode.isFixedGrid()) {
			settings.count = (Integer) countSpinner.getValue();
			settings.perRow = (Integer) perRowSpinner.getValue();
			modeCount[settings.mode.ordinal()] = settings.count;
			modePerRow[settings.mode.ordinal()] = settings.perRow;
		}
		refresh();
	}

	private void modeChanged() {
		if (updating) {
			return;
		}
		settings.mode = (Mode) modeBox.getSelectedItem();
		updating = true;
		try {
			loadModeGrid();
			updateVisibility();
		}
		finally {
			updating = false;
		}
		refresh();
	}

	private void updateVisibility() {
		Mode mode = settings.mode;
		boolean free = !mode.isFixedGrid();
		gridBox.setVisible(free);
		countLabel.setVisible(free);
		countSpinner.setVisible(free);
		perRowLabel.setVisible(free);
		perRowSpinner.setVisible(free);
		boolean bitmap = mode == Mode.BITMAP;
		boolean screen = mode == Mode.SCREEN;
		addressRow.setVisible(bitmap || screen);
		screenLabel.setVisible(bitmap);
		screenField.setVisible(bitmap);
		koalaButton.setVisible(bitmap);
		colourRamLabel.setVisible(bitmap || screen);
		colourRamField.setVisible(bitmap || screen);
		charsetLabel.setVisible(screen);
		charsetField.setVisible(screen);
		colourLabel.setText(mode == Mode.SPRITES ? "Sprite colour"
				: mode == Mode.CHARSET ? "Char colour" : "Colour");
		mainPanel.revalidate();
	}

	void writeConfigState(SaveState state) {
		state.putString("mode", settings.mode.name());
		state.putBoolean("multicolour", settings.multicolour);
		state.putBoolean("grid", settings.grid);
		state.putBoolean("follow", followBox.isSelected());
		state.putInt("background", settings.background);
		state.putInt("colour", settings.colour);
		state.putInt("multicolour1", settings.multicolour1);
		state.putInt("multicolour2", settings.multicolour2);
		state.putInt("zoom", zoom);
		state.putInts("count", modeCount);
		state.putInts("perRow", modePerRow);
	}

	void readConfigState(SaveState state) {
		try {
			settings.mode = Mode.valueOf(state.getString("mode", settings.mode.name()));
		}
		catch (IllegalArgumentException e) {
			settings.mode = Mode.CHARSET;
		}
		settings.multicolour = state.getBoolean("multicolour", settings.multicolour);
		settings.grid = state.getBoolean("grid", settings.grid);
		followBox.setSelected(state.getBoolean("follow", true));
		settings.background = colour(state.getInt("background", settings.background));
		settings.colour = colour(state.getInt("colour", settings.colour));
		settings.multicolour1 = colour(state.getInt("multicolour1", settings.multicolour1));
		settings.multicolour2 = colour(state.getInt("multicolour2", settings.multicolour2));
		zoom = Math.max(1, Math.min(8, state.getInt("zoom", zoom)));
		int[] counts = state.getInts("count", null);
		int[] perRows = state.getInts("perRow", null);
		if (counts != null && counts.length == modeCount.length) {
			for (int i = 0; i < counts.length; i++) {
				modeCount[i] = Math.max(1, Math.min(1024, counts[i]));
			}
		}
		if (perRows != null && perRows.length == modePerRow.length) {
			for (int i = 0; i < perRows.length; i++) {
				modePerRow[i] = Math.max(1, Math.min(64, perRows[i]));
			}
		}
		applySettingsToControls();
		refresh();
	}

	private static int colour(int value) {
		return value & 15;
	}

	// ---------------------------------------------------------------- program and location

	void setProgram(Program newProgram) {
		program = newProgram;
		start = null;
		selection = null;
		if (program != null) {
			AddressSetView loaded = program.getMemory().getLoadedAndInitializedAddressSet();
			start = loaded.isEmpty() ? program.getMinAddress() : loaded.getMinAddress();
			if (charsetField.getText().isBlank() &&
				program.getAddressFactory().getAddressSpace("CHARGEN") != null) {
				charsetField.setText("CHARGEN::D000");
			}
		}
		showStart();
		refresh();
	}

	void locationChanged(Address address) {
		if (address == null || program == null || !followBox.isSelected() || isShown(address)) {
			return;
		}
		start = address;
		showStart();
		refresh();
	}

	void setSelection(ProgramSelection newSelection) {
		selection = newSelection;
		refresh();
	}

	private boolean isShown(Address address) {
		if (start == null || !address.getAddressSpace().equals(start.getAddressSpace()) ||
			address.compareTo(start) < 0) {
			return false;
		}
		return address.subtract(start) < settings.dataLength();
	}

	private void addressEntered() {
		if (program == null) {
			return;
		}
		Address address = parseAddress(addressField.getText());
		if (address == null) {
			status.setText("Not an address: " + addressField.getText());
			return;
		}
		if (!address.equals(start)) {
			start = address;
			refresh();
		}
		showStart();
	}

	private void showStart() {
		addressField.setText(start == null ? "" : text(start));
	}

	private long itemStep() {
		switch (settings.mode) {
			case CHARSET:
				return 8;
			case SPRITES:
				return 64;
			case BITMAP:
				return 320;
			default:
				return 40;
		}
	}

	private long pageStep() {
		switch (settings.mode) {
			case BITMAP:
				return 0x2000;
			case SCREEN:
				return 0x400;
			default:
				return (long) settings.itemCount() * settings.mode.stride;
		}
	}

	private void move(long delta) {
		if (start == null) {
			return;
		}
		try {
			start = delta >= 0 ? start.addNoWrap(delta) : start.subtractNoWrap(-delta);
		}
		catch (AddressOverflowException e) {
			return;
		}
		showStart();
		refresh();
	}

	private void koalaLayout() {
		if (start == null) {
			return;
		}
		try {
			screenField.setText(text(start.addNoWrap(KOALA_SCREEN)));
			colourRamField.setText(text(start.addNoWrap(KOALA_COLOUR)));
			int[] background = read(start.addNoWrap(KOALA_BACKGROUND), 1);
			updating = true;
			try {
				multicolourBox.setSelected(true);
				if (background[0] >= 0) {
					backgroundBox.setSelectedItem(background[0] & 15);
				}
			}
			finally {
				updating = false;
			}
			controlsChanged();
		}
		catch (AddressOverflowException e) {
			status.setText("The Koala layout does not fit after " + text(start));
		}
	}

	// ---------------------------------------------------------------- drawing

	void refresh() {
		if (program == null || start == null) {
			image = null;
			status.setText(program == null ? "No program" : " ");
			canvas.updateSize();
			return;
		}
		C64Graphics.Data data = new C64Graphics.Data();
		data.main = read(start, settings.dataLength());
		if (settings.mode == Mode.BITMAP) {
			data.screen = readField(screenField, 1000);
			data.colourRam = readField(colourRamField, 1000);
		}
		else if (settings.mode == Mode.SCREEN) {
			data.colourRam = readField(colourRamField, 1000);
			data.charset = readField(charsetField, 2048);
		}
		data.selected = selectedItems();
		image = C64Graphics.render(settings, data);
		canvas.updateSize();
		status.setText(rangeText());
	}

	private String rangeText() {
		Address end = itemAddress(settings.dataLength() - 1L);
		return settings.mode.label + " " + text(start) + (end == null ? "" : "-" + text(end));
	}

	/** {@return the address offset bytes from the start, or null past the end of the space} */
	private Address itemAddress(long offset) {
		try {
			return start.addNoWrap(offset);
		}
		catch (AddressOverflowException e) {
			return null;
		}
	}

	private int[] readField(JTextField field, int length) {
		String text = field.getText();
		if (text.isBlank()) {
			return null;
		}
		Address address = parseAddress(text);
		if (address == null) {
			return null;
		}
		return read(address, length);
	}

	/** Reads bytes; -1 where memory has no value (uninitialized or not mapped). */
	private int[] read(Address from, int length) {
		int[] out = new int[length];
		Arrays.fill(out, -1);
		Memory memory = program.getMemory();
		Address address = from;
		int i = 0;
		while (i < length) {
			MemoryBlock block = memory.getBlock(address);
			int n = 1;
			if (block != null) {
				n = (int) Math.min(length - i, block.getEnd().subtract(address) + 1);
				if (block.isInitialized()) {
					byte[] bytes = new byte[n];
					try {
						int got = block.getBytes(address, bytes);
						for (int k = 0; k < got; k++) {
							out[i + k] = bytes[k] & 0xFF;
						}
					}
					catch (MemoryAccessException e) {
						// leave -1
					}
				}
			}
			i += n;
			if (i >= length) {
				break;
			}
			try {
				address = address.addNoWrap(n);
			}
			catch (AddressOverflowException e) {
				break;
			}
		}
		return out;
	}

	private boolean[] selectedItems() {
		if (selection == null || selection.isEmpty()) {
			return null;
		}
		Mode mode = settings.mode;
		boolean[] selected = new boolean[settings.itemCount()];
		for (int item = 0; item < selected.length; item++) {
			Address first = itemAddress((long) item * mode.stride);
			Address last = itemAddress((long) item * mode.stride + mode.itemBytes - 1);
			selected[item] = first != null && last != null && selection.intersects(first, last);
		}
		return selected;
	}

	private Address parseAddress(String text) {
		String t = text.strip();
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		int separator = t.indexOf("::");
		if (separator >= 0) {
			space = program.getAddressFactory().getAddressSpace(t.substring(0, separator));
			t = t.substring(separator + 2);
			if (space == null) {
				return null;
			}
		}
		if (t.startsWith("$")) {
			t = t.substring(1);
		}
		else if (t.startsWith("0x") || t.startsWith("0X")) {
			t = t.substring(2);
		}
		try {
			return space.getAddress(Long.parseLong(t, 16));
		}
		catch (NumberFormatException | AddressOutOfBoundsException e) {
			return null;
		}
	}

	private static String text(Address address) {
		AddressSpace space = address.getAddressSpace();
		String hex = String.format("%04X", address.getOffset());
		return space.isOverlaySpace() ? space.getName() + "::" + hex : "$" + hex;
	}

	private String describe(int item) {
		Mode mode = settings.mode;
		Address address = itemAddress((long) item * mode.stride);
		if (address == null) {
			return " ";
		}
		switch (mode) {
			case CHARSET:
				return String.format("Character %d ($%02X) at %s", item, item & 0xFF,
					text(address));
			case SPRITES: {
				long offset = address.getOffset();
				String pointer = offset % 64 == 0
						? String.format(", sprite pointer $%02X", (offset & 0x3FFF) / 64)
						: " (not on a 64-byte boundary)";
				return String.format("Sprite %d at %s%s", item, text(address), pointer);
			}
			case BITMAP:
				return String.format("Cell column %d, row %d at %s", item % 40, item / 40,
					text(address));
			default: {
				int[] code = read(address, 1);
				return String.format("Column %d, row %d at %s, screen code %s", item % 40,
					item / 40, text(address),
					code[0] < 0 ? "-" : String.format("$%02X", code[0]));
			}
		}
	}

	private void savePng() {
		if (image == null) {
			return;
		}
		GhidraFileChooser chooser = new GhidraFileChooser(mainPanel);
		chooser.setTitle("Save C64 Graphics as PNG");
		chooser.setFileSelectionMode(GhidraFileChooserMode.FILES_ONLY);
		chooser.setApproveButtonText("Save");
		File file = chooser.getSelectedFile();
		chooser.dispose();
		if (file == null) {
			return;
		}
		if (!file.getName().toLowerCase().endsWith(".png")) {
			file = new File(file.getParentFile(), file.getName() + ".png");
		}
		BufferedImage scaled = new BufferedImage(image.getWidth() * zoom,
			image.getHeight() * zoom, BufferedImage.TYPE_INT_RGB);
		Graphics2D g = scaled.createGraphics();
		g.drawImage(image, 0, 0, scaled.getWidth(), scaled.getHeight(), null);
		g.dispose();
		try {
			ImageIO.write(scaled, "png", file);
			status.setText("Saved " + file);
		}
		catch (IOException e) {
			Msg.showError(this, mainPanel, "Save PNG", "Could not write " + file, e);
		}
	}

	/** Draws the image at the zoom; click goes to an item, the mouse shows what it is over. */
	private class Canvas extends JPanel {

		Canvas() {
			setBackground(new Color(0x202020));
			setToolTipText("");
			MouseAdapter mouse = new MouseAdapter() {
				@Override
				public void mouseClicked(MouseEvent e) {
					int item = itemAt(e);
					if (item >= 0) {
						Address address = itemAddress((long) item * settings.mode.stride);
						if (address != null) {
							plugin.showAddress(address);
						}
					}
				}

				@Override
				public void mouseMoved(MouseEvent e) {
					int item = itemAt(e);
					status.setText(item >= 0 ? describe(item) : rangeText());
				}

				@Override
				public void mouseExited(MouseEvent e) {
					if (start != null) {
						status.setText(rangeText());
					}
				}
			};
			addMouseListener(mouse);
			addMouseMotionListener(mouse);
		}

		private int itemAt(MouseEvent e) {
			if (image == null || start == null) {
				return -1;
			}
			return settings.itemAt(e.getX() / zoom, e.getY() / zoom);
		}

		@Override
		public String getToolTipText(MouseEvent e) {
			int item = itemAt(e);
			return item >= 0 ? describe(item) : null;
		}

		void updateSize() {
			Dimension size = image == null ? new Dimension(0, 0)
					: new Dimension(image.getWidth() * zoom, image.getHeight() * zoom);
			setPreferredSize(size);
			revalidate();
			repaint();
		}

		@Override
		protected void paintComponent(Graphics g) {
			super.paintComponent(g);
			if (image != null) {
				g.drawImage(image, 0, 0, image.getWidth() * zoom, image.getHeight() * zoom, null);
			}
		}
	}
}
