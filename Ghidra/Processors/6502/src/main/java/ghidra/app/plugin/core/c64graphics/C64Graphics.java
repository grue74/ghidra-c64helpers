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

import java.awt.image.BufferedImage;

/**
 * Draws Commodore 64 graphics data: characters, sprites, bitmaps and text screens. Everything
 * is laid out as a grid of items (a character, a sprite, or one 8x8 cell of a bitmap or
 * screen) so the window can find the item under the mouse.
 * <p>
 * Byte arrays hold 0-255, or -1 for a byte that has no value in the program (uninitialized
 * memory); such pixels are drawn as a grey checker pattern.
 */
final class C64Graphics {

	/** The Pepto PAL palette (VICE's default). */
	static final int[] PALETTE = { 0x000000, 0xFFFFFF, 0x68372B, 0x70A4B2, 0x6F3D86, 0x588D43,
		0x352879, 0xB8C76F, 0x6F4F25, 0x433900, 0x9A6759, 0x444444, 0x6C6C6C, 0x9AD284,
		0x6C5EB5, 0x959595 };

	static final String[] COLOUR_NAMES = { "black", "white", "red", "cyan", "purple", "green",
		"blue", "yellow", "orange", "brown", "light red", "dark grey", "grey", "light green",
		"light blue", "light grey" };

	private static final int MISSING_DARK = 0x2A2A2A;
	private static final int MISSING_LIGHT = 0x3C3C3C;
	private static final int GRID = 0x505068;
	private static final int HIGHLIGHT = 0xFFE000;

	enum Mode {
		CHARSET("Charset", 8, 8, 8, 8),
		SPRITES("Sprites", 24, 21, 64, 63),
		BITMAP("Bitmap", 8, 8, 8, 8),
		SCREEN("Screen", 8, 8, 1, 1);

		final String label;
		/** Item size in pixels. */
		final int width;
		final int height;
		/** Bytes from one item to the next, and bytes used by one item. */
		final int stride;
		final int itemBytes;

		Mode(String label, int width, int height, int stride, int itemBytes) {
			this.label = label;
			this.width = width;
			this.height = height;
			this.stride = stride;
			this.itemBytes = itemBytes;
		}

		/** Bitmap and screen are always 40x25 cells; charset and sprites are a free grid. */
		boolean isFixedGrid() {
			return this == BITMAP || this == SCREEN;
		}

		@Override
		public String toString() {
			return label;
		}
	}

	/** What to draw and how. Colours are C64 colour numbers 0-15. */
	static final class Settings {
		Mode mode = Mode.CHARSET;
		boolean multicolour;
		int background = 0;
		int colour = 1;
		int multicolour1 = 11;
		int multicolour2 = 12;
		int count = 256;
		int perRow = 16;
		boolean grid = true;

		int itemCount() {
			return mode.isFixedGrid() ? 1000 : count;
		}

		int itemsPerRow() {
			return mode.isFixedGrid() ? 40 : Math.max(1, perRow);
		}

		int gap() {
			return !mode.isFixedGrid() && grid ? 1 : 0;
		}

		/** {@return the number of bytes from the start address the view covers} */
		int dataLength() {
			return (itemCount() - 1) * mode.stride + mode.itemBytes;
		}

		int imageWidth() {
			int columns = Math.min(itemsPerRow(), itemCount());
			return columns * (mode.width + gap()) + gap();
		}

		int imageHeight() {
			int rows = (itemCount() + itemsPerRow() - 1) / itemsPerRow();
			return rows * (mode.height + gap()) + gap();
		}

		/** {@return the item at an image pixel, or -1 for a gap or outside} */
		int itemAt(int x, int y) {
			int cellW = mode.width + gap();
			int cellH = mode.height + gap();
			int gx = x - gap();
			int gy = y - gap();
			if (gx < 0 || gy < 0 || gx % cellW >= mode.width || gy % cellH >= mode.height) {
				return -1;
			}
			int column = gx / cellW;
			if (column >= itemsPerRow()) {
				return -1;
			}
			int item = gy / cellH * itemsPerRow() + column;
			return item < itemCount() ? item : -1;
		}
	}

	/** The bytes to draw. Arrays that are not needed in a mode may be null. */
	static final class Data {
		/** From the start address, {@link Settings#dataLength()} bytes. */
		int[] main;
		/** Bitmap: screen RAM (1000 bytes), the colours for 01/10 pixels; null = fixed. */
		int[] screen;
		/** Bitmap and screen: colour RAM (1000 bytes); null = the fixed colour. */
		int[] colourRam;
		/** Screen: the character set (2048 bytes). */
		int[] charset;
		/** Items with a byte in the program selection. */
		boolean[] selected;
	}

	private C64Graphics() {
	}

	static BufferedImage render(Settings s, Data d) {
		int width = s.imageWidth();
		int height = s.imageHeight();
		BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
		if (s.gap() > 0) {
			for (int y = 0; y < height; y++) {
				for (int x = 0; x < width; x++) {
					image.setRGB(x, y, GRID);
				}
			}
		}
		int perRow = s.itemsPerRow();
		Mode mode = s.mode;
		for (int item = 0; item < s.itemCount(); item++) {
			int x0 = s.gap() + item % perRow * (mode.width + s.gap());
			int y0 = s.gap() + item / perRow * (mode.height + s.gap());
			boolean highlight = d.selected != null && item < d.selected.length && d.selected[item];
			for (int py = 0; py < mode.height; py++) {
				for (int px = 0; px < mode.width; px++) {
					int c = pixel(s, d, item, px, py);
					int rgb = c < 0 ? missing(x0 + px, y0 + py) : PALETTE[c & 15];
					if (highlight) {
						rgb = blend(rgb, HIGHLIGHT);
					}
					image.setRGB(x0 + px, y0 + py, rgb);
				}
			}
		}
		return image;
	}

	/** {@return the colour number of one pixel of an item, or -1 if its byte has no value} */
	static int pixel(Settings s, Data d, int item, int px, int py) {
		switch (s.mode) {
			case CHARSET: {
				int b = get(d.main, item * 8 + py);
				if (b < 0) {
					return -1;
				}
				return s.multicolour
						? charPair(b, px, s.background, s.multicolour1, s.multicolour2, s.colour)
						: bit(b, px) ? s.colour : s.background;
			}
			case SPRITES: {
				int b = get(d.main, item * 64 + py * 3 + px / 8);
				if (b < 0) {
					return -1;
				}
				if (!s.multicolour) {
					return bit(b, px % 8) ? s.colour : s.background;
				}
				// sprite multicolour: 01 = $D025, 10 = sprite colour, 11 = $D026
				return charPair(b, px % 8, s.background, s.multicolour1, s.colour,
					s.multicolour2);
			}
			case BITMAP: {
				int b = get(d.main, item * 8 + py);
				if (b < 0) {
					return -1;
				}
				int screen = d.screen == null ? -1 : get(d.screen, item);
				int colourRam = d.colourRam == null ? -1 : get(d.colourRam, item);
				if (!s.multicolour) {
					// hires: 1 = screen high nybble, 0 = screen low nybble
					if (screen < 0) {
						return bit(b, px) ? s.colour : s.background;
					}
					return bit(b, px) ? screen >> 4 : screen & 15;
				}
				// multicolour: 00 = $D021, 01 = screen high, 10 = screen low, 11 = colour RAM
				int c01 = screen < 0 ? s.multicolour1 : screen >> 4;
				int c10 = screen < 0 ? s.multicolour2 : screen & 15;
				int c11 = colourRam < 0 ? s.colour : colourRam & 15;
				return charPair(b, px, s.background, c01, c10, c11);
			}
			case SCREEN: {
				int code = get(d.main, item);
				if (code < 0) {
					return -1;
				}
				int b = d.charset == null ? -1 : get(d.charset, code * 8 + py);
				if (b < 0) {
					return -1;
				}
				int colourRam = d.colourRam == null ? -1 : get(d.colourRam, item);
				int colour = colourRam < 0 ? s.colour : colourRam & 15;
				// multicolour text: only characters whose colour has bit 3 set
				if (s.multicolour && (colour & 8) != 0) {
					return charPair(b, px, s.background, s.multicolour1, s.multicolour2,
						colour & 7);
				}
				return bit(b, px) ? colour : s.background;
			}
			default:
				return -1;
		}
	}

	private static int get(int[] bytes, int index) {
		return index >= 0 && index < bytes.length ? bytes[index] : -1;
	}

	private static boolean bit(int b, int x) {
		return (b >> (7 - x) & 1) != 0;
	}

	/** Multicolour: two bits per (double-width) pixel select one of four colours. */
	private static int charPair(int b, int x, int c00, int c01, int c10, int c11) {
		switch (b >> (6 - (x & 6)) & 3) {
			case 0:
				return c00;
			case 1:
				return c01;
			case 2:
				return c10;
			default:
				return c11;
		}
	}

	private static int missing(int x, int y) {
		return ((x >> 1) + (y >> 1) & 1) == 0 ? MISSING_DARK : MISSING_LIGHT;
	}

	private static int blend(int rgb, int with) {
		int r = ((rgb >> 16 & 0xFF) + (with >> 16 & 0xFF)) / 2;
		int g = ((rgb >> 8 & 0xFF) + (with >> 8 & 0xFF)) / 2;
		int b = ((rgb & 0xFF) + (with & 0xFF)) / 2;
		return r << 16 | g << 8 | b;
	}
}
