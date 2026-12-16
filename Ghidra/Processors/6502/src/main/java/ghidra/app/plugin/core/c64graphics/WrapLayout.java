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

import javax.swing.SwingUtilities;

/**
 * A left-aligned {@link FlowLayout} whose preferred size wraps the components into as many rows
 * as the available width needs, so controls move to the next line instead of being cut off
 * when the window is narrow.
 */
class WrapLayout extends FlowLayout {

	WrapLayout(int hgap, int vgap) {
		super(FlowLayout.LEFT, hgap, vgap);
	}

	@Override
	public Dimension preferredLayoutSize(Container target) {
		return layoutSize(target, true);
	}

	@Override
	public Dimension minimumLayoutSize(Container target) {
		Dimension size = layoutSize(target, false);
		size.width -= getHgap() + 1;
		return size;
	}

	private Dimension layoutSize(Container target, boolean preferred) {
		synchronized (target.getTreeLock()) {
			// the width to wrap at: this container's, or its parent's before it is laid out
			int targetWidth = target.getSize().width;
			Container container = target;
			while (targetWidth == 0 && container.getParent() != null) {
				container = container.getParent();
				targetWidth = container.getSize().width;
			}
			if (targetWidth == 0) {
				targetWidth = Integer.MAX_VALUE;
			}

			Insets insets = target.getInsets();
			int horizontal = insets.left + insets.right + getHgap() * 2;
			int maxWidth = targetWidth - horizontal;

			Dimension result = new Dimension(0, 0);
			int rowWidth = 0;
			int rowHeight = 0;
			for (Component component : target.getComponents()) {
				if (!component.isVisible()) {
					continue;
				}
				Dimension d = preferred ? component.getPreferredSize()
						: component.getMinimumSize();
				if (rowWidth > 0 && rowWidth + getHgap() + d.width > maxWidth) {
					addRow(result, rowWidth, rowHeight);
					rowWidth = 0;
					rowHeight = 0;
				}
				if (rowWidth > 0) {
					rowWidth += getHgap();
				}
				rowWidth += d.width;
				rowHeight = Math.max(rowHeight, d.height);
			}
			addRow(result, rowWidth, rowHeight);

			result.width += horizontal;
			result.height += insets.top + insets.bottom + getVgap() * 2;

			// inside a scroll pane, leave room so the layout can shrink again
			Container scroll = SwingUtilities.getAncestorOfClass(javax.swing.JScrollPane.class,
				target);
			if (scroll != null && target.isValid()) {
				result.width -= getHgap() + 1;
			}
			return result;
		}
	}

	private void addRow(Dimension size, int rowWidth, int rowHeight) {
		size.width = Math.max(size.width, rowWidth);
		if (size.height > 0) {
			size.height += getVgap();
		}
		size.height += rowHeight;
	}
}
