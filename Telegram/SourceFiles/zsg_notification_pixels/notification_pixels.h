// ZaStoGram: in a popup notification the text and the photo are pixelated until the cursor is over it.
#pragma once

#include <QtCore/QRect>

#include <vector>

class QImage;
class QPainter;

namespace Zsg::NotificationPixels {

[[nodiscard]] bool Enabled(); // On by default.
void SetEnabled(bool enabled);

// Paints the prepared `frame` of the notification; its `parts` are pixelated while the cursor is not over the window.
void PaintFrame(
	QPainter &p,
	const QImage &frame,
	const std::vector<QRect> &parts);

} // namespace Zsg::NotificationPixels
