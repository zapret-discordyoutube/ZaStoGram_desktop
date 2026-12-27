// ZaStoGram: message texts and account photos are blurred until the cursor is over them.
#pragma once

#include "base/basic_types.h"

class QImage;
class QPainter;

namespace Zsg::PrivacyBlur {

[[nodiscard]] bool Enabled(); // On by default.
void SetEnabled(bool enabled);

// For the first line of a paint method: false means "paint as usual" (the blur is off or the cursor is over `hover`),
// true means that `paint` was called and its result is already on `p`, blurred.
[[nodiscard]] bool Intercept(
	QPainter &p,
	QRect content,
	QRect hover,
	Fn<void(QPainter&)> paint);

void PaintUserpic(QPainter &p, QRect rect, const QImage &image);

// While it lives the photos are painted as they are: for a frame that is kept and goes through PaintUserpic() later.
class PaintAsIs final {
public:
	PaintAsIs();
	~PaintAsIs();

private:
	bool _was = false;

};

} // namespace Zsg::PrivacyBlur
