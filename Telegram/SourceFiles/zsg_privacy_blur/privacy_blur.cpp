// ZaStoGram: message texts and account photos are blurred until the cursor is over them.
#include "zsg_privacy_blur/privacy_blur.h"

#include "settings.h"

#include <QtCore/QCache>
#include <QtCore/QEvent>
#include <QtCore/QFile>
#include <QtCore/QHash>
#include <QtGui/QCursor>
#include <QtGui/QMouseEvent>
#include <QtGui/QPainter>
#include <QtGui/QPaintEvent>
#include <QtWidgets/QApplication>
#include <QtWidgets/QWidget>

#include <algorithm>
#include <cmath>
#include <optional>
#include <utility>
#include <vector>

namespace Zsg::PrivacyBlur {
namespace {

// A text line is about 18 px high: two pixels of it are left, no letter can be read or restored from a screenshot.
constexpr auto kTextDownscale = 8;
constexpr auto kUserpicSide = 5;
constexpr auto kUserpicsCacheLimit = 512;

std::optional<bool> EnabledValue;
auto Painting = false; // Inside of Intercept() or PaintAsIs, main thread only.

[[nodiscard]] QString FlagPath() {
	return cWorkingDir() + u"tdata/zsg_privacy_blur_off"_q;
}

// Remembers what was painted where, to repaint only the piece that the cursor enters or leaves.
class Tracker final : public QObject {
public:
	Tracker() : QObject(qApp) {
		qApp->installEventFilter(this);
	}

	[[nodiscard]] bool revealed(QPainter &p, QRect hover) {
		const auto device = p.device();
		if (!device || device->devType() != QInternal::Widget) {
			return false;
		}
		const auto widget = static_cast<QWidget*>(device);
		const auto rect = p.transform().mapRect(hover)
			& widget->rect();
		const auto result = widget->underMouse()
			&& rect.contains(widget->mapFromGlobal(QCursor::pos()));
		auto i = _regions.find(widget);
		if (i == _regions.end()) {
			i = _regions.insert(widget, {});
			connect(widget, &QObject::destroyed, this, [=, this] {
				_regions.remove(widget);
			});
		}
		for (auto &region : *i) {
			if (region.rect == rect) {
				region.revealed = result;
				return result;
			}
		}
		i->push_back({ rect, result });
		return result;
	}

protected:
	bool eventFilter(QObject *object, QEvent *e) override {
		const auto type = e->type();
		if ((type == QEvent::MouseMove
			|| type == QEvent::Enter
			|| type == QEvent::Leave
			|| type == QEvent::Paint)
			&& object->isWidgetType()) {
			const auto widget = static_cast<QWidget*>(object);
			const auto i = _regions.find(widget);
			if (i == _regions.end()) {
				return false;
			} else if (type == QEvent::Paint) {
				// These are painted again now and come back with their new places.
				const auto &region = static_cast<QPaintEvent*>(e)->region();
				i->erase(std::remove_if(i->begin(), i->end(), [&](
						const Region &entry) {
					return region.intersects(entry.rect);
				}), i->end());
			} else {
				const auto inside = (type != QEvent::Leave);
				const auto point = (type == QEvent::MouseMove)
					? static_cast<QMouseEvent*>(e)->pos()
					: widget->mapFromGlobal(QCursor::pos());
				for (auto &entry : *i) {
					const auto now = inside && entry.rect.contains(point);
					if (entry.revealed != now) {
						entry.revealed = now;
						widget->update(entry.rect);
					}
				}
			}
		}
		return false;
	}

private:
	struct Region {
		QRect rect;
		bool revealed = false;
	};
	QHash<QWidget*, std::vector<Region>> _regions;

};

[[nodiscard]] Tracker &Instance() {
	static const auto result = new Tracker();
	return *result;
}

[[nodiscard]] QImage BlurUserpic(const QImage &image) {
	const auto small = image.scaled(
		QSize(kUserpicSide, kUserpicSide),
		Qt::IgnoreAspectRatio,
		Qt::SmoothTransformation);
	auto result = small.scaled(
		image.size(),
		Qt::IgnoreAspectRatio,
		Qt::SmoothTransformation
	).convertToFormat(QImage::Format_ARGB32_Premultiplied);
	auto mask = image;
	mask.setDevicePixelRatio(1.);
	auto q = QPainter(&result);
	q.setCompositionMode(QPainter::CompositionMode_DestinationIn);
	q.drawImage(0, 0, mask); // The shape stays sharp.
	q.end();
	result.setDevicePixelRatio(image.devicePixelRatio());
	return result;
}

} // namespace

PaintAsIs::PaintAsIs() : _was(std::exchange(Painting, true)) {
}

PaintAsIs::~PaintAsIs() {
	Painting = _was;
}

bool Enabled() {
	if (!EnabledValue) {
		EnabledValue = !QFile::exists(FlagPath());
	}
	return *EnabledValue;
}

void SetEnabled(bool enabled) {
	if (Enabled() == enabled) {
		return;
	}
	EnabledValue = enabled;
	if (enabled) {
		QFile::remove(FlagPath());
	} else {
		auto file = QFile(FlagPath());
		if (file.open(QIODevice::WriteOnly)) {
			file.write("1");
		}
	}
	for (const auto widget : QApplication::allWidgets()) {
		widget->update();
	}
}

bool Intercept(
		QPainter &p,
		QRect content,
		QRect hover,
		Fn<void(QPainter&)> paint) {
	if (Painting
		|| !Enabled()
		|| content.isEmpty()
		|| Instance().revealed(p, hover)) {
		return false;
	}
	const auto size = QSize(
		std::max((content.width() + kTextDownscale - 1) / kTextDownscale, 1),
		std::max((content.height() + kTextDownscale - 1) / kTextDownscale, 1));
	auto image = QImage(size, QImage::Format_ARGB32_Premultiplied);
	image.fill(Qt::transparent);
	{
		auto q = QPainter(&image);
		q.setRenderHints(QPainter::Antialiasing
			| QPainter::TextAntialiasing
			| QPainter::SmoothPixmapTransform);
		q.setPen(p.pen());
		q.setFont(p.font());
		q.setBrush(p.brush());
		q.scale(1. / kTextDownscale, 1. / kTextDownscale);
		q.translate(-content.topLeft());
		const auto asIs = PaintAsIs();
		paint(q);
	}
	const auto smooth = p.testRenderHint(QPainter::SmoothPixmapTransform);
	p.setRenderHint(QPainter::SmoothPixmapTransform);
	p.drawImage(
		QRect(content.topLeft(), size * kTextDownscale),
		image);
	p.setRenderHint(QPainter::SmoothPixmapTransform, smooth);
	return true;
}

void Paint(
		QPainter &p,
		QRect content,
		QRect hover,
		Fn<void(QPainter&)> paint) {
	if (!Intercept(p, content, hover, paint)) {
		paint(p);
	}
}

void PaintFrame(
		QPainter &p,
		const QImage &frame,
		const std::vector<QRect> &parts) {
	p.drawImage(0, 0, frame);
	const auto ratio = frame.devicePixelRatio();
	const auto size = frame.size() / ratio;
	if (!Enabled() || Instance().revealed(p, QRect(QPoint(), size))) {
		return;
	}
	const auto smooth = p.testRenderHint(QPainter::SmoothPixmapTransform);
	p.setRenderHint(QPainter::SmoothPixmapTransform);
	for (const auto &part : parts) {
		if (part.isEmpty()) {
			continue;
		}
		auto piece = frame.copy(QRect(
			part.topLeft() * ratio,
			part.size() * ratio));
		piece.setDevicePixelRatio(1.);
		p.drawImage(part, piece.scaled(
			std::max(part.width() / kTextDownscale, 1),
			std::max(part.height() / kTextDownscale, 1),
			Qt::IgnoreAspectRatio,
			Qt::SmoothTransformation));
	}
	p.setRenderHint(QPainter::SmoothPixmapTransform, smooth);
}

void PaintUserpic(QPainter &p, QRect rect, const QImage &image) {
	if (Painting
		|| !Enabled()
		|| image.isNull()
		|| Instance().revealed(p, rect)) {
		p.drawImage(rect, image);
		return;
	}
	static auto Cache = QCache<qint64, QImage>(kUserpicsCacheLimit);
	const auto key = image.cacheKey();
	auto blurred = Cache.object(key);
	if (!blurred) {
		blurred = new QImage(BlurUserpic(image));
		Cache.insert(key, blurred);
	}
	p.drawImage(rect, *blurred);
}

} // namespace Zsg::PrivacyBlur
