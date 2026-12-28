// ZaStoGram: in a popup notification the text and the photo are pixelated until the cursor is over it.
#include "zsg_notification_pixels/notification_pixels.h"

#include "settings.h"

#include <QtCore/QEvent>
#include <QtCore/QFile>
#include <QtCore/QSet>
#include <QtGui/QImage>
#include <QtGui/QPainter>
#include <QtWidgets/QApplication>
#include <QtWidgets/QWidget>

#include <algorithm>
#include <optional>

namespace Zsg::NotificationPixels {
namespace {

// A text line is about 18 px high: two rows of squares are left of it, no letter can be read or restored.
constexpr auto kSquare = 10;

std::optional<bool> EnabledValue;

[[nodiscard]] QString FlagPath() {
	return cWorkingDir() + u"tdata/zsg_notification_pixels_off"_q;
}

// Repaints a notification when the cursor comes and goes.
class Tracker final : public QObject {
public:
	Tracker() : QObject(qApp) {
	}

	void track(QWidget *widget) {
		if (_widgets.contains(widget)) {
			return;
		}
		_widgets.insert(widget);
		widget->installEventFilter(this);
		connect(widget, &QObject::destroyed, this, [=, this] {
			_widgets.remove(widget);
		});
	}

protected:
	bool eventFilter(QObject *object, QEvent *e) override {
		if (e->type() == QEvent::Enter || e->type() == QEvent::Leave) {
			static_cast<QWidget*>(object)->update();
		}
		return false;
	}

private:
	QSet<QWidget*> _widgets;

};

[[nodiscard]] bool Revealed(QPainter &p) {
	const auto device = p.device();
	if (!device || device->devType() != QInternal::Widget) {
		return false;
	}
	static const auto tracker = new Tracker();
	const auto widget = static_cast<QWidget*>(device);
	tracker->track(widget);
	return widget->underMouse();
}

} // namespace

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
}

void PaintFrame(
		QPainter &p,
		const QImage &frame,
		const std::vector<QRect> &parts) {
	p.drawImage(0, 0, frame);
	if (!Enabled() || Revealed(p)) {
		return;
	}
	const auto ratio = frame.devicePixelRatio();
	const auto smooth = p.testRenderHint(QPainter::SmoothPixmapTransform);
	p.setRenderHint(QPainter::SmoothPixmapTransform, false);
	for (const auto &part : parts) {
		if (part.isEmpty()) {
			continue;
		}
		auto piece = frame.copy(QRect(
			part.topLeft() * ratio,
			part.size() * ratio));
		piece.setDevicePixelRatio(1.);
		p.drawImage(part, piece.scaled(
			std::max((part.width() + kSquare / 2) / kSquare, 1),
			std::max((part.height() + kSquare / 2) / kSquare, 1),
			Qt::IgnoreAspectRatio,
			Qt::SmoothTransformation));
	}
	p.setRenderHint(QPainter::SmoothPixmapTransform, smooth);
}

} // namespace Zsg::NotificationPixels
