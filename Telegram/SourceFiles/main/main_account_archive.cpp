/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "main/main_account_archive.h"

#include "base/call_delayed.h"
#include "base/timer.h"
#include "base/unixtime.h"
#include "boxes/abstract_box.h"
#include "core/application.h"
#include "core/file_utilities.h"
#include "data/data_channel.h"
#include "data/data_chat.h"
#include "data/data_document.h"
#include "data/data_folder.h"
#include "apiwrap.h"
#include "data/data_media_types.h"
#include "data/data_peer.h"
#include "data/data_photo.h"
#include "data/data_photo_media.h"
#include "data/data_session.h"
#include "data/data_user.h"
#include "dialogs/dialogs_main_list.h"
#include "dialogs/dialogs_indexed_list.h"
#include "dialogs/dialogs_row.h"
#include "history/history.h"
#include "history/history_item.h"
#include "history/view/history_view_element.h"
#include "main/main_account.h"
#include "main/main_session.h"
#include "ui/boxes/confirm_box.h"
#include "ui/image/image.h"

#include <QtCore/QDate>
#include <QtCore/QDateTime>
#include <QtCore/QHash>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QRegularExpression>
#include <QtCore/QTextStream>
#include <QtCore/QUrl>
#include <QtGui/QDesktopServices>
#include <QtGui/QImage>

#include <array>
#include <climits>
#include <map>

namespace Main::AccountArchive {
namespace {

constexpr auto kLiveFirstDelay = 2 * 60 * crl::time(1000);
// The live copy only adds what changed, so a pass is cheap: every 10 minutes.
constexpr auto kLiveInterval = 10 * 60 * crl::time(1000);
// Desktop loads the archived chats only when the archive is opened: a pass
// loads them itself, page by page, waiting at most kArchiveTries steps.
constexpr auto kArchiveStep = crl::time(1500);
constexpr auto kArchiveTries = 40;
constexpr auto kBusyRetry = 20 * crl::time(1000);
// The chat list is walked in short slices so the window never stalls:
// at most kSliceBudget ms of work, then the event loop gets kSliceGap ms.
constexpr auto kSliceBudget = crl::time(6);
constexpr auto kSliceGap = crl::time(20);
// The newest loaded messages of a chat a live pass looks at; older ones are
// already in the copy from earlier passes.
constexpr auto kLiveMessages = 2000;
// At most this many messages of one chat are kept in the live copy.
constexpr auto kLiveKeep = 50000;
constexpr auto kMediaBudget = int64(2) << 30;

struct PendingNotice {
	QString folder;
	Reason reason = Reason::ForcedLogout;
};
PendingNotice Pending;

struct ChatInfo {
	uint64 id = 0;
	QString title;
	QString kind;
	QString username;
	QString link;
	QString inviteLink;
	QString about;
	QString fileName;
	int messages = 0;
	int own = 0;
	int files = 0;
	QString tgId;         // the id as Telegram shows it: user, -chat, -100channel
	bool archived = false;
	bool listed = true;   // false: was in the list earlier, not any more
	QString goneSince;    // the day it was first missing from a full list
};

[[nodiscard]] QString Esc(const QString &text) {
	return text.toHtmlEscaped();
}

[[nodiscard]] QString Linkify(QString escaped) {
	static const auto expression = QRegularExpression(
		u"(https?://[^\\s<]+)"_q);
	return escaped.replace(expression, u"<a href=\"\\1\">\\1</a>"_q);
}

[[nodiscard]] QString ReasonText(Reason reason) {
	switch (reason) {
	case Reason::ForcedLogout:
		return u"Telegram завершил сессию (аккаунт удалён или заблокирован)"_q;
	case Reason::Frozen:
		return u"Аккаунт заморожен"_q;
	case Reason::Manual:
		return u"Сохранено вручную"_q;
	case Reason::Live:
		return u"Автоматическая копия"_q;
	}
	return QString();
}

[[nodiscard]] QString ReasonSlug(Reason reason) {
	switch (reason) {
	case Reason::ForcedLogout: return u"logout"_q;
	case Reason::Frozen: return u"frozen"_q;
	case Reason::Manual: return u"manual"_q;
	case Reason::Live: return u"live"_q;
	}
	return u"unknown"_q;
}

[[nodiscard]] bool WriteText(const QString &path, const QString &text) {
	auto file = QFile(path);
	if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
		return false;
	}
	file.write(text.toUtf8());
	return true;
}

[[nodiscard]] bool WriteJson(const QString &path, const QJsonValue &value) {
	auto file = QFile(path);
	if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
		return false;
	}
	const auto document = value.isArray()
		? QJsonDocument(value.toArray())
		: QJsonDocument(value.toObject());
	file.write(document.toJson(QJsonDocument::Indented));
	return true;
}

[[nodiscard]] QString UnseenPath() {
	return RootPath() + u"/unseen"_q;
}

[[nodiscard]] QString SafeName(QString name) {
	static const auto bad = QRegularExpression(u"[\\\\/:*?\"<>|]"_q);
	return name.replace(bad, u"_"_q);
}

[[nodiscard]] QString KindOf(not_null<PeerData*> peer) {
	if (peer->isUser()) {
		return peer->isBot() ? u"bot"_q : u"user"_q;
	} else if (peer->isChat()) {
		return u"group"_q;
	} else if (peer->isMegagroup()) {
		return u"supergroup"_q;
	} else if (peer->isChannel()) {
		return u"channel"_q;
	}
	return u"chat"_q;
}

[[nodiscard]] QString ChatLink(const ChatInfo &info, not_null<PeerData*> peer) {
	if (!info.username.isEmpty()) {
		return u"https://t.me/"_q + info.username;
	} else if (peer->isChannel()) {
		return u"https://t.me/c/"_q
			+ QString::number(peerToChannel(peer->id).bare);
	}
	return QString();
}

[[nodiscard]] QString MessageLink(
		const ChatInfo &info,
		not_null<PeerData*> peer,
		MsgId id) {
	if (peer->isUser()) {
		return QString();
	} else if (!info.username.isEmpty()) {
		return u"https://t.me/"_q + info.username
			+ '/' + QString::number(id.bare);
	} else if (peer->isChannel()) {
		return u"https://t.me/c/"_q
			+ QString::number(peerToChannel(peer->id).bare)
			+ '/' + QString::number(id.bare);
	}
	return QString();
}

constexpr auto kStyle = R"(<style>body{font:15px/1.4 sans-serif;max-width:860px;margin:0 auto;padding:16px;background:#f4f4f5;color:#111}
a{color:#2a7ae4}.m{background:#fff;border-radius:10px;padding:8px 12px;margin:8px 0;max-width:85%}.m.out{margin-left:auto;background:#e3f2fd}
.h span{color:#888;font-size:12px}.f,.d{color:#555;font-size:13px;margin-top:2px}.t{margin-top:4px;word-wrap:break-word}
table{border-collapse:collapse;width:100%;background:#fff}td,th{padding:6px 8px;border-bottom:1px solid #eee;text-align:left;vertical-align:top}
.about{white-space:pre-wrap;color:#444}</style>)";


struct Meta {
	bool listComplete = false;  // the main list and the archive are fully loaded
	QString userId;
	QString name;
	QString phone;
	QString username;
};

// A plain copy of what the writer needs: collecting touches the session
// on the main thread, writing the files happens on a background thread.
struct MessageRec {
	int64 id = 0;
	TimeId date = 0;
	bool out = false;
	bool deletedBySender = false;
	QString fromId;
	QString from;
	QString text;
	QString description;
	QString link;
	QString sourcePath;
	QImage photo;
};

struct ChatData {
	ChatInfo info;
	std::vector<MessageRec> messages;
};

struct Writer {
	QString folder;
	int64 budget = kMediaBudget;
};

bool Busy = false;

void CollectHistories(
		not_null<const Dialogs::MainList*> list,
		std::vector<not_null<History*>> &result,
		base::flat_set<not_null<History*>> &seen) {
	for (const auto &row : list->indexed()->all()) {
		const auto history = row->history();
		if (history && seen.emplace(history).second) {
			result.push_back(history);
		}
	}
}

[[nodiscard]] ChatInfo Describe(not_null<History*> history) {
	const auto peer = history->peer;
	auto info = ChatInfo();
	info.id = peer->id.value;
	info.title = peer->name();
	if (info.title.isEmpty()) {
		info.title = u"Чат "_q + QString::number(info.id);
	}
	info.kind = KindOf(peer);
	info.username = peer->username();
	info.about = peer->about();
	info.link = ChatLink(info, peer);
	if (const auto chat = peer->asChat()) {
		info.inviteLink = chat->inviteLink();
	} else if (const auto channel = peer->asChannel()) {
		info.inviteLink = channel->inviteLink();
	}
	info.fileName = u"chat_"_q + QString::number(info.id);
	info.archived = (history->folder() != nullptr);
	if (const auto user = peer->asUser()) {
		info.tgId = QString::number(peerToUser(user->id).bare);
	} else if (const auto chat = peer->asChat()) {
		info.tgId = u"-"_q + QString::number(peerToChat(chat->id).bare);
	} else if (const auto channel = peer->asChannel()) {
		info.tgId = u"-100"_q + QString::number(peerToChannel(channel->id).bare);
	}
	return info;
}

void DescribeMedia(
		not_null<HistoryItem*> item,
		bool full,
		not_null<MessageRec*> rec) {
	const auto media = item->media();
	if (!media) {
		return;
	}
	if (const auto document = media->document()) {
		const auto name = document->filename();
		rec->description = u"Файл"_q
			+ (name.isEmpty() ? QString() : (u": "_q + name))
			+ (document->mimeString().isEmpty()
				? QString()
				: (u" ("_q + document->mimeString() + ')'));
		if (full) {
			// Looking at the disk for every message is what a live copy
			// must never do: only the one-off copies check the files.
			const auto source = document->filepath(true);
			if (!source.isEmpty() && QFileInfo::exists(source)) {
				rec->sourcePath = source;
			}
		}
	} else if (const auto photo = media->photo()) {
		rec->description = u"Фото"_q;
		if (full) {
			const auto view = photo->createMediaView();
			if (const auto image = view->image(Data::PhotoSize::Large)) {
				rec->photo = image->original();
			}
		}
	} else if (media->webpage()) {
		rec->description = u"Ссылка"_q;
	} else {
		rec->description = u"Вложение"_q;
	}
}

[[nodiscard]] ChatData CollectChat(not_null<History*> history, bool full) {
	auto result = ChatData{ .info = Describe(history) };
	const auto peer = history->peer;
	auto items = std::vector<not_null<HistoryItem*>>();
	for (const auto &block : history->blocks) {
		for (const auto &view : block->messages) {
			items.push_back(view->data());
		}
	}
	if (items.empty()) {
		if (const auto last = history->lastMessage()) {
			items.push_back(last);
		}
	}
	auto first = size_t(0);
	if (!full && items.size() > size_t(kLiveMessages)) {
		first = items.size() - size_t(kLiveMessages);
	}
	result.messages.reserve(items.size() - first);
	for (auto i = first; i != items.size(); ++i) {
		const auto item = items[i];
		auto rec = MessageRec();
		rec.id = item->id.bare;
		rec.date = item->date();
		rec.out = item->out();
		rec.deletedBySender = item->isDeletedBySender();
		rec.fromId = QString::number(item->from()->id.value);
		rec.from = item->from()->name();
		rec.text = item->originalText().text;
		if (rec.text.isEmpty() && item->isService()) {
			rec.text = item->notificationText().text;
		}
		rec.link = MessageLink(result.info, peer, item->id);
		DescribeMedia(item, full, &rec);
		result.messages.push_back(std::move(rec));
	}
	return result;
}

// Puts the downloaded file or loaded photo of a message into media/,
// returns the path relative to the report folder (empty when not available).
[[nodiscard]] QString SaveFiles(
		not_null<Writer*> writer,
		const ChatInfo &info,
		const MessageRec &rec) {
	if (rec.sourcePath.isEmpty() && rec.photo.isNull()) {
		return QString();
	}
	const auto folder = writer->folder + u"/media/"_q + info.fileName;
	if (!rec.sourcePath.isEmpty()) {
		const auto size = QFileInfo(rec.sourcePath).size();
		if (size > writer->budget) {
			return QString();
		}
		QDir().mkpath(folder);
		const auto base = QString::number(rec.id)
			+ '_'
			+ SafeName(QFileInfo(rec.sourcePath).fileName());
		const auto target = folder + '/' + base;
		if (QFileInfo::exists(target) || QFile::copy(rec.sourcePath, target)) {
			writer->budget -= size;
			return u"media/"_q + info.fileName + '/' + base;
		}
		return QString();
	}
	QDir().mkpath(folder);
	const auto base = QString::number(rec.id) + u".jpg"_q;
	if (rec.photo.save(folder + '/' + base, "JPG", 90)) {
		return u"media/"_q + info.fileName + '/' + base;
	}
	return QString();
}

[[nodiscard]] QJsonObject EntryOf(const MessageRec &rec, const QString &saved) {
	auto entry = QJsonObject();
	entry.insert(u"id"_q, double(rec.id));
	entry.insert(u"date"_q, double(rec.date));
	entry.insert(u"time"_q, base::unixtime::parse(rec.date).toString(
		u"yyyy-MM-dd HH:mm:ss"_q));
	entry.insert(u"out"_q, rec.out);
	entry.insert(u"from_id"_q, rec.fromId);
	entry.insert(u"from"_q, rec.from);
	entry.insert(u"text"_q, rec.text);
	if (!rec.description.isEmpty()) {
		entry.insert(u"media"_q, rec.description);
	}
	if (!saved.isEmpty()) {
		entry.insert(u"file"_q, saved);
	}
	if (rec.deletedBySender) {
		entry.insert(u"deleted_by_sender"_q, true);
	}
	if (!rec.link.isEmpty()) {
		entry.insert(u"link"_q, rec.link);
	}
	return entry;
}

[[nodiscard]] QString ChatHeaderHtml(const ChatInfo &info) {
	auto html = u"<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>"_q
		+ Esc(info.title) + u"</title>"_q + QString::fromUtf8(kStyle)
		+ u"</head><body><p><a href=\"index.html\">← Все чаты</a> · <a href=\"links.html\">Каналы и ссылки</a></p><h1>"_q
		+ Esc(info.title) + u"</h1><p>ID "_q + Esc(info.tgId);
	if (info.archived) {
		html += u" · в архиве"_q;
	}
	if (!info.listed) {
		html += u" · больше нет в списке чатов"_q
			+ (info.goneSince.isEmpty() ? QString() : (u" с "_q + info.goneSince));
	}
	html += u"</p>"_q;
	if (!info.link.isEmpty()) {
		html += u"<p><a href=\""_q + Esc(info.link) + u"\">"_q
			+ Esc(info.link) + u"</a></p>"_q;
	}
	if (!info.inviteLink.isEmpty()) {
		html += u"<p>Ссылка-приглашение: <a href=\""_q
			+ Esc(info.inviteLink) + u"\">"_q
			+ Esc(info.inviteLink) + u"</a></p>"_q;
	}
	if (!info.about.isEmpty()) {
		html += u"<p class=\"about\">"_q + Esc(info.about) + u"</p>"_q;
	}
	return html;
}

[[nodiscard]] QString EntryHtml(const QJsonObject &entry) {
	const auto out = entry.value(u"out"_q).toBool();
	const auto link = entry.value(u"link"_q).toString();
	const auto text = entry.value(u"text"_q).toString();
	const auto media = entry.value(u"media"_q).toString();
	const auto file = entry.value(u"file"_q).toString();
	auto html = u"<div class=\"m"_q + (out ? u" out"_q : QString())
		+ u"\"><div class=\"h\"><b>"_q
		+ Esc(entry.value(u"from"_q).toString()) + u"</b> <span>"_q
		+ Esc(entry.value(u"time"_q).toString()) + u"</span>"_q;
	if (!link.isEmpty()) {
		html += u" <a href=\""_q + Esc(link) + u"\">#"_q
			+ QString::number(int64(entry.value(u"id"_q).toDouble()))
			+ u"</a>"_q;
	}
	if (entry.value(u"deleted_by_sender"_q).toBool()) {
		html += u" <span>удалено отправителем</span>"_q;
	}
	html += u"</div>"_q;
	if (!text.isEmpty()) {
		html += u"<div class=\"t\">"_q
			+ Linkify(Esc(text)).replace('\n', u"<br>"_q)
			+ u"</div>"_q;
	}
	if (!media.isEmpty()) {
		html += u"<div class=\"d\">"_q + Esc(media) + u"</div>"_q;
	}
	if (!file.isEmpty()) {
		html += u"<div class=\"d\"><a href=\""_q + Esc(file) + u"\">"_q
			+ Esc(file.mid(file.lastIndexOf('/') + 1)) + u"</a></div>"_q;
	}
	return html + u"</div>"_q;
}

// Writes chat_<id>.json and chat_<id>.html from the entries and counts them.
void WriteChatFiles(
		const QString &folder,
		ChatInfo &info,
		const std::vector<QJsonObject> &entries) {
	info.messages = int(entries.size());
	info.own = 0;
	info.files = 0;
	auto messages = QJsonArray();
	auto html = ChatHeaderHtml(info);
	for (const auto &entry : entries) {
		if (entry.value(u"out"_q).toBool()) {
			++info.own;
		}
		if (entry.contains(u"file"_q)) {
			++info.files;
		}
		messages.push_back(entry);
		html += EntryHtml(entry);
	}
	html += u"</body></html>"_q;

	auto json = QJsonObject();
	json.insert(u"id"_q, QString::number(int64(info.id)));
	json.insert(u"title"_q, info.title);
	json.insert(u"type"_q, info.kind);
	json.insert(u"username"_q, info.username);
	json.insert(u"link"_q, info.link);
	json.insert(u"invite_link"_q, info.inviteLink);
	json.insert(u"about"_q, info.about);
	json.insert(u"tg_id"_q, info.tgId);
	json.insert(u"archived"_q, info.archived);
	json.insert(u"messages"_q, messages);
	[[maybe_unused]] const auto okJson = WriteJson(
		folder + '/' + info.fileName + u".json"_q,
		json);
	[[maybe_unused]] const auto okHtml = WriteText(
		folder + '/' + info.fileName + u".html"_q,
		html);
}

void WriteChat(not_null<Writer*> writer, ChatData &chat) {
	auto entries = std::vector<QJsonObject>();
	entries.reserve(chat.messages.size());
	for (const auto &rec : chat.messages) {
		entries.push_back(EntryOf(rec, SaveFiles(writer, chat.info, rec)));
	}
	WriteChatFiles(writer->folder, chat.info, entries);
}

[[nodiscard]] QString KindTitle(const QString &kind) {
	if (kind == u"channel"_q) {
		return u"канал"_q;
	} else if (kind == u"supergroup"_q || kind == u"group"_q) {
		return u"группа"_q;
	} else if (kind == u"bot"_q) {
		return u"бот"_q;
	}
	return u"личный чат"_q;
}

[[nodiscard]] QString ChatLinksHtml(const ChatInfo &info) {
	auto html = QString();
	const auto add = [&](const QString &url, const QString &note) {
		html += u"<br><a href=\""_q + Esc(url) + u"\">"_q + Esc(url)
			+ u"</a>"_q + (note.isEmpty() ? QString() : (u" <span class=\"n\">"_q + note + u"</span>"_q));
	};
	if (!info.username.isEmpty()) {
		add(u"https://t.me/"_q + info.username, QString());
	}
	if (!info.inviteLink.isEmpty()) {
		add(info.inviteLink, u"ссылка-приглашение"_q);
	}
	if (info.username.isEmpty() && !info.link.isEmpty()) {
		add(info.link, u"открывается, пока вы участник"_q);
	}
	return html;
}

void WriteIndex(
		const QString &folder,
		const Meta &meta,
		Reason reason,
		const std::vector<ChatInfo> &infos) {
	const auto head = [&](const QString &title) {
		return u"<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>"_q
			+ title + u"</title>"_q + QString::fromUtf8(kStyle)
			+ u"<style>.n{color:#888;font-size:12px}.gone{opacity:.6}</style></head><body>"_q;
	};
	auto about = u"<p>ID: "_q + meta.userId;
	if (!meta.phone.isEmpty()) {
		about += u", телефон +"_q + Esc(meta.phone);
	}
	if (!meta.username.isEmpty()) {
		about += u", <a href=\"https://t.me/"_q + Esc(meta.username)
			+ u"\">@"_q + Esc(meta.username) + u"</a>"_q;
	}
	about += u"<br>"_q + (reason == Reason::Live ? u"Обновлено: "_q : u"Сохранено: "_q)
		+ QDateTime::currentDateTime().toString(u"yyyy-MM-dd HH:mm"_q)
		+ u"<br>Причина: "_q + Esc(ReasonText(reason))
		+ u"<br>"_q + (meta.listComplete
			? u"Список чатов загружен полностью, включая архив."_q
			: u"Список чатов был загружен не полностью: часть чатов может отсутствовать."_q)
		+ u"</p>"_q;

	auto html = head(u"Архив аккаунта"_q) + u"<h1>Архив аккаунта "_q
		+ Esc(meta.name) + u"</h1>"_q + about
		+ u"<p><b><a href=\"links.html\">Каналы, группы и ссылки на них</a></b></p>"_q;
	if (reason == Reason::Live) {
		html += u"<p>Эта копия пополняется каждые 10 минут, пока приложение открыто: новые сообщения дописываются, уже сохранённые остаются, даже если их удалили в Telegram. Файлы в неё не входят. Полная копия со скачанными файлами создаётся при удалении, блокировке или заморозке аккаунта.</p>"_q;
	}
	html += u"<p>Приложение для ПК не хранит историю переписки на диске, поэтому сохраняется то, что было загружено в память: список чатов, открывавшиеся переписки и скачанные файлы.</p>"_q;
	html += u"<table><tr><th>Чат</th><th>Тип</th><th>Ссылка</th><th>Сообщений</th><th>Ваших</th><th>Файлов</th></tr>"_q;
	for (const auto &info : infos) {
		html += u"<tr"_q + (info.listed ? QString() : u" class=\"gone\""_q)
			+ u"><td><a href=\""_q + info.fileName + u".html\">"_q
			+ Esc(info.title) + u"</a>"_q
			+ (info.archived ? u" <span class=\"n\">в архиве</span>"_q : QString())
			+ (info.listed ? QString() : (u" <span class=\"n\">нет в списке"_q
				+ (info.goneSince.isEmpty() ? QString() : (u" с "_q + info.goneSince))
				+ u"</span>"_q))
			+ u"</td><td>"_q + Esc(KindTitle(info.kind)) + u"</td><td>"_q;
		if (!info.link.isEmpty()) {
			html += u"<a href=\""_q + Esc(info.link) + u"\">"_q
				+ Esc(info.link) + u"</a>"_q;
		}
		if (!info.inviteLink.isEmpty()) {
			html += u"<br><a href=\""_q + Esc(info.inviteLink) + u"\">"_q
				+ Esc(info.inviteLink) + u"</a>"_q;
		}
		html += u"</td><td>"_q + QString::number(info.messages)
			+ u"</td><td>"_q + QString::number(info.own)
			+ u"</td><td>"_q + QString::number(info.files)
			+ u"</td></tr>"_q;
	}
	html += u"</table></body></html>"_q;
	[[maybe_unused]] const auto okIndex = WriteText(
		folder + u"/index.html"_q,
		html);

	// links.html: every channel, group and chat with its id and links, the
	// part that matters most when the account is gone.
	struct Group {
		QString title;
		std::vector<const ChatInfo*> list;
	};
	auto groups = std::array<Group, 3>{ {
		{ u"Каналы"_q, {} },
		{ u"Группы"_q, {} },
		{ u"Личные чаты и боты"_q, {} },
	} };
	for (const auto &info : infos) {
		const auto index = (info.kind == u"channel"_q)
			? 0
			: (info.kind == u"supergroup"_q || info.kind == u"group"_q)
			? 1
			: 2;
		groups[index].list.push_back(&info);
	}
	auto links = head(u"Каналы и ссылки"_q)
		+ u"<p><a href=\"index.html\">← Архив аккаунта</a></p><h1>Каналы, группы и ссылки</h1>"_q
		+ about;
	for (const auto &group : groups) {
		if (group.list.empty()) {
			continue;
		}
		links += u"<h2>"_q + group.title + u" ("_q
			+ QString::number(group.list.size()) + u")</h2><table>"_q;
		for (const auto info : group.list) {
			links += u"<tr"_q + (info->listed ? QString() : u" class=\"gone\""_q)
				+ u"><td><a href=\""_q + info->fileName + u".html\">"_q
				+ Esc(info->title) + u"</a> <span class=\"n\">id "_q
				+ Esc(info->tgId) + u"</span>"_q
				+ (info->archived ? u" <span class=\"n\">в архиве</span>"_q : QString())
				+ (info->listed ? QString() : (u" <span class=\"n\">больше нет в списке"_q
					+ (info->goneSince.isEmpty() ? QString() : (u" с "_q + info->goneSince))
					+ u"</span>"_q))
				+ ChatLinksHtml(*info);
			if (!info->about.isEmpty()) {
				links += u"<div class=\"about n\">"_q + Esc(info->about) + u"</div>"_q;
			}
			links += u"</td></tr>"_q;
		}
		links += u"</table>"_q;
	}
	links += u"</body></html>"_q;
	[[maybe_unused]] const auto okLinksHtml = WriteText(
		folder + u"/links.html"_q,
		links);

	auto array = QJsonArray();
	for (const auto &info : infos) {
		auto entry = QJsonObject();
		entry.insert(u"id"_q, QString::number(int64(info.id)));
		entry.insert(u"title"_q, info.title);
		entry.insert(u"type"_q, info.kind);
		entry.insert(u"username"_q, info.username);
		entry.insert(u"link"_q, info.link);
		entry.insert(u"invite_link"_q, info.inviteLink);
		entry.insert(u"about"_q, info.about);
		entry.insert(u"tg_id"_q, info.tgId);
		entry.insert(u"archived"_q, info.archived);
		entry.insert(u"listed"_q, info.listed);
		if (!info.goneSince.isEmpty()) {
			entry.insert(u"gone_since"_q, info.goneSince);
		}
		entry.insert(u"messages"_q, info.messages);
		entry.insert(u"own_messages"_q, info.own);
		entry.insert(u"files"_q, info.files);
		entry.insert(u"file"_q, info.fileName + u".json"_q);
		array.push_back(entry);
	}
	[[maybe_unused]] const auto okChats = WriteJson(
		folder + u"/chats.json"_q,
		array);
}

void WriteMeta(
		const QString &folder,
		const Meta &meta,
		Reason reason,
		const std::vector<ChatInfo> &infos) {
	auto totalMessages = 0;
	auto totalFiles = 0;
	for (const auto &info : infos) {
		totalMessages += info.messages;
		totalFiles += info.files;
	}
	auto json = QJsonObject();
	json.insert(u"format"_q, 2);
	json.insert(u"user_id"_q, meta.userId);
	json.insert(u"name"_q, meta.name);
	json.insert(u"phone"_q, meta.phone);
	json.insert(u"username"_q, meta.username);
	json.insert(u"reason"_q, ReasonSlug(reason));
	json.insert(u"created"_q, double(QDateTime::currentSecsSinceEpoch()));
	json.insert(u"list_complete"_q, meta.listComplete);
	json.insert(u"chats"_q, int(infos.size()));
	json.insert(u"messages"_q, totalMessages);
	json.insert(u"files"_q, totalFiles);
	[[maybe_unused]] const auto okMeta = WriteJson(
		folder + u"/meta.json"_q,
		json);
}

[[nodiscard]] QJsonDocument ReadJson(const QString &path) {
	auto file = QFile(path);
	if (!file.open(QIODevice::ReadOnly)) {
		return QJsonDocument();
	}
	return QJsonDocument::fromJson(file.readAll());
}

[[nodiscard]] ChatInfo InfoFromJson(const QJsonObject &entry) {
	auto info = ChatInfo();
	info.id = uint64(entry.value(u"id"_q).toString().toLongLong());
	info.title = entry.value(u"title"_q).toString();
	info.kind = entry.value(u"type"_q).toString();
	info.username = entry.value(u"username"_q).toString();
	info.link = entry.value(u"link"_q).toString();
	info.inviteLink = entry.value(u"invite_link"_q).toString();
	info.about = entry.value(u"about"_q).toString();
	info.tgId = entry.value(u"tg_id"_q).toString();
	info.archived = entry.value(u"archived"_q).toBool();
	info.listed = entry.value(u"listed"_q).toBool(true);
	info.goneSince = entry.value(u"gone_since"_q).toString();
	info.messages = entry.value(u"messages"_q).toInt();
	info.own = entry.value(u"own_messages"_q).toInt();
	info.files = entry.value(u"files"_q).toInt();
	info.fileName = u"chat_"_q + QString::number(int64(info.id));
	return info;
}

// What a chat looked like at the last live pass, per account: an unchanged
// chat is not read back nor written again. Only the writer thread uses it
// (one job at a time, see Busy).
std::map<QString, std::map<uint64, size_t>> LiveSignatures;

[[nodiscard]] size_t SignatureOf(const ChatData &chat) {
	const auto &info = chat.info;
	auto seed = qHashMulti(
		0,
		info.title,
		info.username,
		info.inviteLink,
		info.about,
		info.archived);
	for (const auto &rec : chat.messages) {
		seed = qHashMulti(
			seed,
			rec.id,
			rec.date,
			rec.text,
			rec.description,
			rec.from,
			rec.deletedBySender);
	}
	return seed;
}

// The live copy is one folder per account that only grows: the messages of a
// pass are merged into what earlier passes saved (by message id, the newer
// text wins), so what was deleted in Telegram or dropped from memory stays.
// Chats that left the list stay too, marked, once a full list proves it.
[[nodiscard]] QString WriteLive(const Meta &meta, std::vector<ChatData> chats) {
	const auto folder = RootPath() + u"/live_"_q + meta.userId;
	if (!QDir().mkpath(folder)) {
		return QString();
	}
	auto &signatures = LiveSignatures[meta.userId];
	auto known = std::map<uint64, ChatInfo>();
	for (const auto value : ReadJson(folder + u"/chats.json"_q).array()) {
		auto info = InfoFromJson(value.toObject());
		if (info.id) {
			known.emplace(info.id, std::move(info));
		}
	}
	auto present = base::flat_set<uint64>();
	const auto today = QDate::currentDate().toString(u"yyyy-MM-dd"_q);
	for (auto &chat : chats) {
		auto &info = chat.info;
		present.emplace(info.id);
		const auto path = folder + '/' + info.fileName + u".json"_q;
		const auto signature = SignatureOf(chat);
		const auto i = known.find(info.id);
		const auto unchanged = (i != known.end())
			&& signatures.contains(info.id)
			&& (signatures[info.id] == signature)
			&& QFileInfo::exists(path);
		if (unchanged) {
			info.messages = i->second.messages;
			info.own = i->second.own;
			info.files = i->second.files;
			known[info.id] = info;
			continue;
		}
		auto merged = std::map<std::pair<int64, int64>, QJsonObject>();
		auto byId = std::map<int64, std::pair<int64, int64>>();
		const auto add = [&](QJsonObject entry, bool fresh) {
			const auto id = int64(entry.value(u"id"_q).toDouble());
			const auto key = std::make_pair(
				int64(entry.value(u"date"_q).toDouble()),
				id);
			if (const auto j = byId.find(id); j != byId.end()) {
				auto old = merged[j->second];
				merged.erase(j->second);
				if (fresh) {
					for (auto k = entry.begin(); k != entry.end(); ++k) {
						old.insert(k.key(), k.value());
					}
					entry = old;
				}
			}
			byId[id] = key;
			merged[key] = std::move(entry);
		};
		for (const auto value : ReadJson(path).object().value(
				u"messages"_q).toArray()) {
			add(value.toObject(), false);
		}
		for (const auto &rec : chat.messages) {
			add(EntryOf(rec, QString()), true);
		}
		auto entries = std::vector<QJsonObject>();
		entries.reserve(merged.size());
		for (auto &[key, entry] : merged) {
			entries.push_back(std::move(entry));
		}
		if (entries.size() > size_t(kLiveKeep)) {
			entries.erase(
				entries.begin(),
				entries.end() - kLiveKeep);
		}
		WriteChatFiles(folder, info, entries);
		signatures[info.id] = signature;
		known[info.id] = info;
	}
	auto infos = std::vector<ChatInfo>();
	infos.reserve(known.size());
	for (auto &[id, info] : known) {
		if (!present.contains(id) && meta.listComplete && info.listed) {
			info.listed = false;
			info.goneSince = today;
		} else if (present.contains(id)) {
			info.listed = true;
			info.goneSince = QString();
		}
		infos.push_back(info);
	}
	// Listed chats first, in the order of the chat list; the gone ones after.
	auto order = base::flat_map<uint64, int>();
	for (auto i = 0; i != int(chats.size()); ++i) {
		order.emplace(chats[i].info.id, i);
	}
	ranges::stable_sort(infos, [&](const ChatInfo &a, const ChatInfo &b) {
		const auto ai = order.find(a.id);
		const auto bi = order.find(b.id);
		const auto an = (ai != order.end()) ? ai->second : INT_MAX;
		const auto bn = (bi != order.end()) ? bi->second : INT_MAX;
		return an < bn;
	});
	WriteIndex(folder, meta, Reason::Live, infos);
	WriteMeta(folder, meta, Reason::Live, infos);
	return folder;
}

// Thread-safe: works only on the plain copies made by CollectChat.
[[nodiscard]] QString WriteAll(
		Reason reason,
		const Meta &meta,
		std::vector<ChatData> chats) {
	if (reason == Reason::Live) {
		return WriteLive(meta, std::move(chats));
	}
	const auto root = RootPath();
	QDir().mkpath(root);
	const auto stamp = QDateTime::currentDateTime().toString(
		u"yyyyMMdd-HHmmss"_q);
	const auto folder = root + '/' + meta.userId + '_' + stamp + '_' + ReasonSlug(reason);
	QDir(folder).removeRecursively();
	if (!QDir().mkpath(folder)) {
		return QString();
	}

	auto writer = Writer{ .folder = folder };
	auto infos = std::vector<ChatInfo>();
	infos.reserve(chats.size());
	for (auto &chat : chats) {
		WriteChat(&writer, chat);
		infos.push_back(chat.info);
	}
	WriteIndex(folder, meta, reason, infos);
	WriteMeta(folder, meta, reason, infos);
	if (reason == Reason::Manual) {
		// A manual copy replaces the previous manual copy of the account; the
		// copies made on a logout or a freeze are never removed.
		const auto suffix = u"_"_q + ReasonSlug(reason);
		const auto entries = QDir(root).entryList(
			{ meta.userId + u"_*"_q + suffix },
			QDir::Dirs | QDir::NoDotAndDotDot);
		for (const auto &name : entries) {
			if (root + '/' + name != folder) {
				QDir(root + '/' + name).removeRecursively();
			}
		}
	}
	[[maybe_unused]] const auto okUnseen = WriteText(
		UnseenPath(),
		meta.userId);
	return folder;
}

[[nodiscard]] bool ListComplete(not_null<Session*> session) {
	auto &owner = session->data();
	return owner.chatsListLoaded(nullptr)
		&& owner.chatsListLoaded(owner.folder(Data::Folder::kId));
}

[[nodiscard]] Meta MetaOf(not_null<Session*> session) {
	const auto user = session->user();
	return {
		.listComplete = ListComplete(session),
		.userId = QString::number(peerToUser(user->id).bare),
		.name = user->name(),
		.phone = user->phone(),
		.username = user->username(),
	};
}

[[nodiscard]] std::vector<PeerId> CollectIds(not_null<Session*> session) {
	auto histories = std::vector<not_null<History*>>();
	auto seen = base::flat_set<not_null<History*>>();
	const auto &owner = session->data();
	CollectHistories(owner.chatsList(), histories, seen);
	if (const auto folder = owner.folderLoaded(Data::Folder::kId)) {
		CollectHistories(folder->chatsList(), histories, seen);
	}
	auto result = std::vector<PeerId>();
	result.reserve(histories.size());
	for (const auto &history : histories) {
		result.push_back(history->peer->id);
	}
	return result;
}

// Nothing is loaded (the app was just started): keep the live copy that
// exists instead of replacing it with an empty one, and hand that one over.
[[nodiscard]] QString ExistingLive(const Meta &meta, Reason reason) {
	const auto existing = RootPath() + u"/live_"_q + meta.userId;
	if (reason == Reason::Live
		|| !QFileInfo::exists(existing + u"/index.html"_q)) {
		return QString();
	}
	[[maybe_unused]] const auto ok = WriteText(UnseenPath(), meta.userId);
	return existing;
}

struct Job {
	Reason reason = Reason::Live;
	Meta meta;
	std::vector<PeerId> ids;
	size_t index = 0;
	std::vector<ChatData> chats;
	Fn<void(QString)> done;
};

void Step(not_null<Session*> session, const std::shared_ptr<Job> &job) {
	const auto full = (job->reason != Reason::Live);
	const auto deadline = crl::now() + kSliceBudget;
	const auto &owner = session->data();
	while (job->index != job->ids.size()) {
		if (const auto history = owner.historyLoaded(job->ids[job->index])) {
			job->chats.push_back(CollectChat(history, full));
		}
		++job->index;
		if (crl::now() >= deadline) {
			break;
		}
	}
	if (job->index != job->ids.size()) {
		base::call_delayed(kSliceGap, session, [=] {
			Step(session, job);
		});
		return;
	}
	crl::async([job] {
		const auto folder = WriteAll(
			job->reason,
			job->meta,
			std::move(job->chats));
		crl::on_main([=] {
			Busy = false;
			if (job->done) {
				job->done(folder);
			}
		});
	});
}

void Begin(
		not_null<Session*> session,
		Reason reason,
		Fn<void(QString)> done) {
	auto job = std::make_shared<Job>();
	job->reason = reason;
	job->meta = MetaOf(session);
	job->done = std::move(done);
	if (Busy) {
		if (job->done) {
			job->done(QString());
		}
		return;
	}
	job->ids = CollectIds(session);
	if (job->ids.empty()) {
		const auto existing = ExistingLive(job->meta, reason);
		if (job->done) {
			job->done(existing);
		}
		return;
	}
	Busy = true;
	Step(session, job);
}

// The archived chats are loaded only when the archive is opened: load them
// page by page first, so the copy lists every channel and group.
void LoadArchiveThen(not_null<Session*> session, int tries, Fn<void()> then) {
	auto &owner = session->data();
	const auto archive = owner.folder(Data::Folder::kId);
	if (owner.chatsListLoaded(archive) || tries <= 0) {
		then();
		return;
	}
	session->api().requestDialogs(archive);
	base::call_delayed(kArchiveStep, session, [=] {
		LoadArchiveThen(session, tries - 1, then);
	});
}

void LiveTick(not_null<Session*> session) {
	if (session->account().loggingOut()) {
		return;
	} else if (Busy) {
		base::call_delayed(kBusyRetry, session, [=] {
			LiveTick(session);
		});
		return;
	}
	LoadArchiveThen(session, kArchiveTries, [=] {
		if (session->account().loggingOut()) {
			return;
		} else if (Busy) {
			base::call_delayed(kBusyRetry, session, [=] {
				LiveTick(session);
			});
			return;
		}
		Begin(session, Reason::Live, nullptr);
	});
}

} // namespace

QString RootPath() {
	return cWorkingDir() + u"ZaStoArchive"_q;
}

QString Save(not_null<Session*> session, Reason reason) {
	// Used right before the logout wipes the session: it has to finish here.
	const auto meta = MetaOf(session);
	const auto ids = CollectIds(session);
	if (ids.empty()) {
		return ExistingLive(meta, reason);
	}
	auto chats = std::vector<ChatData>();
	chats.reserve(ids.size());
	const auto &owner = session->data();
	for (const auto id : ids) {
		if (const auto history = owner.historyLoaded(id)) {
			chats.push_back(CollectChat(history, true));
		}
	}
	return WriteAll(reason, meta, std::move(chats));
}

void SaveAsync(
		not_null<Session*> session,
		Reason reason,
		Fn<void(QString)> done) {
	Begin(session, reason, std::move(done));
}

void Watch(not_null<Session*> session) {
	const auto timer = session->lifetime().make_state<base::Timer>([=] {
		LiveTick(session);
	});
	timer->callEach(kLiveInterval);
	base::call_delayed(kLiveFirstDelay, session, [=] {
		LiveTick(session);
	});
}

void SaveFrozenOnce(not_null<Session*> session, TimeId since) {
	if (!since) {
		return;
	}
	const auto userId = peerToUser(session->user()->id).bare;
	const auto marker = RootPath()
		+ u"/frozen_"_q + QString::number(userId)
		+ '_' + QString::number(since);
	if (QFileInfo::exists(marker)) {
		return;
	}
	// Give the chat list time to load after the app starts.
	base::call_delayed(kLiveFirstDelay, session, [=] {
		if (QFileInfo::exists(marker)) {
			return;
		}
		Begin(session, Reason::Frozen, [=](QString folder) {
			if (!folder.isEmpty()) {
				QDir().mkpath(RootPath());
				[[maybe_unused]] const auto ok = WriteText(marker, folder);
			}
		});
	});
}

void SetPending(const QString &folder, Reason reason) {
	Pending.folder = folder;
	Pending.reason = reason;
}

void NotifyPending() {
	const auto folder = base::take(Pending.folder);
	const auto reason = Pending.reason;
	if (folder.isEmpty()) {
		return;
	}
	const auto text = ReasonText(reason)
		+ u".\n\nЛокальная копия аккаунта (чаты, каналы, группы, ссылки, сообщения и файлы, которые были загружены в приложение) сохранена в папке:\n"_q
		+ QDir::toNativeSeparators(folder)
		+ u"\n\nОткрыть: index.html в этой папке."_q;
	Ui::show(Ui::MakeConfirmBox({
		.text = text,
		.confirmed = [=](Fn<void()> close) {
			File::ShowInFolder(folder + u"/index.html"_q);
			close();
		},
		.confirmText = u"Открыть папку"_q,
		.cancelText = u"Закрыть"_q,
	}));
	MarkSeen();
}

bool HasUnseen() {
	return QFileInfo::exists(UnseenPath());
}

void MarkSeen() {
	QFile::remove(UnseenPath());
}

} // namespace Main::AccountArchive
