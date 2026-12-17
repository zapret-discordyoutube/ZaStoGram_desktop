/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "zsg_naive/zsg_warp.h"

#include "core/application.h"
#include "core/core_settings.h"
#include "core/core_settings_proxy.h"
#include "core/zsg_mirrors.h"
#include "logs.h"
#include "settings.h"
#include "zsg_naive/zsg_naive_api.h"

#include <QtCore/QDateTime>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QJsonArray>
#include <QtCore/QRandomGenerator>
#include <QtCore/QSaveFile>
#include <QtCore/QTimer>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>
#include <QtNetwork/QSslCertificate>
#include <QtNetwork/QSslConfiguration>
#include <QtNetwork/QSslError>

#include <atomic>

namespace Zsg::Warp {
namespace {

// Every WARP line also goes to its own file next to log.txt (warp_log.txt in the working folder), so that it can be sent alone.
void FileLine(const QString &text) {
	static const auto path = cWorkingDir() + u"warp_log.txt"_q;
	static auto started = false;
	auto file = QFile(path);
	// A new run starts a new file; a run that gets over 2 MB starts over too.
	const auto mode = (!started || file.size() > 2 * 1024 * 1024)
		? (QIODevice::WriteOnly | QIODevice::Truncate)
		: (QIODevice::WriteOnly | QIODevice::Append);
	started = true;
	if (file.open(mode)) {
		file.write((QDateTime::currentDateTime().toString(u"yyyy.MM.dd hh:mm:ss"_q) + u" "_q + text + u"\n"_q).toUtf8());
	}
}

#define WLOG(msg) do { LOG(msg); FileLine(QString::fromUtf8 msg); } while (false)

// API paths, relative to a route's base (the API itself or the relay).
constexpr auto kRegisterPath = "v0a2158/reg";
constexpr auto kMasqueApiPath = "v0a4471/reg";
constexpr auto kApiBase = "https://api.cloudflareclient.com/";

// ZaStoGram's relay of these two API calls (CT 204, snippets/zsg-warp-relay.conf): many Russian providers drop
// api.cloudflareclient.com by name, so without a VPN the account was never registered (tester report 2026-12-17).
// By bare IP the TLS handshake carries no name at all; the relay answers with a wildcard certificate of one of
// the zones below, checked like any other (chain + name), only the name is not the address we dialled.
constexpr auto kRelayIp = "45.137.213.181";
constexpr auto kRelayPath = "/_zsg/warp/";
constexpr auto kRelayNameTries = 3;

[[nodiscard]] const QStringList &RelayZones() {
	static const auto result = QStringList{
		u"osjcpjzipyb.click"_q,
		u"fuckingspeedtest.com"_q,
		u"zapret.moe"_q,
	};
	return result;
}

// Mirror names of the zapret-links registry (any of them carries the relay); the live ones the app has learnt
// for updates (Core::ZsgMirrors) are added, then a few are picked at random.
[[nodiscard]] const QStringList &RelayNames() {
	static const auto result = QStringList{
		u"vtfoqeedtq.osjcpjzipyb.click"_q,
		u"tficguhwsu.osjcpjzipyb.click"_q,
		u"vaavlvfila.fuckingspeedtest.com"_q,
		u"mjzbydgnae.fuckingspeedtest.com"_q,
		u"saixydfoqd.fuckingspeedtest.com"_q,
		u"fyqsaekyek.fuckingspeedtest.com"_q,
		u"pgxbleqsom.fuckingspeedtest.com"_q,
		u"msfyrlxhog.zapret.moe"_q,
		u"oiwvldrhch.zapret.moe"_q,
		u"rbuospdqoh.zapret.moe"_q,
		u"sebbixcxvm.zapret.moe"_q,
		u"fmsitbedbv.zapret.moe"_q,
	};
	return result;
}

struct Account {
	QString privateKey;
	QString publicKey;
	QString peerPublicKey;
	QString endpointHost;
	int endpointPort = 2408;
	QString address;
	QString reserved;

	[[nodiscard]] bool valid() const {
		return !privateKey.isEmpty()
			&& !peerPublicKey.isEmpty()
			&& !endpointHost.isEmpty()
			&& !address.isEmpty();
	}
};

// The MASQUE account: a second WARP device enrolled with an ECDSA P-256 key.
struct MasqueAccount {
	QString privateKey;   // base64 SEC1 DER
	QString serverKeyPem; // the endpoint public key (pinned)
	QString address;      // IPv4 tunnel address

	[[nodiscard]] bool valid() const {
		return !privateKey.isEmpty()
			&& !serverKeyPem.isEmpty()
			&& !address.isEmpty();
	}
};

struct State {
	bool enabled = false;
	Account account;
	MasqueAccount masque;
	bool preferMasque = false;  // the last tunnel that worked was MASQUE: try it first
	QStringList lastEdges;      // the last WireGuard edges that carried traffic ("ip:port"): the scanner probes them first
	bool enrolling = false;
	qint64 lastEnrollTry = 0;
	bool enrollViaTunnelTried = false;
	Naive::WarpHandle *handle = nullptr;
	std::unique_ptr<QNetworkAccessManager> network;
	std::unique_ptr<QTimer> timer;
	bool registering = false;
	QString apiRoute;           // the way to the registration API that answered last (tried first next time)
	int lastState = -1;
	int polls = 0;
	int registrations = 0; // accounts created since the last UP
	qint64 startedAt = 0;
	quint16 port = 0;
};

State &Data() {
	static auto result = State();
	return result;
}

// Read by the MTProto threads, written on the main thread.
std::atomic<int> g_port{0};

[[nodiscard]] QString FilePath() {
	return cWorkingDir() + u"tdata/zsg/warp.json"_q;
}

void Save() {
	const auto &data = Data();
	QDir().mkpath(cWorkingDir() + u"tdata/zsg"_q);
	auto account = QJsonObject();
	account.insert(u"private_key"_q, data.account.privateKey);
	account.insert(u"public_key"_q, data.account.publicKey);
	account.insert(u"peer_public_key"_q, data.account.peerPublicKey);
	account.insert(u"endpoint_host"_q, data.account.endpointHost);
	account.insert(u"endpoint_port"_q, data.account.endpointPort);
	account.insert(u"address"_q, data.account.address);
	account.insert(u"reserved"_q, data.account.reserved);
	auto masque = QJsonObject();
	masque.insert(u"private_key"_q, data.masque.privateKey);
	masque.insert(u"server_key_pem"_q, data.masque.serverKeyPem);
	masque.insert(u"address"_q, data.masque.address);
	auto root = QJsonObject();
	root.insert(u"enabled"_q, data.enabled);
	root.insert(u"prefer_masque"_q, data.preferMasque);
	root.insert(u"last_edges"_q, QJsonArray::fromStringList(data.lastEdges));
	root.insert(u"account"_q, account);
	root.insert(u"masque"_q, masque);
	auto file = QSaveFile(FilePath());
	if (file.open(QIODevice::WriteOnly)) {
		file.write(QJsonDocument(root).toJson(QJsonDocument::Compact));
		file.commit();
	}
}

void Load() {
	auto &data = Data();
	auto file = QFile(FilePath());
	if (!file.open(QIODevice::ReadOnly)) {
		return;
	}
	const auto root = QJsonDocument::fromJson(file.readAll()).object();
	data.enabled = root.value(u"enabled"_q).toBool();
	const auto account = root.value(u"account"_q).toObject();
	data.account.privateKey = account.value(u"private_key"_q).toString();
	data.account.publicKey = account.value(u"public_key"_q).toString();
	data.account.peerPublicKey = account.value(u"peer_public_key"_q).toString();
	data.account.endpointHost = account.value(u"endpoint_host"_q).toString();
	data.account.endpointPort = account.value(u"endpoint_port"_q).toInt(2408);
	data.account.address = account.value(u"address"_q).toString();
	data.account.reserved = account.value(u"reserved"_q).toString();
	const auto masque = root.value(u"masque"_q).toObject();
	data.masque.privateKey = masque.value(u"private_key"_q).toString();
	data.masque.serverKeyPem = masque.value(u"server_key_pem"_q).toString();
	data.masque.address = masque.value(u"address"_q).toString();
	data.preferMasque = root.value(u"prefer_masque"_q).toBool();
	data.lastEdges.clear();
	for (const auto &edge : root.value(u"last_edges"_q).toArray()) {
		data.lastEdges.push_back(edge.toString());
	}
}

[[nodiscard]] QString ScanStatusLine() {
	const auto &data = Data();
	const auto api = Naive::LoadApi();
	if (!data.handle || !api || !api->warpScanStatus) {
		return QString();
	}
	char text[512] = {};
	api->warpScanStatus(data.handle, text, sizeof(text));
	return QString::fromLatin1(text);
}

// The WireGuard edge that carried traffic is kept (the last three), so that the next start on any network probes it first.
void RememberEdge() {
	auto &data = Data();
	const auto api = Naive::LoadApi();
	if (!data.handle || !api || !api->warpEndpoint) {
		return;
	}
	char text[64] = {};
	api->warpEndpoint(data.handle, text, sizeof(text));
	const auto edge = QString::fromLatin1(text);
	if (edge.isEmpty() || edge.startsWith(u"0."_q) || (!data.lastEdges.isEmpty() && data.lastEdges.front() == edge)) {
		return;
	}
	data.lastEdges.removeAll(edge);
	data.lastEdges.prepend(edge);
	while (data.lastEdges.size() > 3) {
		data.lastEdges.removeLast();
	}
	Save();
	WLOG(("WARP: edge remembered: %1").arg(data.lastEdges.join(u","_q)));
}

void StopEngine() {
	auto &data = Data();
	g_port = 0;
	data.port = 0;
	if (data.handle) {
		if (const auto api = Naive::LoadApi(); api && api->warpStop) {
			api->warpStop(data.handle);
		}
		data.handle = nullptr;
	}
	data.lastState = -1;
	data.enrollViaTunnelTried = false;
	if (data.timer) {
		data.timer->stop();
	}
}

void StartEngine();

// One way to Cloudflare's registration API (see kRelayIp).
struct ApiRoute {
	QString label;                      // for warp_log.txt and to remember the route that worked
	QString base;                       // the API path is appended to it
	std::optional<QNetworkProxy> proxy; // none: straight from this machine
	bool bareIp = false;                // the relay by address: the certificate names a relay zone, not the address
};

struct ApiAnswer {
	bool ok = false;
	QByteArray body;
	QString error;
};

[[nodiscard]] bool CertCoversRelayZone(const QSslCertificate &cert) {
	for (const auto &name : cert.subjectAlternativeNames().values(QSsl::DnsEntry)) {
		for (const auto &zone : RelayZones()) {
			if (name.compare(u"*."_q + zone, Qt::CaseInsensitive) == 0) {
				return true;
			}
		}
	}
	return false;
}

// Directly; through the user's own SOCKS5/HTTP proxy; through the WARP tunnel once it is up; through the relay by
// bare IP; through the relay on a few random mirror names. The route that answered last time goes first.
[[nodiscard]] std::vector<ApiRoute> ApiRoutes() {
	auto result = std::vector<ApiRoute>();
	const auto api = QString::fromLatin1(kApiBase);
	result.push_back({ u"direct"_q, api, std::nullopt });
	const auto &settings = Core::App().settings().proxy();
	if (settings.isEnabled()) {
		const auto selected = settings.selected();
		const auto socks = (selected.type == MTP::ProxyData::Type::Socks5);
		if ((socks || selected.type == MTP::ProxyData::Type::Http)
			&& !selected.host.isEmpty()
			&& selected.port) {
			result.push_back({ u"proxy"_q, api, QNetworkProxy(
				socks ? QNetworkProxy::Socks5Proxy : QNetworkProxy::HttpProxy,
				selected.host,
				quint16(selected.port),
				selected.user,
				selected.password) });
		}
	}
	if (const auto entry = EntryProxy()) {
		auto tunnel = *entry;
		tunnel.setCapabilities(QNetworkProxy::HostNameLookupCapability
			| QNetworkProxy::TunnelingCapability);
		result.push_back({ u"tunnel"_q, api, tunnel });
	}
	result.push_back({
		u"relay ip"_q,
		u"https://"_q + QString::fromLatin1(kRelayIp) + QString::fromLatin1(kRelayPath),
		std::nullopt,
		true,
	});
	auto names = RelayNames();
	for (const auto &host : Core::ZsgMirrors::Hosts()) {
		if (!names.contains(host) && host != u"git.zapret.moe"_q) {
			names.push_back(host);
		}
	}
	for (auto i = 0; i != kRelayNameTries && !names.isEmpty(); ++i) {
		const auto name = names.takeAt(QRandomGenerator::global()->bounded(int(names.size())));
		result.push_back({
			u"relay "_q + name,
			u"https://"_q + name + QString::fromLatin1(kRelayPath),
			std::nullopt,
		});
	}
	const auto &remembered = Data().apiRoute;
	const auto i = ranges::find(result, remembered, &ApiRoute::label);
	if (i != result.end() && i != result.begin()) {
		std::rotate(result.begin(), i, i + 1);
	} else if (i == result.end() && remembered.startsWith(u"relay "_q) && remembered != u"relay ip"_q) {
		// A mirror name that worked last time, though not drawn now.
		const auto name = remembered.mid(6);
		result.insert(result.begin(), {
			remembered,
			u"https://"_q + name + QString::fromLatin1(kRelayPath),
			std::nullopt,
		});
	}
	return result;
}

// One call of the registration API, over the routes in turn until one answers with a 2xx.
void ApiCall(
		QByteArray method,
		QString path,
		QByteArray userAgent,
		QByteArray clientVersion,
		QByteArray bearer,
		QByteArray body,
		Fn<void(ApiAnswer)> done,
		std::shared_ptr<std::vector<ApiRoute>> routes = nullptr,
		int index = 0) {
	if (!routes) {
		routes = std::make_shared<std::vector<ApiRoute>>(ApiRoutes());
	}
	if (index >= int(routes->size())) {
		done({ .error = u"no route reached the API"_q });
		return;
	}
	const auto route = (*routes)[index];
	const auto manager = new QNetworkAccessManager();
	manager->setProxy(route.proxy.value_or(QNetworkProxy(QNetworkProxy::NoProxy)));
	auto request = QNetworkRequest(QUrl(route.base + path));
	request.setHeader(QNetworkRequest::ContentTypeHeader, u"application/json"_q);
	request.setRawHeader("User-Agent", userAgent);
	request.setRawHeader("CF-Client-Version", clientVersion);
	if (!bearer.isEmpty()) {
		request.setRawHeader("Authorization", "Bearer " + bearer);
	}
	request.setTransferTimeout(15000);
	const auto reply = manager->sendCustomRequest(request, method, body);
	if (route.bareIp) {
		QObject::connect(reply, &QNetworkReply::sslErrors, [=](const QList<QSslError> &errors) {
			for (const auto &error : errors) {
				if (error.error() != QSslError::HostNameMismatch) {
					return;
				}
			}
			if (CertCoversRelayZone(reply->sslConfiguration().peerCertificate())) {
				reply->ignoreSslErrors(errors);
			}
		});
	}
	QObject::connect(reply, &QNetworkReply::finished, [=] {
		const auto ok = (reply->error() == QNetworkReply::NoError);
		const auto bytes = reply->readAll();
		const auto status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
		const auto error = reply->errorString();
		reply->deleteLater();
		manager->deleteLater();
		WLOG(("WARP: API %1 %2 via %3: %4 (HTTP %5, %6 bytes)."
			).arg(QString::fromLatin1(method), path, route.label, ok ? u"ok"_q : error
			).arg(status
			).arg(bytes.size()));
		if (ok) {
			Data().apiRoute = route.label;
			done({ .ok = true, .body = bytes });
		} else {
			ApiCall(method, path, userAgent, clientVersion, bearer, body, done, routes, index + 1);
		}
	});
}

// The MASQUE account: a throwaway device (like the WireGuard one) that is then enrolled with an ECDSA key
// (PATCH with the device token). Done once; the account is kept in tdata/zsg/warp.json.
void EnrollMasque() {
	auto &data = Data();
	if (data.enrolling || data.masque.valid()) {
		return;
	}
	const auto api = Naive::LoadApi();
	if (!api || !api->warpMasqueKeypair || !api->warpKeypair) {
		return;
	}
	char masquePriv[512] = {};
	char masquePub[512] = {};
	char wgPriv[64] = {};
	char wgPub[64] = {};
	if (!api->warpMasqueKeypair(masquePriv, masquePub, sizeof(masquePriv))
		|| !api->warpKeypair(wgPriv, wgPub, sizeof(wgPriv))) {
		WLOG(("WARP: could not generate the MASQUE key."));
		return;
	}
	data.enrolling = true;
	data.lastEnrollTry = QDateTime::currentMSecsSinceEpoch();
	// The routes (ApiRoutes): directly, the user's proxy, the tunnel once it is up (it reaches the API from inside
	// Cloudflare), then ZaStoGram's relay.
	auto body = QJsonObject();
	body.insert(u"key"_q, QString::fromLatin1(wgPub));
	body.insert(u"install_id"_q, QString());
	body.insert(u"fcm_token"_q, QString());
	body.insert(u"tos"_q, QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
	body.insert(u"model"_q, u"PC"_q);
	body.insert(u"serial_number"_q, QString::number(QRandomGenerator::global()->generate64(), 16));
	body.insert(u"os_version"_q, QString());
	body.insert(u"key_type"_q, u"curve25519"_q);
	body.insert(u"tunnel_type"_q, u"wireguard"_q);
	body.insert(u"locale"_q, u"en-US"_q);
	const auto privateKey = QString::fromLatin1(masquePriv);
	const auto publicKey = QString::fromLatin1(masquePub);
	ApiCall(
		"POST",
		QString::fromLatin1(kMasqueApiPath),
		"WARP for Android",
		"a-6.35-4471",
		QByteArray(),
		QJsonDocument(body).toJson(QJsonDocument::Compact),
		[=](ApiAnswer first) {
		auto &data = Data();
		const auto device = QJsonDocument::fromJson(first.body).object();
		const auto id = device.value(u"id"_q).toString();
		const auto token = device.value(u"token"_q).toString();
		if (!first.ok || id.isEmpty() || token.isEmpty()) {
			data.enrolling = false;
			WLOG(("WARP: MASQUE device registration failed (%1).").arg(first.ok ? u"incomplete answer"_q : first.error));
			return;
		}
		auto patch = QJsonObject();
		patch.insert(u"key"_q, publicKey);
		patch.insert(u"key_type"_q, u"secp256r1"_q);
		patch.insert(u"tunnel_type"_q, u"masque"_q);
		patch.insert(u"name"_q, u"PC"_q);
		ApiCall(
			"PATCH",
			QString::fromLatin1(kMasqueApiPath) + '/' + id,
			"WARP for Android",
			"a-6.35-4471",
			token.toUtf8(),
			QJsonDocument(patch).toJson(QJsonDocument::Compact),
			[=](ApiAnswer second) {
			auto &data = Data();
			data.enrolling = false;
			if (!second.ok) {
				WLOG(("WARP: MASQUE enrollment failed (%1).").arg(second.error));
				return;
			}
			const auto config = QJsonDocument::fromJson(second.body).object()
				.value(u"config"_q).toObject();
			const auto peers = config.value(u"peers"_q).toArray();
			const auto key = peers.isEmpty()
				? QString()
				: peers[0].toObject().value(u"public_key"_q).toString();
			const auto address = config.value(u"interface"_q).toObject()
				.value(u"addresses"_q).toObject().value(u"v4"_q).toString();
			if (key.isEmpty() || address.isEmpty()) {
				WLOG(("WARP: MASQUE enrollment answer is incomplete."));
				return;
			}
			data.masque.privateKey = privateKey;
			data.masque.serverKeyPem = key;
			data.masque.address = address;
			Save();
			WLOG(("WARP: MASQUE account enrolled."));
			// A tunnel that is still not up (WireGuard silent) restarts with the new fallback.
			if (data.enabled && data.handle && data.lastState != Naive::WarpUp) {
				StopEngine();
				StartEngine();
			} else if (data.enabled && !data.handle) {
				StartEngine();
			}
		});
	});
}

void Register() {
	auto &data = Data();
	if (data.registering) {
		return;
	}
	const auto api = Naive::LoadApi();
	if (!api || !api->warpKeypair) {
		WLOG(("WARP: the zsgnaive library has no WARP support."));
		return;
	}
	char priv[64] = {};
	char pub[64] = {};
	if (!api->warpKeypair(priv, pub, sizeof(priv))) {
		WLOG(("WARP: could not generate a key pair."));
		return;
	}
	data.registering = true;
	++data.registrations;
	auto body = QJsonObject();
	body.insert(u"key"_q, QString::fromLatin1(pub));
	body.insert(u"install_id"_q, QString());
	body.insert(u"fcm_token"_q, QString());
	body.insert(u"tos"_q, QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
	body.insert(u"model"_q, u"PC"_q);
	body.insert(u"type"_q, u"Android"_q);
	body.insert(u"locale"_q, u"en_US"_q);
	const auto privateKey = QString::fromLatin1(priv);
	const auto publicKey = QString::fromLatin1(pub);
	// The entry hop does not exist yet: directly, the user's proxy, then ZaStoGram's relay (ApiRoutes).
	ApiCall(
		"POST",
		QString::fromLatin1(kRegisterPath),
		"okhttp/3.12.1",
		"a-6.3-2158",
		QByteArray(),
		QJsonDocument(body).toJson(QJsonDocument::Compact),
		[=](ApiAnswer answer) {
		auto &data = Data();
		data.registering = false;
		const auto bytes = answer.body;
		WLOG(("WARP: registration %1 (%2 bytes).").arg(answer.ok ? u"answered"_q : answer.error).arg(bytes.size()));
		if (!answer.ok) {
			return;
		}
		const auto root = QJsonDocument::fromJson(bytes).object();
		WLOG(("WARP: registration warp_enabled=%1.").arg(root.value(u"warp_enabled"_q).toVariant().toString()));
		const auto config = root.value(u"config"_q).toObject();
		const auto peers = config.value(u"peers"_q).toArray();
		if (peers.isEmpty()) {
			WLOG(("WARP: registration answer has no peers."));
			return;
		}
		const auto peer = peers[0].toObject();
		const auto endpoint = peer.value(u"endpoint"_q).toObject();
		const auto v4 = endpoint.value(u"v4"_q).toString(); // 162.159.192.4:0
		auto host = v4.section(':', 0, 0);
		if (host.isEmpty()) {
			host = endpoint.value(u"host"_q).toString().section(':', 0, 0);
		}
		auto port = 2408;
		const auto ports = endpoint.value(u"ports"_q).toArray();
		if (!ports.isEmpty()) {
			port = ports[0].toInt(2408);
		}
		auto account = Account();
		account.privateKey = privateKey;
		account.publicKey = publicKey;
		account.peerPublicKey = peer.value(u"public_key"_q).toString();
		account.endpointHost = host;
		account.endpointPort = port;
		account.address = config.value(u"interface"_q).toObject()
			.value(u"addresses"_q).toObject().value(u"v4"_q).toString();
		account.reserved = config.value(u"client_id"_q).toString();
		if (!account.valid()) {
			WLOG(("WARP: registration answer is incomplete."));
			return;
		}
		data.account = account;
		Save();
		WLOG(("WARP: account registered (endpoint %1:%2).").arg(host).arg(port));
		EnrollMasque();
		if (data.enabled) {
			StartEngine();
		}
	});
}

void Poll() {
	auto &data = Data();
	const auto api = Naive::LoadApi();
	if (!data.handle || !api || !api->warpState) {
		return;
	}
	const auto state = api->warpState(data.handle);
	++data.polls;
	if (api->warpStats && (data.polls % 10) == 0) {
		const auto &proxy = Core::App().settings().proxy();
		const auto mode = proxy.isEnabled()
			? QString::number(int(proxy.selected().type))
			: u"off"_q;
		char stats[768] = {};
		api->warpStats(data.handle, stats, sizeof(stats));
		FileLine(u"WARP: stats (state %1, SOCKS port %2, proxy type %3): %4"_q.arg(state).arg(data.port).arg(mode).arg(QString::fromLatin1(stats)));
	}
	// While the tunnel is not up, put its counters in the log every ~10 s
	// (handshakes sent, what came back), so a failed start can be told apart.
	if (state != Naive::WarpUp && api->warpStats && (data.polls % 20) == 0) {
		char stats[768] = {};
		api->warpStats(data.handle, stats, sizeof(stats));
		WLOG(("WARP: state %1, %2").arg(state).arg(QString::fromLatin1(stats)));
	}
	if (state != Naive::WarpUp && (data.polls % 10) == 0) {
		const auto scan = ScanStatusLine();
		if (!scan.isEmpty() && !scan.startsWith(u"state=idle"_q)) {
			WLOG(("WARP: scan %1").arg(scan));
		}
	}
	const auto scanning = (state != Naive::WarpUp)
		&& ScanStatusLine().contains(u"state=running"_q);
	if (scanning) {
		// The scanner is still looking for an edge that answers: a new account would not help, keep counting from now.
		data.startedAt = QDateTime::currentMSecsSinceEpoch();
	}
	if (state == Naive::WarpUp) {
		data.registrations = 0;
		// A tunnel that was up and then dropped is not an account without an answer: count the 60 s from now.
		data.startedAt = QDateTime::currentMSecsSinceEpoch();
		if (!data.masque.valid() && !data.enrolling && g_port.load() != 0) {
			// The tunnel is up: the API is reachable through it. Once at once, then every 5 minutes.
			const auto now = QDateTime::currentMSecsSinceEpoch();
			if (!data.enrollViaTunnelTried || now - data.lastEnrollTry > 300000) {
				data.enrollViaTunnelTried = true;
				EnrollMasque();
			}
		}
		if (api->warpTransport) {
			// Remember which transport works on this network: MASQUE first next time when WireGuard never did.
			const auto masque = (api->warpTransport(data.handle) == 2);
			if (masque != data.preferMasque) {
				data.preferMasque = masque;
				Save();
			}
			if (!masque) {
				RememberEdge();
			}
		}
	} else if (state != Naive::WarpUp
		&& data.startedAt
		&& (QDateTime::currentMSecsSinceEpoch() - data.startedAt) > 60000
		&& data.registrations < 4) {
		// A fresh account sometimes never gets an answer from the WARP edge
		// (seen: ~1 in 5); a new one usually does. Accounts are throwaway.
		WLOG(("WARP: no answer from any edge in 60 s, registering new accounts."));
		StopEngine();
		data.account = Account();
		data.masque = MasqueAccount();
		Register();
		return;
	}
	if (state == data.lastState) {
		return;
	}
	if (api->warpStats) {
		char stats[768] = {};
		api->warpStats(data.handle, stats, sizeof(stats));
		WLOG(("WARP: state change to %1, %2").arg(state).arg(QString::fromLatin1(stats)));
	}
	data.lastState = state;
	WLOG(("WARP: tunnel state %1.").arg(state));
	// Connections made before the tunnel was up went out directly: restart
	// them so that they use the entry hop (or leave it when it died).
	g_port = (state == Naive::WarpUp) ? int(data.port) : 0;
	Core::App().restartProxyConnections();
}

void StartEngine() {
	auto &data = Data();
	if (data.handle || !data.enabled) {
		return;
	}
	const auto api = Naive::LoadApi();
	if (!api || !api->warpStart) {
		WLOG(("WARP: the zsgnaive library has no WARP support."));
		return;
	}
	if (!data.masque.valid()) {
		EnrollMasque();
	}
	if (!data.account.valid() && !data.masque.valid()) {
		Register();
		return;
	}
	const auto privateKey = data.account.privateKey.toUtf8();
	const auto peerKey = data.account.peerPublicKey.toUtf8();
	const auto reserved = data.account.reserved.toUtf8();
	const auto address = data.account.address.toUtf8();
	const auto host = data.account.endpointHost.toUtf8();
	auto config = Naive::WarpConfigC();
	config.private_key = privateKey.constData();
	config.peer_public_key = peerKey.constData();
	config.reserved = reserved.isEmpty() ? nullptr : reserved.constData();
	config.address = address.constData();
	config.endpoint_host = host.constData();
	config.endpoint_port = uint16_t(data.account.endpointPort);
	config.junk_count = 3;
	// The endpoint scanner: after 3 s without an answer, with the edges that worked before probed first.
	const auto scanFirst = data.lastEdges.join(u","_q).toUtf8();
	config.scan = 1;
	config.scan_delay_ms = 3000;
	config.scan_first = scanFirst.isEmpty() ? nullptr : scanFirst.constData();
	config.scan_exclude = nullptr;
	auto port = uint16_t(0);
	char error[256] = {};
	const auto masqueKey = data.masque.privateKey.toUtf8();
	const auto masquePem = data.masque.serverKeyPem.toUtf8();
	const auto masqueAddress = data.masque.address.toUtf8();
	auto masque = Naive::WarpMasqueConfigC();
	masque.private_key = masqueKey.constData();
	masque.server_key_pem = masquePem.constData();
	masque.address = masqueAddress.constData();
	masque.edges = nullptr;
	masque.first = data.preferMasque ? 1 : 0;
	if (api->warpStart2 && data.masque.valid()) {
		data.handle = api->warpStart2(
			data.account.valid() ? &config : nullptr,
			&masque,
			&port,
			error,
			sizeof(error));
	} else if (data.account.valid()) {
		data.handle = api->warpStart(&config, &port, error, sizeof(error));
	}
	if (!data.handle) {
		WLOG(("WARP: start failed: %1").arg(QString::fromLatin1(error)));
		return;
	}
	WLOG(("WARP: tunnel starting, local SOCKS5 port %1.").arg(port));
	if (!data.timer) {
		data.timer = std::make_unique<QTimer>();
		data.timer->setInterval(500);
		QObject::connect(data.timer.get(), &QTimer::timeout, [] { Poll(); });
	}
	data.port = port;
	data.startedAt = QDateTime::currentMSecsSinceEpoch();
	data.timer->start();
}

} // namespace

void Init() {
	Load();
	if (Data().enabled) {
		StartEngine();
	}
}

bool Enabled() {
	return Data().enabled;
}

void SetEnabled(bool enabled) {
	auto &data = Data();
	if (data.enabled == enabled) {
		return;
	}
	data.enabled = enabled;
	Save();
	if (enabled) {
		StartEngine();
	} else {
		StopEngine();
		Core::App().restartProxyConnections();
	}
}

QString StatusText() {
	const auto &data = Data();
	if (!data.enabled) {
		return u"Off."_q;
	}
	const auto api = Naive::LoadApi();
	if (!data.handle || !api || !api->warpState) {
		return (data.registering || data.enrolling)
			? u"Registering a WARP account…"_q
			: u"Starting…"_q;
	}
	switch (api->warpState(data.handle)) {
	case Naive::WarpUp:
		return (api->warpTransport && api->warpTransport(data.handle) == 2)
			? u"Up through MASQUE (TCP 443)."_q
			: u"Up through WireGuard."_q;
	case Naive::WarpFailed:
		return u"No answer from Cloudflare on this network: connections go direct."_q;
	default:
		return data.masque.valid()
			? u"Connecting (WireGuard, then MASQUE over TCP 443)…"_q
			: u"Connecting…"_q;
	}
}

bool ScanNow() {
	const auto &data = Data();
	const auto api = Naive::LoadApi();
	if (!data.enabled || !data.handle || !api || !api->warpScanNow) {
		return false;
	}
	const auto started = api->warpScanNow(data.handle) != 0;
	WLOG(("WARP: scan requested: %1").arg(started ? u"yes"_q : u"no"_q));
	return started;
}

QString ScanText() {
	if (!Data().enabled) {
		return u"Turn WARP on to scan."_q;
	}
	const auto line = ScanStatusLine();
	auto number = [&](const QString &key) {
		const auto at = line.indexOf(key + u"="_q);
		return (at < 0) ? 0 : line.mid(at + key.size() + 1).toInt();
	};
	if (line.isEmpty() || line.startsWith(u"state=idle"_q)) {
		return u"Scanner idle: it starts by itself when WireGuard gets no answer."_q;
	}
	const auto tried = number(u"tried"_q);
	const auto at = line.indexOf(u"tried="_q);
	const auto slash = (at < 0) ? -1 : line.indexOf(u'/', at);
	const auto total = (slash < 0) ? 0 : line.mid(slash + 1).toInt();
	const auto verified = number(u"verified"_q);
	if (line.contains(u"state=running"_q)) {
		return u"Scanning… %1 of %2 checked, %3 working."_q.arg(tried).arg(total).arg(verified);
	}
	return verified
		? u"Scan done: %1 working endpoint(s) found."_q.arg(verified)
		: u"Scan done: no working endpoint found."_q;
}

std::optional<QNetworkProxy> EntryProxy() {
	const auto port = g_port.load();
	if (!port) {
		return std::nullopt;
	}
	return QNetworkProxy(
		QNetworkProxy::Socks5Proxy,
		u"127.0.0.1"_q,
		quint16(port));
}

} // namespace Zsg::Warp
