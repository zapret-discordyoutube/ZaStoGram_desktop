/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "core/zsg_proxy_check.h"

#include "base/invoke_queued.h"
#include "base/timer.h"
#include "core/application.h"
#include "core/core_settings.h"
#include "mtproto/mtp_instance.h"
#include "mtproto/proxy/check.h"

namespace MTP {
namespace {

using State = ProxyCheckResult::State;

class ProxyChecker final : public QObject {
public:
	void start(
		not_null<Instance*> mtproto,
		const ProxyData &proxy,
		bool tryIPv6,
		Fn<void(ProxyCheckResult)> done,
		crl::time timeout);

private:
	void finish(ProxyCheckResult result);

	ProxyCheckConnection _v4;
	ProxyCheckConnection _v6;
	ProxyCheckStatus _progress = ProxyCheckStatus::Idle;
	Fn<void(ProxyCheckResult)> _done;
	base::Timer _timer;
	bool _finished = false;

};

// Queued: a checker reports from inside of itself, and the owner may destroy
// all of this in the callback.
void ProxyChecker::finish(ProxyCheckResult result) {
	if (_finished) {
		return;
	}
	_finished = true;
	_timer.cancel();
	InvokeQueued(this, [=] {
		ResetProxyCheckers(_v4, _v6);
		if (const auto done = base::take(_done)) {
			done(result);
		}
	});
}

void ProxyChecker::start(
		not_null<Instance*> mtproto,
		const ProxyData &proxy,
		bool tryIPv6,
		Fn<void(ProxyCheckResult)> done,
		crl::time timeout) {
	_done = std::move(done);
	if (!proxy || proxy.type == ProxyData::Type::Web) {
		finish({});
		return;
	}
	if (timeout > 0) {
		_timer.setCallback([=] { finish({ State::Unavailable }); });
		_timer.callOnce(timeout);
	}
	StartProxyCheck(
		&mtproto->runtimeEnvironment(),
		proxy,
		tryIPv6,
		Core::App().settings().proxyStealthOptions(),
		_v4,
		_v6,
		[=](details::AbstractConnection *raw, int ping) {
			finish({ State::Available, ping });
		},
		[=](details::AbstractConnection *raw) {
			DropProxyChecker(_v4, _v6, raw);
			if (!HasProxyCheckers(_v4, _v6)) {
				finish({ State::Unavailable });
			}
		},
		[=](ProxyCheckStatus status) { _progress = status; });
	if (!HasProxyCheckers(_v4, _v6)
		&& _progress != ProxyCheckStatus::WaitingForConnectionSlot
		&& _progress != ProxyCheckStatus::ConnectedByActiveSession) {
		finish({ State::Unavailable });
	}
}

} // namespace

rpl::lifetime StartProxyCheck(
		not_null<Instance*> mtproto,
		const ProxyData &proxy,
		bool tryIPv6,
		Fn<void(ProxyCheckResult)> done,
		crl::time timeout) {
	auto lifetime = rpl::lifetime();
	lifetime.make_state<ProxyChecker>()->start(
		mtproto,
		proxy,
		tryIPv6,
		std::move(done),
		timeout);
	return lifetime;
}

} // namespace MTP
