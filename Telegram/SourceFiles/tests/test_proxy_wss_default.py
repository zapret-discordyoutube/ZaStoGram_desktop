from pathlib import Path
from session_private_sources import read_session_private_sources


SOURCE_DIR = Path(__file__).resolve().parents[1]
PROXY_DATA_H = SOURCE_DIR / "mtproto" / "proxy" / "data.h"
RUNTIME_PROXY_DATA_H = Path(__file__).resolve().parents[1] / "mtproto/mtproto_proxy_data.h"
PROXY_DATA_CPP = Path(__file__).resolve().parents[1] / "mtproto/mtproto_proxy_data.cpp"
WSS_SOCKET_H = SOURCE_DIR / "mtproto" / "proxy" / "wss" / "socket.h"
WSS_SOCKET_CPP = SOURCE_DIR / "mtproto" / "proxy" / "wss" / "socket.cpp"
CORE_SETTINGS_CPP = SOURCE_DIR / "core" / "core_settings.cpp"
CONNECTION_BOX_CPP = SOURCE_DIR / "boxes" / "connection_box.cpp"
CORE_SETTINGS_PROXY_CPP = SOURCE_DIR / "core" / "core_settings_proxy.cpp"
APPLICATION_CPP = SOURCE_DIR / "core" / "application.cpp"
PROXY_CHECK_H = SOURCE_DIR / "mtproto" / "proxy" / "check.h"
PROXY_CHECK_CPP = SOURCE_DIR / "mtproto" / "proxy" / "check.cpp"
TRANSPORT_POLICY_H = SOURCE_DIR / "mtproto" / "proxy" / "transport_policy.h"
TRANSPORT_POLICY_CPP = SOURCE_DIR / "mtproto" / "proxy" / "transport_policy.cpp"
SESSION_CPP = Path(__file__).resolve().parents[1] / "mtproto/session.cpp"
SESSION_PRIVATE_CPP = SOURCE_DIR / "mtproto" / "session" / "private" / "session_private.cpp"
CONNECTION_TCP_CPP = Path(__file__).resolve().parents[1] / "mtproto/connection_tcp.cpp"
CMAKE_LISTS = SOURCE_DIR.parent / "CMakeLists.txt"
SOCKET_FACTORY_CPP = SOURCE_DIR / "mtproto" / "proxy" / "socket_factory.cpp"
CONNECTION_CPP = SOURCE_DIR / "mtproto" / "session" / "private" / "connection.cpp"


def test_wss_transport_is_the_stealth_default():
    header = RUNTIME_PROXY_DATA_H.read_text(encoding="utf-8")

    assert "ProxyTransport transport = ProxyTransport::Wss;" in header


def test_wss_transport_lives_in_proxy_module():
    header = WSS_SOCKET_H.read_text(encoding="utf-8")
    source = WSS_SOCKET_CPP.read_text(encoding="utf-8")

    assert "struct WssRoute" in header
    assert "class WssSocket final" in header
    assert '#include "mtproto/proxy/wss/socket.h"' in source


def test_wss_keeps_tls_peer_verification_enabled():
    header = WSS_SOCKET_H.read_text(encoding="utf-8")
    source = WSS_SOCKET_CPP.read_text(encoding="utf-8")

    # TLS is the zsgnaive library's (Chrome 158 handshake): it verifies the
    # certificate chain and the name of the SNI host unless a config asks
    # for insecure_skip_verify, which this transport never does.
    assert "VerifyNone" not in source
    assert "insecure_skip_verify" not in source
    # One place builds the library config (WssClientConfig); the "Check connection" probe uses it too.
    assert "_config.host = _domain.constData();" in source
    assert "std::make_unique<WssClientConfig>(_route)" in source
    assert "config.extra_roots_der = trust.certs.data();" in source
    assert "connectToRelayHost(" in source
    assert "void connectToRelayHost();" in header
    assert "QSslSocket" not in header


def test_persisted_transport_falls_back_to_wss():
    source = CORE_SETTINGS_CPP.read_text(encoding="utf-8")

    assert 'read(\n\t\t"mtproxy/transport",' in source
    assert "int(MTP::ProxyTransport::Wss)))" in source


def test_route_via_wss_toggle_uses_transport_setting():
    source = CONNECTION_BOX_CPP.read_text(encoding="utf-8")

    assert 'u"Route via WSS (web, DC2/DC4 only)"_q' in source
    assert "(saved.transport == MTP::ProxyTransport::Wss)" in source
    assert "? MTP::ProxyTransport::Wss" in source
    assert ": MTP::ProxyTransport::Tcp" in source


def test_local_telegram_proxy_is_not_added_by_default():
    source = CORE_SETTINGS_PROXY_CPP.read_text(encoding="utf-8")
    constructor = source.split("SettingsProxy::SettingsProxy()", 1)[1].split(
        "void SettingsProxy::removeLegacyDefaultProxy()", 1)[0]
    remove_body = function_body(
        source,
        "void SettingsProxy::removeLegacyDefaultProxy()")

    # A fresh install starts with no proxy at all, so the built-in WSS
    # transport is what connects. The entry older builds generated is
    # removed once, and a proxy the user adds later by hand is kept.
    assert "ensureDefaultProxy" not in source
    assert "ProxyDefault" not in constructor
    assert "_list" not in constructor
    assert "_selected" not in constructor
    assert "kLegacyDefaultProxyPort = 1353" in source
    assert "if (!_defaultProxyAdded) {" in remove_body
    assert "_defaultProxyAdded = false;" in remove_body
    assert "removeFromList(def)" in remove_body
    assert "_list.insert(" not in remove_body
    assert "_selected = MTP::ProxyData();" in remove_body
    assert "_settings = MTP::ProxyData::Settings::System;" in remove_body


def test_wss_transport_policy_is_the_single_effective_entrypoint():
    header = TRANSPORT_POLICY_H.read_text(encoding="utf-8")
    source = TRANSPORT_POLICY_CPP.read_text(encoding="utf-8")
    cmake = CMAKE_LISTS.read_text(encoding="utf-8")

    assert '#include "mtproto/proxy/data.h"' in header
    assert "[[nodiscard]] bool ProxyWssAllowed(" in header
    assert "void NoteProxyWssRemoteClosed(" in header
    assert "[[nodiscard]] ProxyTransport EffectiveProxyTransport(" in header
    assert "[[nodiscard]] ProxyStealthOptions EffectiveProxyStealthOptions(" in header
    assert "proxy.type == ProxyData::Type::None" in source
    assert "proxy.type != ProxyData::Type::Socks5" in source
    assert "proxy.type == ProxyData::Type::Mtproto" in source
    assert "proxy.type != ProxyData::Type::Mtproto" not in source
    assert "settings != ProxyData::Settings::Enabled" in source
    assert "result.transport = EffectiveProxyTransport(" in source
    assert "CompatStrictProxyStealthOptions(" in source
    assert "mtproto/proxy/transport_policy.cpp" in cmake
    assert "mtproto/proxy/transport_policy.h" in cmake


def test_wss_policy_allows_only_direct_or_nonlocal_socks_until_forbidden():
    source = TRANSPORT_POLICY_CPP.read_text(encoding="utf-8")
    allowed_body = function_body(source, "bool ProxyWssAllowed(")

    assert "settings != ProxyData::Settings::Enabled" in allowed_body
    assert "proxy.type == ProxyData::Type::None" in allowed_body
    assert "proxy.type != ProxyData::Type::Socks5" in allowed_body
    assert "IsLocalProxyEndpoint(proxy)" in allowed_body
    assert "runtime->proxyServices().capabilities().wssAllowed(proxy)" in (
        allowed_body)
    assert "ProxyWssForbidden(proxy)" not in allowed_body
    assert "ProxyData::Type::Http" not in allowed_body


def test_compat_strict_disables_stealth_for_mtproxy_and_local_tunnels():
    header = RUNTIME_PROXY_DATA_H.read_text(encoding="utf-8")
    proxy_header = PROXY_DATA_H.read_text(encoding="utf-8")
    data = PROXY_DATA_CPP.read_text(encoding="utf-8")
    source = TRANSPORT_POLICY_CPP.read_text(encoding="utf-8")
    strict_body = function_body(
        data,
        "ProxyStealthOptions CompatStrictProxyStealthOptions(")
    level_body = function_body(
        data,
        "ProxyStealthOptions ApplyProxyStealthLevel(")
    effective_body = function_body(
        source,
        "ProxyStealthOptions EffectiveProxyStealthOptions(")

    assert "enum class ProxyStealthLevel" in header
    assert "CompatStrict" in header
    assert "CompatModern" in header
    assert "DpiAdaptiveHandshake" in header
    assert "DpiAdaptiveData" in header
    assert "Experimental" in header
    assert "ProxyStealthLevel level" in header
    assert "bool syntheticPsk = false;" in header
    assert "ApplyProxyStealthLevel(" in proxy_header
    assert "CompatStrictProxyStealthOptions(" in proxy_header
    assert "result.transport = ProxyTransport::Tcp;" in strict_body
    assert (
        "result.clientHelloFragmentation = "
        "ProxyClientHelloFragmentation::Off;" in strict_body)
    assert "result.recordSizing = ProxyRecordSizing::Off;" in strict_body
    assert "result.timing = ProxyTiming::Off;" in strict_body
    assert "result.startupCover = ProxyStartupCover::Off;" in strict_body
    assert "result.syntheticPsk = false;" in strict_body
    assert "result.connectionPattern = ProxyConnectionPattern::Off;" in strict_body
    assert "result.tlsProfile = ProxyTlsProfile::Auto;" in strict_body
    assert "case ProxyStealthLevel::CompatStrict:" in level_body
    assert "case ProxyStealthLevel::CompatModern:" in level_body
    assert "case ProxyStealthLevel::DpiAdaptiveHandshake:" in level_body
    assert "case ProxyStealthLevel::DpiAdaptiveData:" in level_body
    assert "case ProxyStealthLevel::Experimental:" in level_body
    assert "result.clientHelloFragmentation = ProxyClientHelloFragmentation::Off;" in level_body
    assert "result.syntheticPsk = false;" in level_body
    assert "result.recordSizing = ProxyRecordSizing::Conservative;" in level_body
    assert "result.timing = ProxyTiming::Gentle;" in level_body
    assert "result.startupCover = ProxyStartupCover::Soft;" in level_body
    assert "proxy.type == ProxyData::Type::Mtproto" in effective_body
    assert "result.transport = ProxyTransport::Tcp;" in effective_body
    mtproxy_branch = effective_body.split(
        "proxy.type == ProxyData::Type::Mtproto) {", 1)[1].split(
        "if (settings == ProxyData::Settings::Enabled", 1)[0]
    assert "result.level == ProxyStealthLevel::Experimental" not in mtproxy_branch
    assert "ApplyProxyStealthLevel(" not in mtproxy_branch
    assert "capability.syntheticPskAllowed" not in mtproxy_branch
    assert "capability.fragmentationAllowed" not in mtproxy_branch
    assert "IsLocalProxyEndpoint(proxy)" in effective_body
    assert "!ProxyWssAllowed(runtime, proxy, settings)" in effective_body
    assert "return CompatStrictProxyStealthOptions(std::move(result));" in effective_body


def test_persisted_transport_is_raw_and_not_mtproxy_clamped():
    source = CORE_SETTINGS_CPP.read_text(encoding="utf-8")

    assert "mtprotoProxyEnabled" not in source
    assert "result.transport = MTP::ProxyTransport::Tcp;" not in source
    assert "copy.transport = MTP::ProxyTransport::Tcp;" not in source
    assert '"mtproxy/stealthLevel"' in source
    assert '"mtproxy/syntheticPsk"' in source
    assert 'write("mtproxy/transport", int(value.transport));' in source
    assert 'write("mtproxy/stealthLevel", int(value.level));' in source
    assert 'write("mtproxy/syntheticPsk", value.syntheticPsk ? 1 : 0);' in source


def test_enabling_mtproxy_does_not_rewrite_saved_transport():
    source = APPLICATION_CPP.read_text(encoding="utf-8")

    assert "DisableWssForMtprotoProxy" not in source
    assert "setProxyStealthOptions(stealth)" not in source


def test_route_via_wss_checkbox_refreshes_after_proxy_change():
    source = CONNECTION_BOX_CPP.read_text(encoding="utf-8")

    assert "QPointer<Ui::Checkbox> _routeViaWss;" in source
    assert "void refreshRouteViaWss();" in source
    assert "void ProxiesBox::refreshRouteViaWss()" in source
    assert "_routeViaWss->setChecked(" in source
    assert "Ui::Checkbox::NotifyAboutChange::DontNotify" in source
    assert "refreshRouteViaWss();" in source


def test_wss_dc_coverage_policy_is_centralized_and_soft():
    header = TRANSPORT_POLICY_H.read_text(encoding="utf-8")
    source = TRANSPORT_POLICY_CPP.read_text(encoding="utf-8")

    assert "enum class WssDcCoverage" in header
    assert "Unavailable" in header
    assert "Official" in header
    assert "Custom" in header
    assert "[[nodiscard]] WssDcCoverage WssDcCoverageForDc(" in header
    assert "[[nodiscard]] bool WssNeedsProxyRecommendation(" in header
    assert '#include "mtproto/proxy/wss/socket.h"' in source
    assert "WssCustomRoute(stealth)" in source
    assert "WssOfficialRoute(protocolDcId)" in source
    route_source = WSS_SOCKET_CPP.read_text(encoding="utf-8")
    route_body = function_body(
        route_source, "std::optional<WssRoute> OfficialRoute(")
    assert "route.domain = (raw < 0)" in route_body
    assert "protocolForFiles" not in route_body
    assert "proxy.type == ProxyData::Type::None" in source
    assert "stealth.transport == ProxyTransport::Wss" in source
    assert "WssDcCoverage::Unavailable" in source


def test_wss_direct_fallback_requests_proxy_without_blocking():
    session = read_session_private_sources()

    assert '#include "mtproto/proxy/transport_policy.h"' in session
    assert "WssNeedsProxyRecommendation(" in session
    assert "MTP::ConnectionNotice::WssDirectFallback" in session
    assert "setConnectionNotice(MTP::ConnectionNotice::None)" in session
    assert "_sessionState.options->stealth.transport != ProxyTransport::Wss" in session
    assert "kWaitForProxyTimeout" in session


def test_wss_remembers_working_relay_host_across_sockets():
    header = WSS_SOCKET_H.read_text(encoding="utf-8")
    source = WSS_SOCKET_CPP.read_text(encoding="utf-8")
    connect_body = function_body(
        source,
        "void WssSocket::connectToHost(")
    timed_out_body = function_body(source, "void WssSocket::timedOut()")
    error_body = function_body(source, "void WssSocket::handleError(")
    upgrade_body = function_body(source, "void WssSocket::finishUpgrade()")

    # A blocked primary relay IP must not be re-tried first by every new
    # socket: the working host is remembered process-wide with a TTL, the
    # in-socket retry flips between hosts in both directions, and the
    # session-level connect watchdog (which kills the socket before
    # errorOccurred fires) records the stalled host too.
    assert "bool _hostFlipped = false;" in header
    assert "kRelayFallbackPreferenceTtl" in source
    assert "Q_UNUSED(port);" in connect_body
    # The official relay ignores the DC address; only the Worker tunnel
    # needs it, to know which datacenter to open over TCP.
    assert '_route.path = u"/apiws?dst="_q + address;' in connect_body
    assert "if (_route.tunnel) {" in connect_body
    assert "_usedFallback = PreferRelayFallback(_route);" in connect_body
    assert "NoteRelayAttemptFailed(_route, _usedFallback);" in timed_out_body
    assert "NoteRelayAttemptFailed(_route, _usedFallback);" in error_body
    assert "_usedFallback = !_usedFallback;" in error_body
    assert "NoteRelayUpgraded(_route, _usedFallback);" in upgrade_body


def test_wss_dc2_dc4_have_two_ingress_addresses():
    source = WSS_SOCKET_CPP.read_text(encoding="utf-8")
    header = WSS_SOCKET_H.read_text(encoding="utf-8")
    ingress_body = function_body(
        source,
        "[[nodiscard]] const QStringList &OfficialRelayIngresses(int dcId)")
    official_body = function_body(
        source,
        "[[nodiscard]] std::optional<WssRoute> OfficialRoute(int16 protocolDcId)")
    error_body = function_body(source, "void WssSocket::handleError(")
    timed_out_body = function_body(source, "void WssSocket::timedOut()")
    upgrade_body = function_body(source, "void WssSocket::finishUpgrade()")

    # DNS names 149.154.167.99 for kws2/kws4, every client hardcoded .220;
    # both carry DC2/DC4 (16.10.2026), so a provider blocking one by IP must
    # not leave the DC to the resolver.
    assert 'u"149.154.167.220"_q' in ingress_body
    assert 'u"149.154.167.99"_q' in ingress_body
    assert "int relayDcId = 0;" in header
    assert "bool _addressMoved = false;" in header
    assert "SelectRelayAddress(metered, positive)" in official_body
    assert "route.relayDcId = positive;" in official_body
    # The other ingress comes before the IP <-> DNS flip inside one socket,
    # and the watchdog path moves new sockets to it as well.
    assert error_body.index("MoveToNextRelayAddress(_route, _usedFallback)") \
        < error_body.index("_usedFallback = !_usedFallback;")
    assert "MoveToNextRelayAddress(_route, _usedFallback).isEmpty()" in timed_out_body
    # Only an answer through a hardcoded address makes it the preferred one.
    assert "NoteRelayAddressWorked(_route);" in upgrade_body


def test_wss_remote_closed_forbids_wss_for_that_proxy():
    source = CONNECTION_TCP_CPP.read_text(encoding="utf-8")
    error_body = function_body(source, "void TcpConnection::socketError(")

    assert '#include "mtproto/proxy/transport_policy.h"' in source
    # The local must not shadow AbstractConnection::error(qint32) which is
    # called at the end of socketError().
    assert "const auto proxyError = SocketProxyConnectionError(errorCode);" in error_body
    assert "const auto error = " not in error_body
    assert "const auto transport = _socket->transportName();" in error_body
    assert "transport == u\"WSS\"_q" in error_body
    assert "proxyError == ProxyConnectionError::RemoteClosed" in error_body
    assert "NoteProxyWssRemoteClosed(_runtime, _proxy);" in error_body
    assert "error(errorCode);" in error_body
    assert ".transport = (transport == u\"WSS\"_q) ? transport : tag()," in error_body


def function_body(text: str, signature: str) -> str:
    start = text.index(signature)
    brace = text.index(" {\n", start) + 1
    depth = 0
    for index in range(brace, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[brace + 1:index]
    raise AssertionError(f"body not found for {signature}")




def test_wss_dc203_goes_through_fronts_and_tunnel_before_guarded_direct():
    source = WSS_SOCKET_CPP.read_text(encoding="utf-8")
    body = function_body(
        source,
        "std::optional<WssRoute> WssOfficialRoute(int16 protocolDcId)")
    no_relay = body[:body.index("if (RouteSuppressed(*route)")]
    # DC203 has no kws relay, but the fronts carry kws203.<front>: with the
    # workers out of quota the DC goes to guarded direct TCP, then the fronts.
    assert "constexpr auto kNoRelayDcId = 203;" in source
    assert no_relay.index("CdnRoute(kNoRelayDcId)") < no_relay.index("TunnelRoute()") \
        < no_relay.index("DirectRoute(kNoRelayDcId)") < no_relay.index("return CdnRoute(kNoRelayDcId, true);")


def test_wss_direct_tcp_is_a_guarded_step_before_the_front_floor():
    source = WSS_SOCKET_CPP.read_text(encoding="utf-8")
    header = WSS_SOCKET_H.read_text(encoding="utf-8")
    factory = SOCKET_FACTORY_CPP.read_text(encoding="utf-8")
    connection = CONNECTION_CPP.read_text(encoding="utf-8")
    body = function_body(
        source,
        "std::optional<WssRoute> WssOfficialRoute(int16 protocolDcId)")
    closed = body[body.index("if (RouteSuppressed(*route)"):]
    # A DC with a closed relay: fronts, tunnel, direct TCP unless paused, and
    # only then the fronts whatever their suppression.
    assert closed.index("CdnRoute(dcId)") < closed.index("TunnelRoute()") \
        < closed.index("DirectRoute(dcId)") < closed.index("return CdnRoute(dcId, true);")
    direct = function_body(source, "[[nodiscard]] std::optional<WssRoute> DirectRoute(int dcId)")
    assert "route.direct = true;" in direct
    assert "if (RouteSuppressed(route)) {" in direct
    assert 'u"direct-dc%1"_q' in source
    # One failure pauses it; 32 KB prove it.
    note = function_body(source, "void NoteDirectStepClosed(")
    assert "if (received >= kDirectProofBytes) {" in note
    assert "SuppressLocked(route, health, now, QString::fromLatin1(failure));" in note
    assert "consecutiveFailures" not in note
    # The factory builds a plain TCP socket under the watcher, never a WSS one.
    assert factory.index("if (route && route->direct) {") \
        < factory.index("std::make_unique<WssDirectStepSocket>(") \
        < factory.index("std::make_unique<WssSocket>(")
    assert "class WssDirectStepSocket final : public AbstractSocket" in header
    timed_out = function_body(source, "void WssDirectStepSocket::timedOut()")
    assert '"tcp_timeout"' in timed_out and '"no_answer"' in timed_out and '"stalled"' in timed_out
    judge = function_body(source, "void WssDirectStepSocket::judge(const char *failure)")
    # IPv6 siblings fail wherever IPv6 is absent: only IPv4 failures count.
    assert "(!failure || _ipv6)" in judge
    # The 1 s first connect wait would pause a slow but working direct path.
    assert "accumulate_max(wait, kDirectStepMinConnectedTimeout);" in connection



def test_wss_fronts_are_dialled_by_pinned_address_with_the_name_as_fallback():
    source = WSS_SOCKET_CPP.read_text(encoding="utf-8")
    cdn = function_body(source, "[[nodiscard]] std::optional<WssRoute> CdnRoute(")
    # By name the resolver handed out edges the provider drops (desktop log
    # 16.10.2026: 102 front TCP connects in 48 000 attempts).
    # The catalog hands out the baked pinned address; a front without one
    # (new in the refreshed list) is dialled by name, a baked one never.
    assert "front.address[address]" in cdn
    assert "front.address[address].isEmpty()" in cdn
    assert "kCdnFrontAddresses[i][0]" in source and "kCdnFrontAddresses[i][1]" in source
    assert "route.relayHostFallback = route.domain;" in cdn
    assert "route.relayHost = route.domain;" not in cdn
    assert '{ "104.21.80.254", "172.67.155.165" }, // virkgj.com' in source
    assert "every front needs its two addresses" in source
    advance = function_body(source, "void AdvanceCdn(const WssRoute &route)")
    assert "CdnAddressRound[route.metered] ^= 1;" in advance


def test_wss_fronts_hide_kws_from_the_sni_and_have_a_plain_step():
    source = WSS_SOCKET_CPP.read_text(encoding="utf-8")
    start = function_body(source, "WssClientConfig::WssClientConfig(const WssRoute &route)")
    # The zone is the TLS server name; kwsN.<zone> travels only in the Host header.
    assert "IsCdn(route) && !route.plain" in start
    assert "route.domain.mid(dot + 1)" in start
    assert "_config.sni = _sni.constData();" in start
    assert "_config.plain = route.plain ? 1 : 0;" in start
    cdn = function_body(source, "[[nodiscard]] std::optional<WssRoute> CdnRoute(")
    # The plain ws:// step is its own route with its own health record.
    assert "bool plain = false" in source
    assert 'plain ? u"cdn-plain-"_q : u"cdn-"_q' in cdn
    assert "route.relayPort = plain ? 80 : 443;" in cdn
    assert "route.plain = plain;" in cdn
    official = function_body(source, "std::optional<WssRoute> WssOfficialRoute(int16 protocolDcId)")
    assert official.count("CdnRoute(dcId, false, true)") == 1
    assert official.count("CdnRoute(kNoRelayDcId, false, true)") == 1
    # TLS fronts first, then plain ones, then the tunnel.
    plain_at = official.index("CdnRoute(dcId, false, true)")
    assert official.index("CdnRoute(dcId)") < plain_at < official.index("TunnelRoute()", plain_at)
    plain203_at = official.index("CdnRoute(kNoRelayDcId, false, true)")
    assert official.index("CdnRoute(kNoRelayDcId)") < plain203_at < official.index("TunnelRoute()", plain203_at)
    # The plain step is never persisted: its key still contains "/cdn-".
    assert 'return !key.contains(u"/cdn-"_q);' in source


def test_wss_front_catalog_is_refreshed_and_validated_as_a_whole():
    source = WSS_SOCKET_CPP.read_text(encoding="utf-8")
    assert 'u"tdata/wss_fronts.txt"_q' in source
    assert "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt" in source
    assert "https://cdn.jsdelivr.net/gh/Flowseal/tg-ws-proxy@main/.github/cfproxy-domains.txt" in source
    parse = function_body(source, "[[nodiscard]] bool ParseCdnCatalog(")
    # One bad line rejects the file; a short list is not a list.
    assert "if (!ValidCdnDomain(line)) {\n\t\t\treturn false;" in parse
    assert "result.size() < kCdnCatalogMin" in parse
    assert "result.size() > kCdnCatalogMax" in parse
    # The cursor follows the live catalog, not the baked table.
    assert "base::RandomIndex(CdnFrontCount())" in source
    assert "% CdnFrontCount();" in source
    # The download runs on the main thread; sockets live on connection threads.
    official = function_body(source, "std::optional<WssRoute> WssOfficialRoute(int16 protocolDcId)")
    assert "FrontsRefreshDue()" in official
    assert "InvokeQueued(QCoreApplication::instance()" in official

if __name__ == "__main__":
    for name, value in list(globals().items()):
        if name.startswith("test_") and callable(value):
            value()
    print("ok")
