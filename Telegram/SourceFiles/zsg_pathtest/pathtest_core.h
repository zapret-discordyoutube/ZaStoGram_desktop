/*
ZaStoGram "Check connection" module (fork-only, kept in this folder so upstream merges never touch it).

Pure logic, no Qt and no I/O: masked host ids, closed-vocabulary tokens, the verdict and the one-file report. It is the
C++ port of the Android module (org.telegram.zastogram.pathtest); tests/pathtest_core_test.cpp reproduces the golden
files the Java implementation wrote, byte for byte, so a log from the phone and a log from the PC read the same and
the same host has the same id in both.
*/
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace Zsg::PathTest {

inline constexpr int kFormatVersion = 1;

// Steps
inline constexpr auto kStepDns = "dns";
inline constexpr auto kStepTcp = "tcp";
// The real client code: the zsgnaive WSS / Naive handshake, or the ClientHello of a profile.
inline constexpr auto kStepRealClient = "real_client";
// The platform TLS stack (Qt / Schannel) to the same host: a second opinion, not a fingerprint of ours.
inline constexpr auto kStepPlatformTls = "platform_tls";

// Answers of the real-client step: what the first bytes from the server were.
inline constexpr auto kServerHello = "server_hello";
inline constexpr auto kAlert = "alert";
inline constexpr auto kRst = "rst";
inline constexpr auto kFin = "fin";
inline constexpr auto kSilent = "silent";
inline constexpr auto kConnectFailed = "connect_failed";
inline constexpr auto kOther = "other";
// Answers of the plain steps.
inline constexpr auto kOk = "ok";
inline constexpr auto kFailed = "failed";

inline constexpr auto kRoleTarget = "target";
inline constexpr auto kRoleControl = "control";

// Verdicts
inline constexpr auto kVerdictOk = "ok";
inline constexpr auto kVerdictSilentAfterTcp = "silent_after_tcp";
inline constexpr auto kVerdictTcpBlocked = "tcp_blocked";
inline constexpr auto kVerdictDnsFailed = "dns_failed";
inline constexpr auto kVerdictControlAlsoFails = "control_also_fails";
inline constexpr auto kVerdictIntermittent = "intermittent";
inline constexpr auto kVerdictRefusedAfterTcp = "refused_after_tcp";
inline constexpr auto kVerdictNoData = "no_data";

[[nodiscard]] std::string Sha256Hex(const std::string &data);

// "ep-" + the first 8 hex digits of SHA-256 over "host:port" (host trimmed, ASCII lower-cased). Nothing else goes in:
// no secret, user name or password. The same value as the Android module computes for the same host.
[[nodiscard]] std::string HostId(const std::string &host, int port);

// Closed vocabulary of every free-text field that reaches the log: lower-case letters, digits and _ . : = - (at most
// 48 characters), no run of 15 or more letters/digits (a hex or base64 secret), no run of 7 or more digits.
// Anything else becomes "redacted".
[[nodiscard]] std::string SafeToken(const std::string &value);
[[nodiscard]] std::string CleanEnvironmentValue(const std::string &value);

struct Attempt {
	int64_t atMs = 0;
	std::string hostId;
	std::string role;
	std::string kind;
	std::string profile;
	std::string step;
	int attempt = 0; // 1-based, 0 for steps that run once (dns, tcp)
	int of = 0;
	std::string result;
	int64_t ms = -1; // time to the first server byte, or the duration of a plain step
	int64_t tcpMs = -1;
	std::string app;
	std::string detail;

	[[nodiscard]] bool isAnswered() const {
		return result == kServerHello || result == kOk;
	}
};

// Builds an attempt with every text field forced into the closed vocabulary.
[[nodiscard]] Attempt MakeAttempt(
	int64_t atMs,
	const std::string &hostId,
	const std::string &role,
	const std::string &kind,
	const std::string &profile,
	const std::string &step,
	int attempt,
	int of,
	const std::string &result,
	int64_t ms,
	int64_t tcpMs,
	const std::string &app,
	const std::string &detail);

[[nodiscard]] std::string Judge(
	bool dnsFailed,
	const std::vector<Attempt> &realClient,
	bool controlsAllFail);
[[nodiscard]] std::string Explain(const std::string &verdict);

struct Host {
	std::string id;
	std::string realName;
	int port = 0;
	std::string kind;
	std::string role;
	std::string label;
};
[[nodiscard]] Host MakeHost(
	const std::string &realName,
	int port,
	const std::string &kind,
	const std::string &role,
	const std::string &label);

struct EnvironmentEntry {
	std::string key;
	std::string value;
};

class Report {
public:
	Report(
		std::string fileName,
		std::string startedAtText,
		bool includeRealNames,
		const std::vector<EnvironmentEntry> &environment,
		std::vector<Host> hosts);

	void add(Attempt attempt);
	void setFinishedNote(const std::string &note);

	[[nodiscard]] const std::vector<Attempt> &attempts() const {
		return _attempts;
	}
	[[nodiscard]] std::string toText() const;
	[[nodiscard]] std::string toJsonl() const;

private:
	struct Row;
	[[nodiscard]] std::vector<Row> summarize() const;
	[[nodiscard]] bool controlsAllFail() const;
	[[nodiscard]] bool dnsFailed(const std::string &hostId) const;

	std::string _fileName;
	std::string _startedAt;
	bool _includeRealNames = false;
	std::vector<EnvironmentEntry> _environment;
	std::vector<Host> _hosts;
	std::vector<Attempt> _attempts;
	std::string _finishedNote;
};

} // namespace Zsg::PathTest
