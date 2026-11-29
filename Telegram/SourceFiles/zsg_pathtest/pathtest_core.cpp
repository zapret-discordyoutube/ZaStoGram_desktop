/*
ZaStoGram "Check connection" module: see pathtest_core.h.
*/
#include "zsg_pathtest/pathtest_core.h"

#include <algorithm>
#include <array>
#include <cstdarg>
#include <cstdio>
#include <map>

namespace Zsg::PathTest {
namespace {

// ---- SHA-256 (FIPS 180-4), so ids do not depend on any library of the build ----------------------------------

constexpr std::array<uint32_t, 64> kK = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

uint32_t Rotr(uint32_t value, int bits) {
	return (value >> bits) | (value << (32 - bits));
}

bool IsLower(char c) {
	return c >= 'a' && c <= 'z';
}

bool IsDigit(char c) {
	return c >= '0' && c <= '9';
}

std::string Quote(const std::string &value) {
	std::string out;
	out.reserve(value.size() + 2);
	out.push_back('"');
	for (const auto c : value) {
		switch (c) {
		case '"': out += "\\\""; break;
		case '\\': out += "\\\\"; break;
		case '\n': out += "\\n"; break;
		case '\r': out += "\\r"; break;
		case '\t': out += "\\t"; break;
		default:
			if (static_cast<unsigned char>(c) < 0x20) {
				char buffer[8];
				std::snprintf(buffer, sizeof(buffer), "\\u%04x", static_cast<unsigned>(static_cast<unsigned char>(c)));
				out += buffer;
			} else {
				out.push_back(c);
			}
		}
	}
	out.push_back('"');
	return out;
}

std::string Format(const char *format, ...) {
	char buffer[1024];
	va_list args;
	va_start(args, format);
	std::vsnprintf(buffer, sizeof(buffer), format, args);
	va_end(args);
	return buffer;
}

std::string Num(int64_t value) {
	return std::to_string(value);
}

} // namespace

std::string Sha256Hex(const std::string &data) {
	uint32_t h[8] = {
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	};
	std::string message = data;
	const uint64_t bitLength = static_cast<uint64_t>(data.size()) * 8;
	message.push_back(static_cast<char>(0x80));
	while (message.size() % 64 != 56) {
		message.push_back('\0');
	}
	for (int shift = 56; shift >= 0; shift -= 8) {
		message.push_back(static_cast<char>((bitLength >> shift) & 0xff));
	}
	for (size_t offset = 0; offset < message.size(); offset += 64) {
		uint32_t w[64];
		for (int i = 0; i < 16; i++) {
			w[i] = (static_cast<uint32_t>(static_cast<unsigned char>(message[offset + i * 4])) << 24)
				| (static_cast<uint32_t>(static_cast<unsigned char>(message[offset + i * 4 + 1])) << 16)
				| (static_cast<uint32_t>(static_cast<unsigned char>(message[offset + i * 4 + 2])) << 8)
				| static_cast<uint32_t>(static_cast<unsigned char>(message[offset + i * 4 + 3]));
		}
		for (int i = 16; i < 64; i++) {
			const auto s0 = Rotr(w[i - 15], 7) ^ Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
			const auto s1 = Rotr(w[i - 2], 17) ^ Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
			w[i] = w[i - 16] + s0 + w[i - 7] + s1;
		}
		uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
		for (int i = 0; i < 64; i++) {
			const auto s1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
			const auto ch = (e & f) ^ (~e & g);
			const auto t1 = hh + s1 + ch + kK[i] + w[i];
			const auto s0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
			const auto maj = (a & b) ^ (a & c) ^ (b & c);
			const auto t2 = s0 + maj;
			hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
		}
		h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
	}
	std::string out;
	for (const auto word : h) {
		out += Format("%08x", word);
	}
	return out;
}

std::string HostId(const std::string &host, int port) {
	auto begin = host.begin();
	auto end = host.end();
	while (begin != end && static_cast<unsigned char>(*begin) <= ' ') ++begin;
	while (end != begin && static_cast<unsigned char>(*(end - 1)) <= ' ') --end;
	std::string normalized(begin, end);
	for (auto &c : normalized) {
		if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
	}
	normalized += ":" + std::to_string(port);
	return "ep-" + Sha256Hex(normalized).substr(0, 8);
}

std::string SafeToken(const std::string &value) {
	if (value.size() > 48) {
		return "redacted";
	}
	int alnumRun = 0;
	int digitRun = 0;
	for (const auto c : value) {
		const auto ok = IsLower(c) || IsDigit(c) || c == '_' || c == '.' || c == ':' || c == '=' || c == '-';
		if (!ok) {
			return "redacted";
		}
		alnumRun = (IsLower(c) || IsDigit(c)) ? alnumRun + 1 : 0;
		digitRun = IsDigit(c) ? digitRun + 1 : 0;
		if (alnumRun >= 15 || digitRun >= 7) {
			return "redacted";
		}
	}
	return value;
}

std::string CleanEnvironmentValue(const std::string &value) {
	std::string out;
	for (const auto c : value) {
		const auto ok = (c >= 'A' && c <= 'Z') || IsLower(c) || IsDigit(c) || c == ' ' || c == '_' || c == '.'
			|| c == ':' || c == '/' || c == '+' || c == '(' || c == ')' || c == '=' || c == ',' || c == '-';
		out.push_back(ok ? c : '?');
	}
	return out.size() > 96 ? out.substr(0, 96) : out;
}

Attempt MakeAttempt(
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
		const std::string &detail) {
	auto validId = hostId.size() == 11 && hostId.compare(0, 3, "ep-") == 0;
	for (auto i = 3; validId && i < 11; i++) {
		const auto c = hostId[i];
		validId = IsDigit(c) || (c >= 'a' && c <= 'f');
	}
	Attempt out;
	out.atMs = atMs;
	out.hostId = validId ? hostId : "ep-unknown";
	out.role = SafeToken(role);
	out.kind = SafeToken(kind);
	out.profile = SafeToken(profile);
	out.step = SafeToken(step);
	out.attempt = attempt;
	out.of = of;
	out.result = SafeToken(result);
	out.ms = ms;
	out.tcpMs = tcpMs;
	out.app = SafeToken(app);
	out.detail = SafeToken(detail);
	return out;
}

std::string Judge(
		bool dnsFailed,
		const std::vector<Attempt> &realClient,
		bool controlsAllFail) {
	if (dnsFailed) {
		return controlsAllFail ? kVerdictControlAlsoFails : kVerdictDnsFailed;
	}
	auto total = 0, answered = 0, connected = 0, silent = 0;
	for (const auto &attempt : realClient) {
		if (attempt.step != kStepRealClient) {
			continue;
		}
		total++;
		if (attempt.result != kConnectFailed) connected++;
		if (attempt.result == kServerHello) {
			answered++;
		} else if (attempt.result == kSilent) {
			silent++;
		}
	}
	if (total == 0) return kVerdictNoData;
	if (answered == total) return kVerdictOk;
	if (answered > 0) return kVerdictIntermittent;
	if (controlsAllFail) return kVerdictControlAlsoFails;
	if (connected == 0) return kVerdictTcpBlocked;
	return silent == connected ? kVerdictSilentAfterTcp : kVerdictRefusedAfterTcp;
}

std::string Explain(const std::string &verdict) {
	if (verdict == kVerdictOk) {
		return "Every attempt got a TLS answer from the server: the path to this host works.";
	} else if (verdict == kVerdictSilentAfterTcp) {
		return "TCP connects, the client hello goes out, and the server never answers. The host is silent "
			"to this client from this network: a filter on this path or a dead front.";
	} else if (verdict == kVerdictTcpBlocked) {
		return "TCP never connects to this host, while the control hosts do. The address is blocked or "
			"down on this network.";
	} else if (verdict == kVerdictDnsFailed) {
		return "The name does not resolve on this network, while the control hosts do.";
	} else if (verdict == kVerdictControlAlsoFails) {
		return "The control hosts fail too. The network itself is unusable or whitelisted; this result says "
			"nothing about the host.";
	} else if (verdict == kVerdictIntermittent) {
		return "Some attempts were answered and some were not. That points to an overloaded node (full "
			"accept queue) or a rule that only sometimes matches; the per-attempt lines show the "
			"pattern over time.";
	} else if (verdict == kVerdictRefusedAfterTcp) {
		return "The server answers every time, but with a TLS alert, a reset or a close instead of a hello: "
			"it refuses this client rather than being silent.";
	}
	return "No attempts were recorded for this host.";
}

Host MakeHost(
		const std::string &realName,
		int port,
		const std::string &kind,
		const std::string &role,
		const std::string &label) {
	Host host;
	host.id = HostId(realName, port);
	host.realName = realName;
	host.port = port;
	host.kind = SafeToken(kind);
	host.role = SafeToken(role);
	host.label = SafeToken(label);
	return host;
}

struct Report::Row {
	std::string hostId, kind, role, profile, step;
	int total = 0, answered = 0, alerts = 0, rst = 0, fin = 0, silent = 0, connectFailed = 0, other = 0;
	std::vector<int64_t> ttfbOfAnswered;
	std::string verdict;

	[[nodiscard]] std::string ttfbText() const {
		if (ttfbOfAnswered.empty()) {
			return "-";
		}
		auto sorted = ttfbOfAnswered;
		std::sort(sorted.begin(), sorted.end());
		return Num(sorted.front()) + "/" + Num(sorted[sorted.size() / 2]) + "/" + Num(sorted.back());
	}
};

Report::Report(
		std::string fileName,
		std::string startedAtText,
		bool includeRealNames,
		const std::vector<EnvironmentEntry> &environment,
		std::vector<Host> hosts)
: _fileName(std::move(fileName))
, _startedAt(std::move(startedAtText))
, _includeRealNames(includeRealNames)
, _hosts(std::move(hosts)) {
	for (const auto &entry : environment) {
		auto key = entry.key;
		for (auto &c : key) {
			if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
		}
		_environment.push_back({ SafeToken(key), CleanEnvironmentValue(entry.value) });
	}
}

void Report::add(Attempt attempt) {
	_attempts.push_back(std::move(attempt));
}

void Report::setFinishedNote(const std::string &note) {
	_finishedNote = SafeToken(note);
}

bool Report::controlsAllFail() const {
	auto controlAttempts = 0;
	for (const auto &a : _attempts) {
		if (a.role == kRoleControl && a.step == kStepRealClient) {
			controlAttempts++;
			if (a.isAnswered()) {
				return false;
			}
		}
	}
	return controlAttempts > 0;
}

bool Report::dnsFailed(const std::string &hostId) const {
	auto seen = false;
	for (const auto &a : _attempts) {
		if (a.hostId == hostId && a.step == kStepDns) {
			seen = true;
			if (a.isAnswered()) {
				return false;
			}
		}
	}
	return seen;
}

std::vector<Report::Row> Report::summarize() const {
	std::vector<Row> rows;
	std::map<std::string, size_t> index;
	for (const auto &a : _attempts) {
		if (a.step != kStepRealClient && a.step != kStepPlatformTls) {
			continue;
		}
		const auto key = a.hostId + "|" + a.profile + "|" + a.step;
		auto found = index.find(key);
		if (found == index.end()) {
			Row row;
			row.hostId = a.hostId;
			row.kind = a.kind;
			row.role = a.role;
			row.profile = a.profile;
			row.step = a.step;
			rows.push_back(std::move(row));
			found = index.emplace(key, rows.size() - 1).first;
		}
		auto &row = rows[found->second];
		row.total++;
		if (a.result == kServerHello || a.result == kOk) {
			row.answered++;
			if (a.ms >= 0) row.ttfbOfAnswered.push_back(a.ms);
		} else if (a.result == kAlert) {
			row.alerts++;
		} else if (a.result == kRst) {
			row.rst++;
		} else if (a.result == kFin) {
			row.fin++;
		} else if (a.result == kSilent) {
			row.silent++;
		} else if (a.result == kConnectFailed || a.result == kFailed) {
			row.connectFailed++;
		} else {
			row.other++;
		}
	}
	const auto controlsFail = controlsAllFail();
	for (auto &row : rows) {
		if (row.step != kStepRealClient) {
			continue;
		}
		std::vector<Attempt> own;
		for (const auto &a : _attempts) {
			if (a.hostId == row.hostId && a.profile == row.profile && a.step == kStepRealClient) {
				own.push_back(a);
			}
		}
		row.verdict = Judge(dnsFailed(row.hostId), own, controlsFail && row.role != kRoleControl);
	}
	// Worker threads finish in any order: keep the table in the order of the hosts table, real client before the
	// platform check (a real run on 2026-11-29 printed the rows of two hosts interleaved).
	const auto hostIndex = [&](const std::string &id) {
		for (size_t i = 0; i != _hosts.size(); ++i) {
			if (_hosts[i].id == id) {
				return i;
			}
		}
		return _hosts.size();
	};
	std::stable_sort(rows.begin(), rows.end(), [&](const Row &x, const Row &y) {
		const auto hx = hostIndex(x.hostId);
		const auto hy = hostIndex(y.hostId);
		if (hx != hy) {
			return hx < hy;
		}
		return (x.step == kStepRealClient ? 0 : 1) < (y.step == kStepRealClient ? 0 : 1);
	});
	return rows;
}

namespace {

std::string LineOf(const Attempt &a) {
	std::string line = Format("t=+%.3fs", static_cast<double>(a.atMs) / 1000.0);
	line += " host=" + a.hostId;
	line += " role=" + a.role;
	line += " kind=" + a.kind;
	line += " profile=" + a.profile;
	line += " step=" + a.step;
	if (a.attempt > 0) {
		line += " try=" + std::to_string(a.attempt) + "/" + std::to_string(a.of);
	}
	line += " result=" + a.result;
	line += " ms=" + (a.ms < 0 ? std::string("-") : Num(a.ms));
	line += " tcp_ms=" + (a.tcpMs < 0 ? std::string("-") : Num(a.tcpMs));
	if (!a.app.empty()) line += " app=" + a.app;
	if (!a.detail.empty()) line += " detail=" + a.detail;
	return line;
}

} // namespace

std::string Report::toText() const {
	std::string out;
	out += "ZaStoGram path test, format " + std::to_string(kFormatVersion) + "\n";
	out += "file: " + _fileName + "\n";
	out += "started: " + _startedAt + "\n";
	out += std::string("real_host_names: ")
		+ (_includeRealNames ? "yes (ticked for this run)" : "no (masked ids only)") + "\n";
	out += "secrets: never recorded (no proxy secret, key, password, token or account data)\n";
	if (!_finishedNote.empty()) {
		out += "finished: " + _finishedNote + "\n";
	}
	out += "\n== environment ==\n";
	for (const auto &entry : _environment) {
		out += entry.key + "=" + entry.value + "\n";
	}
	out += "\n== hosts ==\n";
	for (const auto &host : _hosts) {
		out += host.id + "  role=" + host.role + " kind=" + host.kind + " port=" + std::to_string(host.port)
			+ " label=" + host.label;
		if (_includeRealNames) {
			out += " name=" + host.realName;
		}
		out += "\n";
	}
	out += "\n== attempts ==\n";
	for (const auto &a : _attempts) {
		out += LineOf(a) + "\n";
	}
	out += "\n== summary (answered N of M per host, profile and step) ==\n";
	const auto rows = summarize();
	// Kind and profile names come from the client: size the columns to them instead of breaking the table.
	auto kindWidth = 8;
	auto profileWidth = 16;
	for (const auto &row : rows) {
		kindWidth = std::max(kindWidth, int(row.kind.size()));
		profileWidth = std::max(profileWidth, int(row.profile.size()));
	}
	out += Format("%-12s %-8s %-*s %-*s %-12s %-9s %-4s %-4s %-4s %-6s %-7s %-6s %s\n",
		"host", "role", kindWidth, "kind", profileWidth, "profile", "step", "answered", "alert", "rst", "fin",
		"silent", "connfail", "other", "ttfb_ms(min/med/max)  verdict");
	for (const auto &row : rows) {
		out += Format("%-12s %-8s %-*s %-*s %-12s %-9s %-4d %-4d %-4d %-6d %-7d %-6d %s  %s\n",
			row.hostId.c_str(), row.role.c_str(), kindWidth, row.kind.c_str(), profileWidth, row.profile.c_str(),
			row.step.c_str(),
			(std::to_string(row.answered) + "/" + std::to_string(row.total)).c_str(),
			row.alerts, row.rst, row.fin, row.silent, row.connectFailed, row.other,
			row.ttfbText().c_str(), row.verdict.empty() ? "-" : row.verdict.c_str());
	}
	out += "\n== verdicts ==\n";
	for (const auto &row : rows) {
		if (row.verdict.empty()) continue;
		out += row.hostId + " " + row.kind + "/" + row.profile + ": " + row.verdict + " - " + Explain(row.verdict) + "\n";
	}
	return out;
}

std::string Report::toJsonl() const {
	std::string out;
	out += "{\"type\":\"header\",\"format\":" + std::to_string(kFormatVersion) + ",\"file\":" + Quote(_fileName)
		+ ",\"started\":" + Quote(_startedAt) + ",\"real_host_names\":" + (_includeRealNames ? "true" : "false") + "}\n";
	out += "{\"type\":\"environment\"";
	for (const auto &entry : _environment) {
		out += "," + Quote(entry.key) + ":" + Quote(entry.value);
	}
	out += "}\n";
	for (const auto &host : _hosts) {
		out += "{\"type\":\"host\",\"id\":" + Quote(host.id) + ",\"role\":" + Quote(host.role)
			+ ",\"kind\":" + Quote(host.kind) + ",\"port\":" + std::to_string(host.port)
			+ ",\"label\":" + Quote(host.label);
		if (_includeRealNames) {
			out += ",\"name\":" + Quote(host.realName);
		}
		out += "}\n";
	}
	for (const auto &a : _attempts) {
		out += "{\"type\":\"attempt\",\"t_ms\":" + Num(a.atMs) + ",\"host\":" + Quote(a.hostId)
			+ ",\"role\":" + Quote(a.role) + ",\"kind\":" + Quote(a.kind) + ",\"profile\":" + Quote(a.profile)
			+ ",\"step\":" + Quote(a.step) + ",\"try\":" + std::to_string(a.attempt) + ",\"of\":" + std::to_string(a.of)
			+ ",\"result\":" + Quote(a.result) + ",\"ms\":" + Num(a.ms) + ",\"tcp_ms\":" + Num(a.tcpMs)
			+ ",\"app\":" + Quote(a.app) + ",\"detail\":" + Quote(a.detail) + "}\n";
	}
	for (const auto &row : summarize()) {
		out += "{\"type\":\"summary\",\"host\":" + Quote(row.hostId) + ",\"role\":" + Quote(row.role)
			+ ",\"kind\":" + Quote(row.kind) + ",\"profile\":" + Quote(row.profile) + ",\"step\":" + Quote(row.step)
			+ ",\"answered\":" + std::to_string(row.answered) + ",\"total\":" + std::to_string(row.total)
			+ ",\"alert\":" + std::to_string(row.alerts) + ",\"rst\":" + std::to_string(row.rst)
			+ ",\"fin\":" + std::to_string(row.fin) + ",\"silent\":" + std::to_string(row.silent)
			+ ",\"connect_failed\":" + std::to_string(row.connectFailed) + ",\"other\":" + std::to_string(row.other)
			+ ",\"verdict\":" + Quote(row.verdict);
		if (!row.verdict.empty()) {
			out += ",\"explanation\":" + Quote(Explain(row.verdict));
		}
		out += "}\n";
	}
	return out;
}

} // namespace Zsg::PathTest
