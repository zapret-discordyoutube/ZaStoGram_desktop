// Host test of the "Check connection" core (pathtest_core). Usage: pathtest_core_test FIXTURES_DIR
// Build and run: tests/run_pathtest_core_test.sh
//
// The golden files were written by the Android implementation (GoldenSample.java) for a fixed run. Reproducing them
// byte for byte is what keeps a log from the phone and a log from the PC comparable, and the host id of a given host
// identical in both. The decision table is the Java one, case by case.
#include "zsg_pathtest/pathtest_core.h"

#include <cstdio>
#include <fstream>
#include <sstream>

using namespace Zsg::PathTest;

namespace {

int failures = 0;

void Check(bool ok, const std::string &what) {
	if (!ok) {
		std::printf("FAIL %s\n", what.c_str());
		failures++;
	}
}

std::string ReadFile(const std::string &path) {
	std::ifstream file(path, std::ios::binary);
	std::stringstream buffer;
	buffer << file.rdbuf();
	return buffer.str();
}

Report BuildGolden(bool realNames) {
	std::vector<Host> hosts;
	const auto naive = MakeHost("silent.front.invalid", 443, "naive", "target", "naive_entry_1");
	const auto tls = MakeHost("relay.front.invalid", 8443, "faketls", "target", "faketls_entry_2");
	const auto control = MakeHost("control.invalid", 443, "control", "control", "control_1");
	hosts = { naive, tls, control };
	Report report(
		"path-test-20261129-171500.txt",
		"2026-11-29T17:15:00+0300",
		realNames,
		{ { "app", "golden" }, { "network_type", "wifi" }, { "timezone", "Europe/Moscow" } },
		hosts);
	report.add(MakeAttempt(3, naive.id, "target", "naive", "platform", "dns", 0, 0, "ok", 12, -1, "", "addresses=2"));
	report.add(MakeAttempt(15, naive.id, "target", "naive", "platform", "tcp", 0, 0, "ok", 31, -1, "", ""));
	for (auto i = 1; i <= 12; i++) {
		const int64_t t = 100 + i * 1500;
		report.add(MakeAttempt(t, naive.id, "target", "naive", "naive_chrome", "real_client", i, 12, "silent", -1, 31, "", "no_answer"));
		const auto answered = (i == 2 || i == 7 || i == 11);
		report.add(MakeAttempt(t + 40, tls.id, "target", "faketls", "yandex", "real_client", i, 12,
			answered ? "server_hello" : "silent", answered ? 88 + i : -1, 30, "", answered ? "" : "no_answer"));
		report.add(MakeAttempt(t + 80, tls.id, "target", "faketls", "firefox", "real_client", i, 12,
			"server_hello", 70 + i, 29, "", ""));
		report.add(MakeAttempt(t + 120, control.id, "control", "control", "wss_chrome", "real_client", i, 12,
			"server_hello", 55, 18, "upgrade_refused", "wss_http_upgrade_failed"));
		report.add(MakeAttempt(t + 160, naive.id, "target", "naive", "conscrypt", "platform_tls", i, 12,
			i % 2 == 0 ? "ok" : "silent", i % 2 == 0 ? 120 : -1, -1, "", i % 2 == 0 ? "" : "no_answer"));
	}
	report.setFinishedNote("complete");
	return report;
}

std::vector<Attempt> Attempts(const std::vector<std::string> &results) {
	std::vector<Attempt> list;
	const auto id = HostId("front.invalid", 443);
	for (size_t i = 0; i < results.size(); i++) {
		const auto connected = results[i] != "connect_failed";
		list.push_back(MakeAttempt(static_cast<int64_t>(i) * 1500, id, "target", "naive", "naive_chrome", "real_client",
			static_cast<int>(i) + 1, static_cast<int>(results.size()), results[i],
			results[i] == "server_hello" ? 80 : -1, connected ? 30 : -1, "", ""));
	}
	return list;
}

std::vector<std::string> Repeat(const std::string &value, int count) {
	return std::vector<std::string>(count, value);
}

} // namespace

int main(int argc, char **argv) {
	if (argc < 2) {
		return 64;
	}
	const std::string dir = argv[1];

	// Ids and sanitising ----------------------------------------------------------------------------------------
	Check(Sha256Hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256 abc");
	Check(Sha256Hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256 empty");
	Check(HostId("front.example", 443) == "ep-a6f58082", "host id equals the Android one: " + HostId("front.example", 443));
	Check(HostId("FRONT.example ", 443) == HostId("front.example", 443), "host id ignores case and spaces");
	Check(HostId("front.example", 8443) != HostId("front.example", 443), "host id depends on the port");
	Check(SafeToken("naive_tunnel_refused") == "naive_tunnel_refused", "real words pass");
	Check(SafeToken("status=407") == "status=407", "small numbers pass");
	Check(SafeToken("ee0123456789abcdef0123456789abcdef") == "redacted", "hex secret is redacted");
	Check(SafeToken("7tiyalcnhmpyxd3z0y2sxyzrptq") == "redacted", "base64-like secret is redacted");
	Check(SafeToken("UPPER") == "redacted", "upper case is redacted");
	Check(SafeToken("a b") == "redacted", "space is redacted");
	Check(CleanEnvironmentValue("Pixel 7 \n<script>") == "Pixel 7 ??script?", "environment value is reduced");

	// Decision table (same cases as PathTestVerdictTest.java) -------------------------------------------------------
	Check(Judge(false, Attempts(Repeat("silent", 12)), false) == kVerdictSilentAfterTcp, "all silent -> silent_after_tcp");
	Check(Judge(false, Attempts(Repeat("server_hello", 12)), false) == kVerdictOk, "all answered -> ok");
	auto filtered = Repeat("silent", 12);
	filtered[1] = filtered[5] = filtered[9] = "server_hello";
	Check(Judge(false, Attempts(filtered), false) == kVerdictIntermittent, "3 of 12 -> intermittent");
	auto overloaded = Repeat("connect_failed", 12);
	overloaded[0] = "server_hello";
	overloaded[4] = "silent";
	Check(Judge(false, Attempts(overloaded), false) == kVerdictIntermittent, "overloaded -> intermittent");
	Check(Judge(false, Attempts(Repeat("connect_failed", 12)), false) == kVerdictTcpBlocked, "no tcp -> tcp_blocked");
	Check(Judge(true, {}, false) == kVerdictDnsFailed, "dns failed");
	Check(Judge(false, Attempts(Repeat("silent", 12)), true) == kVerdictControlAlsoFails, "controls fail -> control_also_fails");
	Check(Judge(false, Attempts(Repeat("connect_failed", 12)), true) == kVerdictControlAlsoFails, "controls fail, no tcp");
	Check(Judge(true, {}, true) == kVerdictControlAlsoFails, "controls fail, dns");
	auto refused = Repeat("rst", 12);
	refused[3] = "alert";
	Check(Judge(false, Attempts(refused), false) == kVerdictRefusedAfterTcp, "alerts and resets -> refused_after_tcp");
	Check(Judge(false, Attempts(Repeat("fin", 12)), false) == kVerdictRefusedAfterTcp, "fin -> refused_after_tcp");
	auto mixed = Repeat("silent", 12);
	mixed[2] = "connect_failed";
	Check(Judge(false, Attempts(mixed), false) == kVerdictSilentAfterTcp, "silent with some connect failures");
	Check(Judge(false, {}, false) == kVerdictNoData, "no data");

	// A secret-shaped detail never reaches the file ---------------------------------------------------------------------
	const auto leaky = MakeAttempt(1, HostId("a.invalid", 443), "target", "naive", "naive_chrome", "real_client", 1, 1,
		"silent", -1, 1, "ee0123456789abcdef0123456789abcdef", "7tiyalcnhmpyxd3z0y2sxyzrptq");
	Check(leaky.app == "redacted" && leaky.detail == "redacted", "leaky attempt is redacted");

	// Golden files -------------------------------------------------------------------------------------------------
	const auto masked = BuildGolden(false);
	Check(masked.toText() == ReadFile(dir + "/golden_masked.txt"), "masked text equals the Android golden file");
	Check(masked.toJsonl() == ReadFile(dir + "/golden_masked.jsonl"), "masked jsonl equals the Android golden file");
	Check(BuildGolden(true).toText() == ReadFile(dir + "/golden_names.txt"), "real-names text equals the Android golden file");
	Check(masked.toText().find("silent.front.invalid") == std::string::npos, "masked report has no host name");

	if (failures == 0) {
		std::printf("pathtest_core_test: all checks passed\n");
	}
	return failures == 0 ? 0 : 1;
}
