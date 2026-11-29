/*
ZaStoGram "Check connection" module: the runner (see pathtest_core.h for the log, pathtest_probe.h for the probes).

For every proxy of the list, the official WSS route and two control hosts it runs the REAL client code 12 times, 1.5 s
apart, and writes ONE log, tdata/pathtest/path-test-YYYYMMDD-HHMMSS.txt (+ a JSONL twin). Never recorded: proxy
secrets, keys, user names, passwords, tokens, account data. Hosts are masked ids unless real names are ticked.
*/
#pragma once

#include "base/basic_types.h"

#include <QtCore/QString>

#include <functional>

namespace Zsg::PathTest {

inline constexpr auto kAttempts = 12;
inline constexpr auto kIntervalMs = 1500;

struct RunOptions {
	bool realNames = false;
};

[[nodiscard]] bool Running();

// Main thread only. |progress| gets 0..99 while running, |done| the path of the text log (empty on failure). Both are
// called on the main thread. False when a run is already going.
bool Start(
	RunOptions options,
	std::function<void(int)> progress,
	std::function<void(QString)> done);

void Cancel();

// Folder of the logs (tdata/pathtest), created on demand.
[[nodiscard]] QString LogsFolder();

} // namespace Zsg::PathTest
