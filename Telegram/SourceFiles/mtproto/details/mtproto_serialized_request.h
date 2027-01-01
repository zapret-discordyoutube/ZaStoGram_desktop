/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#pragma once

#include "mtproto/core_types.h"

#include <crl/crl_time.h>

#include <memory>
#include <optional>

#include <QtCore/QMutex>

namespace tl {
namespace details {

struct ScalarWriter {
	mtpPrime *out = nullptr;
	uint32 size = 0;
	uint32 written = 0;
};

} // namespace details

template <>
struct Writer<details::ScalarWriter> final {
	static void Put(details::ScalarWriter &to, uint32 value) noexcept {
		if (to.written < to.size) {
			to.out[to.written] = mtpPrime(value);
		}
		++to.written;
	}
};

} // namespace tl

namespace MTP {
namespace details {

class RequestData;
class SerializedRequest;

enum class FileTransferDirection {
	Download,
	Upload,
};

enum class FileTransferRpcKind {
	GetFile,
	GetWebFile,
	GetCdnFile,
	GetCdnFileHashes,
	ReuploadCdnFile,
	SaveFilePart,
	SaveBigFilePart,
};

struct FileTransferRequestTag {
	struct Trace {
		Trace(
			FileTransferDirection direction,
			FileTransferRpcKind rpcKind,
			uint64 traceOrdinal,
			uint64 laneOrdinal,
			uint64 requestOrdinal,
			bool firstInLane)
		: direction(direction)
		, rpcKind(rpcKind)
		, traceOrdinal(traceOrdinal)
		, laneOrdinal(laneOrdinal)
		, requestOrdinal(requestOrdinal)
		, firstInLane(firstInLane) {
		}

		QMutex mutex;
		FileTransferDirection direction;
		FileTransferRpcKind rpcKind;
		uint64 traceOrdinal = 0;
		uint64 laneOrdinal = 0;
		uint64 requestOrdinal = 0;
		crl::time enqueuedAt = 0;
		crl::time firstSentAt = 0;
		crl::time lastSentAt = 0;
		crl::time terminalAt = 0;
		uint64 acceptedBytes = 0;
		uint64 acknowledgedBytes = 0;
		int successfulSendCount = 0;
		bool queueEventEmitted = false;
		bool terminalEventEmitted = false;
		bool slowEventEmitted = false;
		bool firstInLane = false;
	};

	FileTransferRequestTag(
		FileTransferDirection direction,
		FileTransferRpcKind rpcKind,
		uint64 traceOrdinal,
		uint64 laneOrdinal,
		uint64 requestOrdinal,
		bool firstInLane)
	: trace(std::make_shared<Trace>(
		direction,
		rpcKind,
		traceOrdinal,
		laneOrdinal,
		requestOrdinal,
		firstInLane)) {
	}

	std::shared_ptr<Trace> trace;
};

class RequestConstructHider {
	struct Tag {};
	friend class RequestData;
	friend class SerializedRequest;
};

class SerializedRequest {
public:
	SerializedRequest() = default;

	static constexpr auto kSaltInts = 2;
	static constexpr auto kSessionIdInts = 2;
	static constexpr auto kSessionIdPosition = kSaltInts;
	static constexpr auto kMessageIdPosition = kSaltInts + kSessionIdInts;
	static constexpr auto kMessageIdInts = 2;
	static constexpr auto kSeqNoPosition = kMessageIdPosition
		+ kMessageIdInts;
	static constexpr auto kSeqNoInts = 1;
	static constexpr auto kMessageLengthPosition = kSeqNoPosition
		+ kSeqNoInts;
	static constexpr auto kMessageLengthInts = 1;
	static constexpr auto kMessageBodyPosition = kMessageLengthPosition
		+ kMessageLengthInts;

	static SerializedRequest Prepare(uint32 size, uint32 reserveSize = 0);

	template <
		typename Request,
		typename = std::enable_if_t<tl::is_boxed_v<Request>>>
		static SerializedRequest Serialize(const Request &request);

	// For template MTP requests and MTPBoxed instantiation.
	template <typename Accumulator>
	void write(Accumulator &to) const {
		if (const auto size = sizeInBytes()) {
			tl::Writer<Accumulator>::PutBytes(to, dataInBytes(), size);
		}
	}

	RequestData *operator->() const;
	RequestData &operator*() const;
	explicit operator bool() const;

	void setMsgId(mtpMsgId msgId);
	[[nodiscard]] mtpMsgId getMsgId() const;
	void setSalt(uint64 salt);
	void setSessionId(uint64 sessionId);

	void setSeqNo(uint32 seqNo);

	void addPadding(bool forAuthKeyInner);
	[[nodiscard]] uint32 messageSize() const;
	[[nodiscard]] gsl::span<const mtpPrime> innerMessagePrimes() const;
	[[nodiscard]] gsl::span<const mtpPrime> bodyPrimes() const;
	void appendInnerMessageFrom(const SerializedRequest &from);
	void appendBodyFrom(const SerializedRequest &from);

	[[nodiscard]] bool needAck() const;

	using ResponseType = void; // don't know real response type =(

private:
	explicit SerializedRequest(const RequestConstructHider::Tag &);
	SerializedRequest(const RequestConstructHider::Tag &, uint32 bodyWords);
	void initHeader(uint32 size);

	static SerializedRequest SerializeVector(
		mtpTypeId outerType,
		qsizetype count,
		bytes::const_span data);

	[[nodiscard]] size_t sizeInBytes() const;
	[[nodiscard]] const void *dataInBytes() const;

	std::shared_ptr<RequestData> _data;

};

class RequestData : public mtpBuffer {
public:
	explicit RequestData(const RequestConstructHider::Tag &) {
	}
	RequestData(const RequestConstructHider::Tag &, uint32 bodyWords);

	SerializedRequest after;
	crl::time lastSentTime = 0;
	crl::time lastStateCheckTime = 0;
	mtpRequestId requestId = 0;
	bool needsLayer = false;
	bool forceSendInContainer = false;
	std::optional<FileTransferRequestTag> fileTransferTag;
	bool delivered = false;

};

template <typename Request, typename>
SerializedRequest SerializedRequest::Serialize(const Request &request) {
	if constexpr (requires { requires Request::kOnlyScalars; }) {
		const auto size = tl::count_length(request) >> 2;
		auto result = SerializedRequest(RequestConstructHider::Tag{}, size);
		const auto out = result._data->data() + kMessageBodyPosition;
		auto writer = tl::details::ScalarWriter{ out, size };
		request.write(writer);
		Ensures(writer.written == writer.size);
		return result;
	} else if constexpr (requires {
		request.vectorPayload().numericBytes();
	}) {
		const auto &payload = request.vectorPayload();
		return SerializeVector(
			request.type(),
			payload.v.size(),
			payload.numericBytes());
	} else if constexpr (requires { request.numericBytes(); }) {
		return SerializeVector(0, request.v.size(), request.numericBytes());
	} else {
		const auto requestSize = tl::count_length(request) >> 2;
		auto serialized = Prepare(requestSize);
		request.template write<mtpBuffer>(*serialized);
		return serialized;
	}
}

} // namespace details
} // namespace MTP
