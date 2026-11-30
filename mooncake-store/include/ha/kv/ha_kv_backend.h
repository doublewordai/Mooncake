#pragma once

#include <chrono>
#include <string>
#include <string_view>
#include <vector>

#include "types.h"

namespace mooncake {

struct KvPair {
    std::string key;
    std::string value;
};

enum class KvCompareKind {
    kValueEquals,
    kKeyNotExists,
    kCreateRevisionEquals,
};

struct KvCompare {
    std::string key;
    KvCompareKind kind{KvCompareKind::kValueEquals};
    std::string expected_value;
    // Used only by kCreateRevisionEquals.
    EtcdRevisionId expected_revision{0};
};

struct KvTxn {
    std::vector<KvCompare> compares;
    std::vector<KvPair> puts;
};

class HaKvBackend {
   public:
    virtual ~HaKvBackend() = default;

    virtual ErrorCode Get(std::string_view key, std::string& value) = 0;
    virtual ErrorCode Put(std::string_view key, std::string_view value) = 0;
    virtual ErrorCode Range(std::string_view begin_key,
                            std::string_view end_key, size_t limit,
                            std::vector<KvPair>& kvs) = 0;
    // Delete [begin_key, end_key). Both bounds must be nonempty and finite.
    // Equal bounds are a no-op for backends supporting deletion.
    // Unsupported backends must return INVALID_PARAMS.
    virtual ErrorCode DeleteRange(std::string_view begin_key,
                                  std::string_view end_key) = 0;
    virtual bool SupportsTxn() const = 0;
    virtual ErrorCode Txn(const KvTxn& txn) = 0;

    // Keys that expire: PutWithTtl writes `key` so that the backend deletes
    // it `ttl` after this write unless it is written again first. Backends
    // without expiry return false / INVALID_PARAMS.
    virtual bool SupportsTtl() const { return false; }
    virtual ErrorCode PutWithTtl(std::string_view /*key*/,
                                 std::string_view /*value*/,
                                 std::chrono::seconds /*ttl*/) {
        return ErrorCode::INVALID_PARAMS;
    }
};

}  // namespace mooncake
