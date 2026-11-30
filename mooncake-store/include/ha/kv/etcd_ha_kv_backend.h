#pragma once

#include <map>
#include <mutex>
#include <string>

#include "ha/kv/ha_kv_backend.h"

namespace mooncake {

class EtcdHaKvBackend : public HaKvBackend {
   public:
    ErrorCode Get(std::string_view key, std::string& value) override;
    ErrorCode Put(std::string_view key, std::string_view value) override;
    ErrorCode Range(std::string_view begin_key, std::string_view end_key,
                    size_t limit, std::vector<KvPair>& kvs) override;
    ErrorCode DeleteRange(std::string_view begin_key,
                          std::string_view end_key) override;
    bool SupportsTxn() const override;
    ErrorCode Txn(const KvTxn& txn) override;
    // Each put grants a lease of `ttl`; the previous put's lease for the same
    // key is revoked once the new one holds the key.
    bool SupportsTtl() const override { return true; }
    ErrorCode PutWithTtl(std::string_view key, std::string_view value,
                         std::chrono::seconds ttl) override;

   private:
    std::mutex lease_mutex_;
    std::map<std::string, int64_t, std::less<>> leases_;
};

}  // namespace mooncake
