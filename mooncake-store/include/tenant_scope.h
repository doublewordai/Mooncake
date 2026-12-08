#pragma once

#include <string>
#include <utility>

namespace mooncake {

// Runs the calling thread's master operations under another tenant for the
// lifetime of the scope. A pool owner (RealClient) serving a DummyClient that
// set its own tenant opens one per RPC, so the dummy's puts, reads, exists
// and removes are admitted, scoped and charged as that tenant instead of as
// the owner's.
//
// MasterClient::tenant_id() returns the innermost active override on this
// thread. The override is thread-local: work handed to another thread must
// capture CurrentOrEmpty() and open its own scope there.
//
// An empty tenant opens no override. Nested scopes restore the outer one on
// exit.
class ScopedTenantOverride {
   public:
    explicit ScopedTenantOverride(std::string tenant_id)
        : tenant_id_(std::move(tenant_id)), prev_(current()) {
        if (!tenant_id_.empty()) current() = &tenant_id_;
    }
    ~ScopedTenantOverride() { current() = prev_; }

    ScopedTenantOverride(const ScopedTenantOverride &) = delete;
    ScopedTenantOverride &operator=(const ScopedTenantOverride &) = delete;

    // The active override on this thread, or nullptr.
    static const std::string *Current() { return current(); }

    // The active override on this thread, or "" when there is none.
    static std::string CurrentOrEmpty() {
        const std::string *t = current();
        return t ? *t : std::string();
    }

   private:
    static const std::string *&current() {
        thread_local const std::string *tls_current = nullptr;
        return tls_current;
    }

    const std::string tenant_id_;
    const std::string *const prev_;
};

}  // namespace mooncake
