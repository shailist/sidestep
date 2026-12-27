// sidestep's C++17 interface: a header-only wrapper over sidestep.h.
//
// Nothing here throws, and nothing needs exceptions enabled.
// Each call that can fail returns a sidestep::result, which holds a value or a sidestep::error.
// Calling value() or error() on the wrong kind of result calls std::terminate.

#ifndef SIDESTEP_HPP
#define SIDESTEP_HPP

#include "sidestep.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <new>
#include <optional>
#include <type_traits>
#include <utility>
#include <variant>

namespace sidestep {

// The registers of the interrupted code, as a context hook's callback sees them.
using context = sidestep_context;

// The details of a failure.
class error {
public:
    explicit error(const sidestep_error& details) noexcept : details_(details) {}

    sidestep_status status() const noexcept { return details_.status; }
    // A short English description of the status.
    const char* description() const noexcept { return sidestep_status_description(details_.status); }
    std::optional<std::uint64_t> address() const noexcept {
        return details_.has_address ? std::optional<std::uint64_t>(details_.address) : std::nullopt;
    }
    std::optional<std::int32_t> os_status() const noexcept {
        return details_.has_os_status ? std::optional<std::int32_t>(details_.os_status) : std::nullopt;
    }
    // The bytes of the instruction the failure is about; instruction_length() of them are valid.
    const std::uint8_t* instruction() const noexcept { return details_.instruction; }
    std::size_t instruction_length() const noexcept { return details_.instruction_length; }
    // The name of the strategy that failed; empty if no strategy was involved.
    const char* strategy() const noexcept { return details_.strategy; }
    const sidestep_error& details() const noexcept { return details_; }

private:
    sidestep_error details_;
};

// A value of type T, or the error that prevented it.
template <typename T>
class [[nodiscard]] result {
public:
    result(T value) noexcept(std::is_nothrow_move_constructible_v<T>)
        : state_(std::in_place_index<0>, std::move(value)) {}
    result(sidestep::error failure) noexcept : state_(std::in_place_index<1>, failure) {}

    bool has_value() const noexcept { return state_.index() == 0; }
    explicit operator bool() const noexcept { return has_value(); }

    T& value() & noexcept { return *checked_value(); }
    const T& value() const& noexcept { return *checked_value(); }
    T&& value() && noexcept { return std::move(*checked_value()); }
    T& operator*() & noexcept { return value(); }
    const T& operator*() const& noexcept { return value(); }
    T&& operator*() && noexcept { return std::move(*checked_value()); }
    T* operator->() noexcept { return checked_value(); }
    const T* operator->() const noexcept { return checked_value(); }

    const sidestep::error& error() const noexcept {
        const auto* failure = std::get_if<1>(&state_);
        if (failure == nullptr)
            std::terminate();
        return *failure;
    }

private:
    T* checked_value() noexcept {
        auto* value = std::get_if<0>(&state_);
        if (value == nullptr)
            std::terminate();
        return value;
    }
    const T* checked_value() const noexcept {
        const auto* value = std::get_if<0>(&state_);
        if (value == nullptr)
            std::terminate();
        return value;
    }

    std::variant<T, sidestep::error> state_;
};

// Success, or the error that prevented it.
template <>
class [[nodiscard]] result<void> {
public:
    result() noexcept = default;
    result(sidestep::error failure) noexcept : failure_(failure) {}

    bool has_value() const noexcept { return !failure_.has_value(); }
    explicit operator bool() const noexcept { return has_value(); }

    const sidestep::error& error() const noexcept {
        if (!failure_.has_value())
            std::terminate();
        return *failure_;
    }

private:
    std::optional<sidestep::error> failure_;
};

namespace detail {

inline result<void> finish(sidestep_status status, const sidestep_error& details) noexcept {
    if (status == SIDESTEP_OK)
        return {};
    return error(details);
}

inline error failure(sidestep_status status) noexcept {
    sidestep_error details{};
    details.status = status;
    return error(details);
}

template <typename Callback>
void call_callback(sidestep_context* context, void* user_data) noexcept {
    (*static_cast<Callback*>(user_data))(*context);
}

template <typename Callback>
void destroy_callback(void* user_data) noexcept {
    delete static_cast<Callback*>(user_data);
}

}  // namespace detail

// A detour hook on a function of type F, such as `decltype(&CreateFileW)`.
//
// Declare it as a global or a static: it is constant-initialised, so it needs no constructor call at run time.
// It must stay at the same address while a transaction or plan refers to it or the hook is installed.
template <typename F>
class detour {
    static_assert(std::is_pointer_v<F> && std::is_function_v<std::remove_pointer_t<F>>,
                  "sidestep::detour takes a function pointer type, such as decltype(&CreateFileW)");

public:
    constexpr detour() noexcept : handle_{} {}
    detour(const detour&) = delete;
    detour& operator=(const detour&) = delete;

    // The original code of the hooked function, or nullptr if the detour has never been installed.
    // It is set before the target is patched, so inside the detour function it is never nullptr.
    F original() const noexcept { return reinterpret_cast<F>(sidestep_detour_original(&handle_)); }

    // Makes calls to the target run the original code, with one atomic write.
    result<void> pause() noexcept {
        sidestep_error details;
        return detail::finish(sidestep_detour_pause(&handle_, &details), details);
    }
    // Makes calls to the target run the detour function again.
    result<void> resume() noexcept {
        sidestep_error details;
        return detail::finish(sidestep_detour_resume(&handle_, &details), details);
    }
    bool is_installed() const noexcept { return sidestep_detour_is_installed(&handle_); }
    bool is_paused() const noexcept { return sidestep_detour_is_paused(&handle_); }

    sidestep_detour* handle() noexcept { return &handle_; }

private:
    sidestep_detour handle_;
};

// A context hook, with the same storage rules as sidestep::detour.
class context_hook {
public:
    constexpr context_hook() noexcept : handle_{} {}
    context_hook(const context_hook&) = delete;
    context_hook& operator=(const context_hook&) = delete;

    // Makes threads that reach the target skip the callback, with one atomic write.
    result<void> pause() noexcept {
        sidestep_error details;
        return detail::finish(sidestep_context_hook_pause(&handle_, &details), details);
    }
    // Makes threads that reach the target run the callback again.
    result<void> resume() noexcept {
        sidestep_error details;
        return detail::finish(sidestep_context_hook_resume(&handle_, &details), details);
    }
    bool is_installed() const noexcept { return sidestep_context_hook_is_installed(&handle_); }
    bool is_paused() const noexcept { return sidestep_context_hook_is_paused(&handle_); }

    sidestep_context_hook* handle() noexcept { return &handle_; }

private:
    sidestep_context_hook handle_;
};

// The shape of the patch written at a target.
enum class patch_shape : sidestep_patch_shape {
    architecture_default = SIDESTEP_PATCH_SHAPE_DEFAULT,
    // A 5-byte `jmp rel32` to a stub within 2 GB of the target.
    rel32 = SIDESTEP_PATCH_SHAPE_REL32,
    // A 2-byte `jmp rel8` to a `jmp rel32` in padding before the target, or at the address given with `shape_address`.
    short_jump_to_padding = SIDESTEP_PATCH_SHAPE_SHORT_JUMP_TO_PADDING,
    // A 14-byte absolute jump: the stub may be anywhere.
    absolute14 = SIDESTEP_PATCH_SHAPE_ABSOLUTE14,
    // A 6-byte `jmp [rip+rel32]` through the hook's switch, or through a pointer slot given with `shape_address`.
    indirect_slot = SIDESTEP_PATCH_SHAPE_INDIRECT_SLOT,
};

// Options for installing a detour, set through chained calls: `install_options().max_jumps_followed(0)`.
class install_options {
public:
    install_options& shape(patch_shape shape) noexcept {
        raw_.patch_shape = static_cast<sidestep_patch_shape>(shape);
        return *this;
    }
    // Where the shape puts its padding jump or pointer slot; see `patch_shape_address` in sidestep.h.
    install_options& shape_address(void* address) noexcept {
        raw_.patch_shape_address = address;
        return *this;
    }
    // Follows at most `count` jumps from the given target before hooking; 0 hooks the given address itself.
    // The default is 16.
    install_options& max_jumps_followed(std::uint32_t count) noexcept {
        raw_.flags |= SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED;
        raw_.max_jumps_followed = count;
        return *this;
    }
    // Accepts a target whose overwritten bytes contain a call that is not their last instruction.
    // Use it only when no thread can be inside the callee during the commit.
    install_options& allow_inner_calls() noexcept {
        raw_.flags |= SIDESTEP_INSTALL_ALLOW_INNER_CALLS;
        return *this;
    }
    // Accepts a target whose function's branches could not all be followed, such as JIT code.
    // Use it only when you know that no code jumps into the overwritten bytes.
    install_options& allow_unchecked_branches() noexcept {
        raw_.flags |= SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES;
        return *this;
    }
    const sidestep_install_options& raw() const noexcept { return raw_; }

private:
    sidestep_install_options raw_{sizeof(sidestep_install_options), 0, 0, 0, nullptr};
};

// Options for installing a context hook, set as install_options are.
class context_hook_options {
public:
    context_hook_options& shape(patch_shape shape) noexcept {
        raw_.patch_shape = static_cast<sidestep_patch_shape>(shape);
        return *this;
    }
    // See install_options::shape_address.
    context_hook_options& shape_address(void* address) noexcept {
        raw_.patch_shape_address = address;
        return *this;
    }
    // Follows at most `count` jumps from the given target before hooking. The default is 0.
    context_hook_options& max_jumps_followed(std::uint32_t count) noexcept {
        raw_.flags |= SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED;
        raw_.max_jumps_followed = count;
        return *this;
    }
    // See install_options::allow_inner_calls.
    context_hook_options& allow_inner_calls() noexcept {
        raw_.flags |= SIDESTEP_INSTALL_ALLOW_INNER_CALLS;
        return *this;
    }
    // See install_options::allow_unchecked_branches.
    context_hook_options& allow_unchecked_branches() noexcept {
        raw_.flags |= SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES;
        return *this;
    }
    // Leaves the vector registers out of the saved state, which makes each call cheaper.
    // Use it only if the callback, and everything it calls, leaves every vector register unchanged.
    context_hook_options& without_vector_registers() noexcept {
        raw_.flags |= SIDESTEP_INSTALL_WITHOUT_VECTOR_REGISTERS;
        return *this;
    }
    const sidestep_context_hook_options& raw() const noexcept { return raw_; }

private:
    sidestep_context_hook_options raw_{sizeof(sidestep_context_hook_options), 0, 0, 0, nullptr, nullptr};
};

namespace detail {

inline std::uint32_t milliseconds(std::chrono::milliseconds timeout) noexcept {
    if (timeout.count() <= 0)
        return 0;
    if (timeout.count() >= static_cast<long long>(std::numeric_limits<std::uint32_t>::max()))
        return std::numeric_limits<std::uint32_t>::max();
    return static_cast<std::uint32_t>(timeout.count());
}

inline sidestep_commit_options commit_options(sidestep_protocol protocol) noexcept {
    sidestep_commit_options options{};
    options.size = sizeof options;
    options.protocol = protocol;
    return options;
}

}  // namespace detail

// The thread-safety protocols. Each converts to the options sidestep::plan::commit takes.

// Suspends other threads, moves any thread inside the overwritten bytes to its copy in the trampoline,
// writes, and resumes. Works on every target; the default.
struct suspend_and_relocate {
    sidestep_thread_selection selection = SIDESTEP_THREADS_ALL;
    const std::uint32_t* thread_ids = nullptr;
    std::size_t thread_id_count = 0;

    // Suspends only these threads; the caller guarantees no other thread runs the targets during the commit.
    static suspend_and_relocate only(const std::uint32_t* ids, std::size_t count) noexcept {
        return {SIDESTEP_THREADS_ONLY, ids, count};
    }
    // Suspends every thread except the calling one and these;
    // the caller guarantees the ignored threads do not run the targets during the commit.
    static suspend_and_relocate ignoring(const std::uint32_t* ids, std::size_t count) noexcept {
        return {SIDESTEP_THREADS_IGNORING, ids, count};
    }

    operator sidestep_commit_options() const noexcept {
        sidestep_commit_options options = detail::commit_options(SIDESTEP_PROTOCOL_SUSPEND_AND_RELOCATE);
        options.thread_selection = selection;
        options.thread_ids = thread_ids;
        options.thread_id_count = thread_id_count;
        return options;
    }
};

// Makes threads that reach a target spin on a 2-byte gate while the patch is written.
// Each target's first instruction must be at least 2 bytes long. A zero timeout means the default, 1 second.
struct spin_gate {
    std::chrono::milliseconds timeout{0};

    operator sidestep_commit_options() const noexcept {
        sidestep_commit_options options = detail::commit_options(SIDESTEP_PROTOCOL_SPIN_GATE);
        options.timeout_milliseconds = detail::milliseconds(timeout);
        return options;
    }
};

// Makes threads that reach a target fault on `hlt` and redirects them in a vectored exception handler.
// A zero timeout means the default, 1 second.
struct exception_gate {
    std::chrono::milliseconds timeout{0};

    operator sidestep_commit_options() const noexcept {
        sidestep_commit_options options = detail::commit_options(SIDESTEP_PROTOCOL_EXCEPTION_GATE);
        options.timeout_milliseconds = detail::milliseconds(timeout);
        return options;
    }
};

// Writes each patch in one store, with no gate and no suspended thread.
// The patch may replace only the target's first instruction, and must be at most 8 bytes within one cache line.
// The timeout bounds the wait for threads to leave a padding jump or slot that a removal restores;
// zero means the default, 1 second.
struct atomic_write {
    std::chrono::milliseconds timeout{0};

    operator sidestep_commit_options() const noexcept {
        sidestep_commit_options options = detail::commit_options(SIDESTEP_PROTOCOL_ATOMIC_WRITE);
        options.timeout_milliseconds = detail::milliseconds(timeout);
        return options;
    }
};

// Writes the patches with no coordination. Safe only when no other thread can run the targets.
struct plain_write {
    operator sidestep_commit_options() const noexcept {
        return detail::commit_options(SIDESTEP_PROTOCOL_PLAIN_WRITE);
    }
};

// A prepared transaction: every decision made and every resource allocated, with nothing yet written.
class plan {
public:
    plan(plan&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    plan& operator=(plan&& other) noexcept {
        if (this != &other) {
            sidestep_plan_destroy(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }
    plan(const plan&) = delete;
    plan& operator=(const plan&) = delete;
    ~plan() { sidestep_plan_destroy(handle_); }

    // Writes every patch under suspend_and_relocate on all threads, all or nothing.
    result<void> commit() noexcept {
        sidestep_error details;
        return detail::finish(sidestep_commit(&handle_, nullptr, &details), details);
    }
    // Writes every patch under the given protocol, such as `sidestep::spin_gate{}`, all or nothing.
    // After a failure the plan stays valid() if it can be committed again, for example under another protocol.
    result<void> commit(const sidestep_commit_options& protocol) noexcept {
        sidestep_error details;
        return detail::finish(sidestep_commit(&handle_, &protocol, &details), details);
    }
    // Whether the plan can still be committed.
    bool valid() const noexcept { return handle_ != nullptr; }

private:
    friend class transaction;
    explicit plan(sidestep_plan* handle) noexcept : handle_(handle) {}

    sidestep_plan* handle_;
};

// A set of operations that are planned together and committed together.
class transaction {
public:
    transaction(transaction&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    transaction& operator=(transaction&& other) noexcept {
        if (this != &other) {
            sidestep_transaction_destroy(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }
    transaction(const transaction&) = delete;
    transaction& operator=(const transaction&) = delete;
    ~transaction() { sidestep_transaction_destroy(handle_); }

    // Adds the install of `hook` on `target`, calling `function` in its place.
    template <typename F>
    result<void> install(detour<F>& hook, F target, F function,
                         const install_options& options = install_options()) noexcept {
        return install_at(hook, reinterpret_cast<void*>(target), function, options);
    }
    // Like install, with the target given as an address.
    template <typename F>
    result<void> install_at(detour<F>& hook, void* target, F function,
                            const install_options& options = install_options()) noexcept {
        sidestep_error details;
        return detail::finish(sidestep_install_detour(handle_, hook.handle(), target,
                                                      reinterpret_cast<void*>(function), nullptr, &options.raw(),
                                                      &details),
                              details);
    }

    // Adds the install of `hook` on the instruction at `target`, calling `callback(context&)` there.
    //
    // The callback is copied to the heap and kept for the rest of the process's life once the hook is committed;
    // it is destroyed if the hook is never committed.
    // It must not throw: an exception leaving it calls std::terminate.
    template <typename Callback>
    result<void> install(context_hook& hook, void* target, Callback&& callback,
                         const context_hook_options& options = context_hook_options()) noexcept {
        using stored = std::decay_t<Callback>;
        static_assert(std::is_invocable_v<stored&, context&>, "the callback must be callable as callback(context&)");
        auto* copy = new (std::nothrow) stored(std::forward<Callback>(callback));
        if (copy == nullptr)
            return detail::failure(SIDESTEP_STATUS_NO_MEMORY);
        sidestep_context_hook_options raw = options.raw();
        raw.destroy_user_data = &detail::destroy_callback<stored>;
        sidestep_error details;
        // On failure the library has already destroyed the copy through destroy_user_data.
        return detail::finish(sidestep_install_context_hook(handle_, hook.handle(), target,
                                                            &detail::call_callback<stored>, copy, &raw, &details),
                              details);
    }
    // Adds the install of `hook` on the instruction at `target`, calling `function(context, user_data)` there.
    result<void> install_function(context_hook& hook, void* target, sidestep_context_function function,
                                  void* user_data,
                                  const context_hook_options& options = context_hook_options()) noexcept {
        sidestep_error details;
        return detail::finish(sidestep_install_context_hook(handle_, hook.handle(), target, function, user_data,
                                                            &options.raw(), &details),
                              details);
    }

    // Adds the removal of an installed detour.
    template <typename F>
    result<void> remove(detour<F>& hook) noexcept {
        sidestep_error details;
        return detail::finish(sidestep_remove_detour(handle_, hook.handle(), &details), details);
    }
    // Adds the removal of an installed context hook.
    result<void> remove(context_hook& hook) noexcept {
        sidestep_error details;
        return detail::finish(sidestep_remove_context_hook(handle_, hook.handle(), &details), details);
    }

    // Plans every operation and allocates everything the commit needs.
    // The transaction is used up whether this succeeds or not.
    result<plan> prepare() noexcept {
        sidestep_plan* prepared = nullptr;
        sidestep_error details;
        sidestep_status status = sidestep_prepare(&handle_, &prepared, &details);
        if (status != SIDESTEP_OK)
            return error(details);
        return plan(prepared);
    }

private:
    friend class instance;
    explicit transaction(sidestep_transaction* handle) noexcept : handle_(handle) {}

    sidestep_transaction* handle_;
};

// The shared state of every transaction: the strategies, and the memory pool for stubs and trampolines.
// Keep it for as long as hooks are installed; once it is destroyed, installed hooks can no longer be removed.
class instance {
public:
    // Creates an instance with the built-in strategies.
    // Call it while no other thread is loading or unloading modules, for example during initialisation.
    static result<instance> create() noexcept {
        sidestep_instance* created = nullptr;
        sidestep_error details;
        sidestep_status status = sidestep_instance_create(nullptr, &created, &details);
        if (status != SIDESTEP_OK)
            return error(details);
        return instance(created);
    }

    instance(instance&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    instance& operator=(instance&& other) noexcept {
        if (this != &other) {
            sidestep_instance_destroy(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }
    instance(const instance&) = delete;
    instance& operator=(const instance&) = delete;
    ~instance() { sidestep_instance_destroy(handle_); }

    // Starts an empty transaction, which must not outlive the instance.
    result<sidestep::transaction> transaction() noexcept {
        sidestep_transaction* created = nullptr;
        sidestep_error details;
        sidestep_status status = sidestep_transaction_create(handle_, &created, &details);
        if (status != SIDESTEP_OK)
            return error(details);
        return sidestep::transaction(created);
    }

private:
    explicit instance(sidestep_instance* handle) noexcept : handle_(handle) {}

    sidestep_instance* handle_;
};

static_assert(sizeof(detour<void (*)()>) == sizeof(sidestep_detour));
static_assert(sizeof(context_hook) == sizeof(sidestep_context_hook));

}  // namespace sidestep

#endif  // SIDESTEP_HPP
