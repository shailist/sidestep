// Tests of sidestep's C++ wrapper, called from tests/cpp.rs.
// Each test returns 0 when it passes, or the line of the first check that failed.

#include <sidestep.hpp>

#include <cstdint>
#include <memory>

#define CHECK(condition)     \
    do {                     \
        if (!(condition))    \
            return __LINE__; \
    } while (0)

namespace {

using binary = int (*)(int, int);

sidestep::instance* hooks() {
    static sidestep::result<sidestep::instance> created = sidestep::instance::create();
    return created ? &*created : nullptr;
}

sidestep::detour<binary> add_detour;

int add_times_ten(int a, int b) {
    return add_detour.original()(a, b) * 10;
}

sidestep::detour<binary> padded_detour;

int padded_times_ten(int a, int b) {
    return padded_detour.original()(a, b) * 10;
}

}  // namespace

extern "C" int sidestep_cpp_test_detour(binary target) {
    CHECK(hooks() != nullptr);
    CHECK(add_detour.original() == nullptr);
    {
        auto transaction = hooks()->transaction();
        CHECK(transaction);
        CHECK(transaction->install(add_detour, target, &add_times_ten, sidestep::install_options().shape(sidestep::patch_shape::rel32)));
        auto plan = transaction->prepare();
        CHECK(plan);
        CHECK(plan->commit(sidestep::spin_gate{std::chrono::milliseconds(500)}));
        CHECK(!plan->valid());
    }
    CHECK(add_detour.is_installed());
    CHECK(target(2, 3) == 50);
    CHECK(add_detour.pause());
    CHECK(target(2, 3) == 5);
    CHECK(add_detour.resume());

    // A second install of an installed hook fails, with the details of where.
    {
        auto transaction = hooks()->transaction();
        CHECK(transaction->install(add_detour, target, &add_times_ten));
        auto plan = transaction->prepare();
        CHECK(!plan);
        CHECK(plan.error().status() == SIDESTEP_STATUS_HOOK_STATE);
        CHECK(plan.error().address().has_value());
    }

    {
        auto transaction = hooks()->transaction();
        CHECK(transaction->remove(add_detour));
        auto plan = transaction->prepare();
        CHECK(plan && plan->commit(sidestep::exception_gate{}));
    }
    CHECK(!add_detour.is_installed());
    CHECK(target(2, 3) == 5);
    CHECK(add_detour.original()(2, 3) == 5);

    // The target's 5-byte first instruction takes the whole jump, so atomic_write writes it in one store.
    for (bool install : {true, false}) {
        auto transaction = hooks()->transaction();
        CHECK(install ? transaction->install(add_detour, target, &add_times_ten) : transaction->remove(add_detour));
        auto plan = transaction->prepare();
        CHECK(plan && plan->commit(sidestep::atomic_write{}));
        CHECK(target(2, 3) == (install ? 50 : 5));
    }
    return 0;
}

// `target` returns a + b + 16, and `site` is the instruction that adds b.
extern "C" int sidestep_cpp_test_lambda(binary target, void* site) {
    static sidestep::context_hook hook;
    auto calls = std::make_shared<int>(0);
    auto scale_rdx = [calls](sidestep::context& context) {
        *calls += 1;
        context.rdx *= 10;
    };

    // A plan destroyed without a commit destroys its copy of the lambda.
    {
        auto transaction = hooks()->transaction();
        CHECK(transaction->install(hook, site, scale_rdx));
        CHECK(calls.use_count() == 3);
        auto plan = transaction->prepare();
        CHECK(plan);
    }
    CHECK(calls.use_count() == 2);

    // A rejected install destroys its copy at once.
    {
        auto transaction = hooks()->transaction();
        auto rejected = transaction->install(hook, nullptr, scale_rdx);
        CHECK(!rejected && rejected.error().status() == SIDESTEP_STATUS_INVALID_ARGUMENT);
        CHECK(calls.use_count() == 2);
    }

    // A committed hook keeps its copy for good, even after removal.
    {
        auto transaction = hooks()->transaction();
        CHECK(transaction->install(hook, site, scale_rdx, sidestep::context_hook_options().without_vector_registers()));
        auto plan = transaction->prepare();
        CHECK(plan && plan->commit());
    }
    CHECK(target(1, 2) == 1 + 20 + 16);
    CHECK(*calls == 1);
    {
        auto transaction = hooks()->transaction();
        CHECK(transaction->remove(hook));
        auto plan = transaction->prepare();
        CHECK(plan && plan->commit(sidestep::suspend_and_relocate{}));
    }
    CHECK(target(1, 2) == 1 + 2 + 16);
    CHECK(calls.use_count() == 3);
    return 0;
}

extern "C" int sidestep_cpp_test_results(void) {
    sidestep::result<int> value = 7;
    CHECK(value && *value == 7);
    sidestep_error details{};
    details.status = SIDESTEP_STATUS_TIMEOUT;
    sidestep::result<int> failure = sidestep::error(details);
    CHECK(!failure && failure.error().status() == SIDESTEP_STATUS_TIMEOUT);
    CHECK(!failure.error().address().has_value());
    CHECK(failure.error().strategy()[0] == '\0');

    // A moved-from transaction is empty, and the library reports its use as an invalid argument.
    auto transaction = hooks()->transaction();
    CHECK(transaction);
    sidestep::transaction moved = std::move(*transaction);
    auto plan = transaction->prepare();
    CHECK(!plan && plan.error().status() == SIDESTEP_STATUS_INVALID_ARGUMENT);
    return 0;
}

// `padded` has 8 bytes of int3 before it.
extern "C" int sidestep_cpp_test_padding(binary padded) {
    auto padding = reinterpret_cast<unsigned char*>(padded) - 5;
    {
        auto transaction = hooks()->transaction();
        CHECK(transaction);
        auto options = sidestep::install_options()
                           .shape(sidestep::patch_shape::short_jump_to_padding)
                           .shape_address(padding);
        CHECK(transaction->install(padded_detour, padded, &padded_times_ten, options));
        auto plan = transaction->prepare();
        CHECK(plan && plan->commit(sidestep::suspend_and_relocate{}));
    }
    CHECK(padding[0] == 0xE9);
    CHECK(padded(2, 3) == 50);
    {
        auto transaction = hooks()->transaction();
        CHECK(transaction && transaction->remove(padded_detour));
        auto plan = transaction->prepare();
        CHECK(plan && plan->commit(sidestep::suspend_and_relocate{}));
    }
    CHECK(padded(2, 3) == 5);
    CHECK(padding[0] == 0xCC && padding[4] == 0xCC);

    // The option that accepts unchecked branches sets its flag on both option classes.
    CHECK(sidestep::install_options().allow_unchecked_branches().raw().flags == SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES);
    CHECK(sidestep::context_hook_options().allow_unchecked_branches().raw().flags
          == SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES);
    return 0;
}
