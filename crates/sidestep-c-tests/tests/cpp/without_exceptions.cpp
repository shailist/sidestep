// Compiled with exceptions disabled, to check that the wrapper does not need them.

#if defined(_CPPUNWIND)
#error "this file must be compiled with exception handling disabled"
#endif

#include <sidestep.hpp>

namespace {
sidestep::detour<int (*)(int, int)> unused_detour;
sidestep::context_hook unused_hook;
}  // namespace

extern "C" int sidestep_cpp_compiles_without_exceptions(void* target) {
    auto instance = sidestep::instance::create();
    if (!instance)
        return 1;
    auto transaction = instance->transaction();
    if (!transaction)
        return 2;
    auto detoured = transaction->install_at(unused_detour, target, unused_detour.original());
    auto hooked = transaction->install(unused_hook, target, [](sidestep::context& context) { context.rax = 0; });
    return detoured && hooked ? 0 : 3;
}
