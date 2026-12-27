// Tests of sidestep's C interface, called from tests/c.rs.
// Each test returns 0 when it passes, or the line of the first check that failed.

#include <sidestep.h>
#include <string.h>

#define CHECK(condition)  \
    do {                  \
        if (!(condition)) \
            return __LINE__; \
    } while (0)

typedef int (*binary_function)(int, int);

static sidestep_instance *instance(void) {
    static sidestep_instance *created;
    if (created == NULL && sidestep_instance_create(NULL, &created, NULL) != SIDESTEP_OK)
        return NULL;
    return created;
}

static sidestep_status commit_with(sidestep_transaction *transaction, const sidestep_commit_options *options) {
    sidestep_plan *plan;
    sidestep_status status = sidestep_prepare(&transaction, &plan, NULL);
    if (status != SIDESTEP_OK)
        return status;
    status = sidestep_commit(&plan, options, NULL);
    sidestep_plan_destroy(plan);
    return status;
}

static sidestep_detour add_detour;
static binary_function add_original;

static int add_times_ten(int a, int b) {
    return add_original(a, b) * 10;
}

int sidestep_c_test_detour(binary_function target) {
    sidestep_transaction *transaction;
    CHECK(instance() != NULL);
    CHECK(!sidestep_detour_is_installed(&add_detour));
    CHECK(sidestep_detour_original(&add_detour) == NULL);

    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_detour(transaction, &add_detour, (void *)target, (void *)add_times_ten,
                                  (void **)&add_original, NULL, NULL) == SIDESTEP_OK);
    CHECK(commit_with(transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_detour_is_installed(&add_detour));
    CHECK((void *)add_original == sidestep_detour_original(&add_detour));
    CHECK(target(2, 3) == 50);

    CHECK(sidestep_detour_pause(&add_detour, NULL) == SIDESTEP_OK);
    CHECK(sidestep_detour_is_paused(&add_detour));
    CHECK(target(2, 3) == 5);
    CHECK(sidestep_detour_resume(&add_detour, NULL) == SIDESTEP_OK);
    CHECK(target(2, 3) == 50);

    // Installing a hook that is already installed fails when the transaction is prepared.
    sidestep_plan *plan = NULL;
    sidestep_error error;
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_detour(transaction, &add_detour, (void *)target, (void *)add_times_ten, NULL, NULL, NULL)
          == SIDESTEP_OK);
    CHECK(sidestep_prepare(&transaction, &plan, &error) == SIDESTEP_STATUS_HOOK_STATE);
    CHECK(transaction == NULL && plan == NULL);
    CHECK(error.status == SIDESTEP_STATUS_HOOK_STATE && error.has_address);

    sidestep_commit_options plain = {.size = sizeof plain, .protocol = SIDESTEP_PROTOCOL_PLAIN_WRITE};
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_remove_detour(transaction, &add_detour, NULL) == SIDESTEP_OK);
    CHECK(commit_with(transaction, &plain) == SIDESTEP_OK);
    CHECK(!sidestep_detour_is_installed(&add_detour));
    CHECK(target(2, 3) == 5);
    CHECK(add_original(2, 3) == 5);

    // The target's 5-byte first instruction takes the whole jump, so AtomicWrite writes it in one store.
    sidestep_commit_options atomic = {
        .size = sizeof atomic,
        .protocol = SIDESTEP_PROTOCOL_ATOMIC_WRITE,
        .timeout_milliseconds = 200,
    };
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_detour(transaction, &add_detour, (void *)target, (void *)add_times_ten,
                                  (void **)&add_original, NULL, NULL) == SIDESTEP_OK);
    CHECK(commit_with(transaction, &atomic) == SIDESTEP_OK);
    CHECK(target(2, 3) == 50);
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_remove_detour(transaction, &add_detour, NULL) == SIDESTEP_OK);
    CHECK(commit_with(transaction, &atomic) == SIDESTEP_OK);
    CHECK(target(2, 3) == 5);
    return 0;
}

int sidestep_c_test_rejected_arguments(binary_function target) {
    static sidestep_detour detour;
    sidestep_transaction *transaction;
    sidestep_error error;
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);

    sidestep_install_options unknown_flag = {.size = sizeof unknown_flag, .flags = 0x100};
    CHECK(sidestep_install_detour(transaction, &detour, (void *)target, (void *)add_times_ten, NULL, &unknown_flag,
                                  &error) == SIDESTEP_STATUS_INVALID_ARGUMENT);
    CHECK(error.status == SIDESTEP_STATUS_INVALID_ARGUMENT);

    sidestep_install_options too_large = {.size = sizeof too_large + 4};
    CHECK(sidestep_install_detour(transaction, &detour, (void *)target, (void *)add_times_ten, NULL, &too_large, NULL)
          == SIDESTEP_STATUS_INVALID_ARGUMENT);
    CHECK(sidestep_install_detour(transaction, &detour, (void *)target, NULL, NULL, NULL, NULL)
          == SIDESTEP_STATUS_INVALID_ARGUMENT);
    CHECK(sidestep_install_detour(transaction, NULL, (void *)target, (void *)add_times_ten, NULL, NULL, NULL)
          == SIDESTEP_STATUS_INVALID_ARGUMENT);

    // The rejected installs left the transaction empty, so its plan writes nothing.
    sidestep_install_options no_jumps = {
        .size = sizeof no_jumps,
        .flags = SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED,
        .patch_shape = SIDESTEP_PATCH_SHAPE_REL32,
        .max_jumps_followed = 0,
    };
    CHECK(sidestep_install_detour(transaction, &detour, (void *)target, (void *)add_times_ten, NULL, &no_jumps, NULL)
          == SIDESTEP_OK);
    sidestep_plan *plan;
    CHECK(sidestep_prepare(&transaction, &plan, NULL) == SIDESTEP_OK);

    // Options the protocol does not use are rejected, and the plan is left for another try.
    sidestep_commit_options timed_plain_write = {
        .size = sizeof timed_plain_write,
        .protocol = SIDESTEP_PROTOCOL_PLAIN_WRITE,
        .timeout_milliseconds = 10,
    };
    CHECK(sidestep_commit(&plan, &timed_plain_write, &error) == SIDESTEP_STATUS_INVALID_ARGUMENT);
    CHECK(plan != NULL);
    sidestep_plan_destroy(plan);
    CHECK(!sidestep_detour_is_installed(&detour));
    CHECK(target(2, 3) == 5);

    CHECK(strcmp(sidestep_status_description(SIDESTEP_STATUS_TIMEOUT), "timed out") == 0);
    CHECK(strcmp(sidestep_status_description(-1), "unknown status") == 0);
    return 0;
}

typedef struct counter {
    int calls;
    int destroyed;
} counter;

static void count_and_scale_rdx(sidestep_context *context, void *user_data) {
    ((counter *)user_data)->calls += 1;
    context->rdx *= 10;
}

static void count_destroy(void *user_data) {
    ((counter *)user_data)->destroyed += 1;
}

// `target` returns a + b + 16, and `site` is the instruction that adds b.
int sidestep_c_test_context_hook(binary_function target, void *site) {
    static sidestep_context_hook hook;
    static counter committed;
    counter abandoned = {0};
    counter rejected = {0};
    sidestep_transaction *transaction;
    sidestep_context_hook_options options = {.size = sizeof options, .destroy_user_data = count_destroy};

    // A plan freed without a commit releases its user data.
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_context_hook(transaction, &hook, site, count_and_scale_rdx, &abandoned, &options, NULL)
          == SIDESTEP_OK);
    sidestep_plan *plan;
    CHECK(sidestep_prepare(&transaction, &plan, NULL) == SIDESTEP_OK);
    CHECK(abandoned.destroyed == 0);
    sidestep_plan_destroy(plan);
    CHECK(abandoned.destroyed == 1 && abandoned.calls == 0);

    // A rejected install releases its user data at once.
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_context_hook(transaction, &hook, site, NULL, &rejected, &options, NULL)
          == SIDESTEP_STATUS_INVALID_ARGUMENT);
    CHECK(rejected.destroyed == 1);

    // A committed hook keeps its user data for good, even after removal.
    CHECK(sidestep_install_context_hook(transaction, &hook, site, count_and_scale_rdx, &committed, &options, NULL)
          == SIDESTEP_OK);
    CHECK(commit_with(transaction, NULL) == SIDESTEP_OK);
    CHECK(target(1, 2) == 1 + 20 + 16);
    CHECK(committed.calls == 1);

    CHECK(sidestep_context_hook_pause(&hook, NULL) == SIDESTEP_OK);
    CHECK(target(1, 2) == 1 + 2 + 16);
    CHECK(sidestep_context_hook_resume(&hook, NULL) == SIDESTEP_OK);
    CHECK(target(1, 2) == 1 + 20 + 16);

    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_remove_context_hook(transaction, &hook, NULL) == SIDESTEP_OK);
    CHECK(commit_with(transaction, NULL) == SIDESTEP_OK);
    CHECK(target(1, 2) == 1 + 2 + 16);
    CHECK(committed.calls == 2 && committed.destroyed == 0);
    return 0;
}

static void set_xmm1(sidestep_context *context, void *user_data) {
    uint8_t value[16];
    memset(value, 0, sizeof value);
    memcpy(value, user_data, sizeof(uint64_t));
    sidestep_context_set_xmm(context, 1, value);
}

// `target` returns its argument, kept in xmm1 across `site`.
int sidestep_c_test_vector_registers(uint64_t (*target)(uint64_t), void *site) {
    static sidestep_context_hook hook;
    static uint64_t replacement = 0x1122334455667788;
    sidestep_transaction *transaction;
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_context_hook(transaction, &hook, site, set_xmm1, &replacement, NULL, NULL) == SIDESTEP_OK);
    CHECK(commit_with(transaction, NULL) == SIDESTEP_OK);
    CHECK(target(7) == replacement);
    return 0;
}

int sidestep_c_test_context_accessors(void) {
    sidestep_context context;
    uint8_t value[16];
    memset(&context, 0, sizeof context);
    // Without saved vector state there are no registers to read.
    CHECK(sidestep_context_get_xmm(&context, 0, value) == SIDESTEP_STATUS_INVALID_ARGUMENT);
    CHECK(sizeof(sidestep_context) == 19 * 8);
    CHECK(sizeof(sidestep_detour) == 64 && sizeof(sidestep_context_hook) == 64);
    return 0;
}

static sidestep_detour padded_detour;
static binary_function padded_original;
static int padded_times_ten(int a, int b) {
    return padded_original(a, b) * 10;
}

static sidestep_detour switch_detour;
static binary_function switch_original;
static int switch_times_ten(int a, int b) {
    return switch_original(a, b) * 10;
}

// `padded` has 8 bytes of int3 before it; `through_switch` starts with at least 6 bytes of plain instructions.
int sidestep_c_test_patch_shapes(binary_function padded, binary_function through_switch) {
    sidestep_transaction *transaction;
    sidestep_plan *plan;
    unsigned char *padding = (unsigned char *)padded - 5;

    sidestep_install_options short_jump = {
        .size = sizeof short_jump,
        .patch_shape = SIDESTEP_PATCH_SHAPE_SHORT_JUMP_TO_PADDING,
        .patch_shape_address = padding,
    };
    sidestep_install_options indirect = {.size = sizeof indirect, .patch_shape = SIDESTEP_PATCH_SHAPE_INDIRECT_SLOT};
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_detour(transaction, &padded_detour, (void *)padded, (void *)padded_times_ten,
                                  (void **)&padded_original, &short_jump, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_detour(transaction, &switch_detour, (void *)through_switch, (void *)switch_times_ten,
                                  (void **)&switch_original, &indirect, NULL) == SIDESTEP_OK);
    CHECK(commit_with(transaction, NULL) == SIDESTEP_OK);
    CHECK(padding[0] == 0xE9);
    CHECK(padded(2, 3) == 50 && through_switch(2, 3) == 50);

    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_remove_detour(transaction, &padded_detour, NULL) == SIDESTEP_OK);
    CHECK(sidestep_remove_detour(transaction, &switch_detour, NULL) == SIDESTEP_OK);
    CHECK(commit_with(transaction, NULL) == SIDESTEP_OK);
    CHECK(padded(2, 3) == 5 && through_switch(2, 3) == 5);
    for (int index = 0; index < 5; index++)
        CHECK(padding[index] == 0xCC);

    // A shape that takes no address refuses one when the transaction is prepared,
    // and an unknown shape is refused at once.
    sidestep_install_options rel32_with_address = {
        .size = sizeof rel32_with_address,
        .patch_shape = SIDESTEP_PATCH_SHAPE_REL32,
        .patch_shape_address = padding,
    };
    sidestep_install_options unknown_shape = {.size = sizeof unknown_shape, .patch_shape = 99};
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_detour(transaction, &padded_detour, (void *)padded, (void *)padded_times_ten, NULL,
                                  &unknown_shape, NULL) == SIDESTEP_STATUS_INVALID_ARGUMENT);
    CHECK(sidestep_install_detour(transaction, &padded_detour, (void *)padded, (void *)padded_times_ten, NULL,
                                  &rel32_with_address, NULL) == SIDESTEP_OK);
    CHECK(sidestep_prepare(&transaction, &plan, NULL) == SIDESTEP_STATUS_INVALID_ARGUMENT);
    CHECK(strcmp(sidestep_status_description(SIDESTEP_STATUS_NO_PADDING), "no usable padding near the target") == 0);
    return 0;
}

// `committed_by_spin_gate` is a function the spin gate's own commit calls, such as ntdll's NtGetContextThread.
int sidestep_c_test_checks(binary_function target, void *committed_by_spin_gate) {
    static sidestep_detour detour;
    sidestep_transaction *transaction;
    sidestep_plan *plan;
    sidestep_error error;

    // The spin gate refuses the target before writing anything, and leaves the plan for another protocol.
    sidestep_commit_options spin_gate = {.size = sizeof spin_gate, .protocol = SIDESTEP_PROTOCOL_SPIN_GATE};
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_detour(transaction, &detour, committed_by_spin_gate, (void *)add_times_ten, NULL, NULL,
                                  NULL) == SIDESTEP_OK);
    CHECK(sidestep_prepare(&transaction, &plan, NULL) == SIDESTEP_OK);
    CHECK(sidestep_commit(&plan, &spin_gate, &error) == SIDESTEP_STATUS_USED_BY_COMMIT);
    CHECK(error.has_address && error.address == (uint64_t)(uintptr_t)committed_by_spin_gate);
    CHECK(plan != NULL);
    sidestep_plan_destroy(plan);
    CHECK(!sidestep_detour_is_installed(&detour));

    // The flag that accepts unchecked branches is known to both install functions.
    sidestep_install_options unchecked = {.size = sizeof unchecked, .flags = SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES};
    CHECK(sidestep_transaction_create(instance(), &transaction, NULL) == SIDESTEP_OK);
    CHECK(sidestep_install_detour(transaction, &detour, (void *)target, (void *)add_times_ten, NULL, &unchecked, NULL)
          == SIDESTEP_OK);
    CHECK(sidestep_prepare(&transaction, &plan, NULL) == SIDESTEP_OK);
    sidestep_plan_destroy(plan);

    CHECK(strcmp(sidestep_status_description(SIDESTEP_STATUS_BRANCH_INTO_PATCH),
                 "a branch in the function lands inside the overwritten bytes") == 0);
    CHECK(strcmp(sidestep_status_description(SIDESTEP_STATUS_UNCHECKED_BRANCHES),
                 "the function's branches could not all be followed") == 0);
    CHECK(strcmp(sidestep_status_description(SIDESTEP_STATUS_EXCEPTION_DISPATCH),
                 "the system runs the target while dispatching exceptions") == 0);
    CHECK(strcmp(sidestep_status_description(SIDESTEP_STATUS_USED_BY_COMMIT),
                 "the commit runs the target while it is gated") == 0);
    CHECK(SIDESTEP_STATUS_UNKNOWN == 16);
    return 0;
}
