// A C program that links sidestep's static library, for the test that the library has no panic code.
#include <sidestep.h>
#include <stdio.h>

int main(void) {
    sidestep_instance *instance;
    sidestep_transaction *transaction;
    sidestep_plan *plan;
    sidestep_error error;
    if (sidestep_instance_create(NULL, &instance, &error) != SIDESTEP_OK) return 1;
    if (sidestep_transaction_create(instance, &transaction, NULL) != SIDESTEP_OK) return 2;
    if (sidestep_prepare(&transaction, &plan, NULL) != SIDESTEP_OK) return 3;
    if (sidestep_commit(&plan, NULL, NULL) != SIDESTEP_OK) return 4;
    sidestep_instance_destroy(instance);
    printf("ok\n");
    return 0;
}
