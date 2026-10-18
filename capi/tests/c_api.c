/* Build it against the generated header and the static library to check that they work together:
 *   cbindgen --config capi/cbindgen.toml --crate rpgmard-capi --output <dir>/rpgmard.h
 *   cargo build -p rpgmard-capi
 *   cc -std=c11 -Wall -Wextra -I<dir> capi/tests/c_api.c target/debug/librpgmard.a <system libs> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rpgmard.h"

#define CHECK(condition)                                                                                               \
    do {                                                                                                               \
        if (!(condition)) {                                                                                            \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition);                              \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

static int round_trip(uint32_t engine) {
    RpgmardArchiveEntry entries[] = {
        {.path = (const uint8_t*)"Graphics\\a.png", .path_len = 14, .data = (const uint8_t*)"0123456789", .data_len = 10},
        /* An empty file may come with a NULL pointer. */
        {.path = (const uint8_t*)"empty", .path_len = 5, .data = NULL, .data_len = 0},
    };
    size_t entries_len = sizeof(entries) / sizeof(entries[0]);

    size_t buffer_len = rpgmard_encrypted_buffer_size(entries, entries_len, engine);
    CHECK(buffer_len != 0);

    uint8_t* buffer = malloc(buffer_len);
    CHECK(buffer != NULL);
    CHECK(rpgmard_encrypt(entries, entries_len, engine, buffer, buffer_len) == RPGMARD_STATUS_OK);

    /* The decrypter lives on the stack. */
    RpgmardDecrypter decrypter;
    CHECK(rpgmard_decrypter_init(&decrypter) == RPGMARD_STATUS_OK);
    CHECK(rpgmard_decrypter_start(&decrypter, buffer, buffer_len) == RPGMARD_STATUS_OK);
    CHECK(rpgmard_decrypter_entries_left(&decrypter) == entries_len);

    RpgmardArchiveEntry entry;
    for (size_t index = 0; index < entries_len; index++) {
        CHECK(rpgmard_decrypter_next_entry(&decrypter, &entry));
        CHECK(entry.path_len == entries[index].path_len);
        CHECK(memcmp(entry.path, entries[index].path, entry.path_len) == 0);
        CHECK(entry.data_len == entries[index].data_len);
        CHECK(entry.data_len == 0 || memcmp(entry.data, entries[index].data, entry.data_len) == 0);
    }
    CHECK(!rpgmard_decrypter_next_entry(&decrypter, &entry));

    free(buffer);
    return 0;
}

/* Returns a heap-allocated archive of `entries`, or NULL. The caller frees it. */
static uint8_t* encrypt_entries(const RpgmardArchiveEntry* entries, size_t entries_len, uint32_t engine, size_t* len) {
    *len = rpgmard_encrypted_buffer_size(entries, entries_len, engine);
    uint8_t* buffer = malloc(*len);
    if (buffer == NULL || rpgmard_encrypt(entries, entries_len, engine, buffer, *len) != RPGMARD_STATUS_OK) {
        free(buffer);
        return NULL;
    }
    return buffer;
}

int main(void) {
    CHECK(round_trip(RPGMARD_ENGINE_OLDER) == 0);
    CHECK(round_trip(RPGMARD_ENGINE_VXACE) == 0);

    /* Errors. */
    RpgmardArchiveEntry entry = {0};
    CHECK(rpgmard_encrypted_buffer_size(&entry, 1, 2) == 0);
    CHECK(rpgmard_encrypt(&entry, 1, 2, (uint8_t[1]){0}, 1) == RPGMARD_STATUS_INVALID_ENGINE);

    /* Extensions and paths. */
    CHECK(rpgmard_engine_from_extension((const uint8_t*)"rgss2a", 6) == RPGMARD_ENGINE_OLDER);
    CHECK(rpgmard_engine_from_extension((const uint8_t*)"zip", 3) == 0);
    CHECK(rpgmard_entry_path_is_safe((const uint8_t*)"../escape", 9) == false);
    CHECK(rpgmard_entry_path_is_safe((const uint8_t*)"Data\\a.rvdata2", 14) == true);

    uint8_t garbage[8] = {0};
    RpgmardDecrypter decrypter;
    CHECK(rpgmard_decrypter_init(&decrypter) == RPGMARD_STATUS_OK);
    CHECK(rpgmard_decrypter_start(&decrypter, garbage, sizeof(garbage)) == RPGMARD_STATUS_INVALID_HEADER);
    CHECK(!rpgmard_decrypter_next_entry(&decrypter, &entry));
    CHECK(strlen(rpgmard_status_message(RPGMARD_STATUS_INVALID_HEADER)) > 0);

    /* A non-UTF-8 extension is not an engine, and an empty path is never safe. */
    CHECK(rpgmard_engine_from_extension((const uint8_t*)"\xff", 1) == 0);
    CHECK(!rpgmard_entry_path_is_safe(NULL, 0));

    /* Starting again replaces the archive, and a null out-pointer takes nothing. */
    RpgmardArchiveEntry first_entries[] = {
        {.path = (const uint8_t*)"a", .path_len = 1, .data = (const uint8_t*)"1", .data_len = 1},
        {.path = (const uint8_t*)"b", .path_len = 1, .data = (const uint8_t*)"2", .data_len = 1},
    };
    RpgmardArchiveEntry second_entry = {.path = (const uint8_t*)"c", .path_len = 1, .data = (const uint8_t*)"3", .data_len = 1};

    size_t first_len = 0;
    size_t second_len = 0;
    uint8_t* first = encrypt_entries(first_entries, 2, RPGMARD_ENGINE_VXACE, &first_len);
    uint8_t* second = encrypt_entries(&second_entry, 1, RPGMARD_ENGINE_OLDER, &second_len);
    CHECK(first != NULL && second != NULL);

    RpgmardDecrypter restart;
    CHECK(rpgmard_decrypter_init(&restart) == RPGMARD_STATUS_OK);
    CHECK(rpgmard_decrypter_start(&restart, first, first_len) == RPGMARD_STATUS_OK);
    CHECK(rpgmard_decrypter_entries_left(&restart) == 2);
    CHECK(rpgmard_decrypter_start(&restart, second, second_len) == RPGMARD_STATUS_OK);
    CHECK(rpgmard_decrypter_entries_left(&restart) == 1);
    CHECK(!rpgmard_decrypter_next_entry(&restart, NULL));
    CHECK(rpgmard_decrypter_entries_left(&restart) == 1);
    CHECK(rpgmard_decrypter_next_entry(&restart, &entry));
    CHECK(entry.path_len == 1 && entry.path[0] == 'c');
    CHECK(entry.data_len == 1 && entry.data[0] == '3');
    CHECK(!rpgmard_decrypter_next_entry(&restart, &entry));

    free(first);
    free(second);

    puts("ok");
    return 0;
}
