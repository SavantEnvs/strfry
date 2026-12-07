// libFuzzer harness for the negentropy set-reconciliation protocol (external/negentropy),
// the parser strfry's relay runs on every NEG-OPEN / NEG-MSG payload (RelayNegentropy.cpp).
//
// Input layout: byte 0 selects the role (bit 0: responder / initiator) and the number of local
// items (bits 1..7); the local items are derived deterministically from the next bytes; the rest
// is the protocol message handed to Negentropy::reconcile(). All state is rebuilt per input.
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "negentropy.h"
#include "negentropy/storage/Vector.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return -1;
    bool initiator = data[0] & 1;
    size_t nItems = data[0] >> 1;
    uint8_t salt = data[1];
    data += 2; size -= 2;

    negentropy::storage::Vector storage;
    for (size_t i = 0; i < nItems; i++) {
        uint8_t id[32];
        for (size_t j = 0; j < 32; j++) id[j] = (uint8_t)(i * 37 + j * 11 + salt);
        storage.insert(1000 + i * (1 + (salt & 7)), std::string_view((const char *)id, sizeof(id)));
    }
    storage.seal();

    std::string_view msg((const char *)data, size);
    try {
        Negentropy<negentropy::storage::Vector> ne(storage, 0);
        if (initiator) {
            (void)ne.initiate();
            std::vector<std::string> have, need;
            (void)ne.reconcile(msg, have, need);
        } else {
            (void)ne.reconcile(msg);
        }
    } catch (const std::exception &) {
        // negentropy::err / std::runtime_error: the library rejected the message.
    }
    return 0;
}
