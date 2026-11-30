#ifndef NM_MONITOR_BATCH_H
#define NM_MONITOR_BATCH_H
#include "nm_esp.h"

typedef struct {
    uint64_t *ids; /* Borrowed writable buffer of capacity IDs. */
    size_t capacity, count;
} nm_monitor_batch_receipt;

/* Borrowed config/model. Returns an owned empty .NET monitoring payload for the
 * data batcher and status-alert codec. No storage access or model mutations. */
yyjson_mut_doc *nm_monitor_batch_payload(const nm_esp_config *config, const nm_model *model);
/* Synchronous bounded publication of a borrowed immutable/COW model view.
 * Combines monitor chunks according to exact encoded wire size, independently
 * of backing-store block/segment sizes. proceed/context are borrowed, may be
 * NULL, and are never retained. samples_only omits hosts without selected
 * readings. Publish acceptance does not acknowledge samples. */
bool nm_monitor_batch_send(const nm_esp_config *config, esp_mqtt_client_handle_t client,
                           const nm_model *model, bool samples_only, bool (*proceed)(void *),
                           void *context);
/* Publish at most one sample message. Replace the receipt with its exact IDs
 * only on accepted publication; leave it intact when there is no message. */
bool nm_monitor_batch_send_one(const nm_esp_config *config, esp_mqtt_client_handle_t client,
                               const nm_model *model, bool (*proceed)(void *), void *context,
                               nm_monitor_batch_receipt *receipt);
#endif
