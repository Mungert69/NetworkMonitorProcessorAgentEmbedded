#ifndef NM_ESP_H
#define NM_ESP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "nm_json.h"
#include "monitor_model.h"
#include "mqtt_client.h"
#include "nm_command_limits.h"
#include "endpoint_measurement.h"

enum { NM_ESP_MAX_PUBLICATION = 131072, NM_ESP_MAX_MONITORS = 150 };

typedef struct {
    yyjson_mut_doc *doc; /* Owns root and all borrowed configuration strings. */
    yyjson_mut_val *root;
    const char *wifi_ssid;
    const char *wifi_password;
    const char *broker_uri;
    const char *mqtt_username;
    const char *mqtt_password;
    const char *app_id;
    const char *auth_key;
    const char *source;
    const char *ota_ca_pem;
    unsigned max_monitors;
    unsigned max_pending_ping_infos;
    unsigned max_task_queue_size;
    unsigned max_outstanding_endpoint_operations;
    unsigned poll_seconds;
    unsigned parasite_wifi_max_cycles; /* Zero selects the normal retry policy. */
    unsigned wifi_max_tx_power_dbm;    /* Zero leaves the driver default. */
    bool is_quantum_capable;
    bool auth_device;
    bool wifi_setup;
    char routing_id[110];
} nm_esp_config;

/* Only observations may change host statistics. Local resource failures are
 * inconclusive and retried on a later cycle, never converted into packet loss. */
typedef enum { NM_PROBE_OBSERVATION, NM_PROBE_LOCAL_FAILURE } nm_probe_disposition;
typedef struct {
    bool ok;
    nm_probe_disposition disposition;
    unsigned elapsed_ms; /* Actual elapsed time, including for sensor probes. */
    uint16_t sample;     /* Encoded numeric reading when has_sample is true. */
    bool has_sample;
    double measurement_scale, measurement_offset;
    const char *measurement_unit; /* Borrowed immutable catalogue data. */
    char status[64];
    char message[256];
    /* Optional PSRAM-owned long diagnostic, transferred through the probe
     * executor and released with nm_esp_result_release(). */
    char *detail_message;
} nm_esp_result;
/* Borrowed result; apply duration scale once at the model/wire boundary. */
static inline uint16_t nm_esp_result_sample(const char *type, const nm_esp_result *result)
{
    if (!result->ok)
        return UINT16_MAX;
    return result->has_sample ? result->sample
                              : nm_endpoint_duration_sample(type, true, result->elapsed_ms);
}
static inline void nm_esp_result_release(nm_esp_result *result)
{
    if (!result)
        return;
    free(result->detail_message);
    result->detail_message = NULL;
}

typedef struct nm_esp_state nm_esp_state;
/* Optional injected probe executor; see nm_probe_pool.h. */
typedef struct nm_probe_executor nm_probe_executor;

bool nm_esp_config_load(nm_esp_config *config);
bool nm_esp_serial_start(void);
bool nm_esp_reregister_request(void);
bool nm_esp_factory_reset_request(void);
bool nm_esp_serial_wifi_setup(nm_esp_config *config);
bool nm_esp_wifi_setup_complete(nm_esp_config *config);
bool nm_esp_maintenance_begin(void);
void nm_esp_maintenance_end(void);
/* Serial-console stop/start of the monitoring loop. The console task sets the
 * flag; the processor task stops starting cycles while it is set. The broker
 * link, command handling and firmware-status heartbeat keep running, so a
 * stopped device stays reachable and 'start' always works. RAM-only. */
void nm_esp_monitor_stop(void);
void nm_esp_monitor_start(void);
bool nm_esp_monitor_stopped(void);
bool nm_esp_storage_reset_monitoring(void);
/* Caller sets config->doc before binding its borrowed root. */
bool nm_esp_config_bind(nm_esp_config *config, yyjson_mut_val *root);
bool nm_esp_config_save(const nm_esp_config *config);
bool nm_esp_enroll(nm_esp_config *config);
/* Startup only; borrows config during call, copies credentials into SDK. Starts
 * background network/time task without waiting. Serial setup waits at most 30 s.
 * Requires initialized state storage; false reports SDK/task startup errors. */
bool nm_esp_wifi_connect(const nm_esp_config *config);
bool nm_esp_clock_sync(void);
/* Borrow-free checkpoint read; 0 means absent/invalid. Storage must be initialized. */
int64_t nm_esp_storage_clock_load(void);
bool nm_esp_ota_can_install(const char *url, const char *version, const char *sha256,
                            const char *request_id);
bool nm_esp_ota_request_valid(const char *request_id, const char *version);
/* Borrows inputs. Reboots on success, otherwise returns a static failure reason. */
const char *nm_esp_ota_install(const nm_esp_config *config, const char *url, const char *version,
                               const char *sha256, const char *request_id);
typedef void (*nm_ota_failure_reporter)(void *context, const char *request_id, const char *version,
                                        const char *message);
/* Register once before MQTT starts; context remains valid until reboot. */
void nm_esp_ota_set_failure_reporter(nm_ota_failure_reporter report, void *context);
void nm_esp_ota_start_health_watchdog(void);
bool nm_esp_ota_pending(void);
bool nm_esp_ota_add_status_fields(yyjson_mut_doc *doc, yyjson_mut_val *data);
/* Sets failure only for a matched request whose image could not be confirmed. */
bool nm_esp_ota_confirm_from_backend(yyjson_mut_val *data, const char **failure);
void nm_esp_processor_run(const nm_esp_config *config);
bool nm_esp_endpoint_supported(const char *type);
/* Startup only, before probe tasks start. Never resets outstanding operation accounting. */
bool nm_esp_endpoint_configure_limit(unsigned limit);
nm_esp_result nm_esp_endpoint_run(const nm_monitor_record *monitor);
nm_esp_state *nm_esp_state_new(const nm_esp_config *config);
void nm_esp_state_free(nm_esp_state *state);
/* Processor-owner safe point, after workers drain. One bounded rewrite step;
 * failures keep sending blocked and are retried without starting probes. */
bool nm_esp_state_time_step(nm_esp_state *state);
bool nm_esp_state_time_ready(nm_esp_state *state);
bool nm_esp_state_time_paused(const nm_esp_state *state);
void nm_esp_state_set_yield(nm_esp_state *state, bool (*yield)(void *), void *context);
/* Takes ownership of executor (and its context); frees any previously set one.
 * When set, monitoring runs probes through it concurrently; when NULL, the
 * cycle probes monitors sequentially on the processor task. */
void nm_esp_state_set_probe_executor(nm_esp_state *state, nm_probe_executor *executor);
size_t nm_esp_state_monitor_count(const nm_esp_state *state);
/* Processor-task read only; includes readings awaiting application acknowledgement. */
size_t nm_esp_state_pending_ping_count(const nm_esp_state *state);
/* Owner task only. The returned UTC date is borrowed until the state is mutated. */
const char *nm_esp_state_oldest_date_started(const nm_esp_state *state);
/* Processor task only. Reports enabled, supported monitor types. */
void nm_esp_state_radio_demand(const nm_esp_state *state, bool *ble, bool *wifi);
bool nm_esp_state_init(nm_esp_state *state, const nm_esp_config *config, yyjson_mut_val *data);
/* Processor-task init with the active MQTT client so detected alert resets can
 * publish processor/out/reset-alerts after the transaction commits. */
bool nm_esp_state_init_mqtt(nm_esp_state *state, const nm_esp_config *config,
                            esp_mqtt_client_handle_t client, yyjson_mut_val *data);
/* Borrows the host array for this call. Applies the complete message in RAM. */
bool nm_esp_state_updates(nm_esp_state *state, const nm_esp_config *config, yyjson_mut_val *updates,
                          bool replace_all);
bool nm_esp_state_updates_mqtt(nm_esp_state *state, const nm_esp_config *config,
                               esp_mqtt_client_handle_t client, yyjson_mut_val *updates,
                               bool replace_all, yyjson_mut_val *alert_states);
bool nm_esp_state_alert(nm_esp_state *state, const nm_esp_config *config,
                        esp_mqtt_client_handle_t client, const char *operation,
                        yyjson_mut_val *ids);
bool nm_esp_state_user_event(nm_esp_state *state, yyjson_mut_val *data);
/* Commit current state and storage-backed reading blocks after jobs drain,
 * never per probe/command. Success releases newly stored readings from RAM;
 * failure retains live state and pauses new probes until the next save retry. */
bool nm_esp_state_save(nm_esp_state *state);
/* Processor task only. Borrowed state/config/client; refills and publishes committed
 * readings between cycles. A new broker session retries retained readings. */
void nm_esp_state_delivery_restart(nm_esp_state *state);
/* Keep an hourly check-in open only while the parasite drain can make progress. */
bool nm_esp_state_backlog_active(const nm_esp_state *state);
bool nm_esp_state_deliver(nm_esp_state *state, const nm_esp_config *config,
                          esp_mqtt_client_handle_t client);
bool nm_esp_state_cycle(nm_esp_state *state, const nm_esp_config *config,
                        esp_mqtt_client_handle_t client);
bool nm_esp_state_ack(nm_esp_state *state, yyjson_mut_val *response);
bool nm_esp_storage_init(void);
yyjson_mut_doc *nm_esp_storage_load(const char *key);
bool nm_esp_storage_has_key(const char *key);
bool nm_esp_storage_save(const char *key, yyjson_mut_val *value);

#endif
