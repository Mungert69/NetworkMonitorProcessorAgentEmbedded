#include "endpoint_status.h"
#include "ble_cycle.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "message_publish.h"
#include "monitor_numbers.h"
#include "monitor_batch.h"
#include "monitor_schedule.h"
#include "monitor_schedule_typed.h"
#include "nm_esp.h"
#include "nm_probe_pool.h"
#include "ping_backlog.h"
#include "network.h"
#include "monitor_time.h"
#include "status_led.h"
#include "storage_checkpoint.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *TAG = "nm_state";
enum { BACKLOG_ACK_SECONDS = 15, BACKLOG_MAX_ATTEMPTS = 2 };
struct nm_esp_state {
    nm_model core;
    bool (*yield)(void *);
    void *yield_context;
    nm_probe_executor *executor;
    uint64_t generation; /* Owner-task configuration/reset epoch; never serialized. */
    nm_ping_backlog *backlog;
    uint64_t delivery_page; /* First page not yet submitted in this delivery pass. */
    uint64_t batch_ids[NM_PING_WINDOW_RECORDS];
    nm_monitor_batch_receipt in_flight;
    int64_t delivery_deadline;
    unsigned delivery_attempts;
    bool delivery_stalled;
    bool time_started, time_done;
};
#define GET yyjson_mut_obj_get
static void timestamp(char out[32])
{
    time_t now = nm_network_recording_time();
    struct tm utc;
    if (!gmtime_r(&now, &utc) || !strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &utc))
        strcpy(out, "1970-01-01T00:00:00Z");
}
static bool save(const nm_model *model)
{
    yyjson_mut_doc *snapshot = nm_model_encode(model);
    bool ok = nm_storage_checkpoint_save(snapshot);
    yyjson_mut_doc_free(snapshot);
    return ok;
}
/* Apply a complete candidate in RAM only. Persistence belongs to cycle completion. */
static bool apply(nm_esp_state *s, nm_model *next, bool ok)
{
    if (ok) {
        nm_model_close(&s->core);
        s->core = *next;
        memset(next, 0, sizeof(*next));
        s->core.changed = false;
        s->core.schedule->changed = false;
    }
    nm_model_close(next);
    if (!ok)
        ESP_LOGE(TAG, "monitoring transaction rejected; active state unchanged");
    return ok;
}
static bool recoverable_parents(nm_model *core)
{
    for (size_t i = 0; i < core->pings.count; ++i) {
        int32_t id = ((nm_ping_record *)core->pings.items[i])->MonitorPingInfoID;
        if (!nm_model_info(core, id) && !nm_model_host(core, id)) {
            ESP_LOGE(TAG,
                     "saved ping references missing monitor %ld and has no configuration to "
                     "rebuild it; refusing silent data loss or an undrainable backlog",
                     (long)id);
            return false;
        }
    }
    return true;
}
nm_esp_state *nm_esp_state_new(const nm_esp_config *config)
{
    nm_esp_state *s = nm_bulk_calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->in_flight =
        (nm_monitor_batch_receipt){.ids = s->batch_ids, .capacity = NM_PING_WINDOW_RECORDS};
    yyjson_mut_doc *snapshot = nm_esp_storage_load("monitoring"), *data = NULL, *hosts = NULL;
    bool ok = snapshot || !nm_esp_storage_has_key("monitoring");
    if (ok && !snapshot) {
        data = nm_esp_storage_load("processor");
        hosts = nm_esp_storage_load("monitors");
        ok = (data || !nm_esp_storage_has_key("processor")) &&
             (hosts || !nm_esp_storage_has_key("monitors"));
    }
    if (ok)
        ok = config && nm_model_open(&s->core, yyjson_mut_doc_get_root(snapshot),
                                     yyjson_mut_doc_get_root(data), yyjson_mut_doc_get_root(hosts),
                                     config->max_monitors, config->max_pending_ping_infos);
    if (ok)
        ok = nm_schedule_configure(s->core.schedule, config->root);
    if (ok)
        ok = recoverable_parents(&s->core);
    if (ok && nm_ping_storage_selected() != NM_PING_STORAGE_NONE) {
        uint64_t nonce = ((uint64_t)esp_random() << 32) | esp_random();
        s->backlog = nm_ping_backlog_open(yyjson_mut_doc_get_root(snapshot), &s->core, nonce,
                                          config->max_pending_ping_infos);
        ok = s->backlog != NULL;
        if (ok)
            ESP_LOGI(TAG, "pending PingInfos use paged %s storage",
                     nm_ping_storage_selected() == NM_PING_STORAGE_SD ? "SD" : "NVS");
    }
    yyjson_mut_doc_free(snapshot);
    yyjson_mut_doc_free(data);
    yyjson_mut_doc_free(hosts);
    if (!ok) {
        nm_model_close(&s->core);
        free(s);
        return NULL;
    }
    return s;
}
bool nm_esp_state_save(nm_esp_state *s)
{
    if (s && s->time_done) {
        int64_t now = (int64_t)nm_network_recording_time() - INT64_C(1640995200);
        if (now >= 0 && now <= UINT32_MAX)
            nm_monitor_time_observe(&s->core.clock, (uint32_t)now);
    }
    return s && (s->backlog ? nm_ping_backlog_save(s->backlog, &s->core) : save(&s->core));
}
bool nm_esp_state_time_ready(nm_esp_state *s)
{
    return s && s->time_done;
}
bool nm_esp_state_time_step(nm_esp_state *s)
{
    if (!s || s->time_done)
        return s != NULL;
    int64_t offset;
    if (!nm_network_correction(&offset))
        return true;
    nm_status_led_correcting(true);
    if (s->core.clock.correcting) {
        /* Recovery has priority: no new probes or sends until the persisted
         * rewrite completes using its original offset, never this boot's one. */
        s->time_started = true;
        if (!s->backlog || !nm_ping_backlog_time_step(s->backlog, &s->core))
            return false;
    } else if (!s->time_started) {
        /* Flush new RAM results/acks before starting the durable correction. */
        if (!nm_esp_state_save(s))
            return false;
        nm_model next = {0};
        if (!nm_model_clone(&next, &s->core))
            return false;
        uint64_t pages = s->backlog ? nm_ping_backlog_pages(s->backlog) : 0;
        if (!s->core.clock.present)
            ESP_LOGW(TAG,
                     "No timestamp-validity metadata; treating pending readings as provisional");
        bool ok = nm_monitor_time_begin(&next, offset, pages);
        if (ok && !pages) {
            int64_t date = (int64_t)time(NULL) - INT64_C(1640995200);
            if (date >= 0 && date <= UINT32_MAX)
                nm_monitor_time_observe(&next.clock, (uint32_t)date);
        }
        if (ok && s->backlog) {
            nm_ping_backlog_time_begin(s->backlog);
            ok = nm_ping_backlog_save(s->backlog, &next);
        } else if (ok) {
            yyjson_mut_doc *snapshot = nm_model_encode(&next);
            ok = nm_storage_checkpoint_save_at(snapshot, time(NULL));
            yyjson_mut_doc_free(snapshot);
        }
        if (!apply(s, &next, ok))
            return false;
        s->time_started = true;
    }
    if (!s->core.clock.correcting) {
        /* Final root is durable before any TLS/MQTT publication is permitted. */
        nm_network_accept_correction();
        s->time_done = true;
        nm_status_led_correcting(false);
        ESP_LOGI(TAG, "Timestamp correction committed; monitoring and sending resume");
    }
    return true;
}
bool nm_esp_state_time_paused(const nm_esp_state *s)
{
    int64_t offset;
    return s && !s->time_done && (s->core.clock.correcting || nm_network_correction(&offset));
}
void nm_esp_state_free(nm_esp_state *s)
{
    if (s) {
        if (s->executor && s->executor->destroy)
            s->executor->destroy(s->executor->context);
        free(s->executor);
        nm_model_close(&s->core);
        nm_ping_backlog_free(s->backlog);
        free(s);
    }
}
void nm_esp_state_set_yield(nm_esp_state *s, bool (*yield)(void *), void *context)
{
    if (s) {
        s->yield = yield;
        s->yield_context = context;
    }
}
void nm_esp_state_set_probe_executor(nm_esp_state *s, nm_probe_executor *executor)
{
    if (!s)
        return;
    if (s->executor && s->executor->destroy)
        s->executor->destroy(s->executor->context);
    free(s->executor);
    s->executor = executor;
}
size_t nm_esp_state_monitor_count(const nm_esp_state *s)
{
    return s ? s->core.hosts.count : 0;
}
size_t nm_esp_state_pending_ping_count(const nm_esp_state *s)
{
    return s ? (size_t)(s->backlog ? nm_ping_backlog_pending(s->backlog, &s->core)
                                   : s->core.pings.count)
             : 0;
}
const char *nm_esp_state_oldest_date_started(const nm_esp_state *s)
{
    const char *oldest = NULL;
    size_t oldest_length = 0;
    for (size_t i = 0; i < s->core.infos.count; ++i) {
        const nm_monitor_record *info = (const nm_monitor_record *)s->core.infos.items[i];
        const char *date = info->DateStarted;
        if (info->PacketsSent <= 0 || !date || !*date)
            continue;
        /* UTC ISO timestamps sort by their digits. Exclude Z so a whole
         * second sorts before the same second with a fractional part. */
        size_t length = strcspn(date, "Z");
        size_t common = length < oldest_length ? length : oldest_length;
        int order = oldest ? strncmp(date, oldest, common) : 0;
        if (!oldest || order < 0 || (order == 0 && length < oldest_length)) {
            oldest = date;
            oldest_length = length;
        }
    }
    return oldest;
}
static bool is_ble_endpoint(const char *type)
{
    return type && (!strcmp(type, "blebroadcast") || !strcmp(type, "blebroadcastlisten"));
}

void nm_esp_state_radio_demand(const nm_esp_state *s, bool *ble, bool *wifi)
{
    *ble = *wifi = false;
    for (size_t i = 0; i < s->core.infos.count && !(*ble && *wifi); ++i) {
        const nm_monitor_record *info = (const nm_monitor_record *)s->core.infos.items[i];
        const nm_monitor_record *host = nm_model_host(&s->core, info->MonitorIPID);
        if (!info->Enabled || (nm_record_has(&info->base, NM_M_IsEnabled) && !info->IsEnabled) ||
            !host || !host->Enabled ||
            (nm_record_has(&host->base, NM_M_IsEnabled) && !host->IsEnabled) ||
            !nm_esp_endpoint_supported(info->EndPointType))
            continue;
        if (is_ble_endpoint(info->EndPointType))
            *ble = true;
        else
            *wifi = true;
    }
}
static bool publish_reset_alerts(const nm_esp_config *config, esp_mqtt_client_handle_t client,
                                 yyjson_mut_val *ids);
static bool collect_alert_states(const nm_model *model, const nm_esp_config *config,
                                 yyjson_mut_val *states, yyjson_mut_doc *doc,
                                 yyjson_mut_val *activate, yyjson_mut_val *reset)
{
    if (!states || yyjson_mut_is_null(states))
        return true;
    if (!yyjson_mut_is_arr(states) || yyjson_mut_arr_size(states) > model->hosts.limit)
        return false;
    size_t i, n;
    yyjson_mut_val *state;
    yyjson_mut_arr_foreach(states, i, n, state)
    {
        if (!yyjson_mut_is_obj(state))
            return false;
        int32_t id;
        if (!nm_monitor_i32(GET(state, "MonitorIPID"), &id))
            return false;
        yyjson_mut_val *flag = GET(state, "AlertFlag");
        if (!flag || !yyjson_mut_is_bool(flag))
            return false;
        for (size_t j = 0; j < i; ++j) {
            int32_t previous;
            if (nm_monitor_i32(GET(yyjson_mut_arr_get(states, j), "MonitorIPID"), &previous) &&
                previous == id)
                return false;
        }
        const nm_monitor_record *info = nm_model_info(model, id);
        if (!info || !info->AppID || !config->app_id || strcmp(info->AppID, config->app_id))
            continue;
        bool incoming = yyjson_mut_is_true(flag);
        bool local = info->MonitorStatus && info->MonitorStatus->AlertFlag;
        if (incoming && !local) {
            yyjson_mut_val *value = yyjson_mut_int(doc, id);
            if (!value || !yyjson_mut_arr_append(activate, value))
                return false;
        } else if (!incoming && local) {
            yyjson_mut_val *value = yyjson_mut_int(doc, id);
            if (!value || !yyjson_mut_arr_append(reset, value))
                return false;
        }
    }
    return true;
}
bool nm_esp_state_init_mqtt(nm_esp_state *s, const nm_esp_config *config,
                            esp_mqtt_client_handle_t client, yyjson_mut_val *request)
{
    nm_model next = {0};
    char when[32];
    timestamp(when);
    if (!s || !nm_model_clone(&next, &s->core))
        return false;
    yyjson_mut_doc *alert_doc = nm_json_new();
    yyjson_mut_val *activate = alert_doc ? yyjson_mut_arr(alert_doc) : NULL;
    yyjson_mut_val *reset = alert_doc ? yyjson_mut_arr(alert_doc) : NULL;
    bool object = yyjson_mut_is_obj(request);
    bool reset_model = object && yyjson_mut_is_true(GET(request, "Reset"));
    bool total_reset = object && yyjson_mut_is_true(GET(request, "TotalReset"));
    bool preserve_pending = reset_model && !total_reset && nm_esp_state_pending_ping_count(s) != 0;
    if (preserve_pending && s->backlog)
        next.retain_infos = true;
    bool ok =
        alert_doc && activate && reset &&
        (preserve_pending ? nm_model_init_preserve_pending(&next, request, config->app_id, when)
                          : nm_model_init(&next, request, config->app_id, when));
    if (ok)
        ok = collect_alert_states(&next, config, object ? GET(request, "MonitorAlertStates") : NULL,
                                  alert_doc, activate, reset);
    if (ok && yyjson_mut_arr_size(activate) != 0)
        ok = nm_model_alert(&next, "processorAlertFlag", activate, config->app_id);
    if (ok && yyjson_mut_arr_size(reset) != 0)
        ok = nm_model_alert(&next, "processorResetAlerts", reset, config->app_id);
    if (ok && !next.schedule->initialized)
        ok = nm_schedule_configure(next.schedule, config->root);
    bool had_resets = reset && yyjson_mut_arr_size(reset) != 0;
    ok = apply(s, &next, ok);
    if (ok && s->backlog && (total_reset || (reset_model && !preserve_pending))) {
        nm_ping_backlog_reset(s->backlog);
        nm_esp_state_delivery_restart(s);
        s->core.retain_infos = false;
    } else if (ok && preserve_pending && s->backlog) {
        s->core.retain_infos = true;
    }
    if (ok)
        ++s->generation;
    if (ok && client && had_resets && !publish_reset_alerts(config, client, reset))
        ESP_LOGE(TAG, "processorInit applied but failed to publish reset-alerts notification");
    yyjson_mut_doc_free(alert_doc);
    return ok;
}
bool nm_esp_state_init(nm_esp_state *s, const nm_esp_config *config, yyjson_mut_val *request)
{
    return nm_esp_state_init_mqtt(s, config, NULL, request);
}
bool nm_esp_state_updates_mqtt(nm_esp_state *s, const nm_esp_config *config,
                               esp_mqtt_client_handle_t client, yyjson_mut_val *updates,
                               bool replace_all, yyjson_mut_val *alert_states)
{
    nm_model next = {0};
    char when[32];
    timestamp(when);
    if (!s || !nm_model_clone(&next, &s->core))
        return false;
    yyjson_mut_doc *alert_doc = nm_json_new();
    yyjson_mut_val *activate = alert_doc ? yyjson_mut_arr(alert_doc) : NULL;
    yyjson_mut_val *reset = alert_doc ? yyjson_mut_arr(alert_doc) : NULL;
    bool ok = alert_doc && activate && reset &&
              (replace_all ? nm_model_replace_hosts(&next, updates, config->app_id, when)
                           : nm_model_updates(&next, updates, config->app_id, when));
    if (ok)
        ok = collect_alert_states(&next, config, alert_states, alert_doc, activate, reset);
    if (ok && yyjson_mut_arr_size(activate) != 0)
        ok = nm_model_alert(&next, "processorAlertFlag", activate, config->app_id);
    if (ok && yyjson_mut_arr_size(reset) != 0)
        ok = nm_model_alert(&next, "processorResetAlerts", reset, config->app_id);
    bool had_resets = reset && yyjson_mut_arr_size(reset) != 0;
    ok = apply(s, &next, ok);
    if (ok)
        ++s->generation;
    if (ok && client && had_resets && !publish_reset_alerts(config, client, reset))
        ESP_LOGE(TAG, "processorQueueDic applied but failed to publish reset-alerts notification");
    yyjson_mut_doc_free(alert_doc);
    return ok;
}
bool nm_esp_state_updates(nm_esp_state *s, const nm_esp_config *config, yyjson_mut_val *updates,
                          bool replace_all)
{
    return nm_esp_state_updates_mqtt(s, config, NULL, updates, replace_all, NULL);
}
static bool batch_has_ping(const nm_monitor_batch_receipt *batch, uint64_t id)
{
    for (size_t i = 0; i < batch->count; ++i)
        if (batch->ids[i] == id)
            return true;
    return false;
}
static void note_delivery_ack(nm_esp_state *s)
{
    size_t previous = s->in_flight.count;
    size_t remaining = 0;
    for (size_t i = 0; i < previous; ++i) {
        uint64_t id = s->in_flight.ids[i];
        for (size_t p = 0; p < s->core.pings.count; ++p) {
            if (((const nm_ping_record *)s->core.pings.items[p])->ID == id) {
                s->in_flight.ids[remaining++] = id;
                break;
            }
        }
    }
    s->in_flight.count = remaining;
    if (remaining < previous) {
        s->delivery_stalled = false;
        s->delivery_attempts = remaining ? 1 : 0;
        s->delivery_deadline =
            remaining ? esp_timer_get_time() + INT64_C(1000000) * BACKLOG_ACK_SECONDS : 0;
    }
}
bool nm_esp_state_ack(nm_esp_state *s, yyjson_mut_val *response)
{
    nm_model next = {0};
    if (!s || !nm_model_clone(&next, &s->core))
        return false;
    bool valid = nm_model_ack(&next, response);
    if (valid && s->backlog)
        valid = nm_ping_backlog_ack(s->backlog, &s->core, response);
    bool ok = apply(s, &next, valid);
    if (ok) {
        note_delivery_ack(s);
        ESP_LOGI(TAG, "application acknowledgement applied in RAM; pending_pings=%u",
                 (unsigned)nm_esp_state_pending_ping_count(s));
    }
    return ok;
}
bool nm_esp_state_user_event(nm_esp_state *s, yyjson_mut_val *event)
{
    nm_model next = {0};
    if (!s || !nm_model_clone(&next, &s->core))
        return false;
    bool ok = apply(s, &next, nm_model_user_event(&next, event));
    if (ok)
        ++s->generation;
    return ok;
}
static bool add(yyjson_mut_doc *doc, yyjson_mut_val *obj, const char *key, yyjson_mut_val *v)
{
    return v && yyjson_mut_obj_add_val(doc, obj, key, v);
}
static bool clone_field(yyjson_mut_doc *doc, yyjson_mut_val *dest, yyjson_mut_val *source,
                        const char *key)
{
    yyjson_mut_val *v = GET(source, key);
    return !v || add(doc, dest, key, yyjson_mut_val_mut_copy(doc, v));
}
static bool publish_reset_alerts(const nm_esp_config *config, esp_mqtt_client_handle_t client,
                                 yyjson_mut_val *ids)
{
    if (!config || !ids || !yyjson_mut_is_arr(ids))
        return false;
    yyjson_mut_doc *doc = nm_json_new();
    if (!doc)
        return false;
    yyjson_mut_val *obj = yyjson_mut_obj(doc), *arr = yyjson_mut_arr(doc);
    yyjson_mut_doc_set_root(doc, obj);
    bool ok = yyjson_mut_obj_add_strcpy(doc, obj, "AppID", config->app_id) &&
              yyjson_mut_obj_add_strcpy(doc, obj, "AuthKey", config->auth_key) &&
              add(doc, obj, "AlertFlagObjs", arr);
    size_t i, n;
    yyjson_mut_val *id;
    yyjson_mut_arr_foreach(ids, i, n, id)
    {
        yyjson_mut_val *item = yyjson_mut_obj(doc);
        ok = ok && add(doc, item, "ID", yyjson_mut_val_mut_copy(doc, id)) &&
             yyjson_mut_obj_add_strcpy(doc, item, "AppID", config->app_id) &&
             yyjson_mut_arr_append(arr, item);
    }
    ok = ok && nm_esp_publish_event(config, client, "processor/out/reset-alerts", obj,
                                    NM_MESSAGE_JSON, "AlertServiceAlertObj");
    yyjson_mut_doc_free(doc);
    return ok;
}
bool nm_esp_state_alert(nm_esp_state *s, const nm_esp_config *config,
                        esp_mqtt_client_handle_t client, const char *operation, yyjson_mut_val *ids)
{
    nm_model next = {0};
    if (!s || !nm_model_clone(&next, &s->core))
        return false;
    size_t index, count;
    yyjson_mut_val *requested;
    yyjson_mut_arr_foreach(ids, index, count, requested)
    {
        int32_t id;
        if (nm_monitor_i32(requested, &id) && !nm_model_info(&next, id))
            ESP_LOGW(TAG,
                     "%s: monitor ID %ld is absent; continuing with other IDs (not a JSON "
                     "conversion error)",
                     operation, (long)id);
    }
    if (!apply(s, &next, nm_model_alert(&next, operation, ids, config->app_id)))
        return false;
    if (strcmp(operation, "processorResetAlerts"))
        return true;
    return publish_reset_alerts(config, client, ids);
}
/* Every bounded batch includes its parent info, including disabled hosts. All
 * fields are retained, and broker PUBACK never removes an application sample. */
static bool publication_continue(nm_esp_state *s, uint64_t generation)
{
    return (!s->yield || s->yield(s->yield_context)) && generation == s->generation &&
           nm_network_ready();
}

static bool publish_alerts(nm_esp_state *s, const nm_model *model, uint64_t generation,
                           const nm_esp_config *config, esp_mqtt_client_handle_t client)
{
    bool ok = true;
    for (size_t i = 0; i < model->infos.count; ++i) {
        if (!publication_continue(s, generation))
            return false;
        const nm_monitor_record *record = (nm_monitor_record *)model->infos.items[i];
        const nm_status_record *status = record->MonitorStatus;
        if (!status || !nm_record_has(&status->base, NM_S_IsUp) ||
            nm_record_null(&status->base, NM_S_IsUp))
            continue;
        yyjson_mut_doc *doc = nm_monitor_batch_payload(config, model);
        if (!doc)
            return false;
        yyjson_mut_val *obj = yyjson_mut_doc_get_root(doc),
                       *alert = nm_record_encode(doc, &status->base),
                       *info = nm_record_encode(doc, &record->base);
        bool built = alert && info;
        const char *fields[] = {"AppID",  "Address",      "EndPointType",    "Timeout",
                                "UserID", "AddUserEmail", "IsEmailVerified", "MeasurementBreach"};
        for (size_t a = 0; a < sizeof(fields) / sizeof(fields[0]); ++a)
            built = built && clone_field(doc, alert, info, fields[a]);
        yyjson_mut_obj_remove_key(alert, "ID");
        built = built &&
                add(doc, alert, "ID", yyjson_mut_val_mut_copy(doc, GET(info, "MonitorIPID"))) &&
                add(doc, alert, "UserName", yyjson_mut_null(doc)) &&
                yyjson_mut_arr_append(GET(obj, "MonitorStatusAlerts"), alert);
        bool sent =
            built && nm_esp_publish_event(config, client, "processor/out/status-alerts", obj,
                                          NM_MESSAGE_BROTLI_BASE64, "ProcessorDataObj");
        yyjson_mut_doc_free(doc);
        ok = sent && ok;
    }
    return ok;
}
typedef struct {
    nm_esp_state *state;
    uint64_t generation;
} publication_cursor;
static bool continue_batch(void *context)
{
    publication_cursor *cursor = context;
    return publication_continue(cursor->state, cursor->generation);
}
/* Commands may replace the live model between messages. Keep an owned COW
 * snapshot, never a borrowed pointer into s->core across a yield. A reset or
 * configuration update cancels the old publication; acknowledgements remain
 * applied to durable live state and are never overwritten by this snapshot. */
static bool publish_all(nm_esp_state *s, const nm_esp_config *config,
                        esp_mqtt_client_handle_t client)
{
    if (!client || !nm_network_ready())
        return true; /* Offline cycles still save readings and scheduler state. */
    nm_model snapshot = {0};
    if (!nm_model_clone(&snapshot, &s->core))
        return false;
    uint64_t end = s->backlog ? nm_ping_backlog_window_end(s->backlog) : 0;
    if (s->backlog)
        nm_ping_backlog_delivery_view(s->backlog, &snapshot, 0);
    uint64_t generation = s->generation;
    bool alerts = publish_alerts(s, &snapshot, generation, config, client);
    publication_cursor cursor = {.state = s, .generation = generation};
    /* Parasite backlog messages share the backend's one outstanding job slot.
     * Cycles continue probing/saving and sending alerts while the drain owns it. */
    bool paced =
        config->parasite_wifi_max_cycles && s->backlog && nm_esp_state_pending_ping_count(s) != 0;
    bool data =
        paced || nm_monitor_batch_send(config, client, &snapshot, false, continue_batch, &cursor);
    bool current = publication_continue(s, generation);
    nm_model_close(&snapshot);
    if (data && current)
        s->delivery_page = end;
    return alerts && data && current;
}
static bool refresh_publication_dates(nm_esp_state *s)
{
    nm_model next = {0};
    char when[32];
    timestamp(when);
    if (!nm_model_clone(&next, &s->core))
        return false;
    return apply(s, &next, nm_model_publication_date(&next, when));
}

void nm_esp_state_delivery_restart(nm_esp_state *s)
{
    s->delivery_page = 0;
    s->in_flight.count = 0;
    s->delivery_attempts = 0;
    s->delivery_deadline = 0;
    s->delivery_stalled = false;
}

bool nm_esp_state_backlog_active(const nm_esp_state *s)
{
    return s && !s->delivery_stalled &&
           (s->in_flight.count || nm_esp_state_pending_ping_count(s) != 0);
}

static bool deliver_paced(nm_esp_state *s, const nm_esp_config *config,
                          esp_mqtt_client_handle_t client, bool hourly, int64_t now)
{
    if (now < s->delivery_deadline || (hourly && s->delivery_stalled))
        return true;
    if (!nm_esp_state_pending_ping_count(s)) {
        nm_esp_state_delivery_restart(s);
        return true;
    }
    if (s->delivery_stalled)
        nm_esp_state_delivery_restart(s);
    if (s->delivery_attempts >= BACKLOG_MAX_ATTEMPTS) {
        s->delivery_stalled = true;
        s->delivery_deadline = now + INT64_C(60000000);
        ESP_LOGW(TAG, "backlog stalled without application acknowledgement");
        return true;
    }
    ++s->delivery_attempts;
    s->delivery_deadline = now + INT64_C(1000000) * BACKLOG_ACK_SECONDS;
    if (!nm_ping_backlog_refill(s->backlog, &s->core) || !refresh_publication_dates(s))
        return false;
    nm_model snapshot = {0};
    if (!nm_model_clone(&snapshot, &s->core))
        return false;
    nm_ping_backlog_delivery_view(s->backlog, &snapshot, 0);
    if (s->in_flight.count) {
        for (size_t i = snapshot.pings.count; i > 0; --i)
            if (!batch_has_ping(&s->in_flight,
                                ((const nm_ping_record *)snapshot.pings.items[i - 1])->ID))
                nm_records_remove(&snapshot.pings, i - 1);
    }
    publication_cursor cursor = {.state = s, .generation = s->generation};
    bool sent = nm_monitor_batch_send_one(config, client, &snapshot, continue_batch, &cursor,
                                          &s->in_flight);
    nm_model_close(&snapshot);
    if (sent && s->in_flight.count) {
        s->delivery_deadline = esp_timer_get_time() + INT64_C(1000000) * BACKLOG_ACK_SECONDS;
        /* The batch builder can service a late ACK while preparing a retry. */
        note_delivery_ack(s);
    }
    return sent;
}

bool nm_esp_state_deliver(nm_esp_state *s, const nm_esp_config *config,
                          esp_mqtt_client_handle_t client)
{
    if (!s->backlog || !client || !nm_network_ready() || nm_esp_state_time_paused(s))
        return true;
    if (config->parasite_wifi_max_cycles)
        return deliver_paced(s, config, client, nm_network_active_check_in() != 0,
                             esp_timer_get_time());
    if (!nm_ping_backlog_refill(s->backlog, &s->core))
        return false;
    uint64_t end = nm_ping_backlog_window_end(s->backlog);
    if (end <= s->delivery_page)
        return true;
    if (!refresh_publication_dates(s))
        return false;
    nm_model snapshot = {0};
    if (!nm_model_clone(&snapshot, &s->core))
        return false;
    nm_ping_backlog_delivery_view(s->backlog, &snapshot, s->delivery_page);
    publication_cursor cursor = {.state = s, .generation = s->generation};
    bool sent = !snapshot.pings.count ||
                nm_monitor_batch_send(config, client, &snapshot, true, continue_batch, &cursor);
    nm_model_close(&snapshot);
    if (sent && publication_continue(s, cursor.generation)) {
        s->delivery_page = end;
        return true;
    }
    return false;
}

static double schedule_random(void *context)
{
    (void)context;
    return (double)esp_random() / 4294967296.0;
}
static bool record_limit_breach(nm_model *model, int32_t id, const char *type,
                                const nm_esp_result *result, uint16_t sample, const char *when)
{
    if (!result->ok)
        return true;
    return nm_model_measurement_alert(
        model, id, sample,
        result->measurement_scale > 0 ? result->measurement_scale
                                      : nm_endpoint_duration_scale(type),
        result->measurement_offset,
        result->measurement_unit ? result->measurement_unit
                                 : (type && !strcmp(type, "blebroadcast") ? "raw value" : "ms"),
        when);
}
static bool probe_available(const nm_esp_config *config, const char *type)
{
    return !config->parasite_wifi_max_cycles || nm_network_has_ip() || is_ble_endpoint(type);
}

/* Apply one finished probe to a fresh candidate and commit it. Returns true
 * when a reply was consumed, so the caller can decrement its own accounting,
 * whether or not the monitor still existed; *cycle_ok turns false on a hard
 * clone/commit failure. */
static bool drain_probe(nm_esp_state *s, const nm_esp_config *config, bool *cycle_ok)
{
    nm_probe_reply reply;
    if (!s->executor->poll(s->executor->context, &reply, 100))
        return false;
    if (reply.generation != s->generation) {
        ESP_LOGI(TAG, "discarding obsolete probe id=%ld after configuration/reset",
                 (long)reply.monitor_id);
        nm_esp_result_release(&reply.result);
        return true;
    }
    const nm_monitor_record *live = nm_model_info(&s->core, reply.monitor_id);
    if (live && !probe_available(config, live->EndPointType)) {
        nm_esp_result_release(&reply.result);
        return true;
    }
    if (reply.result.disposition == NM_PROBE_LOCAL_FAILURE) {
        ESP_LOGW(TAG, "probe id=%ld inconclusive: %s; pausing until next cycle",
                 (long)reply.monitor_id, reply.result.message);
        *cycle_ok = false;
        nm_esp_result_release(&reply.result);
        return true;
    }
    nm_model next = {0};
    if (!nm_model_clone(&next, &s->core)) {
        *cycle_ok = false;
        nm_esp_result_release(&reply.result);
        return true;
    }
    bool applied = false;
    const nm_monitor_record *info = nm_model_info(&next, reply.monitor_id);
    if (nm_model_host(&next, reply.monitor_id) && info) {
        char when[32];
        timestamp(when);
        uint32_t date = (uint32_t)((uint64_t)nm_network_recording_time() - UINT64_C(1640995200));
        uint16_t rtt = nm_esp_result_sample(info->EndPointType, &reply.result);
        ESP_LOGI(TAG, "probe id=%ld ok=%d elapsed_ms=%u", (long)reply.monitor_id, reply.result.ok,
                 reply.result.elapsed_ms);
        applied = nm_model_probe(
            &next, reply.monitor_id, reply.result.ok, rtt,
            *reply.result.status ? reply.result.status : "Unknown probe status",
            reply.result.detail_message ? reply.result.detail_message : reply.result.message, when,
            date);
        if (applied)
            applied = record_limit_breach(&next, reply.monitor_id, info->EndPointType,
                                          &reply.result, rtt, when);
    }
    if (!applied) {
        nm_model_close(&next);
        nm_esp_result_release(&reply.result);
        return true;
    }
    if (!apply(s, &next, true))
        *cycle_ok = false;
    nm_esp_result_release(&reply.result);
    return true;
}
/* Sequential probe path: probes on the processor task, RAM update per monitor. Used
 * when no executor is injected (host parity tests and the safe fallback). */
static bool run_sequential(nm_esp_state *s, const nm_esp_config *config)
{
    bool valid = true;
    size_t count = s->core.infos.count;
    if (count > SIZE_MAX / sizeof(int32_t))
        return false;
    int32_t *plan = count ? malloc(count * sizeof(*plan)) : NULL;
    if (count && !plan)
        return false;
    for (size_t i = 0; i < count; ++i)
        plan[i] = ((nm_monitor_record *)s->core.infos.items[i])->MonitorIPID;
    nm_model next = {0};
    for (size_t i = 0; i < count; ++i) {
        if (s->yield && !s->yield(s->yield_context))
            break;
        size_t pending = s->core.pings.count;
        if (pending >= (s->backlog ? s->core.pings.limit : config->max_pending_ping_infos)) {
            ESP_LOGW(TAG,
                     "pending pings=%u limit=%u; probes paused until application acknowledgement",
                     (unsigned)pending, config->max_pending_ping_infos);
            break;
        }
        int32_t id = plan[i];
        if (!nm_model_clone(&next, &s->core)) {
            valid = false;
            break;
        }
        const nm_monitor_record *host = nm_model_host(&next, id), *info = nm_model_info(&next, id);
        if (!info) {
            nm_model_close(&next);
            continue;
        }
        const char *type = info->EndPointType;
        bool include = false;
        valid = nm_schedule_include(next.schedule, info, (int64_t)nm_network_recording_time(),
                                    schedule_random, NULL, nm_schedule_daily_hash(id), &include);
        if (valid && include && host && nm_esp_endpoint_supported(type) &&
            probe_available(config, type)) {
            char when[32];
            timestamp(when);
            uint32_t date =
                (uint32_t)((uint64_t)nm_network_recording_time() - UINT64_C(1640995200));
            nm_esp_result result = nm_esp_endpoint_run(info);
            if (!probe_available(config, type)) {
                nm_esp_result_release(&result);
                valid = apply(s, &next, valid);
                if (!valid)
                    break;
                continue;
            }
            if (result.disposition == NM_PROBE_LOCAL_FAILURE) {
                ESP_LOGW(TAG, "probe id=%ld inconclusive: %s; pausing until next cycle", (long)id,
                         result.message);
                nm_model_close(&next);
                nm_esp_result_release(&result);
                valid = false;
                break;
            }
            uint16_t rtt = nm_esp_result_sample(type, &result);
            ESP_LOGI(TAG, "probe id=%ld type=%s ok=%d elapsed_ms=%u", (long)id, type, result.ok,
                     result.elapsed_ms);
            valid = nm_model_probe(
                &next, id, result.ok, rtt, *result.status ? result.status : "Unknown probe status",
                result.detail_message ? result.detail_message : result.message, when, date);
            if (valid)
                valid = record_limit_breach(&next, id, type, &result, rtt, when);
            nm_esp_result_release(&result);
        }
        /* Never process commands against an uncommitted probe/schedule candidate. */
        valid = apply(s, &next, valid);
        if (!valid)
            break;
    }
    free(plan);
    return valid;
}
/* Concurrent probe path: scheduling and every model mutation stay on this task;
 * only endpoint I/O runs in the injected executor. */
static bool run_concurrent(nm_esp_state *s, const nm_esp_config *config)
{
    bool valid = true;
    size_t count = s->core.infos.count;
    if (count > SIZE_MAX / sizeof(int32_t))
        return false;
    int32_t *plan = count ? malloc(count * sizeof(*plan)) : NULL;
    if (count && !plan)
        return false;
    for (size_t i = 0; i < count; ++i)
        plan[i] = ((nm_monitor_record *)s->core.infos.items[i])->MonitorIPID;

    int capacity = s->executor->capacity > 0 ? s->executor->capacity : 1;
    int outstanding = 0;
    uint64_t generation = s->generation;
    nm_model next = {0};
    for (size_t i = 0; i < count; ++i) {
        if (s->yield && !s->yield(s->yield_context))
            break;
        if (generation != s->generation)
            break;
        /* Service commands during waits, before borrowing model pointers.
         * Each endpoint owns a bounded deadline; never abandon pool replies
         * at an unrelated wall-clock cycle deadline. */
        bool dispatch = true;
        while (outstanding >= capacity) {
            if (drain_probe(s, config, &valid))
                --outstanding;
            if (s->yield && !s->yield(s->yield_context))
                dispatch = false;
            if (!valid || !dispatch || generation != s->generation)
                break;
        }
        if (!valid || !dispatch || generation != s->generation)
            break;
        if (s->core.pings.count + (size_t)outstanding >=
            (s->backlog ? s->core.pings.limit : config->max_pending_ping_infos)) {
            ESP_LOGW(TAG,
                     "pending pings=%u limit=%u; probes paused until application acknowledgement",
                     (unsigned)(s->core.pings.count + (size_t)outstanding),
                     config->max_pending_ping_infos);
            break;
        }
        int32_t id = plan[i];
        if (!nm_model_clone(&next, &s->core)) {
            valid = false;
            break;
        }
        const nm_monitor_record *host = nm_model_host(&next, id), *info = nm_model_info(&next, id);
        if (!info) {
            nm_model_close(&next);
            continue;
        }
        bool include = false;
        valid = nm_schedule_include(next.schedule, info, (int64_t)nm_network_recording_time(),
                                    schedule_random, NULL, nm_schedule_daily_hash(id), &include);
        bool probe = valid && include && host && nm_esp_endpoint_supported(info->EndPointType) &&
                     probe_available(config, info->EndPointType);
        /* Apply the schedule advance before draining: otherwise this candidate
         * could overwrite a drained result in the active RAM model. */
        valid = apply(s, &next, valid);
        if (!valid)
            break;
        if (!probe)
            continue;
        if (!s->executor->submit(s->executor->context, id, generation, info)) {
            valid = false;
            break;
        }
        ++outstanding;
    }
    /* Reap in-flight probes so no reply leaks into a later cycle. */
    while (outstanding > 0) {
        if (drain_probe(s, config, &valid))
            --outstanding;
        if (s->yield)
            s->yield(s->yield_context);
    }
    free(plan);
    return valid;
}
static void log_backlog(nm_esp_state *s, bool storage_ready)
{
    if (!s->backlog)
        return;
    nm_ping_backlog_stats stats =
        nm_ping_backlog_status(s->backlog, &s->core, (uint64_t)esp_timer_get_time() / 1000000);
    stats.paused = stats.paused || !storage_ready;
    if (stats.estimate_known)
        ESP_LOGI(TAG,
                 "backlog store=%s pending=%llu free_bytes=%llu reserve_bytes=%llu "
                 "paused=%d estimated_seconds_until_full=%llu",
                 stats.mode == NM_PING_STORAGE_SD ? "sd" : "nvs", (unsigned long long)stats.pending,
                 (unsigned long long)stats.free_bytes, (unsigned long long)stats.reserve_bytes,
                 stats.paused, (unsigned long long)stats.estimated_seconds);
    else
        ESP_LOGI(TAG,
                 "backlog store=%s pending=%llu free_bytes=%llu reserve_bytes=%llu "
                 "paused=%d estimated_seconds_until_full=unknown",
                 stats.mode == NM_PING_STORAGE_SD ? "sd" : "nvs", (unsigned long long)stats.pending,
                 (unsigned long long)stats.free_bytes, (unsigned long long)stats.reserve_bytes,
                 stats.paused);
}

bool nm_esp_state_cycle(nm_esp_state *s, const nm_esp_config *config,
                        esp_mqtt_client_handle_t client)
{
    if (!s || nm_esp_state_time_paused(s) || nm_network_recording_time() < 1640995200)
        return false;
    bool storage_ready = !s->backlog || (nm_ping_backlog_load(s->backlog, &s->core) &&
                                         nm_ping_backlog_room(s->backlog, config->max_monitors) &&
                                         nm_ping_backlog_sequence_safe(s->backlog, s->core.sequence,
                                                                       config->max_monitors));
    nm_model next = {0};
    char when[32];
    timestamp(when);
    bool valid = nm_model_clone(&next, &s->core) && next.hosts.count <= config->max_monitors &&
                 nm_model_reconcile(&next, config->app_id, when);
    valid = valid &&
            nm_schedule_prepare(next.schedule, &next.infos, (int64_t)nm_network_recording_time());
    bool prepared = apply(s, &next, valid);
    bool ble_prepared = nm_ble_cycle_begin(&s->core.infos);
    if (!ble_prepared)
        ESP_LOGE(TAG, "unable to configure BLE history retention");
    bool probes = prepared && storage_ready &&
                  (s->executor ? run_concurrent(s, config) : run_sequential(s, config));
    /* Delivery has priority over persistence. Never short-circuit either attempt.
     * Publication-time acknowledgements update RAM before the snapshot. */
    bool dated = refresh_publication_dates(s);
    bool sent = dated && publish_all(s, config, client);
    /* Exactly one snapshot attempt per cycle, after all accepted probe jobs drain.
     * Save even empty/paused/failed cycles. No per-probe or acknowledgement writes.
     * A failed save preserves RAM results and the previous durable snapshot. */
    bool saved = nm_esp_state_save(s);
    if (!saved)
        ESP_LOGE(TAG, "cycle snapshot save failed; monitoring state retained in RAM");
    log_backlog(s, storage_ready);
    bool ble_saved = nm_ble_cycle_complete();
    if (!ble_saved)
        ESP_LOGE(TAG, "BLE snapshot allocation failed; history retained");
    nm_network_cycle_complete();
    return probes && dated && saved && sent && ble_prepared && ble_saved;
}
