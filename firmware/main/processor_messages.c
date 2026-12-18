#include "message_publish.h"
#include "esp_log.h"
#include "network.h"
#include "processor_internal.h"

static bool publish_ready(processor *agent, bool ready, bool request_host_config,
                          const char *oldest_date_started)
{
    if (ready && atomic_load(&agent->updating))
        return false;
    yyjson_mut_doc *doc = nm_json_new();
    yyjson_mut_val *data = yyjson_mut_obj(doc);
    if (!data) {
        yyjson_mut_doc_free(doc);
        return false;
    }
    bool built =
        yyjson_mut_obj_add_strcpy(doc, data, "AppID", agent->config->app_id) &&
        yyjson_mut_obj_add_strcpy(doc, data, "PType", "ESP32-S3") &&
        yyjson_mut_obj_add_strcpy(doc, data, "AuthKey", agent->config->auth_key) &&
        yyjson_mut_obj_add_bool(doc, data, "IsProcessorReady", ready) &&
        yyjson_mut_obj_add_uint(doc, data, "RabbitTopologyVersion", 2) &&
        yyjson_mut_obj_add_bool(doc, data, "IsQuantumCapable", agent->config->is_quantum_capable) &&
        (!request_host_config || yyjson_mut_obj_add_bool(doc, data, "RequestHostConfig", true)) &&
        (!request_host_config || !oldest_date_started ||
         yyjson_mut_obj_add_strcpy(doc, data, "OldestDateStartedUtc", oldest_date_started));
    bool ok = built && agent->connected &&
              nm_esp_publish_event(agent->config, agent->client, "processor/out/ready", data,
                                   NM_MESSAGE_JSON, "CProcessorReadyObj");
    yyjson_mut_doc_free(doc);
    return ok;
}

bool nm_processor_publish_ready(processor *agent, bool ready)
{
    return publish_ready(agent, ready, false, NULL);
}

bool nm_processor_publish_subscription_ready(processor *agent, const char *oldest_date_started)
{
    unsigned check_in = nm_network_active_check_in();
    bool request = !agent->startup_ready_seen ||
                   (check_in && check_in != agent->last_refresh_check_in);
    /* Startup is the first subscription-ready event, even if publishing fails. */
    agent->startup_ready_seen = true;
    bool ok = publish_ready(agent, true, request, oldest_date_started);
    if (ok && request && check_in)
        agent->last_refresh_check_in = check_in;
    return ok;
}

bool nm_processor_publish_firmware_status(processor *agent)
{
    if (!agent->connected)
        return false;
    yyjson_mut_doc *doc = nm_json_new();
    yyjson_mut_val *data = yyjson_mut_obj(doc);
    if (!data) {
        yyjson_mut_doc_free(doc);
        return false;
    }
    if (!yyjson_mut_obj_add_strcpy(doc, data, "AppID", agent->config->app_id) ||
        !yyjson_mut_obj_add_strcpy(doc, data, "AuthKey", agent->config->auth_key) ||
        !nm_esp_ota_add_status_fields(doc, data)) {
        yyjson_mut_doc_free(doc);
        return false;
    }
    bool ok = nm_esp_publish_event(agent->config, agent->client, "processor/out/firmware-status",
                                   data, NM_MESSAGE_JSON, "CProcessorFirmwareStatusObj");
    yyjson_mut_doc_free(doc);
    if (ok && !nm_esp_ota_pending())
        agent->firmware_status_sent = true;
    return ok;
}

void nm_processor_report_ota_failure(void *context, const char *request_id, const char *version,
                                     const char *message)
{
    processor *agent = context;
    ESP_LOGW("nm_ota", "%s", message);
    if (!agent->connected)
        return;
    yyjson_mut_doc *doc = nm_json_new();
    yyjson_mut_val *data = yyjson_mut_obj(doc);
    if (data && yyjson_mut_obj_add_strcpy(doc, data, "AppID", agent->config->app_id) &&
        yyjson_mut_obj_add_strcpy(doc, data, "AuthKey", agent->config->auth_key) &&
        yyjson_mut_obj_add_strcpy(doc, data, "RequestId", request_id) &&
        yyjson_mut_obj_add_strcpy(doc, data, "Version", version) &&
        yyjson_mut_obj_add_str(doc, data, "Status", "Failed") &&
        yyjson_mut_obj_add_strcpy(doc, data, "Message", message))
        nm_esp_publish_event_once(agent->config, agent->client, "processor/out/firmware-status",
                                  data, "CProcessorFirmwareStatusObj");
    yyjson_mut_doc_free(doc);
}
