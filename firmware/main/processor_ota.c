#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "processor_internal.h"
#include "network.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    processor *agent;
    char url[1025];
    char version[32];
    char sha256[65];
    char request_id[37];
    uint64_t expiry;
} ota_job;

static const char *install(ota_job *job)
{
    if (!nm_esp_clock_sync())
        return nm_network_has_ip() ? "Fresh time synchronization failed"
                                   : "Network connection lost before firmware download";
    time_t now = time(NULL);
    if (now <= 1700000000)
        return "Device clock is invalid";
    if (job->expiry <= (uint64_t)now)
        return "Firmware update command expired";
    if (job->expiry - (uint64_t)now > 300)
        return "Firmware update command expiration is outside the allowed window";
    return nm_esp_ota_install(job->agent->config, job->url, job->version, job->sha256,
                              job->request_id);
}

static void ota_task(void *argument)
{
    ota_job *job = argument;
    processor *agent = job->agent;
    nm_processor_publish_ready(agent, false);
    const char *failure = install(job);
    if (failure)
        nm_processor_report_ota_failure(agent, job->request_id, job->version, failure);
    nm_network_ota_end();
    atomic_store(&agent->updating, false);
    nm_esp_maintenance_end();
    if (failure)
        nm_processor_publish_ready(agent, true);
    free(job);
    vTaskDelete(NULL);
}

bool nm_processor_start_update(processor *agent, yyjson_mut_val *data)
{
    const char *url = string_field(data, "UpdateUrl");
    const char *version = string_field(data, "Version");
    const char *sha256 = string_field(data, "Sha256");
    const char *request_id = string_field(data, "RequestId");
    const char *app_id = string_field(data, "AppID");
    yyjson_mut_val *expires = yyjson_mut_obj_get(data, "ExpiresAtUnixSeconds");
    if (!app_id || strcmp(app_id, agent->config->app_id) ||
        !nm_esp_ota_request_valid(request_id, version)) {
        ESP_LOGW("nm_ota", "OTA rejected: invalid target or request identity");
        return false;
    }
    const char *failure = NULL;
    if (agent->updating) {
        /* Duplicate broker delivery cannot fail the active request. */
        if (!strcmp(agent->ota_request_id, request_id))
            return false;
        failure = "Another firmware update is running";
    } else if (nm_esp_ota_pending()) {
        /* Data is still tracking the running image's confirmation. */
        ESP_LOGW("nm_ota", "OTA command ignored while boot confirmation is pending");
        return false;
    } else if (!yyjson_mut_is_uint(expires) || yyjson_mut_get_uint(expires) > INT64_MAX) {
        failure = "Firmware update command has an invalid expiration";
    } else if (!nm_esp_ota_can_install(url, version, sha256, request_id)) {
        failure = "Firmware update rejected by image, request, or saved-state policy";
    } else if (!nm_esp_maintenance_begin()) {
        failure = "Another maintenance operation is running";
    } else {
        ota_job *job = calloc(1, sizeof(*job));
        if (!job) {
            failure = "Insufficient memory to start firmware update";
        } else if (!nm_network_ota_begin()) {
            failure = "Network connection unavailable before firmware download";
        } else {
            job->agent = agent;
            job->expiry = yyjson_mut_get_uint(expires);
            memcpy(job->url, url, strlen(url) + 1);
            memcpy(job->version, version, strlen(version) + 1);
            memcpy(job->sha256, sha256, 65);
            memcpy(job->request_id, request_id, 37);
            memcpy(agent->ota_request_id, request_id, 37);
            agent->updating = true;
            if (xTaskCreate(ota_task, "nm_ota", 16384, job, 5, NULL) == pdPASS)
                return true;
            agent->updating = false;
            failure = "Could not start firmware update task";
            nm_processor_report_ota_failure(agent, request_id, version, failure);
            nm_network_ota_end();
            free(job);
            nm_esp_maintenance_end();
            return false;
        }
        free(job);
        nm_esp_maintenance_end();
    }
    nm_processor_report_ota_failure(agent, request_id, version, failure);
    return false;
}
