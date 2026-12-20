/* Real command dispatcher with recording adapters. Crypto itself is tested by
 * test-command-signatures.sh; this checks ordering, routing and delegation. */
#include "processor_internal.h"
#include "command_security.h"
#include "message_publish.h"
#include "network.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

__asm__(".pushsection .rodata\n"
        ".global _binary_command_signing_public_pem_start\n"
        "_binary_command_signing_public_pem_start: .byte 1,2,3,4\n"
        ".global _binary_command_signing_public_pem_end\n"
        "_binary_command_signing_public_pem_end:\n.popsection\n");
__asm__(".pushsection .rodata\n"
        ".global _binary_command_signing_mldsa_public_pem_start\n"
        "_binary_command_signing_mldsa_public_pem_start: .byte 1,2,3,4\n"
        ".global _binary_command_signing_mldsa_public_pem_end\n"
        "_binary_command_signing_mldsa_public_pem_end:\n.popsection\n");

static unsigned calls, ready, health, verified;
static unsigned ota_failures;
static bool valid_signature = true, operation_ok = true;
static char last_operation[64];
bool nm_command_requires_signature(const char *operation)
{
    return !strcmp(operation, "processorInit") || !strcmp(operation, "processorQueueDic") ||
           !strcmp(operation, "processorFirmwareUpdate") ||
           !strcmp(operation, "processorCommand") || !strcmp(operation, "cancelCommand") ||
           !strcmp(operation, "getCmdProcessorHelp") || !strcmp(operation, "getCmdProcessorList") ||
           !strcmp(operation, "processorFirmwareHealthAck");
}
yyjson_mut_doc *nm_command_verify(yyjson_mut_val *data, const char *operation, const char *target,
                                  const unsigned char *key, size_t size)
{
    assert(nm_command_requires_signature(operation));
    assert(!strcmp(target, "owned-route") && key && size == 4);
    ++verified;
    return valid_signature ? nm_json_clone(data) : NULL;
}
yyjson_mut_doc *nm_command_verify_mldsa_event(const char *message, size_t length,
                                              const char *operation, const char *target,
                                              const unsigned char *key, size_t size)
{
    yyjson_mut_doc *doc = nm_json_read(message, length);
    yyjson_mut_doc *result = nm_command_verify(
        yyjson_mut_obj_get(yyjson_mut_doc_get_root(doc), "data"), operation, target, key, size);
    yyjson_mut_doc_free(doc);
    return result;
}
static unsigned check_in, requests;
static const char *expected_oldest_date;
unsigned nm_network_active_check_in(void)
{
    return check_in;
}
bool nm_esp_ota_add_status_fields(yyjson_mut_doc *doc, yyjson_mut_val *data)
{
    return doc && data;
}
bool nm_esp_ota_pending(void)
{
    return false;
}
bool nm_esp_publish_event(const nm_esp_config *config, esp_mqtt_client_handle_t client,
                          const char *topic, yyjson_mut_val *data, nm_message_encoding encoding,
                          const char *type)
{
    (void)client;
    assert(config && data && encoding == NM_MESSAGE_JSON);
    if (!strcmp(topic, "processor/out/ready")) {
        assert(!strcmp(type, "CProcessorReadyObj"));
        ++ready;
        yyjson_mut_val *flag = yyjson_mut_obj_get(data, "RequestHostConfig");
        const char *oldest_date = string_field(data, "OldestDateStartedUtc");
        if (expected_oldest_date && flag)
            assert(oldest_date && !strcmp(oldest_date, expected_oldest_date));
        else
            assert(!oldest_date);
        if (flag) {
            assert(yyjson_mut_is_true(flag));
            assert(yyjson_mut_is_true(yyjson_mut_obj_get(data, "IsProcessorReady")));
            ++requests;
        }
    } else {
        assert(!strcmp(topic, "processor/out/firmware-status"));
        ++health;
    }
    return true;
}
bool nm_esp_publish_event_once(const nm_esp_config *config, esp_mqtt_client_handle_t client,
                               const char *topic, yyjson_mut_val *data, const char *type)
{
    (void)client;
    assert(!strcmp(topic, "processor/out/firmware-status"));
    assert(!strcmp(type, "CProcessorFirmwareStatusObj"));
    assert(!strcmp(string_field(data, "AppID"), config->app_id));
    assert(!strcmp(string_field(data, "AuthKey"), config->auth_key));
    assert(!strcmp(string_field(data, "Status"), "Failed"));
    assert(!strcmp(string_field(data, "RequestId"), "11111111-1111-4111-8111-111111111111"));
    assert(!strcmp(string_field(data, "Version"), "0.6.0"));
    assert(!strcmp(string_field(data, "Message"), "Fresh time synchronization failed"));
    ++ota_failures;
    return true;
}
static void test_subscription_ready(const nm_esp_config *config)
{
    processor agent = {.config = config, .connected = true};
    assert(nm_processor_publish_ready(&agent, true) && requests == 0);
    assert(nm_processor_publish_subscription_ready(&agent, expected_oldest_date) && requests == 1);
    assert(nm_processor_publish_subscription_ready(&agent, expected_oldest_date) && requests == 1);
    check_in = 1;
    expected_oldest_date = "2026-11-29T00:00:00Z";
    assert(nm_processor_publish_ready(&agent, false) && requests == 1);
    assert(nm_processor_publish_subscription_ready(&agent, expected_oldest_date) && requests == 2);
    assert(nm_processor_publish_subscription_ready(&agent, expected_oldest_date) && requests == 2);
    check_in = 0; /* A connection outside a check-in carries ordinary readiness. */
    assert(nm_processor_publish_subscription_ready(&agent, expected_oldest_date) && requests == 2);
    check_in = 2;
    assert(nm_processor_publish_subscription_ready(&agent, expected_oldest_date) && requests == 3);

    expected_oldest_date = NULL;
    processor boot_in_check_in = {.config = config, .connected = true};
    assert(nm_processor_publish_subscription_ready(&boot_in_check_in, NULL) && requests == 4);
    assert(nm_processor_publish_subscription_ready(&boot_in_check_in, NULL) && requests == 4);
}
static bool called(const char *operation, yyjson_mut_val *data)
{
    assert(data && strlen(operation) < sizeof(last_operation));
    ++calls;
    memcpy(last_operation, operation, strlen(operation) + 1);
    return operation_ok;
}
bool nm_processor_cmd_dispatch(processor *agent, const char *operation, yyjson_mut_val *data)
{
    assert(agent);
    return called(operation, data);
}
bool nm_esp_state_init(nm_esp_state *s, const nm_esp_config *c, yyjson_mut_val *data)
{
    (void)s;
    assert(c);
    return called("init", data);
}
bool nm_esp_state_init_mqtt(nm_esp_state *s, const nm_esp_config *c,
                            esp_mqtt_client_handle_t client, yyjson_mut_val *data)
{
    (void)s;
    (void)client;
    assert(c);
    return called("init", data);
}
static bool last_replace_all;
bool nm_esp_state_updates(nm_esp_state *s, const nm_esp_config *c, yyjson_mut_val *data,
                          bool replace_all)
{
    (void)s;
    assert(c && yyjson_mut_is_arr(data));
    last_replace_all = replace_all;
    return called("updates", data);
}
bool nm_esp_state_updates_mqtt(nm_esp_state *s, const nm_esp_config *c,
                               esp_mqtt_client_handle_t client, yyjson_mut_val *data,
                               bool replace_all, yyjson_mut_val *alert_states)
{
    (void)s;
    (void)client;
    (void)alert_states;
    assert(c && yyjson_mut_is_arr(data));
    last_replace_all = replace_all;
    return called("updates", data);
}
bool nm_esp_state_alert(nm_esp_state *s, const nm_esp_config *c, esp_mqtt_client_handle_t client,
                        const char *op, yyjson_mut_val *data)
{
    (void)s;
    (void)client;
    assert(c);
    return called(op, data);
}
bool nm_esp_state_user_event(nm_esp_state *s, yyjson_mut_val *data)
{
    (void)s;
    return called("user", data);
}
bool nm_esp_state_ack(nm_esp_state *s, yyjson_mut_val *data)
{
    (void)s;
    return called("ack", data);
}
bool nm_esp_ota_confirm_from_backend(yyjson_mut_val *data, const char **failure)
{
    assert(failure && !*failure);
    return called("health", data);
}
bool nm_processor_start_update(processor *agent, yyjson_mut_val *data)
{
    assert(agent);
    return called("update", data);
}
static void send(processor *agent, const char *route, const char *op, const char *body)
{
    command message = {0};
    int length = snprintf(message.topic, sizeof(message.topic), "%s/%s", route, op);
    assert(length > 0 && (size_t)length < sizeof(message.topic));
    message.body = (char *)body;
    nm_processor_dispatch(agent, &message);
}
int main(void)
{
    nm_esp_config config = {
        .app_id = "test-app", .auth_key = "test-key", .routing_id = "owned-route"};
    processor agent = {.config = &config, .connected = true, .poll_seconds = 60};
    atomic_init(&agent.updating, false);
    const char *object = "{\"data\":{\"AuthKey\":\"test-key\",\"MonitorIPs\":[]}}";
    const char *protected_ops[] = {"processorInit",           "processorQueueDic",
                                   "processorFirmwareUpdate", "processorFirmwareHealthAck",
                                   "processorCommand",        "cancelCommand",
                                   "getCmdProcessorHelp",     "getCmdProcessorList"};
    for (size_t i = 0; i < sizeof(protected_ops) / sizeof(protected_ops[0]); ++i) {
        unsigned before = calls, checks = verified;
        send(&agent, "other-route", protected_ops[i], object);
        assert(calls == before && verified == checks);
        valid_signature = false;
        send(&agent, "owned-route", protected_ops[i], object);
        assert(calls == before && verified == checks + 1);
        valid_signature = true;
        send(&agent, "owned-route", protected_ops[i], "{\"data\":{\"AuthKey\":\"wrong\"}}");
        assert(calls == before);
        send(&agent, "owned-route", protected_ops[i], object);
        assert(calls == before + 1);
    }
    assert(ready == 2 && health == 1);
    unsigned before_refresh = calls;
    send(&agent, "owned-route", "processorQueueDic",
         "{\"data\":{\"AuthKey\":\"test-key\",\"MonitorIPs\":[],\"ReplaceAllHosts\":true}}");
    assert(calls == before_refresh + 1 && last_replace_all);
    send(&agent, "owned-route", "processorQueueDic", object);
    assert(calls == before_refresh + 2 && !last_replace_all);
    send(&agent, "owned-route", "processorQueueDic",
         "{\"data\":{\"AuthKey\":\"test-key\",\"MonitorIPs\":[],\"ReplaceAllHosts\":\"true\"}}");
    assert(calls == before_refresh + 2);
    operation_ok = false;
    send(&agent, "owned-route", "processorInit", object);
    send(&agent, "owned-route", "processorFirmwareHealthAck", object);
    assert(ready == 2 && health == 1);
    operation_ok = true;
    const char *alerts[] = {"processorAlertFlag", "processorAlertSent", "processorResetAlerts"};
    for (size_t i = 0; i < 3; ++i) {
        send(&agent, "owned-route", alerts[i], "{\"data\":[1,2]}");
        assert(!strcmp(last_operation, alerts[i]));
    }
    send(&agent, "owned-route", "removePingInfos", "{\"data\":{}}");
    assert(!strcmp(last_operation, "ack"));
    send(&agent, "owned-route", "processorUserEvent", "{\"data\":{}}");
    assert(!strcmp(last_operation, "user"));
    send(&agent, "owned-route", "processorWakeUp", "{\"data\":{}}");
    assert(ready == 3);
    send(&agent, "owned-route", "processorConnect", "{\"data\":{\"NextRunInterval\":1001}}");
    assert(agent.poll_seconds == 2);
    const char *bad_intervals[] = {"0", "-1", "86400001", "\"1000\"", "null"};
    for (size_t i = 0; i < 5; ++i) {
        char body[128];
        snprintf(body, sizeof(body), "{\"data\":{\"NextRunInterval\":%s}}", bad_intervals[i]);
        send(&agent, "owned-route", "processorConnect", body);
        assert(agent.poll_seconds == 2);
    }
    unsigned before = calls;
    send(&agent, "owned-route", "unknown", object);
    send(&agent, "owned-route", "processorInit", "{}");
    send(&agent, "owned-route", "removePingInfos", "{broken");
    send(&agent, "owned-route", "processorAlertFlag", "{\"data\":{}}");
    assert(calls == before);
    config.is_quantum_capable = true;
    for (size_t i = 0; i < sizeof(protected_ops) / sizeof(protected_ops[0]); ++i) {
        before = calls;
        valid_signature = false;
        send(&agent, "owned-route", protected_ops[i], object);
        assert(calls == before);
        valid_signature = true;
        send(&agent, "owned-route", protected_ops[i], object);
        assert(calls == before + 1);
    }
    assert(requests == 0);
    atomic_store(&agent.updating, true);
    unsigned ready_before_update = ready;
    assert(!nm_processor_publish_ready(&agent, true) && ready == ready_before_update);
    assert(nm_processor_publish_ready(&agent, false) && ready == ready_before_update + 1);
    atomic_store(&agent.updating, false);
    test_subscription_ready(&config);
    nm_processor_report_ota_failure(&agent, "11111111-1111-4111-8111-111111111111", "0.6.0",
                                    "Fresh time synchronization failed");
    assert(ota_failures == 1);
    agent.connected = false;
    nm_processor_report_ota_failure(&agent, "11111111-1111-4111-8111-111111111111", "0.6.0",
                                    "Fresh time synchronization failed");
    assert(ota_failures == 1);
    puts("Command dispatcher: all 11 operations, signature gating, AuthKey, routing and malformed "
         "input passed");
    return 0;
}
