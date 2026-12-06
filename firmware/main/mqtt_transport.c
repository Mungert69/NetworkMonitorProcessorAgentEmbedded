#include "mqtt_transport.h"

#include "esp_log.h"
#include "esp_transport_ssl.h"

static const char *TAG = "nm_mqtt_tls";

bool nm_mqtt_transport_require_tls13(esp_mqtt_event_handle_t event)
{
    if (!event || !event->client)
        return false;
    /* The API takes a mutable scheme; the transport list is keyed by this exact
     * value. A plain mqtt:// client has no "mqtts" entry, so it is unchanged. */
    char scheme[] = MQTT_OVER_SSL_SCHEME;
    esp_transport_handle_t transport = esp_mqtt_client_get_transport(event->client, scheme);
    if (!transport)
        return false;
    esp_transport_ssl_set_tls_version(transport, ESP_TLS_VER_TLS_1_3);
    ESP_LOGD(TAG, "broker connection restricted to TLS 1.3");
    return true;
}
