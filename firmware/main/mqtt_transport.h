#ifndef NM_MQTT_TRANSPORT_H
#define NM_MQTT_TRANSPORT_H

#include <stdbool.h>

#include "mqtt_client.h"

/* Applies the broker TLS policy to the transport selected for this connection
 * attempt. Call only from MQTT_EVENT_BEFORE_CONNECT, after ESP-MQTT has chosen
 * the transport but before it connects. Plain mqtt:// brokers have no TLS
 * transport and are left unchanged. Returns true when the connection is TLS and
 * was restricted to TLS 1.3; certificate and hostname verification stay in
 * force because the existing transport configuration is only tightened. */
bool nm_mqtt_transport_require_tls13(esp_mqtt_event_handle_t event);

#endif
