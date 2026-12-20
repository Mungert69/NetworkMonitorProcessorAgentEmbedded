#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "network.h"
#include "nm_esp.h"
#include "nvs_flash.h"
#include "status_led.h"
#include <inttypes.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

static const char *TAG = "nm_network";
/* IP state and the OTA hold share a word so a delayed IP callback cannot
 * revive a stopped radio and OTA admission can arbitrate with shutdown. */
enum { NM_WIFI_ACCEPT_IP = 1, NM_WIFI_HAS_IP = 2, NM_WIFI_ACQUIRED_IP = 4, NM_WIFI_OTA_HOLD = 8 };
static atomic_uint wifi_link = NM_WIFI_ACCEPT_IP;
static atomic_bool fresh_request, correction_available, correction_applied;
static int64_t boot_us, boot_utc, correction_offset;
static bool recording_started; /* Written before task/callback creation. */
static atomic_uint sync_generation;
static atomic_uint cycle_count, parasite_limit, disconnects;
static atomic_bool awaiting_monitor_policy, hourly_requested;
static atomic_uint active_check_in, backlog_check_in;
static atomic_bool radio_stop_request, radio_stop_ack;
static int64_t radio_stop_deadline;
static unsigned check_in_sequence; /* Network-task owned. Zero is reserved for idle. */
static bool hourly_running, hourly_window;
static int64_t hourly_due, hourly_deadline;
static unsigned retry_cycle, cycle_delay, attempt_disconnects;
static unsigned wifi_max_tx_power_dbm;
static bool wifi_running, wifi_attempting, wifi_was_online;
static int64_t wifi_deadline;
/* Network task owns all retries and SNTP lifecycle; callbacks only signal. */
static unsigned retry_index;
static int64_t wifi_due, ntp_due;
static bool ntp_active;
static unsigned attempt_generation;
static int64_t ntp_deadline, reference_us;
static time_t reference_utc;
static const unsigned retry_seconds[] = {5, 15, 30, 60};

bool nm_network_time_synced(void)
{
    return atomic_load(&sync_generation) != 0;
}
bool nm_network_has_ip(void)
{
    return (atomic_load(&wifi_link) & NM_WIFI_HAS_IP) != 0;
}
bool nm_network_ota_begin(void)
{
    unsigned link = atomic_load(&wifi_link);
    do {
        if (!(link & NM_WIFI_HAS_IP) || (link & NM_WIFI_OTA_HOLD))
            return false;
    } while (!atomic_compare_exchange_weak(&wifi_link, &link, link | NM_WIFI_OTA_HOLD));
    return true;
}
void nm_network_ota_end(void)
{
    atomic_fetch_and(&wifi_link, ~(unsigned)NM_WIFI_OTA_HOLD);
}
void nm_network_cycle_complete(void)
{
    atomic_fetch_add(&cycle_count, 1);
}
void nm_network_monitoring_started(unsigned parasite_max_cycles)
{
    atomic_store(&parasite_limit, parasite_max_cycles);
    atomic_store(&awaiting_monitor_policy, false);
}
void nm_network_hourly(bool enabled)
{
    atomic_store(&hourly_requested, enabled);
}
unsigned nm_network_active_check_in(void)
{
    return atomic_load(&hourly_requested) ? atomic_load(&active_check_in) : 0;
}
void nm_network_backlog_check_in(unsigned check_in)
{
    atomic_store(&backlog_check_in, check_in);
}
bool nm_network_radio_stop_requested(void)
{
    return atomic_load(&radio_stop_request);
}
void nm_network_radio_stop_acknowledge(void)
{
    atomic_store(&radio_stop_ack, true);
}
bool nm_network_ready(void)
{
    return nm_network_has_ip() && atomic_load(&correction_applied);
}
time_t nm_network_recording_time(void)
{
    if (!recording_started || atomic_load(&correction_applied))
        return time(NULL);
    return (time_t)(boot_utc + (esp_timer_get_time() - boot_us) / 1000000);
}
bool nm_network_correction(int64_t *offset)
{
    if (!atomic_load(&correction_available))
        return false;
    if (offset)
        *offset = correction_offset;
    return true;
}
void nm_network_accept_correction(void)
{
    if (!atomic_load(&correction_available))
        return;
    atomic_store(&correction_applied, true);
    nm_status_led_clock(true);
}
static void time_synced(struct timeval *tv)
{
    if (tv && tv->tv_sec >= INT64_C(1640995200)) {
        if (!atomic_load(&correction_available)) {
            correction_offset = (int64_t)tv->tv_sec - (int64_t)nm_network_recording_time();
            atomic_store(&correction_available, true);
        }
        atomic_fetch_add(&sync_generation, 1);
    }
}
static void wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        atomic_fetch_and(&wifi_link, ~(unsigned)NM_WIFI_HAS_IP);
        atomic_fetch_add(&disconnects, 1);
        nm_status_led_wifi(false);
        const wifi_event_sta_disconnected_t *event = data;
        ESP_LOGW(TAG, "Wi-Fi disconnected reason=%u; network task will retry",
                 event ? (unsigned)event->reason : 0u);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        unsigned link = atomic_load(&wifi_link);
        do {
            if (!(link & NM_WIFI_ACCEPT_IP) || (link & NM_WIFI_HAS_IP))
                return;
        } while (!atomic_compare_exchange_weak(&wifi_link, &link,
                                               link | NM_WIFI_HAS_IP | NM_WIFI_ACQUIRED_IP));
        nm_status_led_wifi(true);
        ESP_LOGI(TAG, "Wi-Fi connected and IP assigned");
    }
}
static bool stop_wifi_radio(void)
{
    unsigned link = atomic_load(&wifi_link);
    do {
        if (link & NM_WIFI_OTA_HOLD)
            return false;
    } while (!atomic_compare_exchange_weak(&wifi_link, &link, 0));
    if (wifi_running) {
        esp_err_t error = esp_wifi_stop();
        if (error != ESP_OK && error != ESP_ERR_WIFI_NOT_STARTED) {
            ESP_LOGW(TAG, "Wi-Fi stop failed: %s", esp_err_to_name(error));
            return false;
        }
        wifi_running = false;
    }
    nm_status_led_wifi(false);
    wifi_attempting = false;
    wifi_was_online = false;
    return true;
}

static void cancel_radio_stop(void)
{
    atomic_store(&radio_stop_request, false);
    atomic_store(&radio_stop_ack, false);
    radio_stop_deadline = 0;
}

/* Let the processor task stop MQTT while Wi-Fi is still up before tearing the
 * transport down. A bounded fallback keeps an unresponsive processor from
 * wedging the radio. Returns true once the radio is actually off. */
static bool stop_wifi_radio_coordinated(int64_t now)
{
    unsigned link = atomic_load(&wifi_link);
    if (link & NM_WIFI_OTA_HOLD) {
        cancel_radio_stop();
        return false;
    }
    if (!wifi_running && !(link & NM_WIFI_HAS_IP)) {
        cancel_radio_stop();
        return true;
    }
    if (!atomic_load(&radio_stop_request)) {
        atomic_store(&radio_stop_ack, false);
        atomic_store(&radio_stop_request, true);
        radio_stop_deadline = now + INT64_C(5000000);
        return false;
    }
    if (!atomic_load(&radio_stop_ack) && now < radio_stop_deadline)
        return false;
    if (!stop_wifi_radio())
        return false; /* Keep request/ack for an immediate retry on the next step. */
    cancel_radio_stop();
    return true;
}

static void parasite_wait(unsigned limit, int64_t now)
{
    unsigned link = atomic_load(&wifi_link);
    if (link & (NM_WIFI_HAS_IP | NM_WIFI_OTA_HOLD)) {
        cancel_radio_stop(); /* An IP reply or OTA hold superseded the stop. */
        return;
    }
    if (link & NM_WIFI_ACQUIRED_IP)
        cycle_delay = 0;
    if (!stop_wifi_radio_coordinated(now))
        return;
    cycle_delay = cycle_delay ? cycle_delay * 2 : 1;
    if (cycle_delay > limit)
        cycle_delay = limit;
    retry_cycle = atomic_load(&cycle_count);
    ESP_LOGI(TAG, "Wi-Fi off; retry after %u monitoring cycles", cycle_delay);
}
static esp_err_t start_wifi_radio(void)
{
    esp_err_t error = esp_wifi_start();
    if (error != ESP_OK || !wifi_max_tx_power_dbm)
        return error;

    /* ESP-IDF takes quarter-dBm units and maps them to supported power levels. */
    esp_err_t power_error = esp_wifi_set_max_tx_power((int8_t)(wifi_max_tx_power_dbm * 4));
    if (power_error == ESP_OK)
        ESP_LOGI(TAG, "Wi-Fi transmit power limit requested: %u dBm", wifi_max_tx_power_dbm);
    else
        ESP_LOGW(TAG, "Wi-Fi transmit power limit failed; using driver settings: %s",
                 esp_err_to_name(power_error));
    return ESP_OK;
}

static bool connect_wifi_radio(int64_t now)
{
    esp_err_t error = wifi_running ? ESP_OK : start_wifi_radio();
    if (error == ESP_OK) {
        wifi_running = true;
        unsigned link = atomic_load(&wifi_link);
        do {
            if (link & (NM_WIFI_HAS_IP | NM_WIFI_OTA_HOLD))
                return true;
        } while (!atomic_compare_exchange_weak(&wifi_link, &link, NM_WIFI_ACCEPT_IP));
        attempt_disconnects = atomic_load(&disconnects);
        error = esp_wifi_connect();
    }
    if (error != ESP_OK) {
        ESP_LOGW(TAG, "Wi-Fi attempt failed: %s", esp_err_to_name(error));
        return false;
    }
    wifi_attempting = true;
    wifi_deadline = now + INT64_C(20000000);
    return true;
}

static void hourly_step(int64_t now)
{
    if (!hourly_window) {
        if (now < hourly_due) {
            if (!wifi_running && !nm_network_has_ip())
                cancel_radio_stop();
            else if (!stop_wifi_radio_coordinated(now))
                return;
            nm_status_led_hourly_wait(true);
            return;
        }
        nm_status_led_hourly_wait(false);
        hourly_due = now + INT64_C(3600000000);
        hourly_deadline = now + INT64_C(120000000);
        hourly_window = true;
        if (++check_in_sequence == 0)
            ++check_in_sequence;
        atomic_store(&active_check_in, check_in_sequence);
        ESP_LOGI(TAG, "Hourly Wi-Fi check-in started");
        if (nm_network_has_ip())
            return;
        if (wifi_attempting && now < wifi_deadline)
            return;
        if (connect_wifi_radio(now))
            return;
    } else if (now < hourly_deadline ||
               (nm_network_has_ip() && atomic_load(&backlog_check_in) == check_in_sequence)) {
        unsigned link = atomic_load(&wifi_link);
        if ((link & NM_WIFI_HAS_IP) ||
            (!(link & NM_WIFI_ACQUIRED_IP) && wifi_attempting && now < wifi_deadline &&
             attempt_disconnects == atomic_load(&disconnects)))
            return;
    }
    if (now >= hourly_due)
        hourly_due = now + INT64_C(3600000000);
    hourly_window = false;
    atomic_store(&active_check_in, 0);
    if (stop_wifi_radio_coordinated(now))
        nm_status_led_hourly_wait(true);
    ESP_LOGI(TAG, "Hourly Wi-Fi check-in ended");
}

static void parasite_step(int64_t now, unsigned limit)
{
    unsigned link = atomic_fetch_and(&wifi_link, ~(unsigned)NM_WIFI_ACQUIRED_IP);
    if (link & (NM_WIFI_HAS_IP | NM_WIFI_ACQUIRED_IP)) {
        wifi_was_online = true;
        cycle_delay = 0;
        wifi_attempting = false;
    }
    if (link & NM_WIFI_HAS_IP)
        return;
    if (wifi_attempting && now < wifi_deadline && attempt_disconnects == atomic_load(&disconnects))
        return;
    if (wifi_attempting || wifi_was_online) {
        parasite_wait(limit, now);
        return;
    }
    if (atomic_load(&cycle_count) - retry_cycle < cycle_delay)
        return;
    if (!connect_wifi_radio(now)) {
        wifi_attempting = true;
        wifi_deadline = now;
        parasite_wait(limit, now);
    }
}
static void service_wifi(int64_t now)
{
    unsigned limit = atomic_load(&parasite_limit);
    bool hourly = limit && atomic_load(&hourly_requested);
    if (hourly != hourly_running) {
        if (atomic_load(&radio_stop_request)) {
            if (!atomic_load(&radio_stop_ack)) {
                /* A mode change before the processor quiesced MQTT keeps the
                 * active link. The processor restarts MQTT if it saw the
                 * request in the same loop. */
                cancel_radio_stop();
            } else if (!stop_wifi_radio_coordinated(now)) {
                return; /* Finish the acknowledged teardown before changing mode. */
            }
        }
        hourly_running = hourly;
        hourly_window = false;
        atomic_store(&active_check_in, 0);
        hourly_due = now;
        if (!hourly) {
            nm_status_led_hourly_wait(false);
            cycle_delay = 0;
            wifi_attempting = false;
            wifi_was_online = false;
        }
    }
    if (hourly)
        hourly_step(now);
    else if (limit)
        parasite_step(now, limit);
    else if (!nm_network_has_ip() && now >= wifi_due) {
        esp_err_t error = esp_wifi_connect();
        unsigned delay = retry_seconds[retry_index];
        if (retry_index + 1 < sizeof(retry_seconds) / sizeof(retry_seconds[0]))
            ++retry_index;
        wifi_due = now + (int64_t)delay * 1000000;
        ESP_LOGI(TAG, "Wi-Fi attempt: %s; next retry in %u s", esp_err_to_name(error), delay);
    }
}
/* One nonblocking service step; also exercised directly by native tests. */
static void network_step(int64_t now)
{
    if (atomic_load(&awaiting_monitor_policy))
        return;
    /* Keep servicing SNTP while OTA owns the radio. */
    if (!(atomic_load(&wifi_link) & NM_WIFI_OTA_HOLD))
        service_wifi(now);
    bool connected = nm_network_has_ip();
    if (connected) {
        retry_index = 0;
        /* A later loss gets one prompt attempt, then the normal backoff. */
        wifi_due = now;
    }
    if (ntp_active) {
        unsigned generation = atomic_load(&sync_generation);
        if (generation != attempt_generation || now >= ntp_deadline || !connected) {
            /* Deinit stops SDK retransmissions too; the task owns retry timing. */
            esp_netif_sntp_deinit();
            ntp_active = false;
            ntp_due = now + INT64_C(60000000);
            if (generation != attempt_generation) {
                int64_t correction =
                    (int64_t)time(NULL) - ((int64_t)reference_utc + (now - reference_us) / 1000000);

                ESP_LOGI(TAG,
                         "NTP synchronized; clock correction=%" PRId64
                         " s; data awaits processor correction",
                         correction);
            } else {
                ESP_LOGW(TAG, "NTP unavailable; collecting with %s time, retry in 60 s",
                         nm_network_time_synced() ? "previously synchronized" : "unverified");
            }
        }
    }
    bool requested = atomic_exchange(&fresh_request, false);
    if (connected && !ntp_active && ((!nm_network_time_synced() && now >= ntp_due) || requested)) {
        reference_us = now;
        reference_utc = time(NULL);
        attempt_generation = atomic_load(&sync_generation);
        esp_sntp_config_t config = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
        config.sync_cb = time_synced;
        config.wait_for_sync = false;
        esp_err_t error = esp_netif_sntp_init(&config);
        ntp_active = error == ESP_OK;
        ntp_deadline = now + INT64_C(15000000);
        ntp_due = now + INT64_C(60000000);
        if (!ntp_active)
            ESP_LOGW(TAG, "NTP startup failed: %s; retry in 60 s", esp_err_to_name(error));
    }
}
static void network_task(void *arg)
{
    (void)arg;
    for (;;) {
        network_step(esp_timer_get_time());
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}
/* OTA explicitly requests a NEW reply, never trusts the restored clock. Only
 * this caller waits; monitoring startup and cycles never use this function. */
bool nm_esp_clock_sync(void)
{
    if (!nm_network_has_ip())
        return false;
    unsigned generation = atomic_load(&sync_generation);
    atomic_store(&fresh_request, true);
    int64_t deadline = esp_timer_get_time() + INT64_C(18000000);
    while (esp_timer_get_time() < deadline) {
        if (!nm_network_has_ip())
            break;
        if (atomic_load(&sync_generation) != generation)
            return true;
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    ESP_LOGW(TAG, "Fresh time synchronization failed; refusing OTA command");
    return false;
}
bool nm_esp_wifi_connect(const nm_esp_config *config)
{
    int64_t saved = nm_esp_storage_clock_load();
    time_t current = time(NULL);
    /* The existing wire date is seconds since 2022; never underflow it on a
     * first offline boot. The fallback is deliberately provisional. */
    if (current < 1640995200 || saved > (int64_t)current) {
        struct timeval tv = {.tv_sec = saved >= 1640995200 ? saved : 1640995200};
        if (settimeofday(&tv, NULL) != 0)
            return false;
    }
    boot_us = esp_timer_get_time();
    boot_utc = (int64_t)time(NULL);
    recording_started = true;
    ESP_LOGW(TAG,
             "Boot clock=%" PRId64 " (%s); unverified until NTP and persisted timestamp correction",
             (int64_t)time(NULL), saved >= 1640995200 ? "saved checkpoint" : "no checkpoint");
    if (nvs_flash_init() != ESP_OK || esp_netif_init() != ESP_OK ||
        esp_event_loop_create_default() != ESP_OK || !esp_netif_create_default_wifi_sta())
        return false;
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    if (esp_wifi_init(&init) != ESP_OK)
        return false;
    if (esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event, NULL) != ESP_OK ||
        esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event, NULL) != ESP_OK)
        return false;
    wifi_config_t wifi = {0};
    memcpy(wifi.sta.ssid, config->wifi_ssid, strlen(config->wifi_ssid));
    memcpy(wifi.sta.password, config->wifi_password, strlen(config->wifi_password));
    wifi.sta.threshold.authmode = *config->wifi_password ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    if (esp_wifi_set_mode(WIFI_MODE_STA) != ESP_OK ||
        esp_wifi_set_config(WIFI_IF_STA, &wifi) != ESP_OK)
        return false;
    unsigned limit = config->auth_device || config->wifi_setup || nm_esp_ota_pending()
                         ? 0
                         : config->parasite_wifi_max_cycles;
    wifi_max_tx_power_dbm = config->parasite_wifi_max_cycles ? config->wifi_max_tx_power_dbm : 0;
    if (!limit) {
        if (start_wifi_radio() != ESP_OK)
            return false;
        wifi_running = true;
    }
    atomic_store(&awaiting_monitor_policy, limit != 0);
    if (xTaskCreate(network_task, "nm_network", 4096, NULL, 2, NULL) != pdPASS)
        return false;
    if (config->wifi_setup) {
        /* Interactive provisioning still needs a bounded connectivity check. */
        int64_t deadline = esp_timer_get_time() + INT64_C(30000000);
        while (!nm_network_has_ip() && esp_timer_get_time() < deadline)
            vTaskDelay(pdMS_TO_TICKS(100));
        return nm_network_has_ip();
    }
    return true;
}
