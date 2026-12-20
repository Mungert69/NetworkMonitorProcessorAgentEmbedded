/* Actual production network task steps; only SDK/clock boundaries substituted. */
#include "platform.h"
#include <assert.h>
#include <stdio.h>
#define NM_ESP_H
typedef struct {
    const char *wifi_ssid, *wifi_password;
    bool wifi_setup, auth_device;
    unsigned parasite_wifi_max_cycles;
    unsigned wifi_max_tx_power_dbm;
} nm_esp_config;
bool nm_esp_ota_pending(void);
#define NM_STATUS_LED_H
static bool led_hourly_wait;
static void nm_status_led_hourly_wait(bool waiting)
{
    led_hourly_wait = waiting;
}
static void nm_status_led_wifi(bool connected)
{
    (void)connected;
}
static void nm_status_led_clock(bool synced)
{
    (void)synced;
}
#define time test_time
#define settimeofday test_settimeofday
#include "../../firmware/main/network.c"
#undef time
#undef settimeofday
static int64_t now_us, saved_clock;
static time_t wall;
static unsigned connects, ntp_inits, ntp_stops, tasks, wifi_starts, wifi_stops;
static unsigned wifi_stop_failures;
static unsigned power_sets;
static int8_t power_units;
static bool init_fail, task_fail, ntp_fail, connect_fail, auto_step, auto_reply;
static bool wifi_stop_fail;
static bool ota_pending;
static void (*sync_callback)(struct timeval *);
time_t test_time(time_t *out)
{
    if (out)
        *out = wall;
    return wall;
}
int test_settimeofday(const struct timeval *tv, const void *zone)
{
    (void)zone;
    wall = tv->tv_sec;
    return 0;
}
int64_t esp_timer_get_time(void)
{
    return now_us;
}
bool nm_esp_ota_pending(void)
{
    return ota_pending;
}
int64_t nm_esp_storage_clock_load(void)
{
    return saved_clock;
}
void vTaskDelay(unsigned ms)
{
    now_us += (int64_t)ms * 1000;
    if (auto_step)
        network_step(now_us);
    if (auto_reply && ntp_active) {
        struct timeval tv = {.tv_sec = 1800000000};
        wall = tv.tv_sec;
        sync_callback(&tv);
    }
}
int xTaskCreate(void (*fn)(void *), const char *name, unsigned stack, void *arg, unsigned priority,
                void *handle)
{
    (void)name;
    (void)arg;
    (void)priority;
    (void)handle;
    assert(fn == network_task && stack == 4096);
    ++tasks;
    return task_fail ? 0 : pdPASS;
}
int nvs_flash_init(void)
{
    return init_fail ? ESP_FAIL : ESP_OK;
}
int esp_netif_init(void)
{
    return ESP_OK;
}
int esp_event_loop_create_default(void)
{
    return ESP_OK;
}
void *esp_netif_create_default_wifi_sta(void)
{
    return &wall;
}
int esp_wifi_init(const wifi_init_config_t *c)
{
    assert(c);
    return ESP_OK;
}
int esp_event_handler_register(esp_event_base_t base, int id,
                               void (*fn)(void *, esp_event_base_t, int32_t, void *), void *arg)
{
    (void)base;
    (void)id;
    (void)arg;
    assert(fn == wifi_event);
    return ESP_OK;
}
int esp_wifi_set_mode(int mode)
{
    assert(mode == WIFI_MODE_STA);
    return ESP_OK;
}
int esp_wifi_set_config(int interface, const wifi_config_t *config)
{
    assert(interface == WIFI_IF_STA && !strcmp(config->sta.ssid, "test"));
    return ESP_OK;
}
int esp_wifi_start(void)
{
    ++wifi_starts;
    return ESP_OK;
}
int esp_wifi_set_max_tx_power(int8_t power)
{
    assert(wifi_starts == wifi_stops + 1);
    ++power_sets;
    power_units = power;
    return ESP_OK;
}
int esp_wifi_stop(void)
{
    if (wifi_stop_fail) {
        ++wifi_stop_failures;
        return ESP_FAIL;
    }
    ++wifi_stops;
    return ESP_OK;
}
int esp_wifi_connect(void)
{
    ++connects;
    return connect_fail ? ESP_FAIL : ESP_OK;
}
int esp_netif_sntp_init(const esp_sntp_config_t *c)
{
    assert(c && !c->wait_for_sync);
    sync_callback = c->sync_cb;
    ++ntp_inits;
    return ntp_fail ? ESP_FAIL : ESP_OK;
}
void esp_netif_sntp_deinit(void)
{
    ++ntp_stops;
}
const char *esp_err_to_name(int error)
{
    (void)error;
    return "mock";
}
static void reset(void)
{
    atomic_store(&wifi_link, NM_WIFI_ACCEPT_IP);
    atomic_store(&cycle_count, 0);
    atomic_store(&parasite_limit, 0);
    atomic_store(&awaiting_monitor_policy, false);
    nm_network_hourly(false);
    hourly_running = hourly_window = false;
    atomic_store(&active_check_in, 0);
    nm_network_backlog_check_in(0);
    atomic_store(&radio_stop_request, false);
    atomic_store(&radio_stop_ack, false);
    radio_stop_deadline = 0;
    check_in_sequence = 0;
    hourly_due = hourly_deadline = 0;
    atomic_store(&disconnects, 0);
    retry_cycle = cycle_delay = attempt_disconnects = 0;
    wifi_deadline = 0;
    wifi_attempting = wifi_running = wifi_was_online = false;
    wifi_starts = wifi_stops = wifi_stop_failures = 0;
    power_sets = 0;
    power_units = 0;
    ota_pending = false;
    atomic_store(&fresh_request, false);
    atomic_store(&sync_generation, 0);
    atomic_store(&correction_available, false);
    atomic_store(&correction_applied, false);
    recording_started = false;
    boot_us = boot_utc = correction_offset = 0;
    retry_index = 0;
    wifi_due = ntp_due = 0;
    ntp_active = false;
    connects = ntp_inits = ntp_stops = tasks = 0;
    now_us = saved_clock = wall = 0;
    init_fail = task_fail = ntp_fail = connect_fail = auto_step = auto_reply = false;
    wifi_stop_fail = false;
}
/* Simulate a prompt processor ack arriving in the same network tick. */
static void step(unsigned seconds)
{
    now_us = (int64_t)seconds * 1000000;
    network_step(now_us);
    if (atomic_load(&radio_stop_request)) {
        nm_network_radio_stop_acknowledge();
        network_step(now_us);
    }
}
static void parasite_retries(nm_esp_config c)
{
    reset();
    c.parasite_wifi_max_cycles = 4;
    c.wifi_max_tx_power_dbm = 2;
    assert(nm_esp_wifi_connect(&c));
    step(0);
    assert(connects == 0);
    nm_network_monitoring_started(c.parasite_wifi_max_cycles);
    step(0);
    assert(connects == 1 && wifi_starts == 1 && wifi_stops == 0);
    assert(power_sets == 1 && power_units == 8);
    step(19);
    assert(wifi_stops == 0);
    step(20); /* No IP, even without a disconnect event. */
    assert(connects == 1 && wifi_stops == 1 && cycle_delay == 1);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    assert(!nm_network_has_ip()); /* An IP event after stop cannot resume probes. */
    step(3600);
    assert(connects == 1); /* Time alone cannot trigger another attempt. */
    unsigned second = 3600;
    for (unsigned round = 0; round < 4; ++round) {
        unsigned wait = round < 2 ? 1U << round : 4;
        unsigned before = connects;
        assert(cycle_delay == wait);
        for (unsigned i = 1; i < wait; ++i) {
            nm_network_cycle_complete();
            step(++second);
            assert(connects == before);
        }
        nm_network_cycle_complete();
        step(++second);
        assert(connects == before + 1);
        assert(power_sets == wifi_starts && power_units == 8);
        wifi_event(NULL, WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, NULL);
        step(++second);
        assert(wifi_starts == wifi_stops);
    }
    for (unsigned i = 0; i < 4; ++i)
        nm_network_cycle_complete();
    step(++second);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    step(++second);
    assert(nm_network_has_ip() && cycle_delay == 0);
    unsigned before = connects;
    wifi_event(NULL, WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, NULL);
    step(++second);
    assert(connects == before && cycle_delay == 1 && wifi_starts == wifi_stops);
    nm_network_cycle_complete();
    connect_fail = true;
    step(++second);
    assert(connects == before + 1 && cycle_delay == 2 && wifi_starts == wifi_stops);

    reset();
    c.auth_device = true;
    assert(nm_esp_wifi_connect(&c));
    connect_fail = true;
    step(0);
    step(5);
    assert(connects == 2 && wifi_stops == 0); /* Enrollment still needs Wi-Fi retries. */
    reset();
    c.auth_device = false;
    ota_pending = true;
    assert(nm_esp_wifi_connect(&c));
    connect_fail = true;
    step(0);
    step(5);
    assert(connects == 2 && wifi_stops == 0); /* OTA verification pauses monitoring cycles. */
    ota_pending = false;
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    nm_network_monitoring_started(c.parasite_wifi_max_cycles);
    wifi_event(NULL, WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, NULL);
    step(6);
    assert(connects == 2 && wifi_stops == 1 && cycle_delay == 1);
}

static void hourly_retries(nm_esp_config c)
{
    reset();
    c.parasite_wifi_max_cycles = 4;
    assert(nm_esp_wifi_connect(&c));
    nm_network_hourly(true);
    nm_network_monitoring_started(c.parasite_wifi_max_cycles);
    step(0);
    assert(connects == 1 && wifi_starts == 1);
    unsigned first = nm_network_active_check_in();
    assert(first);
    assert(!led_hourly_wait);
    step(20);
    assert(wifi_stops == 1 && !hourly_window);
    assert(!nm_network_active_check_in());
    assert(led_hourly_wait);
    for (unsigned i = 0; i < 64; ++i)
        nm_network_cycle_complete();
    step(3599);
    assert(connects == 1);
    step(3600);
    assert(connects == 2);
    unsigned second = nm_network_active_check_in();
    assert(second && second != first);
    assert(!led_hourly_wait);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    step(3719);
    assert(nm_network_has_ip());
    assert(nm_network_active_check_in() == second);
    step(3720);
    assert(wifi_stops == 2 && !nm_network_has_ip());
    assert(!nm_network_active_check_in());
    assert(led_hourly_wait);
    step(7200);
    assert(connects == 3);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    wifi_event(NULL, WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, NULL);
    step(7201);
    assert(wifi_stops == 3 && !hourly_window);
    nm_network_hourly(false);
    step(7202);
    assert(connects == 4 && wifi_starts == 4);
    assert(!led_hourly_wait);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    nm_network_hourly(true);
    step(7203);
    assert(connects == 4 && hourly_window);
    nm_network_hourly(false);
    step(7204);
    assert(connects == 4 && nm_network_has_ip());
    assert(!nm_network_active_check_in());
}

static void ota_holds_check_in(nm_esp_config c)
{
    reset();
    c.parasite_wifi_max_cycles = 4;
    assert(nm_esp_wifi_connect(&c));
    nm_network_hourly(true);
    nm_network_monitoring_started(c.parasite_wifi_max_cycles);
    step(0);
    assert(!nm_network_ota_begin());
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    auto_reply = true;
    step(1);
    step(2);
    step(119);
    assert(nm_network_ota_begin());
    assert(!nm_network_ota_begin() && !stop_wifi_radio());
    auto_step = true;
    assert(nm_esp_clock_sync());
    step(122);
    assert(nm_network_has_ip() && wifi_stops == 0);
    nm_network_ota_end();
    step(123);
    assert(!nm_network_has_ip() && wifi_stops == 1 && !nm_network_ota_begin());
}

static void backlog_holds_only_its_check_in(nm_esp_config c)
{
    reset();
    c.parasite_wifi_max_cycles = 4;
    assert(nm_esp_wifi_connect(&c));
    nm_network_hourly(true);
    nm_network_monitoring_started(c.parasite_wifi_max_cycles);
    step(0);
    unsigned first = nm_network_active_check_in();
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    nm_network_backlog_check_in(first);
    step(121);
    assert(nm_network_has_ip() && nm_network_active_check_in() == first);
    wifi_event(NULL, WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, NULL);
    step(122);
    assert(!nm_network_has_ip() && !nm_network_active_check_in());
    step(3600);
    unsigned second = nm_network_active_check_in();
    assert(second && second != first);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    step(3720);
    assert(!nm_network_has_ip() && !nm_network_active_check_in());
    step(7200);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    nm_network_backlog_check_in(nm_network_active_check_in());
    step(7320);
    assert(nm_network_has_ip());
    nm_network_backlog_check_in(0);
    step(7321);
    assert(!nm_network_has_ip());
}

static void radio_stop_handshake(nm_esp_config c)
{
    reset();
    c.parasite_wifi_max_cycles = 4;
    assert(nm_esp_wifi_connect(&c));
    nm_network_hourly(true);
    nm_network_monitoring_started(c.parasite_wifi_max_cycles);
    step(0);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    assert(nm_network_has_ip());
    now_us = INT64_C(120) * 1000000;
    network_step(now_us);
    assert(!hourly_window && !nm_network_active_check_in());
    assert(nm_network_radio_stop_requested() && nm_network_has_ip());
    assert(wifi_stops == 0); /* MQTT still has the link to stop cleanly. */
    nm_network_radio_stop_acknowledge();
    now_us += INT64_C(1000000);
    network_step(now_us);
    assert(wifi_stops == 1 && !nm_network_has_ip());
    assert(!nm_network_radio_stop_requested());

    /* An unresponsive processor cannot wedge the radio forever. */
    reset();
    assert(nm_esp_wifi_connect(&c));
    nm_network_hourly(true);
    nm_network_monitoring_started(c.parasite_wifi_max_cycles);
    step(0);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    now_us = INT64_C(120) * 1000000;
    network_step(now_us);
    assert(nm_network_radio_stop_requested() && nm_network_has_ip());
    now_us += INT64_C(4000000);
    network_step(now_us);
    assert(wifi_stops == 0 && nm_network_has_ip());
    now_us += INT64_C(1000000);
    network_step(now_us);
    assert(wifi_stops == 1 && !nm_network_has_ip());
    assert(!nm_network_radio_stop_requested());
}

static void normal_mode_keeps_radio(nm_esp_config c)
{
    reset();
    c.parasite_wifi_max_cycles = 0;
    assert(nm_esp_wifi_connect(&c));
    assert(wifi_starts == 1 && wifi_stops == 0);
    step(0);
    assert(connects == 1 && !nm_network_radio_stop_requested());
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    assert(nm_network_has_ip());
    /* Hourly scheduling is ignored without a parasite policy. */
    nm_network_hourly(true);
    step(7200);
    assert(nm_network_has_ip() && !nm_network_radio_stop_requested());
    assert(wifi_starts == 1 && wifi_stops == 0);
    /* An ordinary loss keeps the driver and MQTT lifecycle in normal mode. */
    wifi_event(NULL, WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, NULL);
    assert(!nm_network_has_ip());
    step(7201);
    assert(connects == 2);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    assert(nm_network_has_ip() && !nm_network_radio_stop_requested());
    /* OTA holds normal-mode retries without starting a teardown handshake. */
    assert(nm_network_ota_begin());
    step(10801);
    assert(nm_network_has_ip() && wifi_stops == 0);
    assert(!nm_network_radio_stop_requested());
    nm_network_ota_end();
    step(10802);
    assert(nm_network_has_ip() && wifi_stops == 0);
    nm_network_hourly(false);
}

static void radio_stop_mode_change(nm_esp_config c)
{
    reset();
    c.parasite_wifi_max_cycles = 4;
    assert(nm_esp_wifi_connect(&c));
    nm_network_hourly(true);
    nm_network_monitoring_started(c.parasite_wifi_max_cycles);
    step(0);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    now_us = INT64_C(120) * 1000000;
    network_step(now_us);
    assert(nm_network_radio_stop_requested() && nm_network_has_ip());
    /* Switching to a network-monitor policy before the ack cancels teardown. */
    nm_network_hourly(false);
    network_step(now_us);
    assert(!nm_network_radio_stop_requested() && nm_network_has_ip());
    assert(wifi_stops == 0);

    reset();
    assert(nm_esp_wifi_connect(&c));
    nm_network_hourly(true);
    nm_network_monitoring_started(c.parasite_wifi_max_cycles);
    step(0);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    now_us = INT64_C(120) * 1000000;
    network_step(now_us);
    nm_network_radio_stop_acknowledge();
    nm_network_hourly(false);
    network_step(now_us);
    /* Once the processor acknowledged, finish stopping before mode service. */
    assert(wifi_stops == 1 && !nm_network_has_ip());
    assert(!nm_network_radio_stop_requested());
}

static void radio_stop_failure_retries(nm_esp_config c)
{
    reset();
    c.parasite_wifi_max_cycles = 4;
    assert(nm_esp_wifi_connect(&c));
    nm_network_hourly(true);
    nm_network_monitoring_started(c.parasite_wifi_max_cycles);
    step(0);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    now_us = INT64_C(120) * 1000000;
    network_step(now_us);
    assert(nm_network_radio_stop_requested());
    nm_network_radio_stop_acknowledge();
    wifi_stop_fail = true;
    network_step(now_us);
    assert(wifi_stop_failures == 1 && wifi_stops == 0);
    assert(nm_network_radio_stop_requested());
    wifi_stop_fail = false;
    now_us += INT64_C(1000000);
    network_step(now_us);
    assert(wifi_stops == 1 && !nm_network_radio_stop_requested());
}

int main(void)
{
    nm_esp_config c = {.wifi_ssid = "test", .wifi_password = "password"};
    reset();
    normal_mode_keeps_radio(c);
    radio_stop_handshake(c);
    radio_stop_mode_change(c);
    radio_stop_failure_retries(c);
    ota_holds_check_in(c);
    backlog_holds_only_its_check_in(c);
    reset();
    assert(nm_esp_wifi_connect(&c)); /* Offline startup returns without waiting. */
    assert(tasks == 1 && now_us == 0 && wall == 1640995200 && !nm_network_ready());
    assert(power_sets == 0);
    connect_fail = true;
    step(0);
    assert(connects == 1);
    wifi_event(NULL, WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, NULL);
    step(4);
    assert(connects == 1); /* Callbacks cannot bypass backoff. */
    step(5);
    assert(connects == 2);
    step(19);
    assert(connects == 2);
    step(20);
    assert(connects == 3);
    step(50);
    assert(connects == 4);
    step(109);
    assert(connects == 4);
    step(110);
    assert(connects == 5);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    step(111);
    assert(ntp_inits == 1 && !nm_network_ready());
    step(126);
    assert(ntp_stops == 1 && !nm_network_ready());
    step(185);
    assert(ntp_inits == 1);
    step(186);
    assert(ntp_inits == 2);
    struct timeval tv = {.tv_sec = 1800000000};
    wall = tv.tv_sec;
    sync_callback(&tv);
    assert(nm_network_time_synced() && !nm_network_ready());
    int64_t offset;
    assert(nm_network_correction(&offset));
    assert(offset == 1800000000 - 1640995200 - 186);
    assert(nm_network_recording_time() == 1640995200 + 186);
    /* NTP changes wall time, but in-flight probes keep the provisional timeline. */
    nm_network_accept_correction();
    assert(nm_network_ready() && nm_network_recording_time() == wall);
    step(187);
    assert(ntp_stops == 2);
    step(247);
    assert(ntp_inits == 2); /* No periodic resync after the one boot event. */
    step(262);
    assert(nm_network_ready());
    wifi_event(NULL, WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, NULL);
    assert(!nm_network_ready() && nm_network_time_synced());
    step(263);
    assert(connects == 6 && retry_index == 1);
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    assert(nm_network_ready());
    auto_step = auto_reply = true;
    assert(nm_esp_clock_sync()); /* OTA requires and gets a new reply. */
    auto_reply = false;
    assert(!nm_esp_clock_sync()); /* An old synchronization cannot satisfy OTA. */
    reset();
    saved_clock = 1770000000;
    assert(nm_esp_wifi_connect(&c) && wall == saved_clock && !nm_network_time_synced());
    reset();
    c.wifi_setup = true;
    assert(!nm_esp_wifi_connect(&c) && now_us == 30000000);
    c.wifi_setup = false;
    reset();
    init_fail = true;
    assert(!nm_esp_wifi_connect(&c));
    reset();
    task_fail = true;
    assert(!nm_esp_wifi_connect(&c));
    reset();
    wifi_event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, NULL);
    ntp_fail = true;
    step(0);
    step(59);
    assert(ntp_inits == 1 && !nm_network_ready());
    step(60);
    assert(ntp_inits == 2);
    reset();
    c.wifi_max_tx_power_dbm = 20;
    assert(nm_esp_wifi_connect(&c));
    assert(power_sets == 0 && connects == 0);
    step(0);
    assert(power_sets == 0 && connects == 1);
    parasite_retries(c);
    hourly_retries(c);
    puts("network normal and parasite retry, readiness, NTP and OTA tests passed");
}
