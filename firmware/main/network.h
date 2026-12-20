#ifndef NM_NETWORK_H
#define NM_NETWORK_H
#include <stdbool.h>
#include <stdint.h>
#include <time.h>
/* Atomic, nonblocking queries. Ready requires IP, an NTP reply and committed timestamp correction
 * in this boot. Once synchronized, temporary NTP failure does not invalidate a running clock. */
bool nm_network_ready(void);
bool nm_network_has_ip(void);
/* OTA owns the radio only if it acquires the hold while the link has IP. */
bool nm_network_ota_begin(void);
void nm_network_ota_end(void);
/* Called by the processor after each completed monitoring cycle. */
void nm_network_cycle_complete(void);
/* Called by the processor once enrollment and startup have finished. */
void nm_network_monitoring_started(unsigned parasite_max_cycles);
/* Processor requests hourly check-ins instead of cycle-based retries. */
void nm_network_hourly(bool enabled);
/* Atomic query. Zero outside a scheduled hourly Wi-Fi window. */
unsigned nm_network_active_check_in(void);
/* Allow the current hourly window to continue past its ordinary deadline.
 * Processor task supplies the current check-in number, or zero to release it. */
void nm_network_backlog_check_in(unsigned check_in);
/* Radio teardown handshake: the network task asks the processor task to stop
 * MQTT while the link is still up. The processor acknowledges; the network
 * task then stops the radio. Requests and acknowledgements are atomic. */
bool nm_network_radio_stop_requested(void);
void nm_network_radio_stop_acknowledge(void);
bool nm_network_time_synced(void);
/* Provisional monotonic recording timeline until the processor commits the
 * one-time correction. Offset is published once and remains stable this boot. */
time_t nm_network_recording_time(void);
bool nm_network_correction(int64_t *offset);
/* Processor task only, after corrected snapshot is durable. Nonblocking. */
void nm_network_accept_correction(void);
#endif
