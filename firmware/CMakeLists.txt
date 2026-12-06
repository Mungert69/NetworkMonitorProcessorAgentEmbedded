cmake_minimum_required(VERSION 3.16)

# lwIP uses the upper FD range for sockets. Reserve 16 descriptors for the
# console and other VFS users in addition to 64 socket slots (IDF requires >=6).
add_compile_definitions(FD_SETSIZE=80)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(networkmonitor_processor_esp32)
if(NOT CONFIG_LIBC_PICOLIBC)
    message(FATAL_ERROR
        "Release firmware requires Picolibc. Select it in sdkconfig.production.")
endif()
if(CONFIG_LIBC_PICOLIBC_NEWLIB_COMPATIBILITY)
    message(FATAL_ERROR
        "Release firmware must not enable Picolibc Newlib compatibility in sdkconfig.production.")
endif()
# esp-mqtt's mqtt_utils.c uses intptr_t without including stdint.h. Newlib's
# transitive headers masked this. Keep the managed component untouched and
# supply the missing standard header only for that library's compilation.
if(TARGET mqtt_utils_lib)
    target_compile_options(mqtt_utils_lib PRIVATE -include stdint.h)
endif()
if(NOT CONFIG_MBEDTLS_THREADING_C OR NOT CONFIG_MBEDTLS_THREADING_PTHREAD)
    message(FATAL_ERROR
        "Concurrent crypto requires MBEDTLS_THREADING_C and MBEDTLS_THREADING_PTHREAD. Enable both in the selected sdkconfig; existing configs retain old values.")
endif()
# ESP-TLS logs a warning and silently keeps the default protocol range when a
# TLS 1.3 request is not compiled in. Backend MQTT, enrollment and OTA are
# restricted to TLS 1.3, so refuse to build a configuration that cannot honour
# that contract. Monitored HTTPS endpoints are not pinned and still negotiate
# with TLS 1.2-only targets.
if(NOT CONFIG_MBEDTLS_SSL_PROTO_TLS1_3)
    message(FATAL_ERROR
        "Backend TLS requires MBEDTLS_SSL_PROTO_TLS1_3. Enable it in sdkconfig.production; ESP-TLS would otherwise fall back to TLS 1.2.")
endif()
include(../cmake/brotli-quality-zero.cmake)
nm_brotli_quality_zero(brotlienc
    "${CMAKE_CURRENT_SOURCE_DIR}/managed_components/espressif__brotli/brotli" "${PYTHON}")
