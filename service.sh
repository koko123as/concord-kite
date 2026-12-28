#!/system/bin/sh
# late_start service: `concordd boot` waits for the boot to complete, then starts the panel backend
# (WEB_AUTO_START) and the core (AUTO_START); in the background so the boot goes on
/data/adb/concord/bin/concordd boot &
