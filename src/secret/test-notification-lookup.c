/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdlib.h>
#include <systemd/sd-bus.h>

int __real_sd_bus_call_async(sd_bus *bus, sd_bus_slot **slot, sd_bus_message *message,
                             sd_bus_message_handler_t callback, void *userdata, uint64_t usec);

int __wrap_sd_bus_call_async(sd_bus *bus, sd_bus_slot **slot, sd_bus_message *message,
                             sd_bus_message_handler_t callback, void *userdata, uint64_t usec) {
        if (getenv("SECRETD_TEST_OWNER_ERROR") &&
            sd_bus_message_is_method_call(message, "org.freedesktop.DBus", "GetNameOwner"))
                /* Omit the name so the bus returns InvalidArgs instead of NameHasNoOwner. */
                return sd_bus_call_method_async(bus, slot, "org.freedesktop.DBus", "/org/freedesktop/DBus",
                                                "org.freedesktop.DBus", "GetNameOwner", callback, userdata, "");

        return __real_sd_bus_call_async(bus, slot, message, callback, userdata, usec);
}
