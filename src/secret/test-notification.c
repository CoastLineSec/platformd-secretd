/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>

#define SECRETD_TESTING
#define main secretd_main
#include "secretd.c"
#undef main

typedef struct Test {
        sd_bus_message *pending;
        unsigned calls;
        unsigned closes;
} Test;

static int notify(sd_bus_message *message, void *userdata, sd_bus_error *error) {
        Test *test = userdata;
        const char *app, *icon, *summary, *body;
        uint32_t id;
        int32_t timeout;

        assert(sd_bus_message_read(message, "susss", &app, &id, &icon, &summary, &body) > 0);
        assert(streq(app, "platformd-secretd"));
        assert(streq(summary, "Scan <&>"));
        assert(streq(body, "Authentication is required to release a protected secret."));
        assert(sd_bus_message_skip(message, "asa{sv}") >= 0);
        assert(sd_bus_message_read(message, "i", &timeout) > 0);
        assert(timeout > 0 && timeout <= 610000);
        assert(!test->pending);
        test->pending = sd_bus_message_ref(message);
        test->calls++;
        return 1;
}

static int close_notification(sd_bus_message *message, void *userdata, sd_bus_error *error) {
        Test *test = userdata;
        uint32_t id;

        assert(sd_bus_message_read(message, "u", &id) > 0 && id == 42U);
        test->closes++;
        return sd_bus_reply_method_return(message, "");
}

static const sd_bus_vtable notification_vtable[] = {
        SD_BUS_VTABLE_START(0),
        SD_BUS_METHOD("Notify", "susssasa{sv}i", "u", notify, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_METHOD("CloseNotification", "u", "", close_notification, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_VTABLE_END,
};

static void run_until(sd_event *event, unsigned *value, unsigned expected) {
        for (unsigned i = 0; *value != expected && i < 1000; i++)
                assert(sd_event_run(event, 10000U) >= 0);
        assert(*value == expected);
}

int main(void) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *client = NULL, *server = NULL;
        Manager manager = { .lock_fd = -1, .store_lock_fd = -1 };
        StepUp su = {};
        Test test = {};
        const char *owner;

        assert(sd_event_new(&event) >= 0);
        assert(sd_bus_open_user(&client) >= 0);
        assert(sd_bus_open_user(&server) >= 0);
        assert(sd_bus_attach_event(client, event, 0) >= 0);
        assert(sd_bus_attach_event(server, event, 0) >= 0);
        assert(sd_bus_add_object_vtable(server, NULL, "/org/freedesktop/Notifications",
                                        "org.freedesktop.Notifications", notification_vtable, &test) >= 0);
        assert(sd_bus_get_unique_name(server, &owner) >= 0);
        manager.bus = client;
        manager_instance = &manager;

        for (unsigned i = 0; i < 2; i++) {
                VerificationNotification *notification = calloc(1, sizeof *notification);

                assert(notification);
                notification->stepup = &su;
                notification->started = true;
                notification->owner = strdup(owner);
                notification->text = strdup("Scan <&>");
                assert(notification->owner && notification->text);
                manager.notifications = notification;
                su.notification = notification;
                su.expires_usec = now_boottime_usec() + 60000000U;
                assert(notification_send(notification) >= 0);
                run_until(event, &test.calls, i + 1);
                assert(test.pending);

                if (i == 0)
                        notification_finish(&su);
                else {
                        notification->stepup = NULL;
                        su.notification = NULL;
                        notification_fail(notification);
                }
                assert(!su.notification);
                assert(manager.notifications);
                assert(sd_bus_reply_method_return(test.pending, "u", 42U) >= 0);
                test.pending = sd_bus_message_unref(test.pending);
                run_until(event, &test.closes, i + 1);
                assert(!manager.notifications);
        }
        manager_clear(&manager);
        manager_instance = NULL;
        return 0;
}
