/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <systemd/sd-login.h>

int __wrap_sd_pid_get_session(pid_t pid, char **ret) {
        const char *caller = getenv("SECRETD_TEST_CALLER");

        assert(pid > 0 && caller);
        if (strcmp(caller, "none") == 0)
                return -ENODATA;
        if (strcmp(caller, "error") == 0)
                return -EIO;
        *ret = strdup(caller);
        return *ret ? 0 : -ENOMEM;
}

int __wrap_sd_uid_get_sessions(uid_t uid, int require_active, char ***ret) {
        char **sessions;

        assert(uid == getuid());
        if (!require_active)
                return -ENODATA;

        sessions = calloc(3, sizeof(char *));
        assert(sessions);
        sessions[0] = strdup("remote");
        sessions[1] = strdup("local");
        assert(sessions[0] && sessions[1]);
        *ret = sessions;
        return 2;
}

int __wrap_sd_session_get_uid(const char *session, uid_t *ret) {
        *ret = getuid();
        return 0;
}

int __wrap_sd_session_is_active(const char *session) {
        return strcmp(session, "inactive") != 0;
}

int __wrap_sd_session_is_remote(const char *session) {
        return strcmp(session, "remote") == 0;
}

int __wrap_sd_session_get_class(const char *session, char **ret) {
        *ret = strdup("user");
        return *ret ? 0 : -ENOMEM;
}
