#define _GNU_SOURCE
/*
 * sysinfo.c — environment access and system information for mz_shell.
 *
 * Everything here is read-only reporting. env_set/env_remove are the only
 * writers and are gated by the STANDARD policy. Nothing here ever exposes
 * credential files or reads beyond the process's own environment; env_all()
 * is an explicit call that documents its own risk.
 */
#include "mz_shell.h"

#include <errno.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <sys/sysinfo.h>
#include <unistd.h>

extern char **environ;

/* ------------------------------------------------------------------ */
/* environment                                                         */
/* ------------------------------------------------------------------ */

char *mzs_env_get(const char *name, mzs_err *err) {
    if (!name || !name[0]) {
        mzs_err_set(err, MZS_E_ARGS, "variable name is empty");
        return NULL;
    }
    const char *value = getenv(name);
    if (!value)
        return NULL;
    return strdup(value);
}

int mzs_env_set(const char *name, const char *value, mzs_err *err) {
    if (!mzs_policy_allows(MZS_OP_MODIFY, err))
        return -1;
    if (!name || !name[0] || strchr(name, '=')) {
        mzs_err_set(err, MZS_E_ARGS,
                    "variable names must be non-empty and contain no '='");
        return -1;
    }
    if (!value)
        value = "";
    if (setenv(name, value, 1) != 0) {
        mzs_err_errno(err, errno);
        return -1;
    }
    return 0;
}

int mzs_env_remove(const char *name, mzs_err *err) {
    if (!mzs_policy_allows(MZS_OP_MODIFY, err))
        return -1;
    if (!name || !name[0]) {
        mzs_err_set(err, MZS_E_ARGS, "variable name is empty");
        return -1;
    }
    if (unsetenv(name) != 0) {
        mzs_err_errno(err, errno);
        return -1;
    }
    return 0;
}

char *mzs_env_next(size_t index) {
    if (!environ || !environ[index])
        return NULL;
    return environ[index];
}

/* ------------------------------------------------------------------ */
/* identity + platform                                                 */
/* ------------------------------------------------------------------ */

int mzs_sys_hostname(char *out, size_t cap, mzs_err *err) {
    char buf[256];
    if (gethostname(buf, sizeof buf - 1) != 0) {
        mzs_err_errno(err, errno);
        return -1;
    }
    buf[sizeof buf - 1] = '\0';
    if (strlen(buf) >= cap) {
        mzs_err_set(err, MZS_E_ARGS, "buffer too small for the hostname");
        return -1;
    }
    memcpy(out, buf, strlen(buf) + 1);
    return 0;
}

int mzs_sys_username(char *out, size_t cap, mzs_err *err) {
    long uid = geteuid();
    struct passwd pw, *result = NULL;
    char buf[2048];
    if (getpwuid_r((uid_t)uid, &pw, buf, sizeof buf, &result) != 0 ||
        !result) {
        /* fall back to the numeric uid rather than failing: scripts often
         * only want a stable identity string */
        snprintf(out, cap, "%ld", uid);
        return 0;
    }
    if (strlen(result->pw_name) >= cap) {
        mzs_err_set(err, MZS_E_ARGS, "buffer too small for the username");
        return -1;
    }
    memcpy(out, result->pw_name, strlen(result->pw_name) + 1);
    return 0;
}

static int uname_field(char *out, size_t cap, char utsname_field, mzs_err *err) {
    struct utsname uts;
    if (uname(&uts) != 0) {
        mzs_err_errno(err, errno);
        return -1;
    }
    const char *field;
    switch (utsname_field) {
    case 's': field = uts.sysname; break;
    case 'r': field = uts.release; break;
    case 'm': field = uts.machine; break;
    default: field = uts.sysname; break;
    }
    if (strlen(field) >= cap) {
        mzs_err_set(err, MZS_E_ARGS, "buffer too small");
        return -1;
    }
    memcpy(out, field, strlen(field) + 1);
    /* lowercase the platform name: "Linux" -> "linux" */
    if (utsname_field == 's') {
        for (char *p = out; *p; p++)
            if (*p >= 'A' && *p <= 'Z')
                *p = (char)(*p + 32);
    }
    return 0;
}

int mzs_sys_platform(char *out, size_t cap, mzs_err *err) {
    return uname_field(out, cap, 's', err);
}

int mzs_sys_kernel(char *out, size_t cap, mzs_err *err) {
    return uname_field(out, cap, 'r', err);
}

int mzs_sys_arch(char *out, size_t cap, mzs_err *err) {
    return uname_field(out, cap, 'm', err);
}

int mzs_os_release(char *out, size_t cap, mzs_err *err) {
    FILE *f = fopen("/etc/os-release", "r");
    if (!f) {
        /* not all systems ship os-release: fall back to sysname+release */
        struct utsname uts;
        if (uname(&uts) != 0) {
            mzs_err_errno(err, errno);
            return -1;
        }
        snprintf(out, cap, "%s %s", uts.sysname, uts.release);
        return 0;
    }
    char line[512];
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "PRETTY_NAME=", 12) == 0) {
            size_t len = strlen(line + 12);
            char *nl = strchr(line + 12, '\n');
            if (nl)
                len = (size_t)(nl - (line + 12));
            /* strip surrounding quotes */
            const char *v = line + 12;
            size_t vlen = len;
            if (vlen >= 2 && (v[0] == '"' || v[0] == '\'') &&
                v[vlen - 1] == v[0]) {
                v++;
                vlen -= 2;
            }
            if (vlen >= cap) {
                fclose(f);
                mzs_err_set(err, MZS_E_ARGS, "buffer too small");
                return -1;
            }
            memcpy(out, v, vlen);
            out[vlen] = '\0';
            found = 1;
            break;
        }
    }
    fclose(f);
    if (!found) {
        struct utsname uts;
        if (uname(&uts) != 0) {
            mzs_err_errno(err, errno);
            return -1;
        }
        snprintf(out, cap, "%s %s", uts.sysname, uts.release);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* runtime metrics                                                     */
/* ------------------------------------------------------------------ */

int mzs_sys_uptime(double *seconds, mzs_err *err) {
    struct sysinfo si;
    if (sysinfo(&si) != 0) {
        mzs_err_errno(err, errno);
        return -1;
    }
    *seconds = (double)si.uptime;
    return 0;
}

int mzs_sys_loads(double loads[3], mzs_err *err) {
    struct sysinfo si;
    if (sysinfo(&si) != 0) {
        mzs_err_errno(err, errno);
        return -1;
    }
    /* si.loads is fixed-point: SI_LOAD_SHIFT (16) fractional bits */
    for (int i = 0; i < 3; i++)
        loads[i] = (double)si.loads[i] / (double)(1 << 16);
    return 0;
}

int mzs_sys_memory(long long *total, long long *available, mzs_err *err) {
    *total = 0;
    *available = -1;
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) {
        /* fall back to sysinfo when meminfo is missing */
        struct sysinfo si;
        if (sysinfo(&si) != 0) {
            mzs_err_errno(err, errno);
            return -1;
        }
        *total = (long long)si.totalram * (long long)si.mem_unit;
        *available = (long long)si.freeram * (long long)si.mem_unit;
        return 0;
    }
    char line[256];
    long long value;
    char unit[32];
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "MemTotal: %lld %31s", &value, unit) == 2)
            *total = value * 1024; /* meminfo reports kB */
        else if (sscanf(line, "MemAvailable: %lld %31s", &value, unit) == 2)
            *available = value * 1024;
    }
    fclose(f);
    if (*total <= 0) {
        mzs_err_set(err, MZS_E_PLATFORM, "could not read memory information");
        return -1;
    }
    if (*available < 0)
        *available = 0;
    return 0;
}

int mzs_sys_cpu(char *model, size_t cap, long *cores, mzs_err *err) {
    *cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (*cores < 1)
        *cores = 1;
    model[0] = '\0';
    FILE *f = fopen("/proc/cpuinfo", "r");
    if (!f) {
        /* cpuinfo is x86/arm specific; on other kernels report cores only */
        return 0;
    }
    char line[512];
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "model name", 10) == 0) {
            char *colon = strchr(line, ':');
            if (colon) {
                colon++;
                while (*colon == ' ' || *colon == '\t')
                    colon++;
                char *nl = strchr(colon, '\n');
                if (nl)
                    *nl = '\0';
                if (strlen(colon) >= cap) {
                    fclose(f);
                    mzs_err_set(err, MZS_E_ARGS, "buffer too small");
                    return -1;
                }
                memcpy(model, colon, strlen(colon) + 1);
                break;
            }
        }
    }
    fclose(f);
    return 0;
}

int mzs_sys_battery(int *capacity, char *status, size_t cap, int *found,
                    mzs_err *err) {
    *found = 0;
    *capacity = 0;
    status[0] = '\0';
    /* scan /sys/class/power_supply/BAT* (BAT0, BAT1, ...) */
    for (int i = 0; i < 8 && !*found; i++) {
        char path[128];
        snprintf(path, sizeof path, "/sys/class/power_supply/BAT%d/capacity", i);
        FILE *f = fopen(path, "r");
        if (!f)
            continue;
        int value = 0;
        if (fscanf(f, "%d", &value) == 1) {
            *capacity = value;
            *found = 1;
        }
        fclose(f);
        if (*found) {
            snprintf(path, sizeof path, "/sys/class/power_supply/BAT%d/status",
                     i);
            FILE *sf = fopen(path, "r");
            if (sf) {
                char line[64];
                if (fgets(line, sizeof line, sf)) {
                    char *nl = strchr(line, '\n');
                    if (nl)
                        *nl = '\0';
                    snprintf(status, cap, "%s", line);
                }
                fclose(sf);
            }
        }
    }
    if (!*found) {
        /* not an error: report SHELL009 with a graceful message */
        mzs_err_set(err, MZS_E_PLATFORM, "no battery detected on this system");
        mzs_err_hint(err,
                     "battery_info() only reports on machines with a battery; "
                     "treat this as 'no battery', not a failure");
        return -1;
    }
    return 0;
}
