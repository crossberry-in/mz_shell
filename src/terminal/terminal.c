#define _GNU_SOURCE
/*
 * terminal.c — ANSI string builders for mz_shell.
 *
 * Hard rule: the module never writes to the terminal itself. Every helper
 * here BUILDS the escape sequence and returns it to the caller, which decides
 * whether to echo() it. That keeps the module composable inside pipelines
 * and safe in non-interactive environments.
 */
#include "mz_shell.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* color                                                               */
/* ------------------------------------------------------------------ */

/* name -> SGR parameters (empty prefix means unsupported) */
static const struct {
    const char *name;
    const char *sgr;
} k_colors[] = {
    {"black", "30"},       {"red", "31"},      {"green", "32"},
    {"yellow", "33"},      {"blue", "34"},     {"magenta", "35"},
    {"cyan", "36"},        {"white", "37"},    {"default", "39"},
    {"bright_black", "90"},  {"bright_red", "91"},  {"bright_green", "92"},
    {"bright_yellow", "93"}, {"bright_blue", "94"}, {"bright_magenta", "95"},
    {"bright_cyan", "96"},   {"bright_white", "97"},
    {"bold", "1"},         {"dim", "2"},       {"italic", "3"},
    {"underline", "4"},    {"reverse", "7"},   {"strikethrough", "9"},
};

int mzs_term_color(const char *text, const char *color, char **out,
                   mzs_err *err) {
    *out = NULL;
    if (!text) {
        mzs_err_set(err, MZS_E_ARGS, "text is required");
        return -1;
    }
    if (!color || !color[0]) {
        mzs_err_set(err, MZS_E_ARGS, "a color name is required");
        mzs_err_hint(err,
                     "known colors: black..white, bright_black..bright_white, "
                     "bold, dim, italic, underline, reverse, strikethrough");
        return -1;
    }
    const char *sgr = NULL;
    for (size_t i = 0; i < sizeof k_colors / sizeof k_colors[0]; i++) {
        if (strcmp(k_colors[i].name, color) == 0) {
            sgr = k_colors[i].sgr;
            break;
        }
    }
    if (!sgr) {
        mzs_err_set(err, MZS_E_ARGS, "unknown color '%s'", color);
        mzs_err_hint(err,
                     "known colors: black..white, bright_black..bright_white, "
                     "bold, dim, italic, underline, reverse, strikethrough");
        return -1;
    }
    size_t len = strlen(text) + strlen(sgr) + 16;
    char *buf = malloc(len);
    if (!buf) {
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    snprintf(buf, len, "\033[%sm%s\033[0m", sgr, text);
    *out = buf;
    return 0;
}

int mzs_term_clear(char **out) {
    char *buf = strdup("\033[2J\033[H");
    if (!buf)
        return -1;
    *out = buf;
    return 0;
}

/* ------------------------------------------------------------------ */
/* cursor                                                              */
/* ------------------------------------------------------------------ */

int mzs_term_cursor(const char *action, char **out, mzs_err *err) {
    *out = NULL;
    if (!action || !action[0]) {
        mzs_err_set(err, MZS_E_ARGS,
                    "a cursor action is required (home, up, down, left, "
                    "right, save, restore, hide, show, clear_line)");
        return -1;
    }
    char buf[64];
    if (strcmp(action, "home") == 0) {
        snprintf(buf, sizeof buf, "\033[H");
    } else if (strcmp(action, "save") == 0) {
        snprintf(buf, sizeof buf, "\033[s");
    } else if (strcmp(action, "restore") == 0) {
        snprintf(buf, sizeof buf, "\033[u");
    } else if (strcmp(action, "hide") == 0) {
        snprintf(buf, sizeof buf, "\033[?25l");
    } else if (strcmp(action, "show") == 0) {
        snprintf(buf, sizeof buf, "\033[?25h");
    } else if (strcmp(action, "clear_line") == 0) {
        snprintf(buf, sizeof buf, "\033[2K");
    } else if (strcmp(action, "up") == 0 || strcmp(action, "down") == 0 ||
               strcmp(action, "left") == 0 || strcmp(action, "right") == 0) {
        snprintf(buf, sizeof buf, "\033[1%s",
                 strcmp(action, "up") == 0 ? "A"
                 : strcmp(action, "down") == 0 ? "B"
                 : strcmp(action, "right") == 0 ? "C" : "D");
    } else if (strncmp(action, "up:", 3) == 0 || strncmp(action, "down:", 3) == 0 ||
               strncmp(action, "left:", 5) == 0 ||
               strncmp(action, "right:", 6) == 0) {
        const char *sep = strchr(action, ':');
        char *end;
        long n = strtol(sep + 1, &end, 10);
        if (*end != '\0' || n < 1 || n > 999) {
            mzs_err_set(err, MZS_E_ARGS,
                        "'%s' needs a step count between 1 and 999", action);
            mzs_err_hint(err, "use e.g. \"up:3\" or \"right:10\"");
            return -1;
        }
        snprintf(buf, sizeof buf, "\033[%ld%s", n,
                 strncmp(action, "up", 2) == 0 ? "A"
                 : strncmp(action, "down", 3) == 0 ? "B"
                 : strncmp(action, "right", 5) == 0 ? "C" : "D");
    } else {
        mzs_err_set(err, MZS_E_ARGS, "unknown cursor action '%s'", action);
        mzs_err_hint(err,
                     "known actions: home, up, down, left, right, up:N, "
                     "down:N, left:N, right:N, save, restore, hide, show, "
                     "clear_line");
        return -1;
    }
    *out = strdup(buf);
    if (!*out) {
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* progress                                                            */
/* ------------------------------------------------------------------ */

int mzs_term_progress(long value, long width, char **out, mzs_err *err) {
    *out = NULL;
    if (value < 0 || value > 100) {
        mzs_err_set(err, MZS_E_ARGS,
                    "progress value must be between 0 and 100, got %ld", value);
        return -1;
    }
    if (width == 0)
        width = 20;
    if (width < 1 || width > 80) {
        mzs_err_set(err, MZS_E_ARGS, "width must be between 1 and 80");
        return -1;
    }
    long filled = value * width / 100;
    size_t cap = (size_t)width * 4 + 64;
    char *buf = malloc(cap);
    if (!buf) {
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    size_t w = 0;
    w += (size_t)snprintf(buf + w, cap - w, "[");
    for (long i = 0; i < width; i++) {
        const char *glyph = i < filled ? "█" : "░";
        size_t glen = strlen(glyph);
        if (w + glen + 1 >= cap)
            break;
        memcpy(buf + w, glyph, glen);
        w += glen;
    }
    snprintf(buf + w, cap - w, "] %ld%%", value);
    *out = buf;
    return 0;
}

/* ------------------------------------------------------------------ */
/* box                                                                 */
/* ------------------------------------------------------------------ */

int mzs_term_box(const char *content, char **out, mzs_err *err) {
    *out = NULL;
    if (!content) {
        mzs_err_set(err, MZS_E_ARGS, "content is required");
        return -1;
    }
    /* measure the widest line (byte width is fine for monospace ASCII; for
     * multi-byte content the box stays one byte short — documented) */
    mzs_lines lines;
    if (mzs_lines_split(content, strlen(content), &lines) != 0) {
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    size_t width = 0;
    for (size_t i = 0; i < lines.count; i++) {
        /* count UTF-8 code points so the border matches visual width */
        size_t chars = 0;
        for (const unsigned char *p = (const unsigned char *)lines.items[i];
             *p; p++)
            if ((*p & 0xC0u) != 0x80u)
                chars++;
        if (chars > width)
            width = chars;
    }
    if (width == 0)
        width = 1;
    /* build the box */
    size_t cap = lines.count * (width * 4 + 16) + 64;
    char *buf = malloc(cap);
    if (!buf) {
        mzs_lines_free(&lines);
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    size_t w = 0;
    w += (size_t)snprintf(buf + w, cap - w, "┌");
    for (size_t i = 0; i < width + 2; i++)
        w += (size_t)snprintf(buf + w, cap - w, "─");
    w += (size_t)snprintf(buf + w, cap - w, "┐\n");
    for (size_t i = 0; i < lines.count; i++) {
        w += (size_t)snprintf(buf + w, cap - w, "│ %s", lines.items[i]);
        /* pad to the visual width with spaces (code-point based) */
        size_t chars = 0;
        for (const unsigned char *p = (const unsigned char *)lines.items[i];
             *p; p++)
            if ((*p & 0xC0u) != 0x80u)
                chars++;
        for (size_t pad = chars; pad < width; pad++)
            w += (size_t)snprintf(buf + w, cap - w, " ");
        w += (size_t)snprintf(buf + w, cap - w, " │\n");
    }
    w += (size_t)snprintf(buf + w, cap - w, "└");
    for (size_t i = 0; i < width + 2; i++)
        w += (size_t)snprintf(buf + w, cap - w, "─");
    snprintf(buf + w, cap - w, "┘");
    mzs_lines_free(&lines);
    *out = buf;
    return 0;
}

/* ------------------------------------------------------------------ */
/* table                                                               */
/* ------------------------------------------------------------------ */

int mzs_term_table(char *const *const *cells, const size_t *col_widths,
                   size_t rows, size_t ncols, char **out, mzs_err *err) {
    *out = NULL;
    if (rows == 0 || ncols == 0) {
        mzs_err_set(err, MZS_E_ARGS, "a table needs rows and columns");
        return -1;
    }
    size_t total_width = 0;
    for (size_t c = 0; c < ncols; c++)
        total_width += col_widths[c];
    size_t cap = (rows + 2) * (total_width * 4 + ncols * 8) + 64;
    char *buf = malloc(cap);
    if (!buf) {
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    size_t w = 0;
    for (size_t r = 0; r < rows; r++) {
        w += (size_t)snprintf(buf + w, cap - w, "│");
        for (size_t c = 0; c < ncols; c++) {
            const char *cell = cells[r][c] ? cells[r][c] : "";
            w += (size_t)snprintf(buf + w, cap - w, " %s", cell);
            /* pad by visual width (code points) */
            size_t chars = 0;
            for (const unsigned char *p = (const unsigned char *)cell; *p; p++)
                if ((*p & 0xC0u) != 0x80u)
                    chars++;
            for (size_t pad = chars; pad < col_widths[c]; pad++)
                w += (size_t)snprintf(buf + w, cap - w, " ");
            w += (size_t)snprintf(buf + w, cap - w, " │");
        }
        w += (size_t)snprintf(buf + w, cap - w, "\n");
        if (r == 0) {
            /* header separator */
            w += (size_t)snprintf(buf + w, cap - w, "├");
            for (size_t c = 0; c < ncols; c++) {
                for (size_t pad = 0; pad < col_widths[c] + 2; pad++)
                    w += (size_t)snprintf(buf + w, cap - w, "─");
                w += (size_t)snprintf(buf + w, cap - w,
                                      c + 1 < ncols ? "┼" : "┤");
            }
            w += (size_t)snprintf(buf + w, cap - w, "\n");
        }
    }
    *out = buf;
    return 0;
}

/* ------------------------------------------------------------------ */
/* size + capabilities                                                 */
/* ------------------------------------------------------------------ */

int mzs_term_is_tty(int fd) {
    return isatty(fd) == 1;
}

int mzs_term_size(long *cols, long *rows, int *tty, mzs_err *err) {
    (void)err;
    struct winsize ws;
    *tty = 0;
    int ok = 0;
    for (int fd = STDOUT_FILENO; fd <= STDERR_FILENO && !ok; fd++) {
        if (ioctl(fd, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) {
            *cols = ws.ws_col;
            *rows = ws.ws_row;
            *tty = 1;
            ok = 1;
        }
    }
    if (!ok) {
        *cols = 80;
        *rows = 24;
    }
    return 0;
}
