#include "private.h"
#include <time.h>
#include <sys/acl.h>

struct stream_state {
    struct archive *reader;
    off_t start;
    uint64_t size;
};

int32_t xar_extract_tostream_init(xar_t x, xar_file_t f, xar_stream *s)
{
    if (!s || !x || !f)
        return XAR_STREAM_ERR;
    struct stream_state *state = calloc(1, sizeof(*state));
    if (!state)
        return XAR_STREAM_ERR;
    struct archive_entry *e;
    state->reader = member_reader(X(x), f, &e);
    if (!state->reader || archive_entry_size(e) < 0) {
        archive_read_free(state->reader);
        free(state);
        return XAR_STREAM_ERR;
    }
    state->size = archive_entry_size(e);
    state->start = archive_filter_bytes(state->reader, 0);
    s->state = state;
    s->total_in = s->total_out = 0;
    return XAR_STREAM_OK;
}

int32_t xar_extract_tostream(xar_stream *s)
{
    if (!s || !s->state || (!s->next_out && s->avail_out))
        return XAR_STREAM_ERR;
    struct stream_state *state = s->state;
    if (!s->avail_out)
        return XAR_STREAM_OK;
    la_ssize_t n = archive_read_data(state->reader, s->next_out, s->avail_out);
    if (n < 0 || (uint64_t)n > state->size - s->total_out)
        return XAR_STREAM_ERR;
    if (!n)
        return s->total_out == state->size ? XAR_STREAM_END : XAR_STREAM_ERR;
    s->next_out += n;
    s->avail_out -= n;
    s->total_out += n;
    s->total_in = archive_filter_bytes(state->reader, 0) - state->start;
    return XAR_STREAM_OK;
}
int32_t xar_extract_tostream_end(xar_stream *s)
{
    if (!s || !s->state)
        return XAR_STREAM_ERR;
    struct stream_state *state = s->state;
    int rc = archive_read_free(state->reader);
    free(state);
    s->state = NULL;
    return rc == ARCHIVE_OK ? XAR_STREAM_OK : XAR_STREAM_ERR;
}

int32_t xar_extract_tobuffersz(xar_t x, xar_file_t f, char **bytes, size_t *size)
{
    if (!bytes || !size)
        return -1;
    *bytes = NULL;
    *size = 0;
    struct archive_entry *entry;
    struct archive *in = member_reader(X(x), f, &entry);
    if (!in)
        return -1;
    int rc = -1;
    la_int64_t length = archive_entry_size(entry);
    if (length >= 0 && (uint64_t)length < SIZE_MAX) {
        char *buffer = malloc((size_t)length + 1);
        if (buffer) {
            size_t done = 0;
            while (done < (size_t)length) {
                size_t left = (size_t)length - done;
                la_ssize_t n = archive_read_data(in, buffer + done, left > 65536 ? 65536 : left);
                if (n <= 0)
                    break;
                done += n;
            }
            if (done == (size_t)length && archive_read_data(in, buffer + done, 1) == 0) {
                buffer[done] = 0;
                *bytes = buffer;
                *size = done;
                rc = 0;
            } else {
                free(buffer);
            }
        }
    }
    archive_read_free(in);
    return rc;
}
int32_t xar_extract_tobuffer(xar_t x, xar_file_t f, char **bytes)
{
    size_t size;
    return xar_extract_tobuffersz(x, f, bytes, &size);
}
int32_t xar_verify_progress(xar_t x, xar_file_t f, xar_progress_callback progress)
{
    xar_stream s = {0};
    if (xar_extract_tostream_init(x, f, &s) != XAR_STREAM_OK)
        return -1;
    char buffer[65536];
    int rc;
    do {
        s.next_out = buffer;
        s.avail_out = sizeof(buffer);
        rc = xar_extract_tostream(&s);
        if (progress && rc == XAR_STREAM_OK)
            progress(x, f, s.total_out);
    } while (rc == XAR_STREAM_OK);
    return xar_extract_tostream_end(&s) == XAR_STREAM_OK && rc == XAR_STREAM_END ? 0 : -1;
}
int32_t xar_verify(xar_t x, xar_file_t f)
{
    return xar_verify_progress(x, f, NULL);
}

int32_t xar_extract_tofile(xar_t x, xar_file_t f, const char *path)
{
    if (!path || !*path || !x || !f)
        return -1;
    struct archive_entry *e;
    struct archive *in = member_reader(X(x), f, &e);
    if (!in)
        return failure(X(x), f, "Cannot open member");
    int flags = ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM | ARCHIVE_EXTRACT_ACL |
        ARCHIVE_EXTRACT_XATTR | ARCHIVE_EXTRACT_FFLAGS | ARCHIVE_EXTRACT_SECURE_SYMLINKS |
        ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SAFE_WRITES;
    const char *suid = xar_opt_get(x, XAR_OPT_SAVESUID);
    const char *ownership = xar_opt_get(x, XAR_OPT_OWNERSHIP);
    if (ownership && strcmp(ownership, XAR_OPT_VAL_NUMERIC) &&
        strcmp(ownership, XAR_OPT_VAL_SYMBOLIC)) {
        archive_read_free(in);
        return failure(X(x), f, "Invalid ownership option");
    }
    if (ownership) {
        flags |= ARCHIVE_EXTRACT_OWNER;
        if (!strcmp(ownership, XAR_OPT_VAL_NUMERIC)) {
            archive_entry_set_uname(e, NULL);
            archive_entry_set_gname(e, NULL);
        }
    }
    if (!property(f->node, "mode", 0)) {
        /* Let the disk writer apply the caller's umask. Explicit zero and
         * all-access modes are different from an omitted mode. */
        flags &= ~ARCHIVE_EXTRACT_PERM;
        archive_entry_set_perm(e, archive_entry_filetype(e) == AE_IFDIR ? 0777 : 0666);
    } else if (!ownership && (!suid || strcmp(suid, XAR_OPT_VAL_TRUE))) {
        archive_entry_set_perm(e, archive_entry_perm(e) & ~(S_ISUID | S_ISGID));
    }
    const char *link = archive_entry_hardlink(e);
    if (link && !xar_path_issane((char *)link)) {
        archive_read_free(in);
        return failure(X(x), f, "Invalid hard link");
    }
    archive_entry_set_pathname(e, path);
    const char *access = NULL, *defaults = NULL, *extended = NULL;
    xar_prop_get(f, "acl/access", &access);
    xar_prop_get(f, "acl/default", &defaults);
    xar_prop_get(f, "acl/appleextended", &extended);
    int rc = ARCHIVE_FATAL;
#ifdef __APPLE__
    acl_t acl = extended ? acl_from_text(extended) : NULL;
    if (!access && !defaults && (!extended || acl)) {
        rc = archive_read_extract(in, e, flags);
        if (rc == ARCHIVE_OK && acl && acl_set_link_np(path, ACL_TYPE_EXTENDED, acl))
            rc = ARCHIVE_FATAL;
    }
    if (acl)
        acl_free(acl);
#else
    if (!extended &&
        (!access || !archive_entry_acl_from_text(e, access, ARCHIVE_ENTRY_ACL_TYPE_ACCESS)) &&
        (!defaults || !archive_entry_acl_from_text(e, defaults, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT)))
        rc = archive_read_extract(in, e, flags);
#endif
    if (rc != ARCHIVE_OK)
        failure(X(x), f, archive_error_string(in));
    archive_read_free(in);
    return rc == ARCHIVE_OK ? 0 : -1;
}
int32_t xar_extract(xar_t x, xar_file_t f)
{
    return f && xar_path_issane(f->path) ? xar_extract_tofile(x, f, f->path) : -1;
}

static char *display(xar_file_t f, const char *key, const char *fallback)
{
    const char *v = NULL;
    xar_prop_get(f, key, &v);
    return strdup(v ? v : fallback);
}
char *xar_get_size(xar_t x, xar_file_t f)
{
    const char *link = xar_attr_get(f, "type", "link");
    if (x && link && strcmp(link, "original")) {
        for (File *p = x->toc.next; p; p = p->next) {
            const char *id = xar_attr_get(p, NULL, "id");
            if (id && !strcmp(id, link))
                return display(p, "data/size", "0");
        }
    }
    return display(f, "data/size", "0");
}
char *xar_get_type(xar_t x, xar_file_t f) { (void)x; return display(f, "type", "unknown"); }
char *xar_get_owner(xar_t x, xar_file_t f) { (void)x; return display(f, "user", "unknown"); }
char *xar_get_group(xar_t x, xar_file_t f) { (void)x; return display(f, "group", "unknown"); }
char *xar_get_mode(xar_t x, xar_file_t f)
{
    (void)x;
    const char *mode = NULL, *type = NULL;
    xar_prop_get(f, "type", &type);
    if (!type || xar_prop_get(f, "mode", &mode) || !mode)
        return strdup("??????????");
    struct archive_entry *entry = archive_entry_new();
    if (!entry)
        return NULL;
    archive_entry_set_filetype(entry, !strcmp(type, "directory") ? AE_IFDIR :
        !strcmp(type, "symlink") ? AE_IFLNK : AE_IFREG);
    archive_entry_set_perm(entry, (mode_t)strtoul(mode, NULL, 8));
    char *result = strdup(archive_entry_strmode(entry));
    archive_entry_free(entry);
    return result;
}
char *xar_get_mtime(xar_t x, xar_file_t f)
{
    (void)x;
    const char *date = NULL;
    struct tm parsed = {0};
    time_t t = 0;
    if (!xar_prop_get(f, "mtime", &date) && date && strptime(date, "%Y-%m-%dT%H:%M:%SZ", &parsed))
        t = timegm(&parsed);
    char buf[64];
    return localtime_r(&t, &parsed) && strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &parsed) ?
        strdup(buf) : strdup("unknown");
}
