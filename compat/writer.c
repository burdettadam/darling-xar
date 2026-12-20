#include "private.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/acl.h>

/* Compare actual stored bytes before sharing a range or a hard link.
 * libarchive has already filtered candidates by size, codec and digest. */
static int identical(int fd, uint64_t first, uint64_t second, uint64_t length)
{
    unsigned char a[16384], b[16384];
    while (length) {
        size_t n = length > sizeof(a) ? sizeof(a) : (size_t)length;
        if (read_at(fd, a, n, first) || read_at(fd, b, n, second))
            return -1;
        if (memcmp(a, b, n))
            return 0;
        first += n;
        second += n;
        length -= n;
    }
    return 1;
}

int begin_output(Archive *x)
{
    if (!x || !x->writing || x->failed)
        return -1;
    if (x->started)
        return 0;
    const char *toc = xar_opt_get(x, XAR_OPT_TOCCKSUM);
    if (x->signatures && (!toc || !strcmp(toc, XAR_OPT_VAL_NONE)))
        return failure(x, NULL, "Cannot sign an archive without a TOC checksum");
    const char *links = xar_opt_get(x, XAR_OPT_LINKSAME);
    const char *reuse = xar_opt_get(x, XAR_OPT_COALESCE);
    x->hooks.link_same = links && !strcmp(links, XAR_OPT_VAL_TRUE);
    if (x->hooks.link_same || (reuse && !strcmp(reuse, XAR_OPT_VAL_TRUE)))
        x->hooks.reuse = identical;
    x->links = archive_entry_linkresolver_new();
    if (!x->links)
        return failure(x, NULL, "Cannot track hard links");
    archive_entry_linkresolver_set_strategy(x->links, ARCHIVE_FORMAT_XAR);
    struct archive *out = x->out = archive_write_new();
    if (!out || darling_xar_write_format(out, &x->hooks) != ARCHIVE_OK)
        return failure(x, NULL, "Cannot initialize XAR output");
    const char *level = xar_opt_get(x, XAR_OPT_COMPRESSIONARG);
    if (archive_write_set_format_option(out, "xar", "toc-checksum", xar_opt_get(x, XAR_OPT_TOCCKSUM)) ||
        archive_write_set_format_option(out, "xar", "checksum", xar_opt_get(x, XAR_OPT_FILECKSUM)) ||
        archive_write_set_format_option(out, "xar", "compression", xar_opt_get(x, XAR_OPT_COMPRESSION)) ||
        (level && archive_write_set_format_option(out, "xar", "compression-level", level)) ||
        archive_write_set_bytes_in_last_block(out, 1) || archive_write_open_fd(out, x->fd))
        return failure(x, NULL, archive_error_string(out));
    x->started = 1;
    return 0;
}

static File *record(Archive *x, const char *path, struct archive_entry *e)
{
    File *f = lookup(x, path);
    if (f)
        return f;
    const char *slash = strrchr(path, '/');
    xmlNodePtr parent = x->toc.node;
    if (slash) {
        char *part = strndup(path, (size_t)(slash - path));
        if (!part)
            return NULL;
        f = record(x, part, NULL);
        free(part);
        if (!f)
            return NULL;
        parent = f->node;
    }
    xmlNodePtr node = xmlNewChild(parent, NULL, XML("file"), NULL);
    if (!node || !(f = new_file(x, node, path)))
        return NULL;
    const char *type = !e || archive_entry_filetype(e) == AE_IFDIR ? "directory" :
        archive_entry_filetype(e) == AE_IFLNK ? "symlink" : "file";
    if (xar_prop_set(f, "name", slash ? slash + 1 : path) || xar_prop_set(f, "type", type))
        return NULL;
    if (e && archive_entry_filetype(e) == AE_IFREG) {
        char size[32];
        snprintf(size, sizeof(size), "%lld", (long long)archive_entry_size(e));
        if (xar_prop_set(f, "data/size", size))
            return NULL;
    }
    return f;
}

/* All input kinds share the libarchive writer, including file-to-file
 * transfers. No payload is materialized in a second growing buffer. */
static xar_file_t add(Archive *x, xar_file_t parent, const char *name, struct archive_entry *e,
    int fd, const char *bytes, struct archive *source)
{
    if (!x || !name || !e || (parent && parent->owner != x))
        return NULL;
    while (*name == '/' || !strncmp(name, "./", 2))
        name += *name == '/' ? 1 : 2;
    char *path = NULL;
    if (asprintf(&path, "%s%s%s", parent ? parent->path : "", parent ? "/" : "", name) < 0)
        return NULL;
    File *file = NULL;
    if (!xar_path_issane(path) || lookup(x, path) || begin_output(x))
        goto error;
    archive_entry_set_pathname(e, path);
    if (fd >= 0 && archive_entry_nlink(e) > 1) {
        struct archive_entry *extra = NULL;
        archive_entry_linkify(x->links, &e, &extra);
        if (!e || extra)
            goto error;
    }
    if (!include_property(x, "ea"))
        archive_entry_xattr_clear(e);
    if (!include_property(x, "data"))
        archive_entry_set_size(e, 0);
    file = record(x, path, e);
    x->hooks.compression = xar_opt_get(x, XAR_OPT_COMPRESSION);
    if (!file || archive_write_header(x->out, e) != ARCHIVE_OK)
        goto error;
    la_int64_t remaining = archive_entry_size(e);
    if (archive_entry_filetype(e) == AE_IFREG && !archive_entry_hardlink(e)) {
        char buffer[65536];
        while (remaining > 0) {
            size_t part = (uint64_t)remaining > x->block_size ? x->block_size : (size_t)remaining;
            ssize_t count;
            if (source)
                count = archive_read_data(source, buffer, part);
            else if (fd >= 0) {
                do {
                    count = read(fd, buffer, part);
                } while (count < 0 && errno == EINTR);
            } else {
                count = bytes ? (ssize_t)part : -1;
            }
            if (count <= 0 || archive_write_data(x->out, bytes ? bytes : buffer, count) != count)
                goto error;
            remaining -= count;
            if (bytes)
                bytes += count;
        }
        if (source && archive_read_data(source, buffer, 1) != 0)
            goto error;
    }
    if (archive_write_finish_entry(x->out) != ARCHIVE_OK)
        goto error;
    free(path);
    return file;
error:
    failure(x, file, "Cannot copy member to XAR");
    free(path);
    return NULL;
}

xar_file_t xar_add_frombuffer(xar_t x, xar_file_t p, const char *name, char *data, size_t size)
{
    if ((!data && size) || size > INT64_MAX)
        return NULL;
    struct archive_entry *e = archive_entry_new();
    if (!e)
        return NULL;
    archive_entry_set_filetype(e, AE_IFREG);
    archive_entry_set_perm(e, 0644);
    archive_entry_set_size(e, size);
    xar_file_t f = add(X(x), p, name, e, -1, data, NULL);
    archive_entry_free(e);
    return f;
}
xar_file_t xar_add_folder(xar_t x, xar_file_t p, const char *name, struct stat *st)
{
    struct archive_entry *e = archive_entry_new();
    if (!e)
        return NULL;
    if (st)
        archive_entry_copy_stat(e, st);
    else
        archive_entry_set_perm(e, 0755);
    archive_entry_set_filetype(e, AE_IFDIR);
    archive_entry_set_size(e, 0);
    xar_file_t f = add(X(x), p, name, e, -1, NULL, NULL);
    archive_entry_free(e);
    return f;
}
/* XAR represents ACLs as platform text. The generic XAR format currently
 * recognizes the elements but leaves translating them to the host API. */
static int store_acl(xar_file_t file, const char *path, acl_type_t type, const char *key)
{
    acl_t acl = acl_get_file(path, type);
    if (!acl)
        return errno == ENOTSUP || errno == ENOSYS || errno == ENOENT
#ifndef __APPLE__
            || errno == ENODATA
#endif
            ? 0 : -1;
    acl_entry_t entry;
    int result = 0;
#ifdef __APPLE__
    int present = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry) == 0;
#else
    int present = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry) == 1;
#endif
    if (present) {
        char *text = acl_to_text(acl, NULL);
        result = text ? xar_prop_set(file, key, text) : -1;
        if (text)
            acl_free(text);
    }
    acl_free(acl);
    return result;
}

xar_file_t xar_add_frompath(xar_t x, xar_file_t parent, const char *name, const char *path)
{
    struct archive *disk = archive_read_disk_new();
    struct archive_entry *e = archive_entry_new();
    int fd = -1;
    xar_file_t f = NULL;
    struct stat st;
    if (!disk || !e || !path || lstat(path, &st))
        goto done;
    if (S_ISREG(st.st_mode)) {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode))
            goto done;
    }
    archive_read_disk_set_symlink_physical(disk);
    archive_read_disk_set_standard_lookup(disk);
    archive_entry_set_pathname(e, path);
    if (archive_read_disk_entry_from_file(disk, e, fd, &st) != ARCHIVE_OK)
        goto done;
    if (fd >= 0 && lseek(fd, 0, SEEK_SET) < 0)
        goto done;
    if (S_ISLNK(st.st_mode) && !stat(path, &st))
        archive_entry_set_symlink_type(e, S_ISDIR(st.st_mode) ?
            AE_SYMLINK_TYPE_DIRECTORY : AE_SYMLINK_TYPE_FILE);
    f = add(X(x), parent, name, e, fd, NULL, NULL);
    if (f && archive_entry_filetype(e) != AE_IFLNK && include_property(X(x), "acl")) {
#ifdef __APPLE__
        if (store_acl(f, path, ACL_TYPE_EXTENDED, "acl/appleextended"))
#else
        if (store_acl(f, path, ACL_TYPE_ACCESS, "acl/access") ||
            (S_ISDIR(st.st_mode) && store_acl(f, path, ACL_TYPE_DEFAULT, "acl/default")))
#endif
            f = NULL;
    }
done:
    if (!f && x && !x->failed)
        failure(X(x), NULL, "Cannot read input path");
    if (fd >= 0)
        close(fd);
    archive_entry_free(e);
    archive_read_free(disk);
    return f;
}
xar_file_t xar_add(xar_t x, const char *path)
{
    return xar_add_frompath(x, NULL, path, path);
}
xar_file_t xar_add_from_archive(xar_t x, xar_file_t parent, const char *name, xar_t src, xar_file_t f)
{
    struct archive_entry *entry;
    struct archive *in = member_reader(X(src), f, &entry);
    if (!in)
        return NULL;
    xar_file_t output = add(X(x), parent, name, entry, -1, NULL, in);
    archive_read_free(in);
    if (!output)
        return NULL;
    /* The writer regenerates heap offsets, codecs, checksums and file IDs.
     * Copy opaque annotations and ACLs without importing stale offsets. */
    for (xmlAttrPtr attr = f->node->properties; attr; attr = attr->next) {
        if (!xmlStrEqual(attr->name, XML("id")) &&
            xar_attr_set(output, NULL, STR(attr->name), node_attribute(f->node, STR(attr->name))))
            goto failed;
    }
    for (xmlNodePtr n = f->node->children; n; n = n->next) {
        if (n->type != XML_ELEMENT_NODE || named(n, "file") || named(n, "name") ||
            named(n, "type") || named(n, "data") || named(n, "ea") || named(n, "device") ||
            named(n, "link") || named(n, "flags") || named(n, "ext2"))
            continue;
        xmlNodePtr copy = xmlDocCopyNode(n, x->doc, 1);
        if (!copy || !xmlAddChild(output->node, copy))
            goto failed;
    }
    return output;
failed:
    failure(X(x), output, "Cannot copy member properties");
    return NULL;
}
