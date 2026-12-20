#include "private.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <resolv.h>
#include <sys/stat.h>

/* An open descriptor, rather than the original pathname, pins the archive
 * across PackageKit descriptor-path opens, renames and interleaved streams. */
struct cursor {
    Archive *x;
    off_t pos;
    unsigned char buf[65536];
    struct darling_xar_reader events;
};

int read_at(int fd, void *data, size_t length, off_t pos)
{
    unsigned char *p = data;
    while (length) {
        ssize_t n = pread(fd, p, length, pos);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        pos += n;
        p += n;
        length -= n;
    }
    return 0;
}
static la_ssize_t read_block(struct archive *a, void *context, const void **data)
{
    struct cursor *c = context;
    (void)a;
    *data = c->buf;
    ssize_t n;
    do {
        n = pread(c->x->fd, c->buf, c->x->block_size, c->pos);
    } while (n < 0 && errno == EINTR);
    if (n > 0)
        c->pos += n;
    return n;
}
static la_int64_t seek_block(struct archive *a, void *context, la_int64_t delta, int whence)
{
    struct cursor *c = context;
    (void)a;
    off_t base = whence == SEEK_SET ? 0 : whence == SEEK_CUR ? c->pos : c->x->end;
    if (delta < -base || delta > c->x->end - base)
        return ARCHIVE_FATAL;
    return c->pos = base + delta;
}
static la_int64_t skip_block(struct archive *a, void *ctx, la_int64_t count)
{
    return count > 0 && seek_block(a, ctx, count, SEEK_CUR) >= 0 ? count : 0;
}
static int close_cursor(struct archive *a, void *ctx)
{
    (void)a;
    free(ctx);
    return ARCHIVE_OK;
}

/* Build the public property view from libarchive's existing Expat events.
 * There is no second parse or decompression of the table of contents. */
static int start(void *ctx, const char *name, const char **attrs)
{
    Archive *x = ctx;
    xmlNodePtr n = xmlNewNode(NULL, XML(name));
    if (!n)
        return -1;
    if (x->current)
        xmlAddChild(x->current, n);
    else
        xmlDocSetRootElement(x->doc, n);
    x->current = n;
    for (; attrs && *attrs; attrs += 2)
        if (!xmlNewProp(n, XML(attrs[0]), XML(attrs[1])))
            return -1;
    return 0;
}
static int toc_characters(void *ctx, const char *s, size_t n)
{
    Archive *x = ctx;
    if (!x->current)
        return 0;
    if (n > INT_MAX)
        return -1;
    return xmlAddChild(x->current, xmlNewTextLen(XML(s), (int)n)) ? 0 : -1;
}
static int finish(void *ctx, const char *name)
{
    Archive *x = ctx;
    if (!named(x->current, name))
        return -1;
    x->current = x->current->parent;
    if (x->current && x->current->type == XML_DOCUMENT_NODE)
        x->current = NULL;
    return 0;
}

/* Bind every independent stream to the same verified table. The installer
 * has its own policy. Native clients require a supported TOC checksum. */
static int verified(void *context, uint64_t compressed, uint64_t plain,
                    uint32_t alg, const void *digest, size_t size)
{
    Archive *x = context;
    xar_header_t *h = &x->header;
    size_t required = alg == XAR_CKSUM_SHA1 ? 20 : alg == XAR_CKSUM_SHA256 ? 32 :
        alg == XAR_CKSUM_SHA512 ? 64 : 0;
    if (!required || size != required || compressed > (uint64_t)x->end - sizeof(*h))
        return -1;
    if (x->digest_size)
        return h->cksum_alg != alg || h->toc_length_compressed != compressed ||
            h->toc_length_uncompressed != plain || memcmp(x->digest, digest, size);
    h->magic = XAR_HEADER_MAGIC;
    h->version = 1;
    h->size = sizeof(*h);
    h->toc_length_compressed = compressed;
    h->toc_length_uncompressed = plain;
    h->cksum_alg = alg;
    x->heap = sizeof(*h) + compressed;
    memcpy(x->digest, digest, size);
    x->digest_size = size;
    return 0;
}

static struct archive *scan(Archive *x, int metadata)
{
    struct archive *a = archive_read_new();
    struct cursor *c = calloc(1, sizeof(*c));
    if (!a || !c)
        goto fail;
    c->x = x;
    c->events = (struct darling_xar_reader){x, verified, metadata ? start : NULL, toc_characters, finish};
    if (darling_xar_read_format(a, &c->events) != ARCHIVE_OK ||
        archive_read_set_seek_callback(a, seek_block) != ARCHIVE_OK)
        goto fail;
    if (archive_read_open2(a, c, NULL, read_block, skip_block, close_cursor) != ARCHIVE_OK) {
        archive_read_free(a);
        return NULL;
    }
    return a;
fail:
    free(c);
    archive_read_free(a);
    return NULL;
}

File *lookup(Archive *x, const char *path)
{
    return xmlHashLookup(x->paths, XML(path));
}

File *new_file(Archive *x, xmlNodePtr node, const char *path)
{
    File *f = calloc(1, sizeof(*f));
    if (!f)
        return NULL;
    f->path = strdup(path);
    if (!f->path || xmlHashAddEntry(x->paths, XML(path), f)) {
        free(f->path);
        free(f);
        return NULL;
    }
    f->node = node;
    f->owner = x;
    x->last->next = f;
    x->last = f;
    node->_private = f;
    return f;
}

int xar_path_issane(char *path)
{
    if (!path || !*path || *path == '/')
        return 0;
    for (const char *p = path; p; ) {
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || !p[2]))
            return 0;
        p = strchr(p, '/');
        if (p)
            ++p;
    }
    return 1;
}

static int index_files(Archive *x, xmlNodePtr parent, const char *prefix)
{
    for (xmlNodePtr n = parent->children; n; n = n->next) {
        if (!named(n, "file"))
            continue;
        xmlNodePtr field = property(n, "name", 0);
        const char *name = value(field), *encoding = node_attribute(field, "enctype");
        if (!name)
            return -1;
        if (encoding && !strcmp(encoding, "base64")) {
            size_t len = strlen(name);
            unsigned char *decoded = calloc(len + 1, 1);
            if (!decoded)
                return -1;
            int bytes = b64_pton(name, decoded, len);
            if (bytes <= 0 || memchr(decoded, 0, (size_t)bytes)) {
                free(decoded);
                return -1;
            }
            xmlNodeSetContent(field, NULL);
            xmlAddChild(field, xmlNewText(decoded));
            free(decoded);
            xmlUnsetProp(field, XML("enctype"));
            name = value(field);
        }
        if (!name || !*name || strchr(name, '/') || !strcmp(name, ".."))
            return -1;
        char *path = NULL;
        if (asprintf(&path, "%s%s%s", prefix, *prefix ? "/" : "", name) < 0)
            return -1;
        File *f = new_file(x, n, path);
        free(path);
        if (!f)
            return -1;
        if (property(n, "file", 0)) {
            const char *type = value(property(n, "type", 0));
            if (!type || strcmp(type, "directory") || index_files(x, n, f->path))
                return -1;
        }
    }
    return 0;
}

uint64_t xar_ntoh64(uint64_t v)
{
    const uint32_t hi = (uint32_t)(v >> 32), lo = (uint32_t)v;
    return ntohl(1) == 1 ? v : ((uint64_t)ntohl(lo) << 32) | ntohl(hi);
}

static int load(Archive *x, const void *expected, size_t length)
{
    struct stat st;
    if (fstat(x->fd, &st) || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(xar_header_t))
        return -1;
    x->end = st.st_size;
    struct archive *a = scan(x, 1);
    if (!a)
        return -1;
    struct archive_entry *entry;
    int result = archive_read_next_header(a, &entry);
    archive_read_free(a);
    if (result != ARCHIVE_OK && result != ARCHIVE_EOF)
        return -1;
    xmlNodePtr root = xmlDocGetRootElement(x->doc);
    if (!named(root, "xar"))
        return -1;
    x->toc.node = property(root, "toc", 0);
    xmlNodePtr sum = property(x->toc.node, "checksum", 0);
    const char *style = node_attribute(sum, "style");
    const char *algorithm = x->header.cksum_alg == XAR_CKSUM_SHA1 ? "sha1" :
        x->header.cksum_alg == XAR_CKSUM_SHA256 ? "sha256" : "sha512";
    if (!x->digest_size || !style || strcmp(style, algorithm))
        return -1;
    if (expected && (length != x->digest_size || memcmp(x->digest, expected, length)))
        return -1;
    if (index_files(x, x->toc.node, ""))
        return -1;
    return load_extras(x);
}

/* Independent cursors need a seekable descriptor. Only standard input
 * needs a spool, automatically removed on every return path. */
static int archive_fd(const char *path, int flags)
{
    if (strcmp(path, "-"))
        return open(path, O_CLOEXEC | (flags == READ ? O_RDONLY : O_WRONLY | O_CREAT | O_TRUNC), 0644);
    if (flags == WRITE)
        return dup(STDOUT_FILENO);
    FILE *spool = tmpfile();
    if (!spool)
        return -1;
    unsigned char bytes[65536];
    int fd = -1;
    for (;;) {
        ssize_t count = read(STDIN_FILENO, bytes, sizeof(bytes));
        if (count < 0 && errno == EINTR)
            continue;
        if (!count) {
            if (!fflush(spool))
                fd = dup(fileno(spool));
            break;
        }
        if (count < 0 || fwrite(bytes, 1, count, spool) != (size_t)count)
            break;
    }
    fclose(spool);
    return fd;
}

xar_t xar_open_digest_verify(const char *path, int32_t flags, void *expected, size_t length)
{
    if (!path || (flags != READ && flags != WRITE) || (!expected && length) ||
        (expected && flags != READ))
        return NULL;
    Archive *x = calloc(1, sizeof(*x));
    if (!x)
        return NULL;
    x->last = &x->toc;
    x->toc.owner = x;
    x->block_size = 65536;
    x->fd = archive_fd(path, flags);
    x->paths = xmlHashCreate(0);
    x->doc = xmlNewDoc(XML("1.0"));
    x->options = xmlNewNode(NULL, XML("options"));
    if (x->fd < 0 || !x->paths || !x->doc || !x->options)
        goto fail;
    if (flags == READ) {
        if (load(x, expected, length))
            goto fail;
    } else {
        xmlNodePtr root = xmlNewNode(NULL, XML("xar"));
        if (!root)
            goto fail;
        xmlDocSetRootElement(x->doc, root);
        x->toc.node = xmlNewChild(root, NULL, XML("toc"), NULL);
        if (!x->toc.node || xar_opt_set(x, XAR_OPT_COMPRESSION, "gzip") ||
            xar_opt_set(x, XAR_OPT_FILECKSUM, "sha1") || xar_opt_set(x, XAR_OPT_TOCCKSUM, "sha1"))
            goto fail;
        x->writing = 1;
        writer_hooks(x);
    }
    return x;
fail:
    xar_close(x);
    return NULL;
}
xar_t xar_open(const char *path, int32_t flags)
{
    return xar_open_digest_verify(path, flags, NULL, 0);
}
int xar_close(xar_t handle)
{
    Archive *x = X(handle);
    if (!x)
        return -1;
    if (x->writing && !x->started && !x->failed && begin_output(x))
        x->failed = 1;
    if (x->out) {
        if (x->failed)
            archive_write_fail(x->out);
        else if (archive_write_close(x->out) != ARCHIVE_OK)
            failure(x, NULL, archive_error_string(x->out));
        if (archive_write_free(x->out) != ARCHIVE_OK)
            x->failed = 1;
    }
    if (x->fd >= 0 && close(x->fd))
        x->failed = 1;
    if (x->links)
        archive_entry_linkresolver_free(x->links);
    free_extras(x);
    xmlHashFree(x->paths, NULL);
    while (x->toc.next) {
        File *f = x->toc.next;
        x->toc.next = f->next;
        free(f->path);
        free(f);
    }
    xmlFreeNode(x->options);
    xmlFreeDoc(x->doc);
    free(x->message);
    int result = x->failed ? -1 : 0;
    free(x);
    return result;
}

xar_header_t xar_header_get(xar_t x) { return x->header; }
off_t xar_get_heap_offset(xar_t x) { return x->heap; }
int32_t xar_get_toc_checksum_type(xar_t x) { return x ? (int32_t)x->header.cksum_alg : -1; }
void *xar_get_toc_checksum(xar_t x, size_t *length)
{
    if (!x || !length || !x->digest_size)
        return NULL;
    void *copy = malloc(x->digest_size);
    if (copy) {
        memcpy(copy, x->digest, x->digest_size);
        *length = x->digest_size;
    }
    return copy;
}
void xar_serialize(xar_t x, const char *path)
{
    if (x && path && xmlSaveFormatFileEnc(path, x->doc, "UTF-8", 1) < 0)
        failure(X(x), NULL, "Cannot save TOC");
}
char *xar_get_path(xar_file_t f) { return f ? strdup(f->path) : NULL; }

struct archive *member_reader(Archive *x, xar_file_t f, struct archive_entry **entry)
{
    if (!x || !f || x != f->owner || x->writing)
        return NULL;
    struct archive *a = scan(x, 0);
    if (!a)
        return NULL;
    while (archive_read_next_header(a, entry) == ARCHIVE_OK) {
        const char *path = archive_entry_pathname(*entry);
        if (path && !strcmp(path, f->path))
            return a;
    }
    archive_read_free(a);
    return NULL;
}
