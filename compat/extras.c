#include "private.h"
#include <resolv.h>

static Subdoc *attach(Archive *x, xmlNodePtr node)
{
    Subdoc *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->owner = x;
    s->node = node;
    Subdoc **tail = &x->docs;
    while (*tail)
        tail = &(*tail)->next;
    *tail = s;
    return s;
}
xar_subdoc_t xar_subdoc_new(xar_t x, const char *name)
{
    if (!x || !name)
        return NULL;
    xmlNodePtr node = xmlNewNode(NULL, XML("subdoc"));
    if (!node || !xmlSetProp(node, XML("subdoc_name"), XML(name)) ||
        !xmlAddPrevSibling(x->toc.node, node)) {
        xmlFreeNode(node);
        return NULL;
    }
    return attach(X(x), node);
}
xar_subdoc_t xar_subdoc_first(xar_t x) { return x ? x->docs : NULL; }
xar_subdoc_t xar_subdoc_next(xar_subdoc_t s) { return s ? s->next : NULL; }
const char *xar_subdoc_name(xar_subdoc_t s) { return s ? node_attribute(s->node, "subdoc_name") : NULL; }
void xar_subdoc_remove(xar_subdoc_t s)
{
    if (!s)
        return;
    Subdoc **p = &s->owner->docs;
    while (*p && *p != s)
        p = &(*p)->next;
    if (*p) {
        *p = s->next;
        xmlUnlinkNode(s->node);
        xmlFreeNode(s->node);
        free((Subdoc *)s);
    }
}

int32_t xar_subdoc_copyin(xar_subdoc_t s, const unsigned char *buf, unsigned int length)
{
    if (!s || !buf || !length || length > INT_MAX)
        return -1;
    /* The caller supplies a standalone XML document, never a second TOC. */
    xmlDocPtr doc = xmlReadMemory(STR(buf), (int)length, NULL, NULL, XML_PARSE_NONET);
    if (!doc)
        return -1;
    xmlNodePtr node = NULL;
    if (!doc->intSubset && !doc->extSubset)
        node = xmlDocCopyNode(xmlDocGetRootElement(doc), s->owner->doc, 1);
    xmlFreeDoc(doc);
    return node && xmlAddChild(s->node, node) ? 0 : -1;
}
int32_t xar_subdoc_copyout(xar_subdoc_t s, unsigned char **buf, unsigned int *length)
{
    if (!s || !buf || !length)
        return -1;
    xmlBufferPtr b = xmlBufferCreate();
    if (!b)
        return -1;
    int rc = -1;
    for (xmlNodePtr n = s->node->children; n; n = n->next)
        if (n->type == XML_ELEMENT_NODE && xmlNodeDump(b, s->owner->doc, n, 0, 1) < 0)
            goto done;
    size_t size = xmlBufferLength(b);
    if (size < UINT_MAX && (*buf = malloc(size + 1))) {
        *length = (unsigned int)size;
        memcpy(*buf, xmlBufferContent(b), size);
        (*buf)[size] = 0;
        rc = 0;
    }
done:
    xmlBufferFree(b);
    return rc;
}

static Signature *signature(Archive *x, const char *style, uint32_t length, int extended)
{
    if (!style || !length)
        return NULL;
    Signature *s = calloc(1, sizeof(*s));
    if (!s || !(s->type = strdup(style))) {
        free(s);
        return NULL;
    }
    s->owner = x;
    s->length = length;
    s->extended = extended;
    Signature **tail = &x->signatures;
    while (*tail)
        tail = &(*tail)->next;
    *tail = s;
    return s;
}
xar_signature_t xar_signature_new(xar_t x, const char *style, int32_t length,
    xar_signer_callback cb, void *context)
{
    if (!x || !x->writing || x->started || length <= 0 || !cb ||
        x->hooks.reserved > (size_t)(INT_MAX - length))
        return NULL;
    Signature *s = signature(X(x), style, (uint32_t)length, 0);
    if (s) {
        s->callback = cb;
        s->context = context;
        X(x)->hooks.reserved += length;
    }
    return s;
}
xar_signature_t xar_signature_new_extended(xar_t x, const char *style, int32_t length,
    xar_signer_callback cb, void *context)
{
    Signature *s = (Signature *)xar_signature_new(x, style, length, cb, context);
    if (s)
        s->extended = 1;
    return s;
}
xar_signature_t xar_signature_first(xar_t x) { return x ? x->signatures : NULL; }
xar_signature_t xar_signature_next(xar_signature_t s) { return s ? s->next : NULL; }
const char *xar_signature_type(xar_signature_t s) { return s ? s->type : NULL; }

int32_t xar_signature_add_x509certificate(xar_signature_t s, const uint8_t *data, uint32_t length)
{
    if (!s || !data || !length || length > INT_MAX)
        return -1;
    struct certificate *cert = malloc(sizeof(*cert) + length);
    if (!cert)
        return -1;
    cert->next = NULL;
    cert->size = length;
    memcpy(cert->data, data, length);
    struct certificate **tail = &((Signature *)s)->certs;
    while (*tail)
        tail = &(*tail)->next;
    *tail = cert;
    return 0;
}
int32_t xar_signature_get_x509certificate_count(xar_signature_t s)
{
    int32_t count = 0;
    for (struct certificate *c = s ? s->certs : NULL; c; c = c->next)
        ++count;
    return count;
}
int32_t xar_signature_get_x509certificate_data(xar_signature_t s, int32_t index,
    const uint8_t **data, uint32_t *size)
{
    if (!s || index < 0 || !data || !size)
        return -1;
    for (struct certificate *c = s->certs; c; c = c->next) {
        if (!index--) {
            *data = c->data;
            *size = c->size;
            return 0;
        }
    }
    return -1;
}
uint8_t xar_signature_copy_signed_data(xar_signature_t s, uint8_t **data, uint32_t *length,
    uint8_t **blob, uint32_t *blob_size, off_t *offset)
{
    if (!s || s->owner->writing || (data && !length) || (blob && !blob_size))
        return UINT8_MAX;
    Archive *x = s->owner;
    uint8_t *sig = NULL, *sum = NULL;
    size_t size = x->digest_size;
    if (blob) {
        sig = malloc(s->length);
        if (!sig || read_at(x->fd, sig, s->length, x->heap + s->offset)) {
            free(sig);
            return UINT8_MAX;
        }
    }
    if (data && !(sum = xar_get_toc_checksum(x, &size))) {
        free(sig);
        return UINT8_MAX;
    }
    if (data) *data = sum;
    if (length) *length = (uint32_t)size;
    if (blob) *blob = sig;
    if (blob_size) *blob_size = s->length;
    if (offset) *offset = s->offset;
    return 0;
}

int load_extras(Archive *x)
{
    for (xmlNodePtr n = xmlDocGetRootElement(x->doc)->children; n; n = n->next)
        if (named(n, "subdoc") && (!node_attribute(n, "subdoc_name") || !attach(x, n)))
            return -1;
    for (xmlNodePtr n = x->toc.node->children; n; n = n->next) {
        int extended = named(n, "x-signature");
        if (!extended && !named(n, "signature"))
            continue;
        uint64_t offset, size;
        if (number(n, "offset", &offset) || number(n, "size", &size) ||
            offset > (uint64_t)(x->end - x->heap) || offset > SIZE_MAX ||
            size > (uint64_t)(x->end - x->heap) - offset || size > UINT32_MAX)
            return -1;
        Signature *s = signature(x, node_attribute(n, "style"), (uint32_t)size, extended);
        if (!s)
            return -1;
        s->offset = (size_t)offset;
        xmlNodePtr certs = property(n, "KeyInfo/X509Data", 0);
        for (xmlNodePtr c = certs ? certs->children : NULL; c; c = c->next) {
            if (!named(c, "X509Certificate"))
                continue;
            const char *encoded = value(c);
            if (!encoded)
                return -1;
            size_t cap = strlen(encoded);
            uint8_t *bytes = malloc(cap);
            if (!bytes)
                return -1;
            int len = b64_pton(encoded, bytes, cap);
            int rc = len > 0 ? xar_signature_add_x509certificate(s, bytes, (uint32_t)len) : -1;
            free(bytes);
            if (rc)
                return -1;
        }
    }
    return 0;
}

void free_extras(Archive *x)
{
    while (x->docs)
        xar_subdoc_remove(x->docs);
    while (x->signatures) {
        Signature *s = x->signatures;
        x->signatures = s->next;
        while (s->certs) {
            struct certificate *c = s->certs;
            s->certs = c->next;
            free(c);
        }
        free(s->type);
        free(s);
    }
}

int emit_node(xmlTextWriterPtr writer, xmlNodePtr node)
{
    xmlBufferPtr buffer = xmlBufferCreate();
    if (!buffer)
        return -1;
    int rc = xmlNodeDump(buffer, node->doc, node, 0, 0);
    if (rc >= 0)
        rc = xmlTextWriterWriteRaw(writer, xmlBufferContent(buffer));
    xmlBufferFree(buffer);
    return rc < 0 ? -1 : 0;
}

static int subdocs(void *ctx, void *writer)
{
    for (Subdoc *s = X(ctx)->docs; s; s = s->next)
        if (emit_node(writer, s->node))
            return -1;
    return 0;
}
static int toc(void *ctx, void *writer, size_t offset)
{
    xmlTextWriterPtr w = writer;
    for (Signature *s = X(ctx)->signatures; s; s = s->next) {
        s->offset = offset;
        offset += s->length;
        if (xmlTextWriterStartElement(w, XML(s->extended ? "x-signature" : "signature")) < 0 ||
            xmlTextWriterWriteAttribute(w, XML("style"), XML(s->type)) < 0 ||
            xmlTextWriterWriteFormatElement(w, XML("offset"), "%zu", s->offset) < 0 ||
            xmlTextWriterWriteFormatElement(w, XML("size"), "%u", s->length) < 0)
            return -1;
        if (s->certs) {
            if (xmlTextWriterStartElementNS(w, NULL, XML("KeyInfo"),
                    XML("http://www.w3.org/2000/09/xmldsig#")) < 0 ||
                xmlTextWriterStartElement(w, XML("X509Data")) < 0)
                return -1;
            for (struct certificate *c = s->certs; c; c = c->next)
                if (xmlTextWriterStartElement(w, XML("X509Certificate")) < 0 ||
                    xmlTextWriterWriteBase64(w, STR(c->data), 0, (int)c->size) < 0 ||
                    xmlTextWriterEndElement(w) < 0)
                    return -1;
            if (xmlTextWriterEndElement(w) < 0 || xmlTextWriterEndElement(w) < 0)
                return -1;
        }
        if (xmlTextWriterEndElement(w) < 0)
            return -1;
    }
    return 0;
}
static int member(void *ctx, void *writer, struct archive_entry *entry)
{
    const char *path = archive_entry_pathname(entry);
    if (!path)
        return -1;
    File *f = lookup(X(ctx), path);
    X(ctx)->emitting = NULL;
    if (!f)
        return 0;
    for (xmlAttrPtr attr = f->node->properties; attr; attr = attr->next) {
        if (!xmlStrEqual(attr->name, XML("id")) &&
            xmlTextWriterWriteAttribute(writer, attr->name, attr->children ?
                attr->children->content : XML("")) < 0)
            return -1;
    }
    for (xmlNodePtr n = f->node->children; n; n = n->next) {
        if (named(n, "file") || named(n, "name") || named(n, "type") || named(n, "data"))
            continue;
        if (include_property(ctx, STR(n->name)) && emit_node(writer, n))
            return -1;
    }
    X(ctx)->emitting = f;
    return 0;
}
static int original_field(void *ctx, const char *key)
{
    File *f = X(ctx)->emitting;
    if (f && strcmp(key, "type") && strcmp(key, "data") && property(f->node, key, 0))
        return 0;
    return include_property(ctx, key);
}
/* libxar places script annotations under data/contents. Use the script
 * already detected by the shared writer, without a second input pass. */
static int data_fields(void *ctx, void *writer, const char *interpreter)
{
    File *file = X(ctx)->emitting;
    xmlNodePtr data = file ? property(file->node, "data", 0) : NULL;
    for (xmlNodePtr n = data ? data->children : NULL; n; n = n->next) {
        if (named(n, "size") || !include_property(ctx, STR(n->name)))
            continue;
        if (named(n, "offset") || named(n, "length") || named(n, "encoding") ||
            named(n, "archived-checksum") || named(n, "extracted-checksum") ||
            emit_node(writer, n))
            return -1;
    }
    if (!interpreter || !*interpreter || !include_property(ctx, "contents") ||
        property(data, "contents", 0))
        return 0;
    return xmlTextWriterStartElement(writer, XML("contents")) < 0 ||
        xmlTextWriterWriteElement(writer, XML("type"), XML("script")) < 0 ||
        xmlTextWriterWriteElement(writer, XML("interpreter"), XML(interpreter)) < 0 ||
        xmlTextWriterEndElement(writer) < 0;
}

static int sign_digest(void *ctx, const unsigned char *digest, size_t length,
    unsigned char *out, size_t available)
{
    if (length > sizeof(X(ctx)->digest))
        return -1;
    for (Signature *s = X(ctx)->signatures; s; s = s->next) {
        uint8_t copy[64], *blob = NULL;
        uint32_t size = 0;
        memcpy(copy, digest, length);
        if (s->callback(s, s->context, copy, (uint32_t)length, &blob, &size) ||
            !blob || size != s->length || size > available) {
            free(blob);
            return -1;
        }
        memcpy(out, blob, size);
        free(blob);
        out += size;
        available -= size;
    }
    return available ? -1 : 0;
}
void writer_hooks(Archive *x)
{
    x->hooks = (struct darling_xar_writer){
        .context = x, .subdocs = subdocs, .toc = toc, .member = member,
        .sign = sign_digest, .include_property = original_field, .data = data_fields
    };
}
