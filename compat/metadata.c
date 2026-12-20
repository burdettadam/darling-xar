#include "private.h"
#include <stdarg.h>

int named(xmlNodePtr n, const char *name)
{
    return n && n->type == XML_ELEMENT_NODE && xmlStrEqual(n->name, XML(name));
}

xmlNodePtr property(xmlNodePtr n, const char *path, int create)
{
    while (n && path && *path) {
        const char *end = strchr(path, '/');
        size_t len = end ? (size_t)(end - path) : strlen(path);
        if (!len || len > INT_MAX)
            return NULL;
        xmlNodePtr child = n->children;
        for (; child; child = child->next)
            if (child->type == XML_ELEMENT_NODE && strlen(STR(child->name)) == len &&
                !memcmp(child->name, path, len))
                break;
        if (!child && create) {
            xmlChar *name = xmlStrndup(XML(path), (int)len);
            if (name && !xmlValidateName(name, 0))
                child = xmlNewChild(n, NULL, name, NULL);
            xmlFree(name);
        }
        n = child;
        path = end ? end + 1 : NULL;
    }
    return n;
}

const char *value(xmlNodePtr n)
{
    return n && n->children && n->children->type == XML_TEXT_NODE ?
        STR(n->children->content) : NULL;
}

const char *node_attribute(xmlNodePtr n, const char *key)
{
    xmlAttrPtr a = n && key ? xmlHasProp(n, XML(key)) : NULL;
    return a && a->children ? STR(a->children->content) : NULL;
}

int number(xmlNodePtr n, const char *key, uint64_t *out)
{
    const char *s = value(property(n, key, 0));
    if (!s || *s < '0' || *s > '9')
        return -1;
    char *end;
    errno = 0;
    *out = strtoull(s, &end, 10);
    return errno || *end ? -1 : 0;
}

static int set(xmlNodePtr base, const char *key, const char *val, int append)
{
    xmlNodePtr n = key && *key ? property(base, key, 1) : NULL;
    if (!n || n->_private)
        return -1;
    if (append && n->children)
        n = xmlNewChild(n->parent, NULL, n->name, NULL);
    if (!n)
        return -1;
    xmlNodeSetContent(n, NULL);
    return !val || xmlAddChild(n, xmlNewText(XML(val))) ? 0 : -1;
}

static int get(xmlNodePtr base, const char *key, const char **val)
{
    xmlNodePtr n = key ? property(base, key, 0) : NULL;
    if (val)
        *val = value(n);
    return n ? 0 : -1;
}

static int attr_set(xmlNodePtr base, const char *path, const char *key, const char *val)
{
    xmlNodePtr n = property(base, path, 1);
    return n && key && !xmlValidateName(XML(key), 0) &&
        xmlSetProp(n, XML(key), XML(val)) ? 0 : -1;
}

int32_t xar_prop_get(xar_file_t f, const char *k, const char **v)
{
    return f ? get(f->node, k, v) : -1;
}
int32_t xar_prop_set(xar_file_t f, const char *k, const char *v)
{
    return f ? set(f->node, k, v, 0) : -1;
}
int32_t xar_prop_create(xar_file_t f, const char *k, const char *v)
{
    return f ? set(f->node, k, v, 1) : -1;
}
void xar_prop_unset(xar_file_t f, const char *key)
{
    xmlNodePtr n = f && key && *key ? property(f->node, key, 0) : NULL;
    if (n && !named(n, "file")) {
        xmlUnlinkNode(n);
        xmlFreeNode(n);
    }
}
const char *xar_attr_get(xar_file_t f, const char *prop, const char *key)
{
    return f ? node_attribute(property(f->node, prop, 0), key) : NULL;
}
int32_t xar_attr_set(xar_file_t f, const char *p, const char *k, const char *v)
{
    return f ? attr_set(f->node, p, k, v) : -1;
}

xar_iter_t xar_iter_new(void) { return calloc(1, sizeof(Iterator)); }
void xar_iter_free(xar_iter_t i)
{
    if (i) {
        free(i->key);
        free(ITER(i));
    }
}
xar_file_t xar_file_first(xar_t x, xar_iter_t i)
{
    if (!x || !i)
        return NULL;
    return ITER(i)->file = x->toc.next;
}
xar_file_t xar_file_next(xar_iter_t i)
{
    if (!i || !i->file)
        return NULL;
    return ITER(i)->file = i->file->next;
}
const char *xar_attr_first(xar_file_t f, const char *prop, xar_iter_t i)
{
    xmlNodePtr n = f ? property(f->node, prop, 0) : NULL;
    if (!i)
        return NULL;
    ITER(i)->attr = n ? n->properties : NULL;
    return i->attr ? STR(i->attr->name) : NULL;
}
const char *xar_attr_next(xar_iter_t i)
{
    if (!i || !i->attr)
        return NULL;
    ITER(i)->attr = i->attr->next;
    return i->attr ? STR(i->attr->name) : NULL;
}

static xmlNodePtr next_prop(xmlNodePtr n)
{
    while (n && (n->type != XML_ELEMENT_NODE || named(n, "file")))
        n = n->next;
    return n;
}

static const char *prop_key(Iterator *i, xmlNodePtr n)
{
    free(i->key);
    i->key = NULL;
    i->prop = n;
    if (!n)
        return NULL;
    size_t size = 0;
    for (xmlNodePtr p = n; p != i->root; p = p->parent)
        size += strlen(STR(p->name)) + 1;
    i->key = malloc(size);
    if (!i->key)
        return NULL;
    for (; n != i->root; n = n->parent) {
        size_t len = strlen(STR(n->name));
        i->key[--size] = n == i->prop ? '\0' : '/';
        size -= len;
        memcpy(i->key + size, n->name, len);
    }
    return i->key;
}
const char *xar_prop_first(xar_file_t f, xar_iter_t i)
{
    if (!f || !i)
        return NULL;
    ITER(i)->root = f->node;
    return prop_key(ITER(i), next_prop(f->node->children));
}
const char *xar_prop_next(xar_iter_t i)
{
    if (!i || !i->prop)
        return NULL;
    xmlNodePtr p = i->prop, next = next_prop(p->children);
    while (!next && p != i->root) {
        next = next_prop(p->next);
        p = p->parent;
    }
    return prop_key(ITER(i), next);
}

int32_t xar_subdoc_prop_get(xar_subdoc_t s, const char *key, const char **v)
{
    return s ? get(s->node, key, v) : -1;
}
int32_t xar_subdoc_prop_set(xar_subdoc_t s, const char *key, const char *v)
{
    return s ? set(s->node, key, v, 0) : -1;
}
const char *xar_subdoc_attr_get(xar_subdoc_t s, const char *p, const char *key)
{
    return s ? node_attribute(property(s->node, p, 0), key) : NULL;
}
int32_t xar_subdoc_attr_set(xar_subdoc_t s, const char *p, const char *k, const char *v)
{
    return s ? attr_set(s->node, p, k, v) : -1;
}

const char *xar_opt_get(xar_t x, const char *key)
{
    return x ? node_attribute(x->options, key) : NULL;
}
int32_t xar_opt_set(xar_t x, const char *key, const char *v)
{
    if (!x || !key || !v)
        return -1;
    if (!strcmp(key, XAR_OPT_RSIZE)) {
        char *end;
        unsigned long requested = strtoul(v, &end, 10);
        if (*end || !requested || *v == '-')
            return -1;
        X(x)->block_size = requested > 65536 ? 65536 : requested;
    }
    if (!strcmp(key, XAR_OPT_PROPINCLUDE) || !strcmp(key, XAR_OPT_PROPEXCLUDE)) {
        if (x->started || !xmlNewTextChild(x->options, NULL, XML(key), XML(v)))
            return failure(X(x), NULL, "Cannot set property filter");
    }
    if (x->writing && (!strcmp(key, XAR_OPT_TOCCKSUM) || !strcmp(key, XAR_OPT_FILECKSUM))) {
        if (x->started || (strcmp(v, "sha1") && strcmp(v, "sha256") && strcmp(v, "sha512") && strcmp(v, "none")))
            return failure(X(x), NULL, "Unsupported or late checksum selection");
    }
    return attr_set(x->options, NULL, key, v);
}
int include_property(void *context, const char *name)
{
    int included = 0, excluded = 0;
    for (xmlNodePtr n = X(context)->options->children; n; n = n->next) {
        int match = value(n) && !strcmp(value(n), name);
        if (named(n, XAR_OPT_PROPINCLUDE)) {
            if (match)
                return 1;
            included = 1;
        } else if (named(n, XAR_OPT_PROPEXCLUDE) && match) {
            excluded = 1;
        }
    }
    return !included && !excluded;
}

int32_t xar_opt_unset(xar_t x, const char *key)
{
    if (x && key) {
        xmlNodePtr next;
        for (xmlNodePtr n = x->options->children; n; n = next) {
            next = n->next;
            if (named(n, key)) {
                xmlUnlinkNode(n);
                xmlFreeNode(n);
            }
        }
    }
    if (!x || !key)
        return -1;
    if (!strcmp(key, XAR_OPT_RSIZE))
        X(x)->block_size = 65536;
    xmlUnsetProp(x->options, XML(key));
    return 0;
}

void xar_register_errhandler(xar_t x, err_handler cb, void *context)
{
    X(x)->handler = cb;
    X(x)->userdata = context;
}
xar_t xar_err_get_archive(xar_errctx_t c) { return X(c); }
xar_file_t xar_err_get_file(xar_errctx_t c) { return X(c)->error_file; }
const char *xar_err_get_string(xar_errctx_t c) { return X(c)->message; }
int xar_err_get_errno(xar_errctx_t c) { return X(c)->error; }
void xar_err_set_file(xar_t x, xar_file_t f) { X(x)->error_file = f; }
void xar_err_set_errno(xar_t x, int e) { X(x)->error = e; }
void xar_err_set_string(xar_t x, const char *msg)
{
    char *copy = msg ? strdup(msg) : NULL;
    free(x->message);
    X(x)->message = copy;
}
void xar_err_set_formatted_string(xar_t x, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char *s = NULL;
    int result = vasprintf(&s, fmt, ap);
    va_end(ap);
    free(x->message);
    X(x)->message = result < 0 ? NULL : s;
}
void xar_err_new(xar_t x)
{
    xar_err_set_string(x, NULL);
    xar_err_set_file(x, NULL);
    xar_err_set_errno(x, 0);
}
int32_t xar_err_callback(xar_t x, int32_t severity, int32_t kind)
{
    return x->handler ? x->handler(severity, kind, X(x), x->userdata) : 0;
}
int failure(Archive *x, xar_file_t f, const char *message)
{
    if (x) {
        x->failed = 1;
        xar_err_set_errno(x, errno);
        xar_err_set_file(x, f);
        xar_err_set_string(x, message);
        xar_err_callback(x, XAR_SEVERITY_NONFATAL,
            x->writing ? XAR_ERR_ARCHIVE_CREATION : XAR_ERR_ARCHIVE_EXTRACTION);
    }
    return -1;
}
