/* The SDK handles are opaque. The metadata tree lives as long as its archive.
 * The shared format owns XML scanning, checksums, member codecs and output. */
#pragma once
#include <archive.h>
#include <archive_entry.h>
#include <darling_xar.h>
#include <xar.h>
#include <libxml/tree.h>
#include <libxml/hash.h>
#include <libxml/xmlwriter.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct __xar_t Archive;
typedef struct __xar_file_t File;
typedef struct __xar_signature_t Signature;
typedef struct __xar_subdoc_t Subdoc;
typedef struct __xar_iter_t Iterator;

struct __xar_file_t {
    Archive *owner;
    xmlNodePtr node;
    char *path;
    File *next;
};
struct __xar_iter_t {
    File *file;
    xmlNodePtr root, prop;
    xmlAttrPtr attr;
    char *key;
};
struct __xar_subdoc_t {
    xmlNodePtr node;
    Subdoc *next;
    Archive *owner;
};
struct certificate {
    struct certificate *next;
    uint32_t size;
    uint8_t data[];
};
struct __xar_signature_t {
    Archive *owner;
    Signature *next;
    char *type;
    int extended;
    size_t offset;
    uint32_t length;
    xar_signer_callback callback;
    void *context;
    struct certificate *certs;
};
struct __xar_t {
    /* The CLI uses xar_prop_get on the archive to query the TOC. */
    File toc;
    File *last, *emitting;
    Subdoc *docs;
    Signature *signatures;
    xmlHashTablePtr paths;
    xmlDocPtr doc;
    xmlNodePtr current, options;
    size_t block_size;
    int fd, writing, failed, started;
    xar_header_t header;
    off_t heap, end;
    uint8_t digest[64];
    size_t digest_size;
    struct archive *out;
    struct archive_entry_linkresolver *links;
    struct darling_xar_writer hooks;
    err_handler handler;
    void *userdata;
    xar_file_t error_file;
    char *message;
    int error;
};

#define X(x) ((Archive *)(x))
#define ITER(i) ((Iterator *)(i))
#define STR(s) ((const char *)(s))
#define XML(s) ((const xmlChar *)(s))
#define LOCAL __attribute__((visibility("hidden")))

LOCAL xmlNodePtr property(xmlNodePtr base, const char *path, int create);
LOCAL const char *value(xmlNodePtr n);
LOCAL const char *node_attribute(xmlNodePtr n, const char *key);
LOCAL int named(xmlNodePtr n, const char *name);
LOCAL int number(xmlNodePtr n, const char *key, uint64_t *out);
LOCAL int read_at(int fd, void *data, size_t length, off_t pos);
LOCAL int load_extras(Archive *x);
LOCAL void free_extras(Archive *x);
LOCAL void writer_hooks(Archive *x);
LOCAL int emit_node(xmlTextWriterPtr w, xmlNodePtr n);
LOCAL File *lookup(Archive *x, const char *path);
LOCAL File *new_file(Archive *x, xmlNodePtr node, const char *path);
LOCAL int failure(Archive *x, xar_file_t file, const char *message);
LOCAL struct archive *member_reader(Archive *x, xar_file_t file, struct archive_entry **entry);
LOCAL int include_property(void *context, const char *name);
LOCAL int begin_output(Archive *x);
