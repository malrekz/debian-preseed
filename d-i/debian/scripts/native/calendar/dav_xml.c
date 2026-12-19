/* Bounded libxml2 pull reader. No DOM, entity substitution, DTD loading,
 * XInclude, or external resource resolution. The caller retains raw bytes
 * until close and copies borrowed event values before the next read. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dav_xml.h"
#include <libxml/xmlreader.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#define MAX_XML (4u * 1024u * 1024u)
#define MAX_ELEMENTS 20000u
#define MAX_EVENTS 80000u
#define MAX_DEPTH 24
struct reader {
    xmlTextReaderPtr ptr;
    unsigned elements, events;
};
static const char *non_null(const xmlChar *value) {
    return value ? (const char *)value : "";
}
void *lc_xml_open(const char *raw, size_t length) {
    if (!raw || !length || length > MAX_XML || length > INT_MAX ||
        memchr(raw, 0, length) || memmem(raw, length, "<!DOCTYPE", 9) ||
        memmem(raw, length, "<!ENTITY", 8)) return NULL;
    struct reader *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    r->ptr = xmlReaderForMemory(raw, (int)length, NULL, "UTF-8",
        XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_COMPACT);
    if (!r->ptr ||
        xmlTextReaderSetParserProp(r->ptr, XML_PARSER_LOADDTD, 0) != 0 ||
        xmlTextReaderSetParserProp(r->ptr, XML_PARSER_DEFAULTATTRS, 0) != 0 ||
        xmlTextReaderSetParserProp(r->ptr, XML_PARSER_VALIDATE, 0) != 0 ||
        xmlTextReaderSetParserProp(r->ptr, XML_PARSER_SUBST_ENTITIES, 0) != 0) {
        lc_xml_close(r);
        return NULL;
    }
    return r;
}
void lc_xml_close(void *handle) {
    struct reader *r = handle;
    if (!r) return;
    if (r->ptr) xmlFreeTextReader(r->ptr);
    free(r);
}
int lc_xml_next(void *handle, struct lc_xml_event *event) {
    struct reader *r = handle;
    if (!r || !event) return -1;
    memset(event, 0, sizeof *event);
    for (;;) {
        int rc = xmlTextReaderRead(r->ptr);
        if (rc <= 0) return rc;
        if (++r->events > MAX_EVENTS) return -1;
        int depth = xmlTextReaderDepth(r->ptr);
        if (depth < 0 || depth >= MAX_DEPTH) return -1;
        int type = xmlTextReaderNodeType(r->ptr);
        event->depth = depth;
        if (type == XML_READER_TYPE_ELEMENT || type == XML_READER_TYPE_END_ELEMENT) {
            event->kind = type == XML_READER_TYPE_ELEMENT ? 1 : 2;
            if (event->kind == 1) {
                if (++r->elements > MAX_ELEMENTS ||
                    xmlTextReaderAttributeCount(r->ptr) > 32) return -1;
                event->empty = xmlTextReaderIsEmptyElement(r->ptr);
                if (event->empty < 0) return -1;
            }
            event->name = non_null(xmlTextReaderConstLocalName(r->ptr));
            event->ns = non_null(xmlTextReaderConstNamespaceUri(r->ptr));
            if (!*event->name || strnlen(event->name, 129) > 128 ||
                strnlen(event->ns, 4097) > 4096 ||
                !strcmp(event->ns, "http://www.w3.org/2001/XInclude")) return -1;
            return 1;
        }
        if (type == XML_READER_TYPE_TEXT || type == XML_READER_TYPE_CDATA ||
            type == XML_READER_TYPE_WHITESPACE || type == XML_READER_TYPE_SIGNIFICANT_WHITESPACE) {
            event->kind = 3;
            event->text = non_null(xmlTextReaderConstValue(r->ptr));
            event->text_len = strnlen(event->text, MAX_XML + 1);
            return event->text_len <= MAX_XML ? 1 : -1;
        }
        if (type == XML_READER_TYPE_COMMENT || type == XML_READER_TYPE_PROCESSING_INSTRUCTION ||
            type == XML_READER_TYPE_XML_DECLARATION || type == XML_READER_TYPE_DOCUMENT)
            continue;
        /* In particular, never accept document types/entity references. */
        return -1;
    }
}
int lc_xml_component_name(void *handle, char *out, size_t cap) {
    struct reader *r = handle;
    if (!r || !out || !cap || cap > 128 ||
        xmlTextReaderNodeType(r->ptr) != XML_READER_TYPE_ELEMENT) return 0;
    xmlChar *value = xmlTextReaderGetAttribute(r->ptr, BAD_CAST "name");
    if (!value) return 0;
    size_t n = strnlen((const char *)value, cap);
    int ok = n && n < cap;
    if (ok) { memcpy(out, value, n); out[n] = 0; }
    xmlFree(value);
    return ok;
}
